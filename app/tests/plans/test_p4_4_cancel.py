"""P4-4 (#204) durable cancel boundary regression.

The in-flight cancel path of hub_requests.cancel_request keeps the plan
revision active when a step is awaiting human resolution or its outcome is
unknown, persists the cancelled request marker, and reports in-flight work
as pending reconciliation.  These tests pin the scheduling boundary after
that marker:

* dispatching a still-unexecuted step whose dependencies are all satisfied
  is refused once the request is durably cancelled, so plan scheduling can
  never send a new package after cancellation;
* the unknown task stays unknown with no new billing or side effects;
* activating a plan revision for a cancelled request is refused by the
  coordinator, mirroring the existing submit guard.

The guards reuse declared reason codes only and never change the lock
order or any authorization rule.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.hub_requests import cancel_request
from app.api.hub_service import execute_hub_task
from app.plans.coordinator import (
    PlanCoordinatorError,
    activate_plan_revision,
    submit_plan_revision,
)
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.dispatch import dispatch_step_task
from app.plans.models import PlanBudgetLedger, PlanStepTask
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.service import (
    mark_running,
    record_attempt_result,
    recheck_execution,
    start_attempt,
)
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.test_p4_1_flow import _hub_goal
from app.tests.plans.test_p4_2_flow import (
    REIMB_READ_CAPABILITY,
    _build_read_step,
    _build_write_step,
    _make_req_and_op,
    _pass_dual_gate,
    _setup_p4_2_world,
)


@pytest.fixture()
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _submit_rev(
    session: Session,
    w: dict[str, Any],
    *,
    req_reg: Any,
    plan_id: str,
    steps: tuple[PlanStepSpec, ...],
    operation_bindings: dict[str, int],
    revision: int,
    max_calls: int,
    max_cost_units: Decimal,
) -> Any:
    org = w["org"]
    actor = w["actor"]
    spec = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=revision,
        input_revision=1,
        requester_principal_id=actor.governance.principal_id,
        owner_principal_id=actor.governance.principal_id,
        budget=PlanBudgetSpec(
            max_calls=max_calls,
            max_cost_units=max_cost_units,
            max_runtime_seconds=600,
        ),
        steps=steps,
    )
    return submit_plan_revision(
        session,
        actor=actor.governance,
        definition=spec,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings=operation_bindings,
        now=w["now"],
    )


def _activate_rev(
    session: Session,
    w: dict[str, Any],
    *,
    req_reg: Any,
    revision: int,
    expected_active_revision: int,
) -> Any:
    return activate_plan_revision(
        session,
        actor=w["actor"].governance,
        company_id=w["org"].company.id,
        request_id=req_reg.request.id,
        revision=revision,
        expected_active_revision=expected_active_revision,
        now=w["now"],
    )


def _drive_read_to_unknown(
    session: Session,
    w: dict[str, Any],
    task: Any,
    *,
    call_id: str,
) -> None:
    """Registered call intent plus billed ledger, then lost to unknown.

    The task-layer send record exists while the external outcome is
    unknown; the adapter itself is never re-invoked.
    """
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="p44-cancel-w1",
        lease_seconds=300,
        now=w["now"],
    )
    start_attempt(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_" + uuid.uuid4().hex[:12],
        now=w["now"],
    )
    recheck_execution(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        capability=REIMB_READ_CAPABILITY,
        call_id=call_id,
        channel="web",
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        now=w["now"],
    )
    mark_running(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        now=w["now"],
    )
    record_attempt_result(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        outcome="lost",
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        now=w["now"],
    )


def _read_step(
    w: dict[str, Any],
    *,
    op_key: str,
    op_fp: str,
    step_id: str,
    depends_on: tuple[str, ...],
) -> PlanStepSpec:
    return _build_read_step(
        w,
        op_key=op_key,
        op_fp=op_fp,
        step_id=step_id,
        depends_on=depends_on,
        argument_template={
            "claim_id": {
                "source_step": "step_write",
                "output_field": "claim_id",
            },
        },
    )


def test_inflight_cancel_blocks_remaining_step_dispatch(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    org = w["org"]
    req_reg, op_res, cleaned, op_fp = _make_req_and_op(
        session,
        w,
        description="Cancel boundary flight",
        amount="88.00",
    )
    plan_id = "plan_" + uuid.uuid4().hex[:12]
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    steps = (
        write_spec,
        _read_step(
            w,
            op_key=op_res.operation.operation_key,
            op_fp=op_fp,
            step_id="step_read_a",
            depends_on=("step_write",),
        ),
        _read_step(
            w,
            op_key=op_res.operation.operation_key,
            op_fp=op_fp,
            step_id="step_read_b",
            depends_on=("step_write",),
        ),
        _read_step(
            w,
            op_key=op_res.operation.operation_key,
            op_fp=op_fp,
            step_id="step_read_c",
            depends_on=("step_write",),
        ),
    )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=steps,
        operation_bindings={step.step_id: op_res.operation.id for step in steps},
        revision=1,
        max_calls=8,
        max_cost_units=Decimal("200"),
    )
    _activate_rev(
        session, w, req_reg=req_reg, revision=1, expected_active_revision=0,
    )

    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=w["actor"],
        goal=_hub_goal("P4-4 cancel boundary write"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=w["now"],
    )
    queued_write = _pass_dual_gate(
        session,
        task=disp.task,
        actor=w["actor"],
        approver=w["approver"],
        now=w["now"],
    )
    session.commit()
    exec_write = execute_hub_task(
        session,
        actor=w["actor"],
        task_id=queued_write.task_id,
        expected_revision=queued_write.state_revision,
        now=w["now"] + timedelta(seconds=1),
    )
    session.commit()
    assert exec_write["state"] == "succeeded"
    claim_id = exec_write["result"]["adapter_output"]["claim_id"]

    disp_read_a = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_read_a",
        actor=w["actor"],
        goal=_hub_goal("P4-4 cancel boundary readback a"),
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        verification_target="claim:" + str(claim_id),
        verification_round=1,
        now=w["now"] + timedelta(seconds=2),
    )
    read_a = disp_read_a.task
    assert read_a.state == "queued"
    exec_read_a = execute_hub_task(
        session,
        actor=w["actor"],
        task_id=read_a.task_id,
        expected_revision=read_a.state_revision,
        now=w["now"] + timedelta(seconds=3),
    )
    session.commit()
    assert exec_read_a["state"] == "succeeded"

    disp_read_c = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_read_c",
        actor=w["actor"],
        goal=_hub_goal("P4-4 cancel boundary readback c"),
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        verification_target="claim:" + str(claim_id),
        verification_round=1,
        now=w["now"] + timedelta(seconds=4),
    )
    read_c = disp_read_c.task
    assert read_c.state == "queued"
    session.commit()
    unknown_call = "call_" + uuid.uuid4().hex[:12]
    _drive_read_to_unknown(session, w, read_c, call_id=unknown_call)
    session.commit()
    session.refresh(read_c)
    assert read_c.state == "unknown"

    # The coarse per-task status is not the plan state; restore the active
    # marker so the cancel exercises the in-flight path (the plan revision
    # stays active because step_read_c is unknown).
    req_reg.request.status = "in_progress"
    session.flush()

    cancel = cancel_request(
        session,
        actor=w["actor"],
        request_id=req_reg.request.request_id,
        now=w["now"] + timedelta(seconds=10),
    )
    session.commit()
    assert cancel["cancelled"] is True
    assert cancel["revision_state"] == "active"
    session.refresh(req_reg.request)
    assert req_reg.request.status == "cancelled"
    assert any(
        item.startswith(read_c.task_id + ":unknown")
        for item in cancel["pending_reconciliation"]
    )

    used_calls_before = session.scalar(
        select(func.count(PlanBudgetLedger.id)).where(
            PlanBudgetLedger.request_id == req_reg.request.id,
        )
    )

    # step_read_b has its dependency (step_write) satisfied; without the
    # cancel guard this dispatch would still create a task and send a new
    # package.
    with pytest.raises(TaskError) as blocked:
        dispatch_step_task(
            session,
            plan_id=plan_id,
            revision=1,
            step_id="step_read_b",
            actor=w["actor"],
            goal=_hub_goal("P4-4 cancel boundary readback b"),
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            verification_target="claim:" + str(claim_id),
            verification_round=1,
            now=w["now"] + timedelta(seconds=11),
        )
    assert blocked.value.reason_code == "task_terminal_state_immutable"
    assert blocked.value.context.get("reason") == "request_cancelled"

    assert (
        session.scalar(
            select(func.count(PlanStepTask.id)).where(
                PlanStepTask.request_id == req_reg.request.id,
                PlanStepTask.step_id == "step_read_b",
            )
        )
        == 0
    )
    assert (
        session.scalar(
            select(func.count(PlanBudgetLedger.id)).where(
                PlanBudgetLedger.request_id == req_reg.request.id,
            )
        )
        == used_calls_before
    )
    session.refresh(read_c)
    assert read_c.state == "unknown"


def test_cancelled_request_refuses_plan_revision_activation(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    org = w["org"]
    req_reg, op_res, cleaned, op_fp = _make_req_and_op(
        session,
        w,
        description="Cancel activation flight",
        amount="64.20",
    )
    plan_id = "plan_" + uuid.uuid4().hex[:12]
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec,),
        operation_bindings={"step_write": op_res.operation.id},
        revision=1,
        max_calls=4,
        max_cost_units=Decimal("100"),
    )
    # The revision stays pending: the request is cancelled before activation.

    cancel = cancel_request(
        session,
        actor=w["actor"],
        request_id=req_reg.request.request_id,
        now=w["now"] + timedelta(seconds=10),
    )
    session.commit()
    assert cancel["cancelled"] is True
    session.refresh(req_reg.request)
    assert req_reg.request.status == "cancelled"

    # Activation of any revision for a cancelled request is refused before
    # the immutability check, mirroring the submit guard.
    with pytest.raises(PlanCoordinatorError) as blocked:
        _activate_rev(
            session, w, req_reg=req_reg, revision=1, expected_active_revision=0,
        )
    assert blocked.value.reason_code == "plan_request_mismatch"
