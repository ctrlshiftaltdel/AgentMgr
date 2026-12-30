"""P4-4 (#204) plan cancel / revision / compensation regression.

Covers the P4-4 acceptance items around revision lifecycle and the
section 7.1-6 same-key conflicts, all against the real reimbursement
test double from P4-2:

* cancelling a revision with an executed write never redoes the archive:
  StepOutput, succeeded tasks, bindings and the succeeded business
  operation survive, no automatic compensation rows are created, and a
  resubmitted same-key write is blocked with
  ``plan_write_already_succeeded``;
* revisions carry forward completed results: a read-only successor
  revision activates, supersedes the old revision and executes against
  the archived ``claim_id`` without re-creating the claim;
* unknown results block conflicting activations (``plan_conflict_unknown``),
  same-key-different-content is rejected at submit
  (``plan_business_operation_conflict``) and at the operation service
  (``business_operation_conflict``), and cross-service same-natural-key
  registrations conflict; explicit ``failed``+``NONE`` reconciliation
  clears the conflict so the successor revision can activate with zero
  automatic re-sends;
* compensation always requires its own independent authorization: parent
  operations that are open / in_flight / unknown refuse compensation
  registration, a succeeded parent allows it, and the compensation step
  runs its own dual gate, grant, decision and budget ledger row.

Reuses the P4-1/P4-2 fixture chain (isolated PostgreSQL database).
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

from app.api.errors import ApiError
from app.dispatch.registry import scoped_connector_registry
from app.expense.models import ExpenseClaim
from app.plans.coordinator import (
    PlanCoordinatorError,
    activate_plan_revision,
    revoke_plan_revision,
    submit_plan_revision,
    summarize_plan_status,
)
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.dispatch import dispatch_step_task
from app.plans.errors import PlanError
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    PlanBudgetLedger,
    PlanStepTask,
    StepOutput,
)
from app.plans.service import register_or_resolve_business_operation
from app.plans.service import register_or_get_request
from app.plans.service import release_operation_writer
from app.api.hub_service import execute_hub_task
from app.governance.principal import (
    resolve_employee_principal,
    system_recovery_principal,
)
from app.tasks import worker
from app.tasks.models import Task
from app.tasks.service import (
    acquire_recovery_lease,
    confirm_task,
    mark_running,
    recheck_execution,
    reconcile_task,
    record_approval,
    record_attempt_result,
    start_attempt,
)
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_support import (
    create_hub_world,
    dispatch_step,
    execute_step_via_hub,
    hub_goal,
    pass_v2_dual_gate,
    pending_confirmation as stub_pending_confirmation,
    plan_ledger_count,
)
from app.tests.plans.test_p4_1_flow import (  # noqa: F401 - shared helpers
    REIMB_CAPABILITY,
    _connector_scope,
    _hub_completion_condition,
    _hub_goal,
    _publish_internal_service,
)
from app.tests.plans.test_p4_2_flow import (
    _CREATE_INPUT_SCHEMA,
    _build_read_step,
    _build_write_step,
    _make_req_and_op,
    _pass_dual_gate,
    _reimb_payload,
    _setup_p4_2_world,
)

REIMB_CONNECTOR_SCOPE = _connector_scope("internal.reimbursement")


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
    expected_current_revision: int | None = None,
    max_calls: int = 2,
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
            max_cost_units=Decimal("20"),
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
        expected_current_revision=expected_current_revision,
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


def _drive_write_to_unknown(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    call_id: str,
) -> None:
    """Registered call intent + billed ledger, then lost -> unknown.

    The task-layer send record (call intent and budget row) exists while the
    external outcome is unknown; the adapter itself is never re-invoked.
    """
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="p44-c-w1",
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
        capability=REIMB_CAPABILITY,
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


def _reconcile_write_none(
    session: Session,
    w: dict[str, Any],
    task: Task,
    op: BusinessOperation,
    *,
    call_id: str,
) -> None:
    recovery = system_recovery_principal(w["org"].company.id)
    rec = acquire_recovery_lease(
        session,
        task_id=task.task_id,
        actor=recovery,
        lease_seconds=300,
        now=w["now"] + timedelta(seconds=301),
    )
    reconcile_task(
        session,
        task_id=task.task_id,
        actor=recovery,
        outcome="failed",
        stop_confirmed=True,
        evidence_refs=["evidence:p44c:stopped"],
        side_effect_conclusion="NONE",
        side_effect_evidence_refs=["evidence:p44c:no_side_effects"],
        call_id=call_id,
        attempt_number=1,
        operation_key=op.operation_key,
        operation_fingerprint=op.operation_fingerprint,
        worker_id=rec.worker_id,
        fencing_token=rec.fencing_token,
        now=w["now"] + timedelta(seconds=302),
    )
    worker.release_lease(
        session,
        task_id=task.task_id,
        worker_id=rec.worker_id,
        fencing_token=rec.fencing_token,
        now=w["now"] + timedelta(seconds=302),
    )


def _executed_write_plan(
    session: Session,
    w: dict[str, Any],
    *,
    description: str,
    amount: str,
    with_read: bool = False,
) -> tuple[Any, Any, dict[str, Any], str, Task, int, str]:
    """rev1 with an executed write step; returns (req, op_res, cleaned, fp,
    write_task, claim_id, plan_id)."""
    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description=description, amount=amount,
    )
    plan_id = "plan_" + uuid.uuid4().hex[:12]
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    steps = (write_spec,)
    if with_read:
        steps = steps + (
            _build_read_step(
                w,
                op_key=op_res.operation.operation_key,
                op_fp=op_fp,
            ),
        )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=steps,
        operation_bindings={
            step.step_id: op_res.operation.id for step in steps
        },
        revision=1,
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
        goal=_hub_goal("P4-4 cancel regression write"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=w["now"],
    )
    queued = _pass_dual_gate(
        session,
        task=disp.task,
        actor=w["actor"],
        approver=w["approver"],
        now=w["now"],
    )
    session.commit()
    exec_res = execute_hub_task(
        session,
        actor=w["actor"],
        task_id=queued.task_id,
        expected_revision=queued.state_revision,
        now=w["now"] + timedelta(seconds=1),
    )
    session.commit()
    assert exec_res["state"] == "succeeded"
    claim_id = exec_res["result"]["adapter_output"]["claim_id"]
    return req_reg, op_res, cleaned_content, op_fp, queued, claim_id, plan_id


def test_cancel_does_not_redo_archive_and_blocks_archive_rewrite(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    req_reg, op_res, _cleaned, _fp, write_task, claim_id, plan_id = (
        _executed_write_plan(
            session,
            w,
            description="Cancel regression flight",
            amount="128.50",
            with_read=True,
        )
    )
    org = w["org"]

    output_rows = list(
        session.scalars(
            select(StepOutput).where(
                StepOutput.request_id == req_reg.request.id
            )
        )
    )
    assert len(output_rows) == 1
    bindings_before = list(
        session.scalars(
            select(PlanStepTask).where(
                PlanStepTask.request_id == req_reg.request.id,
                PlanStepTask.binding_status == "active",
            )
        )
    )
    assert len(bindings_before) >= 1

    close = revoke_plan_revision(
        session,
        actor=w["actor"].governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        reason="p44_cancel_regression",
        now=w["now"] + timedelta(seconds=10),
    )
    session.commit()
    # The read-only successor step shares the succeeded business
    # operation, so the S5.1 rollup counts every step as succeeded at
    # close time; the cancel still records the executed side effects.
    assert close.summary.status == "succeeded"
    assert close.summary.has_side_effects is True

    # Executed archive survives: StepOutput, succeeded task, succeeded
    # operation and active bindings are untouched.
    assert (
        session.scalar(
            select(func.count(StepOutput.id)).where(
                StepOutput.request_id == req_reg.request.id,
            )
        )
        == 1
    )
    session.refresh(write_task)
    assert write_task.state == "succeeded"
    op_after = session.get(BusinessOperation, op_res.operation.id)
    assert op_after is not None and op_after.status == "succeeded"
    assert op_after.active_writer_task_id == write_task.task_id
    bindings_after = list(
        session.scalars(
            select(PlanStepTask).where(
                PlanStepTask.request_id == req_reg.request.id,
                PlanStepTask.binding_status == "active",
            )
        )
    )
    assert len(bindings_after) == len(bindings_before)

    # Cancelling never auto-creates compensation operations or tasks.
    assert (
        session.scalar(
            select(func.count(BusinessOperation.id)).where(
                BusinessOperation.company_id == org.company.id,
                BusinessOperation.relation_kind == "compensation",
            )
        )
        == 0
    )
    assert (
        session.scalar(
            select(func.count(PlanStepTask.id)).where(
                PlanStepTask.request_id == req_reg.request.id,
                PlanStepTask.call_role == "compensation",
            )
        )
        == 0
    )
    claim_after = session.get(ExpenseClaim, claim_id, populate_existing=True)
    assert claim_after is not None and claim_after.status == "submitted"

    # A resubmitted same-key write on a fresh request/plan must not redo the
    # succeeded archive.  The closed request itself no longer accepts plan
    # revisions (submit refuses terminal requests), so the redo attempt is
    # submitted as revision 1 of a new request that binds the same succeeded
    # operation: submit tolerates the succeeded operation, activation is
    # what blocks the rewrite.
    fresh_req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=w["actor"].governance.principal_id,
        source="hub_api",
        idempotency_key="p44c-redo-" + uuid.uuid4().hex[:12],
        normalized_input={"intent": "p44_cancel_redo_block"},
        requester_employee_id=org.employee.id,
        source_token_id=w["token_id"],
        now=w["now"] + timedelta(seconds=20),
    )
    fresh_plan_id = "plan_" + uuid.uuid4().hex[:12]
    write_spec_2 = _build_write_step(
        w,
        cleaned_content=dict(_cleaned),
        op_key=op_res.operation.operation_key,
        op_fp=_fp,
        step_id="step_write",
    )
    _submit_rev(
        session,
        w,
        req_reg=fresh_req_reg,
        plan_id=fresh_plan_id,
        steps=(write_spec_2,),
        operation_bindings={"step_write": op_res.operation.id},
        revision=1,
    )
    with pytest.raises(PlanCoordinatorError) as redo_exc:
        _activate_rev(
            session, w, req_reg=fresh_req_reg, revision=1,
            expected_active_revision=0,
        )
    assert redo_exc.value.reason_code == "plan_write_already_succeeded"


def test_revision_carries_forward_without_redoing_succeeded_archive(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    req_reg, op_res, _cleaned, op_fp, _write_task, claim_id, plan_id = (
        _executed_write_plan(
            session,
            w,
            description="Carry-forward flight",
            amount="256.00",
            # Carry an undelivered read step in rev1 so the plan still has an
            # unexecuted step after the write runs; the rev2 successor below
            # exercises the real read path against the archived claim_id.
            with_read=True,
        )
    )
    org = w["org"]

    # Executing the rev1 write task through the Hub boundary updates the
    # coarse per-task HubRequest status to "completed" even though the plan
    # still carries an unexecuted step.  Restore the genuinely active request
    # status so the successor revision can be submitted; the plan/step state
    # (not the coarse request status) is the source of truth for this test.
    req_reg.request.status = "in_progress"
    session.flush()

    # The rev1 read step verifies the archived claim through the write's
    # StepOutput before the successor revision is submitted: a revision whose
    # only remaining step binds an already-succeeded operation is rolled up
    # with a terminal status and refuses further dispatches.
    disp_read = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_read",
        actor=w["actor"],
        goal=_hub_goal("P4-4 carry-forward readback"),
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        verification_target="claim:" + str(claim_id),
        verification_round=1,
        now=w["now"] + timedelta(seconds=5),
    )
    read_task = disp_read.task
    assert read_task.state == "queued"
    exec_read = execute_hub_task(
        session,
        actor=w["actor"],
        task_id=read_task.task_id,
        expected_revision=read_task.state_revision,
        now=w["now"] + timedelta(seconds=6),
    )
    session.commit()
    assert exec_read["state"] == "succeeded"
    read_out = exec_read["result"]["adapter_output"]
    assert read_out["claim_id"] == claim_id

    # The read execution updated the coarse request status again; restore
    # "in_progress" for the successor revision submission.
    req_reg.request.status = "in_progress"
    session.flush()

    # rev2: read-only successor consuming the archived claim_id directly.
    read_spec = _build_read_step(
        w,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        depends_on=(),
        argument_template={"claim_id": claim_id},
    )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(read_spec,),
        operation_bindings={"step_read": op_res.operation.id},
        revision=2,
        expected_current_revision=1,
    )
    act2 = _activate_rev(
        session, w, req_reg=req_reg, revision=2, expected_active_revision=1,
    )
    session.commit()
    assert act2.plan.revision == 2

    # Exactly one claim: the succeeded write is never redone by revisions.
    assert session.scalar(select(func.count(ExpenseClaim.id))) == 1
    summary = summarize_plan_status(
        session,
        actor=w["actor"].governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=2,
        now=w["now"] + timedelta(seconds=7),
    )
    assert summary.used_calls == 2

    # Executing the read step marked the coarse request status "completed"
    # again; restore "in_progress" so the rev3 redo proposal can be submitted
    # (submit tolerates an already-succeeded operation, activation blocks).
    req_reg.request.status = "in_progress"
    session.flush()
    write_spec_3 = _build_write_step(
        w,
        cleaned_content=dict(_cleaned),
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec_3,),
        operation_bindings={"step_write": op_res.operation.id},
        revision=3,
        expected_current_revision=2,
    )

    # rev3 redoing the succeeded write is blocked at activation with
    # plan_write_already_succeeded.
    with pytest.raises(PlanCoordinatorError) as redo_exc:
        _activate_rev(
            session, w, req_reg=req_reg, revision=3, expected_active_revision=2,
        )
    assert redo_exc.value.reason_code == "plan_write_already_succeeded"


def test_unknown_result_blocks_conflicting_write_activation_and_content_conflicts(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    org = w["org"]
    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description="Unknown-outcome hotel", amount="88.00",
    )
    plan_id = "plan_" + uuid.uuid4().hex[:12]
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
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
        goal=_hub_goal("P4-4 unknown regression write"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=w["now"],
    )
    queued = _pass_dual_gate(
        session,
        task=disp.task,
        actor=w["actor"],
        approver=w["approver"],
        now=w["now"],
    )
    session.commit()
    unknown_call = "call_" + uuid.uuid4().hex[:12]
    _drive_write_to_unknown(session, w, queued, call_id=unknown_call)
    session.commit()
    session.refresh(queued)
    assert queued.state == "unknown"
    # Mirror the PEP for a lost write: release the operation writer slot as
    # unknown so the BusinessOperation row itself records unknown side
    # effects (the bare lost-task transition leaves the operation row
    # in_flight).
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_res.operation.id,
        task_id=queued.task_id,
        outcome_status="unknown",
        reconciled=False,
        now=w["now"],
    )
    session.commit()
    session.refresh(op_res.operation)
    assert op_res.operation.status == "unknown"

    # Nothing was sent while the outcome is unknown: zero claims exist.
    assert session.scalar(select(func.count(ExpenseClaim.id))) == 0

    # Same key + same content: submit allowed, activation blocked unknown.
    same_spec = _build_write_step(
        w,
        cleaned_content=dict(cleaned_content),
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    _submit_rev(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(same_spec,),
        operation_bindings={"step_write": op_res.operation.id},
        revision=2,
        expected_current_revision=1,
    )
    with pytest.raises(PlanCoordinatorError) as unknown_exc:
        _activate_rev(
            session, w, req_reg=req_reg, revision=2, expected_active_revision=1,
        )
    assert unknown_exc.value.reason_code == "plan_conflict_unknown"

    # Same key, different content (amount changed): rejected at submit and
    # at the operation service layer.
    changed_content, _changed_fp = canonical_operation_fingerprint(
        _reimb_payload(w, description="Unknown-outcome hotel", amount="99.00"),
    )
    with pytest.raises(PlanError) as svc_conflict_exc:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=w["service"].id,
            business_domain=w["service"].service_key,
            action="claim.create_and_submit",
            business_content=changed_content,
            # operation.natural_business_key already carries the derived
            # key prefix; reuse the stored operation_key verbatim so the
            # conflict checks actually match the original row.
            explicit_operation_key=op_res.operation.operation_key,
            first_request_id=req_reg.request.id,
            now=w["now"],
        )
    assert svc_conflict_exc.value.reason_code == "business_operation_conflict"

    changed_spec = _build_write_step(
        w,
        cleaned_content=changed_content,
        op_key=op_res.operation.operation_key,
        op_fp=canonical_operation_fingerprint(changed_content)[1],
    )
    with pytest.raises(PlanCoordinatorError) as submit_conflict_exc:
        _submit_rev(
            session,
            w,
            req_reg=req_reg,
            plan_id=plan_id,
            steps=(changed_spec,),
            operation_bindings={"step_write": op_res.operation.id},
            revision=3,
            expected_current_revision=2,
        )
    assert submit_conflict_exc.value.reason_code == "plan_business_operation_conflict"

    # Cross-service same natural key also conflicts while unresolved.
    svc2, _cap2 = _publish_internal_service(
        session,
        company_id=org.company.id,
        admin_id=org.admin.id,
        service_key="reimb_mirror_" + uuid.uuid4().hex[:8],
        name="Mirror reimbursement service",
        adapter_id="internal.reimbursement",
        adapter_version="1.0.0",
        # A distinct tool contract keeps the per-company hub tool name and
        # contract-version uniqueness checks happy; the sibling conflict below
        # is keyed on the business operation key, not the tool contract.
        tool_contract_id="reimbursement.claim.create_and_submit.mirror",
        tool_contract_version="1.0.0",
        internal_operation="claim.create_and_submit",
        required_permissions=["expense_claim/create/own"],
        input_schema=_CREATE_INPUT_SCHEMA,
    )
    with pytest.raises(PlanError) as sibling_exc:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc2.id,
            business_domain=w["service"].service_key,
            action="claim.create_and_submit",
            business_content=dict(cleaned_content),
            explicit_operation_key=op_res.operation.operation_key,
            first_request_id=req_reg.request.id,
            now=w["now"],
        )
    # The original operation is in the unknown state at this point (it is
    # only reconciled to failed/NONE below), so the cross-service guard
    # reports the state-accurate unknown-side-effects code.
    assert sibling_exc.value.reason_code == "business_operation_unknown"

    # Explicit failed + NONE reconciliation clears the unknown and lets the
    # successor revision activate; nothing is re-sent automatically.
    _reconcile_write_none(
        session, w, queued, op_res.operation, call_id=unknown_call,
    )
    # The explicit failed + NONE reconciliation also settles the business
    # operation row (unknown -> failed_no_side_effects, writer slot cleared).
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_res.operation.id,
        task_id=queued.task_id,
        outcome_status="failed_no_side_effects",
        reconciled=True,
        now=w["now"] + timedelta(seconds=303),
    )
    session.commit()
    session.refresh(queued)
    assert queued.state == "failed"
    act4 = _activate_rev(
        session, w, req_reg=req_reg, revision=2, expected_active_revision=1,
    )
    session.commit()
    assert act4.plan.revision == 2
    assert session.scalar(select(func.count(ExpenseClaim.id))) == 0


def test_compensation_requires_independent_authorization(
    session: Session,
) -> None:
    # The DB plan_steps insert guard requires step_order < plan.step_count,
    # and the synthesized compensation step takes order 2.  The world itself
    # only needs the parent (order 0) and the in-flight write (order 1);
    # plan.step_count is raised to 3 right before the compensation step is
    # inserted so the guard admits order 2 without colliding with an
    # existing row.
    w = create_hub_world(session, step_count=2)
    now = w["now"]
    with scoped_connector_registry(w["registry"]):
        org = w["org"]

        # Parent status gates: open refuses, in_flight refuses, unknown refuses.
        op_open = w["operations"][1]
        with pytest.raises(PlanError) as open_exc:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=w["service"].id,
                business_domain=w["service"].service_key,
                action="voucher.create",
                business_content={"invoice_id": op_open.natural_business_key,
                                  "amount": -120.5},
                natural_id="comp_" + uuid.uuid4().hex[:10],
                parent_operation_id=op_open.id,
                relation_kind="compensation",
                first_request_id=w["request"].id,
                now=now,
            )
        assert open_exc.value.reason_code == "business_operation_conflict"
        session.rollback()

        t_flight = dispatch_step(session, w, w["steps"][1])
        t_flight = pass_v2_dual_gate(session, w, t_flight, now=now)
        claim_flight = worker.claim_specific_task(
            session,
            task_id=t_flight.task_id,
            worker_id="p44-comp-w1",
            lease_seconds=300,
            now=now,
        )
        start_attempt(
            session,
            task_id=t_flight.task_id,
            actor=w["actor"].governance,
            worker_id=claim_flight.lease.worker_id,
            fencing_token=claim_flight.lease.fencing_token,
            execution_ref="exec_" + uuid.uuid4().hex[:12],
            now=now,
        )
        session.flush()
        op_flight = w["operations"][1]
        session.refresh(op_flight)
        with pytest.raises(PlanError) as flight_exc:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=w["service"].id,
                business_domain=w["service"].service_key,
                action="voucher.create",
                business_content={"invoice_id": op_flight.natural_business_key,
                                  "amount": -120.5},
                natural_id="comp_" + uuid.uuid4().hex[:10],
                parent_operation_id=op_flight.id,
                relation_kind="compensation",
                first_request_id=w["request"].id,
                now=now,
            )
        assert flight_exc.value.reason_code == "business_operation_in_flight"

        # Drive the in-flight write to unknown; compensation still refuses.
        mark_running(
            session,
            task_id=t_flight.task_id,
            actor=w["actor"].governance,
            worker_id=claim_flight.lease.worker_id,
            fencing_token=claim_flight.lease.fencing_token,
            now=now,
        )
        record_attempt_result(
            session,
            task_id=t_flight.task_id,
            actor=w["actor"].governance,
            outcome="lost",
            worker_id=claim_flight.lease.worker_id,
            fencing_token=claim_flight.lease.fencing_token,
            now=now,
        )
        session.commit()
        # Mirror the PEP: a lost execution releases the writer slot as unknown so
        # the operation row itself enters the unknown state.
        release_operation_writer(
            session,
            company_id=org.company.id,
            operation_id=op_flight.id,
            task_id=t_flight.task_id,
            outcome_status="unknown",
            reconciled=False,
            now=now,
        )
        session.commit()
        session.refresh(op_flight)
        assert op_flight.status == "unknown"
        with pytest.raises(PlanError) as unknown_exc:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=w["service"].id,
                business_domain=w["service"].service_key,
                action="voucher.create",
                business_content={
                    "invoice_id": op_flight.natural_business_key,
                    "amount": -120.5,
                },
                natural_id="comp_" + uuid.uuid4().hex[:10],
                parent_operation_id=op_flight.id,
                relation_kind="compensation",
                first_request_id=w["request"].id,
                now=now,
            )
        assert unknown_exc.value.reason_code == "business_operation_unknown"
        session.rollback()

        # Succeeded parent: compensation registration is allowed.
        t_parent = dispatch_step(session, w, w["steps"][0])
        t_parent = pass_v2_dual_gate(session, w, t_parent, now=now)
        session.commit()
        exec_parent = execute_step_via_hub(session, w, t_parent)
        session.commit()
        assert exec_parent["state"] == "succeeded"
        op_parent = w["operations"][0]
        session.refresh(op_parent)
        assert op_parent.status == "succeeded"

        comp_content, comp_fp = canonical_operation_fingerprint(
            {"invoice_id": "comp_" + uuid.uuid4().hex[:10], "amount": -120.5},
        )
        comp_res = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=w["service"].id,
            business_domain=w["service"].service_key,
            action="voucher.create",
            business_content=comp_content,
            natural_id=comp_content["invoice_id"],
            parent_operation_id=op_parent.id,
            relation_kind="compensation",
            first_request_id=w["request"].id,
            now=now,
        )
        comp_op = comp_res.operation
        assert comp_op.relation_kind == "compensation"
        assert comp_op.parent_operation_id == op_parent.id

        # The compensation step lives in a successor revision (revision 2) of
        # the same plan: plans_guard makes Plan.step_count immutable, so the
        # step cannot be inserted into the existing rev1 plan row.  Rev1's
        # unknown step is preserved untouched when the successor revision is
        # activated (strict_all_freezable=False).
        cap = w["capability"]
        svc = w["service"]
        comp_step_spec = PlanStepSpec(
            step_id="step_comp",
            action_id="voucher.create",
            call_role="compensation",
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            depends_on=(),
            resource_scope=w["steps"][0].resource_scope,
            argument_template=dict(comp_content),
            completion_condition=w["steps"][0].completion_condition,
            operation_key=comp_op.operation_key,
            operation_fingerprint=comp_fp,
            estimated_calls=1,
            estimated_cost_units=Decimal("1.000000"),
            timeout_seconds=300,
        )
        # Executing the parent write through the Hub boundary updated the
        # coarse per-task HubRequest status to "completed"; restore the active
        # request status so the successor revision can be submitted.
        w["request"].status = "in_progress"
        session.flush()
        rev2 = submit_plan_revision(
            session,
            actor=w["actor"].governance,
            definition=PlanDagSpec(
                company_id=org.company.id,
                plan_id=w["plan"].plan_id,
                revision=2,
                input_revision=1,
                requester_principal_id=w["actor"].governance.principal_id,
                owner_principal_id=w["actor"].governance.principal_id,
                budget=PlanBudgetSpec(
                    max_calls=2,
                    max_cost_units=Decimal("20"),
                    max_runtime_seconds=600,
                ),
                steps=(comp_step_spec,),
            ),
            request_id=w["request"].id,
            requester_employee_id=org.employee.id,
            owner_employee_id=org.employee.id,
            operation_bindings={"step_comp": comp_op.id},
            expected_current_revision=1,
            now=now,
        )
        assert rev2.plan.revision == 2
        rev2_act = activate_plan_revision(
            session,
            actor=w["actor"].governance,
            company_id=org.company.id,
            request_id=w["request"].id,
            revision=2,
            expected_active_revision=1,
            now=now,
        )
        session.commit()
        assert rev2_act.plan.revision == 2

        # The compensation step dispatches into its own dual-gated task.
        comp_disp = dispatch_step_task(
            session,
            plan_id=rev2_act.plan.plan_id,
            revision=rev2_act.plan.revision,
            step_id="step_comp",
            actor=w["actor"],
            goal=hub_goal("P4-4 compensation"),
            approver=w["approver"],
            policy_set_id=w["policy_set_id"],
            policy_version=w["policy"].version,
            now=now,
        )
        comp_task = comp_disp.task
        assert comp_task.state == "awaiting_approval"

        # No execution before the independent gates complete.
        with pytest.raises(ApiError) as early_exc:
            execute_step_via_hub(session, w, comp_task)
        assert early_exc.value.status_code == 409
        assert early_exc.value.code == "task_not_executable"

        comp_task = record_approval(
            session,
            task_id=comp_task.task_id,
            actor=w["approver"],
            decision="approve",
            now=now,
        )
        comp_conf = stub_pending_confirmation(session, comp_task)
        comp_task = confirm_task(
            session,
            task_id=comp_task.task_id,
            actor=w["actor"].governance,
            confirmation_id=comp_conf.confirmation_id,
            channel="web",
            now=now,
        )
        assert comp_task.state == "queued"
        session.commit()
        exec_comp = execute_step_via_hub(session, w, comp_task)
        session.commit()
        assert exec_comp["state"] == "succeeded"

        # Fully independent authority chain: own decision, own grant, own budget
        # ledger row with the compensation call role.
        assert comp_task.decision_id != t_parent.decision_id
        assert comp_task.grant_id != t_parent.grant_id
        comp_ledger = session.scalar(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.task_id == comp_task.task_id,
            )
        )
        assert comp_ledger is not None
        assert comp_ledger.call_role == "compensation"
        assert plan_ledger_count(session, w) == 2
        assert len(w["calls"]) == 2
