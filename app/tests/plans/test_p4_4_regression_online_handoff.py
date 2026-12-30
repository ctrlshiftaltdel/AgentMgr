"""P4-4 (#204) section 7.1 plan-level regression: B2 online handoffs.

Covers two of the seven key regression scenarios on top of the P4-3
``preview -> bind -> authorize -> execute -> settle`` lifecycle:

* 7.1-3  dynamic ``plan_state`` changes, cross-user binding, and strict
  BOUND-idempotency for duplicate arrivals, plus write-call replay guards;
* 7.1-4  background-worker isolation for online tasks, duplicate write
  dispatch rejection, execution-lease expiry recovery with monotonic
  fencing tokens, stale-token write refusal, and proof that an unknown
  outcome never produces a second outbound send.

Requires the isolated PostgreSQL test database (migration 0028 head).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import DispatchCapability, DispatchService
from app.governance.nextcloud_policy import (
    NEXTCLOUD_CONNECTOR_ID,
    NEXTCLOUD_POLICY_SET_ID,
    publish_initial_policy,
)
from app.governance.policies import payload_hash
from app.governance.principal import resolve_employee_principal
from app.governance.principal import system_recovery_principal
from app.identity.models import EmployeeChannelBinding
from app.plans.handoffs import (
    attach_read,
    authorize_call,
    bind_write,
    create_handoff,
    finish_preview,
    verify_online_execution,
)
from app.plans.models import (
    BusinessOperation,
    HubRequest,
    OnlineHandoff,
    Plan,
    PlanBudgetLedger,
    PlanStep,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks import worker
from app.tasks.connectors.nextcloud import (
    B2_BOUNDARY,
    B2_CONNECTOR_ID,
    B2_CRITERION_ID,
    B2_EXECUTION_MODE,
    B2_VERIFIER_ID,
    B2_VERIFIER_VERSION,
    B2ConnectorConfig,
    build_write_call_plan,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation, TaskLease
from app.tasks.service import (
    acquire_recovery_lease,
    complete_task,
    confirm_task,
    mark_running,
    recheck_execution,
    record_attempt_result,
    start_attempt,
    submit_task,
)
from app.tasks.verification import EvidenceRecord
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org

B2_SCOPE: dict[str, Any] = {
    "scope_type": "connector",
    "connector_ids": [NEXTCLOUD_CONNECTOR_ID],
    "data_classifications": ["public", "internal", "confidential"],
}
TOOL_NAME = "files_mkdir"
WRITE_CAP = "nextcloud.files.create@1.4.0"
PREVIEW_CAP = "nextcloud.files.create.preview@1.4.0"
PLAN_STATE = "SYNTHETIC-PLAN-STATE-0001"
B2_ARGS = {"path": "/synthetic/target-dir"}
WRITE_ARGS = {**B2_ARGS, "confirm": True, "plan_state": PLAN_STATE}
_T0 = datetime(2026, 12, 30, 8, 0, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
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


def _call_id() -> str:
    return "call_" + uuid.uuid4().hex


def _setup_world(session: Session) -> dict[str, Any]:
    org = make_org(session)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    publish_initial_policy(session, admin, version="1.0.0", now=_T0)
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities={
            WRITE_CAP: "medium",
            PREVIEW_CAP: "low",
        },
        service_key_prefix="nc_b2",
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="nextcloud",
            external_user_id="synthetic-emp-" + uuid.uuid4().hex[:12],
            verified_at=_T0,
            status="active",
        )
    )
    session.flush()
    actor = resolve_employee_principal(session, employee_id=org.employee.id)
    manager = resolve_employee_principal(session, employee_id=org.manager.id)
    w_cap = caps[WRITE_CAP]
    p_cap = caps[PREVIEW_CAP]
    svc = session.get(DispatchService, w_cap.service_id)
    assert svc is not None
    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.principal_id,
        requester_employee_id=org.employee.id,
        source="hub_mcp",
        idempotency_key="idem_hof_req_" + uuid.uuid4().hex[:12],
        normalized_input={"tool": TOOL_NAME, "args": B2_ARGS},
        now=_T0,
    )
    req: HubRequest = req_reg.request
    op_res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain="nextcloud",
        action=TOOL_NAME,
        business_content=B2_ARGS,
        natural_id="nat_" + uuid.uuid4().hex[:12],
        first_request_id=req.id,
        now=_T0,
    )
    op: BusinessOperation = op_res.operation
    plan = Plan(
        plan_id="plan_" + uuid.uuid4().hex[:16],
        company_id=org.company.id,
        request_id=req.id,
        revision=1,
        input_revision=req.input_revision,
        plan_hash=payload_hash({"plan": req.request_id}),
        canonical_plan={"steps": 2},
        requester_principal_id=actor.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=actor.principal_id,
        owner_employee_id=org.employee.id,
        deadline_at=_T0 + timedelta(hours=1),
        budget_max_steps=10,
        budget_max_calls=10,
        budget_max_cost_units=None,
        budget_max_runtime_seconds=3600,
        step_count=2,
        revision_state="active",
        status="running",
        activated_at=_T0,
        created_at=_T0,
        updated_at=_T0,
    )
    session.add(plan)
    session.flush()

    def _mk_step(
        step_id: str,
        order: int,
        call_role: str,
        cap: DispatchCapability,
        args: dict[str, Any],
        depends_on: list[str] | None = None,
    ) -> PlanStep:
        row = PlanStep(
            plan_row_id=plan.id,
            company_id=org.company.id,
            request_id=req.id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            step_id=step_id,
            step_order=order,
            action_id=TOOL_NAME,
            call_role=call_role,
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            operation_id=op.id,
            operation_key=op.operation_key,
            operation_fingerprint=op.operation_fingerprint,
            depends_on=list(depends_on) if depends_on is not None else [],
            resource_scope=dict(B2_SCOPE),
            argument_template=dict(args),
            allowed_input_fields=[],
            allowed_output_fields=[],
            completion_condition={"criterion": "verified"},
            estimated_calls=1,
            estimated_cost_units=0,
            timeout_seconds=300,
            created_at=_T0,
        )
        session.add(row)
        return row

    preview_step = _mk_step(
        "step_preview", 0, "preview", p_cap, B2_ARGS
    )
    write_step = _mk_step(
        "step_write",
        1,
        "primary_write",
        w_cap,
        B2_ARGS,
        depends_on=["step_preview"],
    )
    session.flush()
    return {
        "org": org,
        "actor": actor,
        "manager": manager,
        "svc": svc,
        "req": req,
        "op": op,
        "plan": plan,
        "preview_step": preview_step,
        "write_step": write_step,
    }


def _submit_b2_read_task(
    session: Session,
    *,
    actor: Any,
    capability: str,
    arguments: dict[str, Any],
    call_id: str,
    now: datetime = _T0,
) -> Task:
    ev_ref = "evidence:nextcloud:" + call_id
    goal = {
        # attach_read re-derives the expected goal verbatim from the step
        # action and call_id; the summary must match that exact format.
        "summary": f"Nextcloud read call {TOOL_NAME} ({call_id})",
        "completion_criteria": [
            {
                "criterion_id": B2_CRITERION_ID,
                "type": "verifier_result",
                "verifier": {
                    "verifier_id": B2_VERIFIER_ID,
                    "version": B2_VERIFIER_VERSION,
                },
                "expected": "passed",
                "evidence_ref": ev_ref,
            }
        ],
        "out_of_scope": [
            "Direct upstream MCP access bypassing AgentMgr",
            "Write operations",
        ],
    }
    payload = {
        "tool_name": TOOL_NAME,
        "arguments": dict(arguments),
        "capability": capability,
        "call_id": call_id,
        "connector_id": NEXTCLOUD_CONNECTOR_ID,
        "upstream_version": "1.4.0",
    }
    task = submit_task(
        session,
        requester=actor,
        idempotency_key="idem_nc_" + call_id,
        goal=goal,
        owner=actor,
        executor=actor,
        assignee=actor,
        approver=None,
        summary=goal["summary"],
        priority="normal",
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=dict(B2_SCOPE),
        requested_capabilities=(capability,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=payload,
        max_attempts=1,
        retry_budget=0,
        retry_safe=True,
        max_calls=1,
        max_runtime_seconds=60,
        client_task_ref=call_id,
        correlation_id="corr_" + uuid.uuid4().hex[:24],
        now=now,
    )
    task.result = {
        **dict(task.result or {}),
        "governed_bypass_possible": True,
        "boundary": B2_BOUNDARY,
        "call_id": call_id,
        "tool_name": TOOL_NAME,
        "capability": capability,
    }
    session.flush()
    return task


def _submit_b2_write_task(
    session: Session,
    *,
    actor: Any,
    arguments: dict[str, Any],
    attempt: int = 1,
    now: datetime = _T0,
) -> tuple[Task, Any]:
    plan = build_write_call_plan(
        capability=WRITE_CAP,
        tool_name=TOOL_NAME,
        arguments=arguments,
        config=B2ConnectorConfig(),
        attempt=attempt,
    )
    task = submit_task(
        session,
        requester=actor,
        idempotency_key=plan.idempotency_key,
        goal=plan.goal,
        owner=actor,
        executor=actor,
        assignee=actor,
        approver=None,
        summary=plan.goal["summary"],
        priority="normal",
        sla={"confirmation_channel": "web"},
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=plan.resource_scope,
        requested_capabilities=(plan.capability,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=plan.execution_payload,
        max_attempts=1,
        retry_budget=0,
        retry_safe=False,
        max_calls=1,
        max_runtime_seconds=300,
        client_task_ref=plan.client_task_ref,
        correlation_id=plan.correlation_id,
        now=now,
    )
    task.result = {
        **dict(task.result or {}),
        "governed_bypass_possible": True,
        "boundary": B2_BOUNDARY,
        "tool_name": plan.tool_name,
        "capability": plan.capability,
        "evidence_ref": plan.evidence_ref,
        "result_ref": plan.result_ref,
    }
    session.flush()
    return task, plan


def _execute_and_complete(
    session: Session,
    *,
    actor: Any,
    plan: Plan,
    step: PlanStep,
    task: Task,
    call_id: str,
    capability: str,
    evidence_ref: str,
    result_ref: str,
    criterion_id: str,
    channel: str | None = None,
    now: datetime = _T0,
) -> Task:
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    ft = int(claim.lease.fencing_token)
    task = start_attempt(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=ft,
        execution_ref="exec_" + call_id[len("call_") :],
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=ft,
        evidence_ref="evidence:nextcloud:start:" + call_id,
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    verify_online_execution(
        session,
        actor=actor,
        plan=plan,
        step=step,
        task=task,
        payload_hash_value=task.payload_hash,
        now=now,
    )
    recheck_execution(
        session,
        task_id=task.task_id,
        actor=actor,
        capability=capability,
        call_id=call_id,
        payload_hash_value=task.payload_hash,
        channel=channel,
        worker_id=worker_id,
        fencing_token=ft,
        expected_revision=task.state_revision,
        now=now,
    )
    task = record_attempt_result(
        session,
        task_id=task.task_id,
        actor=actor,
        outcome="completed",
        worker_id=worker_id,
        fencing_token=ft,
        result_ref=result_ref,
        evidence_refs=(evidence_ref,),
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    task = complete_task(
        session,
        task_id=task.task_id,
        actor=actor,
        result_ref=result_ref,
        evidence_refs=(evidence_ref,),
        worker_id=worker_id,
        fencing_token=ft,
        expected_revision=task.state_revision,
        evidence=[
            EvidenceRecord(
                criterion_id=criterion_id,
                verifier_id=B2_VERIFIER_ID,
                verifier_version=B2_VERIFIER_VERSION,
                evidence_ref=evidence_ref,
                observed="passed",
                source="connector",
            )
        ],
        now=now,
    )
    worker.release_lease(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        fencing_token=ft,
        expected_revision=task.state_revision,
        now=now,
    )
    return task


def _complete_preview_phase(
    session: Session,
    w: dict[str, Any],
    handoff: OnlineHandoff,
    *,
    plan_state: str | None = PLAN_STATE,
    now: datetime = _T0,
) -> tuple[OnlineHandoff, Task, str]:
    p_call = _call_id()
    p_task = _submit_b2_read_task(
        session,
        actor=w["actor"],
        capability=PREVIEW_CAP,
        arguments=B2_ARGS,
        call_id=p_call,
        now=now,
    )
    handoff = attach_read(
        session,
        actor=w["actor"],
        handoff=handoff,
        phase="preview",
        task=p_task,
        call_id=p_call,
        now=now,
    )
    handoff = authorize_call(
        session,
        actor=w["actor"],
        handoff=handoff,
        phase="preview",
        task=p_task,
        call_id=p_call,
        tool_name=TOOL_NAME,
        arguments=B2_ARGS,
        now=now,
    )
    p_task = _execute_and_complete(
        session,
        actor=w["actor"],
        plan=w["plan"],
        step=w["preview_step"],
        task=p_task,
        call_id=p_call,
        capability=PREVIEW_CAP,
        evidence_ref="evidence:nextcloud:" + p_call,
        result_ref="result_" + p_call[len("call_") :],
        criterion_id=B2_CRITERION_ID,
        now=now,
    )
    handoff = finish_preview(
        session,
        actor=w["actor"],
        handoff=handoff,
        task=p_task,
        plan_state=plan_state,
        now=now,
    )
    return handoff, p_task, p_call


def _plan_ledger_rows(session: Session, w: dict[str, Any]) -> list[Any]:
    return list(
        session.scalars(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.request_id == w["req"].id
            )
        )
    )


def _expire_lease(session: Session, lease_id: int) -> None:
    lease = session.get(TaskLease, lease_id)
    assert lease is not None
    lease.acquired_at = _T0 - timedelta(minutes=5)
    lease.lease_expires_at = _T0 - timedelta(minutes=1)
    session.flush()


def test_s71_3_preview_intent_summary_plan_state_change_cross_user_and_idempotent_rebind(
    session: Session,
) -> None:
    w = _setup_world(session)
    actor = w["actor"]
    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        object_version="v1",
        now=_T0,
    )
    assert handoff.status == "PENDING"
    assert handoff.intent_hash
    assert handoff.preview_hash is None

    handoff, _p_task, _p_call = _complete_preview_phase(
        session, w, handoff, plan_state=PLAN_STATE, now=_T0
    )
    assert handoff.preview_hash
    # finish_preview records the preview digest while the handoff stays
    # PENDING; only bind_write moves it to BOUND (real OnlineHandoff state
    # machine: PENDING -> BOUND -> COMPLETED).
    assert handoff.status == "PENDING"
    assert handoff.preview_task_id == _p_task.task_id
    assert handoff.preview_call_id == _p_call

    # Dynamic plan_state change: forged write payload with a different
    # plan_state breaks the preview payload hash and must be rejected.
    forged_task, _ = _submit_b2_write_task(
        session,
        actor=actor,
        arguments={
            **B2_ARGS,
            "confirm": True,
            "plan_state": PLAN_STATE + "-CHANGED",
        },
        now=_T0,
    )
    with pytest.raises(TaskError) as forged_exc:
        bind_write(session, actor=actor, handoff=handoff, task=forged_task, now=_T0)
    assert forged_exc.value.reason_code == "payload_hash_mismatch"

    # Cross-user binding: only the preview requester may bind the write.
    w_task, w_plan = _submit_b2_write_task(
        session, actor=actor, arguments=WRITE_ARGS, now=_T0
    )
    with pytest.raises(TaskError) as cross_exc:
        bind_write(
            session, actor=w["manager"], handoff=handoff, task=w_task, now=_T0
        )
    assert cross_exc.value.reason_code == "task_unauthorized_actor"

    # Correct bind reaches BOUND; exact replay is idempotent; a different
    # write task on the same handoff is a duplicate arrival and conflicts.
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)
    assert handoff.status == "BOUND"
    assert handoff.task_id == w_task.task_id
    replayed = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)
    assert replayed.status == "BOUND"
    assert replayed.task_id == w_task.task_id

    dup_task, _ = _submit_b2_write_task(
        session, actor=actor, arguments=WRITE_ARGS, attempt=2, now=_T0
    )
    with pytest.raises(TaskError) as dup_exc:
        bind_write(session, actor=actor, handoff=handoff, task=dup_task, now=_T0)
    assert dup_exc.value.reason_code == "task_idempotency_conflict"

    # Confirm moves the write to queued; write-call replay with a fresh
    # call_id is rejected by the handoff authorization replay guard.
    conf = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.task_id == w_task.task_id,
            TaskConfirmation.status == "pending",
        )
    )
    assert conf is not None
    w_task = confirm_task(
        session,
        task_id=w_task.task_id,
        actor=actor,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=_T0,
    )
    assert w_task.state == "queued"
    w_call = _call_id()
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=w_call,
        tool_name=TOOL_NAME,
        arguments=WRITE_ARGS,
        now=_T0,
    )
    assert handoff.write_call_id == w_call
    with pytest.raises(TaskError) as replay_exc:
        authorize_call(
            session,
            actor=actor,
            handoff=handoff,
            phase="write",
            task=w_task,
            call_id=_call_id(),
            tool_name=TOOL_NAME,
            arguments=WRITE_ARGS,
            now=_T0,
        )
    assert replay_exc.value.reason_code == "replay_detected"


def test_s71_4_background_isolation_duplicate_arrival_lease_recovery_and_no_second_send(
    session: Session,
) -> None:
    w = _setup_world(session)
    actor = w["actor"]
    recovery_actor = system_recovery_principal(w["org"].company.id)
    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        object_version="v1",
        now=_T0,
    )
    handoff, _p_task, p_call = _complete_preview_phase(
        session, w, handoff, plan_state=PLAN_STATE, now=_T0
    )
    assert len(_plan_ledger_rows(session, w)) == 1

    w_task, w_plan = _submit_b2_write_task(
        session, actor=actor, arguments=WRITE_ARGS, now=_T0
    )
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)
    conf = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.task_id == w_task.task_id,
            TaskConfirmation.status == "pending",
        )
    )
    assert conf is not None
    w_task = confirm_task(
        session,
        task_id=w_task.task_id,
        actor=actor,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=_T0,
    )
    session.commit()

    # Background isolation: the generic background claimer must not pick up
    # the online handoff write task.
    claim_none = worker.claim_task(
        session,
        worker_id="p44-bg-worker",
        actor=actor,
        execution_mode=B2_EXECUTION_MODE,
        lease_seconds=300,
        now=_T0,
    )
    assert claim_none is None

    # Duplicate arrival: a second B2 write task for the same operation is
    # refused at bind time (single writer slot already held).
    dup_task, _ = _submit_b2_write_task(
        session, actor=actor, arguments=WRITE_ARGS, attempt=2, now=_T0
    )
    with pytest.raises(TaskError) as dup_exc:
        bind_write(session, actor=actor, handoff=handoff, task=dup_task, now=_T0)
    assert dup_exc.value.reason_code == "task_idempotency_conflict"

    # Lease expiry recovery: fencing tokens are monotonic; the stale worker
    # can neither write results nor release the new recovery lease.
    claim = worker.claim_specific_task(
        session,
        task_id=w_task.task_id,
        worker_id="p44-online-w1",
        execution_mode=B2_EXECUTION_MODE,
        now=_T0,
    )
    stale_ft = int(claim.lease.fencing_token)
    stale_worker_id = claim.lease.worker_id
    # The online PEP authorizes the exact write call before the attempt
    # starts; verify_online_execution inside start_attempt re-validates the
    # minted per-transaction call grant.  recheck_execution then crosses the
    # real send boundary: it consumes the single-use confirmation and records
    # the per-call plan ledger entry that the online_handoffs ledger FK
    # requires before this transaction may commit.
    w_call = _call_id()
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=w_call,
        tool_name=TOOL_NAME,
        arguments=WRITE_ARGS,
        now=_T0,
    )
    assert handoff.write_call_id == w_call
    w_task = start_attempt(
        session,
        task_id=w_task.task_id,
        actor=actor,
        worker_id=stale_worker_id,
        fencing_token=stale_ft,
        execution_ref="exec_" + uuid.uuid4().hex[:12],
        expected_revision=w_task.state_revision,
        boundary=B2_BOUNDARY,
        now=_T0,
    )
    recheck_execution(
        session,
        task_id=w_task.task_id,
        actor=actor,
        capability=WRITE_CAP,
        call_id=w_call,
        payload_hash_value=w_task.payload_hash,
        channel="web",
        worker_id=stale_worker_id,
        fencing_token=stale_ft,
        expected_revision=w_task.state_revision,
        now=_T0,
    )
    _expire_lease(session, claim.lease.id)
    session.commit()
    worker.recover_expired_leases(
        session, actor=recovery_actor, now=_T0 + timedelta(seconds=60)
    )
    session.commit()
    session.refresh(w_task)
    assert w_task.state == "unknown"

    with pytest.raises(TaskError):
        record_attempt_result(
            session,
            task_id=w_task.task_id,
            actor=actor,
            outcome="completed",
            worker_id=stale_worker_id,
            fencing_token=stale_ft,
            result_ref=w_plan.result_ref,
            evidence_refs=(w_plan.evidence_ref,),
            boundary=B2_BOUNDARY,
            now=_T0 + timedelta(seconds=61),
        )
    session.rollback()
    with pytest.raises(TaskError):
        worker.release_lease(
            session,
            task_id=w_task.task_id,
            worker_id=stale_worker_id,
            fencing_token=stale_ft,
            now=_T0 + timedelta(seconds=61),
        )
    session.rollback()

    rec = acquire_recovery_lease(
        session,
        task_id=w_task.task_id,
        actor=recovery_actor,
        lease_seconds=300,
        now=_T0 + timedelta(seconds=62),
    )
    assert int(rec.fencing_token) > stale_ft
    worker.release_lease(
        session,
        task_id=w_task.task_id,
        worker_id=rec.worker_id,
        fencing_token=int(rec.fencing_token),
        now=_T0 + timedelta(seconds=63),
    )

    # No second send: the unknown outcome leaves exactly the preview row and
    # the single authorized write call intent recorded at recheck_execution;
    # recovery adds no further write billing and duplicate dispatch stays
    # blocked.
    ledger_rows = _plan_ledger_rows(session, w)
    assert len(ledger_rows) == 2
    by_call = {row.call_id: row for row in ledger_rows}
    assert set(by_call) == {p_call, w_call}
    assert by_call[p_call].step_id == w["preview_step"].step_id
    assert by_call[p_call].call_role == "preview"
    assert by_call[w_call].step_id == w["write_step"].step_id
    assert by_call[w_call].call_role == "primary_write"
    assert by_call[w_call].attempt == 1
    with pytest.raises(TaskError) as dup2_exc:
        bind_write(
            session,
            actor=actor,
            handoff=handoff,
            task=dup_task,
            now=_T0 + timedelta(seconds=64),
        )
    assert dup2_exc.value.reason_code == "task_idempotency_conflict"
