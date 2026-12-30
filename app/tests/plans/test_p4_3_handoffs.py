"""Tests for P4-3 (#202) two-phase B2 ``OnlineHandoff`` coordination.

Validates :mod:`app.plans.handoffs` against real PostgreSQL (requires
``app.plans.models.OnlineHandoff`` and migration ``0028``):

1. Q2 static AST check: ``app/plans/handoffs.py`` never imports connectors.
2. Full ``preview -> bind -> authorize -> verify -> settle`` lifecycle with
   non-null ``plan_state``, ``plan_state=None``, and optional ``verify_readback``.
3. Zero plaintext ``plan_state``, response, or credential persistence.
4. Intent, B2 payload/hash, preview consistency, expiry (intent TTL before
   ``BOUND``; ``preview_expires_at`` + ``task.due_at`` after ``BOUND``),
   write gate, transaction-scoped ``session.info`` proof, and idempotency rules.
5. Late evidence acceptance in ``lock_handoff(phase="settle")`` and
   ``settle_call`` after lease release.
6. Safe ``close_handoff`` revocation/cancellation, restart with a new
   ``handoff_id``, and refusal after write dispatch, checkout marker, consumed
   confirmation, or ``unknown`` / ``succeeded`` state.
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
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
from app.identity.models import EmployeeChannelBinding
from app.plans.execution import record_plan_budget_call
from app.plans.handoffs import (
    attach_read,
    authorize_call,
    bind_write,
    close_handoff,
    create_handoff,
    finish_preview,
    lock_handoff,
    settle_call,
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
from app.plans.service import register_or_get_request, register_or_resolve_business_operation
from app.tasks import worker
from app.tasks.connectors.nextcloud import (
    B2_BOUNDARY,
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
    complete_task,
    confirm_task,
    mark_running,
    recheck_execution,
    record_approval,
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
READBACK_TOOL = "files_list"
WRITE_CAP = "nextcloud.files.create@1.4.0"
PREVIEW_CAP = "nextcloud.files.create.preview@1.4.0"
READBACK_CAP = "nextcloud.files.read@1.4.0"
SHARE_TOOL = "files_share"
SHARE_CAP = "nextcloud.files.share@1.4.0"
SHARE_PREVIEW_CAP = "nextcloud.files.share.preview@1.4.0"
PLAN_STATE = "SYNTHETIC-PLAN-STATE-0001"
B2_ARGS = {"path": "/synthetic/target-dir"}
RB_ARGS = {"path": "/synthetic/target-dir"}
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


def _setup_world(
    session: Session,
    *,
    with_readback: bool = True,
    write_cap: str = WRITE_CAP,
    preview_cap: str = PREVIEW_CAP,
    tool_name: str = TOOL_NAME,
    write_args: dict[str, Any] | None = None,
    preview_args: dict[str, Any] | None = None,
    write_depends_on: list[str] | None = None,
    readback_depends_on: list[str] | None = None,
    readback_scope: dict[str, Any] | None = None,
    policy_version: str = "1.0.0",
) -> dict[str, Any]:
    org = make_org(session)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    publish_initial_policy(session, admin, version=policy_version, now=_T0)
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities={
            write_cap: "medium",
            preview_cap: "low",
            READBACK_CAP: "low",
        },
        service_key_prefix="nc_b2",
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="nextcloud",
            external_user_id="synthetic-emp",
            verified_at=_T0,
            status="active",
        )
    )
    session.flush()
    actor = resolve_employee_principal(session, employee_id=org.employee.id)
    manager = resolve_employee_principal(session, employee_id=org.manager.id)
    w_cap = caps[write_cap]
    p_cap = caps[preview_cap]
    r_cap = caps[READBACK_CAP]
    svc = session.get(DispatchService, w_cap.service_id)
    assert svc is not None

    w_args = dict(B2_ARGS if write_args is None else write_args)
    p_args = dict(w_args if preview_args is None else preview_args)
    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.principal_id,
        requester_employee_id=org.employee.id,
        source="hub_mcp",
        idempotency_key="idem_hof_req_" + uuid.uuid4().hex[:12],
        normalized_input={"tool": tool_name, "args": w_args},
        now=_T0,
    )
    req: HubRequest = req_reg.request
    op_res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain="nextcloud",
        action=tool_name,
        business_content=w_args,
        natural_id="nat_" + uuid.uuid4().hex[:12],
        first_request_id=req.id,
        now=_T0,
    )
    op: BusinessOperation = op_res.operation
    step_count = 3 if with_readback else 2
    plan = Plan(
        plan_id="plan_" + uuid.uuid4().hex[:16],
        company_id=org.company.id,
        request_id=req.id,
        revision=1,
        input_revision=req.input_revision,
        plan_hash=payload_hash({"plan": req.request_id}),
        canonical_plan={"steps": step_count},
        requester_principal_id=actor.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=actor.principal_id,
        owner_employee_id=org.employee.id,
        deadline_at=_T0 + timedelta(hours=1),
        budget_max_steps=10,
        budget_max_calls=10,
        budget_max_cost_units=None,
        budget_max_runtime_seconds=3600,
        step_count=step_count,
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
        action: str,
        call_role: str,
        cap: DispatchCapability,
        depends: list[str],
        args: dict[str, Any],
        scope: dict[str, Any] = B2_SCOPE,
        op_row: BusinessOperation | None = None,
    ) -> PlanStep:
        row = PlanStep(
            plan_row_id=plan.id,
            company_id=org.company.id,
            request_id=req.id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            step_id=step_id,
            step_order=order,
            action_id=action,
            call_role=call_role,
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            operation_id=op_row.id if op_row else None,
            operation_key=op_row.operation_key if op_row else None,
            operation_fingerprint=op_row.operation_fingerprint if op_row else None,
            depends_on=depends,
            resource_scope=dict(scope),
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
        "step_preview", 0, tool_name, "preview", p_cap, [], p_args, op_row=op
    )
    write_step = _mk_step(
        "step_write",
        1,
        tool_name,
        "primary_write",
        w_cap,
        ["step_preview"] if write_depends_on is None else write_depends_on,
        w_args,
        op_row=op,
    )
    readback_step = (
        _mk_step(
            "step_readback",
            2,
            READBACK_TOOL,
            "verify_readback",
            r_cap,
            ["step_write"] if readback_depends_on is None else readback_depends_on,
            RB_ARGS,
            scope=readback_scope or B2_SCOPE,
        )
        if with_readback
        else None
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
        "readback_step": readback_step,
        "w_cap": w_cap,
        "p_cap": p_cap,
        "r_cap": r_cap,
    }


def _submit_b2_read_task(
    session: Session,
    *,
    actor: Any,
    capability: str,
    tool_name: str,
    arguments: dict[str, Any],
    call_id: str,
    now: datetime = _T0,
) -> Task:
    ev_ref = f"evidence:nextcloud:{call_id}"
    goal = {
        "summary": f"Nextcloud read call {tool_name} ({call_id})",
        "completion_criteria": [
            {
                "criterion_id": B2_CRITERION_ID,
                "type": "verifier_result",
                "verifier": {"verifier_id": B2_VERIFIER_ID, "version": B2_VERIFIER_VERSION},
                "expected": "passed",
                "evidence_ref": ev_ref,
            }
        ],
        "out_of_scope": ["Direct upstream MCP access bypassing AgentMgr", "Write operations"],
    }
    payload = {
        "tool_name": tool_name,
        "arguments": dict(arguments),
        "capability": capability,
        "call_id": call_id,
        "connector_id": NEXTCLOUD_CONNECTOR_ID,
        "upstream_version": "1.4.0",
    }
    task = submit_task(
        session,
        requester=actor,
        idempotency_key=f"idem_nc_{call_id}",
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
        "tool_name": tool_name,
        "capability": capability,
    }
    session.flush()
    return task


def _submit_b2_write_task(
    session: Session,
    *,
    actor: Any,
    approver: Any | None = None,
    capability: str = WRITE_CAP,
    tool_name: str = TOOL_NAME,
    arguments: dict[str, Any],
    attempt: int = 1,
    due_at: datetime | None = None,
    now: datetime = _T0,
) -> tuple[Task, Any]:
    plan = build_write_call_plan(
        capability=capability,
        tool_name=tool_name,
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
        approver=approver,
        summary=plan.goal["summary"],
        priority="normal",
        due_at=due_at,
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
    release_lease: bool = True,
    now: datetime = _T0,
) -> Task:
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id=worker_id, now=now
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
        evidence_ref=f"evidence:nextcloud:start:{call_id}",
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
    if (
        session.scalar(
            select(PlanBudgetLedger.id).where(PlanBudgetLedger.call_id == call_id)
        )
        is None
    ):
        record_plan_budget_call(
            session,
            plan=plan,
            step=step,
            task=task,
            call_id=call_id,
            attempt=task.attempt,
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
    if release_lease:
        worker.release_lease(
            session,
            task_id=task.task_id,
            worker_id=worker_id,
            fencing_token=ft,
            expected_revision=task.state_revision,
            now=now,
        )
    return task


def _confirm_write_task(session: Session, *, actor: Any, task: Task, now: datetime) -> Task:
    conf = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.status == "pending",
        )
    )
    assert conf is not None
    return confirm_task(
        session,
        task_id=task.task_id,
        actor=actor,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=now,
    )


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
        tool_name=TOOL_NAME,
        arguments=B2_ARGS,
        call_id=p_call,
        now=now,
    )
    handoff = attach_read(
        session, actor=w["actor"], handoff=handoff, phase="preview", task=p_task, call_id=p_call, now=now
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
        evidence_ref=f"evidence:nextcloud:{p_call}",
        result_ref="result_" + p_call[len("call_") :],
        criterion_id=B2_CRITERION_ID,
        now=now,
    )
    handoff = finish_preview(
        session, actor=w["actor"], handoff=handoff, task=p_task, plan_state=plan_state, now=now
    )
    return handoff, p_task, p_call


# ---------------------------------------------------------------------------
# 1. Q2 static import guard
# ---------------------------------------------------------------------------


def test_handoffs_module_does_not_import_connectors() -> None:
    src = Path(__file__).resolve().parents[2] / "plans" / "handoffs.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    forbidden = (
        "app.tasks.connectors",
        "app.api.mcp.nextcloud_gateway",
        "app.integrations.nextcloud",
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden), alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden), node.module


# ---------------------------------------------------------------------------
# 2. Full lifecycle (with readback, plan_state=None, and without readback)
# ---------------------------------------------------------------------------


def test_full_online_handoff_lifecycle_with_readback_and_late_settle(session: Session) -> None:
    w = _setup_world(session, with_readback=True)
    actor = w["actor"]
    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        readback_step_id=w["readback_step"].step_id,
        object_version="v1",
        ttl_seconds=120,
        now=_T0,
    )
    assert handoff.handoff_id.startswith("hof_")
    assert handoff.status == "PENDING"
    assert handoff.intent_hash.startswith("sha256:")
    assert handoff.evidence_refs == []

    handoff, _p_task, _p_call = _complete_preview_phase(session, w, handoff, plan_state=PLAN_STATE, now=_T0)
    assert handoff.preview_hash is not None and handoff.preview_hash.startswith("sha256:")
    assert PLAN_STATE not in repr(handoff.__dict__)

    w_args = {**B2_ARGS, "confirm": True, "plan_state": PLAN_STATE}
    w_task, w_plan = _submit_b2_write_task(session, actor=actor, arguments=w_args, now=_T0)
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0 + timedelta(seconds=30))
    assert handoff.status == "BOUND"
    assert handoff.task_id == w_task.task_id
    assert handoff.payload_hash == w_plan.payload_hash
    # Idempotent exact replay.
    assert bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0 + timedelta(seconds=150)).status == "BOUND"

    # After BOUND, original intent TTL (120s) has passed, but preview_expires_at (300s) is still valid.
    t_write = _T0 + timedelta(seconds=180)
    w_task = _confirm_write_task(session, actor=actor, task=w_task, now=t_write)
    w_call = _call_id()
    handoff = lock_handoff(session, actor=actor, handoff_id=handoff.handoff_id, phase="write", now=t_write)
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=w_call,
        tool_name=TOOL_NAME,
        arguments=w_args,
        now=t_write,
    )
    assert handoff.write_call_id == w_call
    returned_args = verify_online_execution(
        session, actor=actor, plan=w["plan"], step=w["write_step"], task=w_task, payload_hash_value=w_task.payload_hash, now=t_write
    )
    assert returned_args == B2_ARGS
    assert "confirm" not in returned_args and "plan_state" not in returned_args

    # Execute without releasing lease first -> settle_call must reject.
    w_task = _execute_and_complete(
        session,
        actor=actor,
        plan=w["plan"],
        step=w["write_step"],
        task=w_task,
        call_id=w_call,
        capability=WRITE_CAP,
        evidence_ref=w_plan.evidence_ref,
        result_ref=w_plan.result_ref,
        criterion_id="crit_nextcloud_write",
        channel="web",
        release_lease=False,
        now=t_write,
    )
    with pytest.raises(TaskError) as exc_lease:
        settle_call(session, actor=actor, handoff=handoff, phase="write", task=w_task, call_id=w_call, now=t_write)
    assert exc_lease.value.reason_code == "task_lease_active"

    # Release lease and settle late (after preview_expires_at too!).
    lease = session.scalar(
        select(TaskLease).where(TaskLease.task_id == w_task.task_id, TaskLease.released_at.is_(None))
    )
    assert lease is not None
    worker.release_lease(
        session,
        task_id=w_task.task_id,
        worker_id=lease.worker_id,
        fencing_token=int(lease.fencing_token),
        expected_revision=w_task.state_revision,
        now=t_write,
    )
    t_late = _T0 + timedelta(minutes=20)
    handoff = lock_handoff(session, actor=actor, handoff_id=handoff.handoff_id, phase="settle", now=t_late)
    handoff = settle_call(session, actor=actor, handoff=handoff, phase="write", task=w_task, call_id=w_call, now=t_late)
    # Readback step is configured, so status stays BOUND until readback settles.
    assert handoff.status == "BOUND"
    assert w_plan.evidence_ref in handoff.evidence_refs

    # Attach, authorize, execute, and settle readback after expiry.
    rb_call = _call_id()
    rb_task = _submit_b2_read_task(
        session,
        actor=actor,
        capability=READBACK_CAP,
        tool_name=READBACK_TOOL,
        arguments=RB_ARGS,
        call_id=rb_call,
        now=t_late,
    )
    handoff = attach_read(
        session, actor=actor, handoff=handoff, phase="readback", task=rb_task, call_id=rb_call, now=t_late
    )
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="readback",
        task=rb_task,
        call_id=rb_call,
        tool_name=READBACK_TOOL,
        arguments=RB_ARGS,
        now=t_late,
    )
    rb_task = _execute_and_complete(
        session,
        actor=actor,
        plan=w["plan"],
        step=w["readback_step"],
        task=rb_task,
        call_id=rb_call,
        capability=READBACK_CAP,
        evidence_ref=f"evidence:nextcloud:{rb_call}",
        result_ref="result_" + rb_call[len("call_") :],
        criterion_id=B2_CRITERION_ID,
        now=t_late,
    )
    handoff = settle_call(session, actor=actor, handoff=handoff, phase="readback", task=rb_task, call_id=rb_call, now=t_late)
    assert handoff.status == "COMPLETED"
    assert handoff.completed_at == t_late
    assert f"evidence:nextcloud:{rb_call}" in handoff.evidence_refs
    # Idempotent settle preserves completed_at and does not duplicate evidence_refs.
    before_refs = list(handoff.evidence_refs)
    handoff = settle_call(
        session, actor=actor, handoff=handoff, phase="readback", task=rb_task, call_id=rb_call, now=t_late + timedelta(seconds=10)
    )
    assert handoff.completed_at == t_late
    assert handoff.evidence_refs == before_refs


def test_none_plan_state_and_no_readback_completes_on_write(session: Session) -> None:
    w = _setup_world(session, with_readback=False)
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
    handoff, _p_task, _p_call = _complete_preview_phase(session, w, handoff, plan_state=None, now=_T0)

    # Forged plan_state when preview returned None must be rejected.
    bad_task, _ = _submit_b2_write_task(
        session, actor=actor, arguments={**B2_ARGS, "confirm": True, "plan_state": "FORGED"}, now=_T0
    )
    with pytest.raises(TaskError) as exc:
        bind_write(session, actor=actor, handoff=handoff, task=bad_task, now=_T0)
    assert exc.value.reason_code == "payload_hash_mismatch"

    w_args = {**B2_ARGS, "confirm": True}
    w_task, w_plan = _submit_b2_write_task(session, actor=actor, arguments=w_args, now=_T0)
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)
    w_task = _confirm_write_task(session, actor=actor, task=w_task, now=_T0)
    w_call = _call_id()
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=w_call,
        tool_name=TOOL_NAME,
        arguments=w_args,
        now=_T0,
    )
    w_task = _execute_and_complete(
        session,
        actor=actor,
        plan=w["plan"],
        step=w["write_step"],
        task=w_task,
        call_id=w_call,
        capability=WRITE_CAP,
        evidence_ref=w_plan.evidence_ref,
        result_ref=w_plan.result_ref,
        criterion_id="crit_nextcloud_write",
        channel="web",
        now=_T0,
    )
    handoff = settle_call(session, actor=actor, handoff=handoff, phase="write", task=w_task, call_id=w_call, now=_T0)
    assert handoff.status == "COMPLETED"
    assert handoff.completed_at == _T0


# ---------------------------------------------------------------------------
# 3. Security, validation, expiry & tx-proof guards
# ---------------------------------------------------------------------------


def test_create_handoff_validation_and_duplicate_guards(session: Session) -> None:
    w = _setup_world(session, with_readback=True)
    actor = w["actor"]
    with pytest.raises(TaskError):
        create_handoff(
            session,
            actor=w["manager"],
            plan_id=w["plan"].plan_id,
            revision=w["plan"].revision,
            step_id=w["write_step"].step_id,
            preview_step_id=w["preview_step"].step_id,
            object_version="v1",
            now=_T0,
        )
    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        readback_step_id=w["readback_step"].step_id,
        object_version="v1",
        now=_T0,
    )
    assert handoff.status == "PENDING"
    with pytest.raises(TaskError) as exc_dup:
        create_handoff(
            session,
            actor=actor,
            plan_id=w["plan"].plan_id,
            revision=w["plan"].revision,
            step_id=w["write_step"].step_id,
            preview_step_id=w["preview_step"].step_id,
            object_version="v1",
            now=_T0,
        )
    assert exc_dup.value.reason_code == "task_idempotency_conflict"

    # Bad step dependency / confirm in template rejected.
    w_bad = _setup_world(session, with_readback=False, write_depends_on=[])
    with pytest.raises(TaskError) as exc_dep:
        create_handoff(
            session,
            actor=w_bad["actor"],
            plan_id=w_bad["plan"].plan_id,
            revision=w_bad["plan"].revision,
            step_id=w_bad["write_step"].step_id,
            preview_step_id=w_bad["preview_step"].step_id,
            object_version="v1",
            now=_T0,
        )
    assert exc_dep.value.reason_code == "task_dependency_blocked"

    w_ctrl = _setup_world(
        session,
        with_readback=False,
        write_args={**B2_ARGS, "confirm": True},
        preview_args={**B2_ARGS, "confirm": True},
    )
    with pytest.raises(TaskError) as exc_ctrl:
        create_handoff(
            session,
            actor=w_ctrl["actor"],
            plan_id=w_ctrl["plan"].plan_id,
            revision=w_ctrl["plan"].revision,
            step_id=w_ctrl["write_step"].step_id,
            preview_step_id=w_ctrl["preview_step"].step_id,
            object_version="v1",
            now=_T0,
        )
    assert exc_ctrl.value.reason_code == "policy_denied"


def test_bind_and_auth_proof_reject_expiry_tampering_and_missing_proof(session: Session) -> None:
    w = _setup_world(session, with_readback=False)
    actor = w["actor"]
    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        object_version="v1",
        ttl_seconds=60,
        now=_T0,
    )
    handoff, _p_task, _p_call = _complete_preview_phase(session, w, handoff, plan_state=PLAN_STATE, now=_T0)

    # Intent expired before binding -> rejected.
    w_args = {**B2_ARGS, "confirm": True, "plan_state": PLAN_STATE}
    w_task, _ = _submit_b2_write_task(session, actor=actor, arguments=w_args, now=_T0)
    with pytest.raises(TaskError) as exc_exp:
        bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0 + timedelta(seconds=61))
    assert exc_exp.value.reason_code == "grant_expired"

    # Bind before intent expires.
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0 + timedelta(seconds=10))
    # Different write task binding rejected.
    other_task, _ = _submit_b2_write_task(
        session, actor=actor, arguments=w_args, attempt=2, now=_T0 + timedelta(seconds=10)
    )
    with pytest.raises(TaskError) as exc_diff:
        bind_write(session, actor=actor, handoff=handoff, task=other_task, now=_T0 + timedelta(seconds=10))
    assert exc_diff.value.reason_code == "task_idempotency_conflict"

    w_task = _confirm_write_task(session, actor=actor, task=w_task, now=_T0 + timedelta(seconds=15))

    # verify_online_execution without authorize_call proof -> rejected.
    with pytest.raises(TaskError) as exc_noproof:
        verify_online_execution(
            session, actor=actor, plan=w["plan"], step=w["write_step"], task=w_task, now=_T0 + timedelta(seconds=15)
        )
    assert exc_noproof.value.reason_code == "task_guard_rejected"

    # Expired preview_expires_at after BOUND -> rejected even with valid task.
    with pytest.raises(TaskError) as exc_prev_exp:
        authorize_call(
            session,
            actor=actor,
            handoff=handoff,
            phase="write",
            task=w_task,
            call_id=_call_id(),
            tool_name=TOOL_NAME,
            arguments=w_args,
            now=_T0 + timedelta(seconds=301),
        )
    assert exc_prev_exp.value.reason_code == "grant_expired"

    # Savepoint rollback invalidates tx proof.
    w_call = _call_id()
    with session.begin_nested() as sp:
        handoff = authorize_call(
            session,
            actor=actor,
            handoff=handoff,
            phase="write",
            task=w_task,
            call_id=w_call,
            tool_name=TOOL_NAME,
            arguments=w_args,
            now=_T0 + timedelta(seconds=20),
        )
        sp.rollback()
    with pytest.raises(TaskError):
        verify_online_execution(
            session, actor=actor, plan=w["plan"], step=w["write_step"], task=w_task, now=_T0 + timedelta(seconds=20)
        )

    # Different call_id after authorize_call registered write_call_id -> rejected on replay.
    w_call_1 = _call_id()
    handoff = authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=w_call_1,
        tool_name=TOOL_NAME,
        arguments=w_args,
        now=_T0 + timedelta(seconds=20),
    )
    with pytest.raises(TaskError) as exc_replay:
        authorize_call(
            session,
            actor=actor,
            handoff=handoff,
            phase="write",
            task=w_task,
            call_id=_call_id(),
            tool_name=TOOL_NAME,
            arguments=w_args,
            now=_T0 + timedelta(seconds=20),
        )
    assert exc_replay.value.reason_code == "replay_detected"


def test_bound_dual_gate_requires_approval_before_write_authorize(session: Session) -> None:
    share_args = {"path": "/synthetic/doc.pdf", "with": "user:synthetic-peer"}
    w = _setup_world(
        session,
        with_readback=False,
        write_cap=SHARE_CAP,
        preview_cap=SHARE_PREVIEW_CAP,
        tool_name=SHARE_TOOL,
        write_args=share_args,
        policy_version="2.0.0",
    )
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
    p_call = _call_id()
    p_task = _submit_b2_read_task(
        session, actor=actor, capability=SHARE_PREVIEW_CAP, tool_name=SHARE_TOOL, arguments=share_args, call_id=p_call, now=_T0
    )
    handoff = attach_read(session, actor=actor, handoff=handoff, phase="preview", task=p_task, call_id=p_call, now=_T0)
    handoff = authorize_call(
        session, actor=actor, handoff=handoff, phase="preview", task=p_task, call_id=p_call, tool_name=SHARE_TOOL, arguments=share_args, now=_T0
    )
    p_task = _execute_and_complete(
        session,
        actor=actor,
        plan=w["plan"],
        step=w["preview_step"],
        task=p_task,
        call_id=p_call,
        capability=SHARE_PREVIEW_CAP,
        evidence_ref=f"evidence:nextcloud:{p_call}",
        result_ref="result_" + p_call[len("call_") :],
        criterion_id=B2_CRITERION_ID,
        now=_T0,
    )
    handoff = finish_preview(session, actor=actor, handoff=handoff, task=p_task, plan_state=PLAN_STATE, now=_T0)

    w_args = {**share_args, "confirm": True, "plan_state": PLAN_STATE}
    w_task, _ = _submit_b2_write_task(
        session, actor=actor, approver=w["manager"], capability=SHARE_CAP, tool_name=SHARE_TOOL, arguments=w_args, now=_T0
    )
    assert w_task.state == "awaiting_approval"
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)
    w_task = record_approval(
        session, task_id=w_task.task_id, actor=w["manager"], decision="approve", now=_T0 + timedelta(seconds=5)
    )
    w_task = _confirm_write_task(session, actor=actor, task=w_task, now=_T0 + timedelta(seconds=10))
    assert w_task.state == "queued"

    # Tamper approval expiry -> authorize_call refuses write.
    orig_ref = dict(w_task.approval_ref or {})
    w_task.approval_ref = {**orig_ref, "revoked_at": _T0.isoformat().replace("+00:00", "Z")}
    session.flush()
    with pytest.raises(TaskError) as exc_app:
        authorize_call(
            session,
            actor=actor,
            handoff=handoff,
            phase="write",
            task=w_task,
            call_id=_call_id(),
            tool_name=SHARE_TOOL,
            arguments=w_args,
            now=_T0 + timedelta(seconds=15),
        )
    assert exc_app.value.reason_code == "approval_missing"


# ---------------------------------------------------------------------------
# 4. Safe close, restart & uncloseable states
# ---------------------------------------------------------------------------


def test_close_handoff_cancels_unexecuted_and_allows_fresh_restart(session: Session) -> None:
    w = _setup_world(session, with_readback=False)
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
    handoff, _p_task, _p_call = _complete_preview_phase(session, w, handoff, plan_state=PLAN_STATE, now=_T0)
    w_args = {**B2_ARGS, "confirm": True, "plan_state": PLAN_STATE}
    w_task, _ = _submit_b2_write_task(session, actor=actor, arguments=w_args, now=_T0)
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)

    closed = close_handoff(session, actor=actor, handoff_id=handoff.handoff_id, expired=False, now=_T0 + timedelta(seconds=5))
    assert closed.status == "CANCELLED"
    assert closed.closed_at == _T0 + timedelta(seconds=5)
    # Idempotent same status, reject opposite status.
    assert close_handoff(session, actor=actor, handoff_id=handoff.handoff_id, expired=False, now=_T0 + timedelta(seconds=6)).status == "CANCELLED"
    with pytest.raises(TaskError):
        close_handoff(session, actor=actor, handoff_id=handoff.handoff_id, expired=True, now=_T0 + timedelta(seconds=6))

    # Old write task is cancelled, bindings closed, op slot released.
    session.refresh(w_task)
    assert w_task.state == "cancelled"
    op = session.get(BusinessOperation, w["op"].id)
    assert op is not None and op.active_writer_task_id is None
    assert op.status == "failed_no_side_effects"

    # Restart with same operation key creates a brand-new handoff_id without reusing old auth.
    restarted = create_handoff(
        session,
        actor=actor,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["write_step"].step_id,
        preview_step_id=w["preview_step"].step_id,
        object_version="v1",
        now=_T0 + timedelta(seconds=10),
    )
    assert restarted.handoff_id != handoff.handoff_id
    assert restarted.status == "PENDING"
    assert restarted.preview_hash is None and restarted.task_id is None


def test_close_handoff_refuses_after_write_call_or_checkout(session: Session) -> None:
    w = _setup_world(session, with_readback=False)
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
    handoff, _p_task, _p_call = _complete_preview_phase(session, w, handoff, plan_state=PLAN_STATE, now=_T0)
    w_args = {**B2_ARGS, "confirm": True, "plan_state": PLAN_STATE}
    w_task, _ = _submit_b2_write_task(session, actor=actor, arguments=w_args, now=_T0)
    handoff = bind_write(session, actor=actor, handoff=handoff, task=w_task, now=_T0)

    # checkout_issued marker blocks closing even before write_call_id is set.
    w_task.result = {**dict(w_task.result or {}), "checkout_issued": True}
    session.flush()
    with pytest.raises(TaskError) as exc_co:
        close_handoff(session, actor=actor, handoff_id=handoff.handoff_id, expired=True, now=_T0)
    assert exc_co.value.reason_code == "task_active_attempt_unreconciled"

    # Once write_call_id is recorded, closing is permanently refused.
    res = dict(w_task.result or {})
    res.pop("checkout_issued", None)
    w_task.result = res
    w_task = _confirm_write_task(session, actor=actor, task=w_task, now=_T0)
    session.flush()
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=w_task,
        call_id=_call_id(),
        tool_name=TOOL_NAME,
        arguments=w_args,
        now=_T0,
    )
    with pytest.raises(TaskError) as exc_wc:
        close_handoff(session, actor=actor, handoff_id=handoff.handoff_id, expired=False, now=_T0)
    assert exc_wc.value.reason_code == "task_active_attempt_unreconciled"
    # Verify non-sensitive row contents never contain raw plan_state.
    row = session.scalar(select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff.handoff_id))
    assert row is not None
    assert row.status == "BOUND"
    assert PLAN_STATE not in str(row.evidence_refs)
    assert row.close_reason is None
