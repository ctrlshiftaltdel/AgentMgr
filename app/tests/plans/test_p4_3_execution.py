"""Tests for P4-3 (#202) OnlineHandoff integration in ``app.plans.execution``.

Covers:
* Minimal semantic compatibility between B2 ``resource_scope`` (omitted empty
  arrays, config-ordered ``data_classifications``) and P4-1 normalized
  ``PlanStep.resource_scope`` (explicit empty lists, sorted arrays), while
  still rejecting any semantic or structural scope deviation;
* Preservation of non-handoff P4-1 envelope verification (rejecting raw B2
  payloads and spoofed ``handoff_id`` / ``online_handoff`` / ``b2_pep`` markers
  when no ``OnlineHandoff`` row binds the task);
* Full ``OnlineHandoff`` recognition across ``preview``, ``write``, and
  ``readback`` steps, delegating to ``verify_online_execution``, keeping raw
  B2 ``task.payload`` and ``task.payload_hash`` intact, verifying business
  operation linkage / active writer / fingerprint / remaining budget, and
  preserving atomic PEP billing into ``plan_budget_ledger``;
* Anti-bypass rejections (missing authorization context, ``actor=None``,
  non-``online`` ``dispatch_mode``, unbound task targeting a handoff step,
  mismatched handoff identity / slot / operation, ambiguous bindings, tampered
  payload / hash / ``confirm`` / ``tool_name`` / ``capability`` / payload
  ``resource_scope``, lost writer slot, and exhausted budget);
* Static Q2 check ensuring ``app/plans/execution.py`` never imports concrete
  connectors, integrations, or API modules.
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import DispatchCapability, DispatchService
from app.governance.models import ExecutionGrant
from app.governance.nextcloud_policy import (
    NEXTCLOUD_CONNECTOR_ID,
    NEXTCLOUD_POLICY_SET_ID,
    publish_initial_policy,
)
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.identity.models import EmployeeChannelBinding
from app.identity.seed import seed_permission_catalog
from app.plans.execution import (
    VerifiedPlanExecution,
    lock_plan_business_operation_context,
    lock_plan_execution,
    plan_task_payload,
    verify_plan_execution,
)
from app.plans.handoffs import (
    attach_read,
    authorize_call,
    bind_write,
    create_handoff,
    finish_preview,
    lock_handoff,
)
from app.plans.models import (
    BusinessOperation,
    OnlineHandoff,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import (
    claim_operation_writer,
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.connectors.nextcloud import (
    B2_BOUNDARY,
    B2_EXECUTION_MODE,
    B2ConnectorConfig,
    build_write_call_plan,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import (
    complete_task,
    confirm_task,
    mark_running,
    record_attempt_result,
    submit_task,
)
from app.tasks.verification import EvidenceRecord
from app.tasks.worker import claim_specific_task, release_lease
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import (
    Org,
    alembic_config,
    make_org,
)

_TRUNCATE = (
    "TRUNCATE TABLE "
    "online_handoffs, plan_budget_ledger, plan_step_tasks, plan_steps, plans, "
    "clarification_questions, business_operation_tasks, business_operations, "
    "requests, hub_tokens, dispatch_capability_companies, dispatch_capabilities, "
    "dispatch_service_companies, dispatch_services, "
    "task_confirmations, task_leases, task_dependencies, task_attempts, "
    "task_events, tasks, outbox_events, notifications, approval_steps, "
    "workflow_instances, execution_grants, governance_decisions, "
    "governance_delegations, governance_policy_versions, "
    "service_identity_roles, service_identities, employee_channel_bindings, "
    "employee_roles, employees, departments, companies "
    "RESTART IDENTITY CASCADE"
)

_B2_SCOPE: dict[str, Any] = {
    "scope_type": "connector",
    "connector_ids": [NEXTCLOUD_CONNECTOR_ID],
    "data_classifications": ["public", "internal", "confidential"],
}
_P41_NORMALIZED_B2_SCOPE: dict[str, Any] = {
    "scope_type": "connector",
    "resource_ids": [],
    "connector_ids": [NEXTCLOUD_CONNECTOR_ID],
    "exclude_resource_ids": [],
    "data_classifications": ["confidential", "internal", "public"],
}
_CAP_PREVIEW = "nextcloud.files.create.preview@1.4.0"
_CAP_WRITE = "nextcloud.files.create@1.4.0"
_CAP_READBACK = "nextcloud.files.read@1.4.0"
_WRITE_TOOL = "files_mkdir"
_READBACK_TOOL = "files_read"
_WRITE_BUSINESS_ARGS: dict[str, Any] = {"path": "/Team/Reports/p43-dir"}
_READBACK_BUSINESS_ARGS: dict[str, Any] = {"path": "/Team/Reports/p43-dir"}
_PLAN_STATE = "synthetic-plan-state-p43-0001"
_EXECUTION_PY = Path(__file__).resolve().parents[2] / "plans" / "execution.py"


def _reset_db(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(text(_TRUNCATE))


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
    _reset_db(engine)
    with Session(engine) as sess:
        seed_permission_catalog(sess)
        sess.commit()
        try:
            yield sess
        finally:
            sess.rollback()
            _reset_db(engine)


def _setup_nc_world(
    session: Session,
    *,
    now: datetime,
    budget_max_calls: int = 10,
    budget_max_cost_units: Decimal = Decimal("50.000000"),
    with_readback: bool = True,
    with_extra_read_step: bool = False,
) -> dict[str, Any]:
    org: Org = make_org(session)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    publish_initial_policy(session, admin, version="1.0.0")
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities={
            _CAP_PREVIEW: "low",
            _CAP_WRITE: "medium",
            _CAP_READBACK: "low",
        },
        service_key_prefix="nextcloud_p43",
    )
    svc = session.get(DispatchService, caps[_CAP_WRITE].service_id)
    assert svc is not None
    binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="nextcloud",
        external_user_id="synthetic-p43-user",
        verified_at=now,
        status="active",
    )
    session.add(binding)
    session.flush()

    req = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        requester_employee_id=org.employee.id,
        source="hub_api",
        idempotency_key=f"idem-p43-{uuid.uuid4().hex[:12]}",
        normalized_input={"action": "files_mkdir", "path": _WRITE_BUSINESS_ARGS["path"]},
        now=now,
    ).request

    op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain="nextcloud.files",
        action="files_mkdir",
        business_content=_WRITE_BUSINESS_ARGS,
        natural_id=f"p43-{uuid.uuid4().hex[:8]}",
        first_request_id=req.id,
        now=now,
    ).operation

    step_count = 2 + (1 if with_readback else 0) + (1 if with_extra_read_step else 0)
    plan = Plan(
        plan_id=f"plan_{uuid.uuid4().hex[:16]}",
        company_id=org.company.id,
        request_id=req.id,
        revision=1,
        input_revision=req.input_revision,
        plan_hash=payload_hash({"plan": "p43", "rev": 1, "op": op.operation_id}),
        canonical_plan={"steps": step_count, "revision": 1},
        requester_principal_id=requester.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=requester.principal_id,
        owner_employee_id=org.employee.id,
        budget_max_steps=step_count,
        budget_max_calls=budget_max_calls,
        budget_max_cost_units=budget_max_cost_units,
        budget_max_runtime_seconds=3600,
        step_count=step_count,
        revision_state="active",
        status="running",
        activated_at=now - timedelta(seconds=5),
    )
    session.add(plan)
    session.flush()

    def _add_step(
        *,
        step_id: str,
        step_order: int,
        action_id: str,
        call_role: str,
        cap: DispatchCapability,
        depends_on: list[str],
        argument_template: dict[str, Any],
        step_op: BusinessOperation | None,
        cost: Decimal = Decimal("1.000000"),
    ) -> PlanStep:
        step = PlanStep(
            plan_row_id=plan.id,
            company_id=plan.company_id,
            request_id=plan.request_id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            step_id=step_id,
            step_order=step_order,
            action_id=action_id,
            call_role=call_role,
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            operation_id=step_op.id if step_op is not None else None,
            operation_key=step_op.operation_key if step_op is not None else None,
            operation_fingerprint=(
                step_op.operation_fingerprint if step_op is not None else None
            ),
            depends_on=depends_on,
            resource_scope=dict(_P41_NORMALIZED_B2_SCOPE),
            argument_template=dict(argument_template),
            completion_condition={"criterion": "verifier_result"},
            estimated_calls=1,
            estimated_cost_units=cost,
            timeout_seconds=120,
        )
        session.add(step)
        session.flush()
        return step

    preview_step = _add_step(
        step_id="step_preview",
        step_order=0,
        action_id=_WRITE_TOOL,
        call_role="preview",
        cap=caps[_CAP_PREVIEW],
        depends_on=[],
        argument_template=_WRITE_BUSINESS_ARGS,
        step_op=op,
        cost=Decimal("1.000000"),
    )
    write_step = _add_step(
        step_id="step_write",
        step_order=1,
        action_id=_WRITE_TOOL,
        call_role="primary_write",
        cap=caps[_CAP_WRITE],
        depends_on=["step_preview"],
        argument_template=_WRITE_BUSINESS_ARGS,
        step_op=op,
        cost=Decimal("2.000000"),
    )
    readback_step: PlanStep | None = None
    if with_readback:
        readback_step = _add_step(
            step_id="step_readback",
            step_order=2,
            action_id=_READBACK_TOOL,
            call_role="verify_readback",
            cap=caps[_CAP_READBACK],
            depends_on=["step_write"],
            argument_template=_READBACK_BUSINESS_ARGS,
            step_op=None,
            cost=Decimal("1.000000"),
        )
    extra_step: PlanStep | None = None
    if with_extra_read_step:
        extra_step = _add_step(
            step_id="step_extra",
            step_order=3 if with_readback else 2,
            action_id=_READBACK_TOOL,
            call_role="verify_readback",
            cap=caps[_CAP_READBACK],
            depends_on=[],
            argument_template=_READBACK_BUSINESS_ARGS,
            step_op=None,
            cost=Decimal("1.000000"),
        )

    return {
        "org": org,
        "admin": admin,
        "requester": requester,
        "svc": svc,
        "caps": caps,
        "req": req,
        "op": op,
        "plan": plan,
        "preview_step": preview_step,
        "write_step": write_step,
        "readback_step": readback_step,
        "extra_step": extra_step,
    }


def _submit_b2_read_task(
    session: Session,
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: dict[str, Any],
    call_id: str,
    now: datetime,
    criterion_id: str = "crit_nextcloud_read",
) -> Task:
    evidence_ref = f"evidence:nextcloud:{call_id}"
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
        goal={
            "summary": f"Nextcloud read call {tool_name} ({call_id})",
            "completion_criteria": [
                {
                    "criterion_id": criterion_id,
                    "type": "verifier_result",
                    "verifier": {"verifier_id": "ver_nextcloud_b2", "version": "1.0.0"},
                    "expected": "passed",
                    "evidence_ref": evidence_ref,
                }
            ],
            "out_of_scope": [
                "Direct upstream MCP access bypassing AgentMgr",
                "Write operations",
            ],
        },
        owner=actor,
        executor=actor,
        assignee=actor,
        approver=None,
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=dict(_B2_SCOPE),
        requested_capabilities=(capability,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=payload,
        max_attempts=1,
        retry_budget=0,
        retry_safe=True,
        max_calls=1,
        max_runtime_seconds=60,
        client_task_ref=call_id,
        correlation_id=f"corr_{uuid.uuid4().hex[:24]}",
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
    actor: GovernancePrincipal,
    arguments: dict[str, Any],
    now: datetime,
    confirm_web: bool = True,
) -> tuple[Task, Any]:
    plan_obj = build_write_call_plan(
        capability=_CAP_WRITE,
        tool_name=_WRITE_TOOL,
        arguments=arguments,
        config=B2ConnectorConfig(),
    )
    task = submit_task(
        session,
        requester=actor,
        idempotency_key=plan_obj.idempotency_key,
        goal=plan_obj.goal,
        owner=actor,
        executor=actor,
        assignee=actor,
        approver=None,
        summary=plan_obj.goal["summary"],
        sla={"confirmation_channel": "web"},
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=plan_obj.resource_scope,
        requested_capabilities=(_CAP_WRITE,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=plan_obj.execution_payload,
        max_attempts=1,
        retry_budget=0,
        retry_safe=False,
        max_calls=1,
        max_runtime_seconds=300,
        client_task_ref=plan_obj.client_task_ref,
        correlation_id=plan_obj.correlation_id,
        now=now,
    )
    task.result = {
        **dict(task.result or {}),
        "governed_bypass_possible": True,
        "boundary": B2_BOUNDARY,
        "tool_name": plan_obj.tool_name,
        "capability": plan_obj.capability,
        "evidence_ref": plan_obj.evidence_ref,
        "result_ref": plan_obj.result_ref,
    }
    session.flush()
    if confirm_web:
        conf = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id.desc())
        )
        assert conf is not None
        task = confirm_task(
            session,
            task_id=task.task_id,
            actor=actor,
            confirmation_id=conf.confirmation_id,
            channel="web",
            now=now,
        )
    return task, plan_obj


def _bind_step_and_op(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
    op: BusinessOperation | None,
    now: datetime,
) -> PlanStepTask:
    binding = PlanStepTask(
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task.task_id,
        call_role=step.call_role,
        binding_status="active",
        bound_at=now,
    )
    session.add(binding)
    session.flush()
    if op is not None:
        claim_operation_writer(
            session,
            company_id=plan.company_id,
            operation_id=op.id,
            task_id=task.task_id,
            call_role=step.call_role,
            request_id=plan.request_id,
            now=now,
        )
    return binding


def _complete_read_task(
    session: Session,
    *,
    actor: GovernancePrincipal,
    task: Task,
    call_id: str,
    worker_id: str,
    fencing_token: int,
    now: datetime,
) -> Task:
    ev_ref = f"evidence:nextcloud:{call_id}"
    res_ref = f"result_{call_id[len('call_'):]}"
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=f"evidence:nextcloud:start:{call_id}",
        boundary=B2_BOUNDARY,
        now=now,
    )
    task = record_attempt_result(
        session,
        task_id=task.task_id,
        actor=actor,
        outcome="completed",
        worker_id=worker_id,
        fencing_token=fencing_token,
        result_ref=res_ref,
        evidence_refs=(ev_ref,),
        boundary=B2_BOUNDARY,
        now=now,
    )
    task = complete_task(
        session,
        task_id=task.task_id,
        actor=actor,
        result_ref=res_ref,
        evidence_refs=(ev_ref,),
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence=(
            EvidenceRecord(
                criterion_id="crit_nextcloud_read",
                verifier_id="ver_nextcloud_b2",
                verifier_version="1.0.0",
                evidence_ref=ev_ref,
                observed="passed",
                source="connector",
            ),
        ),
        now=now,
    )
    release_lease(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )
    return task


def _prepare_complete_preview_and_bind_write(
    session: Session,
    w: dict[str, Any],
    *,
    now: datetime,
    with_readback: bool = True,
    confirm_web: bool = True,
) -> dict[str, Any]:
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    preview_step: PlanStep = w["preview_step"]
    write_step: PlanStep = w["write_step"]
    readback_step: PlanStep | None = w["readback_step"]
    op: BusinessOperation = w["op"]

    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=write_step.step_id,
        preview_step_id=preview_step.step_id,
        object_version="v1",
        readback_step_id=readback_step.step_id if (with_readback and readback_step) else None,
        now=now,
    )
    preview_call_id = f"call_p43prev_{uuid.uuid4().hex[:12]}"
    preview_task = _submit_b2_read_task(
        session,
        actor=actor,
        capability=_CAP_PREVIEW,
        tool_name=_WRITE_TOOL,
        arguments=_WRITE_BUSINESS_ARGS,
        call_id=preview_call_id,
        now=now,
    )
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="preview", now=now
    )
    attach_read(
        session,
        actor=actor,
        handoff=handoff,
        phase="preview",
        task=preview_task,
        call_id=preview_call_id,
        now=now,
    )
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="preview",
        task=preview_task,
        call_id=preview_call_id,
        tool_name=_WRITE_TOOL,
        arguments=_WRITE_BUSINESS_ARGS,
        now=now,
    )
    p_lock = lock_plan_execution(session, task_id=preview_task.task_id, now=now)
    assert p_lock is not None
    p_op_lock = lock_plan_business_operation_context(session, plan_lock=p_lock)
    p_claim = claim_specific_task(
        session,
        task_id=preview_task.task_id,
        worker_id="b2pep-preview",
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    preview_task = _start_attempt_impl(
        session,
        task_id=preview_task.task_id,
        actor=actor,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        boundary=B2_BOUNDARY,
        now=now,
        _plan_lock=p_lock,
        _plan_op_lock=p_op_lock,
    )
    _recheck_execution_impl(
        session,
        task_id=preview_task.task_id,
        actor=actor,
        capability=_CAP_PREVIEW,
        call_id=preview_call_id,
        payload_hash_value=preview_task.payload_hash,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        now=now,
        _plan_lock=p_lock,
        _plan_op_lock=p_op_lock,
    )
    preview_task = _complete_read_task(
        session,
        actor=actor,
        task=preview_task,
        call_id=preview_call_id,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        now=now,
    )
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="bind", now=now
    )
    finish_preview(
        session,
        actor=actor,
        handoff=handoff,
        task=preview_task,
        plan_state=_PLAN_STATE,
        now=now,
    )
    write_args = {**_WRITE_BUSINESS_ARGS, "confirm": True, "plan_state": _PLAN_STATE}
    write_task, write_plan = _submit_b2_write_task(
        session,
        actor=actor,
        arguments=write_args,
        now=now,
        confirm_web=confirm_web,
    )
    handoff = bind_write(
        session, actor=actor, handoff=handoff, task=write_task, now=now
    )
    assert handoff.status == "BOUND"
    assert handoff.payload_hash == write_task.payload_hash
    session.flush()
    return {
        "handoff": handoff,
        "preview_task": preview_task,
        "preview_call_id": preview_call_id,
        "write_task": write_task,
        "write_plan": write_plan,
        "write_args": write_args,
        "op": op,
        "write_step": write_step,
        "readback_step": readback_step,
    }


# ---------------------------------------------------------------------------
# 1. Static Q2 dependency check
# ---------------------------------------------------------------------------


def test_q2_execution_module_never_imports_connectors_or_api() -> None:
    tree = ast.parse(_EXECUTION_PY.read_text(encoding="utf-8"))
    forbidden_prefixes = (
        "app.tasks.connectors",
        "app.integrations",
        "app.api",
    )
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(forbidden_prefixes):
                    violations.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith(forbidden_prefixes):
                violations.append(node.module)
    assert violations == []


# ---------------------------------------------------------------------------
# 2. B2 <-> P4-1 resource_scope compatibility & non-handoff anti-bypass
# ---------------------------------------------------------------------------


def test_b2_resource_scope_matches_p41_normalized_scope_and_rejects_drift(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 0, 0, tzinfo=UTC)
    w = _setup_nc_world(session, now=now)
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    preview_step: PlanStep = w["preview_step"]
    op: BusinessOperation = w["op"]

    # Non-handoff plan task carrying B2-shaped resource_scope passes semantic check.
    envelope = plan_task_payload(plan, preview_step)
    task = submit_task(
        session,
        requester=actor,
        idempotency_key=f"idem_scope_{uuid.uuid4().hex[:12]}",
        goal={
            "summary": "Scope compat check",
            "completion_criteria": [
                {
                    "criterion_id": "crit_scope",
                    "type": "verifier_result",
                    "verifier": {"verifier_id": "ver_scope", "version": "1.0.0"},
                    "expected": "passed",
                    "evidence_ref": "evidence:scope:ok",
                }
            ],
        },
        owner=actor,
        executor=actor,
        assignee=actor,
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=dict(_B2_SCOPE),
        requested_capabilities=(_CAP_PREVIEW,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=envelope,
        max_calls=1,
        max_runtime_seconds=60,
        now=now,
    )
    _bind_step_and_op(session, plan=plan, step=preview_step, task=task, op=op, now=now)
    session.commit()

    p_lock = lock_plan_execution(session, task_id=task.task_id, now=now)
    assert p_lock is not None
    op_lock = lock_plan_business_operation_context(session, plan_lock=p_lock)
    verified = verify_plan_execution(
        session,
        plan_lock=p_lock,
        task=task,
        actor=actor,
        business_operation=op_lock.operation,
        business_operation_link=op_lock.link,
        resource_scope=dict(_B2_SCOPE),
        now=now,
    )
    assert isinstance(verified, VerifiedPlanExecution)
    assert verified.payload_hash == payload_hash(envelope)
    # submit_task persists validate_resource_scope()'s 5-key shape while
    # preserving the input order of data_classifications.
    assert task.resource_scope == {
        **_B2_SCOPE,
        "resource_ids": [],
        "exclude_resource_ids": [],
    }

    # Semantic/structural deviations MUST still fail closed with resource_scope_denied.
    bad_scopes = [
        {**_B2_SCOPE, "data_classifications": ["public", "internal"]},
        {**_B2_SCOPE, "data_classifications": ["public", "internal", "confidential", "restricted"]},
        {**_B2_SCOPE, "data_classifications": ["public", "public", "internal", "confidential"]},
        {**_B2_SCOPE, "connector_ids": ["conn_other_mcp"]},
        {**_B2_SCOPE, "resource_ids": ["res_extra_1"]},
        {**_B2_SCOPE, "extra_key": True},
        {"scope_type": "none"},
        "not-a-mapping",
    ]
    for bad_scope in bad_scopes:
        with pytest.raises(TaskError) as exc:
            verify_plan_execution(
                session,
                plan_lock=p_lock,
                task=task,
                actor=actor,
                business_operation=op_lock.operation,
                business_operation_link=op_lock.link,
                resource_scope=bad_scope,  # type: ignore[arg-type]
                now=now,
            )
        assert exc.value.reason_code == "resource_scope_denied"


def test_non_handoff_rejects_raw_b2_payload_and_spoofed_handoff_markers(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 5, 0, tzinfo=UTC)
    w = _setup_nc_world(session, now=now)
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    preview_step: PlanStep = w["preview_step"]
    op: BusinessOperation = w["op"]

    # 1. Raw B2 payload without an OnlineHandoff row must fail payload_hash_mismatch.
    raw_b2_task = _submit_b2_read_task(
        session,
        actor=actor,
        capability=_CAP_PREVIEW,
        tool_name=_WRITE_TOOL,
        arguments=_WRITE_BUSINESS_ARGS,
        call_id=f"call_noh_{uuid.uuid4().hex[:12]}",
        now=now,
    )
    base_result = {
        k: v for k, v in dict(raw_b2_task.result or {}).items() if k != "boundary"
    }
    raw_b2_task.result = dict(base_result)  # Strip only boundary marker; keep tool_contract/risk.
    session.flush()
    _bind_step_and_op(
        session, plan=plan, step=preview_step, task=raw_b2_task, op=op, now=now
    )
    session.commit()

    p_lock = lock_plan_execution(session, task_id=raw_b2_task.task_id, now=now)
    assert p_lock is not None
    op_lock = lock_plan_business_operation_context(session, plan_lock=p_lock)
    with pytest.raises(TaskError) as exc_payload:
        verify_plan_execution(
            session,
            plan_lock=p_lock,
            task=raw_b2_task,
            actor=actor,
            business_operation=op_lock.operation,
            business_operation_link=op_lock.link,
            now=now,
        )
    assert exc_payload.value.reason_code == "payload_hash_mismatch"

    # 2. Spoofed handoff_id / online_handoff / boundary="b2_pep" without DB row -> denied.
    for spoof_key, spoof_val in (
        ("handoff_id", "hof_" + uuid.uuid4().hex),
        ("online_handoff", True),
        ("boundary", "b2_pep"),
    ):
        raw_b2_task.result = {**base_result, spoof_key: spoof_val}
        session.flush()
        with pytest.raises(TaskError) as exc_spoof:
            verify_plan_execution(
                session,
                plan_lock=p_lock,
                task=raw_b2_task,
                actor=actor,
                business_operation=op_lock.operation,
                business_operation_link=op_lock.link,
                now=now,
            )
        assert exc_spoof.value.reason_code == "grant_scope_mismatch"


# ---------------------------------------------------------------------------
# 3. End-to-end OnlineHandoff execution verification & PEP billing
# ---------------------------------------------------------------------------


def test_online_handoff_write_and_readback_verify_raw_b2_and_bill_ledger(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 10, 0, tzinfo=UTC)
    w = _setup_nc_world(session, now=now, with_readback=True)
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    ctx = _prepare_complete_preview_and_bind_write(session, w, now=now, with_readback=True)
    handoff: OnlineHandoff = ctx["handoff"]
    write_task: Task = ctx["write_task"]
    write_args: dict[str, Any] = ctx["write_args"]
    write_step: PlanStep = ctx["write_step"]
    readback_step: PlanStep = ctx["readback_step"]
    op: BusinessOperation = ctx["op"]
    original_write_payload = dict(write_task.payload)
    original_write_hash = write_task.payload_hash
    session.commit()

    # Direct verify_plan_execution WITHOUT authorize_call context must fail closed.
    w_lock = lock_plan_execution(session, task_id=write_task.task_id, now=now)
    assert w_lock is not None
    w_op_lock = lock_plan_business_operation_context(session, plan_lock=w_lock)
    with pytest.raises(TaskError):
        verify_plan_execution(
            session,
            plan_lock=w_lock,
            task=write_task,
            actor=actor,
            business_operation=w_op_lock.operation,
            business_operation_link=w_op_lock.link,
            payload_hash_value=original_write_hash,
            now=now,
        )

    # actor=None on a bound OnlineHandoff must fail closed.
    with pytest.raises(TaskError) as exc_no_actor:
        verify_plan_execution(
            session,
            plan_lock=w_lock,
            task=write_task,
            actor=None,
            business_operation=w_op_lock.operation,
            business_operation_link=w_op_lock.link,
            now=now,
        )
    assert exc_no_actor.value.reason_code == "task_unauthorized_actor"
    session.rollback()

    # Authorized write execution preserves raw B2 payload/hash and bills ledger.
    write_call_id = f"call_p43w_{uuid.uuid4().hex[:12]}"
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="write", now=now
    )
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=write_task,
        call_id=write_call_id,
        tool_name=_WRITE_TOOL,
        arguments=write_args,
        now=now,
    )
    w_lock = lock_plan_execution(session, task_id=write_task.task_id, now=now)
    assert w_lock is not None
    w_op_lock = lock_plan_business_operation_context(session, plan_lock=w_lock)
    verified = verify_plan_execution(
        session,
        plan_lock=w_lock,
        task=write_task,
        actor=actor,
        business_operation=w_op_lock.operation,
        business_operation_link=w_op_lock.link,
        payload_hash_value=original_write_hash,
        now=now,
    )
    assert verified.business_content == _WRITE_BUSINESS_ARGS
    assert verified.payload_hash == original_write_hash
    assert write_task.payload == original_write_payload

    w_claim = claim_specific_task(
        session,
        task_id=write_task.task_id,
        worker_id="b2pep-write",
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    write_task = _start_attempt_impl(
        session,
        task_id=write_task.task_id,
        actor=actor,
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        boundary=B2_BOUNDARY,
        now=now,
        _plan_lock=w_lock,
        _plan_op_lock=w_op_lock,
    )
    _recheck_execution_impl(
        session,
        task_id=write_task.task_id,
        actor=actor,
        capability=_CAP_WRITE,
        call_id=write_call_id,
        payload_hash_value=original_write_hash,
        channel="web",
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        now=now,
        _plan_lock=w_lock,
        _plan_op_lock=w_op_lock,
    )
    write_ev = ctx["write_plan"].evidence_ref
    write_res = ctx["write_plan"].result_ref
    write_task = mark_running(
        session,
        task_id=write_task.task_id,
        actor=actor,
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        evidence_ref=f"evidence:nextcloud:start:{write_call_id}",
        boundary=B2_BOUNDARY,
        now=now,
    )
    write_task = record_attempt_result(
        session,
        task_id=write_task.task_id,
        actor=actor,
        outcome="completed",
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        result_ref=write_res,
        evidence_refs=(write_ev,),
        boundary=B2_BOUNDARY,
        now=now,
    )
    write_task = complete_task(
        session,
        task_id=write_task.task_id,
        actor=actor,
        result_ref=write_res,
        evidence_refs=(write_ev,),
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        evidence=(
            EvidenceRecord(
                criterion_id="crit_nextcloud_write",
                verifier_id="ver_nextcloud_b2",
                verifier_version="1.0.0",
                evidence_ref=write_ev,
                observed="passed",
                source="connector",
            ),
        ),
        now=now,
    )
    release_lease(
        session,
        task_id=write_task.task_id,
        worker_id=w_claim.lease.worker_id,
        fencing_token=w_claim.lease.fencing_token,
        now=now,
    )
    session.commit()

    # Independent readback step (operation_id=None) verifies & bills ledger.
    rb_call_id = f"call_p43rb_{uuid.uuid4().hex[:12]}"
    rb_task = _submit_b2_read_task(
        session,
        actor=actor,
        capability=_CAP_READBACK,
        tool_name=_READBACK_TOOL,
        arguments=_READBACK_BUSINESS_ARGS,
        call_id=rb_call_id,
        now=now,
    )
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="readback", now=now
    )
    attach_read(
        session,
        actor=actor,
        handoff=handoff,
        phase="readback",
        task=rb_task,
        call_id=rb_call_id,
        now=now,
    )
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="readback",
        task=rb_task,
        call_id=rb_call_id,
        tool_name=_READBACK_TOOL,
        arguments=_READBACK_BUSINESS_ARGS,
        now=now,
    )
    rb_lock = lock_plan_execution(session, task_id=rb_task.task_id, now=now)
    assert rb_lock is not None
    rb_op_lock = lock_plan_business_operation_context(session, plan_lock=rb_lock)
    rb_claim = claim_specific_task(
        session,
        task_id=rb_task.task_id,
        worker_id="b2pep-readback",
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    rb_task = _start_attempt_impl(
        session,
        task_id=rb_task.task_id,
        actor=actor,
        worker_id=rb_claim.lease.worker_id,
        fencing_token=rb_claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        boundary=B2_BOUNDARY,
        now=now,
        _plan_lock=rb_lock,
        _plan_op_lock=rb_op_lock,
    )
    _recheck_execution_impl(
        session,
        task_id=rb_task.task_id,
        actor=actor,
        capability=_CAP_READBACK,
        call_id=rb_call_id,
        payload_hash_value=rb_task.payload_hash,
        worker_id=rb_claim.lease.worker_id,
        fencing_token=rb_claim.lease.fencing_token,
        now=now,
        _plan_lock=rb_lock,
        _plan_op_lock=rb_op_lock,
    )
    session.commit()

    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger)
            .where(PlanBudgetLedger.request_id == plan.request_id)
            .order_by(PlanBudgetLedger.id.asc())
        ).all()
    )
    assert [(r.step_id, r.call_role, r.cost_units) for r in ledger_rows] == [
        ("step_preview", "preview", Decimal("1.000000")),
        (write_step.step_id, "primary_write", Decimal("2.000000")),
        (readback_step.step_id, "verify_readback", Decimal("1.000000")),
    ]
    refreshed_op = session.get(BusinessOperation, op.id, populate_existing=True)
    assert refreshed_op is not None
    assert refreshed_op.status == "in_flight"
    assert refreshed_op.active_writer_task_id == write_task.task_id


# ---------------------------------------------------------------------------
# 4. Anti-bypass, tamper, writer loss, and budget exhaustion guards
# ---------------------------------------------------------------------------


def test_online_handoff_rejects_unbound_task_dispatch_mode_tamper_and_writer_loss(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 20, 0, tzinfo=UTC)
    w = _setup_nc_world(session, now=now, with_readback=False)
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    write_step: PlanStep = w["write_step"]
    op: BusinessOperation = w["op"]
    ctx = _prepare_complete_preview_and_bind_write(session, w, now=now, with_readback=False)
    handoff: OnlineHandoff = ctx["handoff"]
    write_task: Task = ctx["write_task"]
    write_args: dict[str, Any] = ctx["write_args"]
    original_payload = dict(write_task.payload)
    original_hash = write_task.payload_hash
    session.commit()

    def _auth_and_lock() -> tuple[Any, Any]:
        locked_h = lock_handoff(
            session, actor=actor, handoff_id=handoff.handoff_id, phase="write", now=now
        )
        authorize_call(
            session,
            actor=actor,
            handoff=locked_h,
            phase="write",
            task=write_task,
            call_id=f"call_p43neg_{uuid.uuid4().hex[:12]}",
            tool_name=_WRITE_TOOL,
            arguments=write_args,
            now=now,
        )
        pl = lock_plan_execution(session, task_id=write_task.task_id, now=now)
        assert pl is not None
        ol = lock_plan_business_operation_context(session, plan_lock=pl)
        return pl, ol

    # 1. Flipping dispatch_mode away from 'online' is rejected.
    pl, ol = _auth_and_lock()
    write_task.dispatch_mode = "background"
    session.flush()
    with pytest.raises(TaskError) as exc_mode:
        verify_plan_execution(
            session,
            plan_lock=pl,
            task=write_task,
            actor=actor,
            business_operation=ol.operation,
            business_operation_link=ol.link,
            now=now,
        )
    assert exc_mode.value.reason_code == "execution_mode_mismatch"
    write_task.dispatch_mode = "online"
    session.flush()

    # 2a. Tampered raw payload with recomputed hash triggers the tx-scoped
    # authorization proof binding check first (_validate_auth_grant) before
    # payload verification inside verify_online_execution.
    tampered = {**original_payload, "arguments": {**write_args, "path": "/evil"}}
    write_task.payload = tampered
    write_task.payload_hash = payload_hash(tampered)
    session.flush()
    with pytest.raises(TaskError) as exc_hash:
        verify_plan_execution(
            session,
            plan_lock=pl,
            task=write_task,
            actor=actor,
            business_operation=ol.operation,
            business_operation_link=ol.link,
            now=now,
        )
    assert exc_hash.value.reason_code == "grant_scope_mismatch"
    assert exc_hash.value.context.get("reason") == "handoff_auth_binding_mismatch"

    # 2b. Tampered raw payload with original hash bypasses _validate_auth_grant
    # and is rejected by _verify_b2_write_task with payload_hash_mismatch.
    write_task.payload_hash = original_hash
    session.flush()
    with pytest.raises(TaskError) as exc_raw_tamper:
        verify_plan_execution(
            session,
            plan_lock=pl,
            task=write_task,
            actor=actor,
            business_operation=ol.operation,
            business_operation_link=ol.link,
            now=now,
        )
    assert exc_raw_tamper.value.reason_code == "payload_hash_mismatch"
    write_task.payload = original_payload
    write_task.payload_hash = original_hash
    session.flush()

    # 3. Tampered payload resource_scope fails closed with resource_scope_denied.
    bad_scope_payload = {
        **original_payload,
        "resource_scope": {**_B2_SCOPE, "connector_ids": ["conn_other_mcp"]},
    }
    write_task.payload = bad_scope_payload
    write_task.payload_hash = payload_hash(bad_scope_payload)
    session.flush()
    with pytest.raises(TaskError):
        verify_plan_execution(
            session,
            plan_lock=pl,
            task=write_task,
            actor=actor,
            business_operation=ol.operation,
            business_operation_link=ol.link,
            now=now,
        )
    write_task.payload = original_payload
    write_task.payload_hash = original_hash
    session.flush()

    # 4. Lost business operation writer slot fails closed with grant_scope_mismatch.
    op.active_writer_task_id = None
    op.status = "open"
    session.flush()
    with pytest.raises(TaskError) as exc_writer:
        verify_plan_execution(
            session,
            plan_lock=pl,
            task=write_task,
            actor=actor,
            business_operation=op,
            business_operation_link=ol.link,
            now=now,
        )
    assert exc_writer.value.reason_code == "grant_scope_mismatch"
    op.active_writer_task_id = write_task.task_id
    op.status = "in_flight"
    session.flush()

    # 5. Unbound task attempting to execute a handoff-owned step is rejected.
    binding = session.scalar(
        select(PlanStepTask).where(PlanStepTask.task_id == write_task.task_id)
    )
    assert binding is not None
    binding.binding_status = "superseded"
    binding.deactivation_reason = "test_unbound"
    binding.deactivated_at = now
    session.flush()

    imposter_task, _ = _submit_b2_write_task(
        session,
        actor=actor,
        arguments={**_WRITE_BUSINESS_ARGS, "confirm": True, "plan_state": _PLAN_STATE + "-x"},
        now=now,
        confirm_web=True,
    )
    _bind_step_and_op(
        session, plan=plan, step=write_step, task=imposter_task, op=None, now=now
    )
    imp_lock = lock_plan_execution(session, task_id=imposter_task.task_id, now=now)
    assert imp_lock is not None
    imp_op_lock = lock_plan_business_operation_context(session, plan_lock=imp_lock)
    with pytest.raises(TaskError) as exc_imp:
        verify_plan_execution(
            session,
            plan_lock=imp_lock,
            task=imposter_task,
            actor=actor,
            business_operation=imp_op_lock.operation,
            business_operation_link=imp_op_lock.link,
            now=now,
        )
    assert exc_imp.value.reason_code == "grant_scope_mismatch"


def test_online_handoff_exhausted_budget_preserves_grant_and_confirmation(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 30, 0, tzinfo=UTC)
    # Only 1 call allowed: preview consumes it, so bind_write must fail early
    # via assert_plan_ready while leaving handoff PENDING and grant/confirmation intact.
    w = _setup_nc_world(session, now=now, budget_max_calls=1, with_readback=False)
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    preview_step: PlanStep = w["preview_step"]
    write_step: PlanStep = w["write_step"]

    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=write_step.step_id,
        preview_step_id=preview_step.step_id,
        object_version="v1",
        readback_step_id=None,
        now=now,
    )
    preview_call_id = f"call_p43bp_{uuid.uuid4().hex[:12]}"
    preview_task = _submit_b2_read_task(
        session,
        actor=actor,
        capability=_CAP_PREVIEW,
        tool_name=_WRITE_TOOL,
        arguments=_WRITE_BUSINESS_ARGS,
        call_id=preview_call_id,
        now=now,
    )
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="preview", now=now
    )
    attach_read(
        session,
        actor=actor,
        handoff=handoff,
        phase="preview",
        task=preview_task,
        call_id=preview_call_id,
        now=now,
    )
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="preview",
        task=preview_task,
        call_id=preview_call_id,
        tool_name=_WRITE_TOOL,
        arguments=_WRITE_BUSINESS_ARGS,
        now=now,
    )
    p_lock = lock_plan_execution(session, task_id=preview_task.task_id, now=now)
    assert p_lock is not None
    p_op_lock = lock_plan_business_operation_context(session, plan_lock=p_lock)
    p_claim = claim_specific_task(
        session,
        task_id=preview_task.task_id,
        worker_id="b2pep-preview",
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    preview_task = _start_attempt_impl(
        session,
        task_id=preview_task.task_id,
        actor=actor,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        boundary=B2_BOUNDARY,
        now=now,
        _plan_lock=p_lock,
        _plan_op_lock=p_op_lock,
    )
    _recheck_execution_impl(
        session,
        task_id=preview_task.task_id,
        actor=actor,
        capability=_CAP_PREVIEW,
        call_id=preview_call_id,
        payload_hash_value=preview_task.payload_hash,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        now=now,
        _plan_lock=p_lock,
        _plan_op_lock=p_op_lock,
    )
    preview_task = _complete_read_task(
        session,
        actor=actor,
        task=preview_task,
        call_id=preview_call_id,
        worker_id=p_claim.lease.worker_id,
        fencing_token=p_claim.lease.fencing_token,
        now=now,
    )
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="bind", now=now
    )
    finish_preview(
        session,
        actor=actor,
        handoff=handoff,
        task=preview_task,
        plan_state=_PLAN_STATE,
        now=now,
    )
    write_args = {**_WRITE_BUSINESS_ARGS, "confirm": True, "plan_state": _PLAN_STATE}
    write_task, _ = _submit_b2_write_task(
        session,
        actor=actor,
        arguments=write_args,
        now=now,
        confirm_web=True,
    )
    session.commit()

    conf_before = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == write_task.task_id)
        .order_by(TaskConfirmation.id.desc())
    )
    assert conf_before is not None and conf_before.status == "satisfied"

    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="bind", now=now
    )
    with pytest.raises(TaskError) as exc_budget:
        bind_write(
            session, actor=actor, handoff=handoff, task=write_task, now=now
        )
    assert exc_budget.value.reason_code == "budget_exceeded"
    assert exc_budget.value.context.get("reason") == "calls_exhausted"
    assert "plan cumulative call budget is exhausted" in str(exc_budget.value)
    session.commit()

    refreshed_handoff = session.get(
        OnlineHandoff, handoff.id, populate_existing=True
    )
    assert refreshed_handoff is not None
    assert refreshed_handoff.status == "PENDING"
    assert refreshed_handoff.task_id is None
    assert refreshed_handoff.write_call_id is None
    assert (
        session.scalar(
            select(PlanStepTask).where(PlanStepTask.task_id == write_task.task_id)
        )
        is None
    )

    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == write_task.grant_id)
    )
    conf_after = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.confirmation_id == conf_before.confirmation_id
        )
    )
    assert grant is not None and grant.status == "active" and grant.usable is True
    assert int(grant.usage["calls_consumed"]) == 0
    assert conf_after is not None and conf_after.status == "satisfied"
    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.request_id == plan.request_id
            )
        ).all()
    )
    assert [r.call_id for r in ledger_rows] == [preview_call_id]
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.task_id == write_task.task_id
            )
        )
        is None
    )


def test_online_handoff_verify_exhausted_budget_preserves_grant_and_confirmation(
    session: Session,
) -> None:
    now = datetime(2026, 12, 30, 8, 35, 0, tzinfo=UTC)
    # 2 calls allowed: preview consumes #1, write binds & authorizes while #2
    # remains, then an independent real step consumes #2 through PEP so
    # verify_plan_execution rejects the write with budget_exceeded.
    w = _setup_nc_world(
        session,
        now=now,
        budget_max_calls=2,
        with_readback=False,
        with_extra_read_step=True,
    )
    actor: GovernancePrincipal = w["requester"]
    plan: Plan = w["plan"]
    extra_step: PlanStep = w["extra_step"]
    ctx = _prepare_complete_preview_and_bind_write(
        session, w, now=now, with_readback=False
    )
    handoff: OnlineHandoff = ctx["handoff"]
    write_task: Task = ctx["write_task"]
    write_args: dict[str, Any] = ctx["write_args"]

    extra_envelope = plan_task_payload(plan, extra_step)
    extra_task = submit_task(
        session,
        requester=actor,
        idempotency_key=f"idem_extra_{uuid.uuid4().hex[:12]}",
        goal={
            "summary": "Extra read step for budget exhaustion",
            "completion_criteria": [
                {
                    "criterion_id": "crit_extra",
                    "type": "verifier_result",
                    "verifier": {"verifier_id": "ver_extra", "version": "1.0.0"},
                    "expected": "passed",
                    "evidence_ref": "evidence:extra:ok",
                }
            ],
        },
        owner=actor,
        executor=actor,
        assignee=actor,
        execution_mode=B2_EXECUTION_MODE,
        dispatch_mode="online",
        resource_scope=dict(_B2_SCOPE),
        requested_capabilities=(_CAP_READBACK,),
        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
        payload=extra_envelope,
        max_calls=1,
        max_runtime_seconds=60,
        now=now,
    )
    _bind_step_and_op(
        session, plan=plan, step=extra_step, task=extra_task, op=None, now=now
    )
    session.commit()

    conf_before = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == write_task.task_id)
        .order_by(TaskConfirmation.id.desc())
    )
    assert conf_before is not None and conf_before.status == "satisfied"

    write_call_id = f"call_p43bw_{uuid.uuid4().hex[:12]}"
    handoff = lock_handoff(
        session, actor=actor, handoff_id=handoff.handoff_id, phase="write", now=now
    )
    authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=write_task,
        call_id=write_call_id,
        tool_name=_WRITE_TOOL,
        arguments=write_args,
        now=now,
    )

    extra_call_id = f"call_p43ext_{uuid.uuid4().hex[:12]}"
    e_lock = lock_plan_execution(session, task_id=extra_task.task_id, now=now)
    assert e_lock is not None
    e_op_lock = lock_plan_business_operation_context(session, plan_lock=e_lock)
    e_claim = claim_specific_task(
        session,
        task_id=extra_task.task_id,
        worker_id="b2pep-extra",
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    extra_task = _start_attempt_impl(
        session,
        task_id=extra_task.task_id,
        actor=actor,
        worker_id=e_claim.lease.worker_id,
        fencing_token=e_claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        now=now,
        _plan_lock=e_lock,
        _plan_op_lock=e_op_lock,
    )
    _recheck_execution_impl(
        session,
        task_id=extra_task.task_id,
        actor=actor,
        capability=_CAP_READBACK,
        call_id=extra_call_id,
        payload_hash_value=extra_task.payload_hash,
        worker_id=e_claim.lease.worker_id,
        fencing_token=e_claim.lease.fencing_token,
        now=now,
        _plan_lock=e_lock,
        _plan_op_lock=e_op_lock,
    )
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == extra_call_id)
        )
        is not None
    )

    w_lock = lock_plan_execution(session, task_id=write_task.task_id, now=now)
    assert w_lock is not None
    w_op_lock = lock_plan_business_operation_context(session, plan_lock=w_lock)
    with pytest.raises(TaskError) as exc_budget:
        verify_plan_execution(
            session,
            plan_lock=w_lock,
            task=write_task,
            actor=actor,
            business_operation=w_op_lock.operation,
            business_operation_link=w_op_lock.link,
            payload_hash_value=write_task.payload_hash,
            now=now,
        )
    assert exc_budget.value.reason_code == "budget_exceeded"
    assert exc_budget.value.context.get("reason") == "calls_exhausted"
    assert "plan cumulative call budget is exhausted" in str(exc_budget.value)
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == write_call_id)
        )
        is None
    )

    # Roll back the rejected write tx (write_call_id has a deferred FK to
    # plan_budget_ledger) and verify grant and confirmation remain untouched.
    session.rollback()
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == write_task.grant_id)
    )
    conf_after = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.confirmation_id == conf_before.confirmation_id
        )
    )
    assert grant is not None and grant.status == "active" and grant.usable is True
    assert int(grant.usage["calls_consumed"]) == 0
    assert conf_after is not None and conf_after.status == "satisfied"
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == write_call_id)
        )
        is None
    )
