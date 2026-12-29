"""Tests for P4-1 (#198) plan-bound pre-execution guards, locking, and budget ledger.

Covers:
* ``plan_task_payload`` exact envelope shape;
* ``lock_plan_execution`` (non-plan ``None``, lock order ``Plan -> Steps(id) ->
  Binding(id) -> BusinessOperation -> AuthSource -> Task -> TaskLease``,
  inactive binding rejection, private lock context binding checks);
* ``assert_plan_ready`` (active revision, terminal status, dependencies,
  cross-revision cumulative calls & cost, total runtime, deadline);
* Direct anti-bypass on ``start_attempt`` and ``recheck_execution``;
* Live verification of binding, identity, company, contract/catalog drift,
  resource_scope, business operation/writer slot, and full-envelope payload/hash;
* ``recheck_execution`` atomic ``PlanBudgetLedger`` insert, duplicate ``call_id``
  replay refusal, invalid ``call_id``, savepoint rollback preserving grant and
  confirmation on failure even when caller catches ``TaskError`` and commits;
* ``execute_hub_task`` plan locking before ``BusinessOperation``, verified
  ``business_content`` extraction for fingerprint & adapter while PEP checks
  full envelope hash, and non-plan Hub task compatibility;
* Real PostgreSQL multi-session concurrency races on call budget, cost budget,
  and duplicate ``call_id``.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor, HubAuthorizationSource
from app.api.hub_service import HUB_TEST_DOUBLE_EVIDENCE_REF, execute_hub_task
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    suspend_capability,
    verify_capability,
    verify_service,
)
from app.dispatch.contracts import (
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterSpec,
    InProcessExecutionResult,
    SideEffectDisposition,
)
from app.dispatch.registry import ConnectorRegistry, scoped_connector_registry
from app.governance.models import ExecutionGrant
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    principal_ref,
    resolve_employee_principal,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.identity.seed import seed_permission_catalog
from app.plans.execution import (
    PlanBusinessOperationLock,
    PlanExecutionLock,
    assert_plan_ready,
    lock_plan_business_operation_context,
    lock_plan_execution,
    plan_task_payload,
    validate_plan_business_operation_lock,
    validate_plan_execution_lock,
)
from app.plans.keys import (
    canonical_operation_fingerprint,
    canonical_request_input_hash,
)
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    ClarificationQuestion,
    HubRequest,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.submission import _make_plan_step_ref, _submit_task_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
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
from app.tasks.worker import claim_specific_task, release_lease
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.dispatch.helpers import FakeResolver
from app.tests.governance.helpers import (
    Org,
    PolicyContext,
    alembic_config,
    make_org,
    publish_policy,
    scope,
)

_TRUNCATE = (
    "TRUNCATE TABLE "
    "plan_budget_ledger, plan_step_tasks, plan_steps, plans, "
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


def _base_goal(summary: str = "Plan step goal") -> dict[str, Any]:
    return {
        "summary": summary,
        "completion_criteria": [
            {
                "criterion_id": "crit_plan_exec",
                "type": "verifier_result",
                "verifier": {"verifier_id": "ver_plan_test", "version": "1.0.0"},
                "expected": "passed",
                "evidence_ref": "evidence:plan_exec_passed",
            }
        ],
    }


def _setup_world(
    session: Session,
    *,
    extra_rules: list[dict[str, Any]] | None = None,
    cap_risks: dict[str, str] | None = None,
) -> tuple[Org, PolicyContext, GovernancePrincipal, GovernancePrincipal, GovernancePrincipal, dict[str, DispatchCapability], DispatchService]:
    org = make_org(session)
    rules = list(extra_rules) if extra_rules is not None else None
    policy = publish_policy(session, org, rules=rules)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    approver = resolve_employee_principal(session, employee_id=org.finance.id)
    caps_map = cap_risks or {
        "expense.read@1.0.0": "low",
        "expense.submit@1.0.0": "high",
    }
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=caps_map,
    )
    first_cap = next(iter(caps.values()))
    svc = session.get(DispatchService, first_cap.service_id)
    assert svc is not None
    session.flush()
    return org, policy, requester, owner, approver, caps, svc


def _create_request(
    session: Session,
    *,
    org: Org,
    requester: GovernancePrincipal,
    tag: str = "base",
    now: datetime,
) -> HubRequest:
    reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        requester_employee_id=org.employee.id,
        source="hub_api",
        idempotency_key=f"idem-req-{tag}-{uuid.uuid4().hex[:8]}",
        normalized_input={"action": "plan_exec_test", "tag": tag},
        now=now,
    )
    return reg.request


def _create_plan(
    session: Session,
    *,
    org: Org,
    req: HubRequest,
    requester: GovernancePrincipal,
    owner: GovernancePrincipal,
    plan_id: str | None = None,
    revision: int = 1,
    input_revision: int = 1,
    step_count: int = 1,
    budget_max_calls: int = 5,
    budget_max_cost_units: Decimal | None = Decimal("100.000000"),
    budget_max_runtime_seconds: int = 3600,
    deadline_at: datetime | None = None,
    revision_state: str = "active",
    status: str = "running",
    activated_at: datetime | None = None,
    superseded_at: datetime | None = None,
    superseded_by_revision: int | None = None,
    closed_at: datetime | None = None,
) -> Plan:
    now = datetime.now(UTC)
    if revision_state == "active" and activated_at is None:
        activated_at = now - timedelta(seconds=10)
    elif revision_state == "superseded" and superseded_at is None:
        superseded_at = now
    elif revision_state == "closed" and closed_at is None:
        closed_at = now
    plan = Plan(
        plan_id=plan_id or f"plan_{uuid.uuid4().hex[:16]}",
        company_id=org.company.id,
        request_id=req.id,
        revision=revision,
        input_revision=input_revision,
        plan_hash=payload_hash({"plan": plan_id or "default", "rev": revision}),
        canonical_plan={"steps": step_count, "revision": revision},
        requester_principal_id=requester.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=owner.principal_id,
        owner_employee_id=org.manager.id,
        deadline_at=deadline_at,
        budget_max_steps=max(step_count, 1),
        budget_max_calls=budget_max_calls,
        budget_max_cost_units=budget_max_cost_units,
        budget_max_runtime_seconds=budget_max_runtime_seconds,
        step_count=step_count,
        revision_state=revision_state,
        status=status,
        activated_at=activated_at,
        superseded_at=superseded_at,
        superseded_by_revision=superseded_by_revision,
        closed_at=closed_at,
    )
    session.add(plan)
    session.flush()
    return plan


def _pending_confirmation_id(session: Session, task_id: str) -> str:
    row = session.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.task_id == task_id,
            TaskConfirmation.status == "pending",
        )
        .order_by(TaskConfirmation.id.desc())
        .execution_options(populate_existing=True)
    )
    assert row is not None, f"expected pending confirmation for {task_id}"
    return row.confirmation_id


def _create_step(
    session: Session,
    *,
    plan: Plan,
    svc: DispatchService,
    cap: DispatchCapability,
    step_id: str = "step_a",
    step_order: int = 0,
    call_role: str = "preview",
    op: BusinessOperation | None = None,
    depends_on: list[str] | None = None,
    resource_scope: dict[str, Any] | None = None,
    argument_template: dict[str, Any] | None = None,
    completion_condition: dict[str, Any] | None = None,
    estimated_cost_units: Decimal = Decimal("1.000000"),
    timeout_seconds: int = 120,
) -> PlanStep:
    step = PlanStep(
        plan_row_id=plan.id,
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=step_id,
        step_order=step_order,
        action_id=cap.tool_contract_id,
        call_role=call_role,
        service_id=svc.id,
        capability_id=cap.id,
        service_key=svc.service_key,
        tool_contract_id=cap.tool_contract_id,
        tool_contract_version=cap.tool_contract_version,
        tool_contract_hash=cap.tool_contract_hash,
        operation_id=op.id if op is not None else None,
        operation_key=op.operation_key if op is not None else None,
        operation_fingerprint=op.operation_fingerprint if op is not None else None,
        depends_on=list(depends_on or ()),
        resource_scope=dict(resource_scope or scope("self")),
        argument_template=dict(argument_template or {"claim_id": "CLM-1"}),
        completion_condition=dict(
            completion_condition
            or {"completion_criteria": _base_goal()["completion_criteria"]}
        ),
        estimated_calls=1,
        estimated_cost_units=estimated_cost_units,
        timeout_seconds=timeout_seconds,
    )
    session.add(step)
    session.flush()
    return step


def _submit_plan_task(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    req: HubRequest,
    op: BusinessOperation,
    requester: GovernancePrincipal,
    owner: GovernancePrincipal,
    approver: GovernancePrincipal,
    policy: PolicyContext,
    now: datetime,
    summary: str | None = None,
    sla: dict[str, Any] | None = None,
    auth_source: dict[str, Any] | None = None,
) -> Task:
    envelope = plan_task_payload(plan, step)
    capability = f"{step.tool_contract_id}@{step.tool_contract_version}"
    effective_sla = (
        dict(sla)
        if sla is not None
        else {"confirmation_channel": "web", "decision_auth_source": "hub"}
    )
    if auth_source is None:
        from app.db.models.organization import Company, Employee

        emp = session.get(Employee, requester.employee_id)
        assert emp is not None
        company = session.get(Company, emp.company_id)
        assert company is not None
        admin = session.scalar(
            select(Employee).where(
                Employee.company_id == company.id,
                Employee.employee_no == "E-gov-admin",
            )
        )
        assert admin is not None
        issued = issue_token(
            session,
            principal=Principal(employee_id=admin.id, company_id=company.id),
            employee_id=emp.id,
            scopes=("hub.read", "hub.write"),
            ttl=3600,
            now=now,
        )
        effective_auth_source = HubAuthorizationSource(
            source_kind="hub_token",
            company_id=company.id,
            employee_id=emp.id,
            token_id=issued.token_id,
            audience="hub",
            scopes=("hub.read", "hub.write"),
            expires_at=now + timedelta(seconds=3600),
        ).to_task_binding()
        existing_binding = session.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.employee_id == emp.id,
                EmployeeChannelBinding.channel_type == "oidc",
            )
        )
        if existing_binding is None:
            session.add(
                EmployeeChannelBinding(
                    employee_id=emp.id,
                    channel_type="oidc",
                    external_user_id=f"oidc-emp-{emp.id}",
                    status="active",
                    verified_at=now,
                )
            )
            session.flush()
    else:
        effective_auth_source = dict(auth_source)

    task = _submit_task_impl(
        session,
        requester=requester,
        idempotency_key=f"idem_{uuid.uuid4().hex[:20]}",
        goal=_base_goal(summary or f"Run {step.step_id}"),
        owner=owner,
        executor=requester,
        approver=approver,
        summary=summary or f"Run {step.step_id}",
        sla=effective_sla,
        execution_mode="governed_resource_access",
        dispatch_mode="background",
        resource_scope=dict(step.resource_scope),
        requested_capabilities=(capability,),
        payload=envelope,
        policy_set_id=policy.policy_set_id,
        policy_version=policy.version,
        auth_source=effective_auth_source,
        request_record_id=req.id,
        business_operation_id=op.id,
        business_content=dict(step.argument_template),
        call_role=step.call_role,
        _plan_step_ref=_make_plan_step_ref(
            plan_row_id=plan.id, step_row_id=step.id
        ),
        now=now,
    )
    return task


def _make_op(
    session: Session,
    *,
    org: Org,
    svc: DispatchService,
    req: HubRequest,
    business_content: dict[str, Any],
    action: str = "expense.read",
    now: datetime,
) -> BusinessOperation:
    res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=svc.service_key,
        action=action,
        business_content=business_content,
        natural_id=uuid.uuid4().hex[:10],
        first_request_id=req.id,
        now=now,
    )
    return res.operation


def _dispatch_ready_task(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    now: datetime,
    worker_id: str | None = None,
) -> tuple[Task, str, int]:
    claim = claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id or f"worker_{uuid.uuid4().hex[:8]}",
        execution_mode=task.execution_mode,
        now=now,
    )
    task = start_attempt(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
        now=now,
    )
    return task, claim.lease.worker_id, claim.lease.fencing_token


def _succeed_task(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    cap: DispatchCapability,
    now: datetime,
) -> Task:
    task, wid, ft = _dispatch_ready_task(session, task=task, actor=actor, now=now)
    capability = f"{cap.tool_contract_id}@{cap.tool_contract_version}"
    recheck_execution(
        session,
        task_id=task.task_id,
        actor=actor,
        capability=capability,
        call_id=f"call_{uuid.uuid4().hex[:16]}",
        worker_id=wid,
        fencing_token=ft,
        now=now,
    )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=wid,
        fencing_token=ft,
        evidence_ref="evidence:plan_running",
        now=now,
    )
    task = record_attempt_result(
        session,
        task_id=task.task_id,
        actor=actor,
        outcome="completed",
        worker_id=wid,
        fencing_token=ft,
        result_ref="result_plan_done",
        evidence_refs=("evidence:plan_exec_passed",),
        stop_confirmed=True,
        side_effects_reconciled=True,
        now=now,
    )
    task = complete_task(
        session,
        task_id=task.task_id,
        actor=actor,
        result_ref="result_plan_done",
        evidence_refs=("evidence:plan_exec_passed",),
        worker_id=wid,
        fencing_token=ft,
        evidence=(
            EvidenceRecord(
                criterion_id="crit_plan_exec",
                verifier_id="ver_plan_test",
                verifier_version="1.0.0",
                evidence_ref="evidence:plan_exec_passed",
                observed="passed",
                source="verifier",
            ),
        ),
        now=now,
    )
    release_lease(
        session,
        task_id=task.task_id,
        worker_id=wid,
        fencing_token=ft,
        now=now,
    )
    return task


def _capture_for_update_order(engine: Engine) -> tuple[list[str], Any]:
    tables: list[str] = []

    def _listener(_conn, _cursor, statement: str, _params, _ctx, _many) -> None:
        upper = statement.upper()
        if "FOR UPDATE" not in upper:
            return
        for table in (
            "PLAN_STEP_TASKS",
            "PLAN_STEPS",
            "PLANS",
            "BUSINESS_OPERATIONS",
            "HUB_TOKENS",
            "EMPLOYEE_CHANNEL_BINDINGS",
            "TASKS",
            "TASK_LEASES",
        ):
            if f"FROM {table}" in upper or f"FROM PUBLIC.{table}" in upper:
                tables.append(table.lower())
                break

    event.listen(engine, "before_cursor_execute", _listener)
    return tables, _listener


# ---------------------------------------------------------------------------
# Envelope, lock context, and readiness checks
# ---------------------------------------------------------------------------


def test_plan_task_payload_exact_shape(session: Session) -> None:
    now = datetime.now(UTC)
    org, _policy, requester, owner, _approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=now)
    plan = _create_plan(session, org=org, req=req, requester=requester, owner=owner)
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        argument_template={"claim_id": "CLM-42"},
        resource_scope=scope("self"),
    )

    envelope = plan_task_payload(plan, step)
    assert envelope == {
        "business_content": {"claim_id": "CLM-42"},
        "plan_context": {
            "plan_id": plan.plan_id,
            "revision": plan.revision,
            "plan_hash": plan.plan_hash,
            "step_id": step.step_id,
            "input_revision": plan.input_revision,
            "service_key": step.service_key,
            "tool_contract_hash": step.tool_contract_hash,
            "resource_scope": step.resource_scope,
        },
    }


def test_lock_plan_execution_non_plan_returns_none(session: Session) -> None:
    now = datetime.now(UTC)
    org, policy, requester, owner, approver, _caps, _svc = _setup_world(session)
    task = submit_task(
        session,
        requester=requester,
        idempotency_key=f"idem_{uuid.uuid4().hex[:20]}",
        goal=_base_goal("Non-plan task"),
        owner=owner,
        executor=requester,
        approver=approver,
        summary="Non-plan task",
        execution_mode="governed_resource_access",
        dispatch_mode="background",
        resource_scope=scope("self"),
        requested_capabilities=("expense.read@1.0.0",),
        policy_set_id=policy.policy_set_id,
        policy_version=policy.version,
        now=now,
    )
    assert lock_plan_execution(session, task_id=task.task_id, now=now) is None


def test_lock_plan_execution_validates_tx_task_session_and_savepoint(
    engine: Engine, session: Session
) -> None:
    now = datetime.now(UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=now)
    plan = _create_plan(session, org=org, req=req, requester=requester, owner=owner)
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-1"}, now=now
    )
    step = _create_step(session, plan=plan, svc=svc, cap=caps["expense.read@1.0.0"], op=op)
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=now,
    )
    session.commit()

    lock = lock_plan_execution(session, task_id=task.task_id, now=now)
    assert isinstance(lock, PlanExecutionLock)
    assert validate_plan_execution_lock(session, lock, task_id=task.task_id) is lock

    with pytest.raises(TaskError) as exc_task:
        validate_plan_execution_lock(session, lock, task_id="task_other_0001")
    assert exc_task.value.reason_code == "task_guard_rejected"

    with Session(engine) as other_session:
        with pytest.raises(TaskError) as exc_sess:
            validate_plan_execution_lock(other_session, lock, task_id=task.task_id)
        assert exc_sess.value.reason_code == "task_guard_rejected"

    with pytest.raises(TaskError) as exc_forged:
        validate_plan_execution_lock(session, object(), task_id=task.task_id)
    assert exc_forged.value.reason_code == "task_guard_rejected"

    # After commit the old transaction context must be rejected.
    session.commit()
    with pytest.raises(TaskError) as exc_tx:
        validate_plan_execution_lock(session, lock, task_id=task.task_id)
    assert exc_tx.value.reason_code == "task_guard_rejected"

    # A lock acquired inside a rolled-back savepoint must be rejected.
    sp_lock: PlanExecutionLock | None = None
    try:
        with session.begin_nested():
            sp_lock = lock_plan_execution(session, task_id=task.task_id, now=now)
            raise RuntimeError("rollback savepoint")
    except RuntimeError:
        pass
    assert sp_lock is not None
    with pytest.raises(TaskError) as exc_sp:
        validate_plan_execution_lock(session, sp_lock, task_id=task.task_id)
    assert exc_sp.value.reason_code == "task_guard_rejected"


def test_lock_plan_execution_rejects_inactive_binding(session: Session) -> None:
    now = datetime.now(UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=now)
    plan = _create_plan(session, org=org, req=req, requester=requester, owner=owner)
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-1"}, now=now
    )
    step = _create_step(session, plan=plan, svc=svc, cap=caps["expense.read@1.0.0"], op=op)
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=now,
    )
    binding = session.scalar(
        select(PlanStepTask).where(PlanStepTask.task_id == task.task_id)
    )
    assert binding is not None
    binding.binding_status = "superseded"
    binding.deactivation_reason = "replaced_for_test"
    binding.deactivated_at = now
    session.flush()

    with pytest.raises(TaskError) as exc:
        lock_plan_execution(session, task_id=task.task_id, now=now)
    assert exc.value.reason_code == "grant_revoked"


def test_assert_plan_ready_revision_deps_budget_runtime_deadline(
    session: Session,
) -> None:
    t0 = datetime(2026, 12, 29, 10, 0, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=t0)

    # Inactive (pending) revision rejected.
    pending_plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        revision=1,
        revision_state="pending",
        status="awaiting_authorization",
        budget_max_calls=2,
        budget_max_cost_units=Decimal("10.000000"),
        budget_max_runtime_seconds=60,
        deadline_at=t0 + timedelta(seconds=120),
    )
    p_step = _create_step(
        session,
        plan=pending_plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        estimated_cost_units=Decimal("6.000000"),
    )
    with pytest.raises(TaskError) as exc_pending:
        assert_plan_ready(session, plan=pending_plan, step=p_step, now=t0)
    assert exc_pending.value.reason_code == "decision_revision_stale"

    # Prepare rev1 as active with 1 call (cost 6.0) to test cross-revision budget.
    pending_plan.revision_state = "active"
    pending_plan.activated_at = t0
    session.flush()
    op1 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-R1"}, now=t0
    )
    task_r1 = _submit_plan_task(
        session,
        plan=pending_plan,
        step=p_step,
        req=req,
        op=op1,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    session.add(
        PlanBudgetLedger(
            call_id="call_rev1_0001",
            company_id=org.company.id,
            request_id=req.id,
            plan_row_id=pending_plan.id,
            plan_id=pending_plan.plan_id,
            revision=pending_plan.revision,
            step_row_id=p_step.id,
            step_id=p_step.step_id,
            task_id=task_r1.task_id,
            call_role=p_step.call_role,
            attempt=1,
            cost_units=Decimal("6.000000"),
            recorded_at=t0 + timedelta(seconds=1),
        )
    )
    session.flush()

    # Create rev2 as pending first so plans_guard sees rev2 when rev1 transitions to superseded.
    rev2 = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        plan_id=pending_plan.plan_id,
        revision=2,
        step_count=2,
        budget_max_calls=2,
        budget_max_cost_units=Decimal("10.000000"),
        budget_max_runtime_seconds=60,
        deadline_at=t0 + timedelta(seconds=55),
        revision_state="pending",
        status="awaiting_authorization",
    )
    pending_plan.revision_state = "superseded"
    pending_plan.superseded_at = t0 + timedelta(seconds=20)
    pending_plan.superseded_by_revision = 2
    session.flush()

    rev2.revision_state = "active"
    rev2.status = "running"
    rev2.activated_at = t0 + timedelta(seconds=20)
    session.flush()

    step_a = _create_step(
        session,
        plan=rev2,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_a",
        step_order=0,
        estimated_cost_units=Decimal("4.000000"),
    )
    step_b = _create_step(
        session,
        plan=rev2,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_b",
        step_order=1,
        depends_on=["step_a"],
        estimated_cost_units=Decimal("4.000000"),
    )

    # Within rev2: step_a passes (1+1<=2 calls, 6+4<=10 cost, elapsed 25<60, deadline 25<55).
    assert_plan_ready(session, plan=rev2, step=step_a, now=t0 + timedelta(seconds=25))

    # Deadline exceeded.
    with pytest.raises(TaskError) as exc_dl:
        assert_plan_ready(session, plan=rev2, step=step_a, now=t0 + timedelta(seconds=55))
    assert exc_dl.value.reason_code == "budget_exceeded"
    assert exc_dl.value.context.get("reason") == "deadline_exceeded"

    # Dependency not bound / not succeeded.
    with pytest.raises(TaskError) as exc_dep:
        assert_plan_ready(session, plan=rev2, step=step_b, now=t0 + timedelta(seconds=25))
    assert exc_dep.value.reason_code == "task_dependency_blocked"

    # Bind step_a and succeed it -> step_b unblocks for deps, then hits call budget once step_a spends call 2.
    op_a = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-1"}, now=t0
    )
    task_a = _submit_plan_task(
        session,
        plan=rev2,
        step=step_a,
        req=req,
        op=op_a,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0 + timedelta(seconds=25),
    )
    # Not succeeded yet -> still blocked.
    with pytest.raises(TaskError) as exc_dep2:
        assert_plan_ready(session, plan=rev2, step=step_b, now=t0 + timedelta(seconds=25))
    assert exc_dep2.value.reason_code == "task_dependency_blocked"

    _succeed_task(
        session,
        task=task_a,
        actor=requester,
        cap=caps["expense.read@1.0.0"],
        now=t0 + timedelta(seconds=26),
    )
    # Call budget exhausted across rev1 + rev2 (2/2).
    with pytest.raises(TaskError) as exc_calls:
        assert_plan_ready(session, plan=rev2, step=step_b, now=t0 + timedelta(seconds=27))
    assert exc_calls.value.reason_code == "budget_exceeded"
    assert exc_calls.value.context.get("reason") == "calls_exhausted"

    # Separate plan to verify cross-revision cost and total runtime exhaustion.
    req2 = _create_request(session, org=org, requester=requester, tag="cost", now=t0)
    rev1_cost = _create_plan(
        session,
        org=org,
        req=req2,
        requester=requester,
        owner=owner,
        revision=1,
        budget_max_calls=10,
        budget_max_cost_units=Decimal("10.000000"),
        budget_max_runtime_seconds=60,
        activated_at=t0,
    )
    s1_cost = _create_step(
        session,
        plan=rev1_cost,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        estimated_cost_units=Decimal("6.000000"),
    )
    op_c1 = _make_op(
        session, org=org, svc=svc, req=req2, business_content={"claim_id": "CLM-C1"}, now=t0
    )
    t_c1 = _submit_plan_task(
        session,
        plan=rev1_cost,
        step=s1_cost,
        req=req2,
        op=op_c1,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    session.add(
        PlanBudgetLedger(
            call_id="call_cost_rev1_01",
            company_id=org.company.id,
            request_id=req2.id,
            plan_row_id=rev1_cost.id,
            plan_id=rev1_cost.plan_id,
            revision=1,
            step_row_id=s1_cost.id,
            step_id=s1_cost.step_id,
            task_id=t_c1.task_id,
            call_role=s1_cost.call_role,
            attempt=1,
            cost_units=Decimal("6.000000"),
            recorded_at=t0 + timedelta(seconds=1),
        )
    )
    session.flush()
    rev1_cost.revision_state = "superseded"
    rev1_cost.superseded_at = t0 + timedelta(seconds=30)
    session.flush()
    rev2_cost = _create_plan(
        session,
        org=org,
        req=req2,
        requester=requester,
        owner=owner,
        plan_id=rev1_cost.plan_id,
        revision=2,
        budget_max_calls=10,
        budget_max_cost_units=Decimal("10.000000"),
        budget_max_runtime_seconds=60,
        activated_at=t0 + timedelta(seconds=30),
    )
    s2_cost = _create_step(
        session,
        plan=rev2_cost,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        estimated_cost_units=Decimal("5.000000"),
    )
    with pytest.raises(TaskError) as exc_cost:
        assert_plan_ready(session, plan=rev2_cost, step=s2_cost, now=t0 + timedelta(seconds=31))
    assert exc_cost.value.reason_code == "budget_exceeded"
    assert exc_cost.value.context.get("reason") == "cost_exhausted"

    # Runtime measured from earliest activated_at (t0), NOT rev2.activated_at (t0+30).
    s2_free = _create_plan(
        session,
        org=org,
        req=_create_request(session, org=org, requester=requester, tag="rt", now=t0),
        requester=requester,
        owner=owner,
        revision=1,
        budget_max_calls=10,
        budget_max_cost_units=Decimal("10.000000"),
        budget_max_runtime_seconds=60,
        activated_at=t0,
    )
    s2_free_step = _create_step(
        session,
        plan=s2_free,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        estimated_cost_units=Decimal("0"),
    )
    with pytest.raises(TaskError) as exc_rt:
        assert_plan_ready(session, plan=s2_free, step=s2_free_step, now=t0 + timedelta(seconds=60))
    assert exc_rt.value.reason_code == "budget_exceeded"
    assert exc_rt.value.context.get("reason") == "runtime_exhausted"


def test_assert_plan_ready_rejects_when_higher_revision_exists(
    session: Session,
) -> None:
    t0 = datetime(2026, 12, 29, 10, 30, 0, tzinfo=UTC)
    org, _policy, requester, owner, _approver, caps, svc = _setup_world(session)

    # Active rev1 must be refused when a newer pending or closed (revoked) rev2 exists.
    req = _create_request(session, org=org, requester=requester, tag="higher_rev", now=t0)
    rev1 = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        revision=1,
        revision_state="active",
        status="running",
        activated_at=t0,
    )
    step1 = _create_step(session, plan=rev1, svc=svc, cap=caps["expense.read@1.0.0"])
    assert_plan_ready(session, plan=rev1, step=step1, now=t0 + timedelta(seconds=1))

    rev2 = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        plan_id=rev1.plan_id,
        revision=2,
        revision_state="pending",
        status="awaiting_authorization",
    )
    with pytest.raises(TaskError) as exc_pending:
        assert_plan_ready(session, plan=rev1, step=step1, now=t0 + timedelta(seconds=2))
    assert exc_pending.value.reason_code == "decision_revision_stale"
    assert exc_pending.value.context.get("reason") == "higher_revision_exists"
    assert exc_pending.value.context.get("newer_revision") == 2

    # Closing/revoking rev2 must NOT allow resuming the frozen old rev1.
    rev2.revision_state = "closed"
    rev2.status = "cancelled"
    rev2.closed_at = t0 + timedelta(seconds=3)
    session.flush()
    with pytest.raises(TaskError) as exc_closed:
        assert_plan_ready(session, plan=rev1, step=step1, now=t0 + timedelta(seconds=4))
    assert exc_closed.value.reason_code == "decision_revision_stale"
    assert exc_closed.value.context.get("reason") == "higher_revision_exists"
    assert exc_closed.value.context.get("newer_revision") == 2

    # Separate request: higher superseded revision also blocks resuming rev1.
    req_sup = _create_request(
        session, org=org, requester=requester, tag="higher_rev_sup", now=t0
    )
    rev1_sup = _create_plan(
        session,
        org=org,
        req=req_sup,
        requester=requester,
        owner=owner,
        revision=1,
        revision_state="active",
        status="running",
        activated_at=t0,
    )
    step1_sup = _create_step(
        session, plan=rev1_sup, svc=svc, cap=caps["expense.read@1.0.0"]
    )
    _create_plan(
        session,
        org=org,
        req=req_sup,
        requester=requester,
        owner=owner,
        plan_id=rev1_sup.plan_id,
        revision=2,
        revision_state="superseded",
        status="cancelled",
    )
    with pytest.raises(TaskError) as exc_sup:
        assert_plan_ready(
            session, plan=rev1_sup, step=step1_sup, now=t0 + timedelta(seconds=2)
        )
    assert exc_sup.value.reason_code == "decision_revision_stale"
    assert exc_sup.value.context.get("reason") == "higher_revision_exists"
    assert exc_sup.value.context.get("newer_revision") == 2


def test_plan_op_lock_context_and_reverse_lock_refusal(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 10, 45, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, tag="oplock", now=t0)
    plan = _create_plan(
        session, org=org, req=req, requester=requester, owner=owner, activated_at=t0
    )
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-L"}, now=t0
    )
    step = _create_step(session, plan=plan, svc=svc, cap=caps["expense.read@1.0.0"], op=op)
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    session.commit()

    plan_lock = lock_plan_execution(session, task_id=task.task_id, now=t0)
    assert isinstance(plan_lock, PlanExecutionLock)
    op_lock = lock_plan_business_operation_context(session, plan_lock=plan_lock)
    assert isinstance(op_lock, PlanBusinessOperationLock)
    fresh_op, fresh_link = validate_plan_business_operation_lock(
        session, op_lock, plan_lock=plan_lock, task_id=task.task_id
    )
    assert fresh_op is not None and fresh_op.id == op.id
    assert fresh_link is not None and fresh_link.task_id == task.task_id

    # Public entrypoints must not expose internal lock kwargs.
    with pytest.raises(TypeError):
        start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id="w_rev",
            fencing_token=1,
            execution_ref="exec_rev_pub",
            now=t0,
            _plan_lock=plan_lock,  # type: ignore[call-arg]
        )
    with pytest.raises(TypeError):
        recheck_execution(
            session,
            task_id=task.task_id,
            actor=requester,
            capability="expense.read@1.0.0",
            call_id="call_rev_pub",
            worker_id="w_rev",
            fencing_token=1,
            now=t0,
            _plan_lock=plan_lock,  # type: ignore[call-arg]
        )

    # Passing _plan_lock without _plan_op_lock must fail closed (forbid reverse bizop lock).
    with pytest.raises(TaskError) as exc_start_missing_op:
        _start_attempt_impl(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id="w_rev",
            fencing_token=1,
            execution_ref="exec_rev_01",
            now=t0,
            _plan_lock=plan_lock,
        )
    assert exc_start_missing_op.value.reason_code == "task_guard_rejected"
    assert exc_start_missing_op.value.context.get("reason") == "plan_op_lock_missing"

    with pytest.raises(TaskError) as exc_recheck_missing_op:
        _recheck_execution_impl(
            session,
            task_id=task.task_id,
            actor=requester,
            capability="expense.read@1.0.0",
            call_id="call_rev_0001",
            worker_id="w_rev",
            fencing_token=1,
            now=t0,
            _plan_lock=plan_lock,
        )
    assert exc_recheck_missing_op.value.reason_code == "task_guard_rejected"
    assert exc_recheck_missing_op.value.context.get("reason") == "plan_op_lock_missing"

    # Passing _plan_op_lock without _plan_lock must also fail closed.
    with pytest.raises(TaskError) as exc_missing_plan:
        _start_attempt_impl(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id="w_rev",
            fencing_token=1,
            execution_ref="exec_rev_02",
            now=t0,
            _plan_op_lock=op_lock,
        )
    assert exc_missing_plan.value.reason_code == "task_guard_rejected"
    assert exc_missing_plan.value.context.get("reason") == "plan_lock_missing"

    # Forged / cross-session / committed / rolled-back op_lock rejected.
    with pytest.raises(TaskError) as exc_forged:
        validate_plan_business_operation_lock(
            session, object(), plan_lock=plan_lock, task_id=task.task_id
        )
    assert exc_forged.value.reason_code == "task_guard_rejected"

    with Session(engine) as other_session:
        with pytest.raises(TaskError) as exc_sess:
            validate_plan_business_operation_lock(
                other_session, op_lock, plan_lock=plan_lock, task_id=task.task_id
            )
        assert exc_sess.value.reason_code == "task_guard_rejected"

    session.commit()
    with pytest.raises(TaskError) as exc_tx:
        validate_plan_business_operation_lock(
            session, op_lock, plan_lock=plan_lock, task_id=task.task_id
        )
    assert exc_tx.value.reason_code == "task_guard_rejected"

    sp_plan_lock: PlanExecutionLock | None = None
    sp_op_lock: PlanBusinessOperationLock | None = None
    try:
        with session.begin_nested():
            sp_plan_lock = lock_plan_execution(session, task_id=task.task_id, now=t0)
            assert sp_plan_lock is not None
            sp_op_lock = lock_plan_business_operation_context(
                session, plan_lock=sp_plan_lock
            )
            raise RuntimeError("rollback savepoint")
    except RuntimeError:
        pass
    assert sp_plan_lock is not None and sp_op_lock is not None
    with pytest.raises(TaskError) as exc_sp:
        validate_plan_business_operation_lock(
            session, sp_op_lock, plan_lock=sp_plan_lock, task_id=task.task_id
        )
    assert exc_sp.value.reason_code == "task_guard_rejected"


# ---------------------------------------------------------------------------
# Direct anti-bypass on start_attempt and recheck_execution
# ---------------------------------------------------------------------------


def test_direct_start_attempt_and_recheck_enforce_plan_and_lock_order(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 11, 0, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=t0)
    plan = _create_plan(
        session, org=org, req=req, requester=requester, owner=owner, activated_at=t0
    )
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-1"}, now=t0
    )
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        op=op,
        estimated_cost_units=Decimal("2.500000"),
    )
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    session.commit()

    claim = claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="w_order_1",
        execution_mode="governed_resource_access",
        now=t0,
    )
    session.commit()

    tables, listener = _capture_for_update_order(engine)
    try:
        task = start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_order_001",
            now=t0,
        )
        session.commit()
    finally:
        event.remove(engine, "before_cursor_execute", listener)

    # Assert strict DAG order: plans -> plan_steps -> plan_step_tasks -> business_operations -> tasks -> task_leases
    assert tables.index("plans") < tables.index("plan_steps")
    assert tables.index("plan_steps") < tables.index("plan_step_tasks")
    assert tables.index("plan_step_tasks") < tables.index("business_operations")
    assert tables.index("business_operations") < tables.index("tasks")
    assert tables.index("tasks") < tables.index("task_leases")

    # Direct recheck_execution records ledger atomically with step.estimated_cost_units.
    tables2, listener2 = _capture_for_update_order(engine)
    try:
        recheck_execution(
            session,
            task_id=task.task_id,
            actor=requester,
            capability="expense.read@1.0.0",
            call_id="call_direct_0001",
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            now=t0,
        )
        session.commit()
    finally:
        event.remove(engine, "before_cursor_execute", listener2)

    assert tables2.index("plans") < tables2.index("plan_steps")
    assert tables2.index("plan_steps") < tables2.index("business_operations")
    assert tables2.index("business_operations") < tables2.index("tasks")

    ledger_row = session.scalar(
        select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == "call_direct_0001")
    )
    assert ledger_row is not None
    assert ledger_row.cost_units == Decimal("2.500000")
    assert ledger_row.attempt == 1
    assert ledger_row.task_id == task.task_id


def test_direct_guards_reject_tampered_payload_identity_contract_and_writer(
    session: Session,
) -> None:
    t0 = datetime(2026, 12, 29, 11, 30, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=t0)
    plan = _create_plan(
        session, org=org, req=req, requester=requester, owner=owner, activated_at=t0
    )
    op = _make_op(
        session,
        org=org,
        svc=svc,
        req=req,
        business_content={"claim_id": "CLM-9"},
        action="expense.submit",
        now=t0,
    )
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.submit@1.0.0"],
        call_role="primary_write",
        op=op,
        argument_template={"claim_id": "CLM-9"},
        estimated_cost_units=Decimal("3.000000"),
    )
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    # Complete confirm + approve so task is queued with active grant.
    conf_id = _pending_confirmation_id(session, task.task_id)
    task = confirm_task(
        session,
        task_id=task.task_id,
        actor=requester,
        confirmation_id=conf_id,
        channel="web",
        now=t0,
    )
    task = record_approval(
        session, task_id=task.task_id, actor=approver, decision="approve", now=t0
    )
    assert task.state == "queued"
    claim = claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="w_guard",
        execution_mode="governed_resource_access",
        now=t0,
    )
    original_payload = dict(task.payload)
    original_hash = task.payload_hash
    original_owner_id = task.owner_principal_id

    # 1. Tampered payload (extra key) rejected on start_attempt even with matching payload_hash.
    tampered = {**original_payload, "evil": True}
    task.payload = tampered
    task.payload_hash = payload_hash(tampered)
    session.flush()
    with pytest.raises(TaskError) as exc_p:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_bad_1",
            now=t0,
        )
    assert exc_p.value.reason_code == "payload_hash_mismatch"
    task.payload = original_payload
    task.payload_hash = original_hash
    session.flush()

    # 2. Owner substitution rejected.
    task.owner_principal_id = approver.principal_id
    task.owner_employee_id = org.finance.id
    session.flush()
    with pytest.raises(TaskError) as exc_id:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_bad_2",
            now=t0,
        )
    assert exc_id.value.reason_code == "grant_scope_mismatch"
    task.owner_principal_id = original_owner_id
    task.owner_employee_id = org.manager.id
    session.flush()

    # 3. Business operation writer lost rejected.
    op.active_writer_task_id = None
    op.status = "open"
    session.flush()
    with pytest.raises(TaskError) as exc_w:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_bad_3",
            now=t0,
        )
    assert exc_w.value.reason_code == "grant_scope_mismatch"
    op.active_writer_task_id = task.task_id
    op.status = "in_flight"
    session.flush()

    # 4. Catalog suspension rejected.
    suspend_capability(
        session,
        caps["expense.submit@1.0.0"].id,
        reason="drift_detected",
        actor_id=org.admin.id,
    )
    session.flush()
    with pytest.raises(TaskError) as exc_cat:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_bad_4",
            now=t0,
        )
    assert exc_cat.value.reason_code == "tool_contract_mismatch"


# ---------------------------------------------------------------------------
# Savepoint atomicity and replay prevention in recheck_execution
# ---------------------------------------------------------------------------


def test_recheck_replay_and_savepoint_rollback_preserve_grant_and_confirmation(
    session: Session,
) -> None:
    t0 = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        step_count=2,
        budget_max_calls=5,
        activated_at=t0,
    )
    op1 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-1"}, now=t0
    )
    op2 = _make_op(
        session,
        org=org,
        svc=svc,
        req=req,
        business_content={"claim_id": "CLM-2"},
        action="expense.submit",
        now=t0,
    )
    step1 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_read",
        step_order=0,
        op=op1,
    )
    step2 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.submit@1.0.0"],
        step_id="step_write",
        step_order=1,
        call_role="primary_write",
        op=op2,
        argument_template={"claim_id": "CLM-2"},
    )
    task1 = _submit_plan_task(
        session,
        plan=plan,
        step=step1,
        req=req,
        op=op1,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    task2 = _submit_plan_task(
        session,
        plan=plan,
        step=step2,
        req=req,
        op=op2,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    conf_id = _pending_confirmation_id(session, task2.task_id)
    task2 = confirm_task(
        session,
        task_id=task2.task_id,
        actor=requester,
        confirmation_id=conf_id,
        channel="web",
        now=t0,
    )
    task2 = record_approval(
        session, task_id=task2.task_id, actor=approver, decision="approve", now=t0
    )
    task1, wid1, ft1 = _dispatch_ready_task(session, task=task1, actor=requester, now=t0)
    task2, wid2, ft2 = _dispatch_ready_task(session, task=task2, actor=requester, now=t0)

    # First call consumes call_id='call_shared_0001'.
    recheck_execution(
        session,
        task_id=task1.task_id,
        actor=requester,
        capability="expense.read@1.0.0",
        call_id="call_shared_0001",
        worker_id=wid1,
        fencing_token=ft1,
        now=t0,
    )
    session.commit()

    # Duplicate call_id on task2 fails closed; caller catches and commits.
    with pytest.raises(TaskError) as exc_dup:
        recheck_execution(
            session,
            task_id=task2.task_id,
            actor=requester,
            capability="expense.submit@1.0.0",
            call_id="call_shared_0001",
            worker_id=wid2,
            fencing_token=ft2,
            now=t0,
        )
    assert exc_dup.value.reason_code == "replay_detected"
    session.commit()

    # Invalid call_id format rejected before consuming grant/confirmation.
    with pytest.raises(TaskError) as exc_fmt:
        recheck_execution(
            session,
            task_id=task2.task_id,
            actor=requester,
            capability="expense.submit@1.0.0",
            call_id="bad",
            worker_id=wid2,
            fencing_token=ft2,
            now=t0,
        )
    assert exc_fmt.value.reason_code == "required_input_missing"
    session.commit()

    # Simulate failure AFTER enforce_tool_call (expired confirmation inside savepoint).
    conf_row = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_id)
    )
    assert conf_row is not None
    # Passing a wrong channel triggers consume_confirmation failure AFTER PEP ran!
    assert conf_row.channel_binding is not None
    assert conf_row.channel_binding.get("channel") == "web"
    with pytest.raises(TaskError) as exc_ch:
        recheck_execution(
            session,
            task_id=task2.task_id,
            actor=requester,
            capability="expense.submit@1.0.0",
            call_id="call_rollback_01",
            channel="wrong_channel",
            worker_id=wid2,
            fencing_token=ft2,
            now=t0,
        )
    assert exc_ch.value.reason_code == "task_confirmation_channel_mismatch"
    session.commit()

    # Verify ZERO partial consumption of grant, confirmation, attempt, or ledger.
    grant2 = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task2.grant_id)
    )
    conf2 = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_id)
    )
    att2 = session.scalar(
        select(TaskAttempt).where(TaskAttempt.task_id == task2.task_id)
    )
    ledger2 = session.scalar(
        select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == "call_rollback_01")
    )
    assert grant2 is not None and grant2.status == "active" and grant2.usable is True
    assert int(grant2.usage["calls_consumed"]) == 0
    assert conf2 is not None and conf2.status == "satisfied" and conf2.consumed_at is None
    assert att2 is not None and att2.call_id is None
    assert ledger2 is None


def test_recheck_race_on_ledger_trigger_rolls_back_grant_and_confirmation(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even if pre-check is bypassed and DB trigger rejects ledger insert, savepoint rolls back."""
    t0 = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        budget_max_calls=1,
        activated_at=t0,
    )
    op = _make_op(
        session,
        org=org,
        svc=svc,
        req=req,
        business_content={"claim_id": "CLM-T"},
        action="expense.submit",
        now=t0,
    )
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.submit@1.0.0"],
        call_role="primary_write",
        op=op,
        argument_template={"claim_id": "CLM-T"},
    )
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    conf_id = _pending_confirmation_id(session, task.task_id)
    task = confirm_task(
        session,
        task_id=task.task_id,
        actor=requester,
        confirmation_id=conf_id,
        channel="web",
        now=t0,
    )
    task = record_approval(
        session, task_id=task.task_id, actor=approver, decision="approve", now=t0
    )
    task, wid, ft = _dispatch_ready_task(session, task=task, actor=requester, now=t0)
    session.commit()

    # Force a real IntegrityError via duplicate call_id by bypassing only the pre-check.
    import app.tasks._service.verification_ops as vops

    seed_ledger_step_req = _create_request(
        session, org=org, requester=requester, tag="dup_seed", now=t0
    )
    seed_plan = _create_plan(
        session, org=org, req=seed_ledger_step_req, requester=requester, owner=owner, activated_at=t0
    )
    seed_step = _create_step(
        session, plan=seed_plan, svc=svc, cap=caps["expense.read@1.0.0"]
    )
    seed_op = _make_op(
        session, org=org, svc=svc, req=seed_ledger_step_req, business_content={"claim_id": "S"}, now=t0
    )
    seed_task = _submit_plan_task(
        session,
        plan=seed_plan,
        step=seed_step,
        req=seed_ledger_step_req,
        op=seed_op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    session.add(
        PlanBudgetLedger(
            call_id="call_race_dup_01",
            company_id=org.company.id,
            request_id=seed_ledger_step_req.id,
            plan_row_id=seed_plan.id,
            plan_id=seed_plan.plan_id,
            revision=1,
            step_row_id=seed_step.id,
            step_id=seed_step.step_id,
            task_id=seed_task.task_id,
            call_role=seed_step.call_role,
            attempt=1,
            cost_units=Decimal("1.000000"),
            recorded_at=t0,
        )
    )
    session.commit()

    monkeypatch.setattr(vops, "assert_plan_call_id_unused", lambda *_a, **_kw: None)
    with pytest.raises(TaskError) as exc:
        recheck_execution(
            session,
            task_id=task.task_id,
            actor=requester,
            capability="expense.submit@1.0.0",
            call_id="call_race_dup_01",
            channel="web",
            worker_id=wid,
            fencing_token=ft,
            now=t0,
        )
    assert exc.value.reason_code == "replay_detected"
    session.commit()

    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    conf = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_id)
    )
    att = session.scalar(
        select(TaskAttempt).where(TaskAttempt.task_id == task.task_id)
    )
    assert grant is not None and grant.status == "active" and grant.usable is True
    assert int(grant.usage["calls_consumed"]) == 0
    assert conf is not None and conf.status == "satisfied" and conf.consumed_at is None
    assert att is not None and att.call_id is None


# ---------------------------------------------------------------------------
# Hub integration: lock order, envelope business_content extraction, PEP full hash
# ---------------------------------------------------------------------------


def _publish_hub_internal_service(
    session: Session,
    *,
    org: Org,
    service_key: str,
    adapter_id: str,
    tool_contract_id: str,
    internal_operation: str,
    registry: ConnectorRegistry,
    risk_level: str = "low",
) -> tuple[DispatchService, DispatchCapability]:
    svc = register_service(
        session,
        {
            "service_key": service_key,
            "name": f"Hub {service_key}",
            "transport_protocol": "internal_in_process",
            "endpoint_url": None,
            "oauth_discovery_url": None,
            "callback_url": None,
            "webhook_url": None,
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "egress_policy": None,
            "internal_adapter_id": adapter_id,
            "internal_adapter_version": "1.0.0",
        },
        actor_id=org.admin.id,
        registry=registry,
    )
    svc = verify_service(
        session,
        svc.id,
        actor_id=org.admin.id,
        resolver=FakeResolver(),
        registry=registry,
    )
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
        registry=registry,
    )
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version="1.0.0",
        declaration={
            "input_schema": {"type": "object", "properties": {"claim_id": {"type": "string"}}},
            "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
            "request_template": None,
            "internal_operation": internal_operation,
            "response_size_limit": {"max_bytes": 65536},
            "risk": {"level": risk_level, "side_effects": ["read_only"]},
            "required_permissions": ["expense_claim/read/own"],
            "confirmation_policy": "none",
            "timeout": {"seconds": 30},
            "budget": {"max_calls": 1, "max_cost_units": 10},
            "hooks": {
                "idempotency": {"strategy": "key_fields", "fields": ["claim_id"]},
                "reconciliation": {"strategy": "record_lookup"},
                "verification": {"strategy": "response_schema"},
            },
            "compensation": None,
            "direct_bypass_risk": {
                "declared": True,
                "description": "In-process test double",
                "mitigation": "Test only",
            },
        },
        actor_id=org.admin.id,
        registry=registry,
    )
    cap = verify_capability(
        session,
        cap.id,
        actor_id=org.admin.id,
        registry=registry,
    )
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=cap.tool_contract_hash,
        registry=registry,
    )
    return svc, cap


def _make_hub_actor(
    session: Session, *, org: Org, requester: GovernancePrincipal, now: datetime
) -> HubActor:
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
        now=now,
    )
    return HubActor(
        identity=Principal(employee_id=org.employee.id, company_id=org.company.id),
        governance=requester,
        auth_source=HubAuthorizationSource(
            source_kind="hub_token",
            company_id=org.company.id,
            employee_id=org.employee.id,
            token_id=issued.token_id,
            audience="hub",
            scopes=("hub.read", "hub.write"),
            expires_at=now + timedelta(seconds=3600),
        ),
    )


def test_execute_hub_task_plan_lock_order_and_business_content_extraction(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 13, 0, 0, tzinfo=UTC)
    rules = [
        {
            "rule_id": "hub_plan_read",
            "capability": "hubplan.read@1.0.0",
            "required_permissions": [],
            "allowed_scope_types": ["connector"],
            "risk_levels": ["low"],
            "ttl_seconds": 900,
            "max_calls": 1,
            "max_runtime_seconds": 300,
        }
    ]
    org = make_org(session)
    policy = publish_policy(session, org, rules=rules)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    approver = resolve_employee_principal(session, employee_id=org.finance.id)

    seen_payloads: list[dict[str, Any]] = []
    registry = ConnectorRegistry()
    registry.register(
        InProcessAdapterSpec(
            adapter_id="hubplan.adapter",
            version="1.0.0",
            operations=frozenset({"claim.read"}),
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        ),
        handler=lambda _s, ctx: (
            seen_payloads.append(dict(ctx.payload)),
            InProcessExecutionResult(
                result_ref="result_hub_plan_ok",
                evidence_refs=(HUB_TEST_DOUBLE_EVIDENCE_REF,),
                business_state="read",
                output={"ok": True},
                outcome_category=ConnectorOutcomeCategory.VERIFIED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
            ),
        )[1],
    )

    svc, cap = _publish_hub_internal_service(
        session,
        org=org,
        service_key="hubplan",
        adapter_id="hubplan.adapter",
        tool_contract_id="hubplan.read",
        internal_operation="claim.read",
        registry=registry,
    )
    actor = _make_hub_actor(session, org=org, requester=requester, now=t0)

    req = _create_request(session, org=org, requester=requester, tag="hubplan", now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        budget_max_calls=2,
        budget_max_cost_units=Decimal("20.000000"),
        activated_at=t0,
    )
    business_content = {"claim_id": "CLM-HUB-1"}
    op = _make_op(
        session,
        org=org,
        svc=svc,
        req=req,
        business_content=business_content,
        action="claim.read",
        now=t0,
    )
    r_scope = {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": ["conn_hubplan"],
        "data_classifications": ["internal"],
        "exclude_resource_ids": [],
    }
    hub_goal = {
        "summary": "Hub plan read",
        "completion_criteria": [
            {
                "criterion_id": "crit_hub_exec",
                "type": "verifier_result",
                "verifier": {"verifier_id": "ver_hub_in_process", "version": "1.0.0"},
                "expected": "passed",
                "evidence_ref": HUB_TEST_DOUBLE_EVIDENCE_REF,
            }
        ],
    }
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=cap,
        step_id="step_hub",
        call_role="preview",
        op=op,
        resource_scope=r_scope,
        argument_template=business_content,
        completion_condition={"completion_criteria": hub_goal["completion_criteria"]},
        estimated_cost_units=Decimal("7.500000"),
    )
    envelope = plan_task_payload(plan, step)
    with scoped_connector_registry(registry):
        task = _submit_task_impl(
            session,
            requester=requester,
            idempotency_key=f"idem_{uuid.uuid4().hex[:20]}",
            goal=hub_goal,
            owner=owner,
            executor=requester,
            approver=approver,
            summary="Hub plan read",
            sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
            execution_mode="governed_resource_access",
            dispatch_mode="background",
            resource_scope=r_scope,
            requested_capabilities=("hubplan.read@1.0.0",),
            payload=envelope,
            policy_set_id=policy.policy_set_id,
            policy_version=policy.version,
            auth_source=actor.auth_source.to_task_binding(),
            request_record_id=req.id,
            business_operation_id=op.id,
            business_content=business_content,
            call_role="preview",
            _plan_step_ref=_make_plan_step_ref(
                plan_row_id=plan.id, step_row_id=step.id
            ),
            now=t0,
        )
    task.dispatch_mode = "online"
    session.commit()

    tables, listener = _capture_for_update_order(engine)
    try:
        out = execute_hub_task(
            session,
            actor=actor,
            task_id=task.task_id,
            registry=registry,
            now=t0,
        )
        session.commit()
    finally:
        event.remove(engine, "before_cursor_execute", listener)

    assert out["state"] == "succeeded"
    # Plan locked BEFORE BusinessOperation, AuthSource (hub_tokens), Task, TaskLease.
    assert tables.index("plans") < tables.index("plan_steps")
    assert tables.index("plan_steps") < tables.index("plan_step_tasks")
    assert tables.index("plan_step_tasks") < tables.index("business_operations")
    assert tables.index("business_operations") < tables.index("hub_tokens")
    assert tables.index("hub_tokens") < tables.index("tasks")
    assert tables.index("tasks") < tables.index("task_leases")
    # BusinessOperation and Plan must never be re-locked after Task lock is held.
    assert tables.count("business_operations") == 1
    assert tables.count("plans") == 1
    first_task_idx = tables.index("tasks")
    assert all(
        idx < first_task_idx
        for idx, name in enumerate(tables)
        if name in {"plans", "plan_steps", "plan_step_tasks", "business_operations"}
    )

    # Adapter received ONLY business_content (no plan_context envelope!).
    assert seen_payloads == [business_content]
    assert "plan_context" not in seen_payloads[0]

    # PEP validated full envelope hash stored on task.
    refreshed = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert refreshed is not None
    assert refreshed.payload_hash == payload_hash(envelope)
    assert refreshed.payload_hash != payload_hash(business_content)

    # Budget ledger recorded with exact step.estimated_cost_units.
    ledger_row = session.scalar(
        select(PlanBudgetLedger).where(PlanBudgetLedger.task_id == task.task_id)
    )
    assert ledger_row is not None
    assert ledger_row.cost_units == Decimal("7.500000")


def test_execute_hub_task_rejects_tampered_plan_envelope(session: Session) -> None:
    t0 = datetime(2026, 12, 29, 13, 30, 0, tzinfo=UTC)
    rules = [
        {
            "rule_id": "hub_plan_read_tamper",
            "capability": "hubtamper.read@1.0.0",
            "required_permissions": [],
            "allowed_scope_types": ["connector"],
            "risk_levels": ["low"],
            "ttl_seconds": 900,
            "max_calls": 1,
            "max_runtime_seconds": 300,
        }
    ]
    org = make_org(session)
    policy = publish_policy(session, org, rules=rules)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    approver = resolve_employee_principal(session, employee_id=org.finance.id)
    registry = ConnectorRegistry()
    called: list[str] = []
    registry.register(
        InProcessAdapterSpec(
            adapter_id="hubtamper.adapter",
            version="1.0.0",
            operations=frozenset({"claim.read"}),
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        ),
        handler=lambda _s, ctx: (
            called.append(ctx.call_id),
            InProcessExecutionResult(
                result_ref="result_should_not_run",
                evidence_refs=(HUB_TEST_DOUBLE_EVIDENCE_REF,),
                business_state="read",
                output={"ok": True},
                outcome_category=ConnectorOutcomeCategory.VERIFIED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
            ),
        )[1],
    )
    svc, cap = _publish_hub_internal_service(
        session,
        org=org,
        service_key="hubtamper",
        adapter_id="hubtamper.adapter",
        tool_contract_id="hubtamper.read",
        internal_operation="claim.read",
        registry=registry,
    )
    actor = _make_hub_actor(session, org=org, requester=requester, now=t0)
    req = _create_request(session, org=org, requester=requester, tag="hubtamper", now=t0)
    plan = _create_plan(
        session, org=org, req=req, requester=requester, owner=owner, activated_at=t0
    )
    business_content = {"claim_id": "CLM-OK"}
    op = _make_op(
        session,
        org=org,
        svc=svc,
        req=req,
        business_content=business_content,
        action="claim.read",
        now=t0,
    )
    r_scope = {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": ["conn_hubtamper"],
        "data_classifications": ["internal"],
        "exclude_resource_ids": [],
    }
    tamper_goal = {
        "summary": "Hub tamper test",
        "completion_criteria": [
            {
                "criterion_id": "crit_hub_exec",
                "type": "verifier_result",
                "verifier": {"verifier_id": "ver_hub_in_process", "version": "1.0.0"},
                "expected": "passed",
                "evidence_ref": HUB_TEST_DOUBLE_EVIDENCE_REF,
            }
        ],
    }
    step = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=cap,
        step_id="step_tamper",
        call_role="preview",
        op=op,
        resource_scope=r_scope,
        argument_template=business_content,
        completion_condition={"completion_criteria": tamper_goal["completion_criteria"]},
    )
    envelope = plan_task_payload(plan, step)
    with scoped_connector_registry(registry):
        task = _submit_task_impl(
            session,
            requester=requester,
            idempotency_key=f"idem_{uuid.uuid4().hex[:20]}",
            goal=tamper_goal,
            owner=owner,
            executor=requester,
            approver=approver,
            summary="Hub tamper test",
            sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
            execution_mode="governed_resource_access",
            dispatch_mode="background",
            resource_scope=r_scope,
            requested_capabilities=("hubtamper.read@1.0.0",),
            payload=envelope,
            policy_set_id=policy.policy_set_id,
            policy_version=policy.version,
            auth_source=actor.auth_source.to_task_binding(),
            request_record_id=req.id,
            business_operation_id=op.id,
            business_content=business_content,
            call_role="preview",
            _plan_step_ref=_make_plan_step_ref(
                plan_row_id=plan.id, step_row_id=step.id
            ),
            now=t0,
        )
    task.dispatch_mode = "online"
    tampered_env = {
        **envelope,
        "business_content": {"claim_id": "CLM-EVIL"},
    }
    task.payload = tampered_env
    task.payload_hash = payload_hash(tampered_env)
    session.commit()

    with pytest.raises(ApiError) as exc:
        execute_hub_task(
            session, actor=actor, task_id=task.task_id, registry=registry, now=t0
        )
    assert exc.value.code == "payload_hash_mismatch"
    assert called == []


def test_non_plan_direct_execution_writes_no_ledger(session: Session) -> None:
    t0 = datetime(2026, 12, 29, 13, 45, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, _caps, _svc = _setup_world(session)
    task = submit_task(
        session,
        requester=requester,
        idempotency_key=f"idem_{uuid.uuid4().hex[:20]}",
        goal=_base_goal("Plain task"),
        owner=owner,
        executor=requester,
        approver=approver,
        summary="Plain task",
        execution_mode="governed_resource_access",
        dispatch_mode="background",
        resource_scope=scope("self"),
        requested_capabilities=("expense.read@1.0.0",),
        policy_set_id=policy.policy_set_id,
        policy_version=policy.version,
        now=t0,
    )
    task, wid, ft = _dispatch_ready_task(session, task=task, actor=requester, now=t0)
    recheck_execution(
        session,
        task_id=task.task_id,
        actor=requester,
        capability="expense.read@1.0.0",
        call_id="call_nonplan_0001",
        worker_id=wid,
        fencing_token=ft,
        now=t0,
    )
    session.commit()
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(PlanBudgetLedger.task_id == task.task_id)
        )
        is None
    )


# ---------------------------------------------------------------------------
# Real PostgreSQL concurrency tests
# ---------------------------------------------------------------------------


def _run_concurrent_recheck(
    engine: Engine,
    *,
    task_id: str,
    employee_id: int,
    capability: str,
    call_id: str,
    worker_id: str,
    fencing_token: int,
    now: datetime,
    barrier: threading.Barrier,
    results: dict[str, Any],
    key: str,
) -> None:
    try:
        with Session(engine) as sess:
            actor = resolve_employee_principal(sess, employee_id=employee_id)
            barrier.wait(timeout=10)
            recheck_execution(
                sess,
                task_id=task_id,
                actor=actor,
                capability=capability,
                call_id=call_id,
                worker_id=worker_id,
                fencing_token=fencing_token,
                now=now,
            )
            sess.commit()
            results[key] = "ok"
    except TaskError as exc:
        results[key] = exc.reason_code
    except Exception as exc:  # pragma: no cover - surfaced in assertion
        results[key] = f"unexpected:{type(exc).__name__}:{exc}"


def test_concurrent_budget_race_allows_only_one_call(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 14, 0, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, tag="race_budget", now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        step_count=2,
        budget_max_calls=1,
        budget_max_cost_units=Decimal("10.000000"),
        activated_at=t0,
    )
    op1 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "R1"}, now=t0
    )
    op2 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "R2"}, now=t0
    )
    s1 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_1",
        step_order=0,
        op=op1,
        argument_template={"claim_id": "R1"},
        estimated_cost_units=Decimal("6.000000"),
    )
    s2 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_2",
        step_order=1,
        op=op2,
        argument_template={"claim_id": "R2"},
        estimated_cost_units=Decimal("6.000000"),
    )
    t1 = _submit_plan_task(
        session,
        plan=plan,
        step=s1,
        req=req,
        op=op1,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    t2 = _submit_plan_task(
        session,
        plan=plan,
        step=s2,
        req=req,
        op=op2,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    t1, w1, f1 = _dispatch_ready_task(session, task=t1, actor=requester, now=t0)
    t2, w2, f2 = _dispatch_ready_task(session, task=t2, actor=requester, now=t0)
    session.commit()

    barrier = threading.Barrier(2)
    results: dict[str, Any] = {}
    th1 = threading.Thread(
        target=_run_concurrent_recheck,
        kwargs={
            "engine": engine,
            "task_id": t1.task_id,
            "employee_id": org.employee.id,
            "capability": "expense.read@1.0.0",
            "call_id": "call_race_b_0001",
            "worker_id": w1,
            "fencing_token": f1,
            "now": t0,
            "barrier": barrier,
            "results": results,
            "key": "t1",
        },
    )
    th2 = threading.Thread(
        target=_run_concurrent_recheck,
        kwargs={
            "engine": engine,
            "task_id": t2.task_id,
            "employee_id": org.employee.id,
            "capability": "expense.read@1.0.0",
            "call_id": "call_race_b_0002",
            "worker_id": w2,
            "fencing_token": f2,
            "now": t0,
            "barrier": barrier,
            "results": results,
            "key": "t2",
        },
    )
    th1.start()
    th2.start()
    th1.join(timeout=15)
    th2.join(timeout=15)

    assert sorted(results.values()) == ["budget_exceeded", "ok"]
    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger).where(PlanBudgetLedger.request_id == req.id)
        ).all()
    )
    assert len(ledger_rows) == 1
    loser_task_id = t2.task_id if results["t1"] == "ok" else t1.task_id
    loser_task = session.scalar(select(Task).where(Task.task_id == loser_task_id))
    assert loser_task is not None
    loser_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == loser_task.grant_id)
    )
    assert loser_grant is not None and loser_grant.status == "active"
    assert int(loser_grant.usage["calls_consumed"]) == 0


def test_concurrent_same_call_id_allows_only_one(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 14, 30, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, tag="race_call", now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        step_count=2,
        budget_max_calls=5,
        budget_max_cost_units=Decimal("100.000000"),
        activated_at=t0,
    )
    op1 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "C1"}, now=t0
    )
    op2 = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "C2"}, now=t0
    )
    s1 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_1",
        step_order=0,
        op=op1,
        argument_template={"claim_id": "C1"},
    )
    s2 = _create_step(
        session,
        plan=plan,
        svc=svc,
        cap=caps["expense.read@1.0.0"],
        step_id="step_2",
        step_order=1,
        op=op2,
        argument_template={"claim_id": "C2"},
    )
    t1 = _submit_plan_task(
        session,
        plan=plan,
        step=s1,
        req=req,
        op=op1,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    t2 = _submit_plan_task(
        session,
        plan=plan,
        step=s2,
        req=req,
        op=op2,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    t1, w1, f1 = _dispatch_ready_task(session, task=t1, actor=requester, now=t0)
    t2, w2, f2 = _dispatch_ready_task(session, task=t2, actor=requester, now=t0)
    session.commit()

    barrier = threading.Barrier(2)
    results: dict[str, Any] = {}
    th1 = threading.Thread(
        target=_run_concurrent_recheck,
        kwargs={
            "engine": engine,
            "task_id": t1.task_id,
            "employee_id": org.employee.id,
            "capability": "expense.read@1.0.0",
            "call_id": "call_same_race_01",
            "worker_id": w1,
            "fencing_token": f1,
            "now": t0,
            "barrier": barrier,
            "results": results,
            "key": "t1",
        },
    )
    th2 = threading.Thread(
        target=_run_concurrent_recheck,
        kwargs={
            "engine": engine,
            "task_id": t2.task_id,
            "employee_id": org.employee.id,
            "capability": "expense.read@1.0.0",
            "call_id": "call_same_race_01",
            "worker_id": w2,
            "fencing_token": f2,
            "now": t0,
            "barrier": barrier,
            "results": results,
            "key": "t2",
        },
    )
    th1.start()
    th2.start()
    th1.join(timeout=15)
    th2.join(timeout=15)

    assert sorted(results.values()) == ["ok", "replay_detected"]
    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == "call_same_race_01")
        ).all()
    )
    assert len(ledger_rows) == 1
    loser_task_id = t2.task_id if results["t1"] == "ok" else t1.task_id
    loser_task = session.scalar(select(Task).where(Task.task_id == loser_task_id))
    assert loser_task is not None
    loser_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == loser_task.grant_id)
    )
    assert loser_grant is not None and loser_grant.status == "active"
    assert int(loser_grant.usage["calls_consumed"]) == 0


# ---------------------------------------------------------------------------
# Request input_revision exact match & plan-level ClarificationQuestion gates
# ---------------------------------------------------------------------------


def _add_clarification(
    session: Session,
    *,
    req: HubRequest,
    requester: GovernancePrincipal,
    scope_kind: str,
    plan_revision: int,
    status: str,
    issued_at: datetime,
    expires_at: datetime,
    task: Task | None = None,
) -> ClarificationQuestion:
    q = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:16]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=requester.principal_id,
        requester_employee_id=int(requester.employee_id),
        scope=scope_kind,
        plan_revision=plan_revision,
        task_id=task.task_id if scope_kind == "task" and task is not None else None,
        task_state_revision=(
            task.state_revision if scope_kind == "task" and task is not None else None
        ),
        task_payload_hash=(
            task.payload_hash if scope_kind == "task" and task is not None else None
        ),
        prompt="Clarify target department code.",
        field_schema={
            "department_code": {
                "type": "string",
                "label": "Department",
                "required": True,
            }
        },
        allowed_fields=["department_code"],
        status=status,
        issued_at=issued_at,
        expires_at=expires_at,
        answered_by_principal_id=(
            requester.principal_id if status == "answered" else None
        ),
        answered_at=issued_at if status == "answered" else None,
        answer_summary=(
            {"fields": ["department_code"], "field_count": 1}
            if status == "answered"
            else None
        ),
        answer_hash=(
            payload_hash({"department_code": "ENG"})
            if status == "answered"
            else None
        ),
        result_input_revision=(
            req.input_revision
            if status == "answered" and scope_kind == "plan"
            else None
        ),
        result_plan_revision=(
            req.plan_revision
            if status == "answered" and scope_kind == "plan"
            else None
        ),
    )
    session.add(q)
    session.flush()
    return q


def _insert_versioned_request(
    session: Session,
    *,
    org: Org,
    requester: GovernancePrincipal,
    tag: str,
    input_revision: int,
    plan_revision: int,
    now: datetime,
) -> HubRequest:
    normalized_input = {"action": "plan_exec_test", "tag": tag}
    req = HubRequest(
        request_id=f"req_{uuid.uuid4().hex[:24]}",
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        requester_employee_id=org.employee.id,
        source="hub_api",
        idempotency_key=f"idem-req-{tag}-{uuid.uuid4().hex[:8]}",
        input_hash=canonical_request_input_hash(normalized_input),
        normalized_input=normalized_input,
        input_revision=input_revision,
        plan_revision=plan_revision,
        input_versions=[],
        status="accepted",
        created_at=now,
        updated_at=now,
    )
    session.add(req)
    session.flush()
    return req


def _stage_dispatched_fixture(
    session: Session,
    *,
    task: Task,
    execution_ref: str,
    now: datetime,
) -> None:
    """Low-level test fixture to stage a submitted queued task as dispatched."""
    session.add(
        TaskAttempt(
            task_id=task.task_id,
            attempt_number=1,
            state="dispatched",
            started_at=now,
            execution_ref=execution_ref,
        )
    )
    task.state = "dispatched"
    task.attempt = 1
    task.execution_ref = execution_ref
    task.state_revision += 1
    task.updated_at = now
    session.flush()


def test_input_revision_exact_match_enforced(session: Session) -> None:
    t0 = datetime(2026, 12, 29, 15, 0, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _create_request(session, org=org, requester=requester, tag="inrev", now=t0)
    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        revision=1,
        input_revision=1,
        activated_at=t0,
    )
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-IR"}, now=t0
    )
    step = _create_step(session, plan=plan, svc=svc, cap=caps["expense.read@1.0.0"], op=op)
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    claim = claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="w_inrev",
        execution_mode="governed_resource_access",
        now=t0,
    )
    session.commit()

    # Baseline exact match passes on assert_plan_ready and start_attempt.
    assert_plan_ready(session, plan=plan, step=step, now=t0)
    start_attempt(
        session,
        task_id=task.task_id,
        actor=requester,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_inrev_ok",
        now=t0,
    )
    session.commit()

    # Stale plan.input_revision < req.input_revision using an independent request
    # inserted directly at input_revision=2/plan_revision=2 (never mutating requests
    # version columns or bumping revisions after task creation).
    req_stale = _insert_versioned_request(
        session,
        org=org,
        requester=requester,
        tag="inrev_stale",
        input_revision=2,
        plan_revision=2,
        now=t0,
    )
    plan_stale = _create_plan(
        session,
        org=org,
        req=req_stale,
        requester=requester,
        owner=owner,
        revision=1,
        input_revision=1,
        activated_at=t0,
    )
    op_stale = _make_op(
        session,
        org=org,
        svc=svc,
        req=req_stale,
        business_content={"claim_id": "CLM-STALE"},
        now=t0,
    )
    step_stale = _create_step(
        session, plan=plan_stale, svc=svc, cap=caps["expense.read@1.0.0"], op=op_stale
    )
    task_stale = _submit_plan_task(
        session,
        plan=plan_stale,
        step=step_stale,
        req=req_stale,
        op=op_stale,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    claim_stale = claim_specific_task(
        session,
        task_id=task_stale.task_id,
        worker_id="w_inrev_stale",
        execution_mode="governed_resource_access",
        now=t0,
    )
    stale_task_id = task_stale.task_id
    stale_grant_id = task_stale.grant_id
    stale_worker_id = claim_stale.lease.worker_id
    stale_fencing_token = claim_stale.lease.fencing_token
    session.commit()

    with pytest.raises(TaskError) as exc_stale:
        assert_plan_ready(session, plan=plan_stale, step=step_stale, now=t0)
    assert exc_stale.value.reason_code == "decision_revision_stale"
    assert exc_stale.value.context.get("reason") == "input_revision_mismatch"

    with pytest.raises(TaskError) as exc_start_stale:
        start_attempt(
            session,
            task_id=stale_task_id,
            actor=requester,
            worker_id=stale_worker_id,
            fencing_token=stale_fencing_token,
            execution_ref="exec_inrev_stale",
            now=t0,
        )
    assert exc_start_stale.value.reason_code == "grant_scope_mismatch"
    session.rollback()

    # Stage the submitted stale-input task as dispatched via a low-level fixture
    # (no triggers disabled) to verify PEP recheck_execution rejects it as well.
    task_stale = session.scalar(select(Task).where(Task.task_id == stale_task_id))
    assert task_stale is not None
    _stage_dispatched_fixture(
        session,
        task=task_stale,
        execution_ref="exec_inrev_stale_rc",
        now=t0,
    )
    session.commit()

    with pytest.raises(TaskError) as exc_recheck_stale:
        recheck_execution(
            session,
            task_id=stale_task_id,
            actor=requester,
            capability="expense.read@1.0.0",
            call_id="call_inrev_stale",
            worker_id=stale_worker_id,
            fencing_token=stale_fencing_token,
            now=t0,
        )
    assert exc_recheck_stale.value.reason_code == "grant_scope_mismatch"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == stale_grant_id)
    )
    assert grant is not None and int(grant.usage["calls_consumed"]) == 0
    assert (
        session.scalar(
            select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == "call_inrev_stale")
        )
        is None
    )

    # Higher plan.input_revision > req.input_revision is blocked at DB insert by
    # plans_insert_guard and also rejected by assert_plan_ready (defense in depth).
    # (verify_plan_execution re-reads persisted plans/requests, where DB triggers
    # forbid input_revision > req.input_revision and already cover != via stale.)
    req_hi = _create_request(session, org=org, requester=requester, tag="inrev_hi", now=t0)
    with pytest.raises(DBAPIError, match="exceeds request input_revision"):
        with session.begin_nested():
            _create_plan(
                session,
                org=org,
                req=req_hi,
                requester=requester,
                owner=owner,
                revision=1,
                input_revision=2,
                activated_at=t0,
            )

    plan_hi = _create_plan(
        session,
        org=org,
        req=req_hi,
        requester=requester,
        owner=owner,
        revision=1,
        input_revision=1,
        activated_at=t0,
    )
    op_hi = _make_op(
        session, org=org, svc=svc, req=req_hi, business_content={"claim_id": "CLM-HI"}, now=t0
    )
    step_hi = _create_step(
        session, plan=plan_hi, svc=svc, cap=caps["expense.read@1.0.0"], op=op_hi
    )
    session.commit()

    plan_hi_detached = Plan(
        id=plan_hi.id,
        plan_id=plan_hi.plan_id,
        company_id=plan_hi.company_id,
        request_id=plan_hi.request_id,
        revision=plan_hi.revision,
        input_revision=2,
        plan_hash=plan_hi.plan_hash,
        canonical_plan=dict(plan_hi.canonical_plan),
        requester_principal_id=plan_hi.requester_principal_id,
        requester_employee_id=plan_hi.requester_employee_id,
        owner_principal_id=plan_hi.owner_principal_id,
        owner_employee_id=plan_hi.owner_employee_id,
        deadline_at=plan_hi.deadline_at,
        budget_max_steps=plan_hi.budget_max_steps,
        budget_max_calls=plan_hi.budget_max_calls,
        budget_max_cost_units=plan_hi.budget_max_cost_units,
        budget_max_runtime_seconds=plan_hi.budget_max_runtime_seconds,
        step_count=plan_hi.step_count,
        revision_state=plan_hi.revision_state,
        status=plan_hi.status,
        activated_at=plan_hi.activated_at,
    )
    with pytest.raises(TaskError) as exc_hi_ready:
        assert_plan_ready(session, plan=plan_hi_detached, step=step_hi, now=t0)
    assert exc_hi_ready.value.reason_code == "decision_revision_stale"
    assert exc_hi_ready.value.context.get("reason") == "input_revision_mismatch"


def test_plan_clarification_blocks_readiness_on_request_plan_revision(
    engine: Engine, session: Session
) -> None:
    t0 = datetime(2026, 12, 29, 15, 30, 0, tzinfo=UTC)
    org, policy, requester, owner, approver, caps, svc = _setup_world(session)
    req = _insert_versioned_request(
        session,
        org=org,
        requester=requester,
        tag="clarq",
        input_revision=2,
        plan_revision=3,  # Intentionally differs from execution Plan.revision (1).
        now=t0,
    )

    plan = _create_plan(
        session,
        org=org,
        req=req,
        requester=requester,
        owner=owner,
        revision=1,
        input_revision=2,
        activated_at=t0,
    )
    op = _make_op(
        session, org=org, svc=svc, req=req, business_content={"claim_id": "CLM-CQ"}, now=t0
    )
    step = _create_step(session, plan=plan, svc=svc, cap=caps["expense.read@1.0.0"], op=op)
    task = _submit_plan_task(
        session,
        plan=plan,
        step=step,
        req=req,
        op=op,
        requester=requester,
        owner=owner,
        approver=approver,
        policy=policy,
        now=t0,
    )
    claim = claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="w_clarq",
        execution_mode="governed_resource_access",
        now=t0,
    )

    # Non-blocking questions: stale req.plan_revision, expired, cancelled, answered, task-scoped.
    _add_clarification(
        session,
        req=req,
        requester=requester,
        scope_kind="plan",
        plan_revision=2,
        status="pending",
        issued_at=t0 - timedelta(seconds=10),
        expires_at=t0 + timedelta(seconds=60),
    )
    _add_clarification(
        session,
        req=req,
        requester=requester,
        scope_kind="plan",
        plan_revision=3,
        status="pending",
        issued_at=t0 - timedelta(seconds=60),
        expires_at=t0,
    )
    _add_clarification(
        session,
        req=req,
        requester=requester,
        scope_kind="plan",
        plan_revision=3,
        status="cancelled",
        issued_at=t0 - timedelta(seconds=10),
        expires_at=t0 + timedelta(seconds=60),
    )
    _add_clarification(
        session,
        req=req,
        requester=requester,
        scope_kind="plan",
        plan_revision=3,
        status="answered",
        issued_at=t0 - timedelta(seconds=10),
        expires_at=t0 + timedelta(seconds=60),
    )
    _add_clarification(
        session,
        req=req,
        requester=requester,
        scope_kind="task",
        plan_revision=3,
        status="pending",
        issued_at=t0 - timedelta(seconds=10),
        expires_at=t0 + timedelta(seconds=60),
        task=task,
    )
    session.commit()

    locked_req_or_clar: list[str] = []

    def _for_update_guard(_conn, _cursor, statement: str, _params, _ctx, _many) -> None:
        upper = statement.upper()
        if "FOR UPDATE" not in upper:
            return
        for table in ("REQUESTS", "CLARIFICATION_QUESTIONS"):
            if f"FROM {table}" in upper or f"FROM PUBLIC.{table}" in upper:
                locked_req_or_clar.append(table.lower())

    event.listen(engine, "before_cursor_execute", _for_update_guard)
    try:
        assert_plan_ready(session, plan=plan, step=step, now=t0)

        # Active unexpired plan-level question at req.plan_revision=3 blocks readiness
        # even though execution Plan.revision=1.
        blocking = _add_clarification(
            session,
            req=req,
            requester=requester,
            scope_kind="plan",
            plan_revision=3,
            status="pending",
            issued_at=t0 - timedelta(seconds=10),
            expires_at=t0 + timedelta(seconds=60),
        )
        session.commit()

        with pytest.raises(TaskError) as exc_ready:
            assert_plan_ready(session, plan=plan, step=step, now=t0)
        assert exc_ready.value.reason_code == "required_input_missing"
        assert exc_ready.value.context.get("reason") == "plan_clarification_pending"
        assert exc_ready.value.context.get("question_id") == blocking.question_id
        assert exc_ready.value.context.get("request_plan_revision") == 3

        with pytest.raises(TaskError) as exc_start:
            start_attempt(
                session,
                task_id=task.task_id,
                actor=requester,
                worker_id=claim.lease.worker_id,
                fencing_token=claim.lease.fencing_token,
                execution_ref="exec_clarq_blocked",
                now=t0,
            )
        assert exc_start.value.reason_code == "required_input_missing"
        session.rollback()

        # Cancel blocker -> start_attempt succeeds; re-add blocker -> recheck_execution blocked.
        blocking_row = session.scalar(
            select(ClarificationQuestion).where(
                ClarificationQuestion.question_id == blocking.question_id
            )
        )
        assert blocking_row is not None
        blocking_row.status = "cancelled"
        session.commit()

        task = start_attempt(
            session,
            task_id=task.task_id,
            actor=requester,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref="exec_clarq_ok",
            now=t0,
        )
        session.commit()

        _add_clarification(
            session,
            req=req,
            requester=requester,
            scope_kind="plan",
            plan_revision=3,
            status="pending",
            issued_at=t0 - timedelta(seconds=5),
            expires_at=t0 + timedelta(seconds=60),
        )
        session.commit()

        with pytest.raises(TaskError) as exc_recheck:
            recheck_execution(
                session,
                task_id=task.task_id,
                actor=requester,
                capability="expense.read@1.0.0",
                call_id="call_clarq_blk",
                worker_id=claim.lease.worker_id,
                fencing_token=claim.lease.fencing_token,
                now=t0,
            )
        assert exc_recheck.value.reason_code == "required_input_missing"
        grant = session.scalar(
            select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
        )
        assert grant is not None and int(grant.usage["calls_consumed"]) == 0
        assert (
            session.scalar(
                select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == "call_clarq_blk")
            )
            is None
        )
    finally:
        event.remove(engine, "before_cursor_execute", _for_update_guard)

    assert locked_req_or_clar == []
