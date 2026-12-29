"""Real-PostgreSQL tests for P4-1 (#198) plan step dispatch and submission guard."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.hub_auth import HubActor, HubAuthorizationSource
from app.api.hub_service import (
    HUB_IN_PROCESS_CRITERION_ID,
    HUB_IN_PROCESS_VERIFIER_ID,
    HUB_IN_PROCESS_VERIFIER_VERSION,
    HUB_TEST_DOUBLE_EVIDENCE_REF,
    execute_hub_task,
)
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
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
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
    resolve_service_principal,
    system_recovery_principal,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding
from app.identity.seed import seed_permission_catalog
from app.plans.clarifications import (
    answer_clarification_question,
    create_clarification_question,
)
from app.plans.dispatch import dispatch_step_task
from app.plans.execution import lock_plan_execution, plan_task_payload
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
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
from app.security.decisions.config import hub_decision_channel_type
from app.tasks._service.submission import _make_plan_step_ref, _submit_task_impl
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation, TaskLease
from app.tasks.service import (
    acquire_recovery_lease,
    confirm_task,
    mark_running,
    recheck_execution,
    reconcile_task,
    record_approval,
    record_attempt_result,
    start_attempt,
    submit_task,
)
from app.tasks.worker import claim_task, release_lease
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import (
    Org,
    alembic_config,
    make_org,
    make_service_identity,
    publish_policy,
)

_TRUNCATE_SQL = (
    "TRUNCATE TABLE "
    "plan_budget_ledger, plan_step_tasks, plan_steps, plans, "
    "clarification_questions, business_operation_tasks, business_operations, "
    "requests, hub_tokens, dispatch_capability_companies, dispatch_capabilities, "
    "dispatch_service_companies, dispatch_services, audit_events, "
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
        conn.execute(text(_TRUNCATE_SQL))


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


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _goal(summary: str = "Create voucher draft") -> dict[str, Any]:
    return {
        "summary": summary,
        "completion_criteria": [
            {
                "criterion_id": HUB_IN_PROCESS_CRITERION_ID,
                "type": "verifier_result",
                "verifier": {
                    "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
                    "version": HUB_IN_PROCESS_VERIFIER_VERSION,
                },
                "expected": "passed",
                "evidence_ref": HUB_TEST_DOUBLE_EVIDENCE_REF,
            }
        ],
    }


def _scope_for(service_key: str) -> dict[str, Any]:
    slug = service_key.replace(".", "_").replace("-", "_")[:58]
    return {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": [f"conn_{slug}"],
        "data_classifications": ["internal"],
        "exclude_resource_ids": [],
    }


def _make_test_registry(
    adapter_id: str,
    version: str = "1.0.0",
    *,
    read_only: bool = False,
) -> ConnectorRegistry:
    registry = ConnectorRegistry()
    ops = frozenset({"voucher.read"} if read_only else {"voucher.create"})

    def _handler(
        _session: Session, ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        return InProcessExecutionResult(
            result_ref=f"result_p41_{uuid.uuid4().hex[:12]}",
            evidence_refs=(HUB_TEST_DOUBLE_EVIDENCE_REF,),
            business_state="draft_created",
            output={
                "voucher_id": "vch_test_001",
                "invoice_id": ctx.payload.get("invoice_id"),
            },
            business_resource_ref="voucher:vch_test_001",
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            side_effect_disposition=(
                SideEffectDisposition.NONE
                if read_only
                else SideEffectDisposition.PRESENT
            ),
        )

    registry.register(
        InProcessAdapterSpec(
            adapter_id=adapter_id,
            version=version,
            operations=ops,
            description="P4-1 synthetic finance test double",
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        ),
        handler=_handler,
    )
    return registry


def _publish_service_and_cap(
    session: Session,
    *,
    company_id: int,
    approver_employee_id: int,
    service_key: str,
    tool_contract_id: str,
    tool_contract_version: str = "1.0.0",
    read_only: bool = False,
    driver_kind: str = "internal_in_process",
) -> tuple[DispatchService, DispatchCapability, ConnectorRegistry]:
    adapter_id = f"adapter.{service_key.replace('-', '_')}"
    registry = _make_test_registry(adapter_id, read_only=read_only)
    if driver_kind == "internal_in_process":
        svc_decl: dict[str, Any] = {
            "service_key": service_key,
            "name": f"Internal {service_key}",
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
        }
        cap_decl: dict[str, Any] = {
            "input_schema": {
                "type": "object",
                "properties": {
                    "invoice_id": {"type": "string"},
                    "amount": {"type": "number"},
                },
                "required": ["invoice_id", "amount"],
                "additionalProperties": False,
            },
            "output_schema": {
                "type": "object",
                "properties": {"status": {"type": "string"}},
                "required": ["status"],
            },
            "internal_operation": "voucher.read" if read_only else "voucher.create",
            "response_size_limit": {"max_bytes": 65536},
            "risk": {
                "level": "low" if read_only else "medium",
                "side_effects": ["read_only"] if read_only else ["write"],
            },
            "required_permissions": [],
            "confirmation_policy": "none" if read_only else "confirm_and_approve",
            "timeout": {"seconds": 300},
            "budget": {"max_calls": 5, "max_cost_units": 100},
            "hooks": {
                "idempotency": {
                    "strategy": "key_fields",
                    "fields": ["invoice_id"],
                },
                "reconciliation": {"strategy": "record_lookup"},
                "verification": {"strategy": "response_schema"},
            },
            "compensation": None,
            "direct_bypass_risk": {
                "declared": False,
                "description": "In-process test double with no direct external path",
                "mitigation": "Dispatched exclusively through Hub governance",
            },
        }
        resolver: FakeResolver | None = None
    else:
        resolver = FakeResolver()
        svc_decl = service_declaration(service_key=service_key)
        cap_decl = capability_declaration(
            input_schema={
                "type": "object",
                "properties": {
                    "invoice_id": {"type": "string"},
                    "amount": {"type": "number"},
                },
                "required": ["invoice_id", "amount"],
                "additionalProperties": False,
            },
            request_template={
                "method": "POST",
                "path": "/vouchers",
                "headers": {"Accept": "application/json"},
            },
            risk={"level": "medium", "side_effects": ["write"]},
            required_permissions=[],
            confirmation_policy="confirm_and_approve",
            hooks={
                "idempotency": {
                    "strategy": "key_fields",
                    "fields": ["invoice_id"],
                },
                "reconciliation": {"strategy": "record_lookup"},
                "verification": {"strategy": "response_schema"},
            },
        )

    with scoped_connector_registry(registry):
        svc = register_service(
            session,
            svc_decl,
            actor_id=approver_employee_id,
        )
        svc = verify_service(
            session,
            svc.id,
            actor_id=approver_employee_id,
            resolver=resolver,
        )
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=approver_employee_id,
            company_ids=[company_id],
            expected_contract_hash=svc.contract_hash,
        )
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
            declaration=cap_decl,
            actor_id=approver_employee_id,
        )
        cap = verify_capability(
            session, cap.id, actor_id=approver_employee_id, resolver=resolver
        )
        cap = publish_capability(
            session,
            cap.id,
            approver_employee_id=approver_employee_id,
            company_ids=[company_id],
            expected_contract_hash=cap.tool_contract_hash,
        )
    return svc, cap, registry


def _build_hub_actor(
    session: Session,
    *,
    org: Org,
    employee_id: int,
    scopes: tuple[str, ...] = ("hub.read", "hub.write"),
    now: datetime,
) -> tuple[HubActor, int]:
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=employee_id,
        scopes=scopes,
        ttl=3600,
        now=now,
    )
    gov = resolve_employee_principal(
        session,
        employee_id=employee_id,
        identity_assurance="verified_signed_token",
        principal_type="person",
    )
    auth_src = HubAuthorizationSource(
        source_kind="hub_token",
        company_id=org.company.id,
        employee_id=employee_id,
        token_id=issued.token_id,
        audience="hub",
        scopes=tuple(issued.scopes),
        expires_at=issued.expires_at,
    )
    return (
        HubActor(
            identity=Principal(employee_id=employee_id, company_id=org.company.id),
            governance=gov,
            auth_source=auth_src,
            request_id=f"hubreq_{uuid.uuid4().hex[:16]}",
        ),
        issued.token_id,
    )


def _setup_world(
    session: Session,
    *,
    service_key: str | None = None,
    read_only_cap: bool = False,
    driver_kind: str = "internal_in_process",
    budget_max_calls: int = 5,
    with_dependency: bool = False,
    with_independent_step: bool = False,
    deadline_at: datetime | None = None,
    with_source_token: bool = True,
    with_source_channel_binding: bool = False,
    owner_is_finance: bool = False,
    actor_scopes: tuple[str, ...] = ("hub.read", "hub.write"),
) -> dict[str, Any]:
    now = _utcnow()
    org = make_org(session)
    svc_key = service_key or f"finance_stub_{uuid.uuid4().hex[:8]}"
    cap_id = "expense.submit"
    cap_ref = f"{cap_id}@1.0.0"

    svc, cap, registry = _publish_service_and_cap(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        service_key=svc_key,
        tool_contract_id=cap_id,
        tool_contract_version="1.0.0",
        read_only=read_only_cap,
        driver_kind=driver_kind,
    )
    policy_rules = [
        {
            "rule_id": "plan_step_write",
            "capability": cap_ref,
            "required_permissions": [],
            "allowed_scope_types": ["connector"],
            "required_confirmation": not read_only_cap,
            "required_approval": not read_only_cap,
            "ttl_seconds": 900,
            "max_calls": 5,
            "max_runtime_seconds": 300,
        },
    ]
    policy = publish_policy(
        session,
        org,
        version="2.0.0",
        rules=policy_rules,
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type=hub_decision_channel_type(),
            external_user_id=f"oidc_{uuid.uuid4().hex[:12]}",
            verified_at=now,
            status="active",
        )
    )
    source_channel_binding_id: int | None = None
    if with_source_channel_binding:
        source_binding = EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="wechat",
            external_user_id=f"wx_{uuid.uuid4().hex[:12]}",
            verified_at=now,
            status="active",
        )
        session.add(source_binding)
        session.flush()
        source_channel_binding_id = source_binding.id
    actor, token_id = _build_hub_actor(
        session, org=org, employee_id=org.employee.id, scopes=actor_scopes, now=now
    )
    approver = resolve_employee_principal(session, employee_id=org.finance.id)
    admin_gov = resolve_employee_principal(session, employee_id=org.admin.id)

    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.principal_id,
        source="hub_api",
        idempotency_key=f"reqidem_{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "create_voucher_draft"},
        requester_employee_id=org.employee.id,
        source_channel_binding_id=source_channel_binding_id,
        source_token_id=token_id if with_source_token else None,
        now=now,
    )
    business_content = {"invoice_id": f"inv_{uuid.uuid4().hex[:8]}", "amount": 120.5}
    cleaned_content, op_fp = canonical_operation_fingerprint(business_content)
    op_res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=svc_key,
        action="voucher.create",
        business_content=cleaned_content,
        natural_id=business_content["invoice_id"],
        first_request_id=req_reg.request.id,
        now=now,
    )
    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    scope_doc = _scope_for(svc_key)
    step_count = 1 + int(with_dependency) + int(with_independent_step)
    plan = Plan(
        plan_id=plan_id,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        input_revision=1,
        plan_hash=payload_hash({"plan_id": plan_id, "step_count": step_count}),
        canonical_plan={"steps": step_count},
        requester_principal_id=actor.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=(
            approver.principal_id if owner_is_finance else actor.principal_id
        ),
        owner_employee_id=org.finance.id if owner_is_finance else org.employee.id,
        deadline_at=deadline_at,
        budget_max_steps=10,
        budget_max_calls=budget_max_calls,
        budget_max_cost_units=Decimal("100.000000"),
        budget_max_runtime_seconds=600,
        step_count=step_count,
        revision_state="active",
        status="running",
        activated_at=now,
        created_at=now,
        updated_at=now,
    )
    session.add(plan)
    session.flush()

    frozen_condition = {"completion_criteria": _goal()["completion_criteria"]}
    step1 = PlanStep(
        plan_row_id=plan.id,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        plan_id=plan.plan_id,
        revision=1,
        step_id="step_write",
        step_order=0,
        action_id="voucher.create",
        call_role="preview" if read_only_cap else "primary_write",
        service_id=svc.id,
        capability_id=cap.id,
        service_key=svc.service_key,
        tool_contract_id=cap.tool_contract_id,
        tool_contract_version=cap.tool_contract_version,
        tool_contract_hash=cap.tool_contract_hash,
        operation_id=op_res.operation.id,
        operation_key=op_res.operation.operation_key,
        operation_fingerprint=op_fp,
        depends_on=[],
        resource_scope=scope_doc,
        argument_template=dict(cleaned_content),
        completion_condition=frozen_condition,
        estimated_calls=2,
        estimated_cost_units=Decimal("10.000000"),
        timeout_seconds=300,
        created_at=now,
    )
    session.add(step1)
    steps = [step1]
    if with_dependency:
        step2 = PlanStep(
            plan_row_id=plan.id,
            company_id=org.company.id,
            request_id=req_reg.request.id,
            plan_id=plan.plan_id,
            revision=1,
            step_id="step_after",
            step_order=1,
            action_id="voucher.create",
            call_role="preview" if read_only_cap else "primary_write",
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            operation_id=op_res.operation.id,
            operation_key=op_res.operation.operation_key,
            operation_fingerprint=op_fp,
            depends_on=["step_write"],
            resource_scope=scope_doc,
            argument_template=dict(cleaned_content),
            completion_condition=frozen_condition,
            estimated_calls=1,
            estimated_cost_units=Decimal("5.000000"),
            timeout_seconds=300,
            created_at=now,
        )
        session.add(step2)
        steps.append(step2)
    if with_independent_step:
        spent_content = {"invoice_id": f"inv_{uuid.uuid4().hex[:8]}", "amount": 50.0}
        spent_cleaned, spent_op_fp = canonical_operation_fingerprint(spent_content)
        spent_op_res = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc.id,
            business_domain=svc_key,
            action="voucher.create",
            business_content=spent_cleaned,
            natural_id=spent_cleaned["invoice_id"],
            first_request_id=req_reg.request.id,
            now=now,
        )
        step_spent = PlanStep(
            plan_row_id=plan.id,
            company_id=org.company.id,
            request_id=req_reg.request.id,
            plan_id=plan.plan_id,
            revision=1,
            step_id="step_budget_spent",
            step_order=len(steps),
            action_id="voucher.create",
            call_role="preview" if read_only_cap else "primary_write",
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            operation_id=spent_op_res.operation.id,
            operation_key=spent_op_res.operation.operation_key,
            operation_fingerprint=spent_op_fp,
            depends_on=[],
            resource_scope=scope_doc,
            argument_template=dict(spent_cleaned),
            completion_condition=frozen_condition,
            estimated_calls=1,
            estimated_cost_units=Decimal("1.000000"),
            timeout_seconds=300,
            created_at=now,
        )
        session.add(step_spent)
        steps.append(step_spent)

    session.commit()
    return {
        "now": now,
        "org": org,
        "service": svc,
        "capability": cap,
        "capability_ref": cap_ref,
        "registry": registry,
        "policy": policy,
        "actor": actor,
        "token_id": token_id,
        "approver": approver,
        "admin": admin_gov,
        "request": req_reg.request,
        "operation": op_res.operation,
        "business_content": cleaned_content,
        "plan": plan,
        "step": step1,
        "steps": steps,
    }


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


def _drive_task_to_failed_none(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    now: datetime,
    call_id: str,
) -> datetime:
    """Drive awaiting_approval -> approved -> confirmed -> queued -> unknown -> failed(NONE)."""
    with scoped_connector_registry(w["registry"]):
        task = record_approval(
            session,
            task_id=task.task_id,
            actor=w["approver"],
            decision="approve",
            now=now,
        )
        assert task.state == "awaiting_confirmation"
        conf_id = _pending_confirmation_id(session, task.task_id)
        task = confirm_task(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            confirmation_id=conf_id,
            channel="web",
            now=now,
        )
        assert task.state == "queued"
        claim = claim_task(
            session,
            worker_id="worker-p41",
            actor=w["actor"].governance,
            execution_mode="governed_resource_access",
            lease_seconds=300,
            now=now,
        )
        assert claim is not None and claim.task.task_id == task.task_id
        start_attempt(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            execution_ref=f"exec_{uuid.uuid4().hex[:12]}",
            now=now,
        )
        recheck_execution(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            capability=w["capability_ref"],
            call_id=call_id,
            channel="web",
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            now=now,
        )
        mark_running(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            now=now,
        )
        record_attempt_result(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            outcome="lost",
            worker_id=claim.lease.worker_id,
            fencing_token=claim.lease.fencing_token,
            now=now,
        )
        later = now + timedelta(seconds=301)
        rec_lease = acquire_recovery_lease(
            session,
            task_id=task.task_id,
            actor=w["admin"],
            lease_seconds=300,
            now=later,
        )
        reconcile_task(
            session,
            task_id=task.task_id,
            actor=w["admin"],
            outcome="failed",
            stop_confirmed=True,
            evidence_refs=["evidence:p41:stopped"],
            side_effect_conclusion="NONE",
            side_effect_evidence_refs=["evidence:p41:no_side_effects"],
            call_id=call_id,
            attempt_number=1,
            operation_key=w["operation"].operation_key,
            operation_fingerprint=w["operation"].operation_fingerprint,
            worker_id=rec_lease.worker_id,
            fencing_token=rec_lease.fencing_token,
            now=later,
        )
        release_lease(
            session,
            task_id=task.task_id,
            worker_id=rec_lease.worker_id,
            fencing_token=rec_lease.fencing_token,
            now=later,
        )
    session.flush()
    return later


def test_dispatch_step_task_hub_actor_full_envelope_and_binding(session: Session) -> None:
    w = _setup_world(session)
    res = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=w["plan"].revision,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    session.commit()

    expected_envelope = plan_task_payload(w["plan"], w["step"])
    assert res.task.payload == expected_envelope
    assert res.task.payload_hash == payload_hash(expected_envelope)
    assert res.task.execution_mode == "governed_resource_access"
    assert res.task.dispatch_mode == "background"
    assert res.task.sla == {
        "confirmation_channel": "web",
        "decision_auth_source": "hub",
    }
    assert res.task.result["hub_authorization"]["source_kind"] == "hub_token"
    assert res.task.company_id == w["org"].company.id
    assert res.task.state == "awaiting_approval"
    assert res.binding.binding_status == "active"
    assert res.binding.task_id == res.task.task_id
    assert res.binding.replaces_binding_id is None

    op = session.get(BusinessOperation, w["operation"].id, populate_existing=True)
    assert op is not None
    assert op.status == "in_flight"
    assert op.active_writer_task_id == res.task.task_id
    op_links = list(
        session.scalars(
            select(BusinessOperationTask).where(
                BusinessOperationTask.operation_id == op.id
            )
        )
    )
    assert [link.task_id for link in op_links] == [res.task.task_id]

    # End-to-end compatibility with Hub execution path (approve -> confirm -> execute_hub_task).
    with scoped_connector_registry(w["registry"]):
        approved = record_approval(
            session,
            task_id=res.task.task_id,
            actor=w["approver"],
            decision="approve",
            now=w["now"],
        )
        assert approved.state == "awaiting_confirmation"
        confirmed = confirm_task(
            session,
            task_id=res.task.task_id,
            actor=w["actor"].governance,
            confirmation_id=_pending_confirmation_id(session, res.task.task_id),
            channel="web",
            now=w["now"],
        )
        assert confirmed.state == "queued"
        exec_res = execute_hub_task(
            session,
            actor=w["actor"],
            task_id=res.task.task_id,
            registry=w["registry"],
            now=w["now"],
        )
    session.commit()
    assert exec_res["state"] == "succeeded"
    op_done = session.get(BusinessOperation, w["operation"].id, populate_existing=True)
    assert op_done is not None and op_done.status == "succeeded"
    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger).where(PlanBudgetLedger.task_id == res.task.task_id)
        )
    )
    assert len(ledger_rows) == 1


def test_dispatch_rejects_advisory_non_internal_bad_sla_and_goal_mismatch(
    session: Session,
) -> None:
    w = _setup_world(session)

    with pytest.raises(TaskError) as adv_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            execution_mode="advisory",
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert adv_exc.value.reason_code == "unsupported_execution_mode"

    with pytest.raises(TaskError) as sla_ch_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            sla={"confirmation_channel": "wechat", "decision_auth_source": "hub"},
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert sla_ch_exc.value.reason_code == "task_confirmation_channel_mismatch"

    with pytest.raises(TaskError) as sla_auth_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            sla={"confirmation_channel": "web", "decision_auth_source": "nextcloud"},
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert sla_auth_exc.value.reason_code == "task_confirmation_channel_mismatch"

    swapped_goal = {
        "summary": "Create voucher draft",
        "completion_criteria": [
            {
                "criterion_id": "crit_other_step",
                "type": "verifier_result",
                "verifier": {"verifier_id": "ver_other_step", "version": "1.0.0"},
                "expected": "passed",
                "evidence_ref": "evidence:other:verified",
            }
        ],
    }
    with pytest.raises(TaskError) as goal_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=swapped_goal,
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert goal_exc.value.reason_code == "task_idempotency_conflict"

    # Non-internal HTTP template service is rejected.
    w_http = _setup_world(
        session, service_key="ext_http_stub", driver_kind="http_template"
    )
    with pytest.raises(TaskError) as http_exc:
        dispatch_step_task(
            session,
            plan_id=w_http["plan"].plan_id,
            revision=1,
            step_id=w_http["step"].step_id,
            actor=w_http["actor"],
            goal=_goal(),
            approver=w_http["approver"],
            policy_set_id=w_http["policy"].policy_set_id,
            policy_version=w_http["policy"].version,
            registry=w_http["registry"],
            now=w_http["now"],
        )
    assert http_exc.value.reason_code == "unsupported_execution_mode"
    assert session.scalars(select(PlanStepTask.id)).all() == []

    # Real HubActor against a request without any bound auth source is refused.
    w_noauth = _setup_world(session, with_source_token=False)
    with pytest.raises(TaskError) as noauth_exc:
        dispatch_step_task(
            session,
            plan_id=w_noauth["plan"].plan_id,
            revision=1,
            step_id=w_noauth["step"].step_id,
            actor=w_noauth["actor"],
            goal=_goal(),
            approver=w_noauth["approver"],
            policy_set_id=w_noauth["policy"].policy_set_id,
            policy_version=w_noauth["policy"].version,
            registry=w_noauth["registry"],
            now=w_noauth["now"],
        )
    assert noauth_exc.value.reason_code == "identity_unverified"
    assert noauth_exc.value.context.get("reason") == "request_auth_source_missing"


def test_dispatch_step_task_rejects_non_hub_actor_and_revoked_token(
    session: Session,
) -> None:
    w = _setup_world(session)
    svc_id = make_service_identity(
        session, owner=w["org"].employee, role_names=("employee",)
    )
    svc_principal = resolve_service_principal(session, service_identity_id=svc_id.id)
    runtime_principal = replace(svc_principal, principal_type="runtime")
    forged_service_hub_actor = HubActor(
        identity=w["actor"].identity,
        governance=svc_principal,
        auth_source=w["actor"].auth_source,
        request_id="hubreq_forged_service",
    )
    session.commit()

    # Raw person, recovery, same-org service, runtime, and forged HubActor are all refused.
    for bad_actor, explicit_source in (
        (w["actor"].governance, None),
        (system_recovery_principal(w["org"].company.id), None),
        (svc_principal, None),
        (svc_principal, w["actor"].auth_source.to_task_binding()),
        (runtime_principal, None),
        (forged_service_hub_actor, None),
    ):
        with pytest.raises(TaskError) as exc:
            dispatch_step_task(
                session,
                plan_id=w["plan"].plan_id,
                revision=1,
                step_id=w["step"].step_id,
                actor=bad_actor,  # type: ignore[arg-type]
                goal=_goal(),
                approver=w["approver"],
                auth_source=explicit_source,
                policy_set_id=w["policy"].policy_set_id,
                policy_version=w["policy"].version,
                registry=w["registry"],
                now=w["now"],
            )
        assert exc.value.reason_code == "task_unauthorized_actor"
        assert exc.value.context.get("reason") == "untrusted_plan_dispatch_caller"

    assert session.scalars(select(Task.task_id)).all() == []
    assert session.scalars(select(PlanStepTask.id)).all() == []

    # Real HubActor succeeds while its request-bound token is live.
    res = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    assert res.task.task_id.startswith("task_")

    # Revoking the request token blocks dispatch for the real HubActor.
    session.rollback()
    revoke_token(
        session,
        principal=Principal(employee_id=w["org"].admin.id, company_id=w["org"].company.id),
        token_id=w["token_id"],
        reason="security_test",
        now=w["now"],
    )
    session.commit()
    with pytest.raises(TaskError) as rev_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert rev_exc.value.reason_code == "identity_unverified"
    assert rev_exc.value.context.get("reason") == "token_revoked"
    assert session.scalars(select(Task.task_id)).all() == []
    assert session.scalars(select(PlanStepTask.id)).all() == []


def test_dispatch_rejects_cross_user_and_auth_source_replacement(
    session: Session,
) -> None:
    w = _setup_world(session)
    org = w["org"]
    now = w["now"]
    # Second token for the same requester.
    second_actor, _second_token_id = _build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=now
    )
    # Different employee in the same company (used for auth_source replacement).
    same_org_other_actor, _same_org_other_token_id = _build_hub_actor(
        session, org=org, employee_id=org.finance.id, now=now
    )
    # Verified channel binding for the same requester.
    chan_binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="wechat",
        external_user_id=f"wx_{uuid.uuid4().hex[:12]}",
        verified_at=now,
        status="active",
    )
    session.add(chan_binding)
    session.flush()
    chan_actor = HubActor(
        identity=Principal(employee_id=org.employee.id, company_id=org.company.id),
        governance=resolve_employee_principal(
            session,
            employee_id=org.employee.id,
            identity_assurance="verified_session",
            principal_type="person",
        ),
        auth_source=HubAuthorizationSource(
            source_kind="channel_binding",
            company_id=org.company.id,
            employee_id=org.employee.id,
            channel_type="wechat",
            channel_binding_id=chan_binding.id,
            scopes=("hub.read", "hub.write"),
        ),
        request_id="hubreq_channel_mismatch",
    )
    session.commit()

    # Cross-user (even plan owner in the same company, set at INSERT time) is refused.
    w_owner = _setup_world(session, owner_is_finance=True)
    owner_actor, _owner_token_id = _build_hub_actor(
        session,
        org=w_owner["org"],
        employee_id=w_owner["org"].finance.id,
        now=w_owner["now"],
    )
    session.commit()
    assert w_owner["plan"].owner_principal_id == owner_actor.principal_id
    assert w_owner["plan"].owner_employee_id == w_owner["org"].finance.id
    with pytest.raises(TaskError) as owner_exc:
        dispatch_step_task(
            session,
            plan_id=w_owner["plan"].plan_id,
            revision=1,
            step_id=w_owner["step"].step_id,
            actor=owner_actor,
            goal=_goal(),
            approver=w_owner["approver"],
            policy_set_id=w_owner["policy"].policy_set_id,
            policy_version=w_owner["policy"].version,
            registry=w_owner["registry"],
            now=w_owner["now"],
        )
    assert owner_exc.value.reason_code == "identity_unverified"
    assert owner_exc.value.context.get("reason") == "request_actor_mismatch"

    # Same requester presenting a different Hub token or channel binding is refused.
    for swapped_actor in (second_actor, chan_actor):
        with pytest.raises(TaskError) as swap_exc:
            dispatch_step_task(
                session,
                plan_id=w["plan"].plan_id,
                revision=1,
                step_id=w["step"].step_id,
                actor=swapped_actor,
                goal=_goal(),
                approver=w["approver"],
                policy_set_id=w["policy"].policy_set_id,
                policy_version=w["policy"].version,
                registry=w["registry"],
                now=now,
            )
        assert swap_exc.value.reason_code == "identity_unverified"
        assert swap_exc.value.context.get("reason") == "request_auth_source_mismatch"

    # Explicit auth_source replacement or scope tampering is refused.
    genuine_binding = w["actor"].auth_source.to_task_binding()
    for bad_source in (
        second_actor.auth_source.to_task_binding(),
        same_org_other_actor.auth_source.to_task_binding(),
        chan_actor.auth_source.to_task_binding(),
        {**genuine_binding, "scopes": ["hub.read"]},
        {**genuine_binding, "scope_ceiling": ["hub.read", "hub.write", "hub.admin"]},
    ):
        with pytest.raises(TaskError) as src_exc:
            dispatch_step_task(
                session,
                plan_id=w["plan"].plan_id,
                revision=1,
                step_id=w["step"].step_id,
                actor=w["actor"],
                goal=_goal(),
                approver=w["approver"],
                auth_source=bad_source,
                policy_set_id=w["policy"].policy_set_id,
                policy_version=w["policy"].version,
                registry=w["registry"],
                now=now,
            )
        assert src_exc.value.reason_code == "identity_unverified"
        assert src_exc.value.context.get("reason") == "auth_source_actor_mismatch"

    # Ambiguous request inserted with both source_token_id and source_channel_binding_id is refused.
    w_amb = _setup_world(session, with_source_channel_binding=True)
    with pytest.raises(TaskError) as amb_exc:
        dispatch_step_task(
            session,
            plan_id=w_amb["plan"].plan_id,
            revision=1,
            step_id=w_amb["step"].step_id,
            actor=w_amb["actor"],
            goal=_goal(),
            approver=w_amb["approver"],
            policy_set_id=w_amb["policy"].policy_set_id,
            policy_version=w_amb["policy"].version,
            registry=w_amb["registry"],
            now=w_amb["now"],
        )
    assert amb_exc.value.reason_code == "identity_unverified"
    assert amb_exc.value.context.get("reason") == "request_auth_source_ambiguous"

    assert session.scalars(select(Task.task_id)).all() == []
    assert session.scalars(select(PlanStepTask.id)).all() == []

    # Exact matching auth_source from the real requester HubActor succeeds.
    res = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        auth_source=genuine_binding,
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=now,
    )
    assert res.task.result["hub_authorization"]["token_id"] == w["token_id"]

    # Request bound at INSERT time to a hub.read-only token cannot dispatch a write step.
    w_ro = _setup_world(session, actor_scopes=("hub.read",))
    with pytest.raises(TaskError) as scope_exc:
        dispatch_step_task(
            session,
            plan_id=w_ro["plan"].plan_id,
            revision=1,
            step_id=w_ro["step"].step_id,
            actor=w_ro["actor"],
            goal=_goal(),
            approver=w_ro["approver"],
            policy_set_id=w_ro["policy"].policy_set_id,
            policy_version=w_ro["policy"].version,
            registry=w_ro["registry"],
            now=w_ro["now"],
        )
    assert scope_exc.value.reason_code == "identity_unverified"
    assert scope_exc.value.context.get("reason") == "scope_denied"


def test_submission_preserves_legacy_plan_context_and_encapsulates_plan_step_ref(
    session: Session,
) -> None:
    w = _setup_world(session)
    envelope = plan_task_payload(w["plan"], w["step"])

    # Legacy non-plan tasks may keep a business field named "plan_context".
    with scoped_connector_registry(w["registry"]):
        legacy_task = submit_task(
            session,
            requester=w["actor"].governance,
            idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
            goal=_goal("Legacy non-plan task with plan_context field"),
            owner=w["actor"].governance,
            executor=w["actor"].governance,
            approver=w["approver"],
            execution_mode="governed_resource_access",
            dispatch_mode="background",
            resource_scope=dict(w["step"].resource_scope),
            requested_capabilities=(w["capability_ref"],),
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            payload={"invoice_id": "legacy_001", "plan_context": {"note": "legacy"}},
            now=w["now"],
        )
        assert legacy_task.task_id.startswith("task_")
        assert legacy_task.payload["plan_context"] == {"note": "legacy"}
        assert session.scalar(select(PlanStepTask.id)) is None

        # Public submit_task must not accept internal _plan_step_ref kwarg.
        with pytest.raises(TypeError):
            submit_task(
                session,
                requester=w["actor"].governance,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                goal=_goal(),
                owner=w["actor"].governance,
                executor=w["actor"].governance,
                approver=w["approver"],
                sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
                execution_mode="governed_resource_access",
                dispatch_mode="background",
                resource_scope=dict(w["step"].resource_scope),
                requested_capabilities=(w["capability_ref"],),
                policy_set_id=w["policy"].policy_set_id,
                policy_version=w["policy"].version,
                payload=envelope,
                auth_source=w["actor"].auth_source.to_task_binding(),
                request_record_id=w["request"].id,
                business_operation_id=w["operation"].id,
                business_content=w["business_content"],
                call_role="primary_write",
                now=w["now"],
                _plan_step_ref=(w["plan"].id, w["step"].id),  # type: ignore[call-arg]
            )

        # Direct raw tuple passed as _plan_step_ref is refused without creating Task/binding.
        with pytest.raises(TaskError) as direct_exc:
            _submit_task_impl(
                session,
                requester=w["actor"].governance,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                goal=_goal(),
                owner=w["actor"].governance,
                executor=w["actor"].governance,
                approver=w["approver"],
                sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
                execution_mode="governed_resource_access",
                dispatch_mode="background",
                resource_scope=dict(w["step"].resource_scope),
                requested_capabilities=(w["capability_ref"],),
                policy_set_id=w["policy"].policy_set_id,
                policy_version=w["policy"].version,
                payload=envelope,
                auth_source=w["actor"].auth_source.to_task_binding(),
                request_record_id=w["request"].id,
                business_operation_id=w["operation"].id,
                business_content=w["business_content"],
                call_role="primary_write",
                now=w["now"],
                _plan_step_ref=(w["plan"].id, w["step"].id),  # type: ignore[arg-type]
            )
        assert direct_exc.value.reason_code == "task_unauthorized_actor"
        assert session.scalar(select(PlanStepTask.id)) is None

        plan_ref = _make_plan_step_ref(
            plan_row_id=w["plan"].id,
            step_row_id=w["step"].id,
            bound_at=w["now"],
        )
        base_kwargs: dict[str, Any] = {
            "requester": w["actor"].governance,
            "goal": _goal(),
            "owner": w["actor"].governance,
            "executor": w["actor"].governance,
            "approver": w["approver"],
            "sla": {"confirmation_channel": "web", "decision_auth_source": "hub"},
            "execution_mode": "governed_resource_access",
            "dispatch_mode": "background",
            "resource_scope": dict(w["step"].resource_scope),
            "requested_capabilities": (w["capability_ref"],),
            "policy_set_id": w["policy"].policy_set_id,
            "policy_version": w["policy"].version,
            "auth_source": w["actor"].auth_source.to_task_binding(),
            "request_record_id": w["request"].id,
            "business_operation_id": w["operation"].id,
            "business_content": w["business_content"],
            "call_role": "primary_write",
            "now": w["now"],
            "_plan_step_ref": plan_ref,
        }

        # Even on the internal plan path, extra metadata (incl. EXCLUDED_FINGERPRINT_KEYS) is refused.
        with pytest.raises(TaskError) as extra_exc:
            _submit_task_impl(
                session,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                payload={**envelope, "plan_revision": 99},
                **base_kwargs,
            )
        assert extra_exc.value.reason_code == "task_idempotency_conflict"

        # Tampered plan_context hash is refused.
        tampered = {
            "business_content": dict(envelope["business_content"]),
            "plan_context": {**envelope["plan_context"], "input_revision": 99},
        }
        with pytest.raises(TaskError) as tamper_exc:
            _submit_task_impl(
                session,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                payload=tampered,
                **base_kwargs,
            )
        assert tamper_exc.value.reason_code == "task_idempotency_conflict"

        # Plan path cannot downgrade to advisory or skip web/hub public decision SLA.
        with pytest.raises(TaskError) as mode_exc:
            _submit_task_impl(
                session,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                payload=envelope,
                **{**base_kwargs, "execution_mode": "advisory"},
            )
        assert mode_exc.value.reason_code == "unsupported_execution_mode"

        with pytest.raises(TaskError) as sla_exc:
            _submit_task_impl(
                session,
                idempotency_key=f"idem_{uuid.uuid4().hex[:24]}",
                payload=envelope,
                **{**base_kwargs, "sla": {}},
            )
        assert sla_exc.value.reason_code == "task_confirmation_channel_mismatch"
        assert session.scalar(select(PlanStepTask.id)) is None


def test_dispatch_rejects_unmet_dependency_budget_cross_company_and_online_b2(
    session: Session,
) -> None:
    # Unmet dependency & exhausted plan budget (checked by real assert_plan_ready).
    w = _setup_world(
        session,
        with_dependency=True,
        with_independent_step=True,
        budget_max_calls=1,
    )
    with pytest.raises(TaskError):
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id="step_after",
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )

    # Consume the plan's call budget through a real bound independent step.
    spent = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id="step_budget_spent",
        actor=w["actor"],
        goal=_goal("Budget-consuming step"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    with scoped_connector_registry(w["registry"]):
        record_approval(
            session,
            task_id=spent.task.task_id,
            actor=w["approver"],
            decision="approve",
            now=w["now"],
        )
        confirm_task(
            session,
            task_id=spent.task.task_id,
            actor=w["actor"].governance,
            confirmation_id=_pending_confirmation_id(session, spent.task.task_id),
            channel="web",
            now=w["now"],
        )
        spent_exec = execute_hub_task(
            session,
            actor=w["actor"],
            task_id=spent.task.task_id,
            registry=w["registry"],
            now=w["now"],
        )
    assert spent_exec["state"] == "succeeded"
    spent_ledger = list(
        session.scalars(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.task_id == spent.task.task_id
            )
        )
    )
    assert len(spent_ledger) == 1
    session.flush()
    with pytest.raises(TaskError) as budget_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert budget_exc.value.reason_code == "budget_exceeded"

    # Cross-company HubActor is refused.
    other_org = make_org(session)
    other_actor, _ = _build_hub_actor(
        session, org=other_org, employee_id=other_org.employee.id, now=w["now"]
    )
    with pytest.raises(TaskError) as cross_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=other_actor,
            goal=_goal(),
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert cross_exc.value.reason_code == "identity_unverified"

    # Online handoff / B2 dispatch mode is refused.
    with pytest.raises(TaskError) as online_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            dispatch_mode="online",
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert online_exc.value.reason_code == "unsupported_execution_mode"


def test_dispatch_rejects_nextcloud_b2_service_and_idempotency_collision(
    session: Session,
) -> None:
    w_nc = _setup_world(session, service_key="nextcloud.files_b2")
    with pytest.raises(TaskError) as nc_exc:
        dispatch_step_task(
            session,
            plan_id=w_nc["plan"].plan_id,
            revision=1,
            step_id=w_nc["step"].step_id,
            actor=w_nc["actor"],
            goal=_goal(),
            approver=w_nc["approver"],
            policy_set_id=w_nc["policy"].policy_set_id,
            policy_version=w_nc["policy"].version,
            registry=w_nc["registry"],
            now=w_nc["now"],
        )
    assert nc_exc.value.reason_code == "unsupported_execution_mode"
    assert session.scalar(select(PlanStepTask.id)) is None

    # Pre-existing non-plan task sharing the idempotency key is never reused.
    w = _setup_world(session)
    colliding_idem = f"idem_{uuid.uuid4().hex[:24]}"
    with scoped_connector_registry(w["registry"]):
        submit_task(
            session,
            requester=w["actor"].governance,
            idempotency_key=colliding_idem,
            goal=_goal("Non-plan task"),
            owner=w["actor"].governance,
            executor=w["actor"].governance,
            approver=w["approver"],
            execution_mode="governed_resource_access",
            dispatch_mode="background",
            resource_scope=dict(w["step"].resource_scope),
            requested_capabilities=(w["capability_ref"],),
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            payload={"invoice_id": "other_non_plan", "amount": 1.0},
            now=w["now"],
        )
    session.flush()
    with pytest.raises(TaskError) as collide_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            idempotency_key=colliding_idem,
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert collide_exc.value.reason_code == "task_idempotency_conflict"
    assert session.scalar(select(PlanStepTask.id).where(PlanStepTask.step_row_id == w["step"].id)) is None


def test_dispatch_rollback_leaves_no_partial_state(session: Session) -> None:
    w = _setup_world(session)
    # Using requester as approver triggers self_approval_forbidden inside submit_task.
    with pytest.raises(TaskError) as err:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["actor"].governance,
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert err.value.reason_code == "self_approval_forbidden"

    assert session.scalars(select(Task.task_id)).all() == []
    assert session.scalars(select(PlanStepTask.id)).all() == []
    op = session.get(BusinessOperation, w["operation"].id, populate_existing=True)
    assert op is not None and op.status == "open" and op.active_writer_task_id is None


def test_dispatch_replacement_enforces_eligibility_evidence_and_preserves_lineage(
    session: Session,
) -> None:
    w = _setup_world(session)
    res1 = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    session.commit()

    # Duplicate dispatch without replacement is refused.
    with pytest.raises(TaskError) as dup_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            registry=w["registry"],
            now=w["now"],
        )
    assert dup_exc.value.reason_code == "task_duplicate"

    # Replacement while old task is still active (awaiting_approval) is refused.
    with pytest.raises(TaskError) as active_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=res1.binding.id,
            registry=w["registry"],
            now=w["now"],
        )
    assert active_exc.value.reason_code == "task_active_attempt_unreconciled"

    # Drive old task through consumed confirmation -> lost -> unknown -> failed (NONE).
    later = _drive_task_to_failed_none(
        session, w, res1.task, now=w["now"], call_id=f"call_{uuid.uuid4().hex[:12]}"
    )
    session.commit()

    # If the replacement itself fails (self-approval), old binding stays ACTIVE (rollback).
    with pytest.raises(TaskError) as rb_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["actor"].governance,
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=res1.binding.id,
            replacement_reason="should_roll_back",
            registry=w["registry"],
            now=later,
        )
    assert rb_exc.value.reason_code == "self_approval_forbidden"
    b1_after_rb = session.get(PlanStepTask, res1.binding.id, populate_existing=True)
    assert b1_after_rb is not None
    assert b1_after_rb.binding_status == "active"
    assert b1_after_rb.deactivated_at is None

    # Valid replacement succeeds, supersedes old binding, and preserves full lineage.
    res2 = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        replaces_binding_id=res1.binding.id,
        replacement_reason="consumed_confirmation_after_stopped_none",
        registry=w["registry"],
        now=later + timedelta(seconds=1),
    )
    session.commit()

    assert res2.task.task_id != res1.task.task_id
    assert res2.task.state == "awaiting_approval"
    assert res2.replaced_binding_id == res1.binding.id
    assert res2.replaced_task_id == res1.task.task_id
    assert res2.binding.replaces_binding_id == res1.binding.id
    assert res2.binding.binding_status == "active"

    b1 = session.get(PlanStepTask, res1.binding.id, populate_existing=True)
    assert b1 is not None and b1.binding_status == "superseded"
    assert b1.deactivation_reason == "consumed_confirmation_after_stopped_none"
    assert b1.deactivated_at is not None

    op = session.get(BusinessOperation, w["operation"].id, populate_existing=True)
    assert op is not None
    assert op.status == "in_flight"
    assert op.active_writer_task_id == res2.task.task_id
    linked_tasks = set(
        session.scalars(
            select(BusinessOperationTask.task_id).where(
                BusinessOperationTask.operation_id == op.id
            )
        )
    )
    assert linked_tasks == {res1.task.task_id, res2.task.task_id}


def test_dispatch_replacement_rejects_unknown_present_and_live_lease(
    session: Session,
) -> None:
    w = _setup_world(session)
    res1 = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    later = _drive_task_to_failed_none(
        session, w, res1.task, now=w["now"], call_id=f"call_{uuid.uuid4().hex[:12]}"
    )

    # Live lease blocks replacement even when task is failed(NONE).
    live_lease = TaskLease(
        task_id=res1.task.task_id,
        worker_id="live-worker",
        fencing_token=99,
        acquired_at=later,
        lease_expires_at=later + timedelta(minutes=10),
    )
    session.add(live_lease)
    session.flush()
    with pytest.raises(TaskError) as lease_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=res1.binding.id,
            registry=w["registry"],
            now=later,
        )
    assert lease_exc.value.reason_code == "task_lease_active"

    # Release lease, then mark attempt UNKNOWN -> replacement refused.
    live_lease.released_at = later
    att = session.scalar(
        select(TaskAttempt).where(TaskAttempt.task_id == res1.task.task_id)
    )
    assert att is not None
    att.side_effect_conclusion = "UNKNOWN"
    session.flush()
    with pytest.raises(TaskError) as unk_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=res1.binding.id,
            registry=w["registry"],
            now=later,
        )
    assert unk_exc.value.reason_code == "task_reconcile_evidence_missing"

    # Mark attempt PRESENT -> replacement refused.
    att.side_effect_conclusion = "PRESENT"
    session.flush()
    with pytest.raises(TaskError) as pres_exc:
        dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=1,
            step_id=w["step"].step_id,
            actor=w["actor"],
            goal=_goal(),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=res1.binding.id,
            registry=w["registry"],
            now=later,
        )
    assert pres_exc.value.reason_code == "task_unsafe_retry_forbidden"


def test_dispatch_concurrent_only_one_task_created_and_bound(
    engine: Engine, session: Session
) -> None:
    w = _setup_world(session)
    plan_id = w["plan"].plan_id
    step_id = w["step"].step_id
    policy_set_id = w["policy"].policy_set_id
    policy_version = w["policy"].version
    actor = w["actor"]
    approver = w["approver"]
    registry = w["registry"]
    now = w["now"]
    barrier = threading.Barrier(2)

    def _run() -> str:
        with Session(engine) as thread_session:
            barrier.wait(timeout=5)
            try:
                res = dispatch_step_task(
                    thread_session,
                    plan_id=plan_id,
                    revision=1,
                    step_id=step_id,
                    actor=actor,
                    goal=_goal(),
                    approver=approver,
                    policy_set_id=policy_set_id,
                    policy_version=policy_version,
                    registry=registry,
                    now=now,
                )
                thread_session.commit()
                return f"ok:{res.task.task_id}"
            except TaskError as exc:
                thread_session.rollback()
                return f"err:{exc.reason_code}"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: _run(), range(2)))

    oks = [o for o in outcomes if o.startswith("ok:")]
    errs = [o for o in outcomes if o.startswith("err:")]
    assert len(oks) == 1
    assert len(errs) == 1
    assert errs[0] in {"err:task_duplicate", "err:task_idempotency_conflict"}

    with Session(engine) as verify_session:
        bindings = list(
            verify_session.scalars(
                select(PlanStepTask).where(PlanStepTask.step_row_id == w["step"].id)
            )
        )
        assert len(bindings) == 1
        assert bindings[0].binding_status == "active"


def test_dispatch_concurrent_replacement_only_one_winner(
    engine: Engine, session: Session
) -> None:
    w = _setup_world(session)
    res1 = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    later = _drive_task_to_failed_none(
        session, w, res1.task, now=w["now"], call_id=f"call_{uuid.uuid4().hex[:12]}"
    )
    session.commit()

    plan_id = w["plan"].plan_id
    step_id = w["step"].step_id
    old_binding_id = res1.binding.id
    policy_set_id = w["policy"].policy_set_id
    policy_version = w["policy"].version
    actor = w["actor"]
    approver = w["approver"]
    registry = w["registry"]
    barrier = threading.Barrier(2)

    def _run_replace(idx: int) -> str:
        with Session(engine) as thread_session:
            barrier.wait(timeout=5)
            try:
                res = dispatch_step_task(
                    thread_session,
                    plan_id=plan_id,
                    revision=1,
                    step_id=step_id,
                    actor=actor,
                    goal=_goal(),
                    approver=approver,
                    policy_set_id=policy_set_id,
                    policy_version=policy_version,
                    replaces_binding_id=old_binding_id,
                    replacement_reason=f"concurrent_replace_{idx}",
                    registry=registry,
                    now=later + timedelta(seconds=1),
                )
                thread_session.commit()
                return f"ok:{res.task.task_id}"
            except TaskError as exc:
                thread_session.rollback()
                return f"err:{exc.reason_code}"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(_run_replace, range(2)))

    oks = [o for o in outcomes if o.startswith("ok:")]
    errs = [o for o in outcomes if o.startswith("err:")]
    assert len(oks) == 1
    assert len(errs) == 1

    with Session(engine) as verify_session:
        bindings = list(
            verify_session.scalars(
                select(PlanStepTask)
                .where(PlanStepTask.step_row_id == w["step"].id)
                .order_by(PlanStepTask.id.asc())
            )
        )
        active = [b for b in bindings if b.binding_status == "active"]
        superseded = [b for b in bindings if b.binding_status == "superseded"]
        assert len(bindings) == 2
        assert len(active) == 1
        assert len(superseded) == 1
        assert active[0].replaces_binding_id == old_binding_id


def test_dispatch_locks_request_before_plan_and_rejects_input_revision_mismatch(
    engine: Engine, session: Session
) -> None:
    w = _setup_world(session)
    req_id = w["request"].id
    plan_row_id = w["plan"].id
    plan_id = w["plan"].plan_id
    step_id = w["step"].step_id
    policy_set_id = w["policy"].policy_set_id
    policy_version = w["policy"].version
    actor = w["actor"]
    approver = w["approver"]
    registry = w["registry"]
    now = w["now"]

    # Issue a real 0024 plan-level clarification question before any Task exists.
    question = create_clarification_question(
        session,
        actor=actor.governance,
        request_id=w["request"].request_id,
        scope="plan",
        plan_revision=1,
        step_id=step_id,
        prompt="Specify cost center before dispatch",
        field_schema={
            "cost_center": {
                "label": "Cost Center",
                "type": "string",
                "required": True,
                "max_length": 64,
            }
        },
        now=now,
    )
    question_id = question.question_id
    session.commit()

    # Concurrent clarification bump locks HubRequest (FOR UPDATE) -> Plan;
    # dispatch acquires HubRequest (FOR KEY SHARE) before Plan, so it must
    # still serialize on HubRequest (no deadlock) and fail closed on stale
    # input_revision.
    req_locked = threading.Event()

    def _bump_input_revision() -> str:
        with Session(engine) as upd_session:
            req = upd_session.scalar(
                select(HubRequest)
                .where(HubRequest.id == req_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            assert req is not None
            req_locked.set()
            threading.Event().wait(0.15)
            plan_row = upd_session.scalar(
                select(Plan)
                .where(Plan.id == plan_row_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            assert plan_row is not None
            ans_res = answer_clarification_question(
                upd_session,
                question_id=question_id,
                actor=actor.governance,
                answers={"cost_center": "cc_rd_01"},
                expected_revision=1,
                now=now,
            )
            assert ans_res.input_revision == 2
            assert ans_res.plan_revision == 2
            upd_session.commit()
            return "bumped"

    def _dispatch() -> str:
        with Session(engine) as dispatch_session:
            try:
                res = dispatch_step_task(
                    dispatch_session,
                    plan_id=plan_id,
                    revision=1,
                    step_id=step_id,
                    actor=actor,
                    goal=_goal(),
                    approver=approver,
                    policy_set_id=policy_set_id,
                    policy_version=policy_version,
                    registry=registry,
                    now=now,
                )
                dispatch_session.commit()
                return f"ok:{res.task.task_id}"
            except TaskError as exc:
                dispatch_session.rollback()
                return f"err:{exc.reason_code}"

    with ThreadPoolExecutor(max_workers=2) as pool:
        upd_future = pool.submit(_bump_input_revision)
        assert req_locked.wait(timeout=5)
        disp_future = pool.submit(_dispatch)
        assert upd_future.result(timeout=10) == "bumped"
        assert disp_future.result(timeout=10) == "err:decision_revision_stale"

    with Session(engine) as verify_session:
        refreshed_req = verify_session.get(
            HubRequest, req_id, populate_existing=True
        )
        assert refreshed_req is not None
        assert refreshed_req.input_revision == 2
        assert refreshed_req.plan_revision == 2
        assert len(refreshed_req.input_versions) == 1
        assert verify_session.scalars(select(Task.task_id)).all() == []
        assert verify_session.scalars(select(PlanStepTask.id)).all() == []
        op = verify_session.get(
            BusinessOperation, w["operation"].id, populate_existing=True
        )
        assert op is not None and op.status == "open"
        assert op.active_writer_task_id is None


def test_dispatch_key_share_does_not_deadlock_with_execute_hub_task(
    engine: Engine, session: Session
) -> None:
    """FOR KEY SHARE on HubRequest avoids AB-BA deadlock with _sync_linked_requests."""
    w = _setup_world(session, with_independent_step=True, budget_max_calls=5)
    dispatched = dispatch_step_task(
        session,
        plan_id=w["plan"].plan_id,
        revision=1,
        step_id=w["step"].step_id,
        actor=w["actor"],
        goal=_goal(),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        registry=w["registry"],
        now=w["now"],
    )
    with scoped_connector_registry(w["registry"]):
        approved = record_approval(
            session,
            task_id=dispatched.task.task_id,
            actor=w["approver"],
            decision="approve",
            now=w["now"],
        )
        assert approved.state == "awaiting_confirmation"
        confirmed = confirm_task(
            session,
            task_id=dispatched.task.task_id,
            actor=w["actor"].governance,
            confirmation_id=_pending_confirmation_id(session, dispatched.task.task_id),
            channel="web",
            now=w["now"],
        )
        assert confirmed.state == "queued"
    session.commit()

    req_id = w["request"].id
    plan_id = w["plan"].plan_id
    exec_task_id = dispatched.task.task_id
    policy_set_id = w["policy"].policy_set_id
    policy_version = w["policy"].version
    actor = w["actor"]
    approver = w["approver"]
    registry = w["registry"]
    now = w["now"]

    plan_locked = threading.Event()
    disp_ready = threading.Event()
    disp_done = threading.Event()
    pids: dict[str, int] = {}

    def _execute_after_dispatch_waits() -> str:
        with Session(engine) as exec_session:
            exec_pid = int(
                exec_session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            pids["exec"] = exec_pid
            plan_lock = lock_plan_execution(
                exec_session, task_id=exec_task_id, now=now
            )
            assert plan_lock is not None
            plan_locked.set()
            assert disp_ready.wait(timeout=5)
            disp_pid = pids["disp"]

            # Wait until dispatch has acquired HubRequest FOR KEY SHARE and is
            # blocked waiting on this session's Plan FOR UPDATE lock.
            deadline = time.monotonic() + 5.0
            blocked = False
            while time.monotonic() < deadline and not disp_done.is_set():
                blocked = bool(
                    exec_session.execute(
                        text("SELECT :exec_pid = ANY(pg_blocking_pids(:disp_pid))"),
                        {"exec_pid": exec_pid, "disp_pid": disp_pid},
                    ).scalar_one()
                )
                if blocked:
                    break
                time.sleep(0.02)
            assert blocked, "expected dispatch_step_task to block on Plan FOR UPDATE"

            # execute_hub_task updates HubRequest.status/updated_at (FOR NO KEY UPDATE)
            # via _sync_linked_requests while dispatch holds HubRequest FOR KEY SHARE.
            with scoped_connector_registry(registry):
                exec_res = execute_hub_task(
                    exec_session,
                    actor=actor,
                    task_id=exec_task_id,
                    registry=registry,
                    now=now,
                )
            assert exec_res["state"] == "succeeded"
            exec_session.commit()
            return "succeeded"

    def _dispatch_other_step() -> str:
        with Session(engine) as disp_session:
            pids["disp"] = int(
                disp_session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            assert plan_locked.wait(timeout=5)
            disp_ready.set()
            try:
                res = dispatch_step_task(
                    disp_session,
                    plan_id=plan_id,
                    revision=1,
                    step_id="step_budget_spent",
                    actor=actor,
                    goal=_goal("Independent concurrent step"),
                    approver=approver,
                    policy_set_id=policy_set_id,
                    policy_version=policy_version,
                    registry=registry,
                    now=now,
                )
                disp_session.commit()
                return f"ok:{res.task.task_id}"
            finally:
                disp_done.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        exec_future = pool.submit(_execute_after_dispatch_waits)
        disp_future = pool.submit(_dispatch_other_step)
        assert exec_future.result(timeout=10) == "succeeded"
        disp_outcome = disp_future.result(timeout=10)
        assert disp_outcome.startswith("ok:")

    with Session(engine) as verify_session:
        refreshed_req = verify_session.get(
            HubRequest, req_id, populate_existing=True
        )
        assert refreshed_req is not None
        assert refreshed_req.status == "completed"
        bindings = list(
            verify_session.scalars(
                select(PlanStepTask)
                .where(
                    PlanStepTask.plan_row_id == w["plan"].id,
                    PlanStepTask.binding_status == "active",
                )
                .order_by(PlanStepTask.id.asc())
            )
        )
        assert {b.step_id for b in bindings} == {"step_write", "step_budget_spent"}
