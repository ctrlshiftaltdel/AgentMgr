"""Real-PostgreSQL end-to-end integration tests for P4-1 (#198) plan execution flow.

Exercises the full production path without bypassing or mocking authorization,
cross-table locking, plan coordination, adapter invocation, or budget ledger
accounting:

    register_or_get_request -> register_or_resolve_business_operation
    -> submit_plan_revision -> activate_plan_revision
    -> dispatch_step_task -> record_approval / confirm_task
    -> execute_hub_task -> summarize_plan_status

Covers:
1. Full success path via built-in ``internal.reimbursement@1.0.0`` adapter:
   verifies real ``ExpenseClaim`` persistence, ``PlanBudgetLedger`` billing,
   consumed single-use confirmation, plan-envelope storage on ``Task``, and
   envelope-free business parameters delivered to the adapter (which strictly
   rejects any key outside ``currency`` / ``lines``).
2. Stale plan revision rejection: superseding a queued revision-1 task via
   ``submit_plan_revision`` + ``activate_plan_revision`` prevents
   ``execute_hub_task`` from running the old task (zero new ``ExpenseClaim``
   rows, zero ledger charges), while revision 2 completes cleanly.
3. Exhausted cumulative budget rejection: real failed(NONE) attempt + step
   replacement + successful retry exhaust ``budget.max_calls`` across the
   request; executing an already-queued sibling step is rejected with
   ``budget_exceeded`` (zero extra adapter calls, zero extra drafts, zero
   extra ledger rows) and ``summarize_plan_status`` rolls up to
   ``partially_succeeded``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor, HubAuthorizationSource
from app.api.hub_service import (
    HUB_IN_PROCESS_CRITERION_ID,
    HUB_IN_PROCESS_EVIDENCE_REF,
    HUB_IN_PROCESS_VERIFIER_ID,
    HUB_IN_PROCESS_VERIFIER_VERSION,
    HUB_TEST_DOUBLE_EVIDENCE_REF,
    execute_hub_task,
)
from app.dispatch.assembly import assemble_finance_test_double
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
from app.dispatch.fakes.finance import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    FakeFinanceAdapter,
    FakeFinanceScenario,
)
from app.dispatch.registry import (
    ConnectorRegistry,
    default_connector_registry,
    scoped_connector_registry,
)
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.governance.models import ExecutionGrant
from app.governance.policies import DEFAULT_POLICY_SET_ID, payload_hash
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.plans.coordinator import (
    activate_plan_revision,
    submit_plan_revision,
    summarize_plan_status,
)
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.dispatch import dispatch_step_task
from app.plans.execution import plan_task_payload
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    Plan,
    PlanBudgetLedger,
    PlanStepTask,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
from app.tasks.service import confirm_task, record_approval
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import Org, make_org, publish_policy

REIMB_SERVICE_KEY = "internal_reimbursement"
REIMB_CONTRACT_ID = "reimbursement.claim.create_and_submit"
REIMB_CONTRACT_VERSION = "1.0.0"
REIMB_CAPABILITY = f"{REIMB_CONTRACT_ID}@{REIMB_CONTRACT_VERSION}"
REIMB_CONNECTOR_ID = f"conn_{REIMB_SERVICE_KEY}"

FINANCE_SERVICE_KEY = "fake_finance"
FINANCE_CONTRACT_ID = "finance.voucher_draft.create"
FINANCE_CONTRACT_VERSION = "1.0.0"
FINANCE_CAPABILITY = f"{FINANCE_CONTRACT_ID}@{FINANCE_CONTRACT_VERSION}"
FINANCE_CONNECTOR_ID = f"conn_{FINANCE_SERVICE_KEY}"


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


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _hub_completion_criteria(*, test_double: bool = False) -> list[dict[str, Any]]:
    return [
        {
            "criterion_id": HUB_IN_PROCESS_CRITERION_ID,
            "type": "verifier_result",
            "verifier": {
                "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
                "version": HUB_IN_PROCESS_VERIFIER_VERSION,
            },
            "expected": "passed",
            "evidence_ref": (
                HUB_TEST_DOUBLE_EVIDENCE_REF
                if test_double
                else HUB_IN_PROCESS_EVIDENCE_REF
            ),
        }
    ]


def _hub_completion_condition(*, test_double: bool = False) -> dict[str, Any]:
    return {"completion_criteria": _hub_completion_criteria(test_double=test_double)}


def _hub_goal(summary: str, *, test_double: bool = False) -> dict[str, Any]:
    return {
        "summary": summary,
        "completion_criteria": _hub_completion_criteria(test_double=test_double),
    }


def _connector_scope(connector_id: str) -> dict[str, Any]:
    return {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": [connector_id],
        "exclude_resource_ids": [],
        "data_classifications": ["internal"],
    }


def _build_hub_actor(
    session: Session,
    *,
    org: Org,
    employee_id: int,
    now: datetime,
) -> tuple[HubActor, int]:
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=employee_id,
        scopes=("hub.read", "hub.write"),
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


def _publish_internal_service(
    session: Session,
    *,
    company_id: int,
    admin_id: int,
    service_key: str,
    name: str,
    adapter_id: str,
    adapter_version: str,
    tool_contract_id: str,
    tool_contract_version: str,
    internal_operation: str,
    required_permissions: list[str],
    input_schema: dict[str, Any],
    registry: ConnectorRegistry | None = None,
) -> tuple[DispatchService, DispatchCapability]:
    svc = register_service(
        session,
        {
            "service_key": service_key,
            "name": name,
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": adapter_id,
            "internal_adapter_version": adapter_version,
            "auth_mode": "none",
        },
        actor_id=admin_id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, registry=registry)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=svc.contract_hash,
    )
    decl = capability_declaration(
        internal_operation=internal_operation,
        input_schema=input_schema,
        risk={"level": "medium", "side_effects": ["write"]},
        confirmation_policy="confirm_and_approve",
        required_permissions=required_permissions,
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=decl,
        actor_id=admin_id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_id, registry=registry)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    return svc, cap


def _setup_reimbursement_world(session: Session) -> dict[str, Any]:
    now = _utcnow()
    org = make_org(session)
    org.employee.manager_id = org.manager.id
    category = ExpenseCategory(
        company_id=org.company.id,
        code="TRAVEL",
        name="Travel",
        status="active",
    )
    cost_center = CostCenter(
        company_id=org.company.id,
        code="CC-OPS",
        name="Operations",
        status="active",
    )
    session.add_all([category, cost_center])
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="oidc",
            external_user_id=f"oidc-p41-{uuid.uuid4().hex[:8]}",
            status="active",
            verified_at=now,
        )
    )
    session.flush()

    policy = publish_policy(
        session,
        org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        version="2.0.0",
        rules=[
            {
                "rule_id": "reimb_submit_dual_gate",
                "capability": REIMB_CAPABILITY,
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [REIMB_CONNECTOR_ID],
                "allowed_data_classifications": ["public", "internal", "confidential"],
                "required_confirmation": True,
                "required_approval": True,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            }
        ],
        hard_denies=[],
    )
    svc, cap = _publish_internal_service(
        session,
        company_id=org.company.id,
        admin_id=org.admin.id,
        service_key=REIMB_SERVICE_KEY,
        name="Internal Reimbursement Service",
        adapter_id="internal.reimbursement",
        adapter_version="1.0.0",
        tool_contract_id=REIMB_CONTRACT_ID,
        tool_contract_version=REIMB_CONTRACT_VERSION,
        internal_operation="claim.create_and_submit",
        required_permissions=[
            "expense_claim/create/own",
            "expense_claim/submit/own",
        ],
        input_schema={
            "type": "object",
            "properties": {
                "currency": {"type": "string"},
                "lines": {"type": "array"},
            },
            "required": ["currency", "lines"],
            "additionalProperties": False,
        },
        registry=default_connector_registry(),
    )
    actor, token_id = _build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=now
    )
    approver = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()
    return {
        "now": now,
        "org": org,
        "category": category,
        "cost_center": cost_center,
        "policy": policy,
        "service": svc,
        "capability": cap,
        "actor": actor,
        "token_id": token_id,
        "approver": approver,
    }


def _setup_finance_double_world(session: Session) -> dict[str, Any]:
    now = _utcnow()
    org = make_org(session)
    org.employee.manager_id = org.manager.id
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="oidc",
            external_user_id=f"oidc-p41-fin-{uuid.uuid4().hex[:8]}",
            status="active",
            verified_at=now,
        )
    )
    session.flush()

    registry = ConnectorRegistry()
    adapter = assemble_finance_test_double(registry)
    policy = publish_policy(
        session,
        org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        version="2.0.0",
        rules=[
            {
                "rule_id": "finance_draft_dual_gate",
                "capability": FINANCE_CAPABILITY,
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [FINANCE_CONNECTOR_ID],
                "allowed_data_classifications": ["internal"],
                "required_confirmation": True,
                "required_approval": True,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            }
        ],
        hard_denies=[],
    )
    with scoped_connector_registry(registry):
        svc, cap = _publish_internal_service(
            session,
            company_id=org.company.id,
            admin_id=org.admin.id,
            service_key=FINANCE_SERVICE_KEY,
            name="Fake Finance Test Double",
            adapter_id=FAKE_FINANCE_ADAPTER_ID,
            adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
            tool_contract_id=FINANCE_CONTRACT_ID,
            tool_contract_version=FINANCE_CONTRACT_VERSION,
            internal_operation="voucher_draft.create",
            required_permissions=[],
            input_schema={
                "type": "object",
                "properties": {
                    "invoice_ref": {"type": "string"},
                    "amount": {"type": "string"},
                    "currency": {"type": "string"},
                    "payee": {"type": "string"},
                    "memo": {"type": "string"},
                },
                "required": ["invoice_ref", "amount"],
                "additionalProperties": False,
            },
            registry=registry,
        )
    actor, token_id = _build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=now
    )
    approver = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()
    return {
        "now": now,
        "org": org,
        "registry": registry,
        "adapter": adapter,
        "policy": policy,
        "service": svc,
        "capability": cap,
        "actor": actor,
        "token_id": token_id,
        "approver": approver,
    }


def _reimb_payload(w: dict[str, Any], *, description: str, amount: str) -> dict[str, Any]:
    return {
        "currency": "CNY",
        "lines": [
            {
                "expense_date": "2026-12-20",
                "category_id": w["category"].id,
                "cost_center_id": w["cost_center"].id,
                "description": description,
                "amount": amount,
                "tax_amount": "0.00",
            }
        ],
    }


def _pass_dual_gate(
    session: Session,
    *,
    task: Task,
    actor: HubActor,
    approver: Any,
    now: datetime,
) -> Task:
    assert task.state == "awaiting_approval"
    task = record_approval(
        session,
        task_id=task.task_id,
        actor=approver,
        decision="approve",
        now=now,
    )
    assert task.state == "awaiting_confirmation"
    pending_confs = list(
        session.scalars(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id.asc())
            .execution_options(populate_existing=True)
        )
    )
    assert len(pending_confs) == 1
    conf = pending_confs[0]
    assert conf.payload_hash == task.payload_hash
    assert conf.single_use is True
    assert conf.channel_binding is not None
    assert conf.channel_binding.get("channel") == "web"
    task = confirm_task(
        session,
        task_id=task.task_id,
        actor=actor.governance,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=now,
    )
    assert task.state == "queued"
    return task


def test_p4_1_flow_full_success_with_real_adapter_billing_and_no_envelope(
    session: Session,
) -> None:
    w = _setup_reimbursement_world(session)
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
    svc: DispatchService = w["service"]
    cap: DispatchCapability = w["capability"]

    business_payload = _reimb_payload(w, description="High-speed rail", amount="128.50")
    cleaned_content, op_fp = canonical_operation_fingerprint(business_payload)

    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.governance.principal_id,
        source="hub_api",
        idempotency_key=f"p41-req-{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "submit_reimbursement", "payload": cleaned_content},
        requester_employee_id=org.employee.id,
        source_token_id=w["token_id"],
        now=now,
    )
    op_res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=REIMB_SERVICE_KEY,
        action="claim.create_and_submit",
        business_content=cleaned_content,
        natural_id=f"reimb-{uuid.uuid4().hex[:10]}",
        first_request_id=req_reg.request.id,
        now=now,
    )

    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    step_spec = PlanStepSpec(
        step_id="step_write",
        action_id="claim.create_and_submit",
        call_role="primary_write",
        service_key=svc.service_key,
        tool_contract_id=cap.tool_contract_id,
        tool_contract_version=cap.tool_contract_version,
        tool_contract_hash=cap.tool_contract_hash,
        resource_scope=_connector_scope(REIMB_CONNECTOR_ID),
        argument_template=cleaned_content,
        completion_condition=_hub_completion_condition(),
        operation_key=op_res.operation.operation_key,
        operation_fingerprint=op_fp,
        estimated_calls=1,
        estimated_cost_units=Decimal("10"),
        timeout_seconds=120,
    )
    plan_spec = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=1,
        input_revision=1,
        requester_principal_id=actor.governance.principal_id,
        owner_principal_id=actor.governance.principal_id,
        budget=PlanBudgetSpec(
            max_calls=2,
            max_cost_units=Decimal("20"),
            max_runtime_seconds=600,
        ),
        steps=(step_spec,),
    )

    sub = submit_plan_revision(
        session,
        actor=actor.governance,
        definition=plan_spec,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings={"step_write": op_res.operation.id},
        now=now,
    )
    assert sub.plan.revision_state == "pending"

    act = activate_plan_revision(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        expected_active_revision=0,
        now=now,
    )
    assert act.plan.revision_state == "active"

    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-1 reimbursement submit"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    expected_envelope = plan_task_payload(act.plan, sub.steps[0])
    assert set(disp.task.payload.keys()) == {"business_content", "plan_context"}
    assert disp.task.payload == expected_envelope
    assert disp.task.payload_hash == payload_hash(expected_envelope)

    queued_task = _pass_dual_gate(
        session,
        task=disp.task,
        actor=actor,
        approver=w["approver"],
        now=now,
    )
    session.commit()

    exec_out = execute_hub_task(
        session,
        actor=actor,
        task_id=queued_task.task_id,
        expected_revision=queued_task.state_revision,
        now=now + timedelta(seconds=1),
    )
    session.commit()

    assert exec_out["state"] == "succeeded"
    adapter_out = exec_out["result"]["adapter_output"]
    assert "plan_context" not in adapter_out
    assert "business_content" not in adapter_out
    assert adapter_out["status"] == "submitted"
    assert adapter_out["currency"] == "CNY"
    assert adapter_out["total_amount"] == "128.50"
    assert adapter_out["line_count"] == 1
    claim_id = adapter_out["claim_id"]

    # Real database side effect from built-in internal.reimbursement adapter.
    claim = session.get(ExpenseClaim, claim_id, populate_existing=True)
    assert claim is not None
    assert claim.status == "submitted"
    assert claim.currency == "CNY"
    assert claim.total_amount == Decimal("128.50")
    lines = list(
        session.scalars(select(ExpenseLine).where(ExpenseLine.claim_id == claim.id))
    )
    assert len(lines) == 1
    assert lines[0].description == "High-speed rail"

    # Real budget ledger entry and consumed single-use confirmation.
    ledger_rows = list(
        session.scalars(
            select(PlanBudgetLedger).where(
                PlanBudgetLedger.request_id == req_reg.request.id
            )
        )
    )
    assert len(ledger_rows) == 1
    ledger = ledger_rows[0]
    assert ledger.plan_id == plan_id
    assert ledger.revision == 1
    assert ledger.step_id == "step_write"
    assert ledger.task_id == queued_task.task_id
    assert ledger.attempt == 1
    assert ledger.cost_units == Decimal("10.000000")

    attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == queued_task.task_id)
        .execution_options(populate_existing=True)
    )
    assert attempt is not None and attempt.call_id == ledger.call_id

    conf = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == queued_task.task_id)
        .execution_options(populate_existing=True)
    )
    assert conf is not None
    assert conf.status == "consumed"
    assert conf.consumed_by_call_id == ledger.call_id

    op_row = session.get(BusinessOperation, op_res.operation.id, populate_existing=True)
    assert op_row is not None
    assert op_row.status == "succeeded"
    assert op_row.active_writer_task_id == queued_task.task_id

    summary = summarize_plan_status(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        persist=True,
        now=now + timedelta(seconds=2),
    )
    session.commit()

    assert summary.status == "succeeded"
    assert summary.used_calls == 1
    assert summary.remaining_calls == 1
    assert summary.used_cost_units == Decimal("10.000000")
    assert summary.remaining_cost_units == Decimal("10.000000")
    assert summary.budget_exhausted is False
    assert summary.has_side_effects is True
    assert len(summary.retained_results) == 1
    persisted_plan = session.get(Plan, act.plan.id, populate_existing=True)
    assert persisted_plan is not None and persisted_plan.status == "succeeded"


def test_p4_1_flow_stale_revision_rejected_with_no_business_call(
    session: Session,
) -> None:
    w = _setup_reimbursement_world(session)
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
    svc: DispatchService = w["service"]
    cap: DispatchCapability = w["capability"]

    payload_v1 = _reimb_payload(w, description="Taxi v1", amount="80.00")
    cleaned_v1, fp_v1 = canonical_operation_fingerprint(payload_v1)
    payload_v2 = _reimb_payload(w, description="Taxi v2", amount="200.00")
    cleaned_v2, fp_v2 = canonical_operation_fingerprint(payload_v2)

    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.governance.principal_id,
        source="hub_api",
        idempotency_key=f"p41-stale-{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "reimb_revise"},
        requester_employee_id=org.employee.id,
        source_token_id=w["token_id"],
        now=now,
    )
    op_v1 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=REIMB_SERVICE_KEY,
        action="claim.create_and_submit",
        business_content=cleaned_v1,
        natural_id=f"reimb-v1-{uuid.uuid4().hex[:8]}",
        first_request_id=req_reg.request.id,
        now=now,
    )
    op_v2 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=REIMB_SERVICE_KEY,
        action="claim.create_and_submit",
        business_content=cleaned_v2,
        natural_id=f"reimb-v2-{uuid.uuid4().hex[:8]}",
        first_request_id=req_reg.request.id,
        now=now,
    )

    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    spec_v1 = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=1,
        input_revision=1,
        requester_principal_id=actor.governance.principal_id,
        owner_principal_id=actor.governance.principal_id,
        budget=PlanBudgetSpec(
            max_calls=2,
            max_cost_units=Decimal("20"),
            max_runtime_seconds=600,
        ),
        steps=(
            PlanStepSpec(
                step_id="step_write",
                action_id="claim.create_and_submit",
                call_role="primary_write",
                service_key=svc.service_key,
                tool_contract_id=cap.tool_contract_id,
                tool_contract_version=cap.tool_contract_version,
                tool_contract_hash=cap.tool_contract_hash,
                resource_scope=_connector_scope(REIMB_CONNECTOR_ID),
                argument_template=cleaned_v1,
                completion_condition=_hub_completion_condition(),
                operation_key=op_v1.operation.operation_key,
                operation_fingerprint=fp_v1,
                estimated_calls=1,
                estimated_cost_units=Decimal("10"),
                timeout_seconds=120,
            ),
        ),
    )
    submit_plan_revision(
        session,
        actor=actor.governance,
        definition=spec_v1,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings={"step_write": op_v1.operation.id},
        now=now,
    )
    activate_plan_revision(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        expected_active_revision=0,
        now=now,
    )
    disp_v1 = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-1 reimbursement v1"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    task_v1 = _pass_dual_gate(
        session,
        task=disp_v1.task,
        actor=actor,
        approver=w["approver"],
        now=now,
    )

    # Submit and activate revision 2 while revision 1's task is still queued.
    spec_v2 = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=2,
        input_revision=1,
        requester_principal_id=actor.governance.principal_id,
        owner_principal_id=actor.governance.principal_id,
        budget=PlanBudgetSpec(
            max_calls=2,
            max_cost_units=Decimal("20"),
            max_runtime_seconds=600,
        ),
        steps=(
            PlanStepSpec(
                step_id="step_write",
                action_id="claim.create_and_submit",
                call_role="primary_write",
                service_key=svc.service_key,
                tool_contract_id=cap.tool_contract_id,
                tool_contract_version=cap.tool_contract_version,
                tool_contract_hash=cap.tool_contract_hash,
                resource_scope=_connector_scope(REIMB_CONNECTOR_ID),
                argument_template=cleaned_v2,
                completion_condition=_hub_completion_condition(),
                operation_key=op_v2.operation.operation_key,
                operation_fingerprint=fp_v2,
                estimated_calls=1,
                estimated_cost_units=Decimal("10"),
                timeout_seconds=120,
            ),
        ),
    )
    submit_plan_revision(
        session,
        actor=actor.governance,
        definition=spec_v2,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings={"step_write": op_v2.operation.id},
        expected_current_revision=1,
        now=now + timedelta(seconds=1),
    )
    act_v2 = activate_plan_revision(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=2,
        expected_active_revision=1,
        now=now + timedelta(seconds=1),
    )
    session.commit()

    assert act_v2.superseded_revisions == (1,)
    b1 = session.get(PlanStepTask, disp_v1.binding.id, populate_existing=True)
    assert b1 is not None and b1.binding_status == "superseded"
    g1 = session.scalar(
        select(ExecutionGrant)
        .where(ExecutionGrant.grant_id == task_v1.grant_id)
        .execution_options(populate_existing=True)
    )
    assert g1 is not None and g1.status == "revoked"

    # Executing the superseded revision-1 task fails closed with zero side effects.
    with pytest.raises(ApiError) as stale_exc:
        execute_hub_task(
            session,
            actor=actor,
            task_id=task_v1.task_id,
            now=now + timedelta(seconds=2),
        )
    assert stale_exc.value.status_code == 403
    assert stale_exc.value.code == "grant_revoked"
    session.rollback()

    assert session.scalar(select(func.count(ExpenseClaim.id))) == 0
    assert session.scalar(select(func.count(PlanBudgetLedger.id))) == 0
    refreshed_v1 = session.scalar(
        select(Task).where(Task.task_id == task_v1.task_id)
    )
    assert refreshed_v1 is not None and refreshed_v1.attempt == 0

    # Active revision 2 still executes cleanly.
    disp_v2 = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=2,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-1 reimbursement v2"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now + timedelta(seconds=3),
    )
    task_v2 = _pass_dual_gate(
        session,
        task=disp_v2.task,
        actor=actor,
        approver=w["approver"],
        now=now + timedelta(seconds=3),
    )
    session.commit()

    exec_v2 = execute_hub_task(
        session,
        actor=actor,
        task_id=task_v2.task_id,
        expected_revision=task_v2.state_revision,
        now=now + timedelta(seconds=4),
    )
    session.commit()
    assert exec_v2["state"] == "succeeded"
    assert session.scalar(select(func.count(ExpenseClaim.id))) == 1
    claim = session.get(ExpenseClaim, exec_v2["result"]["adapter_output"]["claim_id"])
    assert claim is not None and claim.total_amount == Decimal("200.00")
    assert session.scalar(select(func.count(PlanBudgetLedger.id))) == 1

    summary = summarize_plan_status(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=2,
        persist=True,
        now=now + timedelta(seconds=5),
    )
    assert summary.status == "succeeded"
    assert summary.used_calls == 1


def test_p4_1_flow_budget_exhausted_rejected_with_no_new_business_call(
    session: Session,
) -> None:
    w = _setup_finance_double_world(session)
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
    svc: DispatchService = w["service"]
    cap: DispatchCapability = w["capability"]
    registry: ConnectorRegistry = w["registry"]
    adapter: FakeFinanceAdapter = w["adapter"]

    content_1 = {
        "invoice_ref": f"INV-BUD1-{uuid.uuid4().hex[:6]}",
        "amount": "100.00",
        "currency": "CNY",
        "payee": "Vendor One",
        "memo": "First draft",
    }
    content_2 = {
        "invoice_ref": f"INV-BUD2-{uuid.uuid4().hex[:6]}",
        "amount": "50.00",
        "currency": "CNY",
        "payee": "Vendor Two",
        "memo": "Second draft",
    }
    cleaned_1, fp_1 = canonical_operation_fingerprint(content_1)
    cleaned_2, fp_2 = canonical_operation_fingerprint(content_2)

    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.governance.principal_id,
        source="hub_api",
        idempotency_key=f"p41-budget-{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "two_voucher_drafts"},
        requester_employee_id=org.employee.id,
        source_token_id=w["token_id"],
        now=now,
    )
    op_1 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=FINANCE_SERVICE_KEY,
        action="voucher_draft.create",
        business_content=cleaned_1,
        natural_id=content_1["invoice_ref"],
        first_request_id=req_reg.request.id,
        now=now,
    )
    op_2 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=FINANCE_SERVICE_KEY,
        action="voucher_draft.create",
        business_content=cleaned_2,
        natural_id=content_2["invoice_ref"],
        first_request_id=req_reg.request.id,
        now=now,
    )

    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    spec = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=1,
        input_revision=1,
        requester_principal_id=actor.governance.principal_id,
        owner_principal_id=actor.governance.principal_id,
        budget=PlanBudgetSpec(
            max_calls=2,
            max_cost_units=Decimal("20"),
            max_runtime_seconds=600,
        ),
        steps=(
            PlanStepSpec(
                step_id="step_one",
                action_id="voucher_draft.create",
                call_role="primary_write",
                service_key=svc.service_key,
                tool_contract_id=cap.tool_contract_id,
                tool_contract_version=cap.tool_contract_version,
                tool_contract_hash=cap.tool_contract_hash,
                resource_scope=_connector_scope(FINANCE_CONNECTOR_ID),
                argument_template=cleaned_1,
                completion_condition=_hub_completion_condition(test_double=True),
                operation_key=op_1.operation.operation_key,
                operation_fingerprint=fp_1,
                estimated_calls=1,
                estimated_cost_units=Decimal("10"),
                timeout_seconds=120,
            ),
            PlanStepSpec(
                step_id="step_two",
                action_id="voucher_draft.create",
                call_role="primary_write",
                service_key=svc.service_key,
                tool_contract_id=cap.tool_contract_id,
                tool_contract_version=cap.tool_contract_version,
                tool_contract_hash=cap.tool_contract_hash,
                resource_scope=_connector_scope(FINANCE_CONNECTOR_ID),
                argument_template=cleaned_2,
                completion_condition=_hub_completion_condition(test_double=True),
                operation_key=op_2.operation.operation_key,
                operation_fingerprint=fp_2,
                estimated_calls=1,
                estimated_cost_units=Decimal("10"),
                timeout_seconds=120,
            ),
        ),
    )

    with scoped_connector_registry(registry):
        submit_plan_revision(
            session,
            actor=actor.governance,
            definition=spec,
            request_id=req_reg.request.id,
            requester_employee_id=org.employee.id,
            owner_employee_id=org.employee.id,
            operation_bindings={
                "step_one": op_1.operation.id,
                "step_two": op_2.operation.id,
            },
            registry=registry,
            now=now,
        )
        activate_plan_revision(
            session,
            actor=actor.governance,
            company_id=org.company.id,
            request_id=req_reg.request.id,
            revision=1,
            expected_active_revision=0,
            registry=registry,
            now=now,
        )
        disp_1a = dispatch_step_task(
            session,
            plan_id=plan_id,
            revision=1,
            step_id="step_one",
            actor=actor,
            goal=_hub_goal("P4-1 finance step one", test_double=True),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            now=now,
        )
        disp_2 = dispatch_step_task(
            session,
            plan_id=plan_id,
            revision=1,
            step_id="step_two",
            actor=actor,
            goal=_hub_goal("P4-1 finance step two", test_double=True),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            now=now,
        )
        task_1a = _pass_dual_gate(
            session,
            task=disp_1a.task,
            actor=actor,
            approver=w["approver"],
            now=now,
        )
        task_2 = _pass_dual_gate(
            session,
            task=disp_2.task,
            actor=actor,
            approver=w["approver"],
            now=now,
        )
        session.commit()

        # Call #1: step_one fails deterministically with NONE side effects.
        adapter.set_operation_scenario(
            org.company.id,
            op_1.operation.operation_key,
            FakeFinanceScenario.BUSINESS_REJECTED,
        )
        res_1a = execute_hub_task(
            session,
            actor=actor,
            task_id=task_1a.task_id,
            expected_revision=task_1a.state_revision,
            registry=registry,
            now=now + timedelta(seconds=1),
        )
        session.commit()
        assert res_1a["state"] == "failed"
        assert len(adapter.call_history) == 1
        assert len(adapter.list_drafts(company_id=org.company.id)) == 0
        assert (
            session.scalar(
                select(func.count(PlanBudgetLedger.id)).where(
                    PlanBudgetLedger.request_id == req_reg.request.id
                )
            )
            == 1
        )

        # Call #2: replace step_one and succeed, exhausting budget.max_calls = 2.
        adapter.clear_operation_scenario(org.company.id, op_1.operation.operation_key)
        disp_1b = dispatch_step_task(
            session,
            plan_id=plan_id,
            revision=1,
            step_id="step_one",
            actor=actor,
            goal=_hub_goal("P4-1 finance step one retry", test_double=True),
            approver=w["approver"],
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            replaces_binding_id=disp_1a.binding.id,
            replacement_reason="retry_after_business_rejected_none",
            now=now + timedelta(seconds=2),
        )
        task_1b = _pass_dual_gate(
            session,
            task=disp_1b.task,
            actor=actor,
            approver=w["approver"],
            now=now + timedelta(seconds=2),
        )
        session.commit()

        res_1b = execute_hub_task(
            session,
            actor=actor,
            task_id=task_1b.task_id,
            expected_revision=task_1b.state_revision,
            registry=registry,
            now=now + timedelta(seconds=3),
        )
        session.commit()
        assert res_1b["state"] == "succeeded"
        assert len(adapter.call_history) == 2
        assert len(adapter.list_drafts(company_id=org.company.id)) == 1
        assert (
            session.scalar(
                select(func.count(PlanBudgetLedger.id)).where(
                    PlanBudgetLedger.request_id == req_reg.request.id
                )
            )
            == 2
        )

        # Exhausted budget blocks the already-queued step_two with zero new calls.
        with pytest.raises(ApiError) as budget_exc:
            execute_hub_task(
                session,
                actor=actor,
                task_id=task_2.task_id,
                expected_revision=task_2.state_revision,
                registry=registry,
                now=now + timedelta(seconds=4),
            )
        assert budget_exc.value.code == "budget_exceeded"
        session.rollback()

    assert len(adapter.call_history) == 2
    assert len(adapter.list_drafts(company_id=org.company.id)) == 1
    assert (
        session.scalar(
            select(func.count(PlanBudgetLedger.id)).where(
                PlanBudgetLedger.request_id == req_reg.request.id
            )
        )
        == 2
    )
    refreshed_task_2 = session.scalar(
        select(Task).where(Task.task_id == task_2.task_id)
    )
    assert refreshed_task_2 is not None
    assert refreshed_task_2.state == "queued"
    assert refreshed_task_2.attempt == 0

    summary = summarize_plan_status(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        persist=True,
        now=now + timedelta(seconds=5),
    )
    session.commit()

    assert summary.status == "partially_succeeded"
    assert summary.budget_exhausted is True
    assert summary.budget_calls_exhausted is True
    assert summary.used_calls == 2
    assert summary.remaining_calls == 0
    assert summary.has_side_effects is True
