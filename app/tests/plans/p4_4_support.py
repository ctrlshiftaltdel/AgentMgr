"""Shared helpers for P4-4 (#204) section 7.1 plan-level regression tests.

Provides a compact internal in-process Hub world (finance test double) plus
small drivers reused by the test_p4_4_regression_* modules.  No pytest
fixtures are defined here on purpose: every test module owns its own database
fixtures so reset semantics stay visible next to the tests that rely on them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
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
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.plans.dispatch import dispatch_step_task
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import Plan, PlanBudgetLedger, PlanStep
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.security.decisions.config import hub_decision_channel_type
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import confirm_task, record_approval
from app.tests.governance.helpers import Org, make_org, publish_policy

T0 = datetime(2026, 12, 30, 8, 0, 0, tzinfo=UTC)


def hub_goal(summary: str) -> dict[str, Any]:
    """Completion goal accepted by the in-process Hub verifier."""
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


def hub_completion_condition() -> dict[str, Any]:
    return {"completion_criteria": hub_goal("p44")["completion_criteria"]}


def _scope_for(service_key: str) -> dict[str, Any]:
    slug = service_key.replace(".", "_").replace("-", "_")[:58]
    return {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": ["conn_" + slug],
        "data_classifications": ["internal"],
        "exclude_resource_ids": [],
    }


def make_call_counting_registry(
    adapter_id: str,
) -> tuple[ConnectorRegistry, list[str]]:
    """Registry with one synthetic finance adapter recording every invocation."""
    registry = ConnectorRegistry()
    calls: list[str] = []

    def _handler(
        _session: Session, ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        invoice_id = str(ctx.payload.get("invoice_id"))
        calls.append(invoice_id)
        return InProcessExecutionResult(
            result_ref="result_p44_" + uuid.uuid4().hex[:12],
            evidence_refs=(HUB_TEST_DOUBLE_EVIDENCE_REF,),
            business_state="draft_created",
            output={
                "status": "draft_created",
                "voucher_id": "vch_p44_001",
                "invoice_id": invoice_id,
            },
            business_resource_ref="voucher:vch_p44_" + invoice_id,
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            side_effect_disposition=SideEffectDisposition.PRESENT,
        )

    registry.register(
        InProcessAdapterSpec(
            adapter_id=adapter_id,
            version="1.0.0",
            operations=frozenset({"voucher.create"}),
            description="P4-4 synthetic finance test double",
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        ),
        handler=_handler,
    )
    return registry, calls


def publish_stub_service(
    session: Session,
    *,
    org: Org,
    registry: ConnectorRegistry,
    service_key: str,
) -> tuple[DispatchService, DispatchCapability]:
    """Publish one internal in-process service with a single write capability."""
    adapter_id = "adapter." + service_key.replace("-", "_")
    svc_decl: dict[str, Any] = {
        "service_key": service_key,
        "name": "Internal " + service_key,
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
        "internal_operation": "voucher.create",
        "response_size_limit": {"max_bytes": 65536},
        "risk": {"level": "medium", "side_effects": ["write"]},
        "required_permissions": [],
        "confirmation_policy": "confirm_and_approve",
        "timeout": {"seconds": 300},
        "budget": {"max_calls": 5, "max_cost_units": 100},
        "hooks": {
            "idempotency": {"strategy": "key_fields", "fields": ["invoice_id"]},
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
    with scoped_connector_registry(registry):
        svc = register_service(session, svc_decl, actor_id=org.admin.id)
        svc = verify_service(session, svc.id, actor_id=org.admin.id, registry=registry)
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=org.admin.id,
            company_ids=[org.company.id],
            expected_contract_hash=svc.contract_hash,
        )
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id="expense.submit",
            tool_contract_version="1.0.0",
            declaration=cap_decl,
            actor_id=org.admin.id,
        )
        cap = verify_capability(
            session, cap.id, actor_id=org.admin.id, registry=registry
        )
        cap = publish_capability(
            session,
            cap.id,
            approver_employee_id=org.admin.id,
            company_ids=[org.company.id],
            expected_contract_hash=cap.tool_contract_hash,
        )
    return svc, cap


def build_hub_actor(
    session: Session,
    *,
    org: Org,
    employee_id: int,
    now: datetime,
    scopes: tuple[str, ...] = ("hub.read", "hub.write"),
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
            request_id="hubreq_" + uuid.uuid4().hex[:16],
        ),
        issued.token_id,
    )


def create_hub_world(
    session: Session,
    *,
    step_count: int = 1,
    policy_version: str = "2.0.0",
    policy_set_id: str | None = None,
    budget_max_calls: int = 12,
) -> dict[str, Any]:
    """One org, one published finance stub service, one active plan revision.

    The plan carries ``step_count`` independent ``primary_write`` steps, each
    bound to its own business operation (unique natural key), so tests can
    drive several tasks without touching the binding-replacement flow.
    """
    now = T0
    org = make_org(session)
    service_key = "finance_stub_" + uuid.uuid4().hex[:8]
    registry, calls = make_call_counting_registry("adapter." + service_key)
    svc, cap = publish_stub_service(
        session, org=org, registry=registry, service_key=service_key
    )
    cap_ref = cap.tool_contract_id + "@" + cap.tool_contract_version
    policy_rules = [
        {
            "rule_id": "p44_plan_step_write",
            "capability": cap_ref,
            "required_permissions": [],
            "allowed_scope_types": ["connector"],
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 900,
            "max_calls": 5,
            "max_runtime_seconds": 300,
        },
    ]
    policy = publish_policy(
        session,
        org,
        policy_set_id=policy_set_id,
        version=policy_version,
        rules=policy_rules,
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type=hub_decision_channel_type(),
            external_user_id="oidc_" + uuid.uuid4().hex[:12],
            verified_at=now,
            status="active",
        )
    )
    actor, token_id = build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=now
    )
    approver = resolve_employee_principal(session, employee_id=org.finance.id)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)

    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.principal_id,
        source="hub_api",
        idempotency_key="reqidem_" + uuid.uuid4().hex[:12],
        normalized_input={"intent": "p44_regression"},
        requester_employee_id=org.employee.id,
        source_token_id=token_id,
        now=now,
    )
    plan_id = "plan_" + uuid.uuid4().hex[:12]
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
        owner_principal_id=actor.principal_id,
        owner_employee_id=org.employee.id,
        deadline_at=now + timedelta(hours=2),
        budget_max_steps=10,
        budget_max_calls=budget_max_calls,
        budget_max_cost_units=Decimal("100.000000"),
        budget_max_runtime_seconds=3600,
        step_count=step_count,
        revision_state="active",
        status="running",
        activated_at=now,
        created_at=now,
        updated_at=now,
    )
    session.add(plan)
    session.flush()

    steps: list[PlanStep] = []
    operations: list[Any] = []
    for idx in range(step_count):
        business_content = {
            "invoice_id": "inv_" + uuid.uuid4().hex[:10],
            "amount": 120.5,
        }
        cleaned_content, op_fp = canonical_operation_fingerprint(business_content)
        op_res = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc.id,
            business_domain=service_key,
            action="voucher.create",
            business_content=cleaned_content,
            natural_id=cleaned_content["invoice_id"],
            first_request_id=req_reg.request.id,
            now=now,
        )
        step = PlanStep(
            plan_row_id=plan.id,
            company_id=org.company.id,
            request_id=req_reg.request.id,
            plan_id=plan.plan_id,
            revision=1,
            step_id="step_" + str(idx),
            step_order=idx,
            action_id="voucher.create",
            call_role="primary_write",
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
            resource_scope=_scope_for(service_key),
            argument_template=dict(cleaned_content),
            completion_condition=hub_completion_condition(),
            estimated_calls=1,
            estimated_cost_units=Decimal("1.000000"),
            timeout_seconds=300,
            created_at=now,
        )
        session.add(step)
        steps.append(step)
        operations.append(op_res.operation)
    session.commit()
    return {
        "now": now,
        "org": org,
        "service": svc,
        "capability": cap,
        "capability_ref": cap_ref,
        "registry": registry,
        "calls": calls,
        "policy": policy,
        "policy_set_id": policy.policy_set_id,
        "policy_rules": policy_rules,
        "actor": actor,
        "token_id": token_id,
        "approver": approver,
        "admin": admin,
        "request": req_reg.request,
        "plan": plan,
        "steps": steps,
        "operations": operations,
    }


def pending_confirmation(session: Session, task: Task) -> TaskConfirmation:
    row = session.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.status == "pending",
        )
        .order_by(TaskConfirmation.id.desc())
        .execution_options(populate_existing=True)
    )
    assert row is not None, "expected pending confirmation for " + task.task_id
    return row


def pass_v2_dual_gate(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    now: datetime,
    confirmation_ttl_seconds: int | None = None,
) -> Task:
    """Approve then confirm under approve-then-confirm; return the queued task."""
    with scoped_connector_registry(w["registry"]):
        task = record_approval(
            session,
            task_id=task.task_id,
            actor=w["approver"],
            decision="approve",
            now=now,
        )
        assert task.state == "awaiting_confirmation"
        conf = pending_confirmation(session, task)
        if confirmation_ttl_seconds is not None:
            conf.expires_at = now + timedelta(seconds=confirmation_ttl_seconds)
            session.flush()
        task = confirm_task(
            session,
            task_id=task.task_id,
            actor=w["actor"].governance,
            confirmation_id=conf.confirmation_id,
            channel="web",
            now=now,
        )
        assert task.state == "queued"
        return task


def dispatch_step(
    session: Session,
    w: dict[str, Any],
    step: PlanStep,
    *,
    policy_version: str | None = None,
    now: datetime | None = None,
) -> Task:
    with scoped_connector_registry(w["registry"]):
        result = dispatch_step_task(
            session,
            plan_id=w["plan"].plan_id,
            revision=w["plan"].revision,
            step_id=step.step_id,
            actor=w["actor"],
            goal=hub_goal("P4-4 write " + step.step_id),
            approver=w["approver"],
            policy_set_id=w["policy_set_id"],
            policy_version=policy_version,
            registry=w["registry"],
            now=now or w["now"],
        )
    session.commit()
    return result.task


def execute_step_via_hub(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    with scoped_connector_registry(w["registry"]):
        return execute_hub_task(
            session,
            actor=w["actor"],
            task_id=task.task_id,
            registry=w["registry"],
            now=now or w["now"],
        )


def plan_ledger_count(session: Session, w: dict[str, Any]) -> int:
    return int(
        session.scalar(
            select(func.count(PlanBudgetLedger.id)).where(
                PlanBudgetLedger.request_id == w["request"].id
            )
        )
        or 0
    )
