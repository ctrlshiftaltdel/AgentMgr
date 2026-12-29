"""Tests for P4-1 (#198): internal static DAG coordinator lifecycle, conflicts & §5.1 summary."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import threading
from typing import Any
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.contracts import EvidenceProvenance, InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    ServiceIdentity,
)
from app.governance.principal import (
    GovernancePrincipal,
    principal_ref,
    system_recovery_principal,
)
from app.identity.hub_tokens import hash_token
from app.identity.models import HubToken
from app.plans.clarifications import (
    answer_clarification_question,
    cancel_clarification_question,
    create_clarification_question,
)
from app.plans.coordinator import (
    AUDIT_PLAN_REVISION_ACTIVATED,
    AUDIT_PLAN_REVISION_CLOSED,
    AUDIT_PLAN_REVISION_SUBMITTED,
    AUDIT_PLAN_REVISION_SUPERSEDED,
    PlanCoordinatorError,
    activate_plan_revision,
    revoke_plan_revision,
    submit_plan_revision,
    summarize_plan_status,
)
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.execution import lock_plan_business_operation, lock_plan_execution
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
from app.plans.service import claim_operation_writer
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.worker import claim_specific_task, claim_task
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.workflow.models import ApprovalStep, WorkflowInstance

_HEX_A = "a" * 64
_HEX_B = "b" * 64
_HEX_C = "c" * 64
_HEX_D = "d" * 64
_NOW = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)


def _scope(resource_id: str = "res_invoice_001") -> dict[str, Any]:
    return {
        "scope_type": "self",
        "resource_ids": [resource_id],
        "connector_ids": ["conn_finance_01"],
        "exclude_resource_ids": [],
        "data_classifications": ["internal"],
    }


def _make_registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    registry.register(
        InProcessAdapterSpec(
            adapter_id="adapter.finance",
            version="1.0.0",
            operations=frozenset({"create_voucher", "read_voucher"}),
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        )
    )
    registry.register(
        InProcessAdapterSpec(
            adapter_id="adapter.finance.alt",
            version="1.0.0",
            operations=frozenset({"create_voucher"}),
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        )
    )
    return registry


def _person_actor(company_id: int, employee_id: int, perms: frozenset[tuple[str, str, str]] = frozenset()) -> GovernancePrincipal:
    return GovernancePrincipal(
        principal_id=principal_ref("prin", employee_id),
        principal_type="person",
        employee_id=employee_id,
        service_identity_id=None,
        company_id=company_id,
        role_ids=(),
        account_status="active",
        identity_assurance="verified_session",
        effective_permissions=perms,
    )


def _service_actor(company_id: int, service_identity_pk: int) -> GovernancePrincipal:
    svc_ref = principal_ref("svc", service_identity_pk)
    return GovernancePrincipal(
        principal_id=svc_ref,
        principal_type="service",
        employee_id=None,
        service_identity_id=svc_ref,
        service_identity_pk=service_identity_pk,
        company_id=company_id,
        role_ids=(),
        account_status="active",
        identity_assurance="verified_mtls",
    )


def _publish_service_and_cap(
    session: Session,
    *,
    company_id: int,
    approver_id: int,
    service_key: str,
    adapter_id: str,
    contract_id: str,
    contract_hash: str,
    internal_op: str = "create_voucher",
    health_status: str = "healthy",
    svc_status: str = "PUBLISHED",
    cap_status: str = "PUBLISHED",
    suspension_reason: str | None = None,
) -> tuple[DispatchService, DispatchCapability]:
    svc = DispatchService(
        service_key=service_key,
        name=service_key,
        transport_protocol="internal_in_process",
        auth_mode="none",
        driver_kind="internal_in_process",
        internal_adapter_id=adapter_id,
        internal_adapter_version="1.0.0",
        health_status=health_status,
        declaration={"v": 1},
        lifecycle_status=svc_status,
        suspension_reason=suspension_reason if svc_status == "SUSPENDED" else None,
        contract_hash=contract_hash,
        approved_contract_hash=contract_hash if svc_status in {"PUBLISHED", "SUSPENDED"} else None,
        approver_employee_id=approver_id if svc_status in {"PUBLISHED", "SUSPENDED"} else None,
        verified_at=_NOW,
        approved_at=_NOW if svc_status in {"PUBLISHED", "SUSPENDED"} else None,
        published_at=_NOW if svc_status in {"PUBLISHED", "SUSPENDED"} else None,
        suspended_at=_NOW if svc_status == "SUSPENDED" else None,
        removed_at=_NOW if svc_status == "REMOVED" else None,
    )
    session.add(svc)
    session.flush()
    session.add(DispatchServiceCompany(service_id=svc.id, company_id=company_id))
    session.flush()

    cap = DispatchCapability(
        service_id=svc.id,
        tool_contract_id=contract_id,
        tool_contract_version="1.0.0",
        declaration={"v": 1},
        risk_level="medium",
        required_permissions=[],
        confirmation_policy="approve",
        internal_operation=internal_op,
        timeout_seconds=60,
        budget={"max_calls": 10},
        hooks={},
        direct_bypass_risk={"present": False},
        tool_contract_hash=contract_hash,
        approved_contract_hash=contract_hash if cap_status in {"PUBLISHED", "SUSPENDED"} else None,
        approver_employee_id=approver_id if cap_status in {"PUBLISHED", "SUSPENDED"} else None,
        verified_at=_NOW,
        approved_at=_NOW if cap_status in {"PUBLISHED", "SUSPENDED"} else None,
        published_at=_NOW if cap_status in {"PUBLISHED", "SUSPENDED"} else None,
        suspended_at=_NOW if cap_status == "SUSPENDED" else None,
        removed_at=_NOW if cap_status == "REMOVED" else None,
        lifecycle_status=cap_status,
        suspension_reason=suspension_reason if cap_status == "SUSPENDED" else None,
    )
    session.add(cap)
    session.flush()
    session.add(DispatchCapabilityCompany(capability_id=cap.id, company_id=company_id))
    session.flush()
    return svc, cap


def _seed_env(session: Session) -> dict[str, Any]:
    company_a = Company(name="Acme A", status="active")
    company_b = Company(name="Acme B", status="active")
    session.add_all([company_a, company_b])
    session.flush()

    emp_a1 = Employee(company_id=company_a.id, employee_no="A001", status="active")
    emp_a2 = Employee(company_id=company_a.id, employee_no="A002", status="active")
    emp_a_off = Employee(company_id=company_a.id, employee_no="A003", status="inactive")
    emp_b1 = Employee(company_id=company_b.id, employee_no="B001", status="active")
    session.add_all([emp_a1, emp_a2, emp_a_off, emp_b1])
    session.flush()

    si = ServiceIdentity(
        company_id=company_a.id,
        name="svc_plan_coord_test",
        owner_employee_id=emp_a1.id,
        status="active",
    )
    session.add(si)
    session.flush()

    svc1, cap1 = _publish_service_and_cap(
        session,
        company_id=company_a.id,
        approver_id=emp_a2.id,
        service_key="finance.vouchers",
        adapter_id="adapter.finance",
        contract_id="finance.vouchers.create",
        contract_hash=_HEX_A,
        internal_op="create_voucher",
    )
    cap1_read = DispatchCapability(
        service_id=svc1.id,
        tool_contract_id="finance.vouchers.read",
        tool_contract_version="1.0.0",
        declaration={"v": 1},
        risk_level="low",
        required_permissions=[],
        confirmation_policy="none",
        internal_operation="read_voucher",
        timeout_seconds=60,
        budget={"max_calls": 10},
        hooks={},
        direct_bypass_risk={"present": False},
        tool_contract_hash=_HEX_C,
        approved_contract_hash=_HEX_C,
        approver_employee_id=emp_a2.id,
        verified_at=_NOW,
        approved_at=_NOW,
        published_at=_NOW,
        lifecycle_status="PUBLISHED",
    )
    session.add(cap1_read)
    session.flush()
    session.add(DispatchCapabilityCompany(capability_id=cap1_read.id, company_id=company_a.id))
    session.flush()

    svc2, cap2 = _publish_service_and_cap(
        session,
        company_id=company_a.id,
        approver_id=emp_a2.id,
        service_key="finance.vouchers_alt",
        adapter_id="adapter.finance.alt",
        contract_id="finance.vouchers_alt.create",
        contract_hash=_HEX_D,
        internal_op="create_voucher",
    )

    req = HubRequest(
        request_id="req_coord_0001",
        company_id=company_a.id,
        requester_principal_id=principal_ref("prin", emp_a1.id),
        requester_employee_id=emp_a1.id,
        source="hub_rest",
        idempotency_key="idem_coord_0001",
        input_hash=_HEX_B,
        normalized_input={"action": "archive_and_draft"},
        input_revision=2,
        plan_revision=1,
        input_versions=[],
        status="accepted",
    )
    req2 = HubRequest(
        request_id="req_coord_0002",
        company_id=company_a.id,
        requester_principal_id=principal_ref("prin", emp_a1.id),
        requester_employee_id=emp_a1.id,
        source="hub_rest",
        idempotency_key="idem_coord_0002",
        input_hash=_HEX_C,
        normalized_input={"action": "other_request"},
        input_revision=1,
        plan_revision=1,
        input_versions=[],
        status="accepted",
    )
    session.add_all([req, req2])
    session.flush()

    session.commit()
    return {
        "company_a": company_a.id,
        "company_b": company_b.id,
        "emp_a1": emp_a1.id,
        "emp_a2": emp_a2.id,
        "emp_a_off": emp_a_off.id,
        "emp_b1": emp_b1.id,
        "si_pk": si.id,
        "svc1_id": svc1.id,
        "cap1_id": cap1.id,
        "cap1_read_id": cap1_read.id,
        "svc2_id": svc2.id,
        "cap2_id": cap2.id,
        "req_id": req.id,
        "req_ref": req.request_id,
        "req2_id": req2.id,
        "req2_ref": req2.request_id,
    }


def _step_spec(
    step_id: str,
    *,
    action_id: str = "create_voucher",
    call_role: str = "primary_write",
    service_key: str = "finance.vouchers",
    tool_contract_id: str = "finance.vouchers.create",
    tool_contract_hash: str = _HEX_A,
    depends_on: tuple[str, ...] = (),
    operation_key: str | None = "finance:create_voucher:inv_001",
    operation_fingerprint: str | None = _HEX_B,
    argument_template: dict[str, Any] | None = None,
    allowed_output_fields: tuple[str, ...] = (),
    completion_condition: dict[str, Any] | None = None,
    estimated_calls: int = 1,
    estimated_cost_units: Decimal = Decimal("1.00"),
) -> PlanStepSpec:
    return PlanStepSpec(
        step_id=step_id,
        action_id=action_id,
        call_role=call_role,
        service_key=service_key,
        tool_contract_id=tool_contract_id,
        tool_contract_version="1.0.0",
        tool_contract_hash=tool_contract_hash,
        depends_on=depends_on,
        resource_scope=_scope(),
        argument_template=argument_template or {"invoice_ref": "inv_001"},
        allowed_input_fields=("invoice_ref",),
        allowed_output_fields=allowed_output_fields,
        completion_condition=completion_condition or {"validator": "voucher_readback"},
        operation_key=operation_key,
        operation_fingerprint=operation_fingerprint,
        estimated_calls=estimated_calls,
        estimated_cost_units=estimated_cost_units,
        timeout_seconds=60,
    )


def _plan_spec(
    fx: dict[str, Any],
    steps: tuple[PlanStepSpec, ...],
    *,
    plan_id: str = "plan_coord_0001",
    revision: int = 1,
    input_revision: int = 2,
    max_calls: int = 10,
    max_cost_units: Decimal | None = Decimal("20.00"),
    max_runtime_seconds: int = 600,
    deadline_at: str = "2026-12-30T12:00:00Z",
    requester_principal_id: str | None = None,
    owner_principal_id: str | None = None,
) -> PlanDagSpec:
    req_prin = requester_principal_id or principal_ref("prin", fx["emp_a1"])
    own_prin = owner_principal_id or principal_ref("prin", fx["emp_a1"])
    return PlanDagSpec(
        company_id=fx["company_a"],
        plan_id=plan_id,
        revision=revision,
        input_revision=input_revision,
        requester_principal_id=req_prin,
        owner_principal_id=own_prin,
        deadline_at=deadline_at,
        budget=PlanBudgetSpec(
            max_steps=10,
            max_calls=max_calls,
            max_cost_units=max_cost_units,
            max_runtime_seconds=max_runtime_seconds,
        ),
        steps=steps,
    )


def _make_op(
    session: Session,
    fx: dict[str, Any],
    *,
    operation_id: str,
    service_id: int | None = None,
    operation_key: str = "finance:create_voucher:inv_001",
    natural_business_key: str | None = "finance:create_voucher:inv_001",
    fingerprint: str = _HEX_B,
    status: str = "open",
    first_request_id: int | None = None,
    active_writer_task_id: str | None = None,
) -> BusinessOperation:
    op = BusinessOperation(
        operation_id=operation_id,
        company_id=fx["company_a"],
        service_id=service_id or fx["svc1_id"],
        operation_key=operation_key,
        natural_business_key=natural_business_key,
        key_origin="natural" if natural_business_key else "generated",
        business_domain="finance",
        action="create_voucher",
        operation_fingerprint=fingerprint,
        canonical_content={"invoice_ref": "inv_001"},
        first_request_id=first_request_id or fx["req_id"],
        active_writer_task_id=active_writer_task_id,
        status=status,
    )
    session.add(op)
    session.flush()
    return op


def _make_task(
    session: Session,
    fx: dict[str, Any],
    *,
    task_id: str,
    state: str = "queued",
    attempt: int = 0,
    stop_confirmed: bool = False,
    with_grant: bool = False,
    grant_status: str = "active",
    with_confirmation: str | None = None,
    with_lease: bool = False,
    with_workflow: bool = False,
    result_extra: dict[str, Any] | None = None,
) -> tuple[Task, ExecutionGrant | None, TaskConfirmation | None, TaskLease | None, WorkflowInstance | None]:
    emp_id = fx["emp_a1"]
    prin = principal_ref("prin", emp_id)
    grant_row: ExecutionGrant | None = None
    if with_grant:
        dec = GovernanceDecisionRecord(
            company_id=fx["company_a"],
            decision_id=f"gdec_{task_id}",
            decision_revision=1,
            decision_hash=f"sha256:{_HEX_A}",
            decision_purpose="initial_execution",
            correlation_id=f"corr_{task_id}",
            task_id=task_id,
            task_revision=1,
            principal_type="person",
            principal_id=prin,
            decision_type="allow",
            reason_codes=["policy_allowed"],
            policy_set_id="polset_coord_0001",
            policy_version="1.0.0",
            policy_content_hash=f"sha256:{_HEX_A}",
            constraints={},
            document={},
            request_hash=f"sha256:{_HEX_A}",
            evaluated_at=_NOW,
            expires_at=_NOW + timedelta(hours=1),
        )
        session.add(dec)
        session.flush()
        grant_row = ExecutionGrant(
            company_id=fx["company_a"],
            grant_id=f"grnt_{task_id}",
            idempotency_key=f"idem_g_{task_id}",
            decision_id=dec.decision_id,
            decision_revision=1,
            decision_hash=f"sha256:{_HEX_A}",
            decision_purpose="initial_execution",
            decision_type="allow",
            correlation_id=f"corr_{task_id}",
            task_id=task_id,
            task_revision=1,
            task_idempotency_key=f"idem_{task_id}",
            subject_type="person",
            subject_id=prin,
            subject_employee_id=emp_id,
            execution_mode="governed_resource_access",
            capabilities=["finance.vouchers.create@1.0.0"],
            resource_scope=_scope(),
            policy_set_id="polset_coord_0001",
            policy_version="1.0.0",
            policy_content_hash=f"sha256:{_HEX_A}",
            tool_contract_version="1.0.0",
            tool_contract_id="finance.vouchers.create",
            tool_contract_hash=_HEX_A,
            issued_at=_NOW,
            expires_at=_NOW + timedelta(hours=1),
            budget={"max_calls": 1},
            usage={"calls": 0, "cost_units": 0},
            consumption_mode="single_use",
            status=grant_status,
            usable=(grant_status == "active"),
            consumed_at=_NOW if grant_status == "consumed" else None,
            consumed_by_call_id=f"call_{task_id}" if grant_status == "consumed" else None,
            revoked_at=_NOW if grant_status == "revoked" else None,
            revoked_by_principal_id=prin if grant_status == "revoked" else None,
            revocation_reason="policy_changed" if grant_status == "revoked" else None,
        )
        session.add(grant_row)
        session.flush()

    effective_attempt = attempt
    if state in {"dispatched", "running", "verifying", "succeeded", "partial_success"} and effective_attempt < 1:
        effective_attempt = 1

    task = Task(
        company_id=fx["company_a"],
        task_id=task_id,
        idempotency_key=f"idem_{task_id}",
        request_hash=f"sha256:{_HEX_A}",
        correlation_id=f"corr_{task_id}",
        requester_principal_id=prin,
        requester_employee_id=emp_id,
        owner_principal_id=prin,
        owner_employee_id=emp_id,
        owner_account_status="active",
        owner_escalation=None,
        execution_mode="governed_resource_access",
        record_completeness="complete" if (with_grant or effective_attempt >= 1) else "pre_execution_incomplete",
        grant_id=grant_row.grant_id if grant_row is not None else None,
        grant_status=grant_status if grant_row is not None else None,
        state=state,
        attempt=effective_attempt,
        stop_confirmed=stop_confirmed or state in {"cancelled", "timed_out"},
        result=dict(result_extra or {}),
        needs_human_origin="verifying" if state == "needs_human" else None,
    )
    session.add(task)
    session.flush()

    wf_row: WorkflowInstance | None = None
    if with_workflow:
        wf_row = WorkflowInstance(
            business_type="task",
            business_id=task.id,
            workflow_type="task_approval",
            status="pending",
        )
        session.add(wf_row)
        session.flush()
        session.add(
            ApprovalStep(
                instance_id=wf_row.id,
                step_no=1,
                approver_id=fx["emp_a2"],
                status="pending",
            )
        )
        task.workflow_instance_id = wf_row.id
        session.flush()

    conf_row: TaskConfirmation | None = None
    if with_confirmation is not None:
        conf_row = TaskConfirmation(
            confirmation_id=f"conf_{task_id}",
            task_id=task_id,
            payload_hash=f"sha256:{_HEX_B}",
            purpose="high_impact_action",
            status=with_confirmation,
            confirmed_by_principal_id=prin if with_confirmation in {"satisfied", "consumed"} else None,
            satisfied_at=_NOW if with_confirmation in {"satisfied", "consumed"} else None,
            issued_at=_NOW,
            expires_at=_NOW + timedelta(minutes=15),
            consumed_at=_NOW if with_confirmation == "consumed" else None,
            consumed_by_call_id=f"call_{task_id}" if with_confirmation == "consumed" else None,
        )
        session.add(conf_row)
        session.flush()

    lease_row: TaskLease | None = None
    if with_lease:
        lease_row = TaskLease(
            task_id=task_id,
            worker_id="worker-coord-1",
            fencing_token=1,
            acquired_at=_NOW,
            lease_expires_at=_NOW + timedelta(minutes=5),
        )
        session.add(lease_row)
        session.flush()

    return task, grant_row, conf_row, lease_row, wf_row


def _bind_step_task(
    session: Session,
    plan: Plan,
    step: PlanStep,
    task_id: str,
    *,
    binding_status: str = "active",
) -> PlanStepTask:
    row = PlanStepTask(
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task_id,
        call_role=step.call_role,
        binding_status=binding_status,
        deactivation_reason="init_inactive" if binding_status != "active" else None,
        deactivated_at=_NOW if binding_status != "active" else None,
    )
    session.add(row)
    session.flush()
    return row


def _make_clarification(
    session: Session,
    fx: dict[str, Any],
    *,
    question_id: str,
    scope: str = "plan",
    plan_revision: int = 1,
    step_id: str | None = None,
    task_id: str | None = None,
    task_state_revision: int | None = None,
    task_payload_hash: str | None = None,
    status: str = "pending",
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> ClarificationQuestion:
    eff_issued_at = issued_at if issued_at is not None else _NOW
    eff_expires_at = (
        expires_at if expires_at is not None else eff_issued_at + timedelta(minutes=15)
    )
    q = ClarificationQuestion(
        question_id=question_id,
        company_id=fx["company_a"],
        request_id=fx["req_id"],
        requester_principal_id=principal_ref("prin", fx["emp_a1"]),
        requester_employee_id=fx["emp_a1"],
        scope=scope,
        plan_revision=plan_revision,
        step_id=step_id,
        task_id=task_id if scope == "task" else None,
        task_state_revision=(
            (task_state_revision if task_state_revision is not None else 1)
            if scope == "task"
            else None
        ),
        task_payload_hash=(
            (task_payload_hash or f"sha256:{_HEX_A}")
            if scope == "task"
            else None
        ),
        prompt="Which invoice directory should be used?",
        field_schema={"directory": {"label": "Directory", "type": "string", "required": True}},
        allowed_fields=["directory"],
        status=status,
        issued_at=eff_issued_at,
        expires_at=eff_expires_at,
    )
    session.add(q)
    session.flush()
    return q


def _fresh_engine(test_db_url: str) -> Engine:
    engine = create_engine(test_db_url)
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    return engine


# ---------------------------------------------------------------------------
# Trusted static definition, principal, org, input_revision & catalog checks
# ---------------------------------------------------------------------------


def test_submit_rejects_untrusted_definition_dynamic_constructs_and_bad_actors(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            # Raw dict is rejected (only trusted PlanDagSpec allowed)
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition={"plan_id": "plan_coord_0001"},  # type: ignore[arg-type]
                    request_id=fx["req_id"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_untrusted_definition"

            # Dynamic branch/loop/script construct rejected
            dyn_spec = _plan_spec(
                fx,
                (_step_spec("s1", argument_template={"branch": "x"}),),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=dyn_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_untrusted_definition"

            # Unauthorized allowed_output_fields must be rejected without persisting plan/step rows
            unauth_output_spec = _plan_spec(
                fx,
                (_step_spec("s1", allowed_output_fields=("voucher_id",)),),
            )
            with pytest.raises(
                PlanCoordinatorError,
                match="capability is not authorized to issue StepOutput snapshots",
            ) as exc_out:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=unauth_output_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc_out.value.reason_code == "plan_untrusted_definition"
            assert exc_out.value.context.get("reason") == "output_source_not_authorized"
            assert (
                session.scalars(
                    select(Plan.id).where(Plan.request_id == fx["req_id"])
                ).all()
                == []
            )
            assert (
                session.scalars(
                    select(PlanStep.id).where(PlanStep.request_id == fx["req_id"])
                ).all()
                == []
            )

            valid_spec = _plan_spec(fx, (_step_spec("s1"),))

            # Cross-company actor rejected
            b_actor = _person_actor(fx["company_b"], fx["emp_b1"])
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=b_actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_company_mismatch"

            # Disabled employee rejected
            off_actor = _person_actor(fx["company_a"], fx["emp_a_off"])
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=off_actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # Unrelated employee without company manage permission rejected
            other_actor = _person_actor(fx["company_a"], fx["emp_a2"])
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=other_actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # System recovery principal cannot submit/mutate revisions
            recovery_actor = system_recovery_principal(fx["company_a"])
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=recovery_actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # input_revision > request.input_revision rejected
            bad_input_rev = _plan_spec(fx, (_step_spec("s1"),), input_revision=3)
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=bad_input_rev,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_input_revision_invalid"

            # Stale input_revision < request.input_revision also rejected
            stale_input_rev = _plan_spec(fx, (_step_spec("s1"),), input_revision=1)
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=stale_input_rev,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_input_revision_invalid"

            # Mismatched requester_principal_id rejected
            bad_req_prin = _plan_spec(
                fx,
                (_step_spec("s1"),),
                requester_principal_id=principal_ref("prin", fx["emp_a2"]),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=bad_req_prin,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_request_mismatch"

            # Cross-company owner_employee_id rejected
            bad_owner = _plan_spec(
                fx,
                (_step_spec("s1"),),
                owner_principal_id=principal_ref("prin", fx["emp_b1"]),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=bad_owner,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_b1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_company_mismatch"

            # Unrelated service actor in same company (even owned by requester) is NOT delegated
            svc_actor = _service_actor(fx["company_a"], fx["si_pk"])
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=svc_actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # Unsupported role_ owner rejected
            role_owner = _plan_spec(
                fx,
                (_step_spec("s1"),),
                owner_principal_id="role_finance",
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=role_owner,
                    request_id=fx["req_id"],
                    owner_employee_id=None,
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_request_mismatch"

            # Real requester succeeds
            res = submit_plan_revision(
                session,
                actor=actor,
                definition=valid_spec,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            assert res.plan.revision_state == "pending"
            session.commit()
    finally:
        engine.dispose()


def test_submit_and_coord_reject_self_claimed_owner_admin_service_and_runtime(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            emp_a3 = Employee(
                company_id=fx["company_a"], employee_no="A004", status="active"
            )
            session.add(emp_a3)
            session.flush()
            session.commit()

            requester = _person_actor(fx["company_a"], fx["emp_a1"])
            other_emp = _person_actor(fx["company_a"], fx["emp_a2"])
            other_admin = _person_actor(
                fx["company_a"],
                fx["emp_a2"],
                perms=frozenset({("identity", "manage", "company")}),
            )
            third_emp = _person_actor(fx["company_a"], emp_a3.id)
            svc_actor = _service_actor(fx["company_a"], fx["si_pk"])
            runtime_actor = replace(svc_actor, principal_type="runtime")

            # Same-company employee self-claiming definition.owner_principal_id on first submit
            self_claim_v1 = _plan_spec(
                fx,
                (_step_spec("s1"),),
                owner_principal_id=principal_ref("prin", fx["emp_a2"]),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=other_emp,
                    definition=self_claim_v1,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a2"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # Identity manager (with or without self-claimed owner) cannot submit
            for candidate in (
                _plan_spec(fx, (_step_spec("s1"),)),
                self_claim_v1,
            ):
                with pytest.raises(PlanCoordinatorError) as exc:
                    submit_plan_revision(
                        session,
                        actor=other_admin,
                        definition=candidate,
                        request_id=fx["req_id"],
                        owner_employee_id=fx["emp_a2"],
                        registry=registry,
                        now=_NOW,
                    )
                assert exc.value.reason_code == "plan_actor_unauthorized"

            # Service and runtime principals cannot submit for a human requester
            for bad_actor in (svc_actor, runtime_actor):
                with pytest.raises(PlanCoordinatorError) as exc:
                    submit_plan_revision(
                        session,
                        actor=bad_actor,
                        definition=_plan_spec(fx, (_step_spec("s1"),)),
                        request_id=fx["req_id"],
                        owner_employee_id=fx["emp_a1"],
                        registry=registry,
                        now=_NOW,
                    )
                assert exc.value.reason_code == "plan_actor_unauthorized"

            # Real requester submits rev 1 with persisted owner emp_a2
            sub1 = submit_plan_revision(
                session,
                actor=requester,
                definition=self_claim_v1,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a2"],
                registry=registry,
                now=_NOW,
            )
            assert sub1.plan.revision_state == "pending"
            session.commit()

            # Non-participating service, runtime, admin & third employee cannot activate/summarize/revoke
            third_admin = replace(
                third_emp,
                effective_permissions=frozenset({("identity", "manage", "company")}),
            )
            for bad_actor in (svc_actor, runtime_actor, third_emp, third_admin):
                with pytest.raises(PlanCoordinatorError) as exc:
                    activate_plan_revision(
                        session,
                        actor=bad_actor,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        revision=1,
                        registry=registry,
                        now=_NOW,
                    )
                assert exc.value.reason_code == "plan_actor_unauthorized"
                with pytest.raises(PlanCoordinatorError) as exc:
                    summarize_plan_status(
                        session,
                        actor=bad_actor,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        now=_NOW,
                    )
                assert exc.value.reason_code == "plan_actor_unauthorized"
                with pytest.raises(PlanCoordinatorError) as exc:
                    revoke_plan_revision(
                        session,
                        actor=bad_actor,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        revision=1,
                        now=_NOW,
                    )
                assert exc.value.reason_code == "plan_actor_unauthorized"

            # Persisted owner emp_a2 CAN activate rev 1 and submit rev 2
            act1 = activate_plan_revision(
                session,
                actor=other_emp,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            assert act1.plan.revision_state == "active"

            # Third employee self-claiming owner on rev 2 is still rejected
            third_self_claim = _plan_spec(
                fx,
                (_step_spec("s2", operation_key="finance:create_voucher:inv_t3"),),
                revision=2,
                owner_principal_id=principal_ref("prin", emp_a3.id),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=third_emp,
                    definition=third_self_claim,
                    request_id=fx["req_id"],
                    owner_employee_id=emp_a3.id,
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # Persisted owner emp_a2 submits rev 2 successfully
            sub2 = submit_plan_revision(
                session,
                actor=other_emp,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s2", operation_key="finance:create_voucher:inv_o2"),),
                    revision=2,
                    owner_principal_id=principal_ref("prin", fx["emp_a2"]),
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a2"],
                registry=registry,
                now=_NOW,
            )
            assert sub2.plan.revision == 2
            session.commit()

            # Service-originated request: owner employee of ServiceIdentity cannot act for it
            svc_req = HubRequest(
                request_id="req_coord_svc_01",
                company_id=fx["company_a"],
                requester_principal_id=svc_actor.principal_id,
                requester_employee_id=None,
                source="hub_rest",
                idempotency_key="idem_coord_svc_01",
                input_hash=_HEX_D,
                normalized_input={"action": "service_origin"},
                input_revision=1,
                plan_revision=1,
                input_versions=[],
                status="accepted",
            )
            session.add(svc_req)
            session.flush()
            svc_plan_spec = _plan_spec(
                fx,
                (_step_spec("s_svc", operation_key="finance:create_voucher:inv_svc1"),),
                plan_id="plan_coord_svc_01",
                revision=1,
                input_revision=1,
                requester_principal_id=svc_actor.principal_id,
                owner_principal_id=principal_ref("prin", fx["emp_a1"]),
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=requester,
                    definition=svc_plan_spec,
                    request_id=svc_req.id,
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_actor_unauthorized"

            # The actual service requester itself CAN submit with a valid person owner
            svc_sub = submit_plan_revision(
                session,
                actor=svc_actor,
                definition=svc_plan_spec,
                request_id=svc_req.id,
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            assert svc_sub.plan.revision_state == "pending"
            session.commit()
    finally:
        engine.dispose()


def test_submit_and_activate_reject_catalog_hash_drift_suspended_and_unregistered(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            # Wrong contract hash rejected
            bad_hash = _plan_spec(fx, (_step_spec("s1", tool_contract_hash=_HEX_D),))
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=bad_hash,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_catalog_unavailable"

            # Empty registry rejects internal_in_process adapter
            empty_reg = ConnectorRegistry()
            valid_spec = _plan_spec(fx, (_step_spec("s1"),))
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=valid_spec,
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=empty_reg,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_catalog_unavailable"

            # Submit succeeds while published, then capability suspends before activation
            sub = submit_plan_revision(
                session,
                actor=actor,
                definition=valid_spec,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            session.commit()

            cap = session.get(DispatchCapability, fx["cap1_id"])
            assert cap is not None
            cap.lifecycle_status = "SUSPENDED"
            cap.suspension_reason = "contract_drift"
            cap.suspended_at = _NOW
            session.commit()

            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=sub.plan.revision,
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_catalog_unavailable"
            assert session.get(Plan, sub.plan.id).revision_state == "pending"  # type: ignore[union-attr]
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Revision lifecycle: pending -> active -> superseded / closed, no restoration
# ---------------------------------------------------------------------------


def test_submit_freezes_old_unexecuted_steps_preserves_succeeded_and_blocks_restore(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op_done = _make_op(
                session,
                fx,
                operation_id="op_done_0001",
                operation_key="finance:create_voucher:inv_done",
                natural_business_key="finance:create_voucher:inv_done",
                fingerprint=_HEX_B,
                status="open",
            )
            op_unexec = _make_op(
                session,
                fx,
                operation_id="op_unexec_0001",
                operation_key="finance:create_voucher:inv_todo",
                natural_business_key="finance:create_voucher:inv_todo",
                fingerprint=_HEX_C,
                status="open",
            )
            spec_v1 = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_done",
                        operation_key=op_done.operation_key,
                        operation_fingerprint=_HEX_B,
                    ),
                    _step_spec(
                        "s_todo",
                        depends_on=("s_done",),
                        operation_key=op_unexec.operation_key,
                        operation_fingerprint=_HEX_C,
                    ),
                ),
                revision=1,
            )
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=spec_v1,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s_done": op_done.id, "s_todo": op_unexec.id},
                registry=registry,
                now=_NOW,
            )
            act1 = activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            assert act1.plan.revision_state == "active"

            step_done = next(s for s in sub1.steps if s.step_id == "s_done")
            step_todo = next(s for s in sub1.steps if s.step_id == "s_todo")
            t_done, _, _, _, _ = _make_task(
                session,
                fx,
                task_id="task_done_0001",
                state="succeeded",
                result_extra={"result_ref": "voucher:v_done_1"},
            )
            t_todo, g_todo, c_todo, l_todo, wf_todo = _make_task(
                session,
                fx,
                task_id="task_todo_0001",
                state="queued",
                with_grant=True,
                with_confirmation="satisfied",
                with_lease=True,
                with_workflow=True,
            )
            op_done.status = "succeeded"
            op_done.active_writer_task_id = t_done.task_id
            claim_operation_writer(
                session,
                company_id=fx["company_a"],
                operation_id=op_unexec.id,
                task_id=t_todo.task_id,
                call_role="primary_write",
                request_id=fx["req_id"],
                now=_NOW,
            )
            b_done = _bind_step_task(session, sub1.plan, step_done, t_done.task_id)
            b_todo = _bind_step_task(session, sub1.plan, step_todo, t_todo.task_id)
            q_task_todo = _make_clarification(
                session,
                fx,
                question_id="clarq_task_todo_001",
                scope="task",
                plan_revision=1,
                step_id="s_todo",
                task_id=t_todo.task_id,
                task_state_revision=max(1, t_todo.state_revision),
            )
            q_task_done = _make_clarification(
                session,
                fx,
                question_id="clarq_task_done_001",
                scope="task",
                plan_revision=1,
                step_id="s_done",
                task_id=t_done.task_id,
                task_state_revision=max(1, t_done.state_revision),
            )
            q_plan = _make_clarification(
                session,
                fx,
                question_id="clarq_plan_0001",
                scope="plan",
                plan_revision=1,
                step_id="s_todo",
            )
            session.commit()

            # Submit rev 2 omitting already-succeeded s_done and replacing s_todo with a new op
            op_todo_v2 = _make_op(
                session,
                fx,
                operation_id="op_unexec_0002",
                operation_key="finance:create_voucher:inv_todo_v2",
                natural_business_key="finance:create_voucher:inv_todo_v2",
                fingerprint=_HEX_D,
                status="open",
            )
            spec_v2 = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_todo_v2",
                        operation_key=op_todo_v2.operation_key,
                        operation_fingerprint=_HEX_D,
                    ),
                ),
                revision=2,
            )
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=spec_v2,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s_todo_v2": op_todo_v2.id},
                expected_current_revision=1,
                registry=registry,
                now=_NOW + timedelta(seconds=10),
            )
            session.commit()

            # Verify unexecuted step frozen, task cancelled, writer released,
            # only the frozen task's clarification cancelled (never plan-level or unrelated task's)
            assert sub2.plan.revision_state == "pending"
            assert sub2.frozen_effects.frozen_step_ids == ("s_todo",)
            assert g_todo is not None and g_todo.grant_id in sub2.frozen_effects.revoked_grant_ids
            assert c_todo is not None and c_todo.confirmation_id in sub2.frozen_effects.expired_confirmation_ids
            assert l_todo is not None and l_todo.id in sub2.frozen_effects.released_lease_ids
            assert wf_todo is not None and wf_todo.id in sub2.frozen_effects.cancelled_workflow_ids
            assert t_todo.task_id in sub2.frozen_effects.cancelled_task_ids
            assert op_unexec.operation_id in sub2.frozen_effects.released_operation_ids
            assert sub2.frozen_effects.cancelled_clarification_ids == (
                q_task_todo.question_id,
            )

            session.expire_all()
            assert session.get(PlanStepTask, b_done.id).binding_status == "active"  # type: ignore[union-attr]
            assert session.get(PlanStepTask, b_todo.id).binding_status == "superseded"  # type: ignore[union-attr]
            assert session.get(ExecutionGrant, g_todo.id).status == "revoked"  # type: ignore[union-attr]
            todo_after = session.get(Task, t_todo.id)
            assert todo_after is not None
            assert todo_after.state == "cancelled"
            assert todo_after.stop_confirmed is True
            assert todo_after.grant_status == "revoked"
            op_unexec_after = session.get(BusinessOperation, op_unexec.id)
            assert op_unexec_after is not None
            assert op_unexec_after.status == "failed_no_side_effects"
            assert op_unexec_after.active_writer_task_id is None
            assert session.get(TaskConfirmation, c_todo.id).status == "expired"  # type: ignore[union-attr]
            lease_after = session.get(TaskLease, l_todo.id)
            assert lease_after is not None
            assert lease_after.released_at is not None
            assert lease_after.fencing_token == 1
            assert session.get(WorkflowInstance, wf_todo.id).status == "canceled"  # type: ignore[union-attr]
            ap_step = session.scalar(
                select(ApprovalStep).where(ApprovalStep.instance_id == wf_todo.id)
            )
            assert ap_step is not None and ap_step.status == "skipped"
            assert session.get(ClarificationQuestion, q_task_todo.id).status == "cancelled"  # type: ignore[union-attr]
            assert session.get(ClarificationQuestion, q_task_done.id).status == "pending"  # type: ignore[union-attr]
            assert session.get(ClarificationQuestion, q_plan.id).status == "pending"  # type: ignore[union-attr]

            # Submitting rev 3 while rev 2 is pending supersedes rev 2
            spec_v3 = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_todo_v3",
                        operation_key="finance:create_voucher:inv_todo_v3",
                        operation_fingerprint=_HEX_D,
                    ),
                ),
                revision=3,
            )
            sub3 = submit_plan_revision(
                session,
                actor=actor,
                definition=spec_v3,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW + timedelta(seconds=20),
            )
            assert sub3.superseded_pending_revisions == (2,)
            session.commit()

            # Old pending rev 2 cannot be activated/restored
            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW + timedelta(seconds=25),
                )
            assert exc.value.reason_code == "plan_revision_immutable"

            # Unresolved request-level clarification blocks activating rev 3
            with pytest.raises(PlanCoordinatorError) as exc_clar:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=3,
                    expected_active_revision=1,
                    registry=registry,
                    now=_NOW + timedelta(seconds=28),
                )
            assert exc_clar.value.reason_code == "plan_state_conflict"
            assert session.get(Plan, sub3.plan.id).revision_state == "pending"  # type: ignore[union-attr]

            # Resolve request-level clarification, then rev 3 activates
            q_plan_live = session.get(ClarificationQuestion, q_plan.id)
            assert q_plan_live is not None
            q_plan_live.status = "cancelled"
            session.commit()

            # Activate rev 3 -> supersedes rev 1, preserves cross-revision side effect
            act3 = activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=3,
                expected_active_revision=1,
                registry=registry,
                now=_NOW + timedelta(seconds=30),
            )
            assert act3.superseded_revisions == (1,)
            assert act3.plan.revision_state == "active"
            assert act3.summary.cross_revision_side_effects is True
            assert act3.summary.has_side_effects is True
            assert any(
                item["revision"] == 1 and item["result_ref"] == "voucher:v_done_1"
                for item in act3.summary.retained_results
            )
            session.commit()

            # Superseded rev 1 cannot be restored or revoked
            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=1,
                    registry=registry,
                    now=_NOW + timedelta(seconds=35),
                )
            assert exc.value.reason_code == "plan_revision_immutable"

            with pytest.raises(PlanCoordinatorError) as exc:
                revoke_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=1,
                    now=_NOW + timedelta(seconds=35),
                )
            assert exc.value.reason_code == "plan_revision_immutable"

            actions = set(
                session.scalars(
                    select(AuditEvent.action).where(
                        AuditEvent.resource_type == "plan",
                        AuditEvent.resource_id == "plan_coord_0001",
                    )
                )
            )
            assert {
                AUDIT_PLAN_REVISION_SUBMITTED,
                AUDIT_PLAN_REVISION_ACTIVATED,
                AUDIT_PLAN_REVISION_SUPERSEDED,
            }.issubset(actions)
    finally:
        engine.dispose()


def test_plan_id_mismatch_and_non_monotonic_revision_rejected(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            session.commit()

            # Duplicate revision 1 rejected
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_revision_conflict"

            # Gap revision 3 rejected
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(fx, (_step_spec("s1"),), revision=3),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_revision_conflict"

            # Different plan_id for same request rejected
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(
                        fx, (_step_spec("s1"),), plan_id="plan_coord_other", revision=2
                    ),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_id_mismatch"

            # Reusing plan_id on another request rejected
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(
                        fx, (_step_spec("s1"),), revision=1, input_revision=1
                    ),
                    request_id=fx["req2_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_id_mismatch"
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Blocking execution/cancel/verify/unknown, succeeded redo & cross-service keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("task_state", "expected_code"),
    [
        ("dispatched", "plan_conflict_in_flight"),
        ("running", "plan_conflict_in_flight"),
        ("verifying", "plan_conflict_in_flight"),
        ("cancel_requested", "plan_conflict_in_flight"),
        ("unknown", "plan_conflict_unknown"),
        ("succeeded", "plan_write_already_succeeded"),
    ],
)
def test_blocks_conflicting_submit_and_activate_for_active_or_succeeded_states(
    test_db_url: str,
    task_state: str,
    expected_code: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(session, fx, operation_id="op_blk_0001", status="open")
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            task, _, _, _, _ = _make_task(
                session, fx, task_id="task_blk_0001", state=task_state
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], task.task_id)
            session.commit()

            # Saving conflicting rev 2 as pending IS allowed; old active rev 1 stays untouched
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=2),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            session.commit()
            assert sub2.plan.revision_state == "pending"
            assert session.get(Plan, sub1.plan.id).revision_state == "active"  # type: ignore[union-attr]
            assert sub2.frozen_effects.frozen_step_ids == ()

            # Activating conflicting rev 2 IS blocked
            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == expected_code
            assert session.get(Plan, sub2.plan.id).revision_state == "pending"  # type: ignore[union-attr]
            assert session.get(Plan, sub1.plan.id).revision_state == "active"  # type: ignore[union-attr]

            # Read-only verify_readback on succeeded write IS allowed (does not redo write)
            if task_state == "succeeded":
                ro = submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(
                        fx,
                        (
                            _step_spec(
                                "s_verify",
                                call_role="verify_readback",
                                tool_contract_id="finance.vouchers.read",
                                tool_contract_hash=_HEX_C,
                                operation_key=op.operation_key,
                                operation_fingerprint=_HEX_B,
                            ),
                        ),
                        revision=3,
                    ),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
                assert ro.plan.revision == 3
                assert ro.superseded_pending_revisions == (2,)
                act_ro = activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=3,
                    registry=registry,
                    now=_NOW,
                )
                assert act_ro.plan.revision_state == "active"
            else:
                # Revoking plan revision is also blocked while in-flight/unknown
                with pytest.raises(PlanCoordinatorError) as exc_rev:
                    revoke_plan_revision(
                        session,
                        actor=actor,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        revision=1,
                        now=_NOW,
                    )
                assert exc_rev.value.reason_code == expected_code
    finally:
        engine.dispose()


def test_activate_rechecks_conflict_and_blocks_consumed_confirmation(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(session, fx, operation_id="op_race_0001", status="open")
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            # Stage rev 2 while rev 1 is unexecuted (no task yet)
            submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=2),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            # Now rev 1 acquires a queued task whose confirmation was already consumed
            task, _, _, _, _ = _make_task(
                session,
                fx,
                task_id="task_cons_0001",
                state="queued",
                with_confirmation="consumed",
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], task.task_id)
            session.commit()

            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_conflict_in_flight"
    finally:
        engine.dispose()


def test_cross_service_and_cross_revision_natural_key_conflicts(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            # Existing operation on service 1 with natural key finance:create_voucher:inv_nat
            _make_op(
                session,
                fx,
                operation_id="op_nat_svc1",
                service_id=fx["svc1_id"],
                operation_key="finance:create_voucher:inv_nat",
                natural_business_key="finance:create_voucher:inv_nat",
                fingerprint=_HEX_B,
                status="open",
                first_request_id=fx["req_id"],
            )
            session.commit()

            # Cross-service natural key conflict on service 2 (same key, same fingerprint)
            spec_svc2 = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_alt",
                        service_key="finance.vouchers_alt",
                        tool_contract_id="finance.vouchers_alt.create",
                        tool_contract_hash=_HEX_D,
                        operation_key="finance:create_voucher:inv_nat",
                        operation_fingerprint=_HEX_B,
                    ),
                ),
                plan_id="plan_coord_0002",
                revision=1,
                input_revision=1,
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=spec_svc2,
                    request_id=fx["req2_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_natural_key_conflict"

            # Same natural key on service 2 with DIFFERENT fingerprint
            spec_fp_conflict = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_alt",
                        service_key="finance.vouchers_alt",
                        tool_contract_id="finance.vouchers_alt.create",
                        tool_contract_hash=_HEX_D,
                        operation_key="finance:create_voucher:inv_nat",
                        operation_fingerprint=_HEX_C,
                    ),
                ),
                plan_id="plan_coord_0002",
                revision=1,
                input_revision=1,
            )
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=spec_fp_conflict,
                    request_id=fx["req2_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_business_operation_conflict"

            # Unknown on service 1 blocks service 2 with plan_conflict_unknown
            op1 = session.scalar(
                select(BusinessOperation).where(BusinessOperation.operation_id == "op_nat_svc1")
            )
            assert op1 is not None
            op1.status = "unknown"
            session.commit()
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=spec_svc2,
                    request_id=fx["req2_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_conflict_unknown"

            # Succeeded on service 1 blocks service 2 with plan_write_already_succeeded
            op1.status = "succeeded"
            session.commit()
            with pytest.raises(PlanCoordinatorError) as exc:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=spec_svc2,
                    request_id=fx["req2_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc.value.reason_code == "plan_write_already_succeeded"
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# §5.1 fact-based status summaries & cross-revision budget exhaustion
# ---------------------------------------------------------------------------


def test_status_summary_cross_revision_budget_exhaustion_side_effects_and_unknown(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (
                        _step_spec(
                            "s1",
                            operation_key="finance:create_voucher:b1",
                            estimated_cost_units=Decimal("2.00"),
                        ),
                    ),
                    revision=1,
                    max_calls=2,
                    max_cost_units=Decimal("10.00"),
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            t1, _, _, _, _ = _make_task(
                session,
                fx,
                task_id="task_bud_0001",
                state="failed",
                attempt=1,
                stop_confirmed=True,
            )
            session.add(
                TaskAttempt(
                    task_id=t1.task_id,
                    attempt_number=1,
                    state="failed",
                    started_at=_NOW,
                    ended_at=_NOW + timedelta(seconds=1),
                    stop_confirmed=True,
                    side_effect_conclusion="NONE",
                    side_effect_evidence_refs=["evidence:reconciler:none"],
                    side_effect_evidence_source=f"reconciler:{actor.principal_id}",
                )
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], t1.task_id)
            # Consume 1 call / 6.00 cost on rev 1
            session.add(
                PlanBudgetLedger(
                    call_id="call_bud_0001",
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    plan_row_id=sub1.plan.id,
                    plan_id=sub1.plan.plan_id,
                    revision=1,
                    step_row_id=sub1.steps[0].id,
                    step_id="s1",
                    task_id=t1.task_id,
                    call_role="primary_write",
                    attempt=1,
                    cost_units=Decimal("6.00"),
                )
            )
            session.commit()

            # Rev 2 with same cap (2 calls / 10.00 cost)
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (
                        _step_spec(
                            "s2",
                            operation_key="finance:create_voucher:b2",
                            estimated_cost_units=Decimal("1.00"),
                        ),
                        _step_spec(
                            "s3",
                            depends_on=("s2",),
                            operation_key="finance:create_voucher:b3",
                            estimated_cost_units=Decimal("1.00"),
                        ),
                    ),
                    revision=2,
                    max_calls=2,
                    max_cost_units=Decimal("10.00"),
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                registry=registry,
                now=_NOW,
            )
            t2, _, _, _, _ = _make_task(
                session, fx, task_id="task_bud_0002", state="awaiting_approval"
            )
            _bind_step_task(session, sub2.plan, sub2.steps[0], t2.task_id)
            # Consume 2nd cumulative call (2/2 calls exhausted, 10.00/10.00 cost exhausted)
            session.add(
                PlanBudgetLedger(
                    call_id="call_bud_0002",
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    plan_row_id=sub2.plan.id,
                    plan_id=sub2.plan.plan_id,
                    revision=2,
                    step_row_id=sub2.steps[0].id,
                    step_id="s2",
                    task_id=t2.task_id,
                    call_role="primary_write",
                    attempt=1,
                    cost_units=Decimal("4.00"),
                )
            )
            session.commit()

            # Budget exhausted, NO side effects -> failed
            s_no_fx = summarize_plan_status(
                session,
                actor=system_recovery_principal(fx["company_a"]),
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                persist=True,
                now=_NOW,
            )
            assert s_no_fx.budget_exhausted is True
            assert s_no_fx.used_calls == 2
            assert s_no_fx.used_cost_units == Decimal("10.00")
            assert s_no_fx.status == "failed"
            assert s_no_fx.reason_code == "budget_exhausted"

            # Now rev 1's step had PRESENT side effects -> cross-revision partially_succeeded
            t1.state = "succeeded"
            t1.result = {"result_ref": "voucher:v_r1"}
            session.commit()

            s_with_fx = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                persist=True,
                now=_NOW,
            )
            assert s_with_fx.status == "partially_succeeded"
            assert s_with_fx.reason_code == "budget_exhausted_with_side_effects"
            assert s_with_fx.cross_revision_side_effects is True
            assert len(s_with_fx.retained_results) == 1

            # Unknown result with exhausted budget -> escalates to needs_human!
            t2.state = "unknown"
            session.commit()
            s_unk_exhausted = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                persist=True,
                now=_NOW,
            )
            assert s_unk_exhausted.status == "needs_human"
            assert s_unk_exhausted.reason_code == "budget_exhausted_reconciliation_required"
            assert len(s_unk_exhausted.unknown_steps) == 1
            assert s_unk_exhausted.delivery_status == "independent"
            assert sub2.plan.status == "needs_human"
            assert sub2.plan.status_summary is not None
    finally:
        engine.dispose()


def test_status_summary_pending_phases_revoked_token_and_close(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            sub = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (
                        _step_spec("s1", operation_key="finance:create_voucher:p1"),
                        _step_spec("s2", depends_on=("s1",), operation_key="finance:create_voucher:p2"),
                    ),
                    revision=1,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )

            # Pending clarification -> awaiting_input
            q = _make_clarification(session, fx, question_id="clarq_sum_0001", plan_revision=1)
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "awaiting_input"
            )
            q.status = "cancelled"

            # awaiting_approval wins over unstarted sibling
            t1, g1, _, _, _ = _make_task(
                session, fx, task_id="task_sum_0001", state="awaiting_approval", with_grant=True
            )
            _bind_step_task(session, sub.plan, sub.steps[0], t1.task_id)
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "awaiting_approval"
            )

            # awaiting_confirmation
            t1.state = "awaiting_confirmation"
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "awaiting_confirmation"
            )

            # Queued with revoked HubToken -> awaiting_authorization
            tok = HubToken(
                company_id=fx["company_a"],
                employee_id=fx["emp_a1"],
                issued_by_employee_id=fx["emp_a1"],
                issued_at=_NOW,
                audience="hub",
                scopes=["hub.write"],
                token_hash=hash_token("tok_revoked_test_value_123456"),
                expires_at=_NOW + timedelta(hours=1),
                revoked_at=_NOW,
                revocation_reason="manual_revoke",
            )
            session.add(tok)
            session.flush()
            t1.state = "queued"
            t1.result = {
                "hub_authorization": {
                    "source_kind": "hub_token",
                    "company_id": fx["company_a"],
                    "employee_id": fx["emp_a1"],
                    "token_id": tok.token_id,
                    "audience": "hub",
                    "scopes": ["hub.write"],
                }
            }
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "awaiting_authorization"
            )

            # Unknown with remaining budget -> reconciling
            t1.state = "unknown"
            t1.grant_status = "revoked"
            assert g1 is not None
            g1.status = "revoked"
            g1.usable = False
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "reconciling"
            )

            # Both succeeded -> succeeded
            t1.state = "succeeded"
            t1.attempt = 1
            t2, _, _, _, _ = _make_task(session, fx, task_id="task_sum_0002", state="succeeded")
            _bind_step_task(session, sub.plan, sub.steps[1], t2.task_id)
            session.commit()
            assert (
                summarize_plan_status(
                    session, actor=actor, company_id=fx["company_a"], request_id=fx["req_id"], now=_NOW
                ).status
                == "succeeded"
            )

            # Close/revoke plan with succeeded history -> closed + succeeded
            closed = revoke_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                reason="done_close",
                now=_NOW,
            )
            assert closed.plan.revision_state == "closed"
            assert closed.plan.status == "succeeded"
            assert closed.summary.revision_state == "closed"
            assert closed.plan.status_summary is not None
            assert closed.plan.status_summary["revision_state"] == "closed"
            session.commit()

            assert session.scalar(
                select(AuditEvent.action).where(
                    AuditEvent.resource_type == "plan",
                    AuditEvent.resource_id == "plan_coord_0001",
                    AuditEvent.action == AUDIT_PLAN_REVISION_CLOSED,
                )
            )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Concurrency & atomic rollback tests
# ---------------------------------------------------------------------------


def test_concurrent_submit_serializes_version_conflict(test_db_url: str) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            session.commit()

        barrier = threading.Barrier(2)

        def _worker(tag: str) -> str:
            with Session(engine) as s:
                worker_actor = _person_actor(fx["company_a"], fx["emp_a1"])
                barrier.wait(timeout=10)
                try:
                    submit_plan_revision(
                        s,
                        actor=worker_actor,
                        definition=_plan_spec(
                            fx,
                            (
                                _step_spec(
                                    f"s_{tag}",
                                    operation_key=f"finance:create_voucher:race_{tag}",
                                ),
                            ),
                            revision=2,
                        ),
                        request_id=fx["req_id"],
                        owner_employee_id=fx["emp_a1"],
                        registry=registry,
                        now=_NOW,
                    )
                    s.commit()
                    return "ok"
                except PlanCoordinatorError as exc:
                    s.rollback()
                    return exc.reason_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = sorted(pool.map(_worker, ("a", "b")))

        assert outcomes == ["ok", "plan_revision_conflict"]
        with Session(engine) as check:
            revs = list(
                check.scalars(
                    select(Plan.revision)
                    .where(Plan.request_id == fx["req_id"])
                    .order_by(Plan.revision.asc())
                )
            )
            assert revs == [1, 2]
    finally:
        engine.dispose()


def test_concurrent_activate_and_revoke_serialize_without_partial_commit(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            session.commit()

        barrier = threading.Barrier(2)

        def _activate() -> str:
            with Session(engine) as s:
                a = _person_actor(fx["company_a"], fx["emp_a1"])
                barrier.wait(timeout=10)
                try:
                    activate_plan_revision(
                        s,
                        actor=a,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        revision=1,
                        registry=registry,
                        now=_NOW,
                    )
                    s.commit()
                    return "activated"
                except PlanCoordinatorError as exc:
                    s.rollback()
                    return f"err:{exc.reason_code}"

        def _revoke() -> str:
            with Session(engine) as s:
                a = _person_actor(fx["company_a"], fx["emp_a1"])
                barrier.wait(timeout=10)
                try:
                    revoke_plan_revision(
                        s,
                        actor=a,
                        company_id=fx["company_a"],
                        request_id=fx["req_id"],
                        revision=1,
                        reason="race_cancel",
                        now=_NOW,
                    )
                    s.commit()
                    return "closed"
                except PlanCoordinatorError as exc:
                    s.rollback()
                    return f"err:{exc.reason_code}"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_act = pool.submit(_activate)
            f_rev = pool.submit(_revoke)
            results = (f_act.result(), f_rev.result())

        # Either activate ran first (then revoke closed it), OR revoke ran first (then activate rejected).
        assert results in {
            ("activated", "closed"),
            ("err:plan_revision_immutable", "closed"),
        }
        with Session(engine) as check:
            plan = check.scalar(select(Plan).where(Plan.request_id == fx["req_id"]))
            assert plan is not None
            assert plan.revision_state == "closed"
            assert plan.status == "cancelled"
    finally:
        engine.dispose()


def test_submit_failure_rolls_back_atomically_without_partial_freeze(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op_rb = _make_op(session, fx, operation_id="op_rb_0001", status="open")
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op_rb.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            t1, g1, c1, l1, wf1 = _make_task(
                session,
                fx,
                task_id="task_rb_0001",
                state="queued",
                with_grant=True,
                with_confirmation="satisfied",
                with_lease=True,
                with_workflow=True,
            )
            claim_operation_writer(
                session,
                company_id=fx["company_a"],
                operation_id=op_rb.id,
                task_id=t1.task_id,
                call_role="primary_write",
                request_id=fx["req_id"],
                now=_NOW,
            )
            b1 = _bind_step_task(session, sub1.plan, sub1.steps[0], t1.task_id)
            q1 = _make_clarification(
                session,
                fx,
                question_id="clarq_rb_0001",
                scope="task",
                plan_revision=1,
                step_id="s1",
                task_id=t1.task_id,
                task_state_revision=max(1, t1.state_revision),
            )
            session.commit()

            # Force a failure on audit write at the very end of submit_plan_revision
            with patch(
                "app.plans.coordinator.record_event",
                side_effect=RuntimeError("simulated_audit_failure"),
            ):
                with pytest.raises(RuntimeError, match="simulated_audit_failure"):
                    submit_plan_revision(
                        session,
                        actor=actor,
                        definition=_plan_spec(
                            fx,
                            (
                                _step_spec(
                                    "s1_new",
                                    operation_key="finance:create_voucher:rb_new",
                                    operation_fingerprint=_HEX_D,
                                ),
                            ),
                            revision=2,
                        ),
                        request_id=fx["req_id"],
                        owner_employee_id=fx["emp_a1"],
                        registry=registry,
                        now=_NOW,
                    )

            # Nested savepoint rolled back completely: rev 2 absent, rev 1 untouched
            session.expire_all()
            revs = list(
                session.scalars(
                    select(Plan.revision)
                    .where(Plan.request_id == fx["req_id"])
                    .order_by(Plan.revision.asc())
                )
            )
            assert revs == [1]
            assert session.get(PlanStepTask, b1.id).binding_status == "active"  # type: ignore[union-attr]
            assert g1 is not None and session.get(ExecutionGrant, g1.id).status == "active"  # type: ignore[union-attr]
            assert c1 is not None and session.get(TaskConfirmation, c1.id).status == "satisfied"  # type: ignore[union-attr]
            assert l1 is not None and session.get(TaskLease, l1.id).released_at is None  # type: ignore[union-attr]
            assert wf1 is not None and session.get(WorkflowInstance, wf1.id).status == "pending"  # type: ignore[union-attr]
            assert session.get(ClarificationQuestion, q1.id).status == "pending"  # type: ignore[union-attr]
            t1_after = session.get(Task, t1.id)
            assert t1_after is not None
            assert t1_after.state == "queued"
            assert t1_after.stop_confirmed is False
            assert t1_after.grant_status == "active"
            op_rb_after = session.get(BusinessOperation, op_rb.id)
            assert op_rb_after is not None
            assert op_rb_after.status == "in_flight"
            assert op_rb_after.active_writer_task_id == t1.task_id
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Pending-save conflict resolution & cross-path lock ordering tests
# ---------------------------------------------------------------------------


def test_pending_revision_saved_during_in_flight_activates_after_stop_none(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(session, fx, operation_id="op_pend_0001", status="open")
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            task, _, _, _, _ = _make_task(
                session, fx, task_id="task_pend_0001", state="running", attempt=1
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], task.task_id)
            op.status = "in_flight"
            op.active_writer_task_id = task.task_id
            session.commit()

            # Same-key DIFFERENT fingerprint is still rejected on save
            with pytest.raises(PlanCoordinatorError) as exc_fp:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(
                        fx,
                        (_step_spec("s1", operation_fingerprint=_HEX_C),),
                        revision=2,
                    ),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW,
                )
            assert exc_fp.value.reason_code == "plan_business_operation_conflict"

            # Same-key SAME fingerprint saves cleanly as pending while rev 1 runs
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=2),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            session.commit()
            assert sub2.plan.revision_state == "pending"

            # Activation blocked while rev 1 is running
            with pytest.raises(PlanCoordinatorError) as exc_act:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW,
                )
            assert exc_act.value.reason_code == "plan_conflict_in_flight"

            # Once rev 1 stops cleanly with explicit NONE side effects, rev 2 activates
            task.state = "failed"
            task.stop_confirmed = True
            session.add(
                TaskAttempt(
                    task_id=task.task_id,
                    attempt_number=1,
                    state="failed",
                    started_at=_NOW,
                    ended_at=_NOW + timedelta(seconds=1),
                    stop_confirmed=True,
                    side_effect_conclusion="NONE",
                    side_effect_evidence_refs=["evidence:reconciler:none"],
                    side_effect_evidence_source=f"reconciler:{actor.principal_id}",
                )
            )
            op.status = "failed_no_side_effects"
            op.active_writer_task_id = None
            session.commit()

            act2 = activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                registry=registry,
                now=_NOW + timedelta(seconds=5),
            )
            assert act2.plan.revision_state == "active"
            assert act2.superseded_revisions == (1,)
    finally:
        engine.dispose()


def test_lock_order_sql_sequence_plan_before_bizop_and_request_key_share(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(session, fx, operation_id="op_seq_0001", status="open")
            sub = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            task, _, _, _, _ = _make_task(
                session, fx, task_id="task_seq_0001", state="queued"
            )
            _bind_step_task(session, sub.plan, sub.steps[0], task.task_id)
            session.commit()

        events: list[tuple[str, str]] = []

        def _capture(
            conn: Any,
            cursor: Any,
            statement: str,
            parameters: Any,
            context: Any,
            executemany: bool,
        ) -> None:
            del conn, cursor, context, executemany
            sql = " ".join(statement.lower().split())
            if "pg_advisory_xact_lock" in sql:
                lock_key = ""
                if isinstance(parameters, dict):
                    lock_key = str(parameters.get("lock_key", ""))
                events.append(("advisory", lock_key))
            elif "from requests" in sql and "for key share" in sql:
                events.append(("req_key_share", ""))
            elif "from requests" in sql and ("for share" in sql or "for update" in sql):
                events.append(("req_strong_lock", ""))
            elif "from plans " in sql and "for update" in sql:
                events.append(("plan_for_update", ""))
            elif "from plan_steps " in sql and "for update" in sql:
                events.append(("step_for_update", ""))
            elif "from plan_step_tasks " in sql and "for update" in sql:
                events.append(("binding_for_update", ""))
            elif "from business_operations " in sql and "for update" in sql:
                events.append(("bizop_for_update", ""))
            elif "from tasks " in sql and "for update" in sql:
                events.append(("task_for_update", ""))

        event.listen(engine, "before_cursor_execute", _capture)
        try:
            with Session(engine) as session:
                actor = _person_actor(fx["company_a"], fx["emp_a1"])
                summarize_plan_status(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    now=_NOW,
                )
        finally:
            event.remove(engine, "before_cursor_execute", _capture)

        kinds = [k for k, _ in events]
        assert "req_strong_lock" not in kinds
        idx_coord = next(
            i
            for i, (k, v) in enumerate(events)
            if k == "advisory" and v.startswith("plan_coord:")
        )
        idx_req = kinds.index("req_key_share")
        idx_plan = kinds.index("plan_for_update")
        idx_step = kinds.index("step_for_update")
        idx_bind = kinds.index("binding_for_update")
        idx_bizop_adv = next(
            i
            for i, (k, v) in enumerate(events)
            if k == "advisory" and v.startswith("bizop:")
        )
        idx_bizop_row = kinds.index("bizop_for_update")
        idx_task = kinds.index("task_for_update")

        assert (
            idx_coord
            < idx_req
            < idx_plan
            < idx_step
            < idx_bind
            < idx_bizop_adv
            < idx_bizop_row
            < idx_task
        )
    finally:
        engine.dispose()


def test_cross_path_execution_and_coordinator_no_deadlock(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(session, fx, operation_id="op_xlock_0001", status="open")
            sub = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(fx, (_step_spec("s1"),), revision=1),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            task, _, _, _, _ = _make_task(
                session, fx, task_id="task_xlock_0001", state="queued"
            )
            _bind_step_task(session, sub.plan, sub.steps[0], task.task_id)
            op_id = op.id
            op_key = op.operation_key
            task_id = task.task_id
            session.commit()

        # Interleaving 1: execution holds Plan->Step->Binding before bizop;
        # coordinator enters and waits on Plan WITHOUT holding bizop advisory;
        # execution then acquires bizop + updates requests.status (FOR NO KEY UPDATE).
        exec_holds_plan = threading.Event()
        coord_entered = threading.Event()
        bizop_lock_key = f"bizop:{fx['company_a']}:{op_key}"

        def _exec_path() -> str:
            with Session(engine) as s:
                s.execute(text("SET lock_timeout = '5s'"))
                pl = lock_plan_execution(s, task_id=task_id, now=_NOW)
                assert pl is not None
                exec_holds_plan.set()
                assert coord_entered.wait(timeout=5)
                # Poll until coordinator is actually blocked waiting on our Plan row lock.
                waiter_seen = False
                for _ in range(100):
                    row = s.execute(
                        text(
                            "SELECT 1 FROM pg_locks "
                            "WHERE locktype = 'transactionid' AND NOT granted "
                            "LIMIT 1"
                        )
                    ).first()
                    if row is not None:
                        waiter_seen = True
                        break
                    threading.Event().wait(0.02)
                assert waiter_seen, "coordinator never blocked waiting on Plan lock"
                # Prove coordinator does NOT hold bizop advisory lock while waiting on Plan.
                got_bizop = bool(
                    s.execute(
                        text(
                            "SELECT pg_try_advisory_xact_lock("
                            "hashtextextended(:lock_key, 0))"
                        ),
                        {"lock_key": bizop_lock_key},
                    ).scalar_one()
                )
                assert got_bizop, "coordinator held bizop advisory lock before Plan lock"
                lock_plan_business_operation(s, plan_lock=pl)
                req = s.get(HubRequest, fx["req_id"], populate_existing=True)
                assert req is not None
                req.status = "in_progress"
                req.updated_at = _NOW + timedelta(seconds=1)
                s.flush()
                s.commit()
                return "exec_ok"

        def _coord_path() -> str:
            with Session(engine) as s:
                s.execute(text("SET lock_timeout = '5s'"))
                assert exec_holds_plan.wait(timeout=5)
                coord_entered.set()
                a = _person_actor(fx["company_a"], fx["emp_a1"])
                res = submit_plan_revision(
                    s,
                    actor=a,
                    definition=_plan_spec(fx, (_step_spec("s1"),), revision=2),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    operation_bindings={"s1": op_id},
                    registry=registry,
                    now=_NOW + timedelta(seconds=2),
                )
                s.commit()
                return f"coord_ok:{res.plan.revision_state}"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_exec = pool.submit(_exec_path)
            f_coord = pool.submit(_coord_path)
            assert f_exec.result(timeout=10) == "exec_ok"
            assert f_coord.result(timeout=10) == "coord_ok:pending"

        # Interleaving 2: coordinator holds HubRequest(FOR KEY SHARE) + Plan->Step->Binding;
        # _sync_linked_requests style UPDATE requests(FOR NO KEY UPDATE) must NOT block.
        coord_holds_req = threading.Event()
        req_updated = threading.Event()

        def _coord_holder() -> str:
            with Session(engine) as s:
                s.execute(text("SET lock_timeout = '5s'"))
                a = _person_actor(fx["company_a"], fx["emp_a1"])
                summarize_plan_status(
                    s,
                    actor=a,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    now=_NOW + timedelta(seconds=3),
                )
                coord_holds_req.set()
                assert req_updated.wait(timeout=5), (
                    "UPDATE requests blocked behind coordinator HubRequest lock"
                )
                s.commit()
                return "holder_ok"

        def _req_updater() -> str:
            with Session(engine) as s:
                s.execute(text("SET lock_timeout = '2s'"))
                assert coord_holds_req.wait(timeout=5)
                req = s.get(HubRequest, fx["req_id"], populate_existing=True)
                assert req is not None
                req.status = "accepted"
                req.updated_at = _NOW + timedelta(seconds=4)
                s.flush()
                req_updated.set()
                s.commit()
                return "updater_ok"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_holder = pool.submit(_coord_holder)
            f_updater = pool.submit(_req_updater)
            assert f_updater.result(timeout=10) == "updater_ok"
            assert f_holder.result(timeout=10) == "holder_ok"
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Final-review regressions: input_revision, 0024 clarifications, budget &
# unexecuted same-key cancel/writer release
# ---------------------------------------------------------------------------


def test_activate_rejects_stale_and_future_input_revision_and_plan_clarification(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx, (_step_spec("s1"),), revision=1, input_revision=2
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            session.commit()

            # Advance request input through a real 0024 plan-level clarification
            # (input_revision 2 -> 3 and plan_revision 1 -> 2 atomically).
            q_adv = create_clarification_question(
                session,
                actor=actor,
                request_id=fx["req_ref"],
                scope="plan",
                plan_revision=1,
                step_id="s1",
                prompt="Specify cost center before activation",
                field_schema={
                    "cost_center": {
                        "label": "Cost Center",
                        "type": "string",
                        "required": True,
                        "max_length": 64,
                    }
                },
                now=_NOW,
            )
            ans_res = answer_clarification_question(
                session,
                question_id=q_adv.question_id,
                actor=actor,
                answers={"cost_center": "cc_rd_01"},
                expected_revision=1,
                now=_NOW + timedelta(seconds=1),
            )
            assert ans_res.input_revision == 3
            assert ans_res.plan_revision == 2
            session.commit()

            # Stale pending plan (input_revision=2 != req.input_revision=3) cannot activate
            with pytest.raises(PlanCoordinatorError) as exc_stale:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=1,
                    registry=registry,
                    now=_NOW,
                )
            assert exc_stale.value.reason_code == "plan_input_revision_invalid"

            # Non-current (plan_revision=1 != req.plan_revision=2) and expired
            # (expires_at <= now) pending plan-level clarifications must NOT
            # block activation or force status summary to awaiting_input.
            q_stale = _make_clarification(
                session,
                fx,
                question_id="clarq_req_stale_001",
                scope="plan",
                plan_revision=1,
                step_id="s1",
                issued_at=_NOW,
                expires_at=_NOW + timedelta(minutes=15),
            )
            q_expired = _make_clarification(
                session,
                fx,
                question_id="clarq_req_exp_0001",
                scope="plan",
                plan_revision=2,
                step_id="s1",
                issued_at=_NOW - timedelta(minutes=30),
                expires_at=_NOW,
            )
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s2", operation_key="finance:create_voucher:inv_ir3"),),
                    revision=2,
                    input_revision=3,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW + timedelta(seconds=5),
            )
            session.commit()
            assert sub2.frozen_effects.cancelled_clarification_ids == ()
            assert session.get(ClarificationQuestion, q_stale.id).status == "pending"  # type: ignore[union-attr]
            assert session.get(ClarificationQuestion, q_expired.id).status == "pending"  # type: ignore[union-attr]

            s_ignored = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                now=_NOW + timedelta(seconds=6),
            )
            assert s_ignored.pending_clarifications == ()
            assert s_ignored.status == "awaiting_authorization"

            # Stale and expired pending plan clarifications do not block activation either
            sp = session.begin_nested()
            try:
                act_unblocked = activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW + timedelta(seconds=6),
                )
                assert act_unblocked.plan.revision_state == "active"
            finally:
                sp.rollback()
            session.expire_all()

            # Current, unexpired request-level clarification (plan_revision=2 == req.plan_revision)
            # forces awaiting_input and blocks activation.
            q_req = _make_clarification(
                session,
                fx,
                question_id="clarq_req_blk_0001",
                scope="plan",
                plan_revision=2,
                step_id="s2",
                issued_at=_NOW,
                expires_at=_NOW + timedelta(minutes=15),
            )
            session.commit()

            s_live = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                now=_NOW + timedelta(seconds=6),
            )
            assert s_live.pending_clarifications == (q_req.question_id,)
            assert s_live.status == "awaiting_input"

            with pytest.raises(PlanCoordinatorError) as exc_clar:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW + timedelta(seconds=6),
                )
            assert exc_clar.value.reason_code == "plan_state_conflict"

            # 0024 forbids lowering req.input_revision and 0026 forbids persisting
            # plan.input_revision > req.input_revision, so a future input_revision
            # is rejected at submission and cannot exist in DB for activation.
            with pytest.raises(PlanCoordinatorError) as exc_fut:
                submit_plan_revision(
                    session,
                    actor=actor,
                    definition=_plan_spec(
                        fx,
                        (_step_spec("s3", operation_key="finance:create_voucher:inv_ir4"),),
                        revision=3,
                        input_revision=4,
                    ),
                    request_id=fx["req_id"],
                    owner_employee_id=fx["emp_a1"],
                    registry=registry,
                    now=_NOW + timedelta(seconds=7),
                )
            assert exc_fut.value.reason_code == "plan_input_revision_invalid"

            # Once current request-level clarification is resolved (stale/expired remain pending
            # but are ignored), activate succeeds.
            cancel_clarification_question(
                session,
                question_id=q_req.question_id,
                actor=actor,
                now=_NOW + timedelta(seconds=8),
            )
            session.commit()
            act2 = activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                registry=registry,
                now=_NOW + timedelta(seconds=8),
            )
            assert act2.plan.revision_state == "active"
    finally:
        engine.dispose()


def test_status_summary_deadline_runtime_zero_cost_and_ready_step_affordability(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])

            # Rev 1 activated at _NOW with max_runtime_seconds=600 and deadline +1h
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (
                        _step_spec(
                            "s1",
                            operation_key="finance:create_voucher:time_1",
                            estimated_cost_units=Decimal("10.00"),
                        ),
                    ),
                    revision=1,
                    max_calls=5,
                    max_cost_units=Decimal("10.00"),
                    max_runtime_seconds=600,
                    deadline_at="2026-12-29T13:00:00Z",
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            # Consume 10.00/10.00 cost, 1/5 calls
            t_led, _, _, _, _ = _make_task(
                session, fx, task_id="task_bud_zero_1", state="cancelled"
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], t_led.task_id)
            session.add(
                PlanBudgetLedger(
                    call_id="call_bud_zero_1",
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    plan_row_id=sub1.plan.id,
                    plan_id=sub1.plan.plan_id,
                    revision=1,
                    step_row_id=sub1.steps[0].id,
                    step_id="s1",
                    task_id=t_led.task_id,
                    call_role="primary_write",
                    attempt=1,
                    cost_units=Decimal("10.00"),
                )
            )
            session.commit()

            # Rev 2 activated 300s later; 0-cost ready step allowed even when used_cost == max_cost
            rev2_spec = _plan_spec(
                fx,
                (
                    _step_spec(
                        "s_zero",
                        operation_key="finance:create_voucher:time_zero",
                        estimated_cost_units=Decimal("0"),
                    ),
                ),
                revision=2,
                max_calls=5,
                max_cost_units=Decimal("10.00"),
                max_runtime_seconds=600,
                deadline_at="2026-12-29T13:00:00Z",
            )
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=rev2_spec,
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW + timedelta(seconds=300),
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                registry=registry,
                now=_NOW + timedelta(seconds=300),
            )
            session.commit()

            # At +599s from earliest activation: runtime NOT exhausted, 0-cost step allowed
            s_ok = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=599),
            )
            assert s_ok.budget_cost_exhausted is False
            assert s_ok.budget_runtime_exhausted is False
            assert s_ok.budget_deadline_exceeded is False
            assert s_ok.budget_exhausted is False
            assert s_ok.status == "awaiting_authorization"

            # 0-cost unknown step with calls/time left stays reconciling
            t_zero_unk, _, _, _, _ = _make_task(
                session, fx, task_id="task_zero_unk_1", state="unknown"
            )
            b_zero = _bind_step_task(session, sub2.plan, sub2.steps[0], t_zero_unk.task_id)
            session.commit()
            s_zero_rec = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=599),
            )
            assert s_zero_rec.status == "reconciling"

            # At +600s from earliest activation (only 300s after rev 2!): runtime exhausted -> needs_human
            s_rt_unk = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=600),
            )
            assert s_rt_unk.budget_runtime_exhausted is True
            assert s_rt_unk.budget_deadline_exceeded is False
            assert s_rt_unk.budget_exhausted is True
            assert s_rt_unk.status == "needs_human"
            assert s_rt_unk.reason_code == "budget_exhausted_reconciliation_required"
            assert s_rt_unk.to_dict()["budget"]["runtime_exhausted"] is True

            # Deadline exceeded also exhausts budget and escalates unknown to needs_human.
            # Freeze deadline_at at creation time on a separate request (0026 plans are immutable).
            dl_spec = replace(
                rev2_spec,
                plan_id="plan_coord_dl_0001",
                revision=1,
                input_revision=1,
                deadline_at=(_NOW + timedelta(seconds=500))
                .isoformat()
                .replace("+00:00", "Z"),
                steps=(
                    _step_spec(
                        "s_dl",
                        operation_key="finance:create_voucher:time_dl_1",
                        estimated_cost_units=Decimal("0"),
                    ),
                ),
            )
            sub_dl = submit_plan_revision(
                session,
                actor=actor,
                definition=dl_spec,
                request_id=fx["req2_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req2_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            t_dl_unk, _, _, _, _ = _make_task(
                session, fx, task_id="task_dl_unk_1", state="unknown"
            )
            _bind_step_task(session, sub_dl.plan, sub_dl.steps[0], t_dl_unk.task_id)
            session.commit()
            s_dl_before = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req2_id"],
                now=_NOW + timedelta(seconds=499),
            )
            assert s_dl_before.budget_deadline_exceeded is False
            assert s_dl_before.budget_runtime_exhausted is False
            assert s_dl_before.status == "reconciling"
            s_dl_unk = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req2_id"],
                now=_NOW + timedelta(seconds=500),
            )
            assert s_dl_unk.budget_deadline_exceeded is True
            assert s_dl_unk.budget_runtime_exhausted is False
            assert s_dl_unk.budget_exhausted is True
            assert s_dl_unk.status == "needs_human"
            assert s_dl_unk.reason_code == "budget_exhausted_reconciliation_required"
            assert s_dl_unk.to_dict()["budget"]["deadline_exceeded"] is True

            # Check non-zero queued/unstarted step when remaining cost insufficient
            # (sub2.plan.deadline_at stays frozen at +1h).
            t_zero_unk.state = "cancelled"
            t_zero_unk.stop_confirmed = True
            b_zero.binding_status = "superseded"
            b_zero.deactivation_reason = "test_replace"
            b_zero.deactivated_at = _NOW + timedelta(seconds=500)
            session.commit()

            sub3 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (
                        _step_spec(
                            "s_ready_costly",
                            operation_key="finance:create_voucher:time_costly",
                            estimated_cost_units=Decimal("3.00"),
                        ),
                        _step_spec(
                            "s_after",
                            depends_on=("s_ready_costly",),
                            operation_key="finance:create_voucher:time_after",
                            estimated_cost_units=Decimal("0"),
                        ),
                    ),
                    revision=3,
                    max_calls=5,
                    max_cost_units=Decimal("12.00"),
                    max_runtime_seconds=3600,
                    deadline_at="2026-12-29T15:00:00Z",
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                registry=registry,
                now=_NOW + timedelta(seconds=310),
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=3,
                registry=registry,
                now=_NOW + timedelta(seconds=310),
            )
            session.commit()

            # Remaining cost is 2.00 (12-10), ready step needs 3.00 -> stopped as failed
            s_ready_short = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=320),
            )
            assert s_ready_short.remaining_cost_units == Decimal("2.00")
            assert s_ready_short.budget_cost_exhausted is True
            assert s_ready_short.budget_exhausted is True
            assert s_ready_short.status == "failed"
            assert s_ready_short.reason_code == "budget_exhausted"

            # Same ready costly step when queued with live grant -> stops as failed, not running
            t_q_costly, g_q_costly, _, _, _ = _make_task(
                session, fx, task_id="task_q_costly_1", state="queued", with_grant=True
            )
            _bind_step_task(session, sub3.plan, sub3.steps[0], t_q_costly.task_id)
            session.commit()
            s_q_short = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=325),
            )
            assert s_q_short.status == "failed"
            assert s_q_short.reason_code == "budget_exhausted"

            # Unknown costly step with insufficient remaining cost -> needs_human
            t_q_costly.state = "unknown"
            t_q_costly.grant_status = "revoked"
            assert g_q_costly is not None
            g_q_costly.status = "revoked"
            g_q_costly.usable = False
            g_q_costly.revoked_at = _NOW + timedelta(seconds=330)
            g_q_costly.revoked_by_principal_id = actor.principal_id
            g_q_costly.revocation_reason = "execution_evidence_lost"
            session.commit()
            s_unk_short = summarize_plan_status(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=330),
            )
            assert s_unk_short.status == "needs_human"
            assert s_unk_short.reason_code == "budget_exhausted_reconciliation_required"
    finally:
        engine.dispose()


def test_same_key_revision_unexecuted_cancels_releases_writer_and_blocks_dispatched(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(
                session,
                fx,
                operation_id="op_samekey_0001",
                operation_key="finance:create_voucher:inv_same_key",
                natural_business_key="finance:create_voucher:inv_same_key",
                fingerprint=_HEX_B,
                status="open",
            )
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s1", operation_key=op.operation_key, operation_fingerprint=_HEX_B),),
                    revision=1,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            t1, g1, c1, l1, wf1 = _make_task(
                session,
                fx,
                task_id="task_samekey_001",
                state="queued",
                with_grant=True,
                with_confirmation="satisfied",
                with_lease=True,
                with_workflow=True,
            )
            claim_operation_writer(
                session,
                company_id=fx["company_a"],
                operation_id=op.id,
                task_id=t1.task_id,
                call_role="primary_write",
                request_id=fx["req_id"],
                now=_NOW,
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], t1.task_id)
            session.commit()

            # Submit rev 2 with the exact SAME operation_key & fingerprint while t1 is unexecuted
            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s1_v2", operation_key=op.operation_key, operation_fingerprint=_HEX_B),),
                    revision=2,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1_v2": op.id},
                registry=registry,
                now=_NOW + timedelta(seconds=10),
            )
            session.commit()

            assert t1.task_id in sub2.frozen_effects.cancelled_task_ids
            assert op.operation_id in sub2.frozen_effects.released_operation_ids

            session.expire_all()
            t1_after = session.get(Task, t1.id)
            assert t1_after is not None
            assert t1_after.state == "cancelled"
            assert t1_after.stop_confirmed is True
            assert t1_after.grant_status == "revoked"
            assert g1 is not None and session.get(ExecutionGrant, g1.id).status == "revoked"  # type: ignore[union-attr]
            assert c1 is not None and session.get(TaskConfirmation, c1.id).status == "expired"  # type: ignore[union-attr]
            assert wf1 is not None and session.get(WorkflowInstance, wf1.id).status == "canceled"  # type: ignore[union-attr]
            l1_after = session.get(TaskLease, l1.id)  # type: ignore[union-attr]
            assert l1_after is not None and l1_after.released_at is not None
            assert l1_after.fencing_token == 1

            # State machine events recorded (request_cancel -> confirm_stop)
            ev_types = list(
                session.scalars(
                    select(TaskEvent.event_type)
                    .where(TaskEvent.task_id == t1.task_id)
                    .order_by(TaskEvent.sequence.asc())
                )
            )
            assert "task.cancel_requested" in ev_types
            assert "execution.stopped" in ev_types

            # Operation writer released cleanly
            op_after = session.get(BusinessOperation, op.id)
            assert op_after is not None
            assert op_after.status == "failed_no_side_effects"
            assert op_after.active_writer_task_id is None

            # Old cancelled task can neither be polled nor claimed directly
            assert claim_task(
                session, worker_id="worker-old-1", actor=actor, now=_NOW + timedelta(seconds=11)
            ) is None
            with pytest.raises(TaskError):
                claim_specific_task(
                    session,
                    task_id=t1.task_id,
                    worker_id="worker-old-1",
                    now=_NOW + timedelta(seconds=11),
                )

            # Activating same-key rev 2 succeeds and a new task can claim the writer slot
            act2 = activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=2,
                registry=registry,
                now=_NOW + timedelta(seconds=15),
            )
            assert act2.plan.revision_state == "active"

            t2, _, _, _, _ = _make_task(
                session, fx, task_id="task_samekey_002", state="queued", with_grant=True
            )
            link2 = claim_operation_writer(
                session,
                company_id=fx["company_a"],
                operation_id=op.id,
                task_id=t2.task_id,
                call_role="primary_write",
                request_id=fx["req_id"],
                now=_NOW + timedelta(seconds=16),
            )
            assert isinstance(link2, BusinessOperationTask)
            _bind_step_task(session, act2.plan, sub2.steps[0], t2.task_id)
            session.commit()

            # Once dispatched (attempt >= 1), same-key rev 3 CANNOT cancel t2 or release writer
            t2.state = "dispatched"
            t2.attempt = 1
            session.add(
                TaskAttempt(
                    task_id=t2.task_id,
                    attempt_number=1,
                    state="dispatched",
                    started_at=_NOW + timedelta(seconds=17),
                )
            )
            session.commit()

            sub3 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s1_v3", operation_key=op.operation_key, operation_fingerprint=_HEX_B),),
                    revision=3,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1_v3": op.id},
                registry=registry,
                now=_NOW + timedelta(seconds=20),
            )
            session.commit()
            assert sub3.frozen_effects.cancelled_task_ids == ()
            assert sub3.frozen_effects.released_operation_ids == ()
            session.expire_all()
            assert session.get(Task, t2.id).state == "dispatched"  # type: ignore[union-attr]
            op_disp = session.get(BusinessOperation, op.id)
            assert op_disp is not None and op_disp.status == "in_flight"
            assert op_disp.active_writer_task_id == t2.task_id

            with pytest.raises(PlanCoordinatorError) as exc_disp:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=3,
                    registry=registry,
                    now=_NOW + timedelta(seconds=21),
                )
            assert exc_disp.value.reason_code == "plan_conflict_in_flight"
    finally:
        engine.dispose()


def test_queued_task_without_no_side_effect_evidence_is_not_cancelled_or_released(
    test_db_url: str,
) -> None:
    engine = _fresh_engine(test_db_url)
    registry = _make_registry()
    try:
        with Session(engine) as session:
            fx = _seed_env(session)
            actor = _person_actor(fx["company_a"], fx["emp_a1"])
            op = _make_op(
                session,
                fx,
                operation_id="op_noev_0001",
                operation_key="finance:create_voucher:inv_noev",
                natural_business_key="finance:create_voucher:inv_noev",
                fingerprint=_HEX_B,
                status="open",
            )
            sub1 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s1", operation_key=op.operation_key, operation_fingerprint=_HEX_B),),
                    revision=1,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1": op.id},
                registry=registry,
                now=_NOW,
            )
            activate_plan_revision(
                session,
                actor=actor,
                company_id=fx["company_a"],
                request_id=fx["req_id"],
                revision=1,
                registry=registry,
                now=_NOW,
            )
            t1, _, _, _, _ = _make_task(
                session,
                fx,
                task_id="task_noev_0001",
                state="queued",
                with_grant=True,
                result_extra={"no_side_effects": False},
            )
            claim_operation_writer(
                session,
                company_id=fx["company_a"],
                operation_id=op.id,
                task_id=t1.task_id,
                call_role="primary_write",
                request_id=fx["req_id"],
                now=_NOW,
            )
            _bind_step_task(session, sub1.plan, sub1.steps[0], t1.task_id)
            session.commit()

            sub2 = submit_plan_revision(
                session,
                actor=actor,
                definition=_plan_spec(
                    fx,
                    (_step_spec("s1_v2", operation_key=op.operation_key, operation_fingerprint=_HEX_B),),
                    revision=2,
                ),
                request_id=fx["req_id"],
                owner_employee_id=fx["emp_a1"],
                operation_bindings={"s1_v2": op.id},
                registry=registry,
                now=_NOW + timedelta(seconds=10),
            )
            session.commit()

            assert sub2.frozen_effects.cancelled_task_ids == ()
            assert sub2.frozen_effects.released_operation_ids == ()
            session.expire_all()
            assert session.get(Task, t1.id).state == "queued"  # type: ignore[union-attr]
            op_after = session.get(BusinessOperation, op.id)
            assert op_after is not None and op_after.status == "in_flight"
            assert op_after.active_writer_task_id == t1.task_id

            with pytest.raises(PlanCoordinatorError) as exc:
                activate_plan_revision(
                    session,
                    actor=actor,
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=2,
                    registry=registry,
                    now=_NOW + timedelta(seconds=11),
                )
            assert exc.value.reason_code == "plan_conflict_in_flight"
    finally:
        engine.dispose()
