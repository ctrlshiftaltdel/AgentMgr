"""Real-PostgreSQL end-to-end tests for P4-2 (#200) immutable ``StepOutput`` snapshots.

Written against the P4-2 contract for parallel implementation:
* model ``app.plans.models.StepOutput`` (table ``step_outputs``)
* module ``app.plans.outputs`` providing:
  - ``validate_output_edges(session, *, company_id, steps)``
  - ``resolve_plan_inputs(session, *, plan, step) -> tuple[dict, list[dict]]``
  - ``issue_step_output(session, *, plan, step, task, call_id, now=None)``

Uses real PostgreSQL, real ``internal.reimbursement@1.0.0`` capabilities
(``reimbursement.claim.create_and_submit@1.0.0`` -> ``reimbursement.claim.read@1.0.0``),
real dual-gate approval/confirmation, real PEP enforcement, and reuses fixtures
and helpers from ``app.tests.plans.test_p4_1_flow`` without mocking core paths.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api import hub_service
from app.api.errors import ApiError
from app.api.hub_auth import HubActor
from app.api.hub_service import (
    HUB_IN_PROCESS_EVIDENCE_REF,
    HUB_IN_PROCESS_VERIFIER_ID,
    HUB_IN_PROCESS_VERIFIER_VERSION,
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
from app.dispatch.registry import default_connector_registry
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim
from app.governance.policies import DEFAULT_POLICY_SET_ID, payload_hash
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.plans import outputs as plan_outputs
from app.plans.coordinator import (
    PlanCoordinatorError,
    activate_plan_revision,
    submit_plan_revision,
    summarize_plan_status,
)
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.dispatch import dispatch_step_task
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    StepOutput,
)
from app.plans.outputs import (
    issue_step_output,
    resolve_plan_inputs,
    validate_output_edges,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import Org, make_org, publish_policy
from app.tests.plans.test_p4_1_flow import (  # noqa: F401 - pytest fixtures
    REIMB_CAPABILITY,
    REIMB_CONNECTOR_ID,
    REIMB_CONTRACT_ID,
    REIMB_CONTRACT_VERSION,
    REIMB_SERVICE_KEY,
    _build_hub_actor,
    _connector_scope,
    _hub_completion_condition,
    _hub_goal,
    _pass_dual_gate,
    _reimb_payload,
    _schema,
    _utcnow,
    engine,
    session,
)

REIMB_READ_CONTRACT_ID = "reimbursement.claim.read"
REIMB_READ_CONTRACT_VERSION = "1.0.0"
REIMB_READ_CAPABILITY = f"{REIMB_READ_CONTRACT_ID}@{REIMB_READ_CONTRACT_VERSION}"

_CREATE_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "currency": {"type": "string"},
        "lines": {"type": "array"},
    },
    "required": ["currency", "lines"],
    "additionalProperties": False,
}
_CLAIM_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "claim_id": {"type": "integer", "minimum": 1},
        "claim_no": {"type": "string"},
        "status": {"type": "string"},
        "currency": {"type": "string"},
        "total_amount": {"type": "string"},
        "line_count": {"type": "integer", "minimum": 1},
    },
    "required": [
        "claim_id",
        "claim_no",
        "status",
        "currency",
        "total_amount",
        "line_count",
    ],
    "additionalProperties": False,
}
_READ_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "claim_id": {"type": "integer", "minimum": 1},
    },
    "required": ["claim_id"],
    "additionalProperties": False,
}


def _publish_cap(
    session: Session,
    *,
    service: DispatchService,
    company_id: int,
    admin_id: int,
    tool_contract_id: str,
    tool_contract_version: str,
    internal_operation: str,
    required_permissions: list[str],
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    risk: dict[str, Any],
    confirmation_policy: str,
) -> DispatchCapability:
    registry = default_connector_registry()
    decl = capability_declaration(
        internal_operation=internal_operation,
        input_schema=input_schema,
        output_schema=output_schema,
        risk=risk,
        confirmation_policy=confirmation_policy,
        required_permissions=required_permissions,
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=service.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=decl,
        actor_id=admin_id,
        registry=registry,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_id, registry=registry)
    return publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=cap.tool_contract_hash,
    )


def _setup_p4_2_world(
    session: Session,
    *,
    create_output_schema: dict[str, Any] | None = None,
    read_input_schema: dict[str, Any] | None = None,
    data_classifications: list[str] | None = None,
) -> dict[str, Any]:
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
            external_user_id=f"oidc-p42-{uuid.uuid4().hex[:8]}",
            status="active",
            verified_at=now,
        )
    )
    session.flush()

    allowed_classes = (
        list(data_classifications)
        if data_classifications is not None
        else ["public", "internal", "confidential"]
    )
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
                "allowed_data_classifications": allowed_classes,
                "required_confirmation": True,
                "required_approval": True,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            },
            {
                "rule_id": "reimb_read_back",
                "capability": REIMB_READ_CAPABILITY,
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [REIMB_CONNECTOR_ID],
                "allowed_data_classifications": allowed_classes,
                "required_confirmation": False,
                "required_approval": False,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            },
        ],
        hard_denies=[],
    )

    registry = default_connector_registry()
    svc = register_service(
        session,
        {
            "service_key": REIMB_SERVICE_KEY,
            "name": "Internal Reimbursement Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": "internal.reimbursement",
            "internal_adapter_version": "1.0.0",
            "auth_mode": "none",
        },
        actor_id=org.admin.id,
        registry=registry,
    )
    svc = verify_service(session, svc.id, actor_id=org.admin.id, registry=registry)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
    )
    write_cap = _publish_cap(
        session,
        service=svc,
        company_id=org.company.id,
        admin_id=org.admin.id,
        tool_contract_id=REIMB_CONTRACT_ID,
        tool_contract_version=REIMB_CONTRACT_VERSION,
        internal_operation="claim.create_and_submit",
        required_permissions=[
            "expense_claim/create/own",
            "expense_claim/submit/own",
        ],
        input_schema=_CREATE_INPUT_SCHEMA,
        output_schema=create_output_schema or _CLAIM_OUTPUT_SCHEMA,
        risk={"level": "medium", "side_effects": ["write"]},
        confirmation_policy="confirm_and_approve",
    )
    read_cap = _publish_cap(
        session,
        service=svc,
        company_id=org.company.id,
        admin_id=org.admin.id,
        tool_contract_id=REIMB_READ_CONTRACT_ID,
        tool_contract_version=REIMB_READ_CONTRACT_VERSION,
        internal_operation="claim.read",
        required_permissions=["expense_claim/read/own"],
        input_schema=read_input_schema or _READ_INPUT_SCHEMA,
        output_schema=_CLAIM_OUTPUT_SCHEMA,
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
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
        "write_cap": write_cap,
        "read_cap": read_cap,
        "actor": actor,
        "token_id": token_id,
        "approver": approver,
    }


def _make_req_and_op(
    session: Session,
    w: dict[str, Any],
    *,
    description: str,
    amount: str,
) -> tuple[Any, Any, dict[str, Any], str]:
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
    svc: DispatchService = w["service"]
    cleaned_content, op_fp = canonical_operation_fingerprint(
        _reimb_payload(w, description=description, amount=amount)
    )
    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=actor.governance.principal_id,
        source="hub_api",
        idempotency_key=f"p42-req-{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "reimb_and_readback", "payload": cleaned_content},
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
    return req_reg, op_res, cleaned_content, op_fp


def _build_write_step(
    w: dict[str, Any],
    *,
    cleaned_content: dict[str, Any],
    op_key: str,
    op_fp: str,
    allowed_output_fields: tuple[str, ...] = ("claim_id",),
    step_id: str = "step_write",
    resource_scope: dict[str, Any] | None = None,
) -> PlanStepSpec:
    write_cap: DispatchCapability = w["write_cap"]
    return PlanStepSpec(
        step_id=step_id,
        action_id="claim.create_and_submit",
        call_role="primary_write",
        service_key=w["service"].service_key,
        tool_contract_id=write_cap.tool_contract_id,
        tool_contract_version=write_cap.tool_contract_version,
        tool_contract_hash=write_cap.tool_contract_hash,
        resource_scope=resource_scope or _connector_scope(REIMB_CONNECTOR_ID),
        argument_template=cleaned_content,
        allowed_output_fields=allowed_output_fields,
        completion_condition=_hub_completion_condition(),
        operation_key=op_key,
        operation_fingerprint=op_fp,
        estimated_calls=1,
        estimated_cost_units=Decimal("10"),
        timeout_seconds=120,
    )


def _build_read_step(
    w: dict[str, Any],
    *,
    op_key: str,
    op_fp: str,
    argument_template: dict[str, Any] | None = None,
    depends_on: tuple[str, ...] = ("step_write",),
    allowed_input_fields: tuple[str, ...] = ("claim_id",),
    allowed_output_fields: tuple[str, ...] = (),
    step_id: str = "step_read",
    resource_scope: dict[str, Any] | None = None,
) -> PlanStepSpec:
    read_cap: DispatchCapability = w["read_cap"]
    return PlanStepSpec(
        step_id=step_id,
        action_id="claim.read",
        call_role="verify_readback",
        service_key=w["service"].service_key,
        tool_contract_id=read_cap.tool_contract_id,
        tool_contract_version=read_cap.tool_contract_version,
        tool_contract_hash=read_cap.tool_contract_hash,
        depends_on=depends_on,
        resource_scope=resource_scope or _connector_scope(REIMB_CONNECTOR_ID),
        argument_template=(
            argument_template
            if argument_template is not None
            else {"claim_id": {"source_step": "step_write", "output_field": "claim_id"}}
        ),
        allowed_input_fields=allowed_input_fields,
        allowed_output_fields=allowed_output_fields,
        completion_condition=_hub_completion_condition(),
        operation_key=op_key,
        operation_fingerprint=op_fp,
        estimated_calls=1,
        estimated_cost_units=Decimal("10"),
        timeout_seconds=120,
    )


def _submit_and_activate(
    session: Session,
    w: dict[str, Any],
    *,
    req_reg: Any,
    plan_id: str,
    steps: tuple[PlanStepSpec, ...],
    operation_bindings: dict[str, int],
    revision: int = 1,
    expected_current_revision: int | None = None,
    expected_active_revision: int = 0,
    max_calls: int = 2,
    max_cost_units: Decimal = Decimal("20"),
) -> tuple[Plan, dict[str, PlanStep]]:
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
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
    sub = submit_plan_revision(
        session,
        actor=actor.governance,
        definition=spec,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings=operation_bindings,
        expected_current_revision=expected_current_revision,
        now=now,
    )
    act = activate_plan_revision(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=revision,
        expected_active_revision=expected_active_revision,
        now=now,
    )
    return act.plan, {row.step_id: row for row in sub.steps}


def test_p4_2_flow_create_issue_snapshot_and_readback(session: Session) -> None:
    w = _setup_p4_2_world(session)
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]
    write_cap: DispatchCapability = w["write_cap"]

    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description="Flight ticket", amount="128.50"
    )
    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        allowed_output_fields=("claim_id",),
    )
    read_spec = _build_read_step(
        w,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        depends_on=("step_write",),
        allowed_input_fields=("claim_id",),
        allowed_output_fields=(),
    )
    plan, step_rows = _submit_and_activate(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec, read_spec),
        operation_bindings={
            "step_write": op_res.operation.id,
            "step_read": op_res.operation.id,
        },
    )
    write_step_row = step_rows["step_write"]
    read_step_row = step_rows["step_read"]

    # No-reference step returns the original parameters and an empty metadata list.
    write_params, write_refs = resolve_plan_inputs(
        session, plan=plan, step=write_step_row
    )
    assert write_params == cleaned_content
    assert write_refs == []

    # Before step_write completes and issues StepOutput, step_read cannot resolve or dispatch.
    with pytest.raises(TaskError):
        resolve_plan_inputs(session, plan=plan, step=read_step_row)

    with pytest.raises(TaskError) as dep_exc:
        dispatch_step_task(
            session,
            plan_id=plan_id,
            revision=1,
            step_id="step_read",
            actor=actor,
            goal=_hub_goal("P4-2 premature readback"),
            policy_set_id=w["policy"].policy_set_id,
            policy_version=w["policy"].version,
            verification_target=f"op:{op_res.operation.operation_key}",
            verification_round=1,
            now=now,
        )
    assert dep_exc.value.reason_code == "task_dependency_blocked"

    # Execute step_write through real dual gate, PEP, adapter, and verifier.
    disp_write = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-2 create reimbursement"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    queued_write = _pass_dual_gate(
        session,
        task=disp_write.task,
        actor=actor,
        approver=w["approver"],
        now=now,
    )
    session.commit()

    exec_write = execute_hub_task(
        session,
        actor=actor,
        task_id=queued_write.task_id,
        expected_revision=queued_write.state_revision,
        now=now + timedelta(seconds=1),
    )
    session.commit()
    assert exec_write["state"] == "succeeded"

    claim_id = exec_write["result"]["adapter_output"]["claim_id"]
    assert isinstance(claim_id, int) and claim_id > 0
    claim = session.get(ExpenseClaim, claim_id, populate_existing=True)
    assert claim is not None
    assert claim.status == "submitted"
    assert claim.total_amount == Decimal("128.50")

    write_attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == queued_write.task_id)
        .execution_options(populate_existing=True)
    )
    assert write_attempt is not None and write_attempt.call_id is not None

    # Immutable StepOutput issued only for explicitly allowed claim_id.
    snapshots = list(
        session.scalars(
            select(StepOutput)
            .where(StepOutput.plan_row_id == plan.id)
            .execution_options(populate_existing=True)
        )
    )
    assert len(snapshots) == 1
    snapshot = snapshots[0]
    assert snapshot.company_id == org.company.id
    assert snapshot.request_id == req_reg.request.id
    assert snapshot.plan_row_id == plan.id
    assert snapshot.step_row_id == write_step_row.id
    assert snapshot.plan_id == plan_id
    assert snapshot.revision == 1
    assert snapshot.step_id == "step_write"
    assert snapshot.task_id == queued_write.task_id
    assert snapshot.call_id == write_attempt.call_id
    assert snapshot.requester_principal_id == actor.governance.principal_id
    assert snapshot.plan_hash == plan.plan_hash
    assert snapshot.tool_contract_hash == write_cap.tool_contract_hash
    assert snapshot.verifier_id == HUB_IN_PROCESS_VERIFIER_ID
    assert snapshot.verifier_version == HUB_IN_PROCESS_VERIFIER_VERSION
    assert snapshot.result_ref == f"result_claim_{claim_id}"
    assert isinstance(snapshot.evidence_refs, list)
    assert HUB_IN_PROCESS_EVIDENCE_REF in snapshot.evidence_refs
    assert isinstance(snapshot.output_schema, dict)
    assert set(snapshot.output_schema.keys()) == {"claim_id"}
    assert snapshot.output_schema["claim_id"] == {"type": "integer", "minimum": 1}
    assert snapshot.classifications == {"claim_id": "internal"}
    assert snapshot.values_json == {"claim_id": claim_id}
    assert snapshot.output_hash.startswith("sha256:")
    assert len(snapshot.output_hash) == len("sha256:") + 64
    assert snapshot.created_at is not None

    # Resolution binds downstream business params and immutable ref metadata.
    resolved_params, resolved_refs = resolve_plan_inputs(
        session, plan=plan, step=read_step_row
    )
    assert resolved_params == {"claim_id": claim_id}
    assert len(resolved_refs) == 1
    ref_meta = resolved_refs[0]
    assert ref_meta["output_hash"] == snapshot.output_hash
    assert ref_meta["call_id"] == snapshot.call_id
    assert ref_meta["output_field"] == "claim_id"
    assert (
        ref_meta.get("source_step") == "step_write"
        or ref_meta.get("source_step_id") == "step_write"
    )
    assert (
        ref_meta.get("input_field") == "claim_id"
        or ref_meta.get("target_field") == "claim_id"
    )

    # Dispatch verify_readback bound to the same BusinessOperation with target + round.
    disp_read = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_read",
        actor=actor,
        goal=_hub_goal("P4-2 readback claim"),
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        verification_target=f"claim:{claim_id}",
        verification_round=1,
        now=now + timedelta(seconds=2),
    )
    read_task = disp_read.task
    assert read_task.state == "queued"
    op_binding = read_task.goal["operation_binding"]
    assert op_binding["call_role"] == "verify_readback"
    assert op_binding["operation_key"] == op_res.operation.operation_key
    assert op_binding["verification_target"] == f"claim:{claim_id}"
    assert op_binding["verification_round"] == 1

    frozen_payload = dict(read_task.payload)
    assert frozen_payload["business_content"] == {"claim_id": claim_id}
    assert read_task.payload_hash == payload_hash(frozen_payload)
    assert snapshot.output_hash in json.dumps(
        frozen_payload["plan_context"], sort_keys=True
    )
    assert "adapter_output" not in json.dumps(frozen_payload, sort_keys=True)
    session.commit()

    exec_read = execute_hub_task(
        session,
        actor=actor,
        task_id=read_task.task_id,
        expected_revision=read_task.state_revision,
        now=now + timedelta(seconds=3),
    )
    session.commit()
    assert exec_read["state"] == "succeeded"
    read_out = exec_read["result"]["adapter_output"]
    assert read_out["claim_id"] == claim_id
    assert read_out["status"] == "submitted"
    assert read_out["currency"] == "CNY"
    assert read_out["total_amount"] == "128.50"
    assert read_out["line_count"] == 1

    # step_read declares no allowed_output_fields, so no extra StepOutput is created.
    assert session.scalar(select(func.count(StepOutput.id))) == 1
    assert (
        session.scalar(
            select(func.count(PlanBudgetLedger.id)).where(
                PlanBudgetLedger.request_id == req_reg.request.id
            )
        )
        == 2
    )
    op_row = session.get(BusinessOperation, op_res.operation.id, populate_existing=True)
    assert op_row is not None and op_row.status == "succeeded"

    summary = summarize_plan_status(
        session,
        actor=actor.governance,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        persist=True,
        now=now + timedelta(seconds=4),
    )
    session.commit()
    assert summary.status == "succeeded"
    assert summary.used_calls == 2
    assert summary.remaining_calls == 0


def test_p4_2_no_snapshot_never_falls_back_to_raw_task_result(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    actor: HubActor = w["actor"]
    now: datetime = w["now"]

    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description="Legacy no-output write", amount="42.00"
    )
    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    # Single-step plan without allowed_output_fields: creates real claim and
    # populates task.result["adapter_output"], yet issues zero StepOutput rows.
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        allowed_output_fields=(),
    )
    plan, step_rows = _submit_and_activate(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec,),
        operation_bindings={"step_write": op_res.operation.id},
    )
    write_step_row = step_rows["step_write"]

    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-2 no snapshot write"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    queued = _pass_dual_gate(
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
        task_id=queued.task_id,
        expected_revision=queued.state_revision,
        now=now + timedelta(seconds=1),
    )
    session.commit()
    assert exec_out["state"] == "succeeded"
    assert isinstance(exec_out["result"]["adapter_output"]["claim_id"], int)
    assert session.scalar(select(func.count(StepOutput.id))) == 0

    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    write_attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert write_task is not None and write_attempt is not None
    assert (
        issue_step_output(
            session,
            plan=plan,
            step=write_step_row,
            task=write_task,
            call_id=write_attempt.call_id,
            now=now + timedelta(seconds=2),
        )
        is None
    )

    # Even with raw adapter_output present on the succeeded upstream task,
    # referencing the undeclared step_write fails closed (no fallback to raw output).
    read_spec = _build_read_step(
        w,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        depends_on=("step_write",),
        allowed_input_fields=("claim_id",),
    )
    with pytest.raises(TaskError):
        validate_output_edges(
            session, company_id=w["org"].company.id, steps=(write_spec, read_spec)
        )

    # Revision 2 attempting to read from the undeclared step_write is also rejected.
    with pytest.raises((PlanCoordinatorError, TaskError)):
        submit_plan_revision(
            session,
            actor=actor.governance,
            definition=PlanDagSpec(
                company_id=w["org"].company.id,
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
                steps=(write_spec, read_spec),
            ),
            request_id=req_reg.request.id,
            requester_employee_id=w["org"].employee.id,
            owner_employee_id=w["org"].employee.id,
            operation_bindings={
                "step_write": op_res.operation.id,
                "step_read": op_res.operation.id,
            },
            expected_current_revision=1,
            now=now + timedelta(seconds=3),
        )


def test_p4_2_issue_failure_rolls_back_and_rejects_duplicate(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    w = _setup_p4_2_world(session)
    actor: HubActor = w["actor"]
    now: datetime = w["now"]

    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description="Rollback and duplicate check", amount="66.00"
    )
    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        allowed_output_fields=("claim_id",),
    )
    plan, step_rows = _submit_and_activate(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec,),
        operation_bindings={"step_write": op_res.operation.id},
    )
    write_step_row = step_rows["step_write"]

    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-2 rollback test"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    queued = _pass_dual_gate(
        session,
        task=disp.task,
        actor=actor,
        approver=w["approver"],
        now=now,
    )
    session.commit()

    def _fail_issue(*args: Any, **kwargs: Any) -> Any:
        raise TaskError("task_guard_rejected", "simulated StepOutput issue failure")

    # Simulate failure strictly at StepOutput issuance; approval, confirmation,
    # PEP, lease, adapter, and complete_task all run against real PostgreSQL.
    with monkeypatch.context() as mp:
        mp.setattr(plan_outputs, "issue_step_output", _fail_issue)
        if hasattr(hub_service, "issue_step_output"):
            mp.setattr(hub_service, "issue_step_output", _fail_issue)
        with pytest.raises(ApiError):
            execute_hub_task(
                session,
                actor=actor,
                task_id=queued.task_id,
                expected_revision=queued.state_revision,
                now=now + timedelta(seconds=1),
            )
    session.rollback()

    assert session.scalar(select(func.count(StepOutput.id))) == 0
    assert session.scalar(select(func.count(ExpenseClaim.id))) == 0
    assert session.scalar(select(func.count(PlanBudgetLedger.id))) == 0
    rolled_back_task = session.scalar(
        select(Task)
        .where(Task.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert rolled_back_task is not None
    assert rolled_back_task.state == "queued"
    assert rolled_back_task.attempt == 0
    rolled_back_conf = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert rolled_back_conf is not None
    assert rolled_back_conf.status == "satisfied"

    # Re-running without issuance fault succeeds and creates exactly one snapshot.
    exec_ok = execute_hub_task(
        session,
        actor=actor,
        task_id=queued.task_id,
        expected_revision=rolled_back_task.state_revision,
        now=now + timedelta(seconds=2),
    )
    session.commit()
    assert exec_ok["state"] == "succeeded"

    existing = session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == write_step_row.id)
        .execution_options(populate_existing=True)
    )
    assert existing is not None
    succeeded_task = session.scalar(
        select(Task)
        .where(Task.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert succeeded_task is not None

    original_id = existing.id
    original_hash = existing.output_hash
    original_created_at = existing.created_at
    original_result_ref = existing.result_ref
    original_evidence_refs = list(existing.evidence_refs)
    original_schema = dict(existing.output_schema)
    original_classifications = dict(existing.classifications)
    original_values = dict(existing.values_json)

    # Identical repeat issuance is idempotent: returns the original row without
    # adding rows or mutating created_at / content.
    replayed = issue_step_output(
        session,
        plan=plan,
        step=write_step_row,
        task=succeeded_task,
        call_id=existing.call_id,
        now=now + timedelta(seconds=3),
    )
    assert replayed is not None
    assert replayed.id == original_id
    assert replayed.output_hash == original_hash
    assert replayed.created_at == original_created_at
    assert replayed.result_ref == original_result_ref
    assert list(replayed.evidence_refs) == original_evidence_refs
    assert dict(replayed.output_schema) == original_schema
    assert dict(replayed.classifications) == original_classifications
    assert dict(replayed.values_json) == original_values
    assert session.scalar(select(func.count(StepOutput.id))) == 1
    reread = session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == write_step_row.id)
        .execution_options(populate_existing=True)
    )
    assert reread is not None
    assert reread.id == original_id
    assert reread.output_hash == original_hash
    assert reread.created_at == original_created_at
    assert reread.result_ref == original_result_ref
    assert list(reread.evidence_refs) == original_evidence_refs
    assert dict(reread.output_schema) == original_schema
    assert dict(reread.classifications) == original_classifications
    assert dict(reread.values_json) == original_values

    # Mismatched call_id must fail closed without adding or mutating the snapshot.
    with pytest.raises(TaskError):
        issue_step_output(
            session,
            plan=plan,
            step=write_step_row,
            task=succeeded_task,
            call_id=f"call_wrong_{uuid.uuid4().hex[:12]}",
            now=now + timedelta(seconds=4),
        )
    session.rollback()
    assert session.scalar(select(func.count(StepOutput.id))) == 1
    after_reject = session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == write_step_row.id)
        .execution_options(populate_existing=True)
    )
    assert after_reject is not None
    assert after_reject.id == original_id
    assert after_reject.output_hash == original_hash
    assert after_reject.created_at == original_created_at
    assert after_reject.result_ref == original_result_ref
    assert list(after_reject.evidence_refs) == original_evidence_refs
    assert dict(after_reject.output_schema) == original_schema
    assert dict(after_reject.classifications) == original_classifications
    assert dict(after_reject.values_json) == original_values


def test_p4_2_validate_output_edges_rejects_unauthorized_and_bad_refs(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    org: Org = w["org"]
    other_org = make_org(session)
    session.commit()

    cleaned_content, op_fp = canonical_operation_fingerprint(
        _reimb_payload(w, description="Edge validation", amount="10.00")
    )
    op_key = f"reimbursement:edge:{uuid.uuid4().hex[:8]}"

    valid_write = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_key,
        op_fp=op_fp,
        allowed_output_fields=("claim_id",),
    )
    valid_read = _build_read_step(
        w,
        op_key=op_key,
        op_fp=op_fp,
        depends_on=("step_write",),
        allowed_input_fields=("claim_id",),
    )
    # Valid baseline passes.
    validate_output_edges(
        session, company_id=org.company.id, steps=(valid_write, valid_read)
    )

    bad_cases: list[tuple[str, int, tuple[PlanStepSpec, ...]]] = [
        (
            "missing_direct_dependency",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w, op_key=op_key, op_fp=op_fp, depends_on=()
                ),
            ),
        ),
        (
            "indirect_dependency_only",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w,
                    step_id="step_mid",
                    op_key=op_key,
                    op_fp=op_fp,
                    argument_template={"claim_id": 1},
                    depends_on=("step_write",),
                ),
                _build_read_step(
                    w,
                    step_id="step_read",
                    op_key=op_key,
                    op_fp=op_fp,
                    depends_on=("step_mid",),
                ),
            ),
        ),
        (
            "unknown_source_step",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w,
                    op_key=op_key,
                    op_fp=op_fp,
                    depends_on=("step_write",),
                    argument_template={
                        "claim_id": {
                            "source_step": "step_missing",
                            "output_field": "claim_id",
                        }
                    },
                ),
            ),
        ),
        (
            "extra_key_in_ref_object",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w,
                    op_key=op_key,
                    op_fp=op_fp,
                    argument_template={
                        "claim_id": {
                            "source_step": "step_write",
                            "output_field": "claim_id",
                            "extra": "nope",
                        }
                    },
                ),
            ),
        ),
        (
            "nested_ref_object",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w,
                    op_key=op_key,
                    op_fp=op_fp,
                    argument_template={
                        "claim_id": {
                            "nested": {
                                "source_step": "step_write",
                                "output_field": "claim_id",
                            }
                        }
                    },
                ),
            ),
        ),
        (
            "undeclared_allowed_output_fields",
            org.company.id,
            (
                _build_write_step(
                    w,
                    cleaned_content=cleaned_content,
                    op_key=op_key,
                    op_fp=op_fp,
                    allowed_output_fields=(),
                ),
                valid_read,
            ),
        ),
        (
            "unallowlisted_output_field",
            org.company.id,
            (
                _build_write_step(
                    w,
                    cleaned_content=cleaned_content,
                    op_key=op_key,
                    op_fp=op_fp,
                    allowed_output_fields=("claim_no",),
                ),
                _build_read_step(
                    w,
                    op_key=op_key,
                    op_fp=op_fp,
                    argument_template={
                        "claim_id": {
                            "source_step": "step_write",
                            "output_field": "claim_no",
                        }
                    },
                ),
            ),
        ),
        (
            "unauthorized_capability_pair_self_write",
            org.company.id,
            (
                valid_write,
                PlanStepSpec(
                    step_id="step_read",
                    action_id="claim.create_and_submit",
                    call_role="primary_write",
                    service_key=w["service"].service_key,
                    tool_contract_id=w["write_cap"].tool_contract_id,
                    tool_contract_version=w["write_cap"].tool_contract_version,
                    tool_contract_hash=w["write_cap"].tool_contract_hash,
                    depends_on=("step_write",),
                    resource_scope=_connector_scope(REIMB_CONNECTOR_ID),
                    argument_template={
                        "claim_id": {
                            "source_step": "step_write",
                            "output_field": "claim_id",
                        }
                    },
                    allowed_input_fields=("claim_id",),
                    completion_condition=_hub_completion_condition(),
                    operation_key=op_key,
                    operation_fingerprint=op_fp,
                ),
            ),
        ),
        (
            "classification_mismatch_public_only",
            org.company.id,
            (
                valid_write,
                _build_read_step(
                    w,
                    op_key=op_key,
                    op_fp=op_fp,
                    resource_scope={
                        "scope_type": "connector",
                        "resource_ids": [],
                        "connector_ids": [REIMB_CONNECTOR_ID],
                        "exclude_resource_ids": [],
                        "data_classifications": ["public"],
                    },
                ),
            ),
        ),
        (
            "cross_company_unauthorized",
            other_org.company.id,
            (valid_write, valid_read),
        ),
    ]
    for label, company_id, steps in bad_cases:
        try:
            validate_output_edges(session, company_id=company_id, steps=steps)
        except TaskError:
            pass
        else:
            pytest.fail(f"expected TaskError for {label}")


def test_p4_2_submit_plan_revision_rejects_bad_cross_step_edge(
    session: Session,
) -> None:
    w = _setup_p4_2_world(session)
    org: Org = w["org"]
    actor: HubActor = w["actor"]
    now: datetime = w["now"]

    req_reg, op_res, cleaned_content, op_fp = _make_req_and_op(
        session, w, description="Bad edge submit", amount="15.00"
    )
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned_content,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        allowed_output_fields=("claim_id",),
    )
    # Missing direct dependency and unallowlisted field both fail before Plan insert.
    bad_read_no_dep = _build_read_step(
        w,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        depends_on=(),
    )
    bad_read_field = _build_read_step(
        w,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        argument_template={
            "claim_id": {
                "source_step": "step_write",
                "output_field": "claim_no",
            }
        },
    )
    for bad_read in (bad_read_no_dep, bad_read_field):
        with pytest.raises((PlanCoordinatorError, TaskError)):
            submit_plan_revision(
                session,
                actor=actor.governance,
                definition=PlanDagSpec(
                    company_id=org.company.id,
                    plan_id=f"plan_{uuid.uuid4().hex[:12]}",
                    revision=1,
                    input_revision=1,
                    requester_principal_id=actor.governance.principal_id,
                    owner_principal_id=actor.governance.principal_id,
                    budget=PlanBudgetSpec(
                        max_calls=2,
                        max_cost_units=Decimal("20"),
                        max_runtime_seconds=600,
                    ),
                    steps=(write_spec, bad_read),
                ),
                request_id=req_reg.request.id,
                requester_employee_id=org.employee.id,
                owner_employee_id=org.employee.id,
                operation_bindings={
                    "step_write": op_res.operation.id,
                    "step_read": op_res.operation.id,
                },
                now=now,
            )
    assert session.scalar(select(func.count(Plan.id))) == 0
    assert session.scalar(select(func.count(PlanStep.id))) == 0
