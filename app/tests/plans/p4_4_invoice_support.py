"""Dedicated helpers for the P4-4 invoice end-to-end integration tests.

Scope (P4-4): build and drive the design section 5.3 walkthrough world -- a
synthetic travel-invoice request whose archive step runs through the
two-phase Nextcloud online handoff and whose finance step runs through the
governed "fake.finance" test double -- without touching production code,
other agents' files, or the shared working tree state.

Provenance: orchestration patterns are intentionally identical to the merged
P4-1/P4-3 flow tests (hub plan execution, dual gates, online handoff phases,
budget ledger).  The finance double comes from the existing
app.dispatch.fakes.finance adapter.  Nothing here mocks governance, the
database, or the policy engine, so the verification lead can run these tests
on the isolated test database unchanged.

Every scenario in the P4-4 invoice suite drives the request lifecycle
through the real unified service (app/api.hub_requests: submit_request /
provide_input / get_request / cancel_request) and only falls back to the
task engine for the actual step execution (dispatch, gates, online handoff,
hub execution).  There are no contract probes and no skips: if a contract
piece is missing, the tests fail against the real implementation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import posixpath
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api import hub_requests
from app.api.hub_request_input import provide_task_input  # noqa: F401

from app.api.hub_service import execute_hub_task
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
from app.dispatch.contracts import EvidenceProvenance
from app.dispatch.fakes.finance import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    FakeFinanceAdapter,
    FakeFinanceScenario,
)
from app.dispatch.registry import (
    ConnectorRegistry,
    InProcessAdapterSpec,
    scoped_connector_registry,
)
from app.governance.nextcloud_policy import (
    NEXTCLOUD_CONNECTOR_ID,
    publish_initial_policy,
)
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud import ToolCallOutcome
from app.plans.clarifications import (
    get_clarification_question,
)
from app.plans.dispatch import dispatch_step_task
from app.plans.models import (
    HubRequest,
    OnlineHandoff,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    StepOutput,
)
from app.plans.handoffs import (
    create_handoff,
)
from app.plans.output_policy import (
    NEXTCLOUD_ARCHIVE_ADAPTER_ID,
    NEXTCLOUD_ARCHIVE_ADAPTER_VERSION,
    NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
    nextcloud_archive_service_declaration,
    nextcloud_archive_write_capability_declaration,
)
from app.security.decisions.identity import hub_channel_identity_ref_for_binding
from app.tasks.connectors.nextcloud import (
    B2ConnectorConfig,
    build_write_call_plan,
)
from app.tasks.connectors.nextcloud_handoff import (
    ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
    ARCHIVE_VERIFICATION_CONTRACT_V1,
    ArchiveReadbackEvidence,
    ArchiveUploadEvidence,
    execute_handoff_preview,
    execute_handoff_readback,
    execute_handoff_write,
)
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import (
    confirm_task,
)
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import Org, make_org, publish_policy
from app.tests.plans.test_p4_1_flow import (
    FINANCE_CAPABILITY,
    FINANCE_CONNECTOR_ID,
    FINANCE_CONTRACT_ID,
    FINANCE_CONTRACT_VERSION,
    FINANCE_SERVICE_KEY,
    _build_hub_actor,
    _hub_goal,
    _pass_dual_gate,
)
from app.tests.plans.test_p4_3_execution import (
    _PLAN_STATE,
    _CAP_PREVIEW as NC_CAP_PREVIEW,
    _CAP_READBACK as NC_CAP_READBACK,
    _CAP_WRITE as NC_CAP_WRITE,
)

__all__ = [
    "FINANCE_READ_CAPABILITY",
    "FINANCE_CREATE_ACTION",
    "FINANCE_READ_ACTION",
    "INVOICE_ARCHIVE_DIR",
    "INVOICE_PAYEE",
    "NC_PREVIEW_ACTION",
    "NC_READ_ACTION",
    "NC_WRITE_ACTION",
    "NC_CAP_PREVIEW",
    "NC_CAP_READBACK",
    "NC_CAP_WRITE",
    "FakeFinanceScenario",
    "SyntheticArchiveStore",
    "SyntheticArchiveVerifier",
    "answer_invoice_clarification",
    "answer_via_svc",
    "cancel_invoice_request",
    "dispatch_finance_step",
    "execute_finance_step",
    "finance_drafts",
    "get_invoice_request",
    "invoice_plan_body",
    "ledger_rows",
    "open_ambiguity_question",
    "request_db_id",
    "run_archive_online_handoff",
    "step_cost_map",
    "step_operation_key",
    "submit_invoice_request",
    "setup_invoice_world",
    "utcnow",
]

# --- Scenario constants -------------------------------------------------------

INVOICE_ARCHIVE_DIR = "/Team/Reimburse/2026-12"
INVOICE_PAYEE = "Conference Host"

FINANCE_READ_CONTRACT_ID = "finance.voucher_draft.read"
FINANCE_READ_CONTRACT_VERSION = "1.0.0"
FINANCE_READ_CAPABILITY = f"{FINANCE_READ_CONTRACT_ID}@{FINANCE_READ_CONTRACT_VERSION}"

_FINANCE_CREATE_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "invoice_ref": {"type": "string"},
        "invoice_file_id": {"type": "string"},
        "amount": {"type": "string"},
        "currency": {"type": "string"},
        "payee": {"type": "string"},
        "memo": {"type": "string"},
    },
    "required": ["invoice_ref", "amount"],
    "additionalProperties": False,
}
_FINANCE_READ_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "invoice_ref": {"type": "string"},
        "draft_id": {"type": "string"},
        "operation_key": {"type": "string"},
    },
    "required": [],
    "additionalProperties": False,
}
_FINANCE_DRAFT_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "draft_id": {"type": "string"},
        "status": {"type": "string"},
    },
    "required": ["draft_id", "status"],
}
_FINANCE_READ_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"status": {"type": "string"}},
    "required": ["status"],
}

NC_PREVIEW_ACTION = "nextcloud.files.create.preview"
NC_WRITE_ACTION = "nextcloud.files.create"
NC_READ_ACTION = "nextcloud.files.read"
FINANCE_CREATE_ACTION = "finance.voucher_draft.create"
FINANCE_READ_ACTION = "finance.voucher_draft.read"


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


# --- Real svc request lifecycle (submit / answer / get / cancel) --------------


def invoice_plan_body(
    *,
    directory: str = INVOICE_ARCHIVE_DIR,
    invoice_ref: str,
    amount: str,
    with_finance: bool = True,
) -> dict[str, Any]:
    """Build the structured plan proposal body for the §5.3 walkthrough.

    The finance draft consumes the archived file through the cross-step
    output edge (source_step/output_field); the server must resolve it
    strictly from the verified StepOutput snapshot.  The draft readback
    is independent of any output edge: the finance test double is never
    an output source (design section 5.3), so the read step carries the
    invoice_ref business key instead of a draft_id cross-step reference.
    """

    draft_args: dict[str, Any] = {
        "invoice_ref": invoice_ref,
        "amount": amount,
        "currency": "CNY",
        "payee": INVOICE_PAYEE,
        "memo": "差旅发票报销草稿",
    }
    steps: list[dict[str, Any]] = [
        {
            "step_id": "step_preview",
            "action_id": NC_PREVIEW_ACTION,
            "depends_on": [],
            "arguments": {"path": directory},
        },
        {
            "step_id": "step_write",
            "action_id": NC_WRITE_ACTION,
            "depends_on": ["step_preview"],
            "arguments": {"path": directory, "invoice_file": None},
        },
        {
            "step_id": "step_readback",
            "action_id": NC_READ_ACTION,
            "depends_on": ["step_write"],
            "arguments": {"path": directory},
        },
    ]
    if with_finance:
        draft_args["invoice_file_id"] = {
            "source_step": "step_write",
            "output_field": "file_id",
        }
        steps.append(
            {
                "step_id": "step_draft",
                "action_id": FINANCE_CREATE_ACTION,
                "depends_on": ["step_write"],
                "arguments": draft_args,
            }
        )
        steps.append(
            {
                "step_id": "step_draft_read",
                "action_id": FINANCE_READ_ACTION,
                "depends_on": ["step_draft"],
                # Business-key readback (section 5.3): no source_step/output_field
                # reference -- the finance test double can never anchor an
                # output edge or a StepOutput snapshot.
                "arguments": {"invoice_ref": invoice_ref},
            }
        )
    return {"proposed_steps": steps}


def submit_invoice_request(
    session: Session,
    world: dict[str, Any],
    *,
    directory: str = INVOICE_ARCHIVE_DIR,
    amount: str = "128.50",
    invoice_ref: str | None = None,
    with_finance: bool = True,
    idempotency_key: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Accept the invoice plan through the real svc submit entrypoint."""

    timestamp = world["now"] if now is None else now
    ref = invoice_ref or f"INV-P44-{uuid.uuid4().hex[:8].upper()}"
    idem = idempotency_key or f"idem-p44-{uuid.uuid4().hex[:12]}"
    body = {
        "idempotency_key": idem,
        "plan": invoice_plan_body(
            directory=directory,
            invoice_ref=ref,
            amount=amount,
            with_finance=with_finance,
        ),
    }
    view = hub_requests.submit_request(
        session,
        actor=world["actor"],
        body=body,
        source="hub_api",
        registry=world.get("finance_registry"),
        now=timestamp,
    )
    return {
        "view": view,
        "request_id": view["request_id"],
        "invoice_ref": ref,
        "amount": amount,
        "directory": directory,
        "idempotency_key": idem,
    }


def open_ambiguity_question(
    session: Session,
    world: dict[str, Any],
    ctx: dict[str, Any],
    *,
    now: datetime | None = None,
) -> Any:
    """Return the plan-level fill question that the svc itself created.

    The proposal declares the ambiguous archive target as an unfilled
    ``invoice_file`` argument, so the server derives the field gap at
    submit time and persists the audited fill question itself.  This
    helper only reads the pending question back through the real request
    view and records the synthetic candidate files for the requester
    answer below; it never creates clarification rows directly.
    """

    files = [
        f"invoice_{uuid.uuid4().hex[:6]}_a.pdf",
        f"invoice_{uuid.uuid4().hex[:6]}_b.pdf",
    ]
    view = get_invoice_request(session, world, ctx, now=now)
    pending = [
        entry
        for entry in view.get("pending_clarifications") or []
        if entry.get("scope") == "plan" and entry.get("status") == "pending"
    ]
    assert pending, "submit must create the plan-level fill question"
    question = get_clarification_question(
        session, question_id=pending[0]["question_id"]
    )
    assert question is not None, "pending question must be readable"
    ctx["files"] = files
    ctx["question"] = question
    return question


def answer_via_svc(
    session: Session,
    world: dict[str, Any],
    ctx: dict[str, Any],
    *,
    question_id: str,
    expected_revision: int,
    answers: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Answer one clarification question through svc provide_input."""

    timestamp = world["now"] if now is None else now
    # provide_input activates the merged plan through the same coordinator
    # path as submit.  Bind the harness stub registry exactly as execution
    # helpers do; this injects the trusted in-process adapters and never
    # bypasses proposal, permission, coordinator, or approval gates.
    with scoped_connector_registry(world.get("finance_registry")):
        return hub_requests.provide_input(
            session,
            actor=world["actor"],
            request_id=ctx["request_id"],
            answers=answers,
            question_id=question_id,
            expected_revision=expected_revision,
            now=timestamp,
        )


def answer_invoice_clarification(
    session: Session,
    world: dict[str, Any],
    ctx: dict[str, Any],
    *,
    chosen_file: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    question = ctx["question"]
    return answer_via_svc(
        session,
        world,
        ctx,
        question_id=question.question_id,
        expected_revision=question.plan_revision,
        answers={"invoice_file": chosen_file},
        now=now,
    )


def request_db_id(session: Session, ctx: dict[str, Any]) -> int:
    req_id = session.scalar(
        select(HubRequest.id).where(HubRequest.request_id == ctx["request_id"])
    )
    assert req_id is not None
    return int(req_id)


def get_invoice_request(
    session: Session,
    world: dict[str, Any],
    ctx: dict[str, Any],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    timestamp = world["now"] if now is None else now
    return hub_requests.get_request(
        session,
        actor=world["actor"],
        request_id=ctx["request_id"],
        now=timestamp,
    )


def cancel_invoice_request(
    session: Session,
    world: dict[str, Any],
    ctx: dict[str, Any],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    timestamp = world["now"] if now is None else now
    return hub_requests.cancel_request(
        session,
        actor=world["actor"],
        request_id=ctx["request_id"],
        now=timestamp,
    )


def ledger_rows(session: Session, ctx: dict[str, Any]) -> list[tuple[str, str, Any]]:
    req_db_id = request_db_id(session, ctx)
    rows = list(
        session.scalars(
            select(PlanBudgetLedger)
            .where(PlanBudgetLedger.request_id == req_db_id)
            .order_by(PlanBudgetLedger.id.asc())
        )
    )
    return [(r.step_id, r.call_role, r.cost_units) for r in rows]


def step_cost_map(session: Session, ctx: dict[str, Any]) -> dict[str, Any]:
    req_db_id = request_db_id(session, ctx)
    rows = session.scalars(
        select(PlanStep).where(
            PlanStep.request_id == req_db_id,
        )
    ).all()
    return {r.step_id: r.estimated_cost_units for r in rows}


def step_operation_key(session: Session, ctx: dict[str, Any], step_id: str) -> str:
    req_db_id = request_db_id(session, ctx)
    operation_key = session.scalar(
        select(PlanStep.operation_key).where(
            PlanStep.request_id == req_db_id,
            PlanStep.plan_row_id == Plan.id,
            Plan.request_id == req_db_id,
            Plan.revision_state == "active",
            PlanStep.step_id == step_id,
        )
        .order_by(PlanStep.revision.desc())
    )
    assert operation_key is not None, f"plan step {step_id} has no operation key"
    return str(operation_key)


# --- Finance test-double catalog ---------------------------------------------


def _finance_create_rule() -> dict[str, Any]:
    return {
        "rule_id": "p44_finance_draft_dual_gate",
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


def _finance_read_rule() -> dict[str, Any]:
    return {
        "rule_id": "p44_finance_draft_readback",
        "capability": FINANCE_READ_CAPABILITY,
        "allowed_execution_modes": ["governed_resource_access"],
        "allowed_scope_types": ["connector"],
        "allowed_connector_ids": [FINANCE_CONNECTOR_ID],
        "allowed_data_classifications": ["internal"],
        "required_confirmation": False,
        "required_approval": False,
        "max_calls": 5,
        "max_runtime_seconds": 300,
        "ttl_seconds": 3600,
    }


def _publish_finance_service(
    session: Session,
    *,
    org: Org,
    registry: ConnectorRegistry,
) -> tuple[DispatchService, DispatchCapability, DispatchCapability]:
    admin_id = org.admin.id
    svc = register_service(
        session,
        {
            "service_key": FINANCE_SERVICE_KEY,
            "name": "Fake Finance Test Double",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": FAKE_FINANCE_ADAPTER_ID,
            "internal_adapter_version": FAKE_FINANCE_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        actor_id=admin_id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, registry=registry)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
    )

    create_decl = capability_declaration(
        internal_operation="voucher_draft.create",
        input_schema=_FINANCE_CREATE_INPUT_SCHEMA,
        output_schema=_FINANCE_DRAFT_OUTPUT_SCHEMA,
        risk={"level": "medium", "side_effects": ["write"]},
        confirmation_policy="confirm_and_approve",
        required_permissions=[],
    )
    create_decl.pop("request_template", None)
    create_cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=FINANCE_CONTRACT_ID,
        tool_contract_version=FINANCE_CONTRACT_VERSION,
        declaration=create_decl,
        actor_id=admin_id,
    )
    create_cap = verify_capability(
        session, create_cap.id, actor_id=admin_id, registry=registry
    )
    create_cap = publish_capability(
        session,
        create_cap.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=create_cap.tool_contract_hash,
    )

    read_decl = capability_declaration(
        internal_operation="voucher_draft.read",
        input_schema=_FINANCE_READ_INPUT_SCHEMA,
        output_schema=_FINANCE_READ_OUTPUT_SCHEMA,
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=[],
    )
    read_decl.pop("request_template", None)
    read_cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=FINANCE_READ_CONTRACT_ID,
        tool_contract_version=FINANCE_READ_CONTRACT_VERSION,
        declaration=read_decl,
        actor_id=admin_id,
    )
    read_cap = verify_capability(
        session, read_cap.id, actor_id=admin_id, registry=registry
    )
    read_cap = publish_capability(
        session,
        read_cap.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=read_cap.tool_contract_hash,
    )
    return svc, create_cap, read_cap


# --- World setup --------------------------------------------------------------


def setup_invoice_world(
    session: Session,
    *,
    finance_published: bool = True,
    write_strong_verifier: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create org, policies, catalog, bindings, hub actors, finance double."""

    timestamp = utcnow() if now is None else now
    org = make_org(session)
    org.employee.manager_id = org.manager.id
    admin_p = resolve_employee_principal(session, employee_id=org.admin.id)
    requester_p = resolve_employee_principal(session, employee_id=org.employee.id)
    publish_initial_policy(session, admin_p, version="1.0.0")

    # One shared stub registry per world: the trusted in-process Nextcloud
    # archive adapter plus (optionally) the finance test double.  Plan
    # precheck, dispatch gates, and hub execution must all see the archive
    # operations registered, or every internal step fails closed with
    # internal_adapter_unregistered findings.
    registry = ConnectorRegistry()
    registry.register(
        InProcessAdapterSpec(
            adapter_id=NEXTCLOUD_ARCHIVE_ADAPTER_ID,
            version=NEXTCLOUD_ARCHIVE_ADAPTER_VERSION,
            operations=frozenset(
                {
                    NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
                    "archive.files_preview",
                    "archive.files_readback",
                }
            ),
            evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
        )
    )
    finance_adapter = (
        assemble_finance_test_double(registry) if finance_published else None
    )

    # Publish the archive chain as the internal Nextcloud archive identity
    # (never a generic HTTP template) so plan expansion binds the real B2
    # output source and the conn_nextcloud_mcp resource scope.  Live RBAC
    # precheck requires triple permissions the requester actually holds;
    # non-triple strings fail closed.
    admin_id = org.admin.id
    nc_decl = nextcloud_archive_service_declaration(
        "nextcloud_p44_" + uuid.uuid4().hex[:12],
    )
    nc_svc = register_service(
        session,
        nc_decl,
        actor_id=admin_id,
        registry=registry,
    )
    nc_svc = verify_service(
        session, nc_svc.id, actor_id=admin_id, registry=registry
    )
    nc_svc = publish_service(
        session,
        nc_svc.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=nc_svc.contract_hash,
        registry=registry,
    )
    nc_specs = {
        NC_CAP_PREVIEW: (
            "archive.files_preview",
            {"level": "low", "side_effects": ["read_only"]},
            ["expense_claim/read/own"],
        ),
        NC_CAP_WRITE: (
            NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
            {"level": "medium", "side_effects": ["write"]},
            ["expense_claim/create/own"],
        ),
        NC_CAP_READBACK: (
            "archive.files_readback",
            {"level": "low", "side_effects": ["read_only"]},
            ["expense_claim/read/own"],
        ),
    }
    nc_caps = {}
    for cap_name, (internal_op, risk, permissions) in nc_specs.items():
        if cap_name == NC_CAP_WRITE:
            overrides = nextcloud_archive_write_capability_declaration()
            if not write_strong_verifier:
                hooks = dict(overrides["hooks"])
                hooks["verification"] = {"strategy": "response_schema"}
                overrides["hooks"] = hooks
        else:
            overrides = {
                "internal_operation": internal_op,
                "input_schema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                    "additionalProperties": False,
                },
            }
        overrides["risk"] = risk
        overrides["required_permissions"] = permissions
        declaration = capability_declaration(**overrides)
        declaration.pop("request_template", None)
        contract_id, contract_version = cap_name.rsplit("@", 1)
        cap_row = register_capability(
            session,
            service_id=nc_svc.id,
            tool_contract_id=contract_id,
            tool_contract_version=contract_version,
            declaration=declaration,
            actor_id=admin_id,
            registry=registry,
        )
        cap_row = verify_capability(
            session, cap_row.id, actor_id=admin_id, registry=registry
        )
        cap_row = publish_capability(
            session,
            cap_row.id,
            approver_employee_id=admin_id,
            company_ids=[org.company.id],
            expected_contract_hash=cap_row.tool_contract_hash,
            registry=registry,
        )
        nc_caps[cap_name] = cap_row
    nc_binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="nextcloud",
        external_user_id=f"synthetic-p44-{uuid.uuid4().hex[:8]}",
        verified_at=timestamp,
        status="active",
    )
    web_binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="oidc",
        external_user_id=f"oidc-p44-{uuid.uuid4().hex[:8]}",
        status="active",
        verified_at=timestamp,
    )
    session.add_all([nc_binding, web_binding])
    session.flush()

    world: dict[str, Any] = {
        "now": timestamp,
        "org": org,
        "admin_p": admin_p,
        "requester_p": requester_p,
        "nc_caps": nc_caps,
        "nc_svc": nc_svc,
        "web_channel_ref": hub_channel_identity_ref_for_binding(web_binding.id),
        "finance_registry": registry,
        "finance_adapter": None,
        "finance_policy": None,
        "finance_svc": None,
        "finance_create_cap": None,
        "finance_read_cap": None,
    }
    if finance_published:
        policy = publish_policy(
            session,
            org,
            policy_set_id=DEFAULT_POLICY_SET_ID,
            version="2.0.0",
            rules=[_finance_create_rule(), _finance_read_rule()],
            hard_denies=[],
        )
        with scoped_connector_registry(registry):
            svc, create_cap, read_cap = _publish_finance_service(
                session, org=org, registry=registry
            )
        world.update(
            finance_registry=registry,
            finance_adapter=finance_adapter,
            finance_policy=policy,
            finance_svc=svc,
            finance_create_cap=create_cap,
            finance_read_cap=read_cap,
        )
    actor, token_id = _build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=timestamp
    )
    approver_p = resolve_employee_principal(session, employee_id=org.manager.id)
    world.update(actor=actor, token_id=token_id, approver_p=approver_p)
    session.commit()
    return world


# --- Archive online handoff (5.3 step 3) ---------------------------------------


def _load_handoff(session: Session, handoff_id: str) -> OnlineHandoff:
    session.expire_all()
    handoff = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.handoff_id == handoff_id)
        .execution_options(populate_existing=True)
    )
    assert handoff is not None
    return handoff


def _load_task(session: Session, task_id: str) -> Task:
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    assert task is not None
    return task


def _synthetic_invoice_bytes(file_path: str) -> bytes:
    """Deterministic synthetic upload body for the test-only archive store."""
    return (
        "%PDF-1.4\n"
        "% AgentMgr P4-4 synthetic invoice fixture\n"
        f"{file_path}\n"
    ).encode("utf-8")


@dataclass(frozen=True)
class SyntheticArchiveObject:
    """One immutable object version in the synthetic archive store."""

    receipt_id: str
    file_id: str
    file_path: str
    object_version: str
    content: bytes

    @property
    def content_sha256(self) -> str:
        return "sha256:" + hashlib.sha256(self.content).hexdigest()


@dataclass
class SyntheticArchiveStore:
    """Test-only object store with distinct versions and opaque receipts.

    The store deliberately can retain a stale same-name object next to a new
    version.  Read-back responses expose only an opaque receipt over the real
    MCP ``content`` block shape; the independent verifier resolves that receipt
    against this store instead of interpreting any ``files_list`` identity.
    """

    objects: dict[str, SyntheticArchiveObject] = field(default_factory=dict)
    directory_receipts: dict[str, list[str]] = field(default_factory=dict)

    def add_object(
        self,
        *,
        file_path: str,
        object_version: str,
        content: bytes,
    ) -> SyntheticArchiveObject:
        receipt_id = "rcpt_" + uuid.uuid4().hex
        obj = SyntheticArchiveObject(
            receipt_id=receipt_id,
            file_id="ncid-" + uuid.uuid4().hex[:20],
            file_path=file_path,
            object_version=object_version,
            content=content,
        )
        directory = posixpath.dirname(file_path)
        self.objects[receipt_id] = obj
        self.directory_receipts.setdefault(directory, []).append(receipt_id)
        return obj

    def seed_stale_same_name(
        self,
        *,
        file_path: str,
        object_version: str = "v0-stale",
        content: bytes | None = None,
    ) -> SyntheticArchiveObject:
        """Seed an older same-name object that must never be mistaken for v1."""
        return self.add_object(
            file_path=file_path,
            object_version=object_version,
            content=(
                content
                if content is not None
                else _synthetic_invoice_bytes(file_path) + b"STALE"
            ),
        )

    def resolve(self, receipt_id: str) -> SyntheticArchiveObject:
        obj = self.objects.get(receipt_id)
        if obj is None:
            raise ValueError("synthetic archive receipt does not resolve")
        return obj

    def readback_receipt(self, directory: str, *, serve_stale: bool = False) -> str:
        receipts = self.directory_receipts.get(directory, [])
        if not receipts:
            raise ValueError("synthetic archive directory has no object")
        return receipts[0] if serve_stale and len(receipts) > 1 else receipts[-1]


def _synthetic_write_target(write_arguments: dict[str, Any]) -> tuple[str, str]:
    directory = write_arguments.get("path")
    invoice_file = write_arguments.get("invoice_file")
    if (
        not isinstance(directory, str)
        or not directory.startswith("/")
        or posixpath.normpath(directory) != directory
        or not isinstance(invoice_file, str)
        or not invoice_file
        or "/" in invoice_file
        or invoice_file in {".", ".."}
    ):
        raise ValueError("synthetic write arguments do not contain a safe target")
    file_path = f"/{invoice_file}" if directory == "/" else f"{directory}/{invoice_file}"
    if posixpath.normpath(file_path) != file_path:
        raise ValueError("synthetic write target is not canonical")
    return directory, file_path


@dataclass
class SyntheticArchiveVerifier:
    """Explicit test-only ``ArchiveReadbackVerifier`` for P4-4 fixtures.

    This is a synthetic store verifier, not a claim about the production
    Nextcloud MCP v1.4.0 capability.  It implements the exact versioned
    contract declared by the P4-4 test capability and transports only an
    opaque receipt inside an MCP text content block.  The production bridge
    compares the normalized object facts with the pre-write upload evidence
    and the server-locked write intent before any fact is persisted.
    """

    contract: str = ARCHIVE_VERIFICATION_CONTRACT_V1
    source: str = ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    serve_stale: bool = False
    upload_digest_override: str | None = None
    store: SyntheticArchiveStore = field(default_factory=SyntheticArchiveStore)
    bind_calls: list[dict[str, Any]] = field(default_factory=list)
    verify_calls: list[dict[str, Any]] = field(default_factory=list)
    _expected_object_version: str | None = None
    _last_write_target: str | None = None

    @property
    def committed_object(self) -> SyntheticArchiveObject:
        if self._last_write_target is None:
            raise ValueError("synthetic archive has no committed upload")
        receipts = self.store.directory_receipts[posixpath.dirname(self._last_write_target)]
        return self.store.resolve(receipts[-1])

    @property
    def file_id(self) -> str:
        return self.committed_object.file_id

    def bind_write(
        self,
        *,
        intent_hash: str,
        directory: str,
        expected_object_version: str,
        write_arguments: dict[str, Any],
        file_path: str | None = None,
    ) -> ArchiveUploadEvidence:
        derived_directory, derived_file_path = _synthetic_write_target(write_arguments)
        if derived_directory != directory:
            raise ValueError("synthetic write directory mismatch")
        if file_path is not None and file_path != derived_file_path:
            raise ValueError("synthetic write file path mismatch")
        content = _synthetic_invoice_bytes(derived_file_path)
        digest = self.upload_digest_override or (
            "sha256:" + hashlib.sha256(content).hexdigest()
        )
        self._expected_object_version = expected_object_version
        self._last_write_target = derived_file_path
        self.bind_calls.append(
            {
                "intent_hash": intent_hash,
                "directory": directory,
                "file_path": derived_file_path,
                "expected_object_version": expected_object_version,
                "write_arguments": dict(write_arguments),
            }
        )
        return ArchiveUploadEvidence(
            intent_hash=intent_hash,
            directory=directory,
            file_path=derived_file_path,
            object_version=expected_object_version,
            content_sha256=digest,
            source=self.source,
        )

    def commit_write(
        self,
        write_arguments: dict[str, Any],
        *,
        require_bound: bool = True,
    ) -> SyntheticArchiveObject:
        """Simulate the upstream side effect after pre-write evidence binding."""
        _directory, file_path = _synthetic_write_target(write_arguments)
        if require_bound and self._last_write_target != file_path:
            raise ValueError("synthetic write target was not bound before dispatch")
        if require_bound and self._expected_object_version is None:
            raise ValueError("synthetic object version was not bound before dispatch")
        object_version = self._expected_object_version or "v1"
        obj = self.store.add_object(
            file_path=file_path,
            object_version=object_version,
            content=_synthetic_invoice_bytes(file_path),
        )
        self._last_write_target = file_path
        return obj

    def readback_outcome(self, readback_arguments: dict[str, Any]) -> ToolCallOutcome:
        directory = readback_arguments.get("path")
        if not isinstance(directory, str):
            raise ValueError("synthetic read-back requires a directory path")
        receipt = self.store.readback_receipt(
            directory, serve_stale=self.serve_stale
        )
        payload = json.dumps(
            {"synthetic_archive_receipt": receipt},
            sort_keys=True,
            separators=(",", ":"),
        )
        # Real MCP ``tools/call`` transport shape: content is an array of
        # content blocks.  No fabricated ``files_list`` fields are present.
        return ToolCallOutcome(
            is_error=False,
            content=(({"type": "text", "text": payload}),),
            structured_content=None,
        )

    def verify(
        self,
        outcome: ToolCallOutcome,
        *,
        locked_upload_evidence: ArchiveUploadEvidence,
        write_arguments: dict[str, Any],
        write_call_id: str,
    ) -> ArchiveReadbackEvidence:
        if outcome.is_error:
            raise ValueError("synthetic read-back reported an upstream error")
        if len(outcome.content) != 1:
            raise ValueError("synthetic read-back must carry one MCP content block")
        block = outcome.content[0]
        if not isinstance(block, dict) or set(block.keys()) != {"type", "text"}:
            raise ValueError("synthetic read-back has an invalid MCP content block")
        if block.get("type") != "text" or not isinstance(block.get("text"), str):
            raise ValueError("synthetic read-back content block is not text")
        try:
            payload = json.loads(block["text"])
        except json.JSONDecodeError as exc:
            raise ValueError("synthetic read-back receipt is not JSON") from exc
        if not isinstance(payload, dict) or set(payload.keys()) != {
            "synthetic_archive_receipt"
        }:
            raise ValueError("synthetic read-back receipt envelope is invalid")
        receipt = payload.get("synthetic_archive_receipt")
        if not isinstance(receipt, str):
            raise ValueError("synthetic read-back receipt is missing")
        obj = self.store.resolve(receipt)
        _directory, expected_file_path = _synthetic_write_target(write_arguments)
        if obj.file_path != expected_file_path:
            raise ValueError("synthetic read-back resolved a different file path")
        self.verify_calls.append(
            {
                "receipt_id": receipt,
                "locked_upload_evidence": locked_upload_evidence,
                "write_arguments": dict(write_arguments),
                "write_call_id": write_call_id,
            }
        )
        return ArchiveReadbackEvidence(
            file_id=obj.file_id,
            file_path=obj.file_path,
            object_version=obj.object_version,
            content_sha256=obj.content_sha256,
        )


def run_archive_online_handoff(
    session: Session,
    world: dict[str, Any],
    plan_ctx: dict[str, Any],
    ops: dict[str, Any],
    *,
    now: datetime | None = None,
    confirm_web: bool = True,
    archive_verifier: SyntheticArchiveVerifier | None = None,
) -> dict[str, Any]:
    """Drive the archive triplet through the production handoff entrypoints.

    Preview, write and readback all execute through the real connector
    wrapper functions.  The test supplies only the transport-shaped upstream
    result; every settlement, fact bridge and StepOutput issuance happens in
    production code.
    """
    timestamp = world["now"] if now is None else now
    actor = world["requester_p"]
    config = B2ConnectorConfig()

    step_rows = {
        s.step_id: s
        for s in session.scalars(
            select(PlanStep).where(
                PlanStep.plan_id == plan_ctx["plan_id"],
                PlanStep.revision == plan_ctx["revision"],
            )
        )
    }
    preview_template = dict(step_rows["step_preview"].argument_template)
    write_business = dict(step_rows["step_write"].argument_template)
    readback_template = dict(step_rows["step_readback"].argument_template)
    preview_tool = step_rows["step_preview"].action_id
    write_tool = step_rows["step_write"].action_id
    readback_tool = step_rows["step_readback"].action_id
    expects_output = tuple(step_rows["step_write"].allowed_output_fields or ()) == (
        "file_id",
    )
    assert preview_template == write_business, (
        "trusted expansion must mirror write business args into preview"
    )
    directory, expected_file_path = _synthetic_write_target(write_business)
    assert readback_template.get("path") == directory
    if ops.get("archive_args"):
        assert ops["archive_args"].get("path") == write_business.get("path")
        if "invoice_file" in ops["archive_args"]:
            assert ops["archive_args"]["invoice_file"] == write_business["invoice_file"]
    verifier = archive_verifier or SyntheticArchiveVerifier()
    assert verifier.contract == ARCHIVE_VERIFICATION_CONTRACT_V1
    write_args = {
        **write_business,
        "confirm": True,
        "plan_state": _PLAN_STATE,
    }

    handoff = create_handoff(
        session,
        actor=actor,
        plan_id=plan_ctx["plan_id"],
        revision=plan_ctx["revision"],
        step_id="step_write",
        preview_step_id="step_preview",
        object_version="v1",
        readback_step_id="step_readback",
        now=timestamp,
    )
    handoff_id = handoff.handoff_id
    session.commit()

    engine = session.get_bind()
    factory = lambda: Session(engine)  # noqa: E731 - SQLAlchemy session factory
    prev_call = f"call_p44prev_{uuid.uuid4().hex[:12]}"

    async def _preview_forward() -> ToolCallOutcome:
        return ToolCallOutcome(
            is_error=False,
            structured_content={
                "requiresConfirmation": True,
                "plan_state": _PLAN_STATE,
            },
        )

    async def _run_preview() -> Any:
        return await execute_handoff_preview(
            handoff_id=handoff_id,
            actor=actor,
            capability=NC_CAP_PREVIEW,
            write_capability=NC_CAP_WRITE,
            tool_name=preview_tool,
            arguments=preview_template,
            call_id=prev_call,
            config=config,
            forward=_preview_forward,
            upstream_version="1.4.0",
            session_factory=factory,
            now=timestamp,
        )

    with scoped_connector_registry(world.get("finance_registry")):
        preview_result = asyncio.run(_run_preview())
    assert preview_result.kind == "completed"

    handoff = _load_handoff(session, handoff_id)
    preview_task = _load_task(session, handoff.preview_task_id)
    write_task = _load_task(session, handoff.task_id)
    write_plan = build_write_call_plan(
        capability=NC_CAP_WRITE,
        tool_name=write_tool,
        arguments=write_args,
        config=config,
    )

    if not confirm_web:
        return {
            "handoff": handoff,
            "write_args": write_args,
            "write_tool": write_tool,
            "preview_args": preview_template,
            "readback_args": readback_template,
            "preview_task": preview_task,
            "write_task": write_task,
            "write_call_id": None,
            "readback_task": None,
            "readback_call_id": None,
            "write_plan": write_plan,
            "step_output": None,
            "archive_verifier": verifier,
        }

    with scoped_connector_registry(world.get("finance_registry")):
        confirmation = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == write_task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id.desc())
        )
        assert confirmation is not None
        write_task = confirm_task(
            session,
            task_id=write_task.task_id,
            actor=actor,
            confirmation_id=confirmation.confirmation_id,
            channel="web",
            now=timestamp,
        )
        assert write_task.state == "queued"
        session.commit()

    async def _write_forward() -> ToolCallOutcome:
        verifier.commit_write(write_args, require_bound=expects_output)
        return ToolCallOutcome(is_error=False, structured_content={"ok": True})

    async def _run_write() -> Any:
        return await execute_handoff_write(
            handoff_id=handoff_id,
            actor=actor,
            capability=NC_CAP_WRITE,
            tool_name=write_tool,
            arguments=write_args,
            config=config,
            forward=_write_forward,
            upstream_version="1.4.0",
            archive_verification=verifier,
            session_factory=factory,
            now=timestamp,
        )

    with scoped_connector_registry(world.get("finance_registry")):
        write_result = asyncio.run(_run_write())
    assert write_result.kind == "terminal"
    assert write_result.connector is not None
    assert write_result.connector.kind == "completed"
    write_call = write_result.connector.call_id
    assert isinstance(write_call, str) and write_call

    handoff = _load_handoff(session, handoff_id)
    assert handoff.write_call_id == write_call
    if expects_output:
        assert verifier.bind_calls[-1]["file_path"] == expected_file_path
    assert verifier.file_id

    rb_call = f"call_p44rb_{uuid.uuid4().hex[:12]}"

    async def _readback_forward() -> ToolCallOutcome:
        return verifier.readback_outcome(readback_template)

    async def _run_readback() -> Any:
        return await execute_handoff_readback(
            handoff_id=handoff_id,
            actor=actor,
            capability=NC_CAP_READBACK,
            tool_name=readback_tool,
            arguments=readback_template,
            call_id=rb_call,
            config=config,
            forward=_readback_forward,
            upstream_version="1.4.0",
            archive_verification=verifier,
            session_factory=factory,
            now=timestamp,
        )

    with scoped_connector_registry(world.get("finance_registry")):
        readback_result = asyncio.run(_run_readback())
    assert readback_result.kind == "completed"

    handoff = _load_handoff(session, handoff_id)
    preview_task = _load_task(session, handoff.preview_task_id)
    write_task = _load_task(session, handoff.task_id)
    readback_task = _load_task(session, handoff.readback_task_id)
    step_output = session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == handoff.step_row_id)
        .execution_options(populate_existing=True)
    )
    if expects_output:
        assert step_output is not None
    return {
        "handoff": handoff,
        "write_args": write_args,
        "write_tool": write_tool,
        "preview_args": preview_template,
        "readback_args": readback_template,
        "preview_task": preview_task,
        "write_task": write_task,
        "write_call_id": write_call,
        "readback_task": readback_task,
        "readback_call_id": rb_call,
        "write_plan": write_plan,
        "step_output": step_output,
        "archive_verifier": verifier,
        "synthetic_file_id": verifier.file_id,
    }




# --- Finance draft steps (5.3 step 4 + timeout reconciliation) ------------------


def dispatch_finance_step(
    session: Session,
    world: dict[str, Any],
    plan_ctx: dict[str, Any],
    step_id: str,
    *,
    now: datetime | None = None,
    dual_gate: bool = True,
    summary: str | None = None,
) -> Any:
    timestamp = world["now"] if now is None else now
    policy = world["finance_policy"]
    with scoped_connector_registry(world["finance_registry"]):
        disp = dispatch_step_task(
            session,
            plan_id=plan_ctx["plan_id"],
            revision=plan_ctx["revision"],
            step_id=step_id,
            actor=world["actor"],
            goal=_hub_goal(summary or f"P4-4 invoice step {step_id}", test_double=True),
            approver=world["approver_p"],
            policy_set_id=policy.policy_set_id,
            policy_version=policy.version,
            now=timestamp,
        )
        task = disp.task
        if dual_gate:
            task = _pass_dual_gate(
                session,
                task=task,
                actor=world["actor"],
                approver=world["approver_p"],
                now=timestamp,
            )
        else:
            assert task.state == "queued"
    return task


def execute_finance_step(
    session: Session,
    world: dict[str, Any],
    task: Any,
    *,
    now: datetime | None = None,
    scenario: FakeFinanceScenario | None = None,
    operation_key: str | None = None,
) -> dict[str, Any]:
    timestamp = world["now"] if now is None else now
    registry = world["finance_registry"]
    with scoped_connector_registry(registry):
        if scenario is not None and operation_key is not None:
            world["finance_adapter"].set_operation_scenario(
                world["org"].company.id, operation_key, scenario
            )
        return execute_hub_task(
            session,
            actor=world["actor"],
            task_id=task.task_id,
            expected_revision=task.state_revision,
            registry=registry,
            now=timestamp,
        )


def finance_drafts(world: dict[str, Any]) -> list[dict[str, Any]]:
    adapter: FakeFinanceAdapter = world["finance_adapter"]
    return [
        draft.to_output()
        for draft in adapter.list_drafts(company_id=world["org"].company.id)
    ]
