"""P5-2: database-level equivalence and zero-dispatch safety of the NL path.

Every equivalence test seeds the same governed world twice (fresh database
state each time) and submits once per side:

* the real production natural-language entry point (`submit_request` with
  the production `Analyzer`; only the model transport is a deterministic
  in-process double), and
* the equivalent structured single-step `submit_hub_request` call.

Both submissions are independent decisions: nothing is replayed, cached or
reused across sides.  The full semantic database snapshot (requests, tasks,
PDP decisions, grants, business operations, task events, confirmations,
outbox events) is compared after canonicalising volatile random identifiers,
so equivalence is proven from persisted rows, not from envelopes alone.

The only designed difference is `analyzer_provenance` in the NL request's
`normalized_input` (and therefore `input_hash`, which covers the
provenance by design).  Both facts are asserted explicitly.

Negative tests prove zero dispatch (no request, task, decision, grant or
business-operation rows) for: missing RBAC permissions, out-of-scope model
proposals, and a live permission revocation racing inside the model call.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from alembic import command
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.analyzer import Analyzer
from app.api.errors import ApiError
from app.api.hub_auth import authenticate_hub_token
from app.api.hub_service import submit_hub_request, submit_request
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.expense.hub_adapter import (
    INTERNAL_REIMBURSEMENT_ADAPTER_ID,
    INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
)
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.plans.models import BusinessOperation, HubRequest
from app.tasks.models import Task, TaskConfirmation, TaskEvent
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import make_org, publish_policy
from app.workflow.models import OutboxEvent

READ_TOOL = "p52.claim.read"
WRITE_TOOL = "p52.claim.create_and_submit"
SERVICE_KEY = "p52_internal_reimbursement"
CONNECTOR_ID = f"conn_{SERVICE_KEY}"

READ_TEXT = "请读取报销单 claim 的当前详情"
WRITE_TEXT = "请创建并提交一张差旅报销单"

_ISO_TS = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
_HEX_RUN = re.compile(r"[0-9a-f]{16,}")


def _canonical(value: Any) -> Any:
    """Normalise volatile random ids/hashes so only semantics are compared."""

    if isinstance(value, str):
        value = _ISO_TS.sub("<ts>", value)
        return _HEX_RUN.sub("<hex>", value)
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, datetime):
        return "<ts>"
    return value


class _ModelClient:
    """Deterministic model transport double (the only scripted boundary)."""

    def __init__(self, action_id: str | None) -> None:
        self._action_id = action_id
        self.prompts: list[dict[str, Any]] = []

    def complete(
        self, payload: dict[str, Any], *, timeout_seconds: float
    ) -> dict[str, Any] | None:
        self.prompts.append(payload)
        if self._action_id is None:
            return None
        return {"action_id": self._action_id}


class _RevokingModelClient:
    """Deletes every employee role/permission row inside the model call."""

    def __init__(self, test_db_url: str, action_id: str) -> None:
        self._test_db_url = test_db_url
        self._action_id = action_id
        self.prompts: list[dict[str, Any]] = []

    def complete(
        self, payload: dict[str, Any], *, timeout_seconds: float
    ) -> dict[str, Any]:
        self.prompts.append(payload)
        revoke_engine = create_engine(self._test_db_url)
        try:
            with revoke_engine.begin() as conn:
                conn.execute(text("DELETE FROM role_permissions"))
                conn.execute(text("DELETE FROM employee_roles"))
        finally:
            revoke_engine.dispose()
        return {"action_id": self._action_id}


def _revoke_all_role_grants(test_db_url: str) -> None:
    revoke_engine = create_engine(test_db_url)
    try:
        with revoke_engine.begin() as conn:
            conn.execute(text("DELETE FROM role_permissions"))
            conn.execute(text("DELETE FROM employee_roles"))
    finally:
        revoke_engine.dispose()


def _write_input_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "currency": {"type": "string", "minLength": 1},
            "lines": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "expense_date": {"type": "string"},
                        "category_id": {"type": "integer"},
                        "cost_center_id": {"type": "integer"},
                        "description": {"type": "string"},
                        "amount": {"type": "string"},
                        "tax_amount": {"type": "string"},
                    },
                    "required": [
                        "expense_date",
                        "category_id",
                        "description",
                        "amount",
                    ],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["currency", "lines"],
        "additionalProperties": False,
    }


def _seed_world(
    session: Session,
    *,
    write_confirmation_policy: str = "none",
    include_write_rule: bool = True,
    include_write_cap: bool = True,
    read_permission: str = "expense_claim/read/own",
    write_permissions: list[str] | None = None,
) -> dict[str, Any]:
    """Build the governed world: org, policy, catalog, claim, token, actor."""

    now = datetime.now(UTC)
    org = make_org(session)
    org.employee.manager_id = org.manager.id
    session.flush()

    category = ExpenseCategory(
        company_id=org.company.id, code="TRAVEL", name="差旅费", status="active"
    )
    cost_center = CostCenter(
        company_id=org.company.id, code="CC-OPS", name="运营中心", status="active"
    )
    claim = ExpenseClaim(
        employee_id=org.employee.id,
        claim_no="P52-CLAIM-1",
        currency="CNY",
        total_amount=Decimal("12.34"),
        status="draft",
    )
    session.add_all([category, cost_center, claim])
    session.flush()

    for employee, subject in (
        (org.employee, "oidc-p52-req"),
        (org.manager, "oidc-p52-app"),
    ):
        session.add(
            EmployeeChannelBinding(
                employee_id=employee.id,
                channel_type="oidc",
                external_user_id=subject,
                status="active",
                verified_at=now,
            )
        )
    session.flush()

    def _rule(capability: str, *, confirm: bool, approve: bool) -> dict[str, Any]:
        return {
            "rule_id": "p52_rule_" + capability.replace(".", "_").replace("@", "_"),
            "capability": capability,
            "allowed_execution_modes": ["governed_resource_access"],
            "allowed_scope_types": ["connector"],
            "allowed_connector_ids": [CONNECTOR_ID],
            "allowed_data_classifications": ["public", "internal", "confidential"],
            "required_confirmation": confirm,
            "required_approval": approve,
            "max_calls": 1,
            "max_runtime_seconds": 300,
            "ttl_seconds": 3600,
        }

    rules = [_rule(f"{READ_TOOL}@1.0.0", confirm=False, approve=False)]
    if include_write_rule:
        rules.append(
            _rule(
                f"{WRITE_TOOL}@1.0.0",
                confirm=write_confirmation_policy in {"confirm", "confirm_and_approve"},
                approve=write_confirmation_policy in {"approve", "confirm_and_approve"},
            )
        )
    publish_policy(
        session, org, policy_set_id=DEFAULT_POLICY_SET_ID, rules=rules, hard_denies=[]
    )

    svc = register_service(
        session,
        {
            "service_key": SERVICE_KEY,
            "name": "P5-2 Internal Reimbursement",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            "internal_adapter_version": INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        actor_id=org.admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=org.admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
    )

    read_decl = capability_declaration(
        internal_operation="claim.read",
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=[read_permission],
    )
    read_decl.pop("request_template", None)
    cap_read = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=READ_TOOL,
        tool_contract_version="1.0.0",
        declaration=read_decl,
        actor_id=org.admin.id,
    )
    cap_read = verify_capability(session, cap_read.id, actor_id=org.admin.id)
    publish_capability(
        session,
        cap_read.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=cap_read.tool_contract_hash,
    )

    if include_write_cap:
        write_decl = capability_declaration(
            internal_operation="claim.create_and_submit",
            input_schema=_write_input_schema(),
            risk={"level": "medium", "side_effects": ["write"]},
            confirmation_policy=write_confirmation_policy,
            required_permissions=(
                write_permissions
                if write_permissions is not None
                else ["expense_claim/create/own", "expense_claim/submit/own"]
            ),
        )
        write_decl.pop("request_template", None)
        cap_write = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=WRITE_TOOL,
            tool_contract_version="1.0.0",
            declaration=write_decl,
            actor_id=org.admin.id,
        )
        cap_write = verify_capability(session, cap_write.id, actor_id=org.admin.id)
        publish_capability(
            session,
            cap_write.id,
            approver_employee_id=org.admin.id,
            company_ids=[org.company.id],
            expected_contract_hash=cap_write.tool_contract_hash,
        )

    token = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    actor = authenticate_hub_token(
        session, authorization=f"Bearer {token.plaintext_token}"
    )
    session.commit()
    return {
        "org": org,
        "category": category,
        "cost_center": cost_center,
        "claim": claim,
        "actor": actor,
    }


def _read_payload(world: dict[str, Any]) -> dict[str, Any]:
    return {"claim_id": world["claim"].id}


def _write_payload(world: dict[str, Any]) -> dict[str, Any]:
    return {
        "currency": "CNY",
        "lines": [
            {
                "expense_date": "2026-01-15",
                "category_id": world["category"].id,
                "cost_center_id": world["cost_center"].id,
                "description": "差旅交通",
                "amount": "88.00",
                "tax_amount": "0.00",
            }
        ],
    }


def _run_side(
    engine: Engine,
    *,
    nl: bool,
    text_body: str,
    tool: str,
    payload_fn: Callable[[dict[str, Any]], dict[str, Any]],
    world_kwargs: dict[str, Any],
    proposal_action_id: str,
) -> dict[str, Any]:
    """Reset, seed the world once, submit once, snapshot once. No replays."""

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session, **world_kwargs)
        client = _ModelClient(proposal_action_id)
        if nl:
            envelope = submit_request(
                session,
                actor=world["actor"],
                body={
                    "idempotency_key": "p52-equivalence-1",
                    "text": text_body,
                    "fields": payload_fn(world),
                },
                source="hub_api",
                analyzer=Analyzer(client),
            )
        else:
            envelope = submit_hub_request(
                session,
                actor=world["actor"],
                idempotency_key="p52-equivalence-1",
                payload=payload_fn(world),
                hub_tool_name=tool,
                source="hub_api",
            )
        session.commit()
        request_row = session.scalar(select(HubRequest))
        assert request_row is not None
        provenance = request_row.normalized_input.get("analyzer_provenance")
        input_hash = request_row.input_hash
        snapshot = _snapshot(session)
    return {
        "envelope": envelope,
        "snapshot": snapshot,
        "client": client,
        "provenance": provenance,
        "input_hash": input_hash,
    }


def _snapshot(session: Session) -> dict[str, list[dict[str, Any]]]:
    session.expire_all()

    requests = []
    for row in sorted(session.scalars(select(HubRequest)).all(), key=lambda r: r.id):
        normalized_input = dict(row.normalized_input)
        normalized_input.pop("analyzer_provenance", None)
        requests.append(
            {
                "id": row.id,
                "company_id": row.company_id,
                "requester_principal_id": row.requester_principal_id,
                "requester_employee_id": row.requester_employee_id,
                "source": row.source,
                "source_channel_binding_id": row.source_channel_binding_id,
                "source_token_id": row.source_token_id,
                "idempotency_key": row.idempotency_key,
                "input_hash": row.input_hash,
                "input_revision": row.input_revision,
                "plan_revision": row.plan_revision,
                "status": row.status,
                "normalized_input": normalized_input,
            }
        )

    tasks = []
    for row in sorted(session.scalars(select(Task)).all(), key=lambda r: r.id):
        tasks.append(
            {
                "id": row.id,
                "company_id": row.company_id,
                "task_id": row.task_id,
                "idempotency_key": row.idempotency_key,
                "request_hash": row.request_hash,
                "goal_hash": row.goal_hash,
                "correlation_id": row.correlation_id,
                "requester_principal_id": row.requester_principal_id,
                "requester_employee_id": row.requester_employee_id,
                "owner_principal_id": row.owner_principal_id,
                "owner_employee_id": row.owner_employee_id,
                "approver_principal_id": row.approver_principal_id,
                "approver_employee_id": row.approver_employee_id,
                "summary": row.summary,
                "goal": row.goal,
                "sla": row.sla,
                "execution_mode": row.execution_mode,
                "dispatch_mode": row.dispatch_mode,
                "resource_scope": row.resource_scope,
                "requested_capabilities": row.requested_capabilities,
                "policy_set_id": row.policy_set_id,
                "policy_version": row.policy_version,
                "decision_revision": row.decision_revision,
                "decision_type": row.decision_type,
                "decision_purpose": row.decision_purpose,
                "grant_status": row.grant_status,
                "execution_ref": row.execution_ref,
                "retry_safe": row.retry_safe,
                "max_calls": row.max_calls,
                "max_runtime_seconds": row.max_runtime_seconds,
                "state": row.state,
                "state_revision": row.state_revision,
                "attempt": row.attempt,
                "retry_budget_remaining": row.retry_budget_remaining,
                "stop_confirmed": row.stop_confirmed,
                "result": row.result,
                "record_completeness": row.record_completeness,
                "incomplete_reason": row.incomplete_reason,
                "payload": row.payload,
                "payload_hash": row.payload_hash,
                "confirmation_ref": row.confirmation_ref,
                "approval_ref": row.approval_ref,
                "workflow_instance_id": row.workflow_instance_id,
            }
        )

    decisions = []
    for row in sorted(
        session.scalars(select(GovernanceDecisionRecord)).all(), key=lambda r: r.id
    ):
        decisions.append(
            {
                "id": row.id,
                "company_id": row.company_id,
                "decision_revision": row.decision_revision,
                "decision_purpose": row.decision_purpose,
                "correlation_id": row.correlation_id,
                "task_revision": row.task_revision,
                "principal_type": row.principal_type,
                "principal_id": row.principal_id,
                "decision_type": row.decision_type,
                "reason_codes": row.reason_codes,
                "policy_set_id": row.policy_set_id,
                "policy_version": row.policy_version,
                "policy_content_hash": row.policy_content_hash,
                "constraints": row.constraints,
                "document": row.document,
                "request_hash": row.request_hash,
            }
        )

    grants = []
    for row in sorted(session.scalars(select(ExecutionGrant)).all(), key=lambda r: r.id):
        grants.append(
            {
                "id": row.id,
                "company_id": row.company_id,
                "decision_revision": row.decision_revision,
                "decision_purpose": row.decision_purpose,
                "decision_type": row.decision_type,
                "correlation_id": row.correlation_id,
                "task_revision": row.task_revision,
                "task_idempotency_key": row.task_idempotency_key,
                "subject_type": row.subject_type,
                "subject_id": row.subject_id,
                "subject_employee_id": row.subject_employee_id,
                "execution_mode": row.execution_mode,
                "capabilities": row.capabilities,
                "resource_scope": row.resource_scope,
                "policy_set_id": row.policy_set_id,
                "policy_version": row.policy_version,
                "tool_contract_id": row.tool_contract_id,
                "tool_contract_version": row.tool_contract_version,
                "tool_contract_hash": row.tool_contract_hash,
                "budget": row.budget,
                "usage": row.usage,
                "consumption_mode": row.consumption_mode,
                "status": row.status,
                "usable": row.usable,
            }
        )

    operations = []
    for row in sorted(
        session.scalars(select(BusinessOperation)).all(), key=lambda r: r.id
    ):
        operations.append(
            {
                "id": row.id,
                "company_id": row.company_id,
                "service_id": row.service_id,
                "natural_business_key": row.natural_business_key,
                "key_origin": row.key_origin,
                "business_domain": row.business_domain,
                "action": row.action,
                "canonical_content": row.canonical_content,
                "status": row.status,
                "active_writer_task_id": row.active_writer_task_id,
                "first_request_id": row.first_request_id,
            }
        )

    events = []
    for row in sorted(session.scalars(select(TaskEvent)).all(), key=lambda r: r.id):
        events.append(
            {
                "id": row.id,
                "event_type": row.event_type,
                "sequence": row.sequence,
                "from_state": row.from_state,
                "to_state": row.to_state,
                "actor_principal_id": row.actor_principal_id,
                "payload": row.payload,
            }
        )

    confirmations = []
    for row in sorted(
        session.scalars(select(TaskConfirmation)).all(), key=lambda r: r.id
    ):
        confirmations.append(
            {
                "id": row.id,
                "canonicalization": row.canonicalization,
                "purpose": row.purpose,
                "status": row.status,
                "single_use": row.single_use,
                "channel_binding": row.channel_binding,
            }
        )

    outbox = []
    for row in sorted(session.scalars(select(OutboxEvent)).all(), key=lambda r: r.id):
        outbox.append(
            {
                "id": row.id,
                "event_type": row.event_type,
                "aggregate_type": row.aggregate_type,
                "status": row.status,
                "attempt_count": row.attempt_count,
                "payload": row.payload,
            }
        )

    return {
        "requests": requests,
        "tasks": tasks,
        "decisions": decisions,
        "grants": grants,
        "operations": operations,
        "task_events": events,
        "task_confirmations": confirmations,
        "outbox_events": outbox,
    }


def _assert_zero_dispatch(engine: Engine) -> None:
    with Session(engine) as session:
        assert session.scalars(select(HubRequest)).all() == []
        assert session.scalars(select(Task)).all() == []
        assert session.scalars(select(GovernanceDecisionRecord)).all() == []
        assert session.scalars(select(ExecutionGrant)).all() == []
        assert session.scalars(select(BusinessOperation)).all() == []


def _assert_equivalent(
    engine: Engine,
    *,
    text_body: str,
    tool: str,
    payload_fn: Callable[[dict[str, Any]], dict[str, Any]],
    world_kwargs: dict[str, Any],
) -> dict[str, Any]:
    structured = _run_side(
        engine,
        nl=False,
        text_body=text_body,
        tool=tool,
        payload_fn=payload_fn,
        world_kwargs=world_kwargs,
        proposal_action_id=tool,
    )
    nl = _run_side(
        engine,
        nl=True,
        text_body=text_body,
        tool=tool,
        payload_fn=payload_fn,
        world_kwargs=world_kwargs,
        proposal_action_id=tool,
    )
    assert _canonical(structured["envelope"]) == _canonical(nl["envelope"])
    assert _canonical(structured["snapshot"]) == _canonical(nl["snapshot"])
    assert nl["envelope"]["replayed"] is False
    assert structured["envelope"]["replayed"] is False
    assert nl["client"].prompts and structured["client"].prompts == []

    assert nl["provenance"] == {
        "origin": "hub.analyzer",
        "text_sha256": hashlib.sha256(text_body.encode("utf-8")).hexdigest(),
    }
    assert structured["provenance"] is None
    assert re.fullmatch(r"[0-9a-f]{64}", nl["input_hash"]) is not None
    assert re.fullmatch(r"[0-9a-f]{64}", structured["input_hash"]) is not None
    assert nl["input_hash"] != structured["input_hash"]
    return {"structured": structured, "nl": nl}


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


@pytest.fixture(scope="module")
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture(autouse=True)
def _policy_db_hygiene(engine: Engine) -> Iterator[None]:
    # The entry-point tests below reset before each side but never after the
    # last one, so committed rows (dispatch_services approvers referencing
    # employees, published capabilities) would leak into later modules such
    # as app/tests/api/test_admin.py.  Reuse the project reset mechanism in
    # a finally block so every test leaves the shared test DB at baseline.
    try:
        yield
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)


def test_equivalent_success_allow(engine: Engine) -> None:
    outcome = _assert_equivalent(
        engine,
        text_body=READ_TEXT,
        tool=READ_TOOL,
        payload_fn=_read_payload,
        world_kwargs={},
    )
    for side in outcome.values():
        snap = side["snapshot"]
        assert len(snap["requests"]) == 1
        assert len(snap["tasks"]) == 1
        assert len(snap["decisions"]) == 1
        assert len(snap["grants"]) == 1
        assert len(snap["operations"]) == 1
        assert snap["decisions"][0]["decision_type"] == "allow"
        assert side["envelope"]["state"] == snap["tasks"][0]["state"]


def test_equivalent_approval_gate(engine: Engine) -> None:
    outcome = _assert_equivalent(
        engine,
        text_body=WRITE_TEXT,
        tool=WRITE_TOOL,
        payload_fn=_write_payload,
        world_kwargs={"write_confirmation_policy": "approve"},
    )
    for side in outcome.values():
        snap = side["snapshot"]
        assert len(snap["requests"]) == 1
        assert len(snap["tasks"]) == 1
        assert len(snap["decisions"]) == 1
        assert snap["grants"] == []
        assert snap["task_confirmations"] == []
        assert snap["tasks"][0]["state"] == "awaiting_approval"
        assert snap["tasks"][0]["decision_type"] == "needs_approval"
        assert snap["tasks"][0]["workflow_instance_id"] is not None
        assert snap["decisions"][0]["decision_type"] == "needs_approval"
        assert side["envelope"]["state"] == "awaiting_approval"


def test_equivalent_confirmation_gate(engine: Engine) -> None:
    outcome = _assert_equivalent(
        engine,
        text_body=WRITE_TEXT,
        tool=WRITE_TOOL,
        payload_fn=_write_payload,
        world_kwargs={"write_confirmation_policy": "confirm"},
    )
    for side in outcome.values():
        snap = side["snapshot"]
        assert len(snap["requests"]) == 1
        assert len(snap["tasks"]) == 1
        assert len(snap["decisions"]) == 1
        assert snap["grants"] == []
        assert len(snap["task_confirmations"]) == 1
        assert snap["tasks"][0]["state"] == "awaiting_confirmation"
        assert snap["tasks"][0]["decision_type"] == "needs_confirmation"
        assert snap["decisions"][0]["decision_type"] == "needs_confirmation"
        assert side["envelope"]["state"] == "awaiting_confirmation"


def test_equivalent_policy_deny(engine: Engine) -> None:
    outcome = _assert_equivalent(
        engine,
        text_body=WRITE_TEXT,
        tool=WRITE_TOOL,
        payload_fn=_write_payload,
        world_kwargs={"include_write_rule": False},
    )
    for side in outcome.values():
        snap = side["snapshot"]
        assert len(snap["requests"]) == 1
        assert len(snap["tasks"]) == 1
        assert len(snap["decisions"]) == 1
        assert snap["grants"] == []
        assert snap["tasks"][0]["state"] == "denied"
        assert snap["tasks"][0]["decision_type"] == "deny"
        assert snap["tasks"][0]["stop_confirmed"] is True
        assert snap["decisions"][0]["decision_type"] == "deny"
        assert snap["requests"][0]["status"] == "failed"
        assert side["envelope"]["state"] == "denied"
        assert side["envelope"]["request_status"] == "failed"
        assert side["envelope"]["operation_status"] == "failed_no_side_effects"


def test_rbac_gap_produces_zero_dispatch(engine: Engine) -> None:
    # Neither capability is inside the actor's RBAC ceiling, so the live
    # projection must be empty and both entry points must dispatch nothing.
    world_kwargs = {
        "read_permission": "expense_claim/review/any",
        "write_permissions": ["expense_claim/review/any"],
    }

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session, **world_kwargs)
        client = _ModelClient(READ_TOOL)
        result = submit_request(
            session,
            actor=world["actor"],
            body={
                "idempotency_key": "p52-rbac-gap-nl",
                "text": READ_TEXT,
                "fields": _read_payload(world),
            },
            source="hub_api",
            analyzer=Analyzer(client),
        )
        session.commit()
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "no_available_capabilities"
    assert result["available_actions"] == []
    _assert_zero_dispatch(engine)

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session, **world_kwargs)
        with pytest.raises(ApiError) as excinfo:
            submit_hub_request(
                session,
                actor=world["actor"],
                idempotency_key="p52-rbac-gap-st",
                payload=_read_payload(world),
                hub_tool_name=READ_TOOL,
                source="hub_api",
            )
        assert excinfo.value.status_code == 403
        assert excinfo.value.code == "forbidden"
        session.rollback()
    _assert_zero_dispatch(engine)


def test_out_of_scope_model_proposals_produce_zero_dispatch(engine: Engine) -> None:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session)
        client = _ModelClient("ghost.not_published")
        result = submit_request(
            session,
            actor=world["actor"],
            body={
                "idempotency_key": "p52-ghost-nl",
                "text": READ_TEXT,
                "fields": _read_payload(world),
            },
            source="hub_api",
            analyzer=Analyzer(client),
        )
        session.commit()
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "unknown_or_ambiguous_action"
    _assert_zero_dispatch(engine)

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session, include_write_cap=False)
        client = _ModelClient(WRITE_TOOL)
        result = submit_request(
            session,
            actor=world["actor"],
            body={
                "idempotency_key": "p52-hidden-nl",
                "text": WRITE_TEXT,
                "fields": _write_payload(world),
            },
            source="hub_api",
            analyzer=Analyzer(client),
        )
        session.commit()
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "unknown_or_ambiguous_action"
    assert result["available_actions"] == [READ_TOOL]
    _assert_zero_dispatch(engine)


def test_permission_revocation_during_model_call_fails_closed(
    engine: Engine, test_db_url: str
) -> None:
    """Revoke roles inside the model call: submit-time re-verification must
    fail closed with 403 and zero dispatch; the equivalent structured
    submission without the permission is refused the same way."""

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session)
        client = _RevokingModelClient(test_db_url, READ_TOOL)
        with pytest.raises(ApiError) as excinfo:
            submit_request(
                session,
                actor=world["actor"],
                body={
                    "idempotency_key": "p52-midflight-nl",
                    "text": READ_TEXT,
                    "fields": _read_payload(world),
                },
                source="hub_api",
                analyzer=Analyzer(client),
            )
        assert excinfo.value.status_code == 403
        assert excinfo.value.code == "forbidden"
        session.rollback()
    assert len(client.prompts) == 1
    prompt_actions = [c["action_id"] for c in client.prompts[0]["capabilities"]]
    # The projection was live (both capabilities visible) *before* the
    # revocation; the submit-time re-verification is what must fail closed.
    assert READ_TOOL in prompt_actions
    _assert_zero_dispatch(engine)

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        world = _seed_world(session)
        _revoke_all_role_grants(test_db_url)
        with pytest.raises(ApiError) as excinfo:
            submit_hub_request(
                session,
                actor=world["actor"],
                idempotency_key="p52-midflight-st",
                payload=_read_payload(world),
                hub_tool_name=READ_TOOL,
                source="hub_api",
            )
        assert excinfo.value.status_code == 403
        assert excinfo.value.code == "forbidden"
        session.rollback()
    _assert_zero_dispatch(engine)
