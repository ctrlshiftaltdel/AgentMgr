"""P5-1 transport-entry integration tests for the optional natural-language
analyzer path (Issue #206).

Exercises the real REST (POST /api/v1/requests) and MCP (hub.requests.submit)
surfaces through create_hub_app with an injected analyzer double standing in
for app.analyzer.Analyzer:

* default-off: no analyzer injected -> text submissions return the safe
  needs_input guidance and the legacy structured path is untouched;
* analyzer enabled + valid proposal -> the text is routed into the original
  structured single-step submit (real request rows, real idempotency);
* analyzer failure (timeout raise, None proposal, unknown action) ->
  {"status": "needs_input", "next_action": "submit_structured"} with zero
  downstream rows (fail-closed, no direct downstream calls);
* body schema: text is mutually exclusive with the structured single-step
  and plan fields, fields requires text (422 / MCP ToolError).
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from typing import Any

from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.api.hub_mcp import HUB_MCP_TOOLS, build_hub_mcp_server
from app.api.hub_v1 import SubmitHubRequestBody, build_hub_v1_router
from app.db.models.organization import Company, Department, Employee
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
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeRole, Role
from app.plans.models import HubRequest
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration

HUB_BASE = "http://127.0.0.1:8100"
INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest-hub-p5-1", "version": "1.0.0"},
    },
}
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


# ---------------------------------------------------------------------------
# Analyzer doubles (protocol-compatible stand-ins for app.analyzer.Analyzer)
# ---------------------------------------------------------------------------


class _RoutingProposal:
    def __init__(self, action_id: str) -> None:
        self.action_id = action_id


class _StubAnalyzer:
    """Deterministic analyzer double implementing the propose() protocol."""

    def __init__(
        self,
        *,
        proposal: _RoutingProposal | None = None,
        error: Exception | None = None,
    ) -> None:
        self._proposal = proposal
        self._error = error
        self.calls: list[dict[str, Any]] = []

    def propose(
        self, *, text: str, capabilities: Any, fields: Any
    ) -> _RoutingProposal | None:
        self.calls.append(
            {
                "text": text,
                "capabilities": list(capabilities),
                "fields": dict(fields),
            }
        )
        if self._error is not None:
            raise self._error
        return self._proposal


# ---------------------------------------------------------------------------
# Fixtures and world helpers (mirroring the P4-4 parity integration suite)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_hub_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("AJAIMGR_INTERNAL_TOKEN", raising=False)
    monkeypatch.delenv("AJAIMGR_NEXTCLOUD_UPSTREAM_URL", raising=False)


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


def _seed_world(session: Session) -> dict[str, Any]:
    co = Company(name="P5-1 Analyzer Co", status="active")
    session.add(co)
    session.flush()
    dept = Department(company_id=co.id, name="Ops")
    session.add(dept)
    session.flush()
    admin = Employee(
        company_id=co.id, department_id=dept.id, employee_no="P51-ADM", status="active"
    )
    requester = Employee(
        company_id=co.id, department_id=dept.id, employee_no="P51-REQ", status="active"
    )
    session.add_all([admin, requester])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all([
        EmployeeRole(employee_id=admin.id, role_id=sysadmin_role.id),
        EmployeeRole(employee_id=requester.id, role_id=emp_role.id),
    ])
    session.flush()

    svc = register_service(
        session,
        {
            "service_key": f"p51_analyzer_{uuid.uuid4().hex[:6]}",
            "name": "P5-1 Analyzer Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            "internal_adapter_version": INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        actor_id=admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=svc.contract_hash,
    )

    decl = capability_declaration(
        internal_operation="claim.read",
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=[],
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="parity.read_item",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin.id)
    publish_capability(
        session,
        cap.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    session.commit()
    return {"co": co, "admin": admin, "requester": requester}


def _issue(session: Session, world: dict[str, Any]) -> Any:
    return issue_token(
        session,
        principal=Principal(
            employee_id=world["admin"].id, company_id=world["co"].id
        ),
        employee_id=world["requester"].id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )


def _build_client(engine: Engine, *, analyzer: Any = None) -> TestClient:
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
        analyzer=analyzer,
    )
    return TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _init_mcp(client: TestClient, token: str) -> None:
    res = client.post("/mcp", json=INIT_BODY, headers={**JSON_HEADERS, **_auth(token)})
    assert res.status_code == 200, res.text


def _mcp_call(
    client: TestClient, token: str, name: str, arguments: dict[str, Any], *, id: int
) -> Any:
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers={**JSON_HEADERS, **_auth(token)},
    )


def _mcp_result(res: Any) -> dict[str, Any]:
    payload = res.json()
    assert "result" in payload, payload
    return payload["result"]


def _mcp_text(result: dict[str, Any]) -> dict[str, Any]:
    return json.loads(result["content"][0]["text"])


def _structured_body(key: str, *, claim_id: str = "CLM-1") -> dict[str, Any]:
    return {
        "idempotency_key": key,
        "payload": {"claim_id": claim_id},
        "hub_tool_name": "parity.read_item",
        "summary": "p5-1 structured probe",
    }


def _text_body(key: str, *, fields: dict[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "idempotency_key": key,
        "text": "帮我读取报销单 CLM-1 的内容",
    }
    if fields is not None:
        body["fields"] = fields
    return body


def _company_request_count(session: Session, company_id: Any) -> int:
    return int(
        session.scalar(
            select(func.count()).select_from(HubRequest).where(
                HubRequest.company_id == company_id
            )
        )
        or 0
    )


def _needs_input_shape(data: dict[str, Any]) -> None:
    assert data["status"] == "needs_input"
    assert data["next_action"] == "submit_structured"


# ---------------------------------------------------------------------------
# Pure contract tests (no database)
# ---------------------------------------------------------------------------


def test_submit_body_accepts_text_with_optional_fields() -> None:
    body = SubmitHubRequestBody(
        idempotency_key="k1",
        text="read the claim",
        fields={"claim_id": "CLM-1"},
    )
    assert body.text == "read the claim"
    assert body.fields == {"claim_id": "CLM-1"}
    solo = SubmitHubRequestBody(idempotency_key="k2", text="read the claim")
    assert solo.fields is None


@pytest.mark.parametrize(
    "structured",
    [
        {"payload": {"claim_id": "CLM-1"}},
        {"hub_tool_name": "parity.read_item"},
        {"tool_contract_id": "parity.read_item"},
        {"tool_contract_version": "1.0.0"},
        {"operation_key": "op-1"},
        {"natural_id": "CLM-1"},
        {"plan": {"proposed_steps": []}},
    ],
)
def test_submit_body_rejects_text_with_structured_fields(structured: dict) -> None:
    with pytest.raises(ValidationError):
        SubmitHubRequestBody(
            idempotency_key="k1",
            text="read the claim",
            fields={"claim_id": "CLM-1"},
            **structured,
        )


def test_submit_body_rejects_fields_without_text() -> None:
    with pytest.raises(ValidationError):
        SubmitHubRequestBody(
            idempotency_key="k1",
            payload={"claim_id": "CLM-1"},
            fields={"claim_id": "CLM-1"},
        )


def test_rest_text_structured_conflict_returns_422(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    with _build_client(engine) as client:
        res = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "schema-conflict-1",
                "text": "read the claim",
                "payload": {"claim_id": "CLM-1"},
            },
            headers=_auth(tok.plaintext_token),
        )
        assert res.status_code == 422, res.text


def test_builders_default_off_and_surface_unchanged() -> None:
    router = build_hub_v1_router(analyzer=None)
    assert router is not None
    server = build_hub_mcp_server(session_factory=lambda: None, analyzer=None)
    registered = set(server._tool_manager._tools.keys())  # noqa: SLF001
    assert registered == set(HUB_MCP_TOOLS)


# ---------------------------------------------------------------------------
# REST integration (real tokens, real rows)
# ---------------------------------------------------------------------------


def test_rest_text_submit_routes_into_structured_single_step(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    analyzer = _StubAnalyzer(proposal=_RoutingProposal("parity.read_item"))
    with _build_client(engine, analyzer=analyzer) as client:
        res = client.post(
            "/api/v1/requests",
            json=_text_body("p51-rest-ok-1", fields={"claim_id": "CLM-1"}),
            headers=_auth(tok.plaintext_token),
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["request_id"]
        assert data["task_id"]
        assert data["state"]

        got = client.get(
            f"/api/v1/requests/{data['request_id']}",
            headers=_auth(tok.plaintext_token),
        )
        assert got.status_code == 200, got.text
        assert got.json()["request_id"] == data["request_id"]

    assert len(analyzer.calls) == 1
    call = analyzer.calls[0]
    assert "报销单" in call["text"]
    assert call["fields"] == {"claim_id": "CLM-1"}
    assert len(call["capabilities"]) == 1
    cap = call["capabilities"][0]
    assert cap.action_id == "parity.read_item"

    row = session.scalar(
        select(HubRequest).where(HubRequest.request_id == data["request_id"])
    )
    assert row is not None
    assert row.company_id == world["co"].id


def test_rest_text_submit_without_analyzer_rejected_free_text(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    with _build_client(engine) as client:
        res = client.post(
            "/api/v1/requests",
            json=_text_body("p51-rest-off-1", fields={"claim_id": "CLM-1"}),
            headers=_auth(tok.plaintext_token),
        )
        assert res.json()["error"]["code"] == "free_text_rejected"
        assert res.status_code == 422, res.text

        legacy = client.post(
            "/api/v1/requests",
            json=_structured_body("p51-rest-off-legacy"),
            headers=_auth(tok.plaintext_token),
        )
        assert legacy.status_code == 200, legacy.text
        assert legacy.json()["request_id"]

    assert _company_request_count(session, world["co"].id) == 1


def test_rest_text_submit_analyzer_failure_is_fail_closed(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()

    for label, analyzer in (
        ("timeout", _StubAnalyzer(error=TimeoutError("model timeout"))),
        ("ambiguous", _StubAnalyzer(proposal=None)),
        (
            "unknown-action",
            _StubAnalyzer(proposal=_RoutingProposal("ghost.unknown_action")),
        ),
    ):
        with _build_client(engine, analyzer=analyzer) as client:
            res = client.post(
                "/api/v1/requests",
                json=_text_body(f"p51-rest-fail-{label}", fields={"claim_id": "CLM-1"}),
                headers=_auth(tok.plaintext_token),
            )
            assert res.status_code == 200, res.text
            _needs_input_shape(res.json())
        assert _company_request_count(session, world["co"].id) == 0


# ---------------------------------------------------------------------------
# MCP integration (real JSON-RPC surface)
# ---------------------------------------------------------------------------


def test_mcp_text_submit_routes_into_structured_single_step(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    analyzer = _StubAnalyzer(proposal=_RoutingProposal("parity.read_item"))
    token = tok.plaintext_token
    with _build_client(engine, analyzer=analyzer) as client:
        _init_mcp(client, token)
        res = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-ok-1",
                "text": "帮我读取报销单 CLM-1",
                "fields": {"claim_id": "CLM-1"},
            },
            id=10,
        )
        assert res.status_code == 200, res.text
        result = _mcp_result(res)
        assert result.get("isError", False) is False
        data = _mcp_text(result)
        assert data["request_id"]
        assert data["task_id"]

        replay = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-ok-1",
                "text": "帮我读取报销单 CLM-1",
                "fields": {"claim_id": "CLM-1"},
            },
            id=11,
        )
        assert _mcp_text(_mcp_result(replay))["replayed"] is True

    assert len(analyzer.calls) == 1
    assert analyzer.calls[0]["fields"] == {"claim_id": "CLM-1"}


def test_mcp_text_submit_analyzer_failure_returns_needs_input(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    analyzer = _StubAnalyzer(error=TimeoutError("model timeout"))
    token = tok.plaintext_token
    with _build_client(engine, analyzer=analyzer) as client:
        _init_mcp(client, token)
        res = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-fail-1",
                "text": "帮我读取报销单 CLM-1",
                "fields": {"claim_id": "CLM-1"},
            },
            id=20,
        )
        assert res.status_code == 200, res.text
        data = _mcp_text(_mcp_result(res))
        _needs_input_shape(data)
    assert _company_request_count(session, world["co"].id) == 0


def test_mcp_submit_rejects_text_with_structured_arguments(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    token = tok.plaintext_token
    with _build_client(engine) as client:
        _init_mcp(client, token)
        res = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-conflict-1",
                "text": "帮我读取报销单 CLM-1",
                "payload": {"claim_id": "CLM-1"},
            },
            id=30,
        )
        assert res.status_code == 200, res.text
        assert _mcp_result(res).get("isError") is True

        fields_only = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-conflict-2",
                "fields": {"claim_id": "CLM-1"},
            },
            id=31,
        )
        assert fields_only.status_code == 200, fields_only.text
        assert _mcp_result(fields_only).get("isError") is True
        summary_with_text = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-conflict-3",
                "text": "帮我读取报销单 CLM-1",
                "summary": "summary not allowed with text",
            },
            id=32,
        )
        assert summary_with_text.status_code == 200, summary_with_text.text
        assert _mcp_result(summary_with_text).get("isError") is True

        closed_model = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-closed-1",
                "text": "帮我读取报销单 CLM-1",
                "fields": {"claim_id": "CLM-1"},
            },
            id=33,
        )
        assert closed_model.status_code == 200, closed_model.text
        assert _mcp_result(closed_model).get("isError") is True
    assert _company_request_count(session, world["co"].id) == 0


def test_mcp_legacy_structured_submit_untouched_by_analyzer(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world)
    session.commit()
    analyzer = _StubAnalyzer(error=TimeoutError("must not be called"))
    token = tok.plaintext_token
    with _build_client(engine, analyzer=analyzer) as client:
        _init_mcp(client, token)
        res = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "p51-mcp-legacy-1",
                "payload": {"claim_id": "CLM-1"},
                "hub_tool_name": "parity.read_item",
            },
            id=40,
        )
        assert res.status_code == 200, res.text
        result = _mcp_result(res)
        assert result.get("isError", False) is False
        data = _mcp_text(result)
        assert data["request_id"]
        assert data["replayed"] is False
    assert analyzer.calls == []
