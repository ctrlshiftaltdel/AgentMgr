"""Real-token REST/MCP full-path integration parity tests for P4-4 (Issue #204).

Run by the verification agent against the isolated test database (flock-serial).
Covers, with real Hub Opaque Tokens over both surfaces:
* MCP tool-surface back-compat: tools/list is exactly the 11 frozen tools
  (legacy 8 application tools preserved, hub.requests.provide_input added),
  and no confirm/approve/nextcloud tool name exists;
* REST submit happy path + MCP submit parity with source-scoped idempotency:
  replay returns the original request, same key with different input 409s;
* auth failure boundaries on both surfaces: missing/invalid/revoked/expired
  token 401, forged identity headers 401, read/write scope isolation 403,
  cross-company 404, same-company non-requester 403;
* plan proposal full path: precheck findings -> awaiting_input + decision
  question -> provide_input (REST and MCP) aborts; clean plan activates
  in_progress; all-unresolvable 422; plan idempotency; free text rejected.

Single-step uses the preserved legacy flat request format; plans use the
{idempotency_key, plan: {proposed_steps: [...]}} variant.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.api.hub_mcp import HUB_APPLICATION_TOOLS, HUB_DISCOVERY_TOOLS, HUB_MCP_TOOLS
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
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeRole, Role
from app.tests.conftest import (
    alembic_config,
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
        "clientInfo": {"name": "pytest-hub-p4-4", "version": "1.0.0"},
    },
}
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

LEGACY_APPLICATION_TOOLS: tuple[str, ...] = (
    "hub.requests.submit",
    "hub.requests.get",
    "hub.requests.cancel",
    "hub.tasks.list",
    "hub.tasks.get",
    "hub.tasks.cancel",
    "hub.tasks.execute",
    "hub.results.get",
)


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(), "head")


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
    co_a = Company(name="Hub Parity Co A", status="active")
    co_b = Company(name="Hub Parity Co B", status="active")
    session.add_all([co_a, co_b])
    session.flush()
    dept_a = Department(company_id=co_a.id, name="Ops")
    dept_b = Department(company_id=co_b.id, name="Ops")
    session.add_all([dept_a, dept_b])
    session.flush()
    admin_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="PA-ADM", status="active"
    )
    requester = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="PA-REQ", status="active"
    )
    peer_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="PA-PEER", status="active"
    )
    admin_b = Employee(
        company_id=co_b.id, department_id=dept_b.id, employee_no="PB-ADM", status="active"
    )
    session.add_all([admin_a, requester, peer_a, admin_b])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all([
        EmployeeRole(employee_id=admin_a.id, role_id=sysadmin_role.id),
        EmployeeRole(employee_id=requester.id, role_id=emp_role.id),
        EmployeeRole(employee_id=peer_a.id, role_id=emp_role.id),
        EmployeeRole(employee_id=admin_b.id, role_id=sysadmin_role.id),
    ])
    session.flush()

    svc = register_service(
        session,
        {
            "service_key": f"hub_parity_{uuid.uuid4().hex[:6]}",
            "name": "Hub Parity Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            "internal_adapter_version": INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        actor_id=admin_a.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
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
        actor_id=admin_a.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id)
    publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    session.commit()
    return {
        "co_a": co_a,
        "co_b": co_b,
        "admin_a": admin_a,
        "requester": requester,
        "peer_a": peer_a,
        "admin_b": admin_b,
    }


def _issue(
    session: Session,
    world: dict[str, Any],
    employee: Employee,
    scopes: tuple[str, ...],
    *,
    issuer_company: Any = None,
    issuer_employee: Any = None,
    ttl: int = 3600,
    now: datetime | None = None,
) -> Any:
    return issue_token(
        session,
        principal=Principal(
            employee_id=(issuer_employee or world["admin_a"]).id,
            company_id=(issuer_company or world["co_a"]).id,
        ),
        employee_id=employee.id,
        scopes=scopes,
        ttl=ttl,
        now=now,
    )


def _build_client(engine: Engine) -> TestClient:
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
    )
    return TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _init_mcp(client: TestClient, token: str) -> None:
    res = client.post(
        "/mcp", json=INIT_BODY, headers={**JSON_HEADERS, **_auth(token)}
    )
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


def _single_step_body(key: str, *, claim_id: str = "CLM-1") -> dict[str, Any]:
    return {
        "idempotency_key": key,
        "payload": {"claim_id": claim_id},
        "hub_tool_name": "parity.read_item",
        "summary": "parity probe",
    }


def _plan_body(key: str, *, with_ghost_step: bool) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [
        {"step_id": "s1", "action_id": "parity.read_item", "depends_on": [], "arguments": {}}
    ]
    if with_ghost_step:
        steps.append(
            {
                "step_id": "s2",
                "action_id": "ghost.missing_action",
                "depends_on": ["s1"],
                "arguments": {},
            }
        )
    return {"idempotency_key": key, "plan": {"proposed_steps": steps}}


def _submit_rest(client: TestClient, token: str, body: dict[str, Any]) -> Any:
    return client.post("/api/v1/requests", json=body, headers=_auth(token))


def test_mcp_tool_surface_back_compat_and_no_decision_leak(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    session.commit()
    with _build_client(engine) as client:
        _init_mcp(client, tok.plaintext_token)
        res = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={**JSON_HEADERS, **_auth(tok.plaintext_token)},
        )
        assert res.status_code == 200, res.text
        names = {t["name"] for t in res.json()["result"]["tools"]}
        assert names == set(HUB_MCP_TOOLS)
        assert names == set(HUB_DISCOVERY_TOOLS) | set(HUB_APPLICATION_TOOLS)
        for legacy in LEGACY_APPLICATION_TOOLS:
            assert legacy in names, legacy
        assert "hub.requests.provide_input" in names
        assert len(names) == 11
        assert not any(
            ("confirm" in name or "approve" in name or "nextcloud" in name)
            for name in names
        )


def test_rest_submit_happy_idempotent_and_cross_surface_scoping(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    tok = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    session.commit()
    token = tok.plaintext_token
    with _build_client(engine) as client:
        first = _submit_rest(client, token, _single_step_body("idem-rest-1"))
        assert first.status_code == 200, first.text
        first_body = first.json()
        assert first_body["replayed"] is False
        assert first_body["request_id"]
        assert first_body["task_id"]

        replay = _submit_rest(client, token, _single_step_body("idem-rest-1"))
        assert replay.status_code == 200, replay.text
        replay_body = replay.json()
        assert replay_body["replayed"] is True
        assert replay_body["request_id"] == first_body["request_id"]

        conflict = _submit_rest(
            client, token, _single_step_body("idem-rest-1", claim_id="CLM-2")
        )
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"]["code"] == "request_idempotency_conflict"

        _init_mcp(client, token)
        mcp_first = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "idem-rest-1",
                "payload": {"claim_id": "CLM-1"},
                "hub_tool_name": "parity.read_item",
            },
            id=30,
        )
        assert mcp_first.status_code == 200, mcp_first.text
        mcp_first_result = _mcp_result(mcp_first)
        assert mcp_first_result.get("isError", False) is False
        mcp_first_body = _mcp_text(mcp_first_result)
        assert mcp_first_body["replayed"] is False
        assert mcp_first_body["request_id"] != first_body["request_id"]

        mcp_replay = _mcp_call(
            client,
            token,
            "hub.requests.submit",
            {
                "idempotency_key": "idem-rest-1",
                "payload": {"claim_id": "CLM-1"},
                "hub_tool_name": "parity.read_item",
            },
            id=31,
        )
        assert _mcp_text(_mcp_result(mcp_replay))["replayed"] is True

        got = client.get(
            f"/api/v1/requests/{first_body['request_id']}", headers=_auth(token)
        )
        assert got.status_code == 200, got.text
        assert got.json()["request_id"] == first_body["request_id"]


def test_rest_auth_failure_matrix(engine: Engine, session: Session) -> None:
    world = _seed_world(session)
    rw = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    write_only = _issue(session, world, world["requester"], ("hub.write",))
    requester_read_only = _issue(session, world, world["requester"], ("hub.read",))
    read_only = _issue(session, world, world["peer_a"], ("hub.read", "hub.write"))
    peer = _issue(session, world, world["peer_a"], ("hub.read", "hub.write"))
    other_co = _issue(
        session,
        world,
        world["admin_b"],
        ("hub.read", "hub.write"),
        issuer_company=world["co_b"],
        issuer_employee=world["admin_b"],
    )
    expired = _issue(
        session,
        world,
        world["requester"],
        ("hub.read", "hub.write"),
        ttl=3600,
        now=datetime.now(UTC) - timedelta(hours=2),
    )
    session.commit()
    revoked = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    revoke_token(
        session,
        principal=Principal(
            employee_id=world["admin_a"].id, company_id=world["co_a"].id
        ),
        token_id=revoked.token_id,
        reason="parity_test_revocation",
    )
    session.commit()

    with _build_client(engine) as client:
        first = _submit_rest(client, rw.plaintext_token, _single_step_body("idem-auth"))
        assert first.status_code == 200, first.text
        rid = first.json()["request_id"]
        base = f"/api/v1/requests/{rid}"
        body = _single_step_body("idem-auth-other")

        assert (
            client.post("/api/v1/requests", json=body).status_code == 401
        )
        assert (
            client.post("/api/v1/requests", json=body, headers=_auth("garbage-token-value")).status_code == 401
        )
        forged = {**_auth(rw.plaintext_token), "X-Employee-Id": "999999"}
        assert (
            client.post("/api/v1/requests", json=body, headers=forged).status_code == 401
        )
        assert (
            client.post("/api/v1/requests", json=body, headers=_auth(revoked.plaintext_token)).status_code == 401
        )
        assert (
            client.post("/api/v1/requests", json=body, headers=_auth(expired.plaintext_token)).status_code == 401
        )

        assert client.get(base, headers=_auth(write_only.plaintext_token)).status_code == 403
        assert (
            client.post(
                f"{base}/input",
                json={"question_id": "q_x", "plan_revision": 1, "answers": {}},
                headers=_auth(requester_read_only.plaintext_token),
            ).status_code == 403
        )
        assert (
            client.post(
                f"{base}/input",
                json={"question_id": "q_x", "plan_revision": 1, "answers": {}},
                headers=_auth(read_only.plaintext_token),
            ).status_code == 403
        )
        assert client.post(f"{base}/cancel", headers=_auth(read_only.plaintext_token)).status_code == 403

        assert client.get(base, headers=_auth(other_co.plaintext_token)).status_code == 404
        assert client.get(base, headers=_auth(peer.plaintext_token)).status_code == 403
        assert client.get(base, headers=_auth(rw.plaintext_token)).status_code == 200


def test_plan_precheck_decision_parity_rest_and_mcp(engine: Engine, session: Session) -> None:
    world = _seed_world(session)
    rw = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    peer = _issue(session, world, world["peer_a"], ("hub.read", "hub.write"))
    session.commit()
    token = rw.plaintext_token
    with _build_client(engine) as client:
        _init_mcp(client, token)
        findings = _submit_rest(
            client, token, _plan_body("idem-plan-ghost", with_ghost_step=True)
        )
        assert findings.status_code == 200, findings.text
        fb = findings.json()
        assert fb["status"] == "awaiting_input"
        pending = fb["pending_clarifications"]
        assert len(pending) == 1
        question = pending[0]
        assert question["scope"] == "plan"
        decision_schema = question["field_schema"]["decision"]
        assert decision_schema["type"] == "enum"
        assert decision_schema["required"] is True
        assert set(decision_schema["allowed_values"]) == {
            "continue_subset",
            "abort",
        }
        assert question["allowed_fields"] == ["decision"]

        input_url = f"/api/v1/requests/{fb['request_id']}/input"
        missing = client.post(
            input_url,
            json={
                "question_id": "q_missing",
                "plan_revision": question["plan_revision"],
                "answers": {"decision": "abort"},
            },
            headers=_auth(token),
        )
        assert missing.status_code == 404, missing.text
        stale = client.post(
            input_url,
            json={
                "question_id": question["question_id"],
                "plan_revision": question["plan_revision"] + 1,
                "answers": {"decision": "abort"},
            },
            headers=_auth(token),
        )
        assert stale.status_code == 409, stale.text
        assert (
            client.post(
                input_url,
                json={"plan_revision": question["plan_revision"], "answers": {}},
                headers=_auth(token),
            ).status_code == 422
        )
        assert (
            client.post(
                input_url,
                json={
                    "question_id": question["question_id"],
                    "plan_revision": question["plan_revision"],
                    "answers": {},
                    "channel": "web",
                },
                headers=_auth(token),
            ).status_code == 422
        )
        peer_forbidden = client.post(
            input_url,
            json={
                "question_id": question["question_id"],
                "plan_revision": question["plan_revision"],
                "answers": {"decision": "abort"},
            },
            headers=_auth(peer.plaintext_token),
        )
        assert peer_forbidden.status_code == 403, peer_forbidden.text

        mcp_abort = _mcp_call(
            client,
            token,
            "hub.requests.provide_input",
            {
                "request_id": fb["request_id"],
                "question_id": question["question_id"],
                "plan_revision": question["plan_revision"],
                "answers": {"decision": "abort"},
            },
            id=40,
        )
        assert mcp_abort.status_code == 200, mcp_abort.text
        mcp_abort_result = _mcp_result(mcp_abort)
        assert mcp_abort_result.get("isError", False) is False
        aborted = _mcp_text(mcp_abort_result)
        assert aborted["request_id"] == fb["request_id"]

        got = client.get(
            f"/api/v1/requests/{fb['request_id']}", headers=_auth(token)
        )
        assert got.status_code == 200, got.text
        assert got.json()["status"] == "cancelled"
        assert got.json()["pending_clarifications"] == []

        clean = _submit_rest(
            client, token, _plan_body("idem-plan-clean", with_ghost_step=False)
        )
        assert clean.status_code == 200, clean.text
        cb = clean.json()
        assert cb["status"] == "in_progress"
        assert cb["plan_id"]
        assert cb["revision_state"] == "active"

        replay_plan = _submit_rest(
            client, token, _plan_body("idem-plan-clean", with_ghost_step=False)
        )
        assert replay_plan.status_code == 200, replay_plan.text
        assert replay_plan.json()["request_id"] == cb["request_id"]

        conflicting_plan = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "idem-plan-clean",
                "plan": {
                    "proposed_steps": [
                        {"step_id": "s1", "action_id": "parity.read_item", "depends_on": [], "arguments": {}},
                        {"step_id": "s2", "action_id": "parity.read_item", "depends_on": ["s1"], "arguments": {}},
                    ]
                },
            },
            headers=_auth(token),
        )
        assert conflicting_plan.status_code == 409, conflicting_plan.text
        assert conflicting_plan.json()["error"]["code"] == "idempotency_conflict"

        dead = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "idem-plan-dead",
                "plan": {
                    "proposed_steps": [
                        {"step_id": "s1", "action_id": "ghost.missing_action", "depends_on": [], "arguments": {}}
                    ]
                },
            },
            headers=_auth(token),
        )
        assert dead.status_code == 422, dead.text
        assert dead.json()["error"]["code"] == "plan_precheck_failed"

        assert (
            client.post(
                "/api/v1/requests",
                json={"idempotency_key": "idem-freetext", "text": "please reimburse"},
                headers=_auth(token),
            ).status_code == 422
        )
        assert (
            client.post(
                "/api/v1/requests",
                json={"idempotency_key": "idem-unknown", "wat": 1},
                headers=_auth(token),
            ).status_code == 422
        )


def test_mcp_auth_boundaries_and_tool_scope_denial(engine: Engine, session: Session) -> None:
    world = _seed_world(session)
    rw = _issue(session, world, world["requester"], ("hub.read", "hub.write"))
    read_only = _issue(session, world, world["peer_a"], ("hub.read",))
    peer_rw = _issue(session, world, world["peer_a"], ("hub.read", "hub.write"))
    expired = _issue(
        session,
        world,
        world["requester"],
        ("hub.read", "hub.write"),
        ttl=3600,
        now=datetime.now(UTC) - timedelta(hours=2),
    )
    session.commit()
    with _build_client(engine) as client:
        first = _submit_rest(client, rw.plaintext_token, _single_step_body("idem-mcp-auth"))
        assert first.status_code == 200, first.text
        rid = first.json()["request_id"]

        assert (
            client.post("/mcp", json=INIT_BODY, headers=JSON_HEADERS).status_code == 401
        )
        assert (
            client.post(
                "/mcp",
                json=INIT_BODY,
                headers={**JSON_HEADERS, **_auth(expired.plaintext_token)},
            ).status_code == 401
        )

        _init_mcp(client, rw.plaintext_token)
        deny = _mcp_call(
            client, read_only.plaintext_token, "hub.requests.cancel", {"request_id": rid}, id=50
        )
        assert deny.status_code == 200, deny.text
        deny_result = _mcp_result(deny)
        assert deny_result.get("isError") is True
        assert "forbidden" in deny_result["content"][0]["text"]

        not_found = _mcp_call(
            client,
            rw.plaintext_token,
            "hub.requests.cancel",
            {"request_id": "req_missing_parity"},
            id=51,
        )
        assert not_found.status_code == 200, not_found.text
        assert "request_not_found" in _mcp_result(not_found)["content"][0]["text"]

        peer_deny = _mcp_call(
            client,
            peer_rw.plaintext_token,
            "hub.requests.cancel",
            {"request_id": rid},
            id=52,
        )
        assert peer_deny.status_code == 200, peer_deny.text
        peer_result = _mcp_result(peer_deny)
        assert peer_result.get("isError") is True

        still = client.get(f"/api/v1/requests/{rid}", headers=_auth(rw.plaintext_token))
        assert still.status_code == 200, still.text
        assert still.json()["status"] != "cancelled"
