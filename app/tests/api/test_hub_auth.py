"""Integration tests for unified Hub Opaque Token auth (MCP + REST, Issue #164)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
import json

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from mcp.server.mcpserver import Context, MCPServer
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.errors import AuthError, ForbiddenError, register_exception_handlers
from app.api.hub_auth import (
    HUB_AUTH_AUDIT_ACTION_REJECTED,
    HubActor,
    HubAuthMiddleware,
    authenticate_hub_channel,
    authenticate_hub_token,
    get_hub_actor_from_mcp_context,
    require_hub_actor,
)
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Department, Employee
from app.db.session import get_session
from app.identity.authorization import Principal
from app.identity.hub_tokens import hash_token, issue_token, revoke_token, rotate_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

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


def _seed_org(session: Session):
    company = Company(name="Hub Co", status="active")
    other_company = Company(name="Other Co", status="active")
    session.add_all([company, other_company])
    session.flush()
    dept = Department(company_id=company.id, name="Engineering")
    other_dept = Department(company_id=other_company.id, name="Sales")
    session.add_all([dept, other_dept])
    session.flush()
    admin = Employee(
        company_id=company.id,
        department_id=dept.id,
        employee_no="HUB-A1",
        status="active",
    )
    emp = Employee(
        company_id=company.id,
        department_id=dept.id,
        employee_no="HUB-E1",
        status="active",
    )
    other_emp = Employee(
        company_id=other_company.id,
        department_id=other_dept.id,
        employee_no="OTH-E1",
        status="active",
    )
    session.add_all([admin, emp, other_emp])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=admin.id, role_id=sysadmin_role.id),
            EmployeeRole(employee_id=emp.id, role_id=emp_role.id),
            EmployeeRole(employee_id=other_emp.id, role_id=emp_role.id),
        ]
    )
    session.commit()
    return company, other_company, admin, emp, other_emp


def _build_hub_test_app(engine: Engine) -> FastAPI:
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    mcp_server = MCPServer(name="hub-test", version="0.1.0")

    @mcp_server.tool(name="hub.ping")
    def _ping() -> dict[str, str]:
        return {"status": "ok"}

    @mcp_server.tool(name="hub.whoami")
    def _mcp_whoami(ctx: Context) -> dict[str, int | None]:
        with factory() as sess:
            actor = get_hub_actor_from_mcp_context(
                ctx, sess, required_scopes=("hub.read",)
            )
            return {
                "employee_id": actor.employee_id,
                "company_id": actor.company_id,
                "token_id": actor.auth_source.token_id,
            }

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(lifespan=lifespan)
    register_exception_handlers(app)

    def _override_session():
        with factory() as sess:
            yield sess

    app.dependency_overrides[get_session] = _override_session

    @app.get("/api/v1/whoami")
    def whoami(actor: HubActor = Depends(require_hub_actor(required_scopes=("hub.read",)))):
        return {
            "employee_id": actor.employee_id,
            "company_id": actor.company_id,
            "token_id": actor.auth_source.token_id,
            "scopes": sorted(actor.scopes),
        }

    app.add_middleware(
        HubAuthMiddleware,
        session_factory=factory,
        required_scopes=("hub.read",),
        exempt_paths=frozenset({"/health"}),
    )

    mcp_app = mcp_server.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
    )
    app.mount("/mcp", mcp_app)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


def _mcp_init_payload() -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "hub-auth-test", "version": "1.0"},
        },
    }


def _assert_no_token_leak(session: Session, plaintext: str, body_text: str) -> None:
    digest = hash_token(plaintext)
    assert plaintext not in body_text
    assert digest not in body_text
    events = list(session.scalars(select(AuditEvent)))
    for event in events:
        rendered = f"{event.request_id!r} {event.resource_id!r} {event.details!r}"
        assert plaintext not in rendered
        assert digest not in rendered


def test_unified_rest_and_mcp_hub_token_auth_and_no_leak(
    engine: Engine, session: Session
) -> None:
    company, _other_co, admin, emp, _other_emp = _seed_org(session)
    issued = issue_token(
        session,
        principal=Principal(employee_id=admin.id, company_id=company.id),
        employee_id=emp.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()

    app = _build_hub_test_app(engine)
    with TestClient(app, base_url="http://localhost:8000") as client:
        # Exempt health endpoint works without auth.
        assert client.get("/health").status_code == 200

        # REST authenticates cleanly; external X-Request-Id must NOT enter audits.
        external_req_id_marker = "synth-secret-req-id-marker"
        resp = client.get(
            "/api/v1/whoami",
            headers={
                "Authorization": f"Bearer {issued.plaintext_token}",
                "X-Request-Id": external_req_id_marker,
            },
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "employee_id": emp.id,
            "company_id": company.id,
            "token_id": issued.token_id,
            "scopes": ["hub.read", "hub.write"],
        }
        _assert_no_token_leak(session, issued.plaintext_token, resp.text)

        # Unauthenticated request carrying synthetic X-Request-Id marker.
        bad_req_id_resp = client.get(
            "/api/v1/whoami",
            headers={"X-Request-Id": external_req_id_marker},
        )
        assert bad_req_id_resp.status_code == 401

        # MCP authenticates via the exact same middleware & opaque token.
        mcp_resp = client.post(
            "/mcp/",
            headers={
                "Authorization": f"Bearer {issued.plaintext_token}",
                "Accept": "application/json, text/event-stream",
            },
            json=_mcp_init_payload(),
        )
        assert mcp_resp.status_code == 200
        _assert_no_token_leak(session, issued.plaintext_token, mcp_resp.text)

        # MCP tool call re-verifies token via get_hub_actor_from_mcp_context.
        mcp_tool_resp = client.post(
            "/mcp/",
            headers={
                "Authorization": f"Bearer {issued.plaintext_token}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "hub.whoami", "arguments": {}},
            },
        )
        assert mcp_tool_resp.status_code == 200
        data_lines = [
            line.removeprefix("data:").strip()
            for line in mcp_tool_resp.text.splitlines()
            if line.startswith("data:")
        ]
        assert len(data_lines) == 1
        tool_payload = json.loads(data_lines[0])
        assert tool_payload["result"]["isError"] is False
        assert tool_payload["result"]["structuredContent"] == {
            "employee_id": emp.id,
            "company_id": company.id,
            "token_id": issued.token_id,
        }
        _assert_no_token_leak(session, issued.plaintext_token, mcp_tool_resp.text)

        # Internal shared token is rejected on Hub surfaces (no token-shape fallback).
        bad_internal = client.get(
            "/api/v1/whoami",
            headers={"Authorization": "Bearer shared-internal-b1-token"},
        )
        assert bad_internal.status_code == 401
        assert bad_internal.json() == {
            "error": {"code": "unauthorized", "message": "authentication required"}
        }

        # Forged identity headers are rejected even with a valid Hub token.
        for header_name in (
            "X-Employee-Id",
            "X-Company-Id",
            "X-Principal-Id",
            "X-Roles",
            "X-Forwarded-User",
        ):
            forged_rest = client.get(
                "/api/v1/whoami",
                headers={
                    "Authorization": f"Bearer {issued.plaintext_token}",
                    header_name: "spoofed-value-marker",
                },
            )
            assert forged_rest.status_code == 401
            assert forged_rest.json() == bad_internal.json()
            assert "spoofed-value-marker" not in forged_rest.text

            forged_mcp = client.post(
                "/mcp/",
                headers={
                    "Authorization": f"Bearer {issued.plaintext_token}",
                    "Accept": "application/json, text/event-stream",
                    header_name: "spoofed-value-marker",
                },
                json=_mcp_init_payload(),
            )
            assert forged_mcp.status_code == 401
            assert forged_mcp.json() == bad_internal.json()

    # Duplicate Authorization headers are rejected uniformly with 401.
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            headers=[
                (b"authorization", f"Bearer {issued.plaintext_token}".encode()),
                (b"authorization", b"Bearer second-token"),
            ],
        )

    audits = list(
        session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == HUB_AUTH_AUDIT_ACTION_REJECTED
            )
        )
    )
    forged_audits = [
        a for a in audits if a.details.get("reason") == "forged_identity_header"
    ]
    assert len(forged_audits) == 1
    assert any(
        a.details.get("reason") == "duplicate_authorization_header" for a in audits
    )
    for audit in audits:
        assert "spoofed-value-marker" not in repr(audit.details)
        assert audit.request_id is not None and audit.request_id.startswith("hubreq_")
    all_events = list(session.scalars(select(AuditEvent)))
    for event in all_events:
        rendered = f"{event.request_id!r} {event.resource_id!r} {event.details!r}"
        assert "synth-secret-req-id-marker" not in rendered
    _assert_no_token_leak(session, issued.plaintext_token, "")


def test_hub_token_rejects_scope_audience_expiry_revoke_rotate_and_inactive(
    session: Session, monkeypatch
) -> None:
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", "b1-internal-secret-token")
    company, other_company, admin, emp, _other_emp = _seed_org(session)
    now = _utcnow()
    issued = issue_token(
        session,
        principal=Principal(employee_id=admin.id, company_id=company.id),
        employee_id=emp.id,
        scopes=("hub.read",),
        ttl=300,
        now=now,
    )
    session.commit()

    # Scope violation -> 403.
    with pytest.raises(ForbiddenError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            required_scopes=("hub.admin",),
            now=now,
        )

    # Company mismatch -> 403.
    with pytest.raises(ForbiddenError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            expected_company_id=other_company.id,
            now=now,
        )

    # Wrong audience -> uniform 401.
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            expected_audience="other",
            now=now,
        )

    # Expired -> uniform 401.
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            now=now + timedelta(seconds=301),
        )

    # Shared B1 internal token -> uniform 401.
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization="Bearer b1-internal-secret-token",
            now=now,
        )

    # Inactive employee -> 401.
    emp.status = "inactive"
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            now=now,
        )
    emp.status = "active"

    # Inactive company -> 401.
    company.status = "suspended"
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            now=now,
        )
    company.status = "active"
    session.commit()

    # Rotated old token -> 401; new token succeeds.
    rotated = rotate_token(
        session,
        presented_token=issued.plaintext_token,
        audience="hub",
        now=now + timedelta(seconds=10),
    )
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {issued.plaintext_token}",
            now=now + timedelta(seconds=15),
        )
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {rotated.plaintext_token}",
        now=now + timedelta(seconds=15),
    )
    assert actor.auth_source.token_id == rotated.token_id

    # Revoked token -> 401.
    revoke_token(
        session,
        principal=Principal(employee_id=admin.id, company_id=company.id),
        token_id=rotated.token_id,
        reason="manual_revoke",
        now=now + timedelta(seconds=20),
    )
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_token(
            session,
            authorization=f"Bearer {rotated.plaintext_token}",
            now=now + timedelta(seconds=25),
        )


def test_authenticate_hub_channel_binding_rules(session: Session) -> None:
    company, other_company, _admin, emp, _other_emp = _seed_org(session)
    binding = EmployeeChannelBinding(
        employee_id=emp.id,
        channel_type="wechat",
        external_user_id="wx_alice_001",
        status="active",
        verified_at=_utcnow(),
    )
    session.add(binding)
    session.commit()

    actor = authenticate_hub_channel(
        session,
        channel_type="wechat",
        external_user_id="wx_alice_001",
        expected_company_id=company.id,
        scopes=("hub.read",),
        required_scopes=("hub.read",),
    )
    assert actor.employee_id == emp.id
    assert actor.company_id == company.id
    assert actor.auth_source.source_kind == "channel_binding"
    assert actor.auth_source.channel_binding_id == binding.id

    # Wrong company -> 401.
    with pytest.raises(AuthError):
        authenticate_hub_channel(
            session,
            channel_type="wechat",
            external_user_id="wx_alice_001",
            expected_company_id=other_company.id,
        )

    # Unbound external user -> 401.
    with pytest.raises(AuthError):
        authenticate_hub_channel(
            session,
            channel_type="wechat",
            external_user_id="wx_missing",
            expected_company_id=company.id,
        )

    # Unverified binding -> 401.
    binding.verified_at = None
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_channel(
            session,
            channel_type="wechat",
            external_user_id="wx_alice_001",
            expected_company_id=company.id,
        )

    # Revoked/unbound binding -> 401.
    binding.verified_at = _utcnow()
    binding.status = "revoked"
    session.commit()
    with pytest.raises(AuthError):
        authenticate_hub_channel(
            session,
            channel_type="wechat",
            external_user_id="wx_alice_001",
            expected_company_id=company.id,
        )
