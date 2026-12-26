"""Integration tests for independent Hub MCP entry & B1/B2 isolation (Issue #166).

Verifies ADR-012, TH-37 and TH-38:
* zero-Nextcloud & zero-internal-token Hub startup;
* exact ``/mcp`` and ``/mcp/`` direct handling (no 3xx redirect);
* discovery-only tool surface intersected with company, PUBLISHED status, RBAC
  permissions and Hub token scopes;
* strict B1/B2/Hub credential non-interchangeability and surface isolation.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.app import create_app
from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.api.mcp import nextcloud_gateway
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Department, Employee
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from datetime import UTC, datetime, timedelta
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeRole, Role
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)

HUB_BASE = "http://127.0.0.1:8100"
B1_BASE = "http://127.0.0.1:8000"
B2_BASE = "http://127.0.0.1:8200"

INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest-hub", "version": "1.0.0"},
    },
}
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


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


def _seed_hub_world(session: Session):
    co_a = Company(name="Hub Iso Co A", status="active")
    co_b = Company(name="Hub Iso Co B", status="active")
    session.add_all([co_a, co_b])
    session.flush()
    dept_a = Department(company_id=co_a.id, name="Ops")
    dept_b = Department(company_id=co_b.id, name="Ops")
    session.add_all([dept_a, dept_b])
    session.flush()
    admin_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="HA-ADM", status="active"
    )
    emp_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="HA-EMP", status="active"
    )
    admin_b = Employee(
        company_id=co_b.id, department_id=dept_b.id, employee_no="HB-ADM", status="active"
    )
    session.add_all([admin_a, emp_a, admin_b])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=admin_a.id, role_id=sysadmin_role.id),
            EmployeeRole(employee_id=emp_a.id, role_id=emp_role.id),
            EmployeeRole(employee_id=admin_b.id, role_id=sysadmin_role.id),
        ]
    )
    session.flush()

    resolver = FakeResolver()

    # Service A1: published to Co A with 3 capabilities:
    # 1) read-only expense_claim/read/own (visible to employee + hub.read)
    # 2) write POST side_effects=["write"] (visible ONLY with hub.write)
    # 3) admin-only permission (hidden from plain employee)
    svc_a = register_service(
        session,
        service_declaration(service_key=f"hub_alpha_{uuid.uuid4().hex[:6]}"),
        actor_id=admin_a.id,
    )
    svc_a = verify_service(session, svc_a.id, actor_id=admin_a.id, resolver=resolver)
    svc_a = publish_service(
        session,
        svc_a.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc_a.contract_hash,
    )

    def _pub_cap(contract_id: str, decl_overrides: dict) -> None:
        cap = register_capability(
            session,
            service_id=svc_a.id,
            tool_contract_id=contract_id,
            tool_contract_version="1.0.0",
            declaration=capability_declaration(**decl_overrides),
            actor_id=admin_a.id,
        )
        cap = verify_capability(session, cap.id, actor_id=admin_a.id, resolver=resolver)
        publish_capability(
            session,
            cap.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=cap.tool_contract_hash,
        )

    _pub_cap(
        "alpha.read_own",
        {
            "request_template": {"method": "GET", "path": "/items/{claim_id}"},
            "risk": {"level": "low", "side_effects": ["read_only"]},
            "required_permissions": ["expense_claim/read/own"],
        },
    )
    _pub_cap(
        "alpha.write_item",
        {
            "request_template": {"method": "POST", "path": "/items/{claim_id}"},
            "risk": {"level": "medium", "side_effects": ["write"]},
            "required_permissions": ["expense_claim/create/own"],
        },
    )
    _pub_cap(
        "alpha.admin_only",
        {
            "request_template": {"method": "GET", "path": "/admin/{claim_id}"},
            "risk": {"level": "low", "side_effects": ["read_only"]},
            "required_permissions": ["identity/manage/company"],
        },
    )

    # Draft (unpublished) capability must never appear.
    register_capability(
        session,
        service_id=svc_a.id,
        tool_contract_id="alpha.draft_hidden",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(required_permissions=[]),
        actor_id=admin_a.id,
    )

    # Service B: published only to Co B (must be invisible to Co A).
    svc_b = register_service(
        session,
        service_declaration(service_key=f"hub_beta_{uuid.uuid4().hex[:6]}"),
        actor_id=admin_b.id,
    )
    svc_b = verify_service(session, svc_b.id, actor_id=admin_b.id, resolver=resolver)
    svc_b = publish_service(
        session,
        svc_b.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=svc_b.contract_hash,
    )
    cap_b = register_capability(
        session,
        service_id=svc_b.id,
        tool_contract_id="beta.secret_read",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(required_permissions=[]),
        actor_id=admin_b.id,
    )
    cap_b = verify_capability(session, cap_b.id, actor_id=admin_b.id, resolver=resolver)
    publish_capability(
        session,
        cap_b.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=cap_b.tool_contract_hash,
    )

    session.commit()
    return co_a, co_b, admin_a, emp_a, svc_a, svc_b


def test_b2_opt_in_factory_fails_closed_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(nextcloud_gateway.ENABLE_NEXTCLOUD_B2_ENV, raising=False)
    assert nextcloud_gateway.is_b2_enabled() is False
    with pytest.raises(RuntimeError, match="AJAIMGR_ENABLE_NEXTCLOUD_B2"):
        nextcloud_gateway.b2_asgi_app()


def test_hub_entry_zero_nextcloud_isolation_no_redirect_and_th37_th38(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unset all Nextcloud and internal B1 token env vars: Hub must start cleanly.
    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("AJAIMGR_INTERNAL_TOKEN", raising=False)
    monkeypatch.delenv("AJAIMGR_NEXTCLOUD_UPSTREAM_URL", raising=False)
    monkeypatch.delenv(nextcloud_gateway.ENABLE_NEXTCLOUD_B2_ENV, raising=False)

    co_a, _co_b, admin_a, emp_a, svc_a, svc_b = _seed_hub_world(session)
    ro_token = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    rw_token = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()

    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
    )

    with TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False) as client:
        # Minimal health probe (both slash forms, zero redirect, no DB details).
        for health_path in ("/health", "/health/"):
            res = client.get(health_path)
            assert res.status_code == 200
            assert res.json() == {"status": "ok"}

        # Isolated Hub never serves B1/B2/admin/health-db routes.
        for forbidden_path in ("/health/db", "/apps/mcp/", "/admin/", "/governance/tasks", "/claims"):
            assert client.get(forbidden_path).status_code == 404, forbidden_path

        # TH-38: cross-surface Host, bad Origin, untrusted proxy headers, bad path.
        assert client.post("/mcp", headers={"Host": "127.0.0.1:8000"}).status_code == 421
        assert client.post("/mcp", headers={"Host": "127.0.0.1:8200"}).status_code == 421
        assert client.post("/mcp", headers={"Origin": "http://127.0.0.1:8000"}).status_code == 403
        assert (
            client.post("/mcp", headers={"X-Forwarded-For": "203.0.113.5"}).status_code
            == 403
        )
        assert client.post("/mcp//").status_code == 400

        # TH-37: missing token, B1 internal token, Nextcloud Basic all rejected with 401.
        monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", "b1-shared-secret-token")
        assert client.post("/mcp", json=INIT_BODY, headers=JSON_HEADERS).status_code == 401
        assert (
            client.post(
                "/mcp",
                json=INIT_BODY,
                headers={**JSON_HEADERS, "Authorization": "Bearer b1-shared-secret-token"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/mcp/",
                json=INIT_BODY,
                headers={**JSON_HEADERS, "Authorization": "Basic dXNlcjpwYXNz"},
            ).status_code
            == 401
        )

        # Both /mcp AND /mcp/ handle POST directly with zero 3xx redirect.
        for mcp_path in ("/mcp", "/mcp/"):
            init_res = client.post(
                mcp_path,
                json=INIT_BODY,
                headers={**JSON_HEADERS, "Authorization": f"Bearer {ro_token.plaintext_token}"},
            )
            assert init_res.status_code == 200, (mcp_path, init_res.text)
            assert "location" not in init_res.headers

        # tools/list exposes ONLY the registered Hub MCP tools (zero confirm/approve/nextcloud).
        from app.api.hub_mcp import HUB_DISCOVERY_TOOLS, HUB_MCP_TOOLS

        tools_res = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={**JSON_HEADERS, "Authorization": f"Bearer {ro_token.plaintext_token}"},
        )
        assert tools_res.status_code == 200
        tool_names = {t["name"] for t in tools_res.json()["result"]["tools"]}
        assert HUB_DISCOVERY_TOOLS.issubset(tool_names)
        assert tool_names == HUB_MCP_TOOLS
        assert not any(
            kw in name for name in tool_names for kw in ("confirm", "approve", "nextcloud")
        )

        # hub.services.list returns ONLY Co A service (never Co B).
        svc_res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hub.services.list", "arguments": {}},
            },
            headers={**JSON_HEADERS, "Authorization": f"Bearer {ro_token.plaintext_token}"},
        )
        assert svc_res.status_code == 200
        svc_data = json.loads(svc_res.json()["result"]["content"][0]["text"])
        assert [s["service_key"] for s in svc_data["services"]] == [svc_a.service_key]
        assert svc_b.service_key not in json.dumps(svc_data)
        assert svc_data["services"][0]["visible_capability_count"] == 1

        # hub.capabilities.search with ro_token sees ONLY alpha.read_own.
        ro_caps_res = client.post(
            "/mcp/",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "hub.capabilities.search", "arguments": {}},
            },
            headers={**JSON_HEADERS, "Authorization": f"Bearer {ro_token.plaintext_token}"},
        )
        ro_caps = json.loads(ro_caps_res.json()["result"]["content"][0]["text"])
        assert [c["tool_contract_id"] for c in ro_caps["capabilities"]] == ["alpha.read_own"]

        # hub.capabilities.search with rw_token sees read_own + write_item,
        # still hiding admin_only, draft_hidden, and Co B capabilities.
        rw_caps_res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "hub.capabilities.search", "arguments": {}},
            },
            headers={**JSON_HEADERS, "Authorization": f"Bearer {rw_token.plaintext_token}"},
        )
        rw_caps = json.loads(rw_caps_res.json()["result"]["content"][0]["text"])
        assert [c["tool_contract_id"] for c in rw_caps["capabilities"]] == [
            "alpha.read_own",
            "alpha.write_item",
        ]

    # Default B1 app does NOT serve B2 /apps/mcp/, rejects Hub tokens, and
    # preserves /admin/governance/oauth/callback.
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", "b1-shared-secret-token")
    b1_app = create_app()
    with TestClient(b1_app, base_url=B1_BASE, follow_redirects=False) as b1_client:
        assert b1_client.post("/apps/mcp/", json=INIT_BODY, headers=JSON_HEADERS).status_code == 404
        hub_on_b1 = b1_client.post(
            "/mcp/",
            json=INIT_BODY,
            headers={**JSON_HEADERS, "Authorization": f"Bearer {rw_token.plaintext_token}"},
        )
        assert hub_on_b1.status_code == 401
        # Legacy OAuth callback route remains mounted (never redirected to Hub).
        cb_res = b1_client.get("/admin/governance/oauth/callback")
        assert cb_res.status_code not in {301, 302, 303, 307, 308, 404}

    # No plaintext Hub token may ever appear in audit_events.
    all_audits = " ".join(
        json.dumps(ev.details or {}) for ev in session.scalars(select(AuditEvent))
    )
    assert ro_token.plaintext_token not in all_audits
    assert rw_token.plaintext_token not in all_audits


@pytest.mark.anyio
async def test_hub_token_rejected_on_isolated_b2_app(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    co_a, _co_b, admin_a, emp_a, _svc_a, _svc_b = _seed_hub_world(session)
    admin_principal = Principal(employee_id=admin_a.id, company_id=co_a.id)
    active_tok = issue_token(
        session,
        principal=admin_principal,
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    revoked_tok = issue_token(
        session,
        principal=admin_principal,
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    revoke_token(
        session,
        principal=admin_principal,
        token_id=revoked_tok.token_id,
        reason="security_test",
    )
    past = datetime.now(UTC) - timedelta(hours=2)
    expired_tok = issue_token(
        session,
        principal=admin_principal,
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=60,
        now=past,
    )
    session.commit()

    monkeypatch.setenv(
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
        "https://nextcloud.example/apps/mcp/.well-known/oauth-protected-resource",
    )

    class _CountingRejectingAdapter:
        def __init__(self) -> None:
            self.verify_calls = 0

        async def verify_identity(self, *_a, **_kw):
            self.verify_calls += 1
            from app.integrations.nextcloud import NextcloudUpstreamError

            raise NextcloudUpstreamError("upstream_unauthorized", status=401)

        async def aclose(self) -> None:
            return None

    adapter = _CountingRejectingAdapter()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    b2_app = nextcloud_gateway.create_b2_app(adapter=adapter, session_factory=factory)
    async with b2_app.router.lifespan_context(b2_app):
        # Active, revoked AND expired Hub Opaque Tokens must ALL be refused
        # locally by stored digest with zero calls to the upstream adapter.
        for idx, tok in enumerate((active_tok, revoked_tok, expired_tok), start=1):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=b2_app, client=(f"203.0.113.{20 + idx}", 1234)),
                base_url=B2_BASE,
            ) as client:
                res = await client.post(
                    "/apps/mcp/",
                    json=INIT_BODY,
                    headers={
                        **JSON_HEADERS,
                        "Authorization": f"Bearer {tok.plaintext_token}",
                    },
                )
                assert res.status_code == 401
        assert adapter.verify_calls == 0

        # Non-Hub resource credential must still reach upstream verification.
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=b2_app, client=("203.0.113.30", 1234)),
            base_url=B2_BASE,
        ) as client:
            normal_res = await client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": "Bearer non-hub-nextcloud-credential",
                },
            )
            assert normal_res.status_code == 401
        assert adapter.verify_calls == 1

    # No Hub token plaintext may ever leak into audits.
    all_audits = " ".join(
        json.dumps(ev.details or {}) for ev in session.scalars(select(AuditEvent))
    )
    for tok in (active_tok, revoked_tok, expired_tok):
        assert tok.plaintext_token not in all_audits


@pytest.mark.anyio
async def test_b2_auth_backoff_isolates_clients_behind_same_trusted_proxy(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    co_a, _co_b, admin_a, emp_a, _svc_a, _svc_b = _seed_hub_world(session)
    hub_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()

    trusted_proxy_ip = "198.51.100.10"
    client_a_ip = "203.0.113.10"
    client_b_ip = "203.0.113.20"
    monkeypatch.setenv(
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
        "https://nextcloud.example/apps/mcp/.well-known/oauth-protected-resource",
    )
    monkeypatch.setenv("AJAIMGR_B2_TRUSTED_PROXIES", f"{trusted_proxy_ip}/32")

    calls: list[tuple[str | None, str | None]] = []

    class _RecordingRejectingAdapter:
        async def verify_identity(self, *_a, **kw):
            calls.append((kw.get("client_addr"), kw.get("forwarded_for")))
            from app.integrations.nextcloud import NextcloudUpstreamError

            raise NextcloudUpstreamError("upstream_unauthorized", status=401)

        async def aclose(self) -> None:
            return None

    now = [100.0]
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    b2_app = nextcloud_gateway.create_b2_app(
        adapter=_RecordingRejectingAdapter(),
        clock=lambda: now[0],
        session_factory=factory,
    )
    async with b2_app.router.lifespan_context(b2_app):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=b2_app, client=(trusted_proxy_ip, 54321)),
            base_url=B2_BASE,
        ) as client:
            # Client A sends a Hub token -> rejected locally (401), adapter untouched.
            res_a1 = await client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": f"Bearer {hub_tok.plaintext_token}",
                    "X-Forwarded-For": f"192.0.2.1, {client_a_ip}",
                },
            )
            assert res_a1.status_code == 401
            assert len(calls) == 0

            # Client B behind the same trusted proxy immediately reaches the adapter
            # and receives direct peer + right-to-left peeled forwarded_for.
            res_b = await client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": "Bearer non-hub-nextcloud-credential",
                    "X-Forwarded-For": client_b_ip,
                },
            )
            assert res_b.status_code == 401
            assert calls == [(trusted_proxy_ip, client_b_ip)]

            # Client A itself is still in backoff (429), adapter untouched.
            res_a2 = await client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": "Bearer other-credential",
                    "X-Forwarded-For": client_a_ip,
                },
            )
            assert res_a2.status_code == 429
            assert len(calls) == 1

            # After advancing past backoff (default 1s), Client A reaches the adapter.
            now[0] += 5.0
            res_a3 = await client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": "Bearer other-credential",
                    "X-Forwarded-For": f"192.0.2.9, {client_a_ip}",
                },
            )
            assert res_a3.status_code == 401
            assert calls == [
                (trusted_proxy_ip, client_b_ip),
                (trusted_proxy_ip, client_a_ip),
            ]


@pytest.mark.anyio
async def test_b1_factory_enforces_entry_security_and_trusted_proxy_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    b1_host = "b1.example.internal"
    trusted_proxy_ip = "198.51.100.10"
    untrusted_peer_ip = "203.0.113.99"
    b1_token = "b1-entry-security-test-token"
    monkeypatch.setenv("AJAIMGR_B1_ALLOWED_HOSTS", b1_host)
    monkeypatch.setenv("AJAIMGR_B1_ALLOWED_ORIGINS", f"https://{b1_host}")
    monkeypatch.setenv("AJAIMGR_B1_TRUSTED_PROXIES", f"{trusted_proxy_ip}/32")
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", b1_token)

    b1_app = create_app()
    b1_base = f"http://{b1_host}"
    async with b1_app.router.lifespan_context(b1_app):
        # Untrusted peer: cross-surface Host, bad Origin, confusing paths,
        # spoofed proxy headers, AND direct /mcp/ without proxy headers.
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=b1_app, client=(untrusted_peer_ip, 5000)),
            base_url=b1_base,
            follow_redirects=False,
        ) as untrusted:
            assert (
                await untrusted.get("/health", headers={"Host": "127.0.0.1:8100"})
            ).status_code == 421
            assert (
                await untrusted.post("/mcp/", headers={"Host": "hub.example.internal"})
            ).status_code == 421
            assert (
                await untrusted.get("/health", headers={"Origin": "https://hub.example.internal"})
            ).status_code == 403
            assert (await untrusted.get("/health//")).status_code == 400
            assert (await untrusted.post("/mcp//")).status_code == 400
            assert (
                await untrusted.get("/health", headers={"X-Forwarded-For": "203.0.113.5"})
            ).status_code == 403
            direct_mcp = await untrusted.post(
                "/mcp/",
                json=INIT_BODY,
                headers={
                    **JSON_HEADERS,
                    "Authorization": f"Bearer {b1_token}",
                    "X-Employee-Id": "1",
                },
            )
            assert direct_mcp.status_code == 403
            assert direct_mcp.json()["error"]["code"] == "untrusted_proxy_context"

        # Trusted proxy peer: /mcp/ exposes all 8 governance.* tools and
        # legacy /admin/governance/oauth/callback stays mounted without 3xx.
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=b1_app, client=(trusted_proxy_ip, 5001)),
            base_url=b1_base,
            follow_redirects=False,
        ) as trusted:
            proxy_headers = {
                **JSON_HEADERS,
                "Authorization": f"Bearer {b1_token}",
                "X-Forwarded-For": "203.0.113.5",
                "X-Forwarded-Host": b1_host,
            }
            init_res = await trusted.post("/mcp/", json=INIT_BODY, headers=proxy_headers)
            assert init_res.status_code == 200, init_res.text
            tools_res = await trusted.post(
                "/mcp/",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers=proxy_headers,
            )
            assert tools_res.status_code == 200, tools_res.text
            if "text/event-stream" in tools_res.headers.get("content-type", ""):
                data_lines = [
                    line[len("data:") :].strip()
                    for line in tools_res.text.splitlines()
                    if line.startswith("data:") and line[len("data:") :].strip()
                ]
                assert data_lines, tools_res.text
                tools_payload = json.loads(data_lines[-1])
            else:
                tools_payload = tools_res.json()
            tool_names = {t["name"] for t in tools_payload["result"]["tools"]}
            assert len(tool_names) == 8
            assert all(name.startswith("governance.") for name in tool_names)

            cb_res = await trusted.get(
                "/admin/governance/oauth/callback",
                headers={
                    "X-Forwarded-For": "203.0.113.5",
                    "X-Forwarded-Host": b1_host,
                },
            )
            assert cb_res.status_code not in {301, 302, 303, 307, 308, 404}
