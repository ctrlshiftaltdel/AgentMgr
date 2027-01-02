"""Stage 3C PG17 tests: Hub synchronous direct read, revoke API & maintenance (#245)."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.api import hub_app, hub_requests
from app.api.entry_security import load_entry_security_config
from app.api.hub_mcp import HUB_MCP_TOOLS
from app.api.mcp import nextcloud_gateway as b2
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.nextcloud_text_release_gate import (
    ENV_DIRECT_READ_ENABLED,
    ENV_TEXT_RELEASE_COMPANY_ID,
    ENV_TEXT_RELEASE_EMPLOYEE_ID,
    ENV_TEXT_RELEASE_ENABLED,
    ENV_TEXT_RELEASE_SANDBOX_URL,
    ENV_TEXT_RELEASE_TEST_UID,
    ENV_TEXT_RELEASE_TOKEN_ID,
    TextReleaseGate,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2 import aweb, factory
from app.integrations.nextcloud_b2 import oauth_connection as oc
from app.integrations.nextcloud_b2 import read_relay as rr
from app.integrations.nextcloud_b2.text_delivery import canonical_delivery_json
from app.plans import read_handoffs
from app.plans import service as plan_service
from app.plans import upstream_connections as uc
from app.plans.errors import ReadHandoffPersistenceError
from app.plans.models import (
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    UpstreamOAuthConnectHandoff,
    UpstreamOAuthConnection,
)
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.security.approval.config import TrustedPageSettings
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task, TaskLease
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _schema,  # noqa: F401 - fixture
    session,  # noqa: F401 - fixture
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import make_org
from app.tests.integrations.nextcloud.fake_upstream import (
    DEFAULT_TOOLS,
    SYNTHETIC_UID,
    FakeUpstream,
    _tool,
)
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp.test_nextcloud_hub_delivery_e2e import _mcp_call
from app.tests.mcp.test_nextcloud_hub_relay_flow import CLOUD, ORIGIN

INTERNAL_URL = "http://127.0.0.1:18092/internal/nextcloud/direct-read"
INTERNAL_SECRET = "z" * 40
CLIENT_ID = "synthetic-client-3c"
TEST_KEK_BYTES = bytes(range(10, 42))
TEST_KEK_B64 = base64.b64encode(TEST_KEK_BYTES).decode("ascii")
BODY_CANARY = "SYNTHETIC_WEEKLY_DECISION_3C"
TXT_BODY = f"决定：{BODY_CANARY}\n负责人：测试员\n截止日期：2027-01-10\n"
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


class _DirectReadUpstream(FakeUpstream):
    def _tools_call(
        self, request: dict[str, Any], response_headers: list[tuple[str, str]]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        params = request.get("params") or {}
        name = params.get("name")
        if name == "files_list":
            rows = [
                {
                    "name": "项目周报.txt",
                    "path": "/项目资料/项目周报.txt",
                    "isDir": False,
                    "contentType": "text/plain",
                    "size": len(TXT_BODY.encode("utf-8")),
                    "mtime": "2027-01-02T10:00:00Z",
                },
                {
                    "name": "项目周报.txt",
                    "path": "/归档/项目周报.txt",
                    "isDir": False,
                    "contentType": "text/plain",
                    "size": 12,
                    "mtime": "2027-01-01T10:00:00Z",
                },
            ]
            result = {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(rows)}],
            }
            return self._result_response(request.get("id"), result, response_headers)
        if name == "files_read":
            meta = {
                "path": "/项目资料/项目周报.txt",
                "size": len(TXT_BODY.encode("utf-8")),
                "mime": "text/plain; charset=utf-8",
            }
            result = {
                "isError": False,
                "content": [
                    {"type": "text", "text": TXT_BODY},
                    {"type": "text", "text": json.dumps(meta)},
                ],
            }
            return self._result_response(request.get("id"), result, response_headers)
        return super()._tools_call(request, response_headers)


def _token_ok_body(access: str, refresh: str) -> bytes:
    return json.dumps(
        {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "mcp",
        }
    ).encode("utf-8")


@contextmanager
def _stage3c_world(
    engine: Engine,
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    *,
    b2_transport_override: httpx2.AsyncBaseTransport | None = None,
) -> Iterator[dict[str, Any]]:
    from app.governance.nextcloud_policy import publish_initial_policy
    from app.governance.principal import resolve_employee_principal

    org = make_org(session)
    company_id = org.company.id
    admin_id = org.admin.id
    emp_id = org.employee.id
    now = datetime.now(UTC)

    binding = EmployeeChannelBinding(
        employee_id=emp_id,
        channel_type="nextcloud",
        external_user_id=SYNTHETIC_UID,
        status="active",
        verified_at=now - timedelta(minutes=5),
    )
    session.add(binding)
    session.flush()

    ro_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=emp_id,
        scopes=("hub.read",),
        ttl=3600,
    )
    rw_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=emp_id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    wo_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=emp_id,
        scopes=("hub.write",),
        ttl=3600,
    )

    resolver = FakeResolver()
    svc = register_service(
        session,
        service_declaration(
            service_key="nextcloud",
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
        ),
        actor_id=admin_id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, resolver=resolver)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=svc.contract_hash,
    )

    from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool

    for upstream_name, props in (
        ("files_list", {"path": {"type": "string"}}),
        ("files_read", {"path": {"type": "string"}}),
    ):
        spec = per_tool_spec_for_tool(upstream_name)
        assert spec is not None
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=spec.contract_id,
            tool_contract_version=spec.version,
            declaration=capability_declaration(
                input_schema={
                    "type": "object",
                    "properties": props,
                    "required": ["path"],
                    "additionalProperties": False,
                },
                request_template={"method": "POST", "path": "/files"},
                risk={"level": "low", "side_effects": ["read_only"]},
                confirmation_policy="none",
                required_permissions=[],
                hooks={
                    "idempotency": {"strategy": "key_fields", "fields": ["path"]},
                    "reconciliation": {"strategy": "record_lookup"},
                    "verification": {"strategy": "response_schema"},
                },
                tool_mapping={
                    "hub_tool_name": spec.hub_tool_name,
                    "upstream_tool_name": spec.upstream_tool_name,
                    "mapping_version": spec.mapping_version,
                },
            ),
            actor_id=admin_id,
        )
        cap = verify_capability(session, cap.id, actor_id=admin_id, resolver=resolver)
        publish_capability(
            session,
            cap.id,
            approver_employee_id=admin_id,
            company_ids=[company_id],
            expected_contract_hash=cap.tool_contract_hash,
        )

    publish_initial_policy(
        session,
        resolve_employee_principal(
            session, employee_id=admin_id, identity_assurance="verified_session"
        ),
    )
    session.commit()

    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_B2", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "true")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", f"{CLOUD}/rm")
    monkeypatch.setenv(ENV_TEXT_RELEASE_ENABLED, "true")
    monkeypatch.setenv(ENV_TEXT_RELEASE_SANDBOX_URL, CLOUD)
    monkeypatch.setenv(ENV_TEXT_RELEASE_COMPANY_ID, str(company_id))
    monkeypatch.setenv(ENV_TEXT_RELEASE_EMPLOYEE_ID, str(emp_id))
    monkeypatch.setenv(ENV_TEXT_RELEASE_TEST_UID, SYNTHETIC_UID)
    monkeypatch.setenv(ENV_TEXT_RELEASE_TOKEN_ID, str(ro_tok.token_id))
    monkeypatch.setenv(ENV_DIRECT_READ_ENABLED, "true")
    monkeypatch.setenv("AJAIMGR_UPSTREAM_TOKEN_KEK", TEST_KEK_B64)
    monkeypatch.setenv("AJAIMGR_INTERNAL_DIRECT_READ_SECRET", INTERNAL_SECRET)
    monkeypatch.setenv("AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL", INTERNAL_URL)
    monkeypatch.setenv("AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID", CLIENT_ID)

    sf = sessionmaker(bind=engine, expire_on_commit=False)
    access_token = "nc-access-3c-" + secrets.token_hex(8)
    upstream = _DirectReadUpstream(
        accepted_authorization=f"Bearer {access_token}",
        tools=[*DEFAULT_TOOLS, _tool("files_read", read_only=True)],
    )
    adapter = make_adapter(upstream)
    gw = b2.NextcloudGateway(adapter=adapter)
    settings = TrustedPageSettings(
        authorize_url=f"{CLOUD}/apps/mcp/oauth/authorize",
        token_url=f"{CLOUD}/apps/mcp/oauth/token",
        client_id=CLIENT_ID,
        redirect_uri=f"{ORIGIN}{aweb.AWEB_CALLBACK_PATH}",
        session_secret="s" * 40,
    )
    gate = TextReleaseGate(
        sandbox_url=CLOUD,
        company_id=company_id,
        employee_id=emp_id,
        test_uid=SYNTHETIC_UID,
        token_id=ro_tok.token_id,
    )
    tok_transport = httpx2.MockTransport(
        lambda _req: httpx2.Response(
            200, content=_token_ok_body(access_token, "nc-refresh-3c")
        )
    )
    conn_svc = oc.NextcloudConnectionService(
        gw,
        settings=settings,
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        token_transport=tok_transport,
        gate_loader=lambda: gate,
        max_days_loader=lambda: 90,
    )
    b2_app = factory.create_relay_app(
        settings=settings,
        adapter=adapter,
        security_config=load_entry_security_config(
            "b2", env={"AJAIMGR_B2_ALLOWED_HOSTS": "agentmgr.example,127.0.0.1:18092"}
        ),
        session_factory=sf,
        token_transport=tok_transport,
        connect_service=conn_svc,
        internal_direct_read_secret=INTERNAL_SECRET,
        direct_read_enabled_loader=lambda: True,
    )
    asgi_transport = b2_transport_override or httpx2.ASGITransport(
        app=b2_app, client=("127.0.0.1", 50000)
    )
    configure_nextcloud_relay(
        NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
    )
    hub_requests.configure_nextcloud_direct_read(
        hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL,
            secret=INTERNAL_SECRET,
            client_id=CLIENT_ID,
            transport=asgi_transport,
        )
    )
    hub = hub_app.create_hub_app(
        session_factory=sf,
        security_config=load_entry_security_config(
            "hub", env={"AJAIMGR_HUB_ALLOWED_HOSTS": "agentmgr.example"}
        ),
    )
    try:
        with TestClient(hub, base_url=ORIGIN) as hub_client:
            with TestClient(
                b2_app,
                base_url=ORIGIN,
                client=("127.0.0.1", 50000),
                follow_redirects=False,
            ) as browser:
                yield {
                    "sf": sf,
                    "hub": hub_client,
                    "browser": browser,
                    "b2_app": b2_app,
                    "conn_svc": conn_svc,
                    "gate": gate,
                    "ro_tok": ro_tok,
                    "rw_tok": rw_tok,
                    "wo_tok": wo_tok,
                    "company_id": company_id,
                    "employee_id": emp_id,
                    "admin_id": admin_id,
                    "binding_id": binding.id,
                    "binding_verified_at": binding.verified_at,
                    "access_token": access_token,
                    "upstream": upstream,
                }
    finally:
        hub_requests.configure_nextcloud_direct_read(None)
        configure_nextcloud_relay(None)


def _complete_connect_browser(browser: TestClient, connect_url: str) -> None:
    path = urlsplit(connect_url).path
    start = browser.get(path)
    assert start.status_code == 303, start.text
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cb = browser.get(
        f"{aweb.AWEB_CALLBACK_PATH}?code=authcode&state={state}",
        cookies={aweb.AWEB_FLOW_COOKIE_NAME: start.cookies[aweb.AWEB_FLOW_COOKIE_NAME]},
    )
    assert cb.status_code == 200, cb.text
    assert cb.headers[aweb.AWEB_RESULT_HEADER] == "connection_established"


def test_e2e_direct_read_connect_list_read_and_zero_body_history(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(engine, session, monkeypatch) as w:
        # 1. MCP instructions mention one-time connect & HUB_MCP_TOOLS stays 11 tools.
        init = w["hub"].post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-3c", "version": "1.0.0"},
                },
            },
            headers={**JSON_HEADERS, "Authorization": f"Bearer {w['ro_tok'].plaintext_token}"},
        )
        assert init.status_code == 200
        assert "connect_url" in init.json()["result"]["instructions"]
        listed = w["hub"].post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={**JSON_HEADERS, "Authorization": f"Bearer {w['ro_tok'].plaintext_token}"},
        )
        tool_names = {t["name"] for t in listed.json()["result"]["tools"]}
        assert tool_names == HUB_MCP_TOOLS and len(tool_names) == 11

        # 2. First files_list -> D1 connection_required with ncc_ connect_url.
        is_err, res1, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-list-1",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err, res1
        assert res1["status"] == "connection_required"
        assert res1["connection_required"] is True
        assert res1["handoff_failed"] is False
        assert res1["retry_mode"] == "same_key_or_new_key"
        assert "/aweb/nextcloud/connect/ncc_" in res1["connect_url"]
        cid1 = res1["connect_handoff_id"]

        # Replaying before connect reuses exact same ncc_ handoff.
        is_err, res1b, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-list-1",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err and res1b["connect_handoff_id"] == cid1

        # 3. Complete one-time browser OAuth connect.
        _complete_connect_browser(w["browser"], res1["connect_url"])

        # 4. Replay same key -> synchronous DELIVERED_ONCE with duplicate_names!
        is_err, res2, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-list-1",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err, res2
        assert res2["status"] == "completed"
        ad = res2["authorized_delivery"]
        assert ad["status"] == "DELIVERED_ONCE"
        assert ad["replayable"] is False
        assert ad["payload_kind"] == "files_list"
        assert "项目周报.txt" in ad["payload"]["duplicate_names"]

        # 5. Subsequent files_read -> zero browser hops, DELIVERED_ONCE UTF-8 text.
        is_err, res_read, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-read-1",
                "hub_tool_name": "nextcloud.files.read",
                "payload": {"path": "/项目资料/项目周报.txt"},
            },
        )
        assert not is_err, res_read
        assert res_read["authorized_delivery"]["status"] == "DELIVERED_ONCE"
        assert BODY_CANARY in res_read["authorized_delivery"]["payload"]["text"]

        # 6. History hub.requests.get returns RELEASE_COMMITTED with ZERO body & ZERO read.url.
        is_err, hist, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.get",
            {"request_id": res_read["request_id"]},
        )
        assert not is_err, hist
        assert "url" not in hist["read"]
        assert BODY_CANARY not in json.dumps(hist, ensure_ascii=False)
        assert hist["authorized_delivery"] == {
            "status": "RELEASE_COMMITTED",
            "payload_kind": "files_read",
            "content_bytes": res_read["authorized_delivery"]["content_bytes"],
            "replayable": False,
            "client_receipt_confirmed": False,
        }


def test_self_service_revoke_or_scope_and_idempotency(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(engine, session, monkeypatch) as w:
        # Establish connection via D1 + browser.
        is_err, res1, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-revoke-seed",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err and res1["status"] == "connection_required"
        _complete_connect_browser(w["browser"], res1["connect_url"])

        # Unknown service -> 404.
        r404 = w["hub"].post(
            "/api/v1/connections/unknown/revoke",
            headers={"Authorization": f"Bearer {w['ro_tok'].plaintext_token}"},
        )
        assert r404.status_code == 404

        # hub.read-only OR-scope succeeds and clears ciphertexts.
        r_ro = w["hub"].post(
            "/api/v1/connections/nextcloud/revoke",
            headers={"Authorization": f"Bearer {w['ro_tok'].plaintext_token}"},
        )
        assert r_ro.status_code == 200
        assert r_ro.headers.get("cache-control") == "no-store"
        assert r_ro.json() == {
            "service_key": "nextcloud",
            "status": "revoked",
            "revoked_count": 1,
        }
        with w["sf"]() as check:
            row = check.scalar(select(UpstreamOAuthConnection))
            assert row is not None and row.status == "REVOKED"
            assert row.revoked_reason == "user_revoked"
            assert row.access_token_enc is None and row.refresh_token_enc is None

        # hub.write-only OR-scope succeeds idempotently (revoked_count == 0).
        r_wo = w["hub"].post(
            "/api/v1/connections/nextcloud/revoke",
            headers={"Authorization": f"Bearer {w['wo_tok'].plaintext_token}"},
        )
        assert r_wo.status_code == 200
        assert r_wo.json()["revoked_count"] == 0


def _seed_direct_read_row(
    sf: sessionmaker[Session],
    w: dict[str, Any],
    *,
    req_status: str = "in_progress",
    handoff_status: str = "PENDING",
    handoff_reason: str | None = None,
    expires_delta: timedelta = timedelta(seconds=300),
    direct_read: bool = True,
) -> tuple[int, str, str]:
    from app.dispatch.catalog.models import DispatchCapability

    now = datetime.now(UTC)
    with sf() as db:
        cap = db.scalar(
            select(DispatchCapability).where(
                DispatchCapability.upstream_tool_name == "files_list"
            )
        )
        assert cap is not None
        base = {
            "mode": read_handoffs.REQUEST_MODE,
            "tool_contract_id": cap.tool_contract_id,
            "tool_contract_version": cap.tool_contract_version,
            "arguments_hash": "sha256:" + "1" * 64,
        }
        reg = plan_service.register_or_get_request(
            db,
            company_id=w["company_id"],
            requester_principal_id=f"prin_{w['employee_id']:04d}",
            requester_employee_id=w["employee_id"],
            source="hub_mcp",
            source_token_id=w["ro_tok"].token_id,
            idempotency_key="dr-seed-" + secrets.token_hex(8),
            normalized_input=base,
            persisted_normalized_input=({**base, "direct_read": True} if direct_read else None),
            now=now,
        )
        reg.request.status = req_status
        hid = "rdh_" + secrets.token_hex(16)
        task_id: str | None = None
        if handoff_status == "COMPLETED":
            task_id = "task_" + secrets.token_hex(12)
            db.add(
                Task(
                    task_id=task_id,
                    idempotency_key="idem_" + secrets.token_hex(12),
                    request_hash="sha256:" + "2" * 64,
                    correlation_id="corr_" + secrets.token_hex(12),
                    company_id=w["company_id"],
                    requester_principal_id=f"prin_{w['employee_id']:04d}",
                    requester_employee_id=w["employee_id"],
                    owner_principal_id=f"prin_{w['employee_id']:04d}",
                    owner_employee_id=w["employee_id"],
                    owner_account_status="active",
                    state="succeeded",
                    attempt=1,
                    state_revision=1,
                    record_completeness="complete",
                    goal={"action": "files_list"},
                    execution_mode=connector.B2_EXECUTION_MODE,
                    dispatch_mode="online",
                    policy_set_id="polset_nextcloud",
                    retry_safe=True,
                    resource_scope={"data_classifications": ["internal"]},
                    created_at=now - timedelta(seconds=10),
                    updated_at=now,
                )
            )
            db.flush()
        row = NextcloudReadHandoff(
            handoff_id=hid,
            status="PENDING",
            company_id=w["company_id"],
            request_id=reg.request.id,
            employee_id=w["employee_id"],
            requester_principal_id=f"prin_{w['employee_id']:04d}",
            capability_row_id=cap.id,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            hub_tool_name=cap.hub_tool_name,
            upstream_tool_name="files_list",
            mapping_version=cap.mapping_version,
            arguments={"path": "/"},
            created_at=now,
            expires_at=now + expires_delta,
        )
        db.add(row)
        db.flush()
        if handoff_status in ("CLAIMED", "COMPLETED", "FAILED", "EXPIRED", "CANCELLED"):
            from sqlalchemy import update

            if handoff_status in ("CLAIMED", "COMPLETED", "FAILED"):
                db.execute(
                    update(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.id == row.id)
                    .values(
                        status="CLAIMED",
                        arguments={},
                        claimed_at=now,
                        read_binding_id=w["binding_id"],
                        read_binding_verified_at=w["binding_verified_at"],
                        read_binding_digest=read_handoffs._identity_digest(  # noqa: SLF001
                            hid, SYNTHETIC_UID
                        ),
                    )
                )
            if handoff_status == "COMPLETED":
                db.execute(
                    update(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.id == row.id)
                    .values(
                        status="COMPLETED",
                        task_id=task_id,
                        settled_at=now,
                    )
                )
            elif handoff_status == "FAILED":
                db.execute(
                    update(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.id == row.id)
                    .values(
                        status="FAILED",
                        reason_code=handoff_reason or "connection_required",
                        settled_at=now,
                    )
                )
            elif handoff_status == "EXPIRED":
                db.execute(
                    update(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.id == row.id)
                    .values(
                        status="EXPIRED",
                        arguments={},
                        reason_code="handoff_expired",
                        settled_at=now,
                    )
                )
            elif handoff_status == "CANCELLED":
                db.execute(
                    update(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.id == row.id)
                    .values(
                        status="CANCELLED",
                        arguments={},
                        reason_code="request_cancelled",
                        settled_at=now,
                    )
                )
            db.flush()
        req_id = reg.request.id
        pub_id = reg.request.request_id
        db.commit()
        return req_id, pub_id, hid


def _fake_b2_transport(status_code: int, body: dict[str, Any]) -> httpx2.MockTransport:
    return httpx2.MockTransport(
        lambda _req: httpx2.Response(status_code, json=body)
    )


def _make_actor(
    db: Session, w: dict[str, Any], *, expires_at: datetime
) -> Any:
    from app.api.hub_auth import HubActor, HubAuthorizationSource
    from app.governance.principal import resolve_employee_principal

    return HubActor(
        identity=Principal(
            employee_id=w["employee_id"], company_id=w["company_id"]
        ),
        governance=resolve_employee_principal(db, employee_id=w["employee_id"]),
        auth_source=HubAuthorizationSource(
            source_kind="hub_token",
            company_id=w["company_id"],
            employee_id=w["employee_id"],
            token_id=w["ro_tok"].token_id,
            audience="hub",
            scopes=("hub.read",),
            expires_at=expires_at,
        ),
    )


def test_cancel_first_d1_d9_drift_and_orm_expiry_boundary(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(
        engine,
        session,
        monkeypatch,
        b2_transport_override=_fake_b2_transport(
            200,
            {
                "kind": "connection_required",
                "handoff_failed": False,
                "retry_mode": "same_key_or_new_key",
            },
        ),
    ) as w:
        # 1. Cancel between B2 returning D1 and Hub Txn 2 locking -> D13, zero ncc_.
        req_row_id, pub_id, hid = _seed_direct_read_row(
            w["sf"], w, req_status="cancelled", handoff_status="PENDING"
        )
        with w["sf"]() as db:
            actor = _make_actor(
                db, w, expires_at=datetime.now(UTC) + timedelta(hours=1)
            )
            dr_cfg = hub_requests.NextcloudDirectReadConfig(
                url=INTERNAL_URL, secret=INTERNAL_SECRET, client_id=CLIENT_ID
            )
            res = hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                db,
                actor=actor,
                req_row_id=req_row_id,
                req_public_id=pub_id,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                sent_handoff_id=hid,
                replayed=False,
                b2_status=200,
                b2_body={
                    "kind": "connection_required",
                    "handoff_failed": False,
                    "retry_mode": "same_key_or_new_key",
                },
                dr_cfg=dr_cfg,
                registry=None,
                now=datetime.now(UTC),
            )
            assert res == {"request_id": pub_id, "status": "cancelled", "replayed": False}
            assert "retry_mode" not in res
            assert "connect_url" not in res
            assert (
                db.scalar(select(UpstreamOAuthConnectHandoff)) is None
            )

        # 2. D1 ORM is_expired boundary (expires_at == now -> 409 direct_read_state_changed).
        fixed_now = datetime.now(UTC)
        req_row_id2, pub_id2, hid2 = _seed_direct_read_row(
            w["sf"], w, req_status="in_progress", handoff_status="PENDING"
        )
        with w["sf"]() as db:
            h2 = db.scalar(
                select(NextcloudReadHandoff).where(
                    NextcloudReadHandoff.handoff_id == hid2
                )
            )
            assert h2 is not None
            exact_exp = h2.expires_at
            actor = _make_actor(db, w, expires_at=exact_exp + timedelta(hours=1))
            with pytest.raises(hub_requests.ApiError) as exc_info:
                hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                    db,
                    actor=actor,
                    req_row_id=req_row_id2,
                    req_public_id=pub_id2,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    sent_handoff_id=hid2,
                    replayed=False,
                    b2_status=200,
                    b2_body={
                        "kind": "connection_required",
                        "handoff_failed": False,
                        "retry_mode": "same_key_or_new_key",
                    },
                    dr_cfg=dr_cfg,
                    registry=None,
                    now=exact_exp,
                )
            assert exc_info.value.status_code == 409
            assert exc_info.value.code == "direct_read_state_changed"
            assert "[retry_mode=check_request_status]" in exc_info.value.message

        # 3. D9 accepts persisted handoff.reason_code == "upstream_unauthorized".
        req_row_id3, pub_id3, hid3 = _seed_direct_read_row(
            w["sf"],
            w,
            req_status="failed",
            handoff_status="FAILED",
            handoff_reason="upstream_unauthorized",
        )
        with w["sf"]() as db:
            actor = _make_actor(db, w, expires_at=fixed_now + timedelta(hours=1))
            res3 = hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                db,
                actor=actor,
                req_row_id=req_row_id3,
                req_public_id=pub_id3,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                sent_handoff_id=hid3,
                replayed=False,
                b2_status=200,
                b2_body={
                    "kind": "connection_required",
                    "handoff_failed": True,
                    "retry_mode": "new_idempotency_key_required",
                },
                dr_cfg=dr_cfg,
                registry=None,
                now=fixed_now,
            )
            assert res3["status"] == "connection_required"
            assert res3["handoff_failed"] is True
            assert res3["retry_mode"] == "new_idempotency_key_required"
            assert "/aweb/nextcloud/connect/ncc_" in res3["connect_url"]


def test_m18_01_task_query_db_fault_and_binding_fault_return_503_never_403(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(engine, session, monkeypatch) as w:
        req_row_id, pub_id, hid = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        now = datetime.now(UTC)
        cid = uc.new_connection_id()
        payload = {"service": "nextcloud_mcp", "items": [], "duplicate_names": []}
        raw = canonical_delivery_json(payload)
        with w["sf"]() as db:
            db.add(
                UpstreamOAuthConnection(
                    connection_id=cid,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    service_key="nextcloud",
                    status="ACTIVE",
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    external_user_digest=uc.external_user_digest(cid, SYNTHETIC_UID),
                    upstream_origin=CLOUD,
                    client_id_hash=uc.client_id_hash(CLIENT_ID),
                    granted_scope="mcp",
                    key_version=1,
                    rotation_version=1,
                    refresh_seq=0,
                    access_token_enc=b"\x01" + b"a" * 32,
                    refresh_token_enc=b"\x01" + b"b" * 32,
                    access_expires_at=now + timedelta(hours=1),
                    refresh_expires_at=now + timedelta(days=30),
                    authorized_at=now,
                    authorized_until=now + timedelta(days=90),
                    created_at=now,
                    updated_at=now,
                )
            )
            db.flush()
            uc.record_direct_read_outcome(
                db,
                handoff_id=hid,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=cid,
                content_bytes=len(raw),
                now=now,
            )
            db.commit()

        dr_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL, secret=INTERNAL_SECRET, client_id=CLIENT_ID
        )
        b2_ok = {
            "kind": "release_candidate",
            "handoff_id": hid,
            "connection_id": cid,
            "payload_kind": "files_list",
            "content_bytes": len(raw),
            "payload": payload,
        }

        # 1. Check #3 ReadHandoffPersistenceError -> 503 (zero leak, zero body).
        secret_detail = "binding_id=999-secret"
        with w["sf"]() as db:
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            with monkeypatch.context() as mp:
                mp.setattr(
                    read_handoffs,
                    "result_access_refusal",
                    lambda *a, **k: (_ for _ in ()).throw(
                        ReadHandoffPersistenceError("binding_lookup_failed", secret_detail)
                    ),
                )
                with pytest.raises(hub_requests.ApiError) as exc_info:
                    hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                        db,
                        actor=actor,
                        req_row_id=req_row_id,
                        req_public_id=pub_id,
                        company_id=w["company_id"],
                        employee_id=w["employee_id"],
                        sent_handoff_id=hid,
                        replayed=False,
                        b2_status=200,
                        b2_body=b2_ok,
                        dr_cfg=dr_cfg,
                        registry=None,
                        now=now,
                    )
                assert exc_info.value.status_code == 503
                assert exc_info.value.code == "direct_read_outcome_uncertain"
                assert "[retry_mode=check_request_status]" in exc_info.value.message
                assert secret_detail not in exc_info.value.message

        # 2. M18-01: Check #3 passes, Check #5 direct Task ORM query raises SQLAlchemyError
        #    -> 503 direct_read_outcome_uncertain (NEVER 403!).
        with w["sf"]() as db:
            orig_scalar = db.scalar

            def fail_task_scalar(stmt: Any, *args: Any, **kwargs: Any) -> Any:
                if "FROM tasks" in str(stmt):
                    raise OperationalError("SELECT", {}, Exception("task db blip"))
                return orig_scalar(stmt, *args, **kwargs)

            with monkeypatch.context() as mp:
                mp.setattr(db, "scalar", fail_task_scalar)
                with pytest.raises(hub_requests.ApiError) as exc_info:
                    hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                        db,
                        actor=actor,
                        req_row_id=req_row_id,
                        req_public_id=pub_id,
                        company_id=w["company_id"],
                        employee_id=w["employee_id"],
                        sent_handoff_id=hid,
                        replayed=False,
                        b2_status=200,
                        b2_body=b2_ok,
                        dr_cfg=dr_cfg,
                        registry=None,
                        now=now,
                    )
                assert exc_info.value.status_code == 503
                assert exc_info.value.code == "direct_read_outcome_uncertain"
                assert "[retry_mode=check_request_status]" in exc_info.value.message

        # 3. _read_request_view ReadHandoffPersistenceError -> scrubbed 503.
        with w["sf"]() as db:
            req = db.get(HubRequest, req_row_id)
            assert req is not None
            with monkeypatch.context() as mp:
                mp.setattr(
                    read_handoffs,
                    "require_live_origin",
                    lambda *a, **k: (_ for _ in ()).throw(
                        ReadHandoffPersistenceError("binding_lookup_failed", secret_detail)
                    ),
                )
                with pytest.raises(hub_requests.ApiError) as exc_info:
                    hub_requests._read_request_view(  # noqa: SLF001
                        db, actor=actor, req=req, now=now
                    )
                assert exc_info.value.status_code == 503
                assert exc_info.value.code == "service_unavailable"
                assert secret_detail not in exc_info.value.message


def test_refused_ledger_mismatch_d_routes_streaming_and_four_level_history(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(engine, session, monkeypatch) as w:
        now = datetime.now(UTC)
        dr_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL,
            secret=INTERNAL_SECRET,
            client_id=CLIENT_ID,
            total_budget_seconds=0.3,
            read_timeout_seconds=0.2,
        )

        # 1. Slow chunk exceeding total_budget -> 504 direct_read_timeout.
        class _SlowStream(httpx2.AsyncByteStream):
            async def __aiter__(self) -> Any:
                yield b'{"kind":'
                await asyncio.sleep(1.0)
                yield b'"cancelled"}'

        slow_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL,
            secret=INTERNAL_SECRET,
            client_id=CLIENT_ID,
            total_budget_seconds=0.25,
            read_timeout_seconds=1.0,
            transport=httpx2.MockTransport(
                lambda _req: httpx2.Response(200, stream=_SlowStream())
            ),
        )
        with pytest.raises(hub_requests.ApiError) as exc_to:
            hub_requests._invoke_b2_direct_read(  # noqa: SLF001
                "rdh_" + "a" * 32, cfg=slow_cfg, req_public_id="req_timeout_test"
            )
        assert exc_to.value.status_code == 504
        assert exc_to.value.code == "direct_read_timeout"
        assert "[retry_mode=check_request_status]" in exc_to.value.message

        # 2. Oversize response (> 128 KiB) -> 502 direct_read_response_too_large.
        big_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL,
            secret=INTERNAL_SECRET,
            client_id=CLIENT_ID,
            transport=httpx2.MockTransport(
                lambda _req: httpx2.Response(200, content=b"x" * 140_000)
            ),
        )
        with pytest.raises(hub_requests.ApiError) as exc_big:
            hub_requests._invoke_b2_direct_read(  # noqa: SLF001
                "rdh_" + "b" * 32, cfg=big_cfg, req_public_id="req_big_test"
            )
        assert exc_big.value.status_code == 502
        assert exc_big.value.code == "direct_read_response_too_large"

        # 3. Refused ledger mismatch -> 502 direct_read_ledger_mismatch.
        req_ref, pub_ref, hid_ref = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        cid = uc.new_connection_id()
        with w["sf"]() as db:
            db.add(
                UpstreamOAuthConnection(
                    connection_id=cid,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    service_key="nextcloud",
                    status="ACTIVE",
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    external_user_digest=uc.external_user_digest(cid, SYNTHETIC_UID),
                    upstream_origin=CLOUD,
                    client_id_hash=uc.client_id_hash(CLIENT_ID),
                    granted_scope="mcp",
                    key_version=1,
                    rotation_version=1,
                    refresh_seq=0,
                    access_token_enc=b"\x01" + b"a" * 32,
                    refresh_token_enc=b"\x01" + b"b" * 32,
                    access_expires_at=now + timedelta(hours=1),
                    refresh_expires_at=now + timedelta(days=30),
                    authorized_at=now,
                    authorized_until=now + timedelta(days=90),
                    created_at=now,
                    updated_at=now,
                )
            )
            db.flush()
            uc.record_direct_read_outcome(
                db,
                handoff_id=hid_ref,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="REFUSED",
                payload_kind="files_list",
                connection_id=cid,
                reason_code="capability_not_granted",
                now=now,
            )
            db.commit()
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            with pytest.raises(hub_requests.ApiError) as exc_mm:
                hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                    db,
                    actor=actor,
                    req_row_id=req_ref,
                    req_public_id=pub_ref,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    sent_handoff_id=hid_ref,
                    replayed=False,
                    b2_status=200,
                    b2_body={
                        "kind": "refused",
                        "handoff_id": hid_ref,
                        "payload_kind": "files_list",
                        "reason_code": "connection_revoked",
                    },
                    dr_cfg=dr_cfg,
                    registry=None,
                    now=now,
                )
            assert exc_mm.value.status_code == 502
            assert exc_mm.value.code == "direct_read_ledger_mismatch"

        # 4. 4-level cancel-first history priority in _read_request_view.
        r_c1, _, h_c1 = _seed_direct_read_row(
            w["sf"],
            w,
            req_status="cancelled",
            handoff_status="FAILED",
            handoff_reason="read_interrupted_after_cancel",
        )
        r_c2, _, _h_c2 = _seed_direct_read_row(
            w["sf"], w, req_status="cancelled", handoff_status="COMPLETED"
        )
        r_u4, _, _h_u4 = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        with w["sf"]() as db:
            uc.record_direct_read_outcome(
                db,
                handoff_id=h_c1,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="OUTCOME_UNKNOWN",
                payload_kind="files_list",
                reason_code="read_interrupted_after_cancel",
                now=now,
            )
            db.commit()
            v1 = hub_requests._read_request_view(  # noqa: SLF001
                db, actor=actor, req=db.get(HubRequest, r_c1), now=now  # type: ignore[arg-type]
            )
            assert v1["status"] == "cancelled"
            assert v1["authorized_delivery"] == {
                "status": "OUTCOME_UNKNOWN",
                "reason_code": "read_interrupted_after_cancel",
            }
            v2 = hub_requests._read_request_view(  # noqa: SLF001
                db, actor=actor, req=db.get(HubRequest, r_c2), now=now  # type: ignore[arg-type]
            )
            assert v2["status"] == "cancelled" and "authorized_delivery" not in v2
            v4 = hub_requests._read_request_view(  # noqa: SLF001
                db, actor=actor, req=db.get(HubRequest, r_u4), now=now  # type: ignore[arg-type]
            )
            assert v4["authorized_delivery"] == {
                "status": "OUTCOME_UNKNOWN",
                "reason_code": "direct_delivery_not_recorded",
            }


def test_concurrent_complete_connect_vs_hub_txn2_and_maintenance_sweep(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with _stage3c_world(engine, session, monkeypatch) as w:
        now = datetime.now(UTC)
        # Seed an expired ncc_ connect handoff and verify hub_app maintenance sweeps it.
        expired_ncc = uc.new_connect_handoff_id()
        with w["sf"]() as db:
            db.add(
                UpstreamOAuthConnectHandoff(
                    handoff_id=expired_ncc,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    requester_principal_id=f"prin_{w['employee_id']:04d}",
                    service_key="nextcloud",
                    source_token_id=w["ro_tok"].token_id,
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    status="PENDING",
                    expires_at=now - timedelta(seconds=5),
                    created_at=now - timedelta(minutes=11),
                )
            )
            db.commit()
        maint_state = hub_app._MaintenanceState()  # noqa: SLF001
        hub_app._run_direct_read_maintenance(  # noqa: SLF001
            w["sf"], maint_state, drain_to_eof=True
        )
        with w["sf"]() as check:
            row = check.scalar(
                select(UpstreamOAuthConnectHandoff).where(
                    UpstreamOAuthConnectHandoff.handoff_id == expired_ncc
                )
            )
            assert row is not None and row.status == "EXPIRED"

        # Race two concurrent Hub Txn 2 connection_required calls -> reuse exact single ncc_.
        r1, p1, h1 = _seed_direct_read_row(
            w["sf"], w, req_status="in_progress", handoff_status="PENDING"
        )
        r2, p2, h2 = _seed_direct_read_row(
            w["sf"], w, req_status="in_progress", handoff_status="PENDING"
        )
        dr_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL, secret=INTERNAL_SECRET, client_id=CLIENT_ID
        )

        def _call_conn_req(req_row_id: int, pub_id: str, hid: str) -> str:
            with w["sf"]() as db:
                actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
                out = hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                    db,
                    actor=actor,
                    req_row_id=req_row_id,
                    req_public_id=pub_id,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    sent_handoff_id=hid,
                    replayed=False,
                    b2_status=200,
                    b2_body={
                        "kind": "connection_required",
                        "handoff_failed": False,
                        "retry_mode": "same_key_or_new_key",
                    },
                    dr_cfg=dr_cfg,
                    registry=None,
                    now=now,
                )
                return str(out["connect_handoff_id"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_call_conn_req, r1, p1, h1)
            f2 = pool.submit(_call_conn_req, r2, p2, h2)
            cid1, cid2 = f1.result(), f2.result()
        assert cid1 == cid2


def test_stage3c_withholding_detached_cleanup_immutability_renewal_and_worker_thread(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import threading

    with _stage3c_world(engine, session, monkeypatch) as w:
        now = datetime.now(UTC)
        dr_cfg = hub_requests.NextcloudDirectReadConfig(
            url=INTERNAL_URL, secret=INTERNAL_SECRET, client_id=CLIENT_ID
        )

        # 1. Canonical byte & payload_kind mismatch withholding -> 403, zero body.
        r_b, p_b, h_b = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        cid_ok = uc.new_connection_id()
        payload = {"service": "nextcloud_mcp", "items": [], "duplicate_names": []}
        raw = canonical_delivery_json(payload)
        with w["sf"]() as db:
            db.add(
                UpstreamOAuthConnection(
                    connection_id=cid_ok,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    service_key="nextcloud",
                    status="ACTIVE",
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    external_user_digest=uc.external_user_digest(cid_ok, SYNTHETIC_UID),
                    upstream_origin=CLOUD,
                    client_id_hash=uc.client_id_hash(CLIENT_ID),
                    granted_scope="mcp",
                    key_version=1,
                    rotation_version=1,
                    refresh_seq=0,
                    access_token_enc=b"\x01" + b"a" * 32,
                    refresh_token_enc=b"\x01" + b"b" * 32,
                    access_expires_at=now + timedelta(hours=1),
                    refresh_expires_at=now + timedelta(days=30),
                    authorized_at=now,
                    authorized_until=now + timedelta(days=90),
                    created_at=now,
                    updated_at=now,
                )
            )
            db.flush()
            uc.record_direct_read_outcome(
                db,
                handoff_id=h_b,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=cid_ok,
                content_bytes=len(raw),
                now=now,
            )
            db.commit()
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            for bad_body in (
                {
                    "kind": "release_candidate",
                    "handoff_id": h_b,
                    "connection_id": cid_ok,
                    "payload_kind": "files_list",
                    "content_bytes": len(raw) + 1,
                    "payload": payload,
                },
                {
                    "kind": "release_candidate",
                    "handoff_id": h_b,
                    "connection_id": cid_ok,
                    "payload_kind": "files_read",
                    "content_bytes": len(raw),
                    "payload": payload,
                },
            ):
                with pytest.raises(hub_requests.ApiError) as exc_info:
                    hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                        db,
                        actor=actor,
                        req_row_id=r_b,
                        req_public_id=p_b,
                        company_id=w["company_id"],
                        employee_id=w["employee_id"],
                        sent_handoff_id=h_b,
                        replayed=False,
                        b2_status=200,
                        b2_body=bad_body,
                        dr_cfg=dr_cfg,
                        registry=None,
                        now=now,
                    )
                assert exc_info.value.status_code == 403
                assert exc_info.value.code == "authorization_revoked_before_delivery"

        # 2a. Detached EXPIRED cleanup in check #7 (authorized_until <= now).
        r_e, p_e, h_e = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        cid_exp = uc.new_connection_id()
        old_auth = now - timedelta(days=90)
        with w["sf"]() as db:
            uc.transition_to_terminal(
                db,
                connection_id=cid_ok,
                expected_status="ACTIVE",
                expected_rotation_version=1,
                target_status="REVOKED",
                reason="replaced_by_new_connection",
                now=now,
            )
            db.add(
                UpstreamOAuthConnection(
                    connection_id=cid_exp,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    service_key="nextcloud",
                    status="ACTIVE",
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    external_user_digest=uc.external_user_digest(cid_exp, SYNTHETIC_UID),
                    upstream_origin=CLOUD,
                    client_id_hash=uc.client_id_hash(CLIENT_ID),
                    granted_scope="mcp",
                    key_version=1,
                    rotation_version=1,
                    refresh_seq=0,
                    access_token_enc=b"\x01" + b"e" * 32,
                    refresh_token_enc=b"\x01" + b"f" * 32,
                    access_expires_at=old_auth + timedelta(hours=1),
                    refresh_expires_at=old_auth + timedelta(days=30),
                    authorized_at=old_auth,
                    authorized_until=now - timedelta(seconds=1),
                    created_at=old_auth,
                    updated_at=old_auth,
                )
            )
            db.flush()
            uc.record_direct_read_outcome(
                db,
                handoff_id=h_e,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=cid_exp,
                content_bytes=len(raw),
                now=now,
            )
            db.commit()
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            with pytest.raises(hub_requests.ApiError) as exc_exp:
                hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                    db,
                    actor=actor,
                    req_row_id=r_e,
                    req_public_id=p_e,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    sent_handoff_id=h_e,
                    replayed=False,
                    b2_status=200,
                    b2_body={
                        "kind": "release_candidate",
                        "handoff_id": h_e,
                        "connection_id": cid_exp,
                        "payload_kind": "files_list",
                        "content_bytes": len(raw),
                        "payload": payload,
                    },
                    dr_cfg=dr_cfg,
                    registry=None,
                    now=now,
                )
            assert exc_exp.value.status_code == 403
        with w["sf"]() as check:
            c_exp = check.scalar(
                select(UpstreamOAuthConnection).where(
                    UpstreamOAuthConnection.connection_id == cid_exp
                )
            )
            assert c_exp is not None and c_exp.status == "EXPIRED"
            assert c_exp.access_token_enc is None and c_exp.refresh_token_enc is None

        # 2b. Detached REVOKED cleanup in check #7 (upstream_origin drift).
        r_d, p_d, h_d = _seed_direct_read_row(
            w["sf"], w, req_status="completed", handoff_status="COMPLETED"
        )
        cid_drift = uc.new_connection_id()
        with w["sf"]() as db:
            db.add(
                UpstreamOAuthConnection(
                    connection_id=cid_drift,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    service_key="nextcloud",
                    status="ACTIVE",
                    binding_id=w["binding_id"],
                    binding_verified_at=w["binding_verified_at"],
                    external_user_digest=uc.external_user_digest(cid_drift, SYNTHETIC_UID),
                    upstream_origin="https://drifted.example.invalid",
                    client_id_hash=uc.client_id_hash(CLIENT_ID),
                    granted_scope="mcp",
                    key_version=1,
                    rotation_version=1,
                    refresh_seq=0,
                    access_token_enc=b"\x01" + b"c" * 32,
                    refresh_token_enc=b"\x01" + b"d" * 32,
                    access_expires_at=now + timedelta(hours=1),
                    refresh_expires_at=now + timedelta(days=30),
                    authorized_at=now,
                    authorized_until=now + timedelta(days=90),
                    created_at=now,
                    updated_at=now,
                )
            )
            db.flush()
            uc.record_direct_read_outcome(
                db,
                handoff_id=h_d,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=cid_drift,
                content_bytes=len(raw),
                now=now,
            )
            db.commit()
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            with pytest.raises(hub_requests.ApiError) as exc_rev:
                hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                    db,
                    actor=actor,
                    req_row_id=r_d,
                    req_public_id=p_d,
                    company_id=w["company_id"],
                    employee_id=w["employee_id"],
                    sent_handoff_id=h_d,
                    replayed=False,
                    b2_status=200,
                    b2_body={
                        "kind": "release_candidate",
                        "handoff_id": h_d,
                        "connection_id": cid_drift,
                        "payload_kind": "files_list",
                        "content_bytes": len(raw),
                        "payload": payload,
                    },
                    dr_cfg=dr_cfg,
                    registry=None,
                    now=now,
                )
            assert exc_rev.value.status_code == 403
        with w["sf"]() as check:
            c_rev = check.scalar(
                select(UpstreamOAuthConnection).where(
                    UpstreamOAuthConnection.connection_id == cid_drift
                )
            )
            assert c_rev is not None and c_rev.status == "REVOKED"
            assert c_rev.revoked_reason == "config_or_identity_drift"
            assert c_rev.access_token_enc is None and c_rev.refresh_token_enc is None

        # 3. Historical non-direct-read replay immutability (never upgraded).
        with monkeypatch.context() as mp:
            mp.setenv(ENV_DIRECT_READ_ENABLED, "false")
            is_err, hist_req, _ = _mcp_call(
                w["hub"],
                w["ro_tok"],
                "hub.requests.submit",
                {
                    "idempotency_key": "legacy-track2-key",
                    "hub_tool_name": "nextcloud.files.list",
                    "payload": {"path": "/"},
                },
            )
            assert not is_err and "url" in hist_req["read"]
        is_err, replayed_hist, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "legacy-track2-key",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err and "url" in replayed_hist["read"]
        with w["sf"]() as check:
            hr = check.scalar(
                select(HubRequest).where(
                    HubRequest.request_id == hist_req["request_id"]
                )
            )
            assert hr is not None
            assert (hr.normalized_input or {}).get("direct_read") is not True

        # 4. D2 / D12 / D15 [retry_mode=...] + D13 cancelled omitting retry_mode.
        with w["sf"]() as db:
            actor = _make_actor(db, w, expires_at=now + timedelta(hours=1))
            for body_in, exp_status, exp_mode in (
                (
                    {"kind": "refresh_in_progress", "handoff_failed": False, "retry_mode": "same_key_or_new_key"},
                    503,
                    "same_key_or_new_key",
                ),
                (
                    {"kind": "error", "status_code": 503, "reason_code": "upstream_unavailable", "handoff_failed": True, "retry_mode": "new_idempotency_key_required"},
                    503,
                    "new_idempotency_key_required",
                ),
                (
                    {"kind": "error", "status_code": 504, "reason_code": "upstream_timeout", "handoff_failed": True, "retry_mode": "new_idempotency_key_required"},
                    504,
                    "new_idempotency_key_required",
                ),
                (
                    {"kind": "error", "status_code": 500, "reason_code": "connector_internal_error", "handoff_failed": True, "retry_mode": "new_idempotency_key_required"},
                    500,
                    "new_idempotency_key_required",
                ),
                (
                    {"kind": "error", "status_code": 503, "reason_code": "direct_read_outcome_uncertain", "handoff_failed": True, "retry_mode": "check_request_status"},
                    503,
                    "check_request_status",
                ),
            ):
                with pytest.raises(hub_requests.ApiError) as ei:
                    hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                        db,
                        actor=actor,
                        req_row_id=r_b,
                        req_public_id=p_b,
                        company_id=w["company_id"],
                        employee_id=w["employee_id"],
                        sent_handoff_id=h_b,
                        replayed=False,
                        b2_status=exp_status,
                        b2_body=body_in,
                        dr_cfg=dr_cfg,
                        registry=None,
                        now=now,
                    )
                assert ei.value.status_code == exp_status
                assert f"[retry_mode={exp_mode}]" in ei.value.message

            r_c, p_c, h_c = _seed_direct_read_row(
                w["sf"], w, req_status="cancelled", handoff_status="CANCELLED"
            )
            d13 = hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                db,
                actor=actor,
                req_row_id=r_c,
                req_public_id=p_c,
                company_id=w["company_id"],
                employee_id=w["employee_id"],
                sent_handoff_id=h_c,
                replayed=False,
                b2_status=200,
                b2_body={"kind": "cancelled"},
                dr_cfg=dr_cfg,
                registry=None,
                now=now,
            )
            assert d13["status"] == "cancelled" and "retry_mode" not in d13

        # 5. Worker-thread regression: hub.requests.submit runs off the ASGI loop thread,
        #    plus concurrent complete_connect vs Hub Txn 2 connection_required,
        #    plus >300s connect renewal (rdh_1 -> EXPIRED -> rdh_2 DELIVERED_ONCE).
        observed_threads: list[int] = []
        orig_submit = hub_requests.submit_request

        def spy_submit(*args: Any, **kwargs: Any) -> Any:
            observed_threads.append(threading.get_ident())
            return orig_submit(*args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(hub_requests, "submit_request", spy_submit)
            is_err, res_d1, _ = _mcp_call(
                w["hub"],
                w["ro_tok"],
                "hub.requests.submit",
                {
                    "idempotency_key": "dr-renewal-300s",
                    "hub_tool_name": "nextcloud.files.list",
                    "payload": {"path": "/"},
                },
            )
        assert not is_err and res_d1["status"] == "connection_required"
        assert observed_threads and observed_threads[0] != threading.get_ident()

        # Race complete_connect vs another Hub Txn 2 connection_required on same ncc_.
        r_race, p_race, h_race = _seed_direct_read_row(
            w["sf"], w, req_status="in_progress", handoff_status="PENDING"
        )

        def _hub_txn2_race() -> str:
            with w["sf"]() as db:
                act = _make_actor(db, w, expires_at=now + timedelta(hours=1))
                try:
                    out = hub_requests._handle_direct_read_b2_response(  # noqa: SLF001
                        db,
                        actor=act,
                        req_row_id=r_race,
                        req_public_id=p_race,
                        company_id=w["company_id"],
                        employee_id=w["employee_id"],
                        sent_handoff_id=h_race,
                        replayed=False,
                        b2_status=200,
                        b2_body={
                            "kind": "connection_required",
                            "handoff_failed": False,
                            "retry_mode": "same_key_or_new_key",
                        },
                        dr_cfg=dr_cfg,
                        registry=None,
                        now=now,
                    )
                    return str(out["connect_handoff_id"])
                except hub_requests.ApiError as exc:
                    return exc.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            fc = pool.submit(_complete_connect_browser, w["browser"], res_d1["connect_url"])
            fh = pool.submit(_hub_txn2_race)
            fc.result()
            fh.result()

        # Force rdh_1 expired (>300s after connect), replay same key -> rdh_2 DELIVERED_ONCE.
        with w["sf"]() as db:
            old_h = db.scalar(
                select(NextcloudReadHandoff).join(
                    HubRequest, HubRequest.id == NextcloudReadHandoff.request_id
                ).where(HubRequest.request_id == res_d1["request_id"])
            )
            assert old_h is not None
            old_h_id = old_h.handoff_id
            # Mark expired via normal read_handoffs.cancel(..., expired=True).
            read_handoffs.cancel(db, handoff_id=old_h_id, expired=True, now=old_h.expires_at + timedelta(seconds=10))
            db.commit()

        is_err, renewed, _ = _mcp_call(
            w["hub"],
            w["ro_tok"],
            "hub.requests.submit",
            {
                "idempotency_key": "dr-renewal-300s",
                "hub_tool_name": "nextcloud.files.list",
                "payload": {"path": "/"},
            },
        )
        assert not is_err, renewed
        assert renewed["authorized_delivery"]["status"] == "DELIVERED_ONCE"
        assert renewed["read"]["handoff_id"] != old_h_id
        with w["sf"]() as check:
            h1_after = check.scalar(
                select(NextcloudReadHandoff).where(
                    NextcloudReadHandoff.handoff_id == old_h_id
                )
            )
            assert h1_after is not None and h1_after.status == "EXPIRED"
