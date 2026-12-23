"""Issue #112 B2 只读治理面验收测试（真实 PostgreSQL + 进程内假上游）。"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.mcp import nextcloud_gateway
from app.api.mcp.nextcloud_gateway import (
    AuthFailureGuard,
    B2GatewayConfig,
    CallQuota,
)
from app.audit.models import AuditEvent
from app.governance.models import ExecutionGrant
from app.governance.nextcloud_policy import publish_initial_policy
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.identity.seed import seed_permission_catalog
from app.tasks.models import Task, TaskEvent
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import Org, make_org
from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_CHALLENGE,
    SYNTHETIC_SET_COOKIE,
    SYNTHETIC_UID,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import make_adapter, make_config
from app.tests.tasks.conftest import reset_task_state

RESOURCE_METADATA_URL = (
    "https://nextcloud.example.com/apps/mcp/.well-known/oauth-protected-resource"
)
SYNTHETIC_CHALLENGE_HEADER = (
    f'Bearer resource_metadata="{RESOURCE_METADATA_URL}", scope="mcp"'
)
B2_BASIC = {"Authorization": SYNTHETIC_BASIC}
GOVERNANCE_TOOL_NAMES = {
    "governance.evaluate_task",
    "governance.submit_task",
    "governance.get_task",
    "governance.list_my_tasks",
    "governance.request_confirmation",
    "governance.request_approval",
    "governance.cancel_task",
    "governance.get_result",
}
INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1.0.0"},
    },
}
INITIALIZED_BODY = {
    "jsonrpc": "2.0",
    "method": "notifications/initialized",
}
JSON_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


class ChallengeOnToolCallUpstream(FakeUpstream):
    """Fake upstream whose ``tools/call`` fails with a 401/403 challenge."""

    def __init__(self, *, fail_status: int = 401, **kwargs: Any) -> None:
        self.fail_status = fail_status
        super().__init__(**kwargs)

    def _route(self, method, headers, body):
        try:
            rpc_method = json.loads(body).get("method")
        except Exception:  # noqa: BLE001
            rpc_method = None
        if (
            method == "POST"
            and headers.get("authorization") == self.accepted_authorization
            and rpc_method == "tools/call"
        ):
            return (
                self.fail_status,
                [
                    ("www-authenticate", SYNTHETIC_CHALLENGE),
                    ("set-cookie", SYNTHETIC_SET_COOKIE),
                ],
                b"",
            )
        return super()._route(method, headers, body)


class OversizeToolCallUpstream(FakeUpstream):
    """Fake upstream that only makes ``tools/call`` responses oversize."""

    def __init__(self, *, tool_body_bytes: int = 700_000, **kwargs: Any) -> None:
        self.tool_body_bytes = tool_body_bytes
        super().__init__(**kwargs)

    def _route(self, method, headers, body):
        try:
            rpc_method = json.loads(body).get("method")
        except Exception:  # noqa: BLE001
            rpc_method = None
        if (
            method == "POST"
            and headers.get("authorization") == self.accepted_authorization
            and rpc_method == "tools/call"
        ):
            return (
                200,
                [
                    ("content-type", "application/json"),
                    ("set-cookie", SYNTHETIC_SET_COOKIE),
                ],
                b"x" * self.tool_body_bytes,
            )
        return super()._route(method, headers, body)


def make_timeout_on_call_adapter(fake: FakeUpstream):
    """Adapter whose transport times out only on ``tools/call``."""
    import httpx2

    from app.integrations.nextcloud.client import NextcloudMcpAdapter
    from app.integrations.nextcloud.errors import NextcloudUpstreamError
    from app.integrations.nextcloud.transport import UpstreamTransport

    class _TimeoutOnCallTransport(UpstreamTransport):
        async def post_jsonrpc(self, payload, credentials, **kwargs):
            if payload.get("method") == "tools/call":
                self.calls += 1
                raise NextcloudUpstreamError("upstream_timeout", detail="synthetic")
            return await super().post_jsonrpc(payload, credentials, **kwargs)

    config = make_config()
    http_client = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=fake), trust_env=False
    )
    transport = _TimeoutOnCallTransport(config, http_client=http_client)
    transport.calls = 0
    adapter = NextcloudMcpAdapter(config, transport=transport)
    adapter._synthetic_tool_calls = transport  # type: ignore[attr-defined]
    return adapter


class DisconnectToolCallUpstream(FakeUpstream):
    """Fake upstream that drops the connection only on ``tools/call``."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def _route(self, method, headers, body):
        try:
            rpc_method = json.loads(body).get("method")
        except Exception:  # noqa: BLE001
            rpc_method = None
        if (
            method == "POST"
            and headers.get("authorization") == self.accepted_authorization
            and rpc_method == "tools/call"
        ):
            raise httpx2.ConnectError("synthetic connect failure")
        return super()._route(method, headers, body)


@dataclass(frozen=True)
class B2World:
    org: Org
    employee_principal_id: str
    manager_principal_id: str


def _base_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", RESOURCE_METADATA_URL)
    for name in (
        "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN",
        "AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS",
        "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS",
        "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    # Tests drive the limiter via unit tests or a fake clock; default zero delay
    # keeps repeated identity-rejection assertions deterministic.
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS", "0")


@pytest.fixture()
def b2_world(engine):
    reset_task_state(engine)
    with Session(engine) as session:
        seed_permission_catalog(session)
        org = make_org(session)
        admin = resolve_employee_principal(session, employee_id=org.admin.id)
        publish_initial_policy(session, admin, version="1.0.0")
        publish_catalog_capabilities(
            session,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.read@1.4.0",
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.create.preview@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
                "nextcloud.files.share@1.4.0",
                "nextcloud.files.link@1.4.0",
            ),
        )
        session.add_all(
            [
                EmployeeChannelBinding(
                    employee_id=org.employee.id,
                    channel_type="nextcloud",
                    external_user_id=SYNTHETIC_UID,
                    verified_at=datetime.now(UTC),
                    status="active",
                ),
                EmployeeChannelBinding(
                    employee_id=org.manager.id,
                    channel_type="nextcloud",
                    external_user_id="synthetic-second",
                    verified_at=datetime.now(UTC),
                    status="active",
                ),
            ]
        )
        session.commit()
        actor = resolve_employee_principal(session, employee_id=org.employee.id)
        manager_actor = resolve_employee_principal(session, employee_id=org.manager.id)
        world = B2World(
            org=org,
            employee_principal_id=actor.principal_id,
            manager_principal_id=manager_actor.principal_id,
        )
    try:
        yield world
    finally:
        reset_task_state(engine)


@asynccontextmanager
async def open_b2_session(
    app,
    headers: dict[str, str] | None = None,
    *,
    base_url: str = "http://127.0.0.1:8000",
    manage_lifespan: bool = True,
    client: tuple[str, int] = ("127.0.0.1", 43210),
):
    if manage_lifespan:
        async with app.router.lifespan_context(app):
            async with open_b2_session(
                app,
                headers,
                base_url=base_url,
                manage_lifespan=False,
                client=client,
            ) as session:
                yield session
        return
    mcp_url = base_url.rstrip("/") + "/apps/mcp/"
    transport = httpx2.ASGITransport(app=app, client=client)
    async with httpx2.AsyncClient(
        transport=transport,
        base_url=base_url,
        headers=headers or {},
    ) as http_client:
        async with streamable_http_client(mcp_url, http_client=http_client) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                yield session


def _tool_text(result: Any) -> str:
    return result.content[0].text


def _tool_json(result: Any) -> dict[str, Any]:
    return json.loads(_tool_text(result))


def _tool_error_code(result: Any) -> str:
    text = _tool_text(result)
    marker = '{"error"'
    start = text.find(marker)
    if start < 0:
        return ""
    return json.loads(text[start:])["error"]["code"]


def _audit_rows(engine, action: str) -> list[AuditEvent]:
    with Session(engine) as session:
        rows = list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == action)
                .order_by(AuditEvent.id)
            )
        )
        for row in rows:
            session.expunge(row)
        return rows


def _rejection_reasons(engine) -> list[str]:
    with Session(engine) as session:
        rows = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "channel_identity.rejected"
                )
            )
        )
        return [
            str((row.details or {}).get("reason"))
            for row in rows
            if (row.details or {}).get("channel_type") == "nextcloud"
        ]


def _app(monkeypatch: pytest.MonkeyPatch, adapter) -> Any:
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "127.0.0.1:8000")
    monkeypatch.setattr(nextcloud_gateway, "build_shared_adapter", lambda: adapter)
    return nextcloud_gateway.create_b2_app()


def _fake_clock(values: list[float]):
    def clock() -> float:
        return values[0]

    return clock


def _bind_clock(app, clock) -> None:
    gateway = app.state.nextcloud_gateway
    gateway._clock = clock
    gateway._auth_guard._clock = clock
    gateway._call_quota._clock = clock


@pytest.mark.anyio
async def test_b2_initialize_list_and_read_call_succeeds_with_metadata_only_audit(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_B2_TRUSTED_PROXIES", "203.0.113.50/32")
    fake = FakeUpstream(send_set_cookie=True)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    sentinel = "SYNTHETIC_FILENAME_SHOULD_NOT_BE_AUDITED"
    headers = {
        **B2_BASIC,
        "X-Forwarded-For": "203.0.113.9",
    }
    async with open_b2_session(
        app,
        headers=headers,
        client=("203.0.113.50", 4444),
    ) as session:
        listed = await session.list_tools()
        names = {tool.name for tool in listed.tools}
        assert GOVERNANCE_TOOL_NAMES.issubset(names)
        assert {"files_list", "files_mkdir", "files_share"}.issubset(names)
        files_list = next(tool for tool in listed.tools if tool.name == "files_list")
        assert files_list.input_schema["properties"]["path"]["type"] == "string"

        result = await session.call_tool("files_list", {"path": f"/{sentinel}"})
        tasks_list = await session.call_tool("governance.list_my_tasks", {})
        assert tasks_list.is_error is False, _tool_text(tasks_list)
        listed_tasks = _tool_json(tasks_list)
        assert listed_tasks["count"] == 1
        assert listed_tasks["tasks"][0]["status"] == "succeeded"

    assert result.is_error is False, _tool_text(result)
    assert _tool_text(result) == "synthetic ok"

    with Session(engine) as db:
        tasks = list(db.scalars(select(Task)))
        assert len(tasks) == 1
        task = tasks[0]
        assert task.state == "succeeded"
        assert task.execution_mode == "governed_resource_access"
        assert task.policy_set_id == "polset_nextcloud"
        assert task.requested_capabilities == ["nextcloud.files.read@1.4.0"]
        assert task.requester_principal_id == b2_world.employee_principal_id
        assert task.owner_principal_id == b2_world.employee_principal_id
        assert task.assignee_principal_id == b2_world.employee_principal_id
        assert task.executor_principal_id == b2_world.employee_principal_id
        assert task.resource_scope == {
            "scope_type": "connector",
            "resource_ids": [],
            "connector_ids": ["conn_nextcloud_mcp"],
            "data_classifications": ["public", "internal", "confidential"],
            "exclude_resource_ids": [],
        }
        assert task.result["governed_bypass_possible"] is True
        grants = list(db.scalars(select(ExecutionGrant)))
        assert len(grants) == 1
        assert grants[0].status == "consumed"
        assert grants[0].consumption_mode == "single_use"
        assert grants[0].budget.get("max_calls") == 1
        assert grants[0].budget.get("max_runtime_seconds") == 60
        assert 299 <= (grants[0].expires_at - grants[0].issued_at).total_seconds() <= 300
        assert task.max_calls == 1
        assert task.max_runtime_seconds == 60
        events = list(db.scalars(select(TaskEvent)))
        by_type = {event.event_type: event for event in events}
        for event_type in ("dispatch.accepted", "execution.started", "execution.completed"):
            assert by_type[event_type].payload["boundary"] == "b2_pep"
        task_audits = list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.action.in_(
                        (
                            "task.event.dispatch.accepted",
                            "task.event.execution.started",
                            "task.event.execution.completed",
                        )
                    )
                )
            )
        )
        assert task_audits
        assert all(row.details["boundary"] == "b2_pep" for row in task_audits)

    audits = [
        row
        for row in _audit_rows(engine, "nextcloud.tool_call")
        if (row.details or {}).get("task_id") == task.task_id
    ]
    assert len(audits) == 1
    details = audits[0].details
    assert details["tool_name"] == "files_list"
    assert details["capability"] == "nextcloud.files.read@1.4.0"
    assert details["connector_id"] == "conn_nextcloud_mcp"
    assert details["boundary"] == "b2_pep"
    assert details["governed_bypass_possible"] is True
    assert details["outcome_code"] == "ok"
    assert details["task_id"] == task.task_id
    assert details["grant_id"]
    assert details["decision_id"]
    assert details["call_id"].startswith("call_")
    assert details["response_bytes"] > 0
    serialized = json.dumps(details)
    assert sentinel not in serialized
    assert "synthetic ok" not in serialized
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in serialized
        assert fragment not in json.dumps(task.payload)
        assert fragment not in json.dumps(task.result)
    all_audits = []
    with Session(engine) as db:
        all_audits = [json.dumps(row.details) for row in db.scalars(select(AuditEvent))]
    for blob in all_audits:
        assert sentinel not in blob
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in blob

    forwarded = [
        item
        for item in fake.received
        if item["rpc_method"] == "tools/call"
    ]
    assert len(forwarded) == 1
    assert forwarded[0]["headers"]["authorization"] == SYNTHETIC_BASIC
    assert forwarded[0]["headers"]["x-forwarded-for"] == "203.0.113.9, 203.0.113.50"
    assert all("origin" not in item["headers"] for item in fake.received)
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_internal_token_and_missing_credentials_are_rejected_with_synthetic_challenge(
    b2_world, monkeypatch
):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", "internal-shared-token")
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("203.0.113.7", 4321)),
        base_url="http://127.0.0.1:8000",
    ) as http_client:
        missing = await http_client.post(
            "/apps/mcp/", json=INIT_BODY, headers=JSON_HEADERS
        )
        assert missing.status_code == 401
        assert missing.headers["www-authenticate"] == SYNTHETIC_CHALLENGE_HEADER
        assert missing.json() == {
            "error": {"code": "unauthorized", "message": "authentication required"}
        }
        internal = await http_client.post(
            "/apps/mcp/",
            json=INIT_BODY,
            headers={**JSON_HEADERS, "Authorization": "Bearer internal-shared-token"},
        )
        assert internal.status_code == 401
        assert internal.headers["www-authenticate"] == SYNTHETIC_CHALLENGE_HEADER
        assert internal.json() == missing.json()
    # Neither rejection reaches the upstream (the internal token is refused
    # locally and never forwarded as a Nextcloud credential); no catalog build
    # (tools/list) or tool call happens either.
    assert fake.received == []
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_unmatched_capabilities_are_rejected_without_reaching_upstream(
    b2_world, engine, monkeypatch
):
    """Issue #113: writes are gated (not refused at the surface); still refused
    pre-task, without any upstream call: unpublished tools, capabilities
    outside the session's allowed set, and a non-boolean confirm flag."""
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        unpublished = await session.call_tool("files_read", {"path": "/synthetic"})
        assert unpublished.is_error is True
        assert _tool_error_code(unpublished) == "capability_not_granted"
        unauthorized_module = await session.call_tool("logs_list", {})
        assert unauthorized_module.is_error is True
        assert _tool_error_code(unauthorized_module) == "capability_not_granted"
        bad_confirm = await session.call_tool(
            "files_mkdir", {"path": "/synthetic", "confirm": "yes"}
        )
        assert bad_confirm.is_error is True
        assert _tool_error_code(bad_confirm) == "confirm_flag_invalid"
    assert not any(item["rpc_method"] == "tools/call" for item in fake.received)
    with Session(engine) as db:
        assert list(db.scalars(select(Task))) == []
    denial_audits = _audit_rows(engine, "nextcloud.tool_call.denied")
    assert {row.details["outcome_code"] for row in denial_audits} == {
        "capability_not_granted",
        "confirm_flag_invalid",
    }
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_client_asserted_identity_and_scope_are_rejected(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        identity = await session.call_tool(
            "files_list",
            {"path": "/x", "nested": {"principal_id": "prin_0001"}, "owner": "prin_0002"},
        )
        assert identity.is_error is True
        assert _tool_error_code(identity) == "identity_unverified"

        scope_attr = await session.call_tool(
            "files_list",
            {"path": "/x", "resource_scope": {"scope_type": "connector"}},
        )
        assert scope_attr.is_error is True
        assert _tool_error_code(scope_attr) == "resource_scope_denied"

        connectors = await session.call_tool(
            "files_list", {"path": "/x", "connector_ids": ["conn_other"]}
        )
        assert connectors.is_error is True
        assert _tool_error_code(connectors) == "resource_scope_denied"

        classifications = await session.call_tool(
            "files_list", {"path": "/x", "data_classifications": ["restricted"]}
        )
        assert classifications.is_error is True
        assert _tool_error_code(classifications) == "resource_scope_denied"

        approval = await session.call_tool(
            "files_list", {"path": "/x", "approver": "prin_0003"}
        )
        assert approval.is_error is True
        assert _tool_error_code(approval) == "identity_unverified"
    assert not any(item["rpc_method"] == "tools/call" for item in fake.received)
    with Session(engine) as db:
        assert list(db.scalars(select(Task))) == []
    codes = [row.details["outcome_code"] for row in _audit_rows(engine, "nextcloud.tool_call.denied")]
    assert codes.count("identity_unverified") == 2
    assert codes.count("resource_scope_denied") == 3
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_misconfigured_data_classification_is_denied_as_resource_scope(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    monkeypatch.setenv(
        "AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS",
        "public,internal,confidential,restricted",
    )
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert _tool_error_code(result) == "resource_scope_denied"
    assert not any(item["rpc_method"] == "tools/call" for item in fake.received)
    with Session(engine) as db:
        assert list(db.scalars(select(Task))) == []
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_session_identity_switch_is_rejected(b2_world, engine, monkeypatch):
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=("203.0.113.11", 4321)),
            base_url="http://127.0.0.1:8000",
        ) as http_client:
            init = await http_client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={**JSON_HEADERS, **B2_BASIC},
            )
            assert init.status_code == 200, init.text
            session_id = init.headers["mcp-session-id"]
            assert session_id
            session_headers = {
                **JSON_HEADERS,
                **B2_BASIC,
                "mcp-session-id": session_id,
            }
            initialized = await http_client.post(
                "/apps/mcp/", json=INITIALIZED_BODY, headers=session_headers
            )
            assert initialized.status_code in {200, 202}
            listed = await http_client.post(
                "/apps/mcp/",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers=session_headers,
            )
            assert listed.status_code == 200, listed.text
            assert "files_list" in listed.text

            # Same session id, different (valid) Nextcloud credential/subject.
            fake.accepted_authorization = "Bearer synthetic-second-token"
            fake.user_id = "synthetic-second"
            switched = await http_client.post(
                "/apps/mcp/",
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                headers={
                    **JSON_HEADERS,
                    "Authorization": "Bearer synthetic-second-token",
                    "mcp-session-id": session_id,
                },
            )
            assert switched.status_code == 401
            assert switched.headers["www-authenticate"] == SYNTHETIC_CHALLENGE_HEADER
            assert switched.json()["error"]["code"] == "session_identity_mismatch"
            assert "files_list" not in switched.text
    with Session(engine) as db:
        assert list(db.scalars(select(Task))) == []
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_revoked_unverified_unbound_and_inactive_bindings_are_uniform_401(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    expected_reasons: list[str] = []

    async def attempt(client_port: int) -> httpx2.Response:
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=("203.0.113.30", client_port)),
            base_url="http://127.0.0.1:8000",
        ) as http_client:
            return await http_client.post(
                "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
            )

    def bindings():
        with Session(engine) as db:
            return list(db.scalars(select(EmployeeChannelBinding)))

    # 1) revoked binding
    with Session(engine) as db:
        binding = db.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.external_user_id == SYNTHETIC_UID
            )
        )
        binding.status = "revoked"
        db.commit()
    expected_reasons.append("revoked")
    first = await attempt(4001)

    # 2) unverified binding
    with Session(engine) as db:
        binding = db.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.external_user_id == SYNTHETIC_UID
            )
        )
        binding.status = "active"
        binding.verified_at = None
        db.commit()
    expected_reasons.append("unverified")
    second = await attempt(4002)

    # 3) unbound uid (upstream verifies a uid with no binding)
    with Session(engine) as db:
        binding = db.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.external_user_id == SYNTHETIC_UID
            )
        )
        binding.verified_at = datetime.now(UTC)
        db.commit()
    fake.user_id = "synthetic-unbound"
    expected_reasons.append("unbound")
    third = await attempt(4003)

    # 4) inactive employee (binding is active and verified)
    fake.user_id = SYNTHETIC_UID
    with Session(engine) as db:
        employee = db.get(type(b2_world.org.employee), b2_world.org.employee.id)
        employee.status = "inactive"
        db.commit()
    expected_reasons.append("employee_inactive")
    fourth = await attempt(4004)

    for response in (first, second, third, fourth):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == SYNTHETIC_CHALLENGE_HEADER
        assert response.json() == {
            "error": {"code": "unauthorized", "message": "authentication required"}
        }
    reasons = _rejection_reasons(engine)
    for reason in expected_reasons:
        assert reason in reasons, reasons
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_upstream_unavailable_returns_503_and_audits(b2_world, engine, monkeypatch):
    _base_env(monkeypatch)
    fake = FakeUpstream(force_status_by_method={"initialize": [503]})
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("203.0.113.8", 4321)),
        base_url="http://127.0.0.1:8000",
    ) as http_client:
        response = await http_client.post(
            "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
        )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable"
    assert response.headers.get("retry-after") == "1"
    assert "upstream_unavailable" in _rejection_reasons(engine)
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_forwarded_401_and_403_preserve_challenge_and_strip_cookie(
    b2_world, engine, monkeypatch
):
    for status in (401, 403):
        _base_env(monkeypatch)
        fake = ChallengeOnToolCallUpstream(fail_status=status)
        adapter = make_adapter(fake)
        app = _app(monkeypatch, adapter)
        async with app.router.lifespan_context(app):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app, client=("203.0.113.12", 4321)),
                base_url="http://127.0.0.1:8000",
            ) as http_client:
                init = await http_client.post(
                    "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
                )
                session_id = init.headers["mcp-session-id"]
                headers = {
                    **JSON_HEADERS,
                    **B2_BASIC,
                    "mcp-session-id": session_id,
                }
                await http_client.post("/apps/mcp/", json=INITIALIZED_BODY, headers=headers)
                called = await http_client.post(
                    "/apps/mcp/",
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "files_list", "arguments": {"path": "/x"}},
                    },
                    headers=headers,
                )
        assert called.status_code == status, called.text
        assert called.headers["www-authenticate"] == SYNTHETIC_CHALLENGE
        assert "set-cookie" not in called.headers
        assert SYNTHETIC_SET_COOKIE not in str(called.headers)
        body = called.json()
        assert body["error"]["code"] == ("unauthorized" if status == 401 else "forbidden")
        with Session(engine) as db:
            task = db.scalar(select(Task))
            assert task is not None and task.state == "failed"
        audits = _audit_rows(engine, "nextcloud.tool_call")
        assert audits[-1].details["outcome_code"] == (
            "upstream_unauthorized" if status == 401 else "upstream_forbidden"
        )
        await adapter.aclose()


@pytest.mark.anyio
async def test_b2_upstream_business_errors_timeouts_and_oversize_map_task_state(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)

    # (a) HTTP 200 + isError=true forwarded in-band; task failed.
    fake = FakeUpstream(tool_behaviors={"files_list": "is_error"})
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert "synthetic business error" in _tool_text(result)
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.state == "failed"
    audit = _audit_rows(engine, "nextcloud.tool_call")[-1]
    assert audit.details["outcome_code"] == "upstream_tool_error"
    assert "synthetic business error" not in json.dumps(audit.details)
    await adapter.aclose()

    # (b) JSON-RPC error is a failure, not a success.
    reset_task_state(engine)
    with Session(engine) as db:
        seed_permission_catalog(db)
    # Rebuild world data after reset because reset truncates org rows.
    with Session(engine) as db:
        org = make_org(db)
        admin = resolve_employee_principal(db, employee_id=org.admin.id)
        publish_initial_policy(db, admin, version="1.0.0")
        publish_catalog_capabilities(
            db,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.read@1.4.0",
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.create.preview@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
                "nextcloud.files.share@1.4.0",
                "nextcloud.files.link@1.4.0",
            ),
        )
        db.add(
            EmployeeChannelBinding(
                employee_id=org.employee.id,
                channel_type="nextcloud",
                external_user_id=SYNTHETIC_UID,
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        db.commit()
    fake = FakeUpstream(tool_behaviors={"files_list": "jsonrpc_error"})
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert _tool_error_code(result) == "upstream_jsonrpc_error"
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.state == "failed"
    assert _audit_rows(engine, "nextcloud.tool_call")[-1].details["outcome_code"] == (
        "upstream_jsonrpc_error"
    )
    await adapter.aclose()

    # (c) timeout → task timed_out, stable error code, no retry.
    reset_task_state(engine)
    with Session(engine) as db:
        seed_permission_catalog(db)
        org = make_org(db)
        admin = resolve_employee_principal(db, employee_id=org.admin.id)
        publish_initial_policy(db, admin, version="1.0.0")
        publish_catalog_capabilities(
            db,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.read@1.4.0",
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.create.preview@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
                "nextcloud.files.share@1.4.0",
                "nextcloud.files.link@1.4.0",
            ),
        )
        db.add(
            EmployeeChannelBinding(
                employee_id=org.employee.id,
                channel_type="nextcloud",
                external_user_id=SYNTHETIC_UID,
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        db.commit()
    fake = FakeUpstream()
    adapter = make_timeout_on_call_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert _tool_error_code(result) == "upstream_timeout"
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.state == "timed_out"
    audit = _audit_rows(engine, "nextcloud.tool_call")[-1]
    assert audit.details["outcome_code"] == "upstream_timeout"
    assert adapter._synthetic_tool_calls.calls == 1  # never retried
    await adapter.aclose()

    # (d) oversize tool response → stable error code, audit, task failed.
    reset_task_state(engine)
    with Session(engine) as db:
        seed_permission_catalog(db)
        org = make_org(db)
        admin = resolve_employee_principal(db, employee_id=org.admin.id)
        publish_initial_policy(db, admin, version="1.0.0")
        publish_catalog_capabilities(
            db,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.read@1.4.0",
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.create.preview@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
                "nextcloud.files.share@1.4.0",
                "nextcloud.files.link@1.4.0",
            ),
        )
        db.add(
            EmployeeChannelBinding(
                employee_id=org.employee.id,
                channel_type="nextcloud",
                external_user_id=SYNTHETIC_UID,
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        db.commit()
    fake = OversizeToolCallUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert _tool_error_code(result) == "upstream_response_too_large"
    assert len(_tool_text(result)) < 500
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.state == "failed"
    assert _audit_rows(engine, "nextcloud.tool_call")[-1].details["outcome_code"] == (
        "upstream_response_too_large"
    )
    await adapter.aclose()

    # (e) connection drop during forwarding → task failed, one attempt only.
    reset_task_state(engine)
    with Session(engine) as db:
        seed_permission_catalog(db)
        org = make_org(db)
        admin = resolve_employee_principal(db, employee_id=org.admin.id)
        publish_initial_policy(db, admin, version="1.0.0")
        publish_catalog_capabilities(
            db,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.read@1.4.0",
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.create.preview@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
                "nextcloud.files.share@1.4.0",
                "nextcloud.files.link@1.4.0",
            ),
        )
        db.add(
            EmployeeChannelBinding(
                employee_id=org.employee.id,
                channel_type="nextcloud",
                external_user_id=SYNTHETIC_UID,
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        db.commit()
    fake = DisconnectToolCallUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is True
    assert _tool_error_code(result) == "upstream_connection_error"
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.state == "failed"
    assert len([item for item in fake.received if item["rpc_method"] == "tools/call"]) == 1
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_governed_bypass_proven_switch_clears_marker(b2_world, engine, monkeypatch):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN", "true")
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(app, headers=B2_BASIC) as session:
        result = await session.call_tool("files_list", {"path": "/x"})
    assert result.is_error is False
    with Session(engine) as db:
        task = db.scalar(select(Task))
        assert task.result["governed_bypass_possible"] is False
    assert _audit_rows(engine, "nextcloud.tool_call")[-1].details[
        "governed_bypass_possible"
    ] is False
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_upstream_unmapped_tool_fails_catalog_construction(
    b2_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = FakeUpstream(tools=[{"name": "unmapped_tool", "inputSchema": {"type": "object"}}])
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("203.0.113.13", 4321)),
        base_url="http://127.0.0.1:8000",
    ) as http_client:
        response = await http_client.post(
            "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
        )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable"
    assert "mcp-session-id" not in response.headers
    with Session(engine) as db:
        assert list(db.scalars(select(Task))) == []
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_host_not_in_allowlist_is_rejected(b2_world, monkeypatch):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "agentmgr.example.com")
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    monkeypatch.setattr(nextcloud_gateway, "build_shared_adapter", lambda: adapter)
    app = nextcloud_gateway.create_b2_app()
    reject_status: int | None = None
    reject_headers: dict[str, str] = {}
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=("203.0.113.14", 4321)),
            base_url="http://evil.example.net",
        ) as http_client:
            rejected = await http_client.post(
                "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
            )
            reject_status = rejected.status_code
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=("203.0.113.15", 4321)),
            base_url="http://agentmgr.example.com",
        ) as allowed_client:
            allowed = await allowed_client.post(
                "/apps/mcp/", json=INIT_BODY, headers={**JSON_HEADERS, **B2_BASIC}
            )
    assert reject_status != 200
    assert "mcp-session-id" not in reject_headers
    assert allowed.status_code == 200
    assert allowed.headers["mcp-session-id"]
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_rate_limit_failure_count_backoff_ban_and_recovery(
    b2_world, monkeypatch
):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD", "2")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS", "5")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS", "30")
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    now = [1000.0]
    _bind_clock(app, _fake_clock(now))
    bad_headers = {**JSON_HEADERS, "Authorization": "Bearer synthetic-wrong-token"}
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=("203.0.113.40", 4321)),
            base_url="http://127.0.0.1:8000",
        ) as http_client:
            first = await http_client.post(
                "/apps/mcp/", json=INIT_BODY, headers=bad_headers
            )
            assert first.status_code == 401
            # Backoff after the first failure (5s base delay).
            immediate = await http_client.post(
                "/apps/mcp/", json=INIT_BODY, headers=bad_headers
            )
            assert immediate.status_code == 429
            assert immediate.json()["error"]["code"] == "rate_limited"
            assert immediate.headers["retry-after"] == "5"
            now[0] += 5.1
            second = await http_client.post(
                "/apps/mcp/", json=INIT_BODY, headers=bad_headers
            )
            assert second.status_code == 401
            # Threshold reached → banned for 30s; even a valid credential is blocked.
            now[0] += 1.0
            banned = await http_client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={**JSON_HEADERS, **B2_BASIC},
            )
            assert banned.status_code == 429
            assert banned.headers["retry-after"] == "29"
            now[0] += 31.0
            recovered = await http_client.post(
                "/apps/mcp/",
                json=INIT_BODY,
                headers={**JSON_HEADERS, **B2_BASIC},
            )
            assert recovered.status_code == 200
    await adapter.aclose()


@pytest.mark.anyio
async def test_b2_per_identity_read_call_quota_window(b2_world, engine, monkeypatch):
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS", "1")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS", "60")
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    now = [2000.0]
    _bind_clock(app, _fake_clock(now))
    async with open_b2_session(app, headers=B2_BASIC) as session:
        first = await session.call_tool("files_list", {"path": "/x"})
        assert first.is_error is False
        second = await session.call_tool("files_list", {"path": "/x"})
        assert second.is_error is True
        assert _tool_error_code(second) == "rate_limited"
        now[0] += 61.0
        third = await session.call_tool("files_list", {"path": "/x"})
        assert third.is_error is False
    with Session(engine) as db:
        assert len(list(db.scalars(select(Task)))) == 2
    assert len([i for i in fake.received if i["rpc_method"] == "tools/call"]) == 2
    await adapter.aclose()


def test_auth_failure_guard_unit_backoff_ban_and_reset():
    now = [100.0]
    guard = AuthFailureGuard(lambda: now[0])
    config = B2GatewayConfig(
        resource_metadata_url=RESOURCE_METADATA_URL,
        governed_bypass_possible=True,
        data_classifications=("public",),
        rate_limit_calls=10,
        rate_limit_window_seconds=60.0,
        auth_failure_threshold=3,
        auth_backoff_seconds=2.0,
        auth_ban_seconds=20.0,
    )
    key = "src:203.0.113.1"
    guard.record_failure((key,), config)
    assert guard.wait_seconds((key,), config) == 2.0
    now[0] += 2.0
    assert guard.wait_seconds((key,), config) == 0.0
    guard.record_failure((key,), config)
    assert guard.wait_seconds((key,), config) == 4.0
    now[0] += 4.0
    guard.record_failure((key,), config)
    assert guard.wait_seconds((key,), config) == 20.0
    now[0] += 20.0
    assert guard.wait_seconds((key,), config) == 0.0  # ban elapsed resets
    guard.record_failure((key,), config)
    assert guard.wait_seconds((key,), config) == 2.0  # counted from fresh again
    guard.reset((key,))
    assert guard.wait_seconds((key,), config) == 0.0


def test_call_quota_unit_window():
    now = [50.0]
    quota = CallQuota(lambda: now[0])
    assert quota.reserve("prin_0001", limit=2, window_seconds=10.0) == 0.0
    assert quota.reserve("prin_0001", limit=2, window_seconds=10.0) == 0.0
    retry = quota.reserve("prin_0001", limit=2, window_seconds=10.0)
    assert retry == pytest.approx(10.0)
    assert quota.reserve("prin_0002", limit=2, window_seconds=10.0) == 0.0
    now[0] += 10.0
    assert quota.reserve("prin_0001", limit=2, window_seconds=10.0) == 0.0


@pytest.mark.anyio
async def test_b2_tools_list_is_company_scoped_across_organizations(
    b2_world, engine, monkeypatch
):
    """Each organisation sees its own polset_nextcloud tools; no policy fails closed."""
    _base_env(monkeypatch)
    with Session(engine) as db:
        org_b = make_org(db)
        admin_b = resolve_employee_principal(db, employee_id=org_b.admin.id)
        publish_initial_policy(db, admin_b, version="1.0.0")
        db.add(
            EmployeeChannelBinding(
                employee_id=org_b.employee.id,
                channel_type="nextcloud",
                external_user_id="synthetic-org-b",
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        org_c = make_org(db)
        db.add(
            EmployeeChannelBinding(
                employee_id=org_c.employee.id,
                channel_type="nextcloud",
                external_user_id="synthetic-org-c",
                verified_at=datetime.now(UTC),
                status="active",
            )
        )
        db.commit()

    async def _tool_names(user_id: str) -> set[str]:
        fake = FakeUpstream(user_id=user_id)
        adapter = make_adapter(fake)
        app = _app(monkeypatch, adapter)
        try:
            async with open_b2_session(app, headers=B2_BASIC) as session:
                listed = await session.list_tools()
                return {tool.name for tool in listed.tools}
        finally:
            await adapter.aclose()

    names_a = await _tool_names(SYNTHETIC_UID)
    names_b = await _tool_names("synthetic-org-b")
    names_c = await _tool_names("synthetic-org-c")

    assert {"files_list", "files_mkdir"}.issubset(names_a)
    assert {"files_list", "files_mkdir"}.issubset(names_b)
    # No published policy for org C: fail closed, governance tools only.
    assert GOVERNANCE_TOOL_NAMES.issubset(names_c)
    assert "files_list" not in names_c
    assert "files_mkdir" not in names_c
