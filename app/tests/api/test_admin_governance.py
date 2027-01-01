"""受信治理决策页面端到端测试（Issue #114；真实 PostgreSQL + TestClient）。

测试桩（不调用真实 Nextcloud）：
* 进程内假令牌端点（ASGI，经注入的 ``httpx2.AsyncClient(transport=ASGITransport,
  trust_env=False)``）；
* 桩身份回验适配器（替身实现 ``verify_identity``，返回合成 uid 或抛上游错误）；
* 所有地址用保留域名 ``nextcloud.example`` / ``agentmgr.example``，凭据值为
  合成串，仅用于断言其不出现在响应、审计、数据库或日志中。

覆盖验收标准的主要负向情形：``state`` 不符、回调重放、核验身份 ≠ 决策人、
刷新令牌不出现在任何存储 / 日志 / 审计、会话过期、CSRF、仅后台会话无核验、
仅链接、自审、payload 哈希不符、重放、TTL 过期、任务状态变化、配置缺失 fail
closed，以及 ADR §5.1 归属本 Issue 的 ⑭、⑮、⑳、㉑、㉚ 在页面入口的真实运行。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_auth import SESSION_COOKIE_NAME as ADMIN_SESSION_COOKIE_NAME
from app.api.admin_governance import get_governance_service
from app.audit.models import AuditEvent
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.identity.channel_routing import hash_channel_identity
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud import (
    IdentityVerification,
    NextcloudUpstreamError,
)
from app.security.approval import identity as approval_identity
from app.security.approval.config import TrustedPageSettings
from app.security.approval.oauth import MAX_TOKEN_RESPONSE_BYTES
from app.security.approval.service import (
    AUDIT_DECISION_REJECTED,
    AUDIT_IDENTITY_REJECTED,
    AUDIT_IDENTITY_VERIFIED,
    FLOW_COOKIE_NAME,
    TrustedGovernanceService,
)
from app.security.approval.session import (
    TRUSTED_SESSION_COOKIE_NAME,
    create_session_token,
)
from app.tasks.errors import ConfirmationError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import confirm_task, submit_task, satisfy_confirmation
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import Org, PolicyContext, make_org, publish_policy, scope as gov_scope
from app.tests.tasks.helpers import goal as task_goal

# --- 合成测试值（占位符域名与合成串；非真实凭据） ------------------------------

BASE_URL = "https://agentmgr.example"
AUTHORIZE_URL = "https://nextcloud.example/apps/mcp/oauth/authorize"
TOKEN_URL = "https://nextcloud.example/apps/mcp/oauth/token"
REDIRECT_URI = f"{BASE_URL}/admin/governance/oauth/callback"
CLIENT_ID = "agentmgr-trusted-page"
SESSION_SECRET = "trusted-page-session-secret-example-0001"
IDENTITY_SALT = "synthetic-identity-salt-example-0001"
ADMIN_TOKEN = "w1-11-test-internal-token"

SYNTHETIC_ACCESS_TOKEN = "SYNTHETIC-ACCESS-TOKEN-0001"
SYNTHETIC_REFRESH_TOKEN = "SYNTHETIC-REFRESH-TOKEN-0001"
SYNTHETIC_CODE = "SYNTHETIC-AUTH-CODE-0001"
SYNTHETIC_ARG_TOKEN = "SYNTHETIC-ARG-TOKEN-0001"
SYNTHETIC_PLAN_STATE = "SYNTHETIC-PLAN-STATE-0001"

_TABLES_TO_RESET = (
    "audit_events, task_confirmations, task_leases, task_dependencies, "
    "task_attempts, task_events, tasks, outbox_events, notifications, "
    "approval_steps, workflow_instances, execution_grants, governance_decisions, "
    "governance_delegations, governance_policy_versions, service_identity_roles, "
    "service_identities, employee_channel_bindings, employee_roles, employees, "
    "departments, companies"
)
_RESET_SQL = f"TRUNCATE TABLE {_TABLES_TO_RESET} RESTART IDENTITY CASCADE"
_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

_ALWAYS_CLEAN_ENV = (
    "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI",
    "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET",
    "AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS",
    "AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS",
    "AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS",
)


# --- 数据库夹具与外数据 -------------------------------------------------------


@pytest.fixture(scope="module")
def gov_engine(test_db_url: str):
    engine = create_engine(test_db_url)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def gov_db(gov_engine: Engine):
    with gov_engine.begin() as connection:
        connection.execute(text(_RESET_SQL))
    try:
        yield gov_engine
    finally:
        # Leave no task/confirmation rows behind: later API test modules delete
        # their own employees and would hit FK references from our tasks.
        with gov_engine.begin() as connection:
            connection.execute(text(_RESET_SQL))


@dataclass
class GovWorld:
    org: Org
    company_id: int
    admin_id: int
    policy: PolicyContext
    bindings: dict[str, EmployeeChannelBinding]
    uids: dict[str, str]
    principals: dict[str, GovernancePrincipal]


def _policy_rules() -> list[dict[str, Any]]:
    common: dict[str, Any] = {
        "allowed_execution_modes": ["governed_resource_access"],
        "allowed_scope_types": ["connector"],
        "allowed_connector_ids": ["conn_nextcloud_mcp"],
        "allowed_data_classifications": ["public", "internal", "confidential"],
        "max_calls": 1,
        "max_runtime_seconds": 300,
    }
    return [
        {
            **common,
            "rule_id": "nc_create_confirm",
            "capability": "nextcloud.*.create@*",
            "required_confirmation": True,
            "required_approval": False,
            "ttl_seconds": 900,
        },
        {
            **common,
            "rule_id": "nc_delete_dual",
            "capability": "nextcloud.*.delete@*",
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
        },
        {
            **common,
            "rule_id": "nc_edit_approve_only",
            "capability": "nextcloud.*.edit@*",
            "required_confirmation": False,
            "required_approval": True,
            "ttl_seconds": 3600,
        },
    ]


def _connector_scope() -> dict[str, Any]:
    return gov_scope(
        "connector",
        resource_ids=(),
        connector_ids=("conn_nextcloud_mcp",),
        classifications=("internal",),
    )


@pytest.fixture()
def world(gov_db: Engine) -> GovWorld:
    org_roles = {
        "requester": "employee",
        "owner": "manager",
        "approver": "finance",
        "outsider": "auditor",
    }
    with Session(gov_db) as session:
        org = make_org(session)
        policy = publish_policy(session, org, rules=_policy_rules(), hard_denies=[])
        publish_catalog_capabilities(
            session,
            company_id=org.company.id,
            approver_employee_id=org.admin.id,
            capabilities=(
                "nextcloud.files.create@1.4.0",
                "nextcloud.files.delete@1.4.0",
                "nextcloud.files.edit@1.4.0",
            ),
        )
        employees = {
            "requester": org.employee,
            "owner": org.manager,
            "approver": org.finance,
            "outsider": org.auditor,
        }
        bindings: dict[str, EmployeeChannelBinding] = {}
        uids: dict[str, str] = {}
        now = datetime.now(timezone.utc)
        for role_name, employee in employees.items():
            uid = f"nc-synthetic-{role_name}-{employee.id}"
            binding = EmployeeChannelBinding(
                employee_id=employee.id,
                channel_type="nextcloud",
                external_user_id=uid,
                status="active",
                verified_at=now,
            )
            session.add(binding)
            session.flush()
            bindings[role_name] = binding
            uids[role_name] = uid
        session.commit()
        principals = {
            role_name: resolve_employee_principal(session, employee_id=employee.id)
            for role_name, employee in employees.items()
        }
        # Detach plain values for assertions outside the closed session.
        company_id = org.company.id
        admin_id = org.admin.id
        binding_ids = {role_name: b.id for role_name, b in bindings.items()}
    binding_proxies = {
        role_name: type("BindingRef", (), {"id": binding_ids[role_name]})()
        for role_name in binding_ids
    }
    return GovWorld(
        org=org,
        company_id=company_id,
        admin_id=admin_id,
        policy=policy,
        bindings=binding_proxies,  # type: ignore[arg-type]
        uids=uids,
        principals=principals,
    )


# --- 任务构造辅助 -------------------------------------------------------------


def _create_task(
    engine: Engine,
    world: GovWorld,
    *,
    key: str,
    capability: str,
    tool: str,
    arguments: dict[str, Any] | None = None,
    bind_to: str | None = "requester",
    channel_binding: dict[str, Any] | None = None,
    sla: dict[str, Any] | None = None,
    drop_binding: bool = False,
    tool_key: str = "tool",
) -> tuple[str, str | None]:
    payload = {
        tool_key: tool,
        "confirm": True,
        "plan_state": SYNTHETIC_PLAN_STATE,
        "arguments": {
            "path": "/Team/Reports/synthetic-plan.pdf",
            "confirm": True,
            "token": SYNTHETIC_ARG_TOKEN,
            **(arguments or {}),
        },
    }
    with Session(engine, expire_on_commit=False) as session:
        requester = resolve_employee_principal(session, employee_id=world.org.employee.id)
        owner = resolve_employee_principal(session, employee_id=world.org.manager.id)
        approver = resolve_employee_principal(session, employee_id=world.org.finance.id)
        task = submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            assignee=requester,
            approver=approver,
            idempotency_key=f"idem_{key}",
            goal=task_goal(summary=f"受信页面测试任务 {key}（合成数据）"),
            resource_scope=_connector_scope(),
            requested_capabilities=[capability],
            policy_set_id=world.policy.policy_set_id,
            execution_mode="governed_resource_access",
            payload=payload,
            sla=sla if sla is not None else {"confirmation_channel": "web"},
            max_calls=1,
            max_runtime_seconds=300,
        )
        session.flush()
        confirmation: TaskConfirmation | None = None
        if task.state == "awaiting_confirmation":
            confirmation = session.scalar(
                select(TaskConfirmation)
                .where(
                    TaskConfirmation.task_id == task.task_id,
                    TaskConfirmation.status == "pending",
                )
                .order_by(TaskConfirmation.id)
            )
            assert confirmation is not None
            if channel_binding is not None:
                confirmation.channel_binding = channel_binding
            elif drop_binding:
                # Issue #113 auto-binds every web-channel confirmation minted
                # through the service; an omitted-binding confirmation can now
                # only be constructed explicitly (defence in depth under test).
                confirmation.channel_binding = None
            elif bind_to is not None:
                confirmation.channel_binding = {
                    "channel": "web",
                    "channel_identity_ref": approval_identity.channel_identity_ref_for_binding(
                        world.bindings[bind_to].id
                    ),
                }
        session.commit()
        return task.task_id, (
            confirmation.confirmation_id if confirmation is not None else None
        )


def _confirm_task(
    engine: Engine,
    world: GovWorld,
    *,
    key: str,
    capability: str = "nextcloud.files.create@1.4.0",
    tool: str = "files_upload",
    bind_to: str | None = "requester",
    channel_binding: dict[str, Any] | None = None,
    arguments: dict[str, Any] | None = None,
    drop_binding: bool = False,
    tool_key: str = "tool",
) -> tuple[str, str]:
    task_id, confirmation_id = _create_task(
        engine,
        world,
        key=key,
        capability=capability,
        tool=tool,
        arguments=arguments,
        bind_to=bind_to,
        channel_binding=channel_binding,
        sla={"confirmation_channel": "web"},
        drop_binding=drop_binding,
        tool_key=tool_key,
    )
    assert confirmation_id is not None
    return task_id, confirmation_id


def _approval_task(
    engine: Engine,
    world: GovWorld,
    *,
    key: str,
    capability: str = "nextcloud.files.edit@1.4.0",
    tool: str = "files_edit",
) -> str:
    task_id, confirmation_id = _create_task(
        engine,
        world,
        key=key,
        capability=capability,
        tool=tool,
        bind_to=None,
        sla={},
        arguments={"etag": "synthetic-etag-0001"},
    )
    assert confirmation_id is None
    return task_id


def _task_state(engine: Engine, task_id: str) -> dict[str, Any]:
    with Session(engine) as session:
        task = session.scalar(select(Task).where(Task.task_id == task_id))
        assert task is not None
        return {
            "state": task.state,
            "payload_hash": task.payload_hash,
            "confirmation_ref": dict(task.confirmation_ref or {}),
            "approval_ref": dict(task.approval_ref or {}),
            "grant_id": task.grant_id,
            "stop_confirmed": task.stop_confirmed,
            "approver_employee_id": task.approver_employee_id,
            "approver_principal_id": task.approver_principal_id,
        }


def _confirmation_state(engine: Engine, confirmation_id: str) -> dict[str, Any]:
    with Session(engine) as session:
        row = session.scalar(
            select(TaskConfirmation).where(
                TaskConfirmation.confirmation_id == confirmation_id
            )
        )
        assert row is not None
        return {
            "status": row.status,
            "confirmed_by": row.confirmed_by_principal_id,
            "channel_binding": row.channel_binding,
            "payload_hash": row.payload_hash,
            "expires_at": row.expires_at,
        }


def _audit_events(engine: Engine, *, action: str | None = None, task_id: str | None = None) -> list[dict[str, Any]]:
    with Session(engine) as session:
        stmt = select(AuditEvent).order_by(AuditEvent.id)
        if action is not None:
            stmt = stmt.where(AuditEvent.action == action)
        rows = session.scalars(stmt).all()
        events = [
            {
                "actor_id": row.actor_id,
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "details": dict(row.details or {}),
            }
            for row in rows
        ]
    if task_id is not None:
        events = [
            event
            for event in events
            if event["resource_id"] == task_id
            or event["details"].get("task_id") == task_id
        ]
    return events


def _db_text_dump(engine: Engine) -> str:
    tables = (
        "audit_events",
        "tasks",
        "task_confirmations",
        "task_events",
        "task_attempts",
        "task_leases",
        "outbox_events",
        "notifications",
        "governance_decisions",
        "execution_grants",
        "approval_steps",
        "workflow_instances",
    )
    chunks: list[str] = []
    with engine.connect() as connection:
        for table in tables:
            value = connection.execute(
                text(f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t")
            ).scalar_one()
            chunks.append(str(value or ""))
    return "\n".join(chunks)


# --- 假令牌端点与桩适配器 -----------------------------------------------------


class FakeTokenEndpoint:
    """进程内 ASGI 假令牌端点：记录请求表单并按 mode 返回合成响应。"""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.mode = "ok"
        self.access_token = SYNTHETIC_ACCESS_TOKEN
        self.refresh_token = SYNTHETIC_REFRESH_TOKEN
        self.status_code = 200
        self.raw_body: bytes | None = None
        self.json_body: dict[str, Any] | None = None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        self.calls.append(
            {
                "method": scope.get("method"),
                "path": scope.get("path"),
                "headers": {
                    key.decode("latin-1").lower(): value.decode("latin-1")
                    for key, value in scope.get("headers", [])
                },
                "form": parse_qs(body.decode("ascii")),
                "raw": body,
            }
        )
        if self.mode == "ok":
            status = 200
            payload = json.dumps(
                {
                    "access_token": self.access_token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": self.refresh_token,
                    "scope": "mcp",
                }
            ).encode("utf-8")
        elif self.mode == "error":
            status = 400
            payload = json.dumps(
                {
                    "error": "invalid_grant",
                    "error_description": "SYNTHETIC-ERROR-DESCRIPTION",
                }
            ).encode("utf-8")
        elif self.mode == "server_error":
            status = 500
            payload = b"SYNTHETIC-SERVER-ERROR-BODY"
        elif self.mode == "bad_json":
            status = 200
            payload = b"this-is-not-json"
        elif self.mode == "oversized":
            status = 200
            payload = b"{" + b" " * (MAX_TOKEN_RESPONSE_BYTES + 10) + b"}"
        else:  # pragma: no cover - defensive
            status = 500
            payload = b""
        if self.raw_body is not None:
            payload = self.raw_body
        if self.json_body is not None:
            payload = json.dumps(self.json_body).encode("utf-8")
        if self.status_code != 200 and self.mode == "ok":
            status = self.status_code
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": payload})


class StubAdapter:
    """桩身份回验适配器：捕获 Authorization 头，返回合成 uid 或抛稳定上游错误。"""

    def __init__(self, uid: str) -> None:
        self.uid = uid
        self.calls: list[dict[str, Any]] = []
        self.error: Exception | None = None

    async def verify_identity(
        self, credentials: Any, *, client_addr: str | None = None, forwarded_for: str | None = None
    ) -> IdentityVerification:
        self.calls.append(
            {
                "scheme": credentials.scheme,
                "authorization": credentials.secret,
                "client_addr": client_addr,
                "forwarded_for": forwarded_for,
            }
        )
        if self.error is not None:
            raise self.error
        return IdentityVerification(uid=self.uid, verified_at=0.0)


# --- 测试客户端与流程辅助 -----------------------------------------------------


@dataclass
class Harness:
    app: Any
    client: TestClient
    service: TrustedGovernanceService
    settings: TrustedPageSettings
    token_endpoint: FakeTokenEndpoint
    adapter: StubAdapter

    def new_client(self) -> TestClient:
        return TestClient(self.app, base_url=BASE_URL, follow_redirects=False)


@pytest.fixture()
def harness(gov_db: Engine, monkeypatch: pytest.MonkeyPatch):
    for name in _ALWAYS_CLEAN_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", ADMIN_TOKEN)
    monkeypatch.setenv("AJAIMGR_B1_ALLOWED_HOSTS", "agentmgr.example")
    monkeypatch.setenv("AJAIMGR_IDENTITY_HASH_SALT", IDENTITY_SALT)
    token_endpoint = FakeTokenEndpoint()
    adapter = StubAdapter(uid="")
    settings = TrustedPageSettings(
        authorize_url=AUTHORIZE_URL,
        token_url=TOKEN_URL,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        session_secret=SESSION_SECRET,
        session_ttl_seconds=600,
        state_ttl_seconds=300,
        token_timeout_seconds=5.0,
    )
    service = TrustedGovernanceService(
        settings=settings,
        adapter=adapter,
        token_transport=httpx2.ASGITransport(app=token_endpoint),
    )
    from app.api.app import create_app

    app = create_app()
    app.dependency_overrides[get_governance_service] = lambda: service
    with TestClient(app, base_url=BASE_URL, follow_redirects=False) as client:
        yield Harness(
            app=app,
            client=client,
            service=service,
            settings=settings,
            token_endpoint=token_endpoint,
            adapter=adapter,
        )


def _start_verify(
    client: TestClient, task_id: str, confirmation_id: str | None = None
) -> tuple[str, dict[str, list[str]], str]:
    params: dict[str, str] = {"task_id": task_id}
    if confirmation_id is not None:
        params["confirmation_id"] = confirmation_id
    response = client.get("/admin/governance/verify", params=params)
    assert response.status_code == 303, response.text
    location = response.headers["location"]
    parts = urlsplit(location)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == AUTHORIZE_URL
    query = parse_qs(parts.query)
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT_ID]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["scope"] == ["mcp"]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    assert "offline_access" not in location
    assert "client_secret" not in query
    assert client.cookies.get(FLOW_COOKIE_NAME) is not None
    return location, query, response.headers.get("referrer-policy", "")


def _callback(
    client: TestClient,
    *,
    state: str | None,
    code: str | None = SYNTHETIC_CODE,
    error: str | None = None,
):
    params: dict[str, str] = {}
    if state is not None:
        params["state"] = state
    if code is not None:
        params["code"] = code
    if error is not None:
        params["error"] = error
    return client.get("/admin/governance/oauth/callback", params=params)


def _complete_flow(
    harness: Harness,
    client: TestClient,
    world: GovWorld,
    *,
    task_id: str,
    confirmation_id: str | None,
    actor: str,
):
    location, query, referrer_policy = _start_verify(client, task_id, confirmation_id)
    assert referrer_policy == "no-referrer"
    harness.adapter.uid = world.uids[actor]
    response = _callback(client, state=query["state"][0])
    assert response.status_code == 303, response.text
    assert response.headers.get("cache-control") == "no-store"
    assert response.headers.get("referrer-policy") == "no-referrer"
    assert TRUSTED_SESSION_COOKIE_NAME in client.cookies
    return response


def _csrf_token(html: str) -> str:
    match = _CSRF_RE.search(html)
    assert match is not None, html[:500]
    return match.group(1)


def _post_confirm(client: TestClient, task_id: str, confirmation_id: str, csrf_token: str):
    return client.post(
        f"/admin/governance/tasks/{task_id}/confirm",
        data={"confirmation_id": confirmation_id, "csrf_token": csrf_token},
    )


def _post_approve(client: TestClient, task_id: str, decision: str, csrf_token: str):
    return client.post(
        f"/admin/governance/tasks/{task_id}/approve",
        data={"decision": decision, "csrf_token": csrf_token},
    )


def _session_payload(cookie_value: str) -> dict[str, Any]:
    import base64

    body = cookie_value.split(".", 1)[0]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


# --- 测试：未认证 / 仅链接 / 仅后台会话 ---------------------------------------


def test_link_only_without_verification_cannot_view_summary_or_decide(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="link_only")
    path = f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"

    page = harness.client.get(path)
    assert page.status_code == 401
    assert "需要 Nextcloud 身份核验" in page.text
    for forbidden in ("files_upload", "/Team/Reports", SYNTHETIC_ARG_TOKEN, SYNTHETIC_PLAN_STATE):
        assert forbidden not in page.text
    assert page.headers.get("cache-control") == "no-store"

    post = _post_confirm(harness.client, task_id, confirmation_id, "not-a-token")
    assert post.status_code == 401
    assert post.headers.get("x-governance-reason") is None
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
    assert _audit_events(gov_db, action=AUDIT_DECISION_REJECTED) == []

    # A link alone can start OAuth, but still cannot open the task without completing verification.
    _start_verify(harness.client, task_id, confirmation_id)
    still_locked = harness.client.get(path)
    assert still_locked.status_code == 401
    assert "files_upload" not in still_locked.text

    # A callback from a different browser (no flow cookie) is rejected and does not issue a session.
    other = harness.new_client()
    location, query, _ = _start_verify(other, task_id, confirmation_id)
    other.cookies.clear()
    stolen_state = parse_qs(urlsplit(location).query)["state"][0]
    replay = _callback(other, state=stolen_state)
    assert replay.status_code == 400
    assert "身份核验已失效" in replay.text
    assert TRUSTED_SESSION_COOKIE_NAME not in other.cookies
    assert harness.token_endpoint.calls == []
    assert harness.adapter.calls == []


def _admin_login(client: TestClient, employee_no: str) -> str:
    response = client.post(
        "/admin/login",
        data={"token": ADMIN_TOKEN, "employee_no": employee_no},
    )
    assert response.status_code == 303, response.text
    cookie = response.cookies.get(ADMIN_SESSION_COOKIE_NAME)
    assert cookie
    return cookie


def test_admin_session_alone_cannot_view_summary_or_submit_decision(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="admin_only")
    admin_cookie = _admin_login(harness.client, world.org.employee.employee_no)
    assert SESSION_COOKIE_NAME_OK(admin_cookie)
    assert harness.client.get("/admin").status_code == 200

    path = f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    page = harness.client.get(path)
    assert page.status_code == 401
    assert "需要 Nextcloud 身份核验" in page.text
    assert "files_upload" not in page.text

    post = _post_confirm(harness.client, task_id, confirmation_id, "whatever")
    assert post.status_code == 401
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"

    # Even presenting the admin cookie value under the trusted cookie name is rejected.
    forged = harness.new_client()
    forged.cookies.set(TRUSTED_SESSION_COOKIE_NAME, admin_cookie)
    assert forged.get(path).status_code == 401
    assert _post_confirm(forged, task_id, confirmation_id, "whatever").status_code == 401
    assert _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED) == []


def SESSION_COOKIE_NAME_OK(value: str) -> bool:  # noqa: N802 - tiny readability helper
    return isinstance(value, str) and len(value) > 10


# --- 测试：正向上游核验 + 确认（含摘要、提示、审计） ---------------------------


def test_positive_confirmation_flow_summary_prompt_and_audit(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="positive_confirm")
    location, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    state = query["state"][0]
    harness.adapter.uid = world.uids["requester"]

    callback = _callback(harness.client, state=state)
    assert callback.status_code == 303
    assert callback.headers["location"] == (
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    set_cookie = "; ".join(callback.headers.get_list("set-cookie")).lower()
    assert TRUSTED_SESSION_COOKIE_NAME in set_cookie
    assert "httponly" in set_cookie
    assert "secure" in set_cookie
    assert "samesite=strict" in set_cookie
    assert "path=/admin/governance" in set_cookie
    assert "max-age=600" in set_cookie
    assert FLOW_COOKIE_NAME in set_cookie  # deleted flow cookie
    session_cookie = harness.client.cookies.get(TRUSTED_SESSION_COOKIE_NAME)
    assert session_cookie
    assert SYNTHETIC_ACCESS_TOKEN not in session_cookie
    assert SYNTHETIC_REFRESH_TOKEN not in session_cookie
    payload = _session_payload(session_cookie)
    assert set(payload) == {"sub", "prin", "bid", "iat", "exp"}
    assert payload["sub"] == world.org.employee.id
    assert payload["bid"] == world.bindings["requester"].id
    assert payload["exp"] - payload["iat"] == 600

    # Token endpoint: public client + PKCE, no client secret, no scope/offline_access.
    assert len(harness.token_endpoint.calls) == 1
    form = harness.token_endpoint.calls[0]["form"]
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == [SYNTHETIC_CODE]
    assert form["redirect_uri"] == [REDIRECT_URI]
    assert form["client_id"] == [CLIENT_ID]
    assert len(form["code_verifier"]) == 1
    assert "client_secret" not in form
    assert "scope" not in form
    assert "offline_access" not in harness.token_endpoint.calls[0]["raw"].decode()

    # Exactly one re-verification with the bearer access token.
    assert len(harness.adapter.calls) == 1
    assert harness.adapter.calls[0]["authorization"] == f"Bearer {SYNTHETIC_ACCESS_TOKEN}"
    assert harness.adapter.calls[0]["scheme"] == "Bearer"

    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    assert page.status_code == 200
    assert "操作摘要" in page.text
    assert "files_upload" in page.text
    assert "create" in page.text
    assert "/Team/Reports/synthetic-plan.pdf" in page.text
    assert _task_state(gov_db, task_id)["payload_hash"] in page.text
    assert "Your connected clients" in page.text
    assert "Revoke" in page.text
    assert "AgentMgr 不代为撤销" in page.text
    assert "（已隐藏）" in page.text
    assert SYNTHETIC_ARG_TOKEN not in page.text
    assert SYNTHETIC_PLAN_STATE not in page.text
    assert SYNTHETIC_ACCESS_TOKEN not in page.text
    assert SYNTHETIC_REFRESH_TOKEN not in page.text
    csrf = _csrf_token(page.text)

    confirmed = _post_confirm(harness.client, task_id, confirmation_id, csrf)
    assert confirmed.status_code == 303, confirmed.text
    assert confirmed.headers["location"] == (
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    state_after = _task_state(gov_db, task_id)
    assert state_after["state"] == "queued"
    assert state_after["grant_id"] is not None
    confirmation = _confirmation_state(gov_db, confirmation_id)
    assert confirmation["status"] == "satisfied"
    assert confirmation["confirmed_by"] == world.principals["requester"].principal_id

    after_page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    assert after_page.status_code == 200
    assert "当前无需决定" in after_page.text
    assert f"任务当前状态为 queued" in after_page.text
    assert "Your connected clients" in after_page.text

    # Audit: identity proof is its own event; the successful decision reuses service audit.
    identity_events = _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED)
    assert len(identity_events) == 1
    identity_event = identity_events[0]
    assert identity_event["actor_id"] == world.org.employee.id
    assert identity_event["resource_type"] == "governance_trusted_page"
    assert identity_event["resource_id"] == world.principals["requester"].principal_id
    assert set(identity_event["details"]) == {"method", "employee_ref", "identity_hash"}
    assert identity_event["details"]["method"] == "nextcloud_oauth_pkce_s256"
    assert identity_event["details"]["employee_ref"] == world.principals["requester"].principal_id
    expected_hash = hash_channel_identity("nextcloud", world.uids["requester"])
    assert identity_event["details"]["identity_hash"] == expected_hash
    assert world.uids["requester"] not in json.dumps(identity_event)

    satisfied = _audit_events(gov_db, action="task.confirmation.satisfied")
    assert len(satisfied) == 1
    assert satisfied[0]["actor_id"] == world.org.employee.id
    assert satisfied[0]["resource_id"] == task_id
    assert _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED) == []
    assert _audit_events(gov_db, action=AUDIT_DECISION_REJECTED) == []
    # No page-level duplicate "success decision" event.
    page_actions = [
        event["action"]
        for event in _audit_events(gov_db)
        if event["action"].startswith("governance.trusted_page.")
    ]
    assert page_actions == [AUDIT_IDENTITY_VERIFIED]


@pytest.mark.parametrize("count", [5, 151])
def test_confirmation_page_shows_every_target_or_refuses(
    harness: Harness,
    world: GovWorld,
    gov_db: Engine,
    caplog: pytest.LogCaptureFixture,
    count: int,
) -> None:
    capability = "nextcloud.talk.create@1.4.0"
    with Session(gov_db) as session:
        publish_catalog_capabilities(
            session,
            company_id=world.company_id,
            approver_employee_id=world.admin_id,
            capabilities=(capability,),
        )
        session.commit()
    participants = [f"synthetic-target-{index:03d}" for index in range(count)]
    task_id, confirmation_id = _confirm_task(
        gov_db,
        world,
        key=f"targets_{count}",
        capability=capability,
        tool="talk_create_group",
        tool_key="tool_name",
        arguments={"participants": participants},
    )
    caplog.set_level(logging.DEBUG)
    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=task_id,
        confirmation_id=confirmation_id,
        actor="requester",
    )
    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )

    if count == 5:
        assert page.status_code == 200
        assert all(f">{value}</li>" in page.text for value in participants)
        confirmed = _post_confirm(
            harness.client, task_id, confirmation_id, _csrf_token(page.text)
        )
        assert confirmed.status_code == 303, confirmed.text
    else:
        assert page.status_code == 409
        assert "无法完整展示发送对象" in page.text
        assert "synthetic-target-" not in page.text
        assert _CSRF_RE.search(page.text) is None
        assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
    assert "synthetic-target-" not in caplog.text
    assert "synthetic-target-" not in json.dumps(_audit_events(gov_db), default=str)


def test_accountable_owner_can_satisfy_confirmation_bound_to_owner_binding(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(
        gov_db, world, key="owner_confirm", bind_to="owner"
    )
    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=task_id,
        confirmation_id=confirmation_id,
        actor="owner",
    )
    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    assert page.status_code == 200
    assert "确认执行" in page.text
    accepted = _post_confirm(
        harness.client, task_id, confirmation_id, _csrf_token(page.text)
    )
    assert accepted.status_code == 303
    assert _task_state(gov_db, task_id)["state"] == "queued"
    confirmation = _confirmation_state(gov_db, confirmation_id)
    assert confirmation["status"] == "satisfied"
    assert confirmation["confirmed_by"] == world.principals["owner"].principal_id
    identity_events = _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED)
    assert [event["actor_id"] for event in identity_events] == [world.org.manager.id]
    satisfied = _audit_events(gov_db, action="task.confirmation.satisfied")
    assert [event["actor_id"] for event in satisfied] == [world.org.manager.id]


# --- 测试：state 不符 / 回调重放 ----------------------------------------------


def test_oauth_state_mismatch_and_callback_replay_are_rejected(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="state_replay")
    harness.adapter.uid = world.uids["requester"]

    # Wrong state does not consume the genuine state and issues no session.
    _, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    genuine_state = query["state"][0]
    wrong = _callback(harness.client, state="wrong-state-example-0001")
    assert wrong.status_code == 400
    assert "身份核验已失效" in wrong.text
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    assert harness.token_endpoint.calls == []
    assert harness.adapter.calls == []

    # Genuine callback succeeds once...
    success = _callback(harness.client, state=genuine_state)
    assert success.status_code == 303
    assert len(harness.token_endpoint.calls) == 1
    assert len(harness.adapter.calls) == 1
    first_session_cookie = harness.client.cookies.get(TRUSTED_SESSION_COOKIE_NAME)
    assert first_session_cookie

    # ...replaying the same callback (same state + code) is rejected, no new token call/session.
    replay = _callback(harness.client, state=genuine_state)
    assert replay.status_code == 400
    assert "身份核验已失效" in replay.text
    assert TRUSTED_SESSION_COOKIE_NAME not in replay.cookies
    assert len(harness.token_endpoint.calls) == 1
    assert len(harness.adapter.calls) == 1
    assert len(_audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED)) == 1
    # The original session from the first callback stays valid.
    assert (
        harness.client.get(
            f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
        ).status_code
        == 200
    )

    # Upstream error and missing code are rejected without calling the token endpoint.
    fresh = harness.new_client()
    _, query_two, _ = _start_verify(fresh, task_id, confirmation_id)
    cancelled = _callback(fresh, state=query_two["state"][0], code=None, error="access_denied")
    assert cancelled.status_code == 400
    assert "身份核验未完成" in cancelled.text
    assert len(harness.token_endpoint.calls) == 1
    assert TRUSTED_SESSION_COOKIE_NAME not in fresh.cookies
    # state was consumed even on the error callback: replaying it cannot start over.
    assert _callback(fresh, state=query_two["state"][0]).status_code == 400

    fresh_two = harness.new_client()
    _, query_three, _ = _start_verify(fresh_two, task_id, confirmation_id)
    missing_code = _callback(fresh_two, state=query_three["state"][0], code=None)
    assert missing_code.status_code == 400
    assert len(harness.token_endpoint.calls) == 1
    assert world.uids["requester"] not in cancelled.text


# --- 测试：核验身份 ≠ 决策人（含停用主体） ------------------------------------


def test_verified_identity_must_equal_the_eligible_decision_maker(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="wrong_actor")

    # Approver (not requester/owner) tries to verify for a confirmation gate.
    harness.client.cookies.clear()
    _, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    harness.adapter.uid = world.uids["approver"]
    rejected = _callback(harness.client, state=query["state"][0])
    assert rejected.status_code == 403
    assert rejected.headers.get("x-governance-reason") == "task_confirmation_actor_invalid"
    assert "不是该任务的合格决策人" in rejected.text
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    assert "Your connected clients" in rejected.text
    assert SYNTHETIC_ACCESS_TOKEN not in rejected.text
    assert world.uids["approver"] not in rejected.text
    events = _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
    assert len(events) == 1
    assert events[0]["actor_id"] == world.org.finance.id
    assert events[0]["details"]["reason_code"] == "task_confirmation_actor_invalid"
    assert events[0]["details"]["gate"] == "confirmation"
    assert events[0]["details"]["task_id"] == task_id
    assert events[0]["details"]["result"] == "rejected"
    assert events[0]["details"]["identity_hash"] == hash_channel_identity(
        "nextcloud", world.uids["approver"]
    )
    assert world.uids["approver"] not in json.dumps(events[0])
    assert _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED) == []
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"

    # Approval gate: requester (self) -> self_approval_forbidden; outsider -> separation violation.
    approval_task = _approval_task(gov_db, world, key="wrong_approver")
    for actor, expected in (
        ("requester", "self_approval_forbidden"),
        ("outsider", "separation_of_duties_violation"),
    ):
        client = harness.new_client()
        _, query, _ = _start_verify(client, approval_task)
        harness.adapter.uid = world.uids[actor]
        response = _callback(client, state=query["state"][0])
        assert response.status_code == 403
        assert response.headers.get("x-governance-reason") == expected
        assert TRUSTED_SESSION_COOKIE_NAME not in client.cookies
        assert _task_state(gov_db, approval_task)["state"] == "awaiting_approval"
    reasons = [
        event["details"]["reason_code"]
        for event in _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
        if event["details"].get("task_id") == approval_task
    ]
    assert reasons == ["self_approval_forbidden", "separation_of_duties_violation"]
    assert _audit_events(gov_db, action="task.event.approval.recorded") == []

    # Unbound / revoked / inactive identities are rejected by the #110 resolver (401 -> 403 page).
    revoked = harness.new_client()
    _, query, _ = _start_verify(revoked, task_id, confirmation_id)
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.get(EmployeeChannelBinding, world.bindings["requester"].id)
        assert row is not None
        row.status = "revoked"
        session.commit()
    harness.adapter.uid = world.uids["requester"]
    response = _callback(revoked, state=query["state"][0])
    assert response.status_code == 403
    assert response.headers.get("x-governance-reason") is None
    assert TRUSTED_SESSION_COOKIE_NAME not in revoked.cookies
    assert SYNTHETIC_ACCESS_TOKEN not in response.text
    assert any(
        event["action"] == "channel_identity.rejected"
        and event["details"].get("reason") == "revoked"
        for event in _audit_events(gov_db)
    )
    assert response.text.count("files_upload") == 0


# --- 测试：会话过期 / 篡改 / 绑定或主体失效 -----------------------------------


def test_session_expiry_tampering_and_binding_revocation_require_reverification(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="session_expiry")
    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=task_id,
        confirmation_id=confirmation_id,
        actor="requester",
    )
    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    csrf = _csrf_token(page.text)
    path = f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"

    # Expired trusted session cookie (minted directly, as if TTL elapsed).
    expired_cookie = create_session_token(
        SESSION_SECRET,
        employee_id=world.org.employee.id,
        principal_id=world.principals["requester"].principal_id,
        binding_id=world.bindings["requester"].id,
        ttl_seconds=-5,
    )
    harness.client.cookies.set(TRUSTED_SESSION_COOKIE_NAME, expired_cookie)
    expired_page = harness.client.get(path)
    assert expired_page.status_code == 401
    assert "需要 Nextcloud 身份核验" in expired_page.text
    assert "files_upload" not in expired_page.text
    expired_post = _post_confirm(harness.client, task_id, confirmation_id, csrf)
    assert expired_post.status_code == 401
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"

    # Tampered signature / wrong signing key.
    valid_cookie = create_session_token(
        SESSION_SECRET,
        employee_id=world.org.employee.id,
        principal_id=world.principals["requester"].principal_id,
        binding_id=world.bindings["requester"].id,
        ttl_seconds=600,
    )
    body, signature = valid_cookie.rsplit(".", 1)
    harness.client.cookies.set(
        TRUSTED_SESSION_COOKIE_NAME, f"{body}.{'f' * len(signature)}"
    )
    assert harness.client.get(path).status_code == 401
    wrong_key_cookie = create_session_token(
        "another-session-secret-example-0000000000",
        employee_id=world.org.employee.id,
        principal_id=world.principals["requester"].principal_id,
        binding_id=world.bindings["requester"].id,
        ttl_seconds=600,
    )
    harness.client.cookies.set(TRUSTED_SESSION_COOKIE_NAME, wrong_key_cookie)
    assert harness.client.get(path).status_code == 401
    assert _post_confirm(harness.client, task_id, confirmation_id, csrf).status_code == 401

    # Valid session, then the nextcloud binding is revoked -> session stops working immediately.
    harness.client.cookies.set(TRUSTED_SESSION_COOKIE_NAME, valid_cookie)
    assert harness.client.get(path).status_code == 200
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.get(EmployeeChannelBinding, world.bindings["requester"].id)
        assert row is not None
        row.status = "revoked"
        session.commit()
    revoked_page = harness.client.get(path)
    assert revoked_page.status_code == 401
    assert "files_upload" not in revoked_page.text
    assert _post_confirm(harness.client, task_id, confirmation_id, csrf).status_code == 401

    # Restore binding, then disable the employee: session also stops working.
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.get(EmployeeChannelBinding, world.bindings["requester"].id)
        assert row is not None
        row.status = "active"
        employee = session.get(type(world.org.employee), world.org.employee.id)
        assert employee is not None
        employee.status = "inactive"
        session.commit()
    assert harness.client.get(path).status_code == 401
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
    assert _audit_events(gov_db, action=AUDIT_DECISION_REJECTED) == []


# --- 测试：CSRF 与一次性 POST -------------------------------------------------


def test_csrf_and_one_time_decision_post(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="csrf")
    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=task_id,
        confirmation_id=confirmation_id,
        actor="requester",
    )
    path = f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    page = harness.client.get(path)
    assert page.status_code == 200
    csrf = _csrf_token(page.text)

    missing = harness.client.post(
        f"/admin/governance/tasks/{task_id}/confirm",
        data={"confirmation_id": confirmation_id},
    )
    assert missing.status_code == 403
    assert missing.headers.get("x-governance-reason") == "csrf_token_invalid"
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"

    wrong = _post_confirm(harness.client, task_id, confirmation_id, "bogus-token")
    assert wrong.status_code == 403
    assert wrong.headers.get("x-governance-reason") == "csrf_token_invalid"

    # Valid token bound to this employee/task/action but sent with another confirmation id.
    mismatched = harness.client.post(
        f"/admin/governance/tasks/{task_id}/confirm",
        data={"confirmation_id": "conf_other_0001", "csrf_token": csrf},
    )
    assert mismatched.status_code == 403
    assert mismatched.headers.get("x-governance-reason") == "csrf_token_invalid"
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"

    # Fresh token; cross-action use (approve endpoint) is rejected and burns the token.
    fresh_csrf = _csrf_token(harness.client.get(path).text)
    cross = _post_approve(harness.client, task_id, "approve", fresh_csrf)
    assert cross.status_code == 403
    assert cross.headers.get("x-governance-reason") == "csrf_token_invalid"

    final_csrf = _csrf_token(harness.client.get(path).text)
    accepted = _post_confirm(harness.client, task_id, confirmation_id, final_csrf)
    assert accepted.status_code == 303
    assert _task_state(gov_db, task_id)["state"] == "queued"

    # Replaying the exact same POST is rejected (one-time token), no second decision.
    replay = _post_confirm(harness.client, task_id, confirmation_id, final_csrf)
    assert replay.status_code == 403
    assert replay.headers.get("x-governance-reason") == "csrf_token_invalid"
    assert _task_state(gov_db, task_id)["state"] == "queued"

    rejected_events = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED)
    assert [event["details"]["reason_code"] for event in rejected_events] == [
        "csrf_token_invalid",
        "csrf_token_invalid",
        "csrf_token_invalid",
        "csrf_token_invalid",
        "csrf_token_invalid",
    ]
    assert [event["details"]["gate"] for event in rejected_events] == [
        "confirmation",
        "confirmation",
        "confirmation",
        "approval",
        "confirmation",
    ]
    for event in rejected_events:
        assert event["actor_id"] == world.org.employee.id
        assert event["resource_type"] == "task"
        assert event["resource_id"] == task_id
        assert event["details"]["payload_hash"] == _task_state(gov_db, task_id)["payload_hash"]
        assert event["details"]["result"] == "rejected"
    assert len(_audit_events(gov_db, action="task.confirmation.satisfied")) == 1


# --- 测试：ADR §5.1 归属本 Issue 的负向测试 -----------------------------------


def test_adr_5_1_14_wrong_actor_confirmation_is_rejected_at_page_entry(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    """⑭ 非合格确认人（outsider）在受信页面确认 → task_confirmation_actor_invalid。"""
    task_id, confirmation_id = _confirm_task(gov_db, world, key="adr14")
    _, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    harness.adapter.uid = world.uids["outsider"]
    response = _callback(harness.client, state=query["state"][0])
    assert response.status_code == 403
    assert response.headers.get("x-governance-reason") == "task_confirmation_actor_invalid"
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
    assert _confirmation_state(gov_db, confirmation_id)["status"] == "pending"
    events = _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
    assert len(events) == 1
    assert events[0]["details"]["reason_code"] == "task_confirmation_actor_invalid"
    assert events[0]["details"]["result"] == "rejected"
    assert events[0]["actor_id"] == world.org.auditor.id
    assert events[0]["details"]["task_id"] == task_id
    assert events[0]["details"]["identity_hash"] == hash_channel_identity(
        "nextcloud", world.uids["outsider"]
    )
    assert world.uids["outsider"] not in json.dumps(events[0])


def test_adr_5_1_15_self_approval_is_rejected_at_page_entry(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    """⑮ 审批人 == requester（自审）→ self_approval_forbidden（页面入口拒绝并审计）。"""
    task_id = _approval_task(gov_db, world, key="adr15")
    requester_principal = world.principals["requester"].principal_id
    with Session(gov_db, expire_on_commit=False) as session:
        task = session.scalar(select(Task).where(Task.task_id == task_id))
        assert task is not None
        # Simulate a misconfigured task whose configured approver is the requester.
        task.approver_employee_id = world.org.employee.id
        task.approver_principal_id = requester_principal
        session.commit()

    _, query, _ = _start_verify(harness.client, task_id)
    harness.adapter.uid = world.uids["requester"]
    response = _callback(harness.client, state=query["state"][0])
    assert response.status_code == 403
    assert response.headers.get("x-governance-reason") == "self_approval_forbidden"
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    after = _task_state(gov_db, task_id)
    assert after["state"] == "awaiting_approval"
    assert after["grant_id"] is None
    assert after["approval_ref"] == {}
    events = _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
    assert len(events) == 1
    assert events[0]["details"]["reason_code"] == "self_approval_forbidden"
    assert events[0]["details"]["gate"] == "approval"
    assert events[0]["actor_id"] == world.org.employee.id
    assert _audit_events(gov_db, action="task.event.approval.recorded") == []


def test_adr_5_1_20_channel_binding_rejects_wechat_or_omitted_channel(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    """⑳ 非 web / 缺省渠道绑定的确认不能经受信页面满足 → task_confirmation_channel_mismatch。"""
    ref = approval_identity.channel_identity_ref_for_binding(world.bindings["requester"].id)
    wechat_task, wechat_conf = _confirm_task(
        gov_db,
        world,
        key="adr20_wechat",
        channel_binding={"channel": "wechat", "channel_identity_ref": ref},
    )
    _, query, _ = _start_verify(harness.client, wechat_task, wechat_conf)
    harness.adapter.uid = world.uids["requester"]
    response = _callback(harness.client, state=query["state"][0])
    assert response.status_code == 403
    assert response.headers.get("x-governance-reason") == "task_confirmation_channel_mismatch"
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    assert _confirmation_state(gov_db, wechat_conf)["status"] == "pending"

    omitted_task, omitted_conf = _confirm_task(
        gov_db,
        world,
        key="adr20_omitted",
        channel_binding=None,
        bind_to=None,
        drop_binding=True,
    )
    other = harness.new_client()
    _, query_two, _ = _start_verify(other, omitted_task, omitted_conf)
    harness.adapter.uid = world.uids["requester"]
    omitted = _callback(other, state=query_two["state"][0])
    assert omitted.status_code == 403
    assert omitted.headers.get("x-governance-reason") == "task_confirmation_channel_mismatch"
    assert TRUSTED_SESSION_COOKIE_NAME not in other.cookies
    assert _confirmation_state(gov_db, omitted_conf)["status"] == "pending"

    # Service layer also rejects explicit wechat / omitted channel on a web-bound confirmation.
    web_task, web_conf = _confirm_task(gov_db, world, key="adr20_webbound")
    with Session(gov_db, expire_on_commit=False) as session:
        requester = resolve_employee_principal(session, employee_id=world.org.employee.id)
        for kwargs in ({"channel": "wechat"}, {"channel": None}, {}):
            with pytest.raises(ConfirmationError) as excinfo:
                satisfy_confirmation(
                    session,
                    task_id=web_task,
                    actor=requester,
                    confirmation_id=web_conf,
                    **kwargs,
                )
            assert excinfo.value.reason_code == "task_confirmation_channel_mismatch"
        session.rollback()
    assert _task_state(gov_db, web_task)["state"] == "awaiting_confirmation"
    assert _confirmation_state(gov_db, web_conf)["status"] == "pending"

    reasons = [
        event["details"]["reason_code"]
        for event in _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
    ]
    assert reasons == [
        "task_confirmation_channel_mismatch",
        "task_confirmation_channel_mismatch",
    ]


def test_adr_5_1_21_non_web_channel_cannot_satisfy_web_bound_confirmation(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    """㉑ 非受信页面渠道（如 MCP 工具调用）不能满足 web 绑定确认 → task_confirmation_channel_mismatch。

    B2 的 MCP 写工具面属 #112/#113（本基线尚未实现）；此处直接调用该 MCP 工具满足
    确认时必然经过的服务层入口（``confirm_task`` / ``satisfy_confirmation``），验证
    渠道绑定拒绝 ``channel="mcp"`` 或省略渠道。页面生成的 web 绑定确认随后仍可经
    受信页面正常满足（正向对照）。
    """
    task_id, confirmation_id = _confirm_task(gov_db, world, key="adr21")
    with Session(gov_db, expire_on_commit=False) as session:
        requester = resolve_employee_principal(session, employee_id=world.org.employee.id)
        for channel in ("mcp", None):
            with pytest.raises(ConfirmationError) as excinfo:
                confirm_task(
                    session,
                    task_id=task_id,
                    actor=requester,
                    confirmation_id=confirmation_id,
                    channel=channel,
                )
            assert excinfo.value.reason_code == "task_confirmation_channel_mismatch"
        session.rollback()
        with pytest.raises(ConfirmationError) as excinfo:
            satisfy_confirmation(
                session,
                task_id=task_id,
                actor=requester,
                confirmation_id=confirmation_id,
                channel="mcp",
            )
        assert excinfo.value.reason_code == "task_confirmation_channel_mismatch"
        session.rollback()
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
    assert _confirmation_state(gov_db, confirmation_id)["status"] == "pending"

    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=task_id,
        confirmation_id=confirmation_id,
        actor="requester",
    )
    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    accepted = _post_confirm(harness.client, task_id, confirmation_id, _csrf_token(page.text))
    assert accepted.status_code == 303
    assert _task_state(gov_db, task_id)["state"] == "queued"


# --- 测试：审批（批准 / 拒绝 / 一次性） ----------------------------------------


def test_approval_gate_approve_reject_and_one_time_post(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    # Dual gate (delete): requester confirms first, then independent approver approves.
    dual_task, dual_conf = _confirm_task(
        gov_db,
        world,
        key="approval_dual",
        capability="nextcloud.files.delete@1.4.0",
        tool="files_delete",
        arguments={"path": "/Team/Reports/to-delete.pdf"},
    )
    _complete_flow(
        harness,
        harness.client,
        world,
        task_id=dual_task,
        confirmation_id=dual_conf,
        actor="requester",
    )
    confirm_page = harness.client.get(
        f"/admin/governance/tasks/{dual_task}?confirmation_id={dual_conf}"
    )
    assert confirm_page.status_code == 200
    assert "files_delete" in confirm_page.text
    assert "delete" in confirm_page.text
    confirmed = _post_confirm(
        harness.client, dual_task, dual_conf, _csrf_token(confirm_page.text)
    )
    assert confirmed.status_code == 303
    assert _task_state(gov_db, dual_task)["state"] == "awaiting_approval"

    # Requester (confirmer) can still open the page but gets a neutral notice, no approval form.
    requester_view = harness.client.get(f"/admin/governance/tasks/{dual_task}")
    assert requester_view.status_code == 200
    assert "等待独立审批" in requester_view.text
    assert "批准" not in requester_view.text
    assert "/approve" not in requester_view.text

    # Independent approver completes Nextcloud verification in a separate browser session.
    approver_client = harness.new_client()
    _complete_flow(
        harness,
        approver_client,
        world,
        task_id=dual_task,
        confirmation_id=None,
        actor="approver",
    )
    approval_page = approver_client.get(f"/admin/governance/tasks/{dual_task}")
    assert approval_page.status_code == 200
    assert "files_delete" in approval_page.text
    assert "/Team/Reports/to-delete.pdf" in approval_page.text
    assert "Your connected clients" in approval_page.text
    assert "Revoke" in approval_page.text
    assert SYNTHETIC_ARG_TOKEN not in approval_page.text
    assert SYNTHETIC_PLAN_STATE not in approval_page.text
    approval_csrf = _csrf_token(approval_page.text)

    # Invalid decision value is rejected (one-time token consumed) and audited.
    invalid_decision = _post_approve(approver_client, dual_task, "maybe", approval_csrf)
    assert invalid_decision.status_code == 422
    assert invalid_decision.headers.get("x-governance-reason") == "required_input_missing"
    assert _task_state(gov_db, dual_task)["state"] == "awaiting_approval"

    fresh_csrf = _csrf_token(
        approver_client.get(f"/admin/governance/tasks/{dual_task}").text
    )
    approved = _post_approve(approver_client, dual_task, "approve", fresh_csrf)
    assert approved.status_code == 303, approved.text
    after = _task_state(gov_db, dual_task)
    assert after["state"] == "queued"
    assert after["approval_ref"]["decision"] == "approved"
    assert after["approval_ref"]["approver_principal_id"] == world.principals["approver"].principal_id
    assert after["approval_ref"]["separation_check"] == "passed"
    assert after["grant_id"] is not None

    replay = _post_approve(approver_client, dual_task, "approve", fresh_csrf)
    assert replay.status_code == 403
    assert replay.headers.get("x-governance-reason") == "csrf_token_invalid"
    assert _task_state(gov_db, dual_task)["state"] == "queued"

    recorded = _audit_events(gov_db, action="task.event.approval.recorded")
    assert len(recorded) == 1
    assert recorded[0]["actor_id"] == world.org.finance.id
    assert recorded[0]["resource_id"] == dual_task

    # Approval-only task: reject decision path.
    reject_task = _approval_task(gov_db, world, key="approval_reject")
    reject_client = harness.new_client()
    _complete_flow(
        harness,
        reject_client,
        world,
        task_id=reject_task,
        confirmation_id=None,
        actor="approver",
    )
    reject_page = reject_client.get(f"/admin/governance/tasks/{reject_task}")
    assert reject_page.status_code == 200
    assert "files_edit" in reject_page.text
    rejected = _post_approve(reject_client, reject_task, "reject", _csrf_token(reject_page.text))
    assert rejected.status_code == 303, rejected.text
    after_reject = _task_state(gov_db, reject_task)
    assert after_reject["state"] == "denied"
    assert after_reject["approval_ref"]["decision"] == "rejected"
    assert after_reject["stop_confirmed"] is True
    rejected_events = _audit_events(gov_db, action="task.event.approval.rejected")
    assert len(rejected_events) == 1
    assert rejected_events[0]["actor_id"] == world.org.finance.id
    assert rejected_events[0]["resource_id"] == reject_task
    # Successful/rejected approval decisions reuse service audit; page only logged the invalid decision.
    decision_rejections = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED)
    assert [(e["resource_id"], e["details"]["reason_code"], e["details"]["gate"]) for e in decision_rejections] == [
        (dual_task, "required_input_missing", "approval"),
        (dual_task, "csrf_token_invalid", "approval"),
    ]
    assert decision_rejections[0]["actor_id"] == world.org.finance.id
    assert decision_rejections[0]["details"]["payload_hash"] == _task_state(gov_db, dual_task)["payload_hash"]


# --- 测试：payload 哈希不符 / TTL 过期 / 重放 / 任务状态变化 ------------------


def _get_csrf_for_page(client: TestClient, task_id: str, confirmation_id: str | None = None) -> str:
    path = f"/admin/governance/tasks/{task_id}"
    if confirmation_id is not None:
        path += f"?confirmation_id={confirmation_id}"
    page = client.get(path)
    assert page.status_code == 200, page.text
    return _csrf_token(page.text)


def test_payload_hash_mismatch_expired_replay_and_state_change_are_rejected(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    # 1) payload hash mismatch after the page was rendered.
    task_one, conf_one = _confirm_task(gov_db, world, key="reject_hash")
    _complete_flow(
        harness, harness.client, world, task_id=task_one, confirmation_id=conf_one, actor="requester"
    )
    csrf_one = _get_csrf_for_page(harness.client, task_one, conf_one)
    with Session(gov_db, expire_on_commit=False) as session:
        task = session.scalar(select(Task).where(Task.task_id == task_one))
        assert task is not None
        changed = dict(task.payload)
        changed["arguments"] = {**changed["arguments"], "path": "/Team/Reports/changed.pdf"}
        task.payload = changed
        task.payload_hash = payload_hash(changed)
        new_hash = task.payload_hash
        session.commit()
    mismatch = _post_confirm(harness.client, task_one, conf_one, csrf_one)
    assert mismatch.status_code == 409
    assert mismatch.headers.get("x-governance-reason") == "payload_hash_mismatch"
    assert new_hash not in mismatch.text
    assert _task_state(gov_db, task_one)["state"] == "denied"
    assert _task_state(gov_db, task_one)["stop_confirmed"] is True
    mismatch_audit = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED, task_id=task_one)
    assert len(mismatch_audit) == 1
    assert mismatch_audit[0]["details"]["reason_code"] == "payload_hash_mismatch"
    assert mismatch_audit[0]["details"]["payload_hash"] == new_hash
    assert mismatch_audit[0]["actor_id"] == world.org.employee.id
    assert any(
        event["action"] == "task.event.confirmation.rejected"
        and event["details"].get("reason_code") == "payload_hash_mismatch"
        for event in _audit_events(gov_db, task_id=task_one)
    )

    # 2) confirmation TTL expired after render.
    task_two, conf_two = _confirm_task(gov_db, world, key="reject_expired")
    client_two = harness.new_client()
    _complete_flow(
        harness, client_two, world, task_id=task_two, confirmation_id=conf_two, actor="requester"
    )
    csrf_two = _get_csrf_for_page(client_two, task_two, conf_two)
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.scalar(
            select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_two)
        )
        assert row is not None
        row.issued_at = datetime.now(timezone.utc) - timedelta(hours=2)
        row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        session.commit()
    expired = _post_confirm(client_two, task_two, conf_two, csrf_two)
    assert expired.status_code == 409
    assert expired.headers.get("x-governance-reason") == "task_confirmation_expired"
    assert _task_state(gov_db, task_two)["state"] == "denied"
    assert _confirmation_state(gov_db, conf_two)["status"] == "expired"
    expired_audit = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED, task_id=task_two)
    assert [e["details"]["reason_code"] for e in expired_audit] == ["task_confirmation_expired"]
    assert expired_audit[0]["details"]["payload_hash"] == _task_state(gov_db, task_two)["payload_hash"]

    # 2b) already expired at callback time -> rejected before any session is issued.
    task_two_b, conf_two_b = _confirm_task(gov_db, world, key="reject_expired_callback")
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.scalar(
            select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_two_b)
        )
        assert row is not None
        row.issued_at = datetime.now(timezone.utc) - timedelta(hours=2)
        row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        session.commit()
    expired_client = harness.new_client()
    _, query, _ = _start_verify(expired_client, task_two_b, conf_two_b)
    harness.adapter.uid = world.uids["requester"]
    expired_cb = _callback(expired_client, state=query["state"][0])
    assert expired_cb.status_code == 403
    assert expired_cb.headers.get("x-governance-reason") == "task_confirmation_expired"
    assert TRUSTED_SESSION_COOKIE_NAME not in expired_client.cookies
    callback_rejections = _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED, task_id=task_two_b)
    assert [e["details"]["reason_code"] for e in callback_rejections] == ["task_confirmation_expired"]

    # 3) replay / confirmation already satisfied by another principal after render.
    task_three, conf_three = _confirm_task(gov_db, world, key="reject_replay")
    client_three = harness.new_client()
    _complete_flow(
        harness, client_three, world, task_id=task_three, confirmation_id=conf_three, actor="requester"
    )
    csrf_three = _get_csrf_for_page(client_three, task_three, conf_three)
    with Session(gov_db, expire_on_commit=False) as session:
        row = session.scalar(
            select(TaskConfirmation).where(TaskConfirmation.confirmation_id == conf_three)
        )
        assert row is not None
        row.status = "satisfied"
        row.confirmed_by_principal_id = world.principals["approver"].principal_id
        row.satisfied_at = datetime.now(timezone.utc)
        session.commit()
    replayed = _post_confirm(client_three, task_three, conf_three, csrf_three)
    assert replayed.status_code == 409
    assert replayed.headers.get("x-governance-reason") == "replay_detected"
    # 页面预检拒绝重放，不替重放者把合法的待确认任务打成 denied。
    assert _task_state(gov_db, task_three)["state"] == "awaiting_confirmation"
    replay_audit = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED, task_id=task_three)
    assert [e["details"]["reason_code"] for e in replay_audit] == ["replay_detected"]

    # 4) task state changed after render (e.g. decided elsewhere) -> rejected, no double effect.
    task_four, conf_four = _confirm_task(gov_db, world, key="reject_state")
    client_four = harness.new_client()
    _complete_flow(
        harness, client_four, world, task_id=task_four, confirmation_id=conf_four, actor="requester"
    )
    csrf_four = _get_csrf_for_page(client_four, task_four, conf_four)
    with Session(gov_db, expire_on_commit=False) as session:
        requester = resolve_employee_principal(session, employee_id=world.org.employee.id)
        confirm_task(
            session,
            task_id=task_four,
            actor=requester,
            confirmation_id=conf_four,
            channel="web",
        )
        session.commit()
    assert _task_state(gov_db, task_four)["state"] == "queued"
    stale = _post_confirm(client_four, task_four, conf_four, csrf_four)
    assert stale.status_code == 409
    assert stale.headers.get("x-governance-reason") == "task_invalid_transition"
    assert _task_state(gov_db, task_four)["state"] == "queued"
    state_audit = _audit_events(gov_db, action=AUDIT_DECISION_REJECTED, task_id=task_four)
    assert [e["details"]["reason_code"] for e in state_audit] == ["task_invalid_transition"]
    assert len(_audit_events(gov_db, action="task.confirmation.satisfied", task_id=task_four)) == 1


# --- 测试：配置缺失 / 上游失败 / 稳定错误 --------------------------------------


def _configured_env() -> dict[str, str]:
    return {
        "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": AUTHORIZE_URL,
        "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": TOKEN_URL,
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": CLIENT_ID,
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI": REDIRECT_URI,
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": SESSION_SECRET,
    }


def test_missing_or_invalid_configuration_fails_closed_with_stable_error(
    gov_db: Engine, world: GovWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="no_config")
    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", ADMIN_TOKEN)
    monkeypatch.setenv("AJAIMGR_B1_ALLOWED_HOSTS", "agentmgr.example")
    for name in _ALWAYS_CLEAN_ENV:
        monkeypatch.delenv(name, raising=False)
    from app.api.app import create_app

    app = create_app()
    with TestClient(app, base_url=BASE_URL, follow_redirects=False) as client:
        # Admin session is configured, but it must not be a fallback for the trusted page.
        login = client.post(
            "/admin/login", data={"token": ADMIN_TOKEN, "employee_no": world.org.employee.employee_no}
        )
        assert login.status_code == 303
        path = f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
        for response in (
            client.get(path),
            client.get("/admin/governance/verify", params={"task_id": task_id}),
            client.get("/admin/governance/oauth/callback", params={"state": "x", "code": "y"}),
            client.post(
                f"/admin/governance/tasks/{task_id}/confirm",
                data={"confirmation_id": confirmation_id, "csrf_token": "x"},
            ),
            client.post(f"/admin/governance/tasks/{task_id}/approve", data={"decision": "approve"}),
        ):
            assert response.status_code == 503
            assert "受信决策页面未完成配置" in response.text
            assert "location" not in response.headers
            for leaked in ("AJAIMGR_", "nextcloud.example", "Traceback", "psycopg"):
                assert leaked not in response.text

        # Each single missing required variable fails closed identically.
        for missing in _configured_env():
            for key, value in _configured_env().items():
                monkeypatch.setenv(key, value)
            monkeypatch.delenv(missing, raising=False)
            response = client.get(path)
            assert response.status_code == 503
            assert "受信决策页面未完成配置" in response.text
            assert missing not in response.text

        # Invalid values (plaintext http authorize URL / short secret / bad TTL) also fail closed.
        for overrides in (
            {"AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": "http://nextcloud.example/oauth/authorize"},
            {"AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": "too-short-example"},
            {"AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS": "999999"},
        ):
            for key, value in _configured_env().items():
                monkeypatch.setenv(key, value)
            for key, value in overrides.items():
                monkeypatch.setenv(key, value)
            response = client.get(path)
            assert response.status_code == 503
            assert "受信决策页面未完成配置" in response.text
            assert "Traceback" not in response.text


def test_token_and_verification_failures_are_stable_without_session(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    task_id, confirmation_id = _confirm_task(gov_db, world, key="failures")

    # Token endpoint rejection / bad JSON -> 403 stable page; adapter never called.
    for mode in ("error", "bad_json", "server_error"):
        client = harness.new_client()
        harness.token_endpoint.mode = mode
        harness.token_endpoint.calls.clear()
        harness.adapter.calls.clear()
        _, query, _ = _start_verify(client, task_id, confirmation_id)
        response = _callback(client, state=query["state"][0])
        assert response.status_code == 403
        assert "身份核验未通过" in response.text
        assert TRUSTED_SESSION_COOKIE_NAME not in client.cookies
        assert len(harness.token_endpoint.calls) == 1
        assert harness.adapter.calls == []
        for leaked in (SYNTHETIC_CODE, SYNTHETIC_ACCESS_TOKEN, "SYNTHETIC-ERROR-DESCRIPTION", "Traceback"):
            assert leaked not in response.text
    harness.token_endpoint.mode = "ok"

    # Token endpoint transport failure -> 503 stable page.
    client = harness.new_client()

    def _raise_transport(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("SYNTHETIC-TRANSPORT-DETAIL")

    original_transport = harness.service._token_transport
    harness.service._token_transport = httpx2.MockTransport(_raise_transport)
    try:
        _, query, _ = _start_verify(client, task_id, confirmation_id)
        unreachable = _callback(client, state=query["state"][0])
    finally:
        harness.service._token_transport = original_transport
    assert unreachable.status_code == 503
    assert "身份核验暂时不可用" in unreachable.text
    assert "SYNTHETIC-TRANSPORT-DETAIL" not in unreachable.text
    assert TRUSTED_SESSION_COOKIE_NAME not in client.cookies

    # Resolver identity failure (upstream 401) -> 403, audited as channel_identity.rejected.
    client_two = harness.new_client()
    harness.adapter.error = NextcloudUpstreamError("upstream_unauthorized", status=401)
    _, query, _ = _start_verify(client_two, task_id, confirmation_id)
    harness.adapter.uid = world.uids["requester"]
    denied = _callback(client_two, state=query["state"][0])
    assert denied.status_code == 403
    assert "身份核验未通过" in denied.text
    assert TRUSTED_SESSION_COOKIE_NAME not in client_two.cookies
    assert SYNTHETIC_ACCESS_TOKEN not in denied.text
    rejected = _audit_events(gov_db, action="channel_identity.rejected")
    assert any(event["details"].get("reason") == "verification_failed" for event in rejected)
    assert _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED) == []

    # Upstream outage -> 503 (fail closed), never a 401-style identity denial.
    client_three = harness.new_client()
    harness.adapter.error = NextcloudUpstreamError(
        "upstream_unavailable", status=503, detail=f"SYNTHETIC-ACCESS-TOKEN {SYNTHETIC_ACCESS_TOKEN}"
    )
    _, query, _ = _start_verify(client_three, task_id, confirmation_id)
    unavailable = _callback(client_three, state=query["state"][0])
    assert unavailable.status_code == 503
    assert "身份核验暂时不可用" in unavailable.text
    assert SYNTHETIC_ACCESS_TOKEN not in unavailable.text
    assert TRUSTED_SESSION_COOKIE_NAME not in client_three.cookies
    assert any(
        event["details"].get("reason") == "upstream_unavailable"
        for event in _audit_events(gov_db, action="channel_identity.rejected")
    )
    harness.adapter.error = None
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"


def test_adr_5_1_30_synthetic_credentials_never_leak(
    harness: Harness,
    world: GovWorld,
    gov_db: Engine,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """㉚ 含合成凭据的请求/异常：响应、日志、审计与数据库均无凭据原值。"""
    caplog.set_level(logging.DEBUG)
    synthetic_access = "SYNTHETIC-ACCESS-TOKEN-LEAKCHECK-0001"
    synthetic_refresh = "SYNTHETIC-REFRESH-TOKEN-LEAKCHECK-0001"
    synthetic_code = "SYNTHETIC-AUTHORIZATION-CODE-LEAKCHECK-0001"
    synthetic_error_token = "SYNTHETIC-ACCESS-TOKEN-LEAKCHECK-0002"
    harness.token_endpoint.access_token = synthetic_access
    harness.token_endpoint.refresh_token = synthetic_refresh

    task_id, confirmation_id = _confirm_task(gov_db, world, key="leak_check")
    responses: list[Any] = []
    location, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    state = query["state"][0]
    stored = harness.service._state_store._entries[state].value  # test-only inspection
    code_verifier = stored.code_verifier
    harness.adapter.uid = world.uids["requester"]
    harness.adapter.calls.clear()
    callback = _callback(harness.client, state=state, code=synthetic_code)
    responses.append(callback)
    assert callback.status_code == 303
    session_cookie = harness.client.cookies.get(TRUSTED_SESSION_COOKIE_NAME)
    assert session_cookie
    page = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    responses.append(page)
    confirmed = _post_confirm(
        harness.client, task_id, confirmation_id, _csrf_token(page.text)
    )
    responses.append(confirmed)
    assert confirmed.status_code == 303
    after = harness.client.get(
        f"/admin/governance/tasks/{task_id}?confirmation_id={confirmation_id}"
    )
    responses.append(after)

    # Adapter received the bearer access token exactly once (expected in-process use only).
    assert len(harness.adapter.calls) == 1
    assert harness.adapter.calls[0]["authorization"] == f"Bearer {synthetic_access}"

    response_blob = "\n".join(
        [
            location,
            *[
                response.text
                + "\n"
                + "\n".join(
                    f"{k}: {v}" for k, v in response.headers.multi_items()
                )
                for response in responses
            ],
        ]
    )
    db_blob = _db_text_dump(gov_db)
    audit_blob = json.dumps(_audit_events(gov_db), ensure_ascii=False)
    cookie_payload = json.dumps(_session_payload(session_cookie))
    log_blob = caplog.text
    service_state_blob = repr(harness.service.__dict__)

    for secret_value in (
        synthetic_access,
        synthetic_refresh,
        synthetic_code,
        code_verifier,
        synthetic_error_token,
    ):
        assert secret_value not in response_blob
        assert secret_value not in db_blob
        assert secret_value not in audit_blob
        assert secret_value not in cookie_payload
        assert secret_value not in log_blob
        assert secret_value not in service_state_blob

    # Failure path with a synthetic token embedded in an upstream error detail.
    failing_client = harness.new_client()
    harness.token_endpoint.access_token = synthetic_error_token
    harness.token_endpoint.refresh_token = synthetic_refresh
    harness.adapter.error = NextcloudUpstreamError(
        "upstream_unavailable", status=503, detail=synthetic_error_token
    )
    _, failing_query, _ = _start_verify(failing_client, task_id, confirmation_id)
    failing = _callback(failing_client, state=failing_query["state"][0])
    assert failing.status_code == 503
    combined = "\n".join(
        [
            failing.text,
            "\n".join(f"{k}: {v}" for k, v in failing.headers.multi_items()),
            _db_text_dump(gov_db),
            json.dumps(_audit_events(gov_db), ensure_ascii=False),
            caplog.text,
        ]
    )
    assert synthetic_error_token not in combined
    assert synthetic_refresh not in combined
    assert code_verifier not in combined
    harness.adapter.error = None


def test_cross_company_verified_identity_is_rejected_at_page_entry(
    harness: Harness, world: GovWorld, gov_db: Engine
) -> None:
    from app.db.models.organization import Company, Employee

    task_id, confirmation_id = _confirm_task(gov_db, world, key="cross_company")
    with Session(gov_db) as session:
        other = Company(name="Trusted Page Other Company")
        session.add(other)
        session.flush()
        employee = Employee(
            company_id=other.id,
            employee_no="E-trusted-other",
            status="active",
        )
        session.add(employee)
        session.flush()
        cross_uid = f"nc-synthetic-cross-company-{employee.id}"
        session.add(
            EmployeeChannelBinding(
                employee_id=employee.id,
                channel_type="nextcloud",
                external_user_id=cross_uid,
                status="active",
                verified_at=datetime.now(timezone.utc),
            )
        )
        session.commit()
        employee_id = employee.id

    location, query, _ = _start_verify(harness.client, task_id, confirmation_id)
    harness.adapter.uid = cross_uid
    rejected = _callback(harness.client, state=query["state"][0])
    assert rejected.status_code == 403
    assert rejected.headers.get("x-governance-reason") == "company_scope_mismatch"
    assert TRUSTED_SESSION_COOKIE_NAME not in harness.client.cookies
    assert cross_uid not in rejected.text
    events = _audit_events(gov_db, action=AUDIT_IDENTITY_REJECTED)
    assert len(events) == 1
    assert events[0]["actor_id"] == employee_id
    assert events[0]["details"]["reason_code"] == "company_scope_mismatch"
    assert events[0]["details"]["task_id"] == task_id
    assert _audit_events(gov_db, action=AUDIT_IDENTITY_VERIFIED) == []
    assert _task_state(gov_db, task_id)["state"] == "awaiting_confirmation"
