"""Hub 提交到隔离 B2 执行桥的完整正向流程（#171）。

经过真实的 Hub 应用、服务目录、A-Web 路由、执行桥、受信确认页和请求查询，
使用隔离测试库。在线服务类型识别与治理判断都不做替换。只有 Nextcloud 上游和
OAuth 令牌端点是进程内合成实现，全程不访问网络。

运行会清空业务表，只能指向隔离测试库。
"""

from __future__ import annotations

import html
import json
import re
import secrets
import threading
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api import hub_requests
from app.api.admin_governance import get_governance_service
from app.api.mcp import nextcloud_gateway
from app.api.rest.principal import TrustedActor
from app.db.models.organization import Employee
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.nextcloud_policy import (
    initial_policy_document,
    publish_initial_policy,
)
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.governance.policies import create_draft, publish
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.models import EmployeeChannelBinding, EmployeeRole
from app.identity.permissions import ROLE_PERMISSION_NUMBERS, permission_by_number
from app.integrations.nextcloud_b2 import relay as nextcloud_relay
from app.integrations.nextcloud_b2.factory import (
    AWEB_CALLBACK_PATH,
    ENABLE_NEXTCLOUD_AWEB_READ_ENV,
    create_relay_app,
)
from app.plans import handoffs
from app.plans.models import (
    BusinessOperation,
    HubRequest,
    NextcloudReadHandoff,
    OnlineHandoff,
)
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.security.approval.config import TrustedPageSettings
from app.security.approval.service import TrustedGovernanceService
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
from app.tasks.service import reject_confirmation
from app.tests.api.test_nextcloud_requests import (
    PATH,
    _auth,
    _body,
    _client,
    _get,
    _schema,  # noqa: F401 - pytest fixture
    _submit,
    _token,
    _world,
    session,  # noqa: F401 - pytest fixture
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import Org, make_org
from app.tests.integrations.nextcloud.fake_upstream import SYNTHETIC_UID
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp.test_nextcloud_write_gates import (
    _base_env,
    _forwarded_calls,
)
from app.tests.mcp.test_p4_3_handoff_flow import (
    ConfirmFaultUpstream,
    PreviewPlanUpstream,
)

# 与 _base_env 配置的受信页面回调同源。
ORIGIN = "https://agentmgr.example"
CLOUD = "https://cloud.example.invalid"
RESULT_HEADER = "X-AgentMgr-AWeb-Result"
TRUSTED_CALLBACK_PATH = "/admin/governance/oauth/callback"
SHARE_TOOL = "nextcloud.files.share"
SHARE_ARGS = {"path": "/synthetic/shared.pdf", "with": "user:synthetic-recipient"}


def _authorize(browser: TestClient, start: Any, callback_path: str) -> Any:
    """跟随一次授权跳转，以合成授权码回调。"""
    assert start.status_code == 303, start.text
    location = urlsplit(start.headers["location"])
    assert f"{location.scheme}://{location.netloc}" == CLOUD
    state = parse_qs(location.query)["state"][0]
    params = {"code": "synthetic-code", "state": state}
    if callback_path == AWEB_CALLBACK_PATH:
        params["iss"] = CLOUD + "/apps/mcp"
    return browser.get(callback_path, params=params)


def _open_relay(browser: TestClient, url: str) -> Any:
    return _authorize(browser, browser.get(url), AWEB_CALLBACK_PATH)


def _confirm(browser: TestClient, task_id: str, confirmation_id: str) -> None:
    """经受信页面核验身份、读取页面并提交确认。"""
    start = browser.get(
        "/admin/governance/verify",
        params={"task_id": task_id, "confirmation_id": confirmation_id},
    )
    verified = _authorize(browser, start, TRUSTED_CALLBACK_PATH)
    assert verified.status_code == 303, verified.text
    page = browser.get(verified.headers["location"])
    assert page.status_code == 200, page.text
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert match is not None
    submitted = browser.post(
        f"/admin/governance/tasks/{task_id}/confirm",
        data={
            "confirmation_id": confirmation_id,
            "csrf_token": html.unescape(match.group(1)),
        },
    )
    assert submitted.status_code in {200, 303}, submitted.text


def _handoff(engine: Engine) -> OnlineHandoff:
    with Session(engine, expire_on_commit=False) as db:
        return db.scalars(select(OnlineHandoff)).one()


def _task(engine: Engine, task_id: str) -> Task:
    with Session(engine, expire_on_commit=False) as db:
        return db.scalars(select(Task).where(Task.task_id == task_id)).one()


def _publish_per_tool_service(session: Session, org: Org) -> None:
    """发布 files_mkdir 的逐工具预览与写入契约，不登记任何共享能力契约。"""
    resolver = FakeResolver()
    admin_id = org.admin.id
    service = register_service(
        session,
        service_declaration(
            service_key="nc_hub_" + uuid.uuid4().hex[:8],
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
        ),
        actor_id=admin_id,
    )
    service = verify_service(session, service.id, actor_id=admin_id, resolver=resolver)
    service = publish_service(
        session,
        service.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    specs = [
        spec for spec in per_tool_specs() if spec.upstream_tool_name == "files_mkdir"
    ]
    assert len(specs) == 2
    for spec in specs:
        writes = not spec.is_preview
        capability = register_capability(
            session,
            service_id=service.id,
            tool_contract_id=spec.contract_id,
            tool_contract_version=spec.version,
            declaration=capability_declaration(
                input_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                    "additionalProperties": False,
                },
                request_template={"method": "POST", "path": "/files"},
                risk={
                    "level": "medium" if writes else "low",
                    "side_effects": ["write" if writes else "read_only"],
                },
                confirmation_policy="confirm" if writes else "none",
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
        capability = verify_capability(
            session, capability.id, actor_id=admin_id, resolver=resolver
        )
        publish_capability(
            session,
            capability.id,
            approver_employee_id=admin_id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )


_SECOND_UID = "synthetic-second-uid"


def _binding_row(db: Session, uid: str = SYNTHETIC_UID) -> EmployeeChannelBinding:
    return db.scalars(
        select(EmployeeChannelBinding).where(
            EmployeeChannelBinding.external_user_id == uid
        )
    ).one()


def _add_second_binding(engine: Engine) -> None:
    """A second, older Nextcloud binding of the same employee."""
    with Session(engine) as db:
        db.add(
            EmployeeChannelBinding(
                employee_id=_binding_row(db).employee_id,
                channel_type="nextcloud",
                external_user_id=_SECOND_UID,
                verified_at=datetime.now(UTC) - timedelta(days=1),
                status="active",
            )
        )
        db.commit()


def _revoke_nextcloud_binding(engine: Engine, admin_id: int) -> None:
    with Session(engine) as db:
        binding = _binding_row(db)
        binding.status = "revoked"
        db.commit()


def _rebind_nextcloud(engine: Engine, admin_id: int) -> None:
    _revoke_nextcloud_binding(engine, admin_id)
    with Session(engine) as db:
        binding = _binding_row(db)
        binding.status = "active"
        binding.verified_at = datetime.now(UTC)
        db.commit()


def _reassign_nextcloud(engine: Engine, admin_id: int) -> None:
    _revoke_nextcloud_binding(engine, admin_id)
    with Session(engine) as db:
        binding = _binding_row(db)
        binding.employee_id = admin_id
        binding.status = "active"
        binding.verified_at = datetime.now(UTC)
        db.commit()


def _deny_reads(engine: Engine, admin_id: int) -> None:
    document = initial_policy_document("1.0.1")
    [rule] = [r for r in document["rules"] if r["rule_id"] == "nc_read_call"]
    rule["effect"] = "deny"
    with Session(engine) as db:
        admin = resolve_employee_principal(db, employee_id=admin_id)
        draft = create_draft(db, document=document, principal=admin)
        publish(db, policy_version_id=draft.id, principal=admin)
        db.commit()


class HookedReadUpstream(PreviewPlanUpstream):
    """Runs a hook while a files_list call is at the upstream."""

    on_read: Callable[[], None] | None = None

    def _tools_call(self, request, response_headers):
        if (request.get("params") or {}).get("name") == "files_list" and self.on_read:
            self.on_read()
        return super()._tools_call(request, response_headers)


_READ_REVOCATIONS = [
    pytest.param(_deny_reads, "policy_denied", id="policy"),
    pytest.param(_revoke_nextcloud_binding, "identity_unverified", id="unbound"),
    pytest.param(_rebind_nextcloud, "identity_unverified", id="rebound"),
    pytest.param(_reassign_nextcloud, "identity_unverified", id="reassigned"),
]


@pytest.mark.parametrize(("revoke", "code"), _READ_REVOCATIONS)
def test_stored_read_result_is_withheld_after_revocation(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    revoke: Callable[[Engine, int], None],
    code: str,
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    admin_ids: list[int] = []

    def build_world(db: Session) -> Org:
        org = _world(db)
        admin_ids.append(org.admin.id)
        return org

    with _hub_and_relay(
        engine, session, monkeypatch, build_world=build_world
    ) as (hub, browser, issued, _upstream, _access_token):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        body = _body("nc-read-revoked", tool="nextcloud.files.list")
        _add_second_binding(engine)
        submitted = _submit(hub, issued, body).json()
        assert _open_relay(browser, submitted["read"]["url"]).status_code == 200
        before = _get(hub, issued, submitted["request_id"])
        assert "result" in before.json()["read"]
        assert "binding" not in before.text
        with Session(engine) as db:
            [row] = db.scalars(select(NextcloudReadHandoff)).all()
            assert row.read_binding_id == _binding_row(db).id

        revoke(engine, admin_ids[0])
        queried = _get(hub, issued, submitted["request_id"])
        replayed = _submit(hub, issued, body)

    for response in (queried, replayed):
        assert response.status_code == 403, response.text
        assert response.json()["error"]["code"] == code
        assert "content_location" not in response.text
        assert "binding" not in response.text


def test_revoking_an_unused_binding_keeps_the_stored_result(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        _upstream,
        _access_token,
    ):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        _add_second_binding(engine)
        submitted = _submit(
            hub, issued, _body("nc-read-other", tool="nextcloud.files.list")
        ).json()
        assert _open_relay(browser, submitted["read"]["url"]).status_code == 200
        with Session(engine) as db:
            _binding_row(db, _SECOND_UID).status = "revoked"
            db.commit()
        queried = _get(hub, issued, submitted["request_id"])

    assert queried.status_code == 200, queried.text
    assert "result" in queried.json()["read"]


@pytest.mark.parametrize(
    "revoke", [_deny_reads, _revoke_nextcloud_binding], ids=["policy", "unbound"]
)
def test_revocation_during_the_upstream_read_withholds_the_page(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    revoke: Callable[[Engine, int], None],
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    admin_ids: list[int] = []

    def build_world(db: Session) -> Org:
        org = _world(db)
        admin_ids.append(org.admin.id)
        return org

    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        build_world=build_world,
        upstream_class=HookedReadUpstream,
    ) as (hub, browser, issued, upstream, _access_token):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        submitted = _submit(
            hub, issued, _body("nc-read-midway", tool="nextcloud.files.list")
        ).json()
        upstream.on_read = lambda: revoke(engine, admin_ids[0])
        opened = _open_relay(browser, submitted["read"]["url"])
        queried = _get(hub, issued, submitted["request_id"])

    assert len(_forwarded_calls(upstream)) == 1
    assert opened.status_code != 200
    assert "synthetic ok" not in opened.text
    assert queried.json()["status"] == "failed"
    assert "result" not in queried.json()["read"]


def _remove_roles(db: Session, employee: Employee) -> None:
    db.execute(delete(EmployeeRole).where(EmployeeRole.employee_id == employee.id))


def _disable_employee(db: Session, employee: Employee) -> None:
    employee.status = "inactive"


@pytest.mark.parametrize(
    ("revoke", "code"),
    [
        pytest.param(None, None, id="unchanged"),
        pytest.param(_remove_roles, "capability_not_granted", id="role"),
        pytest.param(_disable_employee, "principal_disabled", id="disabled"),
    ],
)
def test_page_uses_the_roles_held_when_it_is_returned(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    revoke: Callable[[Session, Employee], None] | None,
    code: str | None,
) -> None:
    """The read tool requires a permission that only the role grants."""
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    employee_ids: list[int] = []

    def build_world(db: Session) -> Org:
        number = ROLE_PERMISSION_NUMBERS["employee"][0]
        permission = "/".join(permission_by_number(number).key)
        org = _world(db, read_permissions=(permission,))
        employee_ids.append(org.employee.id)
        return org

    def change() -> None:
        if revoke is not None:
            with Session(engine) as db:
                revoke(db, db.get(Employee, employee_ids[0]))
                db.commit()

    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        build_world=build_world,
        upstream_class=HookedReadUpstream,
    ) as (hub, browser, issued, upstream, _access_token):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        submitted = _submit(
            hub, issued, _body("nc-read-roles", tool="nextcloud.files.list")
        ).json()
        upstream.on_read = change
        opened = _open_relay(browser, submitted["read"]["url"])

    assert len(_forwarded_calls(upstream)) == 1
    with Session(engine) as db:
        [row] = db.scalars(select(NextcloudReadHandoff)).all()
    if code is None:
        assert opened.status_code == 200, opened.text
        assert "synthetic ok" in opened.text
        assert row.status == "COMPLETED"
    else:
        assert opened.status_code == 409, opened.text
        assert opened.headers[RESULT_HEADER] == code
        assert "synthetic ok" not in opened.text
        assert (row.status, row.reason_code, row.result) == ("FAILED", code, None)


@pytest.mark.parametrize(
    ("during_catalog", "catalog_requests"),
    [
        pytest.param(False, 0, id="before_open"),
        pytest.param(True, 1, id="during_catalog"),
    ],
)
def test_role_revoked_before_the_read_never_reads_upstream(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    during_catalog: bool,
    catalog_requests: int,
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    employee_ids: list[int] = []
    built: list[bool] = []

    def build_world(db: Session) -> Org:
        number = ROLE_PERMISSION_NUMBERS["employee"][0]
        permission = "/".join(permission_by_number(number).key)
        org = _world(db, read_permissions=(permission,))
        employee_ids.append(org.employee.id)
        return org

    def revoke_roles() -> None:
        with Session(engine) as db:
            _remove_roles(db, db.get(Employee, employee_ids[0]))
            db.commit()

    build_session = nextcloud_gateway.NextcloudGateway._build_session

    async def observed_build_session(self, **kwargs):
        view = await build_session(self, **kwargs)
        built.append(True)
        if during_catalog:
            revoke_roles()
        return view

    monkeypatch.setattr(
        nextcloud_gateway.NextcloudGateway,
        "_build_session",
        observed_build_session,
    )
    with _hub_and_relay(
        engine, session, monkeypatch, build_world=build_world
    ) as (hub, browser, issued, upstream, _access_token):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        submitted = _submit(
            hub, issued, _body("nc-read-unread", tool="nextcloud.files.list")
        ).json()
        if not during_catalog:
            revoke_roles()
        opened = _open_relay(browser, submitted["read"]["url"])

    assert opened.status_code == 409, opened.text
    assert opened.headers[RESULT_HEADER] == "capability_not_granted"
    assert len(built) == catalog_requests
    assert _forwarded_calls(upstream) == []
    with Session(engine) as db:
        [row] = db.scalars(select(NextcloudReadHandoff)).all()
        assert row.status == "PENDING"
        assert db.scalars(select(Task)).all() == []


def _per_tool_world(session: Session) -> Org:
    org = make_org(session)
    _publish_per_tool_service(session, org)
    session.commit()
    return org


def _task_capabilities(engine: Engine) -> list[list[str]]:
    with Session(engine, expire_on_commit=False) as db:
        return sorted(
            list(task.requested_capabilities) for task in db.scalars(select(Task))
        )


def _publish_share(session: Session, org: Any) -> None:
    """在同一企业再发布共享及其预览，供一个计划携带两组独立写入。"""
    resolver = FakeResolver()
    admin_id = org.admin.id
    service = register_service(
        session,
        service_declaration(
            service_key="nc_share_" + secrets.token_hex(4),
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
        ),
        actor_id=admin_id,
    )
    service = verify_service(session, service.id, actor_id=admin_id, resolver=resolver)
    service = publish_service(
        session,
        service.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    for contract_id, writes in (
        (SHARE_TOOL, True),
        (SHARE_TOOL + ".preview", False),
    ):
        capability = register_capability(
            session,
            service_id=service.id,
            tool_contract_id=contract_id,
            tool_contract_version="1.4.0",
            declaration=capability_declaration(
                input_schema={
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "with": {"type": "string"},
                    },
                    "required": ["path", "with"],
                    "additionalProperties": False,
                },
                request_template={"method": "POST", "path": "/shares"},
                risk={
                    "level": "medium" if writes else "low",
                    "side_effects": ["write" if writes else "read_only"],
                },
                confirmation_policy="confirm" if writes else "none",
                required_permissions=[],
                hooks={
                    "idempotency": {"strategy": "key_fields", "fields": ["path"]},
                    "reconciliation": {"strategy": "record_lookup"},
                    "verification": {"strategy": "response_schema"},
                },
                tool_mapping={
                    "hub_tool_name": contract_id,
                    "upstream_tool_name": "files_share",
                    "mapping_version": "1.0.0",
                },
            ),
            actor_id=admin_id,
        )
        capability = verify_capability(
            session, capability.id, actor_id=admin_id, resolver=resolver
        )
        publish_capability(
            session,
            capability.id,
            approver_employee_id=admin_id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )
    session.commit()


@contextmanager
def _hub_and_relay(
    engine: Engine,
    session: Session,
    monkeypatch,
    *,
    build_world: Callable[[Session], Org] = _world,
    upstream_class: type = PreviewPlanUpstream,
    publish_share: bool = False,
    **upstream_options: Any,
) -> Iterator[tuple[TestClient, TestClient, Any, Any, str]]:
    """装配真实 Hub 与执行桥，返回 (hub, browser, issued, upstream, access_token)。"""
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "agentmgr.example")

    org = build_world(session)
    if publish_share:
        _publish_share(session, org)
    publish_initial_policy(
        session,
        resolve_employee_principal(session, employee_id=org.admin.id),
        version="1.0.0",
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="nextcloud",
            external_user_id=SYNTHETIC_UID,
            verified_at=datetime.now(UTC),
            status="active",
        )
    )
    session.commit()
    issued = _token(session, org)

    access_token = "synthetic-access-" + secrets.token_hex(24)
    # 假上游的 files_mkdir 未声明 plan_state，预览不返回它。
    upstream = upstream_class(
        accepted_authorization="Bearer " + access_token,
        **{"preview_plan_state": None, **upstream_options},
    )
    adapter = make_adapter(upstream)
    token_transport = httpx2.MockTransport(
        lambda _request: httpx2.Response(
            200, json={"access_token": access_token, "token_type": "Bearer"}
        )
    )
    trusted_settings = TrustedPageSettings(
        authorize_url=CLOUD + "/apps/mcp/oauth/authorize",
        token_url=CLOUD + "/apps/mcp/oauth/token",
        client_id="synthetic-public-client",
        redirect_uri=ORIGIN + TRUSTED_CALLBACK_PATH,
        session_secret=secrets.token_hex(32),
    )
    trusted_page = TrustedGovernanceService(
        settings=trusted_settings, adapter=adapter, token_transport=token_transport
    )
    relay_app = create_relay_app(
        settings=replace(trusted_settings, redirect_uri=ORIGIN + AWEB_CALLBACK_PATH),
        adapter=adapter,
        session_factory=lambda: Session(engine),
        token_transport=token_transport,
    )
    relay_app.dependency_overrides[get_governance_service] = lambda: trusted_page

    configure_nextcloud_relay(NextcloudRelayConfig(enabled=True, base_url=ORIGIN))
    try:
        with (
            _client(engine) as hub,
            TestClient(
                relay_app,
                base_url=ORIGIN,
                follow_redirects=False,
                client=("127.0.0.1", 43210),
            ) as browser,
        ):
            yield hub, browser, issued, upstream, access_token
    finally:
        configure_nextcloud_relay(None)


@pytest.mark.parametrize(
    ("build_world", "expected_capabilities"),
    [
        pytest.param(
            _world,
            [
                ["nextcloud.files.create.preview@1.4.0"],
                ["nextcloud.files.create@1.4.0"],
            ],
            id="shared",
        ),
        pytest.param(
            _per_tool_world,
            [
                ["nextcloud.tool.files_mkdir.preview@1.4.0"],
                ["nextcloud.tool.files_mkdir@1.4.0"],
            ],
            id="per_tool",
        ),
    ],
)
def test_hub_submit_to_relay_execution_and_query(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    build_world: Callable[[Session], Org],
    expected_capabilities: list[list[str]],
) -> None:
    responses: list[Any] = []
    with _hub_and_relay(
        engine, session, monkeypatch, build_world=build_world
    ) as (
        hub,
        browser,
        issued,
        upstream,
        access_token,
    ):
        # 1. Hub 提交只建计划和接力。
        submitted = _submit(hub, issued, _body("nc-end-to-end"))
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        assert relay["status"] == "PENDING"
        assert _forwarded_calls(upstream) == []

        # 2. 首次打开链接完成预览，停在确认门禁。
        previewed = _open_relay(browser, relay["url"])
        assert previewed.status_code == 200, previewed.text
        assert previewed.headers[RESULT_HEADER] == "awaiting_confirmation"
        assert len(_forwarded_calls(upstream)) == 1
        handoff = _handoff(engine)
        assert handoff.status == "BOUND"
        assert handoff.write_call_id is None
        assert _task(engine, handoff.task_id).state == "awaiting_confirmation"
        link = re.search(r'href="([^"]+)"', previewed.text)
        assert link is not None
        assert handoff.task_id in html.unescape(link.group(1))

        # 3. 在受信页面确认，此时仍没有写入。
        with Session(engine) as db:
            confirmation_id = db.scalars(
                select(TaskConfirmation.confirmation_id).where(
                    TaskConfirmation.task_id == handoff.task_id,
                    TaskConfirmation.status == "pending",
                )
            ).one()
        _confirm(browser, handoff.task_id, confirmation_id)
        assert _task(engine, handoff.task_id).state == "queued"
        assert len(_forwarded_calls(upstream)) == 1

        # 4. 重新授权后执行一次。
        executed = _open_relay(browser, relay["url"])
        assert executed.status_code == 200, executed.text
        assert executed.headers[RESULT_HEADER] == "completed"

        # 5. Hub 查询看到完成状态，且不再给出链接。
        queried = _get(hub, issued, request_id)
        assert queried.status_code == 200, queried.text
        # 6. 重开已完成的链接：提示已完成，不要求重提。
        reopened = browser.get(relay["url"])
        assert reopened.status_code == 410, reopened.text
        assert reopened.headers[RESULT_HEADER] == "handoff_completed"
        assert "该步骤已完成，无需重新提交" in reopened.text
        assert "原幂等键" not in reopened.text
        responses = [submitted, previewed, executed, queried]

    assert queried.json()["status"] == "completed"
    [finished] = queried.json()["relays"]
    assert finished["status"] == "COMPLETED"
    assert "expires_at" not in finished
    assert "url" not in finished
    assert _handoff(engine).status == "COMPLETED"
    assert _task(engine, handoff.task_id).state == "succeeded"
    assert _task_capabilities(engine) == expected_capabilities
    calls = [
        json.loads(item["body"])["params"] for item in _forwarded_calls(upstream)
    ]
    assert [call["name"] for call in calls] == ["files_mkdir", "files_mkdir"]
    assert calls[0]["arguments"] == {"path": PATH}
    assert calls[1]["arguments"] == {"path": PATH, "confirm": True}
    # Hub 令牌不得到达上游，两种令牌都不得出现在响应里。
    hub_token = issued.plaintext_token
    if any(hub_token in repr(item["headers"]) for item in upstream.received):
        raise AssertionError("hub token reached upstream")
    if any(
        value in response.text
        for value in (access_token, hub_token)
        for response in responses
    ):
        raise AssertionError("sensitive value returned to client")


def test_sent_write_stays_reconciling_after_preview_ttl(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """写入已发送且结果未知：跨过预览期限后只能等待对账。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        upstream_class=ConfirmFaultUpstream,
        confirm_error=httpx2.ReadTimeout("synthetic write fault"),
    ) as (hub, browser, issued, upstream, _access_token):
        body = _body("nc-unknown-write")
        submitted = _submit(hub, issued, body)
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        previewed = _open_relay(browser, relay["url"])
        assert previewed.headers[RESULT_HEADER] == "awaiting_confirmation"
        task_id = _handoff(engine).task_id
        with Session(engine) as db:
            confirmation_id = db.scalars(
                select(TaskConfirmation.confirmation_id).where(
                    TaskConfirmation.task_id == task_id,
                    TaskConfirmation.status == "pending",
                )
            ).one()
        _confirm(browser, task_id, confirmation_id)

        executed = _open_relay(browser, relay["url"])
        assert executed.status_code == 409, executed.text
        assert executed.headers[RESULT_HEADER] == "write_result_unknown"
        _assert_unknown_write_page(executed.text)
        call_id = _handoff(engine).write_call_id
        assert call_id is not None
        assert len(_forwarded_calls(upstream)) == 2

        # Hub 查询、重复提交和接力链接都跨过预览期限；Hub 令牌仍有效。
        shift = timedelta(seconds=handoffs.PREVIEW_TTL_SECONDS + 1)
        original_utcnow = handoffs._utcnow

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + shift

        monkeypatch.setattr(hub_requests, "_utcnow", lambda: datetime.now(UTC) + shift)
        monkeypatch.setattr(nextcloud_relay, "datetime", Later)
        monkeypatch.setattr(
            handoffs, "_utcnow", lambda now=None: original_utcnow(now) + shift
        )

        queried = _get(hub, issued, request_id)
        replayed = _submit(hub, issued, body)
        for response in (queried, replayed):
            assert response.status_code == 200, response.text
            [pending] = response.json()["relays"]
            assert pending["status"] == "RECONCILING"
            assert pending["handoff_id"] == relay["handoff_id"]
            assert "url" not in pending
            assert "expires_at" not in pending

        reopened = browser.get(relay["url"])
        assert reopened.status_code == 409, reopened.text
        assert reopened.headers[RESULT_HEADER] == "task_not_executable"
        _assert_unknown_write_page(reopened.text)

        handoff = _handoff(engine)
        assert (handoff.status, handoff.write_call_id) == ("BOUND", call_id)
        assert len(_forwarded_calls(upstream)) == 2


@pytest.mark.parametrize("stage", ["awaiting_confirmation", "queued", "unknown"])
def test_pending_per_tool_relay_blocks_direct_shared_call(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    stage: str,
) -> None:
    """逐工具接力未决时，直连共享能力的同一调用必须拒绝。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        build_world=_per_tool_world,
        upstream_class=ConfirmFaultUpstream,
        confirm_error=httpx2.ReadTimeout("synthetic write fault"),
    ) as (hub, browser, issued, upstream, _access_token):
        submitted = _submit(hub, issued, _body(f"nc-cross-entry-{stage}"))
        assert submitted.status_code == 200, submitted.text
        [relay] = submitted.json()["relays"]
        _open_relay(browser, relay["url"])
        handoff = _handoff(engine)
        if stage != "awaiting_confirmation":
            with Session(engine) as db:
                confirmation_id = db.scalars(
                    select(TaskConfirmation.confirmation_id).where(
                        TaskConfirmation.task_id == handoff.task_id,
                        TaskConfirmation.status == "pending",
                    )
                ).one()
            _confirm(browser, handoff.task_id, confirmation_id)
        if stage == "unknown":
            _open_relay(browser, relay["url"])
        forwarded = len(_forwarded_calls(upstream))

        config = connector.B2ConnectorConfig()
        plan = connector.build_write_call_plan(
            capability="nextcloud.files.create@1.4.0",
            tool_name="files_mkdir",
            arguments={
                "path": PATH,
                "confirm": True,
                "plan_state": "synthetic-other-preview",
            },
            config=config,
        )
        bound = _task(engine, handoff.task_id)
        # 授权与幂等身份保持独立，只有查重跨入口。
        assert plan.client_task_ref != bound.client_task_ref
        assert plan.payload_hash != bound.payload_hash
        with Session(engine) as db:
            actor = resolve_employee_principal(db, employee_id=handoff.employee_id)
            with pytest.raises(connector.ConnectorRejected) as excinfo:
                connector.open_write_task(db, actor=actor, plan=plan, config=config)
            assert excinfo.value.code == "handoff_task_bound"
        assert len(_forwarded_calls(upstream)) == forwarded


def test_hub_read_is_consumed_once_and_only_projected_to_mcp(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        upstream,
        access_token,
    ):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        submitted = _submit(
            hub, issued, _body("nc-read", tool="nextcloud.files.list")
        )
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        url = submitted.json()["read"]["url"]
        assert _forwarded_calls(upstream) == []

        opened = _open_relay(browser, url)
        assert opened.status_code == 200, opened.text
        assert opened.headers[RESULT_HEADER] == "completed"
        # 正文只出现在受信页面。
        assert "synthetic ok" in opened.text

        queried = _get(hub, issued, request_id)
        reopened = browser.get(url)

    assert queried.json()["status"] == "completed"
    assert queried.json()["read"]["result"] == {
        "schema_version": 1,
        "tool": "files_list",
        "fields": {},
        "content_location": "trusted_page_only",
    }
    assert "synthetic ok" not in queried.text
    assert access_token not in opened.text + queried.text
    assert reopened.status_code == 410
    assert reopened.headers[RESULT_HEADER] == "handoff_closed"
    assert len(_forwarded_calls(upstream)) == 1
    with Session(engine) as db:
        [task] = db.scalars(select(Task)).all()
        assert task.state == "succeeded"
        assert db.scalars(select(OnlineHandoff)).all() == []


def _assert_unknown_write_page(page: str) -> None:
    assert "写入可能已经发生" in page
    assert "请勿重复提交" in page
    assert "等待核对" in page
    assert "请求未被接受" not in page
    assert "重新提交原请求" not in page


def test_rejected_write_is_shown_denied_and_never_sent(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """确认被拒：展示终态、撤掉链接；查询、重提和旧链接都不再写入。"""
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        upstream,
        _access_token,
    ):
        body = _body("nc-rejected-write")
        submitted = _submit(hub, issued, body)
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        previewed = _open_relay(browser, relay["url"])
        assert previewed.headers[RESULT_HEADER] == "awaiting_confirmation"
        task_id = _handoff(engine).task_id
        with Session(engine) as db:
            task = db.scalars(select(Task).where(Task.task_id == task_id)).one()
            confirmation_id = db.scalars(
                select(TaskConfirmation.confirmation_id).where(
                    TaskConfirmation.task_id == task_id,
                    TaskConfirmation.status == "pending",
                )
            ).one()
            reject_confirmation(
                db,
                task_id=task_id,
                actor=resolve_employee_principal(
                    db, employee_id=task.requester_employee_id
                ),
                confirmation_id=confirmation_id,
            )
            db.commit()
        assert _task(engine, task_id).state == "denied"

        def facts() -> tuple[Any, ...]:
            # _handoff 用 one()，同时保证没有新建接力。
            handoff = _handoff(engine)
            with Session(engine) as db:
                task_ids = sorted(db.scalars(select(Task.task_id)))
                operation = db.get(BusinessOperation, handoff.operation_id)
                return (
                    handoff.status,
                    handoff.task_id,
                    handoff.write_call_id,
                    task_ids,
                    _task(engine, task_id).state,
                    operation.status,
                    operation.active_writer_task_id,
                    len(_forwarded_calls(upstream)),
                )

        before = facts()
        assert before[:3] == ("BOUND", task_id, None)

        def assert_denied() -> None:
            for response in (
                _get(hub, issued, request_id),
                _submit(hub, issued, body),
            ):
                assert response.status_code == 200, response.text
                assert response.json()["request_id"] == request_id
                [entry] = response.json()["relays"]
                assert entry["status"] == "DENIED"
                assert entry["reason_code"] == "write_task_denied"
                assert entry["handoff_id"] == relay["handoff_id"]
                assert "url" not in entry
                assert "expires_at" not in entry
            reopened = _open_relay(browser, relay["url"])
            assert reopened.status_code == 409, reopened.text
            assert reopened.headers[RESULT_HEADER] == "task_not_executable"
            assert facts() == before

        assert_denied()

        # 跨过预览期限后仍是拒绝，不变成 EXPIRED，也不换发接力。
        shift = timedelta(seconds=handoffs.PREVIEW_TTL_SECONDS + 1)
        original_utcnow = handoffs._utcnow

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + shift

        monkeypatch.setattr(hub_requests, "_utcnow", lambda: datetime.now(UTC) + shift)
        monkeypatch.setattr(nextcloud_relay, "datetime", Later)
        monkeypatch.setattr(
            handoffs, "_utcnow", lambda now=None: original_utcnow(now) + shift
        )
        assert_denied()


class StaleMkdirUpstream(PreviewPlanUpstream):
    """确认写入时只返回新计划，上游没有任何写入。"""

    def _tools_call(self, request, response_headers):
        params = request.get("params") or {}
        if (params.get("arguments") or {}).get("confirm") is not True:
            return super()._tools_call(request, response_headers)
        result = {
            "isError": False,
            "content": [{"type": "text", "text": "synthetic new plan"}],
            "structuredContent": {"requiresConfirmation": True},
        }
        return self._result_response(request.get("id"), result, response_headers)


def _assert_plan_changed_page(response: Any) -> None:
    assert response.status_code == 409, response.text
    assert response.headers[RESULT_HEADER] == "plan_changed"
    assert "本次未写入" in response.text
    assert "写入可能已经发生" not in response.text
    assert "原幂等键" not in response.text


def test_plan_change_is_shown_failed_and_stays_blocked(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """已发送且明确未写入：展示失败与核对要求，请求人无法解除阻断。"""
    with _hub_and_relay(
        engine, session, monkeypatch, upstream_class=StaleMkdirUpstream
    ) as (hub, browser, issued, upstream, _access_token):
        body = _body("nc-plan-changed")
        submitted = _submit(hub, issued, body)
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        _open_relay(browser, relay["url"])
        task_id = _handoff(engine).task_id
        with Session(engine) as db:
            confirmation_id = db.scalars(
                select(TaskConfirmation.confirmation_id).where(
                    TaskConfirmation.task_id == task_id,
                    TaskConfirmation.status == "pending",
                )
            ).one()
        _confirm(browser, task_id, confirmation_id)

        _assert_plan_changed_page(_open_relay(browser, relay["url"]))

        def blocked_facts() -> tuple[Any, ...]:
            handoff = _handoff(engine)
            with Session(engine) as db:
                attempt = db.scalars(
                    select(TaskAttempt).where(TaskAttempt.task_id == task_id)
                ).one()
                operation = db.get(BusinessOperation, handoff.operation_id)
                return (
                    handoff.status,
                    handoff.task_id,
                    handoff.write_call_id is not None,
                    attempt.side_effect_conclusion,
                    operation.status,
                    operation.active_writer_task_id,
                )

        before = blocked_facts()
        assert before == ("BOUND", task_id, True, "UNKNOWN", "in_flight", task_id)

        for response in (
            _get(hub, issued, request_id),
            _submit(hub, issued, body),
        ):
            assert response.status_code == 200, response.text
            [entry] = response.json()["relays"]
            assert entry["status"] == "FAILED"
            assert entry["reason_code"] == "upstream_plan_changed"
            assert entry["reconciliation_required"] is True
            assert entry["handoff_id"] == relay["handoff_id"]
            assert "url" not in entry
            assert "expires_at" not in entry
        _assert_plan_changed_page(browser.get(relay["url"]))

        assert blocked_facts() == before
        assert len(_forwarded_calls(upstream)) == 2


# --- 一个请求内的两组独立写入 -------------------------------------------------


def _two_write_body(key: str) -> dict[str, Any]:
    steps = []
    for name, tool, arguments in (
        ("share", SHARE_TOOL, SHARE_ARGS),
        ("mkdir", "nextcloud.files.mkdir", {"path": PATH}),
    ):
        steps.append(
            {
                "step_id": f"{name}_preview",
                "action_id": f"{tool}.preview",
                "depends_on": [],
                "arguments": arguments,
            }
        )
        steps.append(
            {
                "step_id": f"{name}_write",
                "action_id": tool,
                "depends_on": [f"{name}_preview"],
                "arguments": arguments,
            }
        )
    return {"idempotency_key": key, "plan": {"proposed_steps": steps}}


def _relay_row(engine: Engine, handoff_id: str) -> OnlineHandoff:
    with Session(engine, expire_on_commit=False) as db:
        return db.scalars(
            select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff_id)
        ).one()


def _open_and_confirm(engine: Engine, browser: TestClient, relay: Any) -> str:
    """预览并由请求人在受信页面确认，返回写任务编号；此时未写入。"""
    previewed = _open_relay(browser, relay["url"])
    assert previewed.headers[RESULT_HEADER] == "awaiting_confirmation"
    task_id = _relay_row(engine, relay["handoff_id"]).task_id
    with Session(engine) as db:
        confirmation_id = db.scalars(
            select(TaskConfirmation.confirmation_id).where(
                TaskConfirmation.task_id == task_id,
                TaskConfirmation.status == "pending",
            )
        ).one()
    _confirm(browser, task_id, confirmation_id)
    return task_id


def _reject_approval(engine: Engine, monkeypatch, task_id: str) -> None:
    """经受信页面服务拒绝审批；只替换会话解析，决定与收尾走真实代码。"""
    page = TrustedGovernanceService(
        settings=TrustedPageSettings(
            authorize_url=CLOUD + "/apps/mcp/oauth/authorize",
            token_url=CLOUD + "/apps/mcp/oauth/token",
            client_id="synthetic-public-client",
            redirect_uri=ORIGIN + TRUSTED_CALLBACK_PATH,
            session_secret=secrets.token_hex(32),
        )
    )
    approver_id = _task(engine, task_id).approver_employee_id
    with Session(engine) as db:
        approver = db.get(Employee, approver_id)
        actor = TrustedActor(
            identity=Principal(
                employee_id=approver.id, company_id=approver.company_id
            ),
            governance=resolve_employee_principal(db, employee_id=approver.id),
        )
        monkeypatch.setattr(
            page, "_resolve_session", lambda *_args: SimpleNamespace(actor=actor)
        )
        csrf = page._csrf_store.issue(
            {
                "employee_id": actor.employee_id,
                "action": "approve",
                "task_id": task_id,
                "confirmation_id": "",
            },
            ttl_seconds=60,
        )
        result = page.submit_approval(
            db,
            task_id=task_id,
            decision="reject",
            csrf_token=csrf,
            session_cookie=None,
        )
    assert result.status_code == 303


def _confirmed_writes(upstream: Any) -> list[str]:
    calls = [
        json.loads(item["body"])["params"] for item in _forwarded_calls(upstream)
    ]
    return [
        call["name"] for call in calls if call["arguments"].get("confirm") is True
    ]


@pytest.mark.parametrize("sibling", ["pending", "queued"])
def test_rejection_stops_the_other_unsent_write_of_the_request(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    sibling: str,
) -> None:
    """一组审批被拒后请求终止；另一组未预览或已确认，都不能再发。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        publish_share=True,
        preview_plan_state="synthetic-plan-state",
    ) as (hub, browser, issued, upstream, _access_token):
        body = _two_write_body(f"nc-two-writes-{sibling}")
        submitted = _submit(hub, issued, body)
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        relays = {item["step_id"]: item for item in submitted.json()["relays"]}
        assert set(relays) == {"share_write", "mkdir_write"}
        share, mkdir = relays["share_write"], relays["mkdir_write"]

        if sibling == "queued":
            sibling_task = _open_and_confirm(engine, browser, mkdir)
            assert _task(engine, sibling_task).state == "queued"
        rejected_task = _open_and_confirm(engine, browser, share)
        assert _task(engine, rejected_task).state == "awaiting_approval"
        _reject_approval(engine, monkeypatch, rejected_task)
        assert _task(engine, rejected_task).state == "denied"

        def sibling_facts() -> tuple[Any, ...]:
            row = _relay_row(engine, mkdir["handoff_id"])
            with Session(engine) as db:
                return (
                    row.status,
                    row.task_id,
                    row.write_call_id,
                    sorted(db.scalars(select(Task.task_id))),
                    len(_forwarded_calls(upstream)),
                )

        before = sibling_facts()
        assert before[0] == ("BOUND" if sibling == "queued" else "PENDING")
        assert before[2] is None

        for response in (_get(hub, issued, request_id), _submit(hub, issued, body)):
            assert response.status_code == 200, response.text
            assert response.json()["status"] == "failed"
            entries = {item["step_id"]: item for item in response.json()["relays"]}
            assert entries["share_write"]["status"] == "DENIED"
            assert entries["mkdir_write"]["status"] == before[0]
            assert all("url" not in item for item in entries.values())

        # 拒绝前拿到的链接仍能打开，但发送前被拒绝。
        reopened = _open_relay(browser, mkdir["url"])
        assert reopened.status_code == 409, reopened.text
        assert reopened.headers[RESULT_HEADER] == "task_terminal_state_immutable"
        assert sibling_facts() == before
        assert _confirmed_writes(upstream) == []


def test_failed_request_without_rejection_can_still_send(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """没有被拒任务的 failed 请求不受新限制，已确认的写入照常执行。"""
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        upstream,
        _access_token,
    ):
        submitted = _submit(hub, issued, _body("nc-ordinary-failed"))
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        _open_and_confirm(engine, browser, relay)
        # 直接置状态，模拟与拒绝无关的粗粒度 failed。
        with Session(engine) as db:
            request = db.scalars(
                select(HubRequest).where(HubRequest.request_id == request_id)
            ).one()
            request.status = "failed"
            db.commit()

        executed = _open_relay(browser, relay["url"])
        assert executed.headers[RESULT_HEADER] == "completed", executed.text
        assert _confirmed_writes(upstream) == ["files_mkdir"]


# --- 拒绝终止后回收兄弟接力 ---------------------------------------------------


class HeldUpstream(PreviewPlanUpstream):
    """让 files_mkdir 的预览或写入停在上游，直到测试放行。"""

    def __init__(self, *, hold_confirm: bool, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.hold_confirm = hold_confirm
        self.entered = threading.Event()
        self.release = threading.Event()

    def _tools_call(self, request, response_headers):
        params = request.get("params") or {}
        confirm = (params.get("arguments") or {}).get("confirm") is True
        if params.get("name") == "files_mkdir" and confirm is self.hold_confirm:
            self.entered.set()
            assert self.release.wait(30), "held upstream call was never released"
        return super()._tools_call(request, response_headers)


def _cancel(hub: TestClient, issued: Any, request_id: str) -> Any:
    return hub.post(f"/api/v1/requests/{request_id}/cancel", headers=_auth(issued))


def _writer_facts(engine: Engine, handoff_id: str) -> tuple[Any, ...]:
    row = _relay_row(engine, handoff_id)
    with Session(engine) as db:
        operation = db.get(BusinessOperation, row.operation_id)
        return (
            row.status,
            row.write_call_id is not None,
            operation.status,
            operation.active_writer_task_id,
        )


def _submit_two_writes(hub: TestClient, issued: Any, key: str) -> tuple[str, Any, Any]:
    submitted = _submit(hub, issued, _two_write_body(key))
    assert submitted.status_code == 200, submitted.text
    relays = {item["step_id"]: item for item in submitted.json()["relays"]}
    return submitted.json()["request_id"], relays["share_write"], relays["mkdir_write"]


@pytest.mark.parametrize("sibling", ["pending", "awaiting_confirmation", "queued"])
def test_concurrent_cancel_reclaims_unsent_sibling_once(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    sibling: str,
) -> None:
    """发起人并发取消：未发兄弟接力、任务和写占用只回收一次。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        publish_share=True,
        preview_plan_state="synthetic-plan-state",
    ) as (hub, browser, issued, upstream, _access_token):
        request_id, share, mkdir = _submit_two_writes(
            hub, issued, f"nc-reclaim-{sibling}"
        )
        sibling_task = None
        if sibling == "awaiting_confirmation":
            previewed = _open_relay(browser, mkdir["url"])
            assert previewed.headers[RESULT_HEADER] == sibling
            sibling_task = _relay_row(engine, mkdir["handoff_id"]).task_id
        elif sibling == "queued":
            sibling_task = _open_and_confirm(engine, browser, mkdir)
        rejected_task = _open_and_confirm(engine, browser, share)
        _reject_approval(engine, monkeypatch, rejected_task)
        rejected_before = _writer_facts(engine, share["handoff_id"])
        calls = len(_forwarded_calls(upstream))

        barrier = threading.Barrier(2)

        def cancel() -> Any:
            barrier.wait(10)
            return _cancel(hub, issued, request_id)

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = [
                future.result(30)
                for future in [pool.submit(cancel), pool.submit(cancel)]
            ]

        for response in responses:
            assert response.status_code == 200, response.text
            assert response.json()["status"] == "failed"
            assert response.json()["cancelled"] is False
            assert response.json()["pending_reconciliation"] == []
        status, sent, _operation_status, writer = _writer_facts(
            engine, mkdir["handoff_id"]
        )
        assert (status, sent, writer) == ("CANCELLED", False, None)
        if sibling_task is not None:
            assert _task(engine, sibling_task).state == "cancelled"
            with Session(engine) as db:
                open_confirmations = db.scalars(
                    select(TaskConfirmation.id).where(
                        TaskConfirmation.task_id == sibling_task,
                        TaskConfirmation.status.in_(("pending", "satisfied")),
                    )
                ).all()
            assert open_confirmations == []
        assert _writer_facts(engine, share["handoff_id"]) == rejected_before
        assert len(_forwarded_calls(upstream)) == calls


@pytest.mark.parametrize("phase", ["preview", "write"])
def test_cancel_keeps_sibling_with_call_in_flight(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    phase: str,
) -> None:
    """兄弟调用在途时拒绝并取消：保留接力；预览返回后也不再建写任务。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        publish_share=True,
        upstream_class=HeldUpstream,
        hold_confirm=phase == "write",
        preview_plan_state="synthetic-plan-state",
    ) as (hub, browser, issued, upstream, _access_token):
        request_id, share, mkdir = _submit_two_writes(
            hub, issued, f"nc-in-flight-{phase}"
        )
        rejected_task = _open_and_confirm(engine, browser, share)
        if phase == "write":
            _open_and_confirm(engine, browser, mkdir)

        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(_open_relay, browser, mkdir["url"])
            try:
                assert upstream.entered.wait(30)
                _reject_approval(engine, monkeypatch, rejected_task)
                before = _writer_facts(engine, mkdir["handoff_id"])
                cancelled = _cancel(hub, issued, request_id)
                assert cancelled.status_code == 200, cancelled.text
                assert cancelled.json()["pending_reconciliation"] == [
                    f"{mkdir['handoff_id']}:close_refused:"
                    "task_active_attempt_unreconciled"
                ]
                assert _writer_facts(engine, mkdir["handoff_id"]) == before
            finally:
                upstream.release.set()
            finished = running.result(30)

        if phase == "write":
            assert before[:3] == ("BOUND", True, "in_flight")
            assert before[3] is not None
            assert finished.headers[RESULT_HEADER] == "completed", finished.text
            assert _writer_facts(engine, mkdir["handoff_id"])[:3] == (
                "COMPLETED",
                True,
                "succeeded",
            )
        else:
            assert finished.headers[RESULT_HEADER] == "task_terminal_state_immutable"
            row = _relay_row(engine, mkdir["handoff_id"])
            assert (row.status, row.task_id) == ("PENDING", None)
            assert _writer_facts(engine, mkdir["handoff_id"])[3] is None
            again = _cancel(hub, issued, request_id)
            assert again.json()["pending_reconciliation"] == []
            assert _relay_row(engine, mkdir["handoff_id"]).status == "CANCELLED"
            assert _confirmed_writes(upstream) == []


def test_rejection_waits_for_send_registration_and_keeps_it(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """发送登记事务未提交时，拒绝须等待；已登记的写入之后不被回收。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        publish_share=True,
        preview_plan_state="synthetic-plan-state",
    ) as (hub, browser, issued, upstream, _access_token):
        request_id, share, mkdir = _submit_two_writes(hub, issued, "nc-register-race")
        rejected_task = _open_and_confirm(engine, browser, share)
        _open_and_confirm(engine, browser, mkdir)

        registering = threading.Event()
        proceed = threading.Event()
        original = handoffs.authorize_call

        def held_authorize(*args: Any, **kwargs: Any) -> Any:
            result = original(*args, **kwargs)
            if kwargs.get("phase") == "write":
                registering.set()
                assert proceed.wait(30), "send registration was never released"
            return result

        monkeypatch.setattr(handoffs, "authorize_call", held_authorize)
        with ThreadPoolExecutor(max_workers=2) as pool:
            sending = pool.submit(_open_relay, browser, mkdir["url"])
            try:
                assert registering.wait(30)
                rejecting = pool.submit(
                    _reject_approval, engine, monkeypatch, rejected_task
                )
                done, _pending = wait([rejecting], timeout=1)
                assert not done
            finally:
                proceed.set()
            sent = sending.result(30)
            rejecting.result(30)

        assert sent.headers[RESULT_HEADER] == "completed", sent.text
        cancelled = _cancel(hub, issued, request_id)
        assert cancelled.status_code == 200, cancelled.text
        assert cancelled.json()["status"] == "failed"
        assert _writer_facts(engine, mkdir["handoff_id"])[:3] == (
            "COMPLETED",
            True,
            "succeeded",
        )
        assert _confirmed_writes(upstream) == ["files_mkdir"]
