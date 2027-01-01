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
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api import hub_requests
from app.api.admin_governance import get_governance_service
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.nextcloud_policy import publish_initial_policy
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud_b2 import relay as nextcloud_relay
from app.integrations.nextcloud_b2.factory import (
    AWEB_CALLBACK_PATH,
    ENABLE_NEXTCLOUD_AWEB_READ_ENV,
    create_relay_app,
)
from app.plans import handoffs
from app.plans.models import BusinessOperation, OnlineHandoff
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.security.approval.config import TrustedPageSettings
from app.security.approval.service import TrustedGovernanceService
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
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


@contextmanager
def _hub_and_relay(
    engine: Engine,
    session: Session,
    monkeypatch,
    *,
    build_world: Callable[[Session], Org] = _world,
    upstream_class: type = PreviewPlanUpstream,
    **upstream_options: Any,
) -> Iterator[tuple[TestClient, TestClient, Any, Any, str]]:
    """装配真实 Hub 与执行桥，返回 (hub, browser, issued, upstream, access_token)。"""
    _base_env(monkeypatch)
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "agentmgr.example")

    org = build_world(session)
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
        preview_plan_state=None,
        **upstream_options,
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
