"""A-Web 执行桥：真实服务层的 TH-39 与执行后状态回归（#171）。

使用真实的 NextcloudRelayService、治理服务与隔离 PostgreSQL 测试库，只把
Nextcloud 上游换成进程内假服务。与 test_nextcloud_aweb.py 的路由替身测试互补。

建单复用 P4-3 的构造函数，并补上原 Hub 令牌来源和接力标记。Hub 的
hub.requests.submit 入口不在本文件范围内。

运行会清空业务表，只能指向隔离测试库。凭据和令牌均为合成值。
"""

from __future__ import annotations

import json
import logging
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.mcp.nextcloud_gateway import build_nextcloud_gateway
from app.api.rest.principal import TrustedActor
from app.db.models.organization import Company, Employee
from app.governance.principal import (
    resolve_employee_principal,
    system_recovery_principal,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud import NextcloudCredentials
from app.integrations.nextcloud_b2 import relay as nextcloud_relay
from app.integrations.nextcloud_b2.aweb import AWebRejected
from app.integrations.nextcloud_b2.link_delivery import (
    ENV_LINK_DELIVERY_ENABLED,
    ENV_LINK_DELIVERY_SANDBOX_URL,
    ENV_LINK_DELIVERY_TEST_UID,
    link_delivery_from_env,
)
from app.plans import handoffs, nextcloud_requests
from app.plans.models import (
    BusinessOperation,
    HubRequest,
    OnlineHandoff,
    PlanBudgetLedger,
)
from app.security.approval.config import TrustedPageSettings
from app.security.approval.service import TrustedGovernanceService
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import record_dispatch_failure, request_cancel
from app.tests.governance.helpers import make_org
from app.tests.integrations.nextcloud.fake_upstream import (
    DEFAULT_TOOLS,
    SYNTHETIC_UID,
    _tool,
)
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp import test_p4_3_handoff_flow as flow
from app.tests.mcp.test_nextcloud_write_gates import (
    PLAN_NEW,
    PLAN_OLD,
    SECOND_UID,
    _approve_on_trusted_page,
    _base_env,
    _clear_audit_ledger,  # noqa: F401 - autouse audit cleanup fixture
    _confirm_on_trusted_page,
    _forwarded_calls,
    _task,
    write_world,  # noqa: F401 - pytest fixture
)
from app.tests.tasks.conftest import _schema, engine  # noqa: F401 - pytest fixtures

OTHER_COMPANY_UID = "synthetic-other-company"
MKDIR_ARGS = {"path": "/synthetic-relay-dir"}
SHARE_ARGS = {"path": "/synthetic/relay.pdf", "with": "user:synthetic-recipient"}


@pytest.fixture(autouse=True)
def _app_logging(_schema: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """迁移里的 fileConfig 会停用已有记录器，重新启用后日志断言才有效。"""
    for name, logger in list(logging.root.manager.loggerDict.items()):
        if name.startswith("app.") and isinstance(logger, logging.Logger):
            monkeypatch.setattr(logger, "disabled", False)


@dataclass
class Relay:
    engine: Any
    world: Any
    fake: Any
    service: nextcloud_relay.NextcloudRelayService
    credentials: NextcloudCredentials
    bundle: Any
    token_id: int

    async def preflight(self) -> None:
        await self.service.preflight(handoff_id=self.bundle.handoff_id)

    async def run(self, service: Any = None) -> Any:
        return await (service or self.service).run_online(
            handoff_id=self.bundle.handoff_id,
            credentials=self.credentials,
            client_addr="127.0.0.1",
            forwarded_for=None,
        )

    async def refused(self, status_code: int | set[int], *codes: str, **kwargs: Any) -> str:
        with pytest.raises(AWebRejected) as caught:
            await self.run(**kwargs)
        expected = status_code if isinstance(status_code, set) else {status_code}
        assert caught.value.status_code in expected
        assert caught.value.code in codes
        return caught.value.code

    def handoff(self) -> Any:
        return flow._handoff_row(self.engine, self.bundle.handoff_id)

    def task_count(self) -> int:
        with Session(self.engine) as session:
            return session.scalar(select(func.count()).select_from(Task))

    def calls(self) -> int:
        return len(_forwarded_calls(self.fake))

    def snapshot(self) -> tuple[Any, ...]:
        row = self.handoff()
        return (
            row.status,
            row.task_id,
            row.payload_hash,
            row.write_call_id,
            self.task_count(),
            self.calls(),
        )

    def decide(self) -> None:
        """在受信页面完成当前任务的确认，或独立审批。"""
        task = _task(self.engine, self.handoff().task_id)
        if task.state == "awaiting_approval":
            _approve_on_trusted_page(
                self.engine, task.task_id, employee_id=task.approver_employee_id
            )
            return
        with Session(self.engine) as session:
            confirmation_id = session.scalar(
                select(TaskConfirmation.confirmation_id).where(
                    TaskConfirmation.task_id == task.task_id,
                    TaskConfirmation.status == "pending",
                )
            )
        assert confirmation_id is not None
        _confirm_on_trusted_page(
            self.engine,
            task.task_id,
            confirmation_id,
            employee_id=self.world.employee_id,
        )

    def revoke_origin(self) -> None:
        with Session(self.engine) as session:
            admin = session.get(Employee, self.world.admin_id)
            revoke_token(
                session,
                principal=Principal(employee_id=admin.id, company_id=admin.company_id),
                token_id=self.token_id,
                reason="synthetic_test",
            )
            session.commit()


@asynccontextmanager
async def relay_for(
    engine: Any,
    world: Any,
    monkeypatch: pytest.MonkeyPatch,
    *,
    tool_name: str = "files_mkdir",
    contract_id: str = "nextcloud.files.create",
    args: dict[str, Any] = MKDIR_ARGS,
    upstream: type = flow.PreviewPlanUpstream,
    link_delivery: Any = None,
    **upstream_options: Any,
):
    _base_env(monkeypatch)
    authorization = "Bearer synthetic-" + secrets.token_hex(24)
    upstream_options.setdefault("preview_plan_state", PLAN_OLD)
    fake = upstream(accepted_authorization=authorization, **upstream_options)
    adapter = make_adapter(fake)

    def sessions() -> Session:
        return Session(engine)

    gateway = build_nextcloud_gateway(adapter=adapter, session_factory=sessions)
    service = nextcloud_relay.NextcloudRelayService(
        gateway, session_factory=sessions, link_delivery=link_delivery
    )

    with Session(engine) as session:
        admin = session.get(Employee, world.admin_id)
        issued = issue_token(
            session,
            principal=Principal(employee_id=admin.id, company_id=admin.company_id),
            employee_id=world.employee_id,
            scopes=("hub.read", "hub.write"),
            ttl=3600,
        )
        token_id = issued.token_id
        session.commit()

    original = flow.register_or_get_request

    def register_from_hub_token(session: Session, **kwargs: Any) -> Any:
        kwargs["source_token_id"] = token_id
        kwargs["normalized_input"] = {
            **kwargs["normalized_input"],
            "nextcloud_relay": {"origin": "plan"},
        }
        return original(session, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(flow, "register_or_get_request", register_from_hub_token)
        bundle = flow._create_plan_and_handoff(
            engine,
            world,
            tool_name=tool_name,
            write_contract_id=contract_id,
            business_args=args,
        )
    try:
        yield Relay(
            engine,
            world,
            fake,
            service,
            NextcloudCredentials(authorization),
            bundle,
            token_id,
        )
    finally:
        await adapter.aclose()


def _assert_not_persisted(engine: Any, *values: str) -> None:
    """扫描 public 下全部表；失败信息只给表名。"""
    with engine.connect() as connection:
        tables = connection.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
            )
        ).scalars()
        for table in list(tables):
            for value in values:
                found = connection.execute(
                    text(
                        f'SELECT count(*) FROM "{table}" AS r '
                        "WHERE strpos(r::text, :value) > 0"
                    ),
                    {"value": value},
                ).scalar_one()
                if found:
                    pytest.fail(f"sensitive value persisted in {table}", pytrace=False)


def _write_arguments(relay: Relay) -> list[dict[str, Any]]:
    """上游实际收到的带 confirm 的调用参数。"""
    sent = [
        json.loads(item["body"])["params"]["arguments"]
        for item in _forwarded_calls(relay.fake)
    ]
    return [arguments for arguments in sent if arguments.get("confirm") is True]


# --- 正常路径与执行后状态 -----------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool_name", "contract_id", "args", "gates"),
    [
        ("files_mkdir", "nextcloud.files.create", MKDIR_ARGS, ["confirmation"]),
        (
            "files_share",
            "nextcloud.files.share",
            SHARE_ARGS,
            ["confirmation", "approval"],
        ),
    ],
)
async def test_gated_write_executes_once_and_settles(
    write_world, engine, monkeypatch, caplog, tool_name, contract_id, args, gates
):
    caplog.set_level(logging.DEBUG)
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        tool_name=tool_name,
        contract_id=contract_id,
        args=args,
    ) as relay:
        await relay.preflight()
        for gate in gates:
            outcome = await relay.run()
            assert outcome.code == f"awaiting_{gate}"
            assert outcome.next_url
            assert relay.handoff().status == "BOUND"
            assert relay.handoff().write_call_id is None
            assert relay.calls() == 1
            assert _write_arguments(relay) == []
            relay.decide()

        assert (await relay.run()).code == "completed"

        row = relay.handoff()
        assert row.status == "COMPLETED"
        assert row.completed_at is not None
        assert row.write_call_id is not None
        assert _task(engine, row.task_id).state == "succeeded"
        assert _write_arguments(relay) == [
            {**args, "confirm": True, "plan_state": PLAN_OLD}
        ]
        assert relay.calls() == 2
        with Session(engine) as session:
            operation = session.get(BusinessOperation, relay.bundle.operation_id)
            assert operation.status == "succeeded"
            roles = session.scalars(
                select(PlanBudgetLedger.call_role).where(
                    PlanBudgetLedger.request_id == relay.bundle.request_row_id
                )
            ).all()
            assert sorted(roles) == ["preview", "primary_write"]

        # 完成后重放：预检和执行都拒绝，状态与上游调用不变。
        before = relay.snapshot()
        with pytest.raises(AWebRejected) as caught:
            await relay.preflight()
        assert caught.value.code == "handoff_completed"
        await relay.refused(410, "handoff_completed")
        assert relay.snapshot() == before

        token = relay.credentials.secret.removeprefix("Bearer ")
        _assert_not_persisted(engine, token, PLAN_OLD)
        if token in caplog.text or PLAN_OLD in caplog.text:
            pytest.fail("sensitive value logged", pytrace=False)


# --- 受信页面拒绝审批 ---------------------------------------------------------


@pytest.mark.anyio
async def test_trusted_page_approval_rejection_settles_without_send(
    write_world, engine, monkeypatch
):
    """审批被拒：请求失败、写占用释放、接力不再可发，上游没有写入。"""
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        tool_name="files_share",
        contract_id="nextcloud.files.share",
        args=SHARE_ARGS,
    ) as relay:
        assert (await relay.run()).code == "awaiting_confirmation"
        relay.decide()
        assert (await relay.run()).code == "awaiting_approval"
        task_id = relay.handoff().task_id
        approver_id = _task(engine, task_id).approver_employee_id

        page = TrustedGovernanceService(
            settings=TrustedPageSettings(
                authorize_url="https://cloud.example.invalid/apps/mcp/oauth/authorize",
                token_url="https://cloud.example.invalid/apps/mcp/oauth/token",
                client_id="synthetic-public-client",
                redirect_uri="https://agentmgr.example/admin/governance/oauth/callback",
                session_secret=secrets.token_hex(32),
            )
        )
        with Session(engine) as session:
            approver = session.get(Employee, approver_id)
            actor = TrustedActor(
                identity=Principal(
                    employee_id=approver.id, company_id=approver.company_id
                ),
                governance=resolve_employee_principal(
                    session, employee_id=approver.id
                ),
            )
            # 身份核验另有用例；这里只替换会话解析，决定与收尾走真实代码。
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
                session,
                task_id=task_id,
                decision="reject",
                csrf_token=csrf,
                session_cookie=None,
            )
        assert result.status_code == 303

        row = relay.handoff()
        assert _task(engine, task_id).state == "denied"
        assert (row.status, row.write_call_id) == ("BOUND", None)
        with Session(engine) as session:
            operation = session.get(BusinessOperation, relay.bundle.operation_id)
            assert operation.status == "failed_no_side_effects"
            assert operation.active_writer_task_id is None
            request = session.get(HubRequest, relay.bundle.request_row_id)
            assert request.status == "failed"
            entry = nextcloud_requests.project_relay(
                config=nextcloud_requests.NextcloudRelayConfig(
                    enabled=True, base_url="https://agentmgr.example"
                ),
                step_id="write",
                handoff=session.get(OnlineHandoff, row.id),
                is_requester=True,
                link_allowed=True,
                now=datetime.now(UTC),
            )
        assert entry == {
            "step_id": "write",
            "status": "DENIED",
            "reason_code": "write_task_denied",
            "handoff_id": row.handoff_id,
        }

        before = relay.snapshot()
        await relay.refused(409, "task_not_executable")
        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


@pytest.mark.anyio
@pytest.mark.parametrize("closed_state", ["cancelled", "timed_out"])
async def test_closed_unsent_write_has_no_link_and_never_sends(
    write_world, engine, monkeypatch, closed_state
):
    """取消或超时的未发送写入：展示任务终态、不带链接，之后不再发送。"""
    async with relay_for(engine, write_world, monkeypatch) as relay:
        assert (await relay.run()).code == "awaiting_confirmation"
        task_id = relay.handoff().task_id
        if closed_state == "timed_out":
            # 只有 queued 能在发送前超时。
            relay.decide()
        with Session(engine) as session:
            task = session.scalar(select(Task).where(Task.task_id == task_id))
            if closed_state == "cancelled":
                request_cancel(
                    session,
                    task_id=task_id,
                    actor=resolve_employee_principal(
                        session, employee_id=task.requester_employee_id
                    ),
                )
            else:
                record_dispatch_failure(
                    session,
                    task_id=task_id,
                    actor=system_recovery_principal(task.company_id),
                    outcome="deadline_exceeded",
                )
            session.commit()
        assert _task(engine, task_id).state == closed_state

        row = relay.handoff()
        with Session(engine) as session:
            handoff = session.get(OnlineHandoff, row.id)
            # 过了接力期限后仍展示任务终态，不变成 EXPIRED。
            for now in (datetime.now(UTC), datetime.now(UTC) + timedelta(days=1)):
                entry = nextcloud_requests.project_relay(
                    config=nextcloud_requests.NextcloudRelayConfig(
                        enabled=True, base_url="https://agentmgr.example"
                    ),
                    step_id="write",
                    handoff=handoff,
                    is_requester=True,
                    link_allowed=True,
                    now=now,
                )
                assert entry == {
                    "step_id": "write",
                    "status": closed_state.upper(),
                    "reason_code": f"write_task_{closed_state}",
                    "handoff_id": row.handoff_id,
                }

        before = relay.snapshot()
        await relay.refused(409, "task_not_executable")
        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


# --- Hub 请求完成回调 ---------------------------------------------------------


def _prepare_completion(relay: Relay, monkeypatch: pytest.MonkeyPatch) -> None:
    """补齐完成回调的前提。

    现有夹具发布的是 http_template 服务，这里只替换在线服务类型判断。
    请求状态按 Hub 激活计划后的取值设置。
    """
    monkeypatch.setattr(
        nextcloud_requests,
        "is_online_nextcloud_capability",
        lambda _driver_kind, contract_id: contract_id.startswith("nextcloud."),
    )
    with Session(relay.engine) as session:
        session.get(HubRequest, relay.bundle.request_row_id).status = "in_progress"
        session.commit()


def _request_status(relay: Relay) -> str:
    with Session(relay.engine) as session:
        return session.get(HubRequest, relay.bundle.request_row_id).status


@pytest.mark.anyio
async def test_completed_write_completes_hub_request(
    write_world, engine, monkeypatch
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        _prepare_completion(relay, monkeypatch)
        await relay.run()
        assert _request_status(relay) == "in_progress"
        relay.decide()

        assert (await relay.run()).code == "completed"

        assert _request_status(relay) == "completed"
        assert len(_write_arguments(relay)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("reopen", ["preflight", "run"])
async def test_failed_completion_callback_is_compensated_without_resend(
    write_world, engine, monkeypatch, caplog, reopen
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        _prepare_completion(relay, monkeypatch)
        await relay.run()
        relay.decide()
        detail = "synthetic-callback-detail-" + secrets.token_hex(8)

        def fail(*_args: Any, **_kwargs: Any) -> bool:
            raise RuntimeError(detail)

        with monkeypatch.context() as patch:
            patch.setattr(nextcloud_relay, "complete_relay_request", fail)
            assert (await relay.run()).code == "completed"

        assert relay.handoff().status == "COMPLETED"
        assert _request_status(relay) == "in_progress"
        assert "completion callback failed: RuntimeError" in caplog.text
        assert detail not in caplog.text
        before = relay.snapshot()

        with pytest.raises(AWebRejected) as caught:
            if reopen == "preflight":
                await relay.preflight()
            else:
                await relay.run()

        assert (caught.value.status_code, caught.value.code) == (410, "handoff_completed")
        assert _request_status(relay) == "completed"
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1


# --- 传输链接交付（#233）------------------------------------------------------

_SANDBOX = "https://sandbox.example.invalid"
_LINK_TOOL_CASES = [
    ("files_upload", "nextcloud.files.create", {"path": "/synthetic/new.txt"}),
    ("files_checkout", "nextcloud.files.edit", {"path": "/synthetic/old.txt"}),
]


def _link(kind: str) -> str:
    return _SANDBOX + "/apps/mcp/checkout/" + "_".join(("ncmcp", "co", kind, "a" * 32))


def _link_policy(uid: str = SYNTHETIC_UID) -> Any:
    return link_delivery_from_env(
        _SANDBOX + "/apps/mcp/oauth/authorize",
        {
            ENV_LINK_DELIVERY_ENABLED: "true",
            ENV_LINK_DELIVERY_SANDBOX_URL: _SANDBOX,
            ENV_LINK_DELIVERY_TEST_UID: uid,
        },
    )


class LinkUpstream(flow.PreviewPlanUpstream):
    """预览返回计划，确认调用只返回 content 文本 JSON。"""

    def __init__(self, *, document: dict[str, Any], **kwargs: Any) -> None:
        self.document = document
        super().__init__(**kwargs)

    def _tools_call(self, request, response_headers):
        arguments = (request.get("params") or {}).get("arguments") or {}
        if arguments.get("confirm") is True:
            result = {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(self.document)}],
            }
        else:
            result = {
                "isError": False,
                "content": [{"type": "text", "text": "synthetic preview plan"}],
                "structuredContent": {
                    "requiresConfirmation": True,
                    "plan_state": PLAN_OLD,
                },
            }
        return self._result_response(request.get("id"), result, response_headers)


def _link_relay(engine, world, monkeypatch, case, *, document, policy):
    tool_name, contract_id, args = case
    return relay_for(
        engine,
        world,
        monkeypatch,
        tool_name=tool_name,
        contract_id=contract_id,
        args=args,
        upstream=LinkUpstream,
        link_delivery=policy,
        document=document,
        tools=[
            *DEFAULT_TOOLS,
            _tool(tool_name, confirm=True, plan_state=True, read_only=False),
        ],
    )


async def _run_through_gates(relay: Relay) -> Any:
    for _ in range(4):
        outcome = await relay.run()
        if outcome.code.startswith("awaiting_"):
            relay.decide()
        elif outcome.code != "preview_ready":
            return outcome
    pytest.fail("write never executed", pytrace=False)


@pytest.mark.anyio
@pytest.mark.parametrize("case", _LINK_TOOL_CASES, ids=lambda case: case[0])
async def test_issued_link_stays_bound_and_is_never_resent(
    write_world, engine, monkeypatch, caplog, case
):
    caplog.set_level(logging.DEBUG)
    expiry = "2027-01-01T00:15:00Z"
    if case[0] == "files_upload":
        links = [_link("c")]
        document = {"uploadUrl": links[0], "expiresAt": expiry}
    else:
        links = [_link("d"), _link("u")]
        document = {
            "download_url": links[0],
            "upload_url": links[1],
            "expires_at": expiry,
        }
    async with _link_relay(
        engine,
        write_world,
        monkeypatch,
        case,
        document=document,
        policy=_link_policy(),
    ) as relay:
        _prepare_completion(relay, monkeypatch)

        outcome = await _run_through_gates(relay)

        assert outcome.code == "link_issued_unverified"
        assert outcome.links.upload_url == links[-1]
        row = relay.handoff()
        assert row.status == "BOUND"
        assert _task(engine, row.task_id).state == "verifying"
        assert _request_status(relay) == "in_progress"
        before = relay.snapshot()
        for attempt in (relay.preflight, relay.run):
            with pytest.raises(AWebRejected) as caught:
                await attempt()
            assert caught.value.write_outcome_unknown is True
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1
        _assert_not_persisted(engine, *links)
        if any(link in caplog.text for link in links):
            pytest.fail("transfer link logged", pytrace=False)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "document",
    [
        {"requiresSharedConfirmation": True},
        {"uploadUrl": "https://other.example.invalid/x", "expiresAt": "x"},
    ],
)
async def test_answer_without_valid_link_is_not_success(
    write_world, engine, monkeypatch, document
):
    async with _link_relay(
        engine,
        write_world,
        monkeypatch,
        _LINK_TOOL_CASES[0],
        document=document,
        policy=_link_policy(),
    ) as relay:
        with pytest.raises(AWebRejected) as caught:
            await _run_through_gates(relay)

        assert caught.value.code == "write_result_unknown"
        assert caught.value.write_outcome_unknown is True
        row = relay.handoff()
        assert row.status == "BOUND"
        assert _task(engine, row.task_id).state == "unknown"
        before = relay.snapshot()
        with pytest.raises(AWebRejected):
            await relay.run()
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1


class LinkFaultUpstream(LinkUpstream):
    """确认调用发出后超时，或返回带错误标记的结果。"""

    def __init__(self, *, fault: str, **kwargs: Any) -> None:
        self.fault = fault
        super().__init__(**kwargs)

    def _tools_call(self, request, response_headers):
        arguments = (request.get("params") or {}).get("arguments") or {}
        if arguments.get("confirm") is not True:
            return super()._tools_call(request, response_headers)
        if self.fault == "timeout":
            raise httpx2.ReadTimeout("synthetic link write timeout")
        result = {
            "isError": True,
            "content": [{"type": "text", "text": "synthetic link error"}],
        }
        return self._result_response(request.get("id"), result, response_headers)


@pytest.mark.anyio
@pytest.mark.parametrize("fault", ["timeout", "tool_error"])
@pytest.mark.parametrize("case", _LINK_TOOL_CASES, ids=lambda case: case[0])
async def test_failed_link_write_is_unknown_and_never_resent(
    write_world, engine, monkeypatch, case, fault
):
    tool_name, contract_id, args = case
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        tool_name=tool_name,
        contract_id=contract_id,
        args=args,
        upstream=LinkFaultUpstream,
        link_delivery=_link_policy(),
        document={},
        fault=fault,
        tools=[
            *DEFAULT_TOOLS,
            _tool(tool_name, confirm=True, plan_state=True, read_only=False),
        ],
    ) as relay:
        with pytest.raises(AWebRejected) as caught:
            await _run_through_gates(relay)

        assert caught.value.code == "write_result_unknown"
        assert caught.value.write_outcome_unknown is True
        row = relay.handoff()
        assert row.status == "BOUND"
        assert _task(engine, row.task_id).state == "unknown"
        before = relay.snapshot()
        with pytest.raises(AWebRejected):
            await relay.run()
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1


@pytest.mark.anyio
async def test_other_account_is_refused_at_preflight(write_world, engine, monkeypatch):
    async with _link_relay(
        engine,
        write_world,
        monkeypatch,
        _LINK_TOOL_CASES[0],
        document={},
        policy=_link_policy("synthetic-dedicated-other"),
    ) as relay:
        for attempt in (relay.preflight, relay.run):
            with pytest.raises(AWebRejected) as caught:
                await attempt()
            assert caught.value.code == "link_delivery_account_denied"
        assert relay.calls() == 0


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", ["files_upload", "files_checkout"])
async def test_link_tools_are_refused_before_any_issuance(
    write_world, engine, monkeypatch, tool_name
):
    # 拦截只看工具名，两个工具共用已发布的 files.create 契约即可建单。
    async with relay_for(engine, write_world, monkeypatch, tool_name=tool_name) as relay:
        before = relay.snapshot()

        for attempt in (relay.preflight, relay.run):
            with pytest.raises(AWebRejected) as caught:
                await attempt()
            assert (caught.value.status_code, caught.value.code) == (
                403,
                "link_delivery_not_authorized",
            )
            assert caught.value.write_outcome_unknown is False

        assert relay.snapshot() == before
        assert relay.handoff().status == "PENDING"
        assert relay.calls() == 0


@pytest.mark.anyio
@pytest.mark.parametrize("reopen", ["preflight", "run"])
async def test_earlier_link_tool_record_is_not_reported_completed(
    write_world, engine, monkeypatch, reopen
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        _prepare_completion(relay, monkeypatch)
        await relay.run()
        relay.decide()

        def fail(*_args: Any, **_kwargs: Any) -> bool:
            raise RuntimeError("synthetic callback failure")

        with monkeypatch.context() as patch:
            patch.setattr(nextcloud_relay, "complete_relay_request", fail)
            await relay.run()
        before = relay.snapshot()
        # 用已写入的记录模拟拦截生效前留下的数据。
        monkeypatch.setattr(
            nextcloud_relay,
            "LINK_TOOLS",
            frozenset({"files_mkdir"}),
        )

        with pytest.raises(AWebRejected) as caught:
            await getattr(relay, reopen)()

        assert caught.value.code == "link_delivery_not_authorized"
        assert caught.value.write_outcome_unknown is True
        assert _request_status(relay) == "in_progress"
        assert relay.snapshot() == before


# --- TH-39-4 / 5：身份、企业、停用 --------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("bound_first", [False, True])
@pytest.mark.parametrize("intruder", ["same_company", "other_company"])
async def test_th39_4_5_foreign_identity_cannot_use_handoff(
    write_world, engine, monkeypatch, intruder, bound_first
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        if bound_first:
            await relay.run()
        uid = SECOND_UID
        if intruder == "other_company":
            uid = OTHER_COMPANY_UID
            with Session(engine) as session:
                other = make_org(session)
                session.add(
                    EmployeeChannelBinding(
                        employee_id=other.employee.id,
                        channel_type="nextcloud",
                        external_user_id=uid,
                        verified_at=datetime.now(UTC),
                        status="active",
                    )
                )
                session.commit()
        relay.fake.user_id = uid
        before = relay.snapshot()

        await relay.refused(404, "handoff_not_found")

        assert relay.snapshot() == before

        # 被拒的尝试不得破坏本人的接力。
        relay.fake.user_id = SYNTHETIC_UID
        assert (await relay.run()).code == "awaiting_confirmation"


@pytest.mark.anyio
@pytest.mark.parametrize("bound_first", [False, True])
@pytest.mark.parametrize("disabled", ["employee", "company"])
async def test_th39_5_disabled_subject_has_no_side_effect(
    write_world, engine, monkeypatch, disabled, bound_first
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        if bound_first:
            await relay.run()
            relay.decide()
        with Session(engine) as session:
            employee = session.get(Employee, write_world.employee_id)
            if disabled == "employee":
                employee.status = "inactive"
            else:
                session.get(Company, employee.company_id).status = "suspended"
            session.commit()
        before = relay.snapshot()

        with pytest.raises(AWebRejected) as caught:
            await relay.preflight()
        assert caught.value.code == "identity_unverified"
        await relay.refused({403, 409}, "identity_unverified")

        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


@pytest.mark.anyio
@pytest.mark.parametrize("failure", ["no_uid", "unbound_uid"])
async def test_unverified_upstream_identity_is_refused(
    write_world, engine, monkeypatch, failure
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        relay.fake.user_id = None if failure == "no_uid" else "synthetic-unbound"
        before = relay.snapshot()

        await relay.refused(403, "identity_unverified")

        assert relay.snapshot() == before
        assert relay.calls() == 0


# --- TH-39-7 / 9：过期与撤权 --------------------------------------------------


@pytest.mark.anyio
async def test_th39_7_expired_pending_handoff(write_world, engine, monkeypatch):
    async with relay_for(engine, write_world, monkeypatch) as relay:

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + timedelta(hours=1)

        # 只推进执行桥读取的时间，Hub 令牌仍在有效期内。
        monkeypatch.setattr(nextcloud_relay, "datetime", Later)
        before = relay.snapshot()

        with pytest.raises(AWebRejected) as caught:
            await relay.preflight()
        assert (caught.value.status_code, caught.value.code) == (410, "grant_expired")
        await relay.refused(410, "grant_expired")

        assert relay.snapshot() == before
        assert relay.calls() == 0


@pytest.mark.anyio
@pytest.mark.parametrize("phase", ["before_preview", "before_decision", "before_write"])
async def test_th39_9_revoked_origin_token_stops_relay(
    write_world, engine, monkeypatch, phase
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        await relay.preflight()
        if phase != "before_preview":
            await relay.run()
        if phase == "before_write":
            relay.decide()
        relay.revoke_origin()
        before = relay.snapshot()

        with pytest.raises(AWebRejected) as caught:
            await relay.preflight()
        assert caught.value.code == "identity_unverified"
        await relay.refused(409, "identity_unverified")

        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


@pytest.mark.anyio
async def test_th39_9_revocation_during_preview_blocks_binding(
    write_world, engine, monkeypatch
):
    """预览在途时撤权：上游只读调用已发出，但不得产生写入。"""
    async with relay_for(engine, write_world, monkeypatch) as relay:
        original = relay.fake._tools_call
        revoked = []

        def revoke_then_answer(request: Any, headers: Any) -> Any:
            if not revoked:
                revoked.append(True)
                relay.revoke_origin()
            return original(request, headers)

        monkeypatch.setattr(relay.fake, "_tools_call", revoke_then_answer)

        with pytest.raises(AWebRejected):
            await relay.run()

        assert revoked
        assert relay.calls() == 1
        assert _write_arguments(relay) == []
        assert relay.handoff().write_call_id is None
        assert relay.handoff().status != "COMPLETED"


class StructuredLinkUpstream(LinkUpstream):
    """确认调用返回指定的文本与 structuredContent。"""

    def _tools_call(self, request, response_headers):
        arguments = (request.get("params") or {}).get("arguments") or {}
        if arguments.get("confirm") is not True:
            return super()._tools_call(request, response_headers)
        result = {
            "isError": False,
            "content": [{"type": "text", "text": self.document["text"]}],
            "structuredContent": self.document["structured"],
        }
        return self._result_response(request.get("id"), result, response_headers)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "shape",
    [
        "link_fields",
        "mirrored_link_fields",
        "link_in_message",
        "queued",
        "text_link_structured_plan",
        "text_plan_structured_link",
    ],
)
@pytest.mark.parametrize("case", _LINK_TOOL_CASES, ids=lambda case: case[0])
async def test_structured_confirmation_with_traces_is_unknown_and_never_resent(
    write_world, engine, monkeypatch, case, shape
):
    expiry = "2027-01-01T00:15:00Z"
    if case[0] == "files_upload":
        links = [_link("c")]
        issued = {"uploadUrl": links[0], "expiresAt": expiry}
    else:
        links = [_link("d"), _link("u")]
        issued = {
            "download_url": links[0],
            "upload_url": links[1],
            "expires_at": expiry,
        }
    plan = {"requiresConfirmation": True, "plan_state": PLAN_NEW}
    linked = {**plan, **issued}
    prose = "synthetic plan"
    text_value, structured = {
        "link_fields": (prose, linked),
        "mirrored_link_fields": (json.dumps(linked), linked),
        "link_in_message": (prose, {**plan, "message": "use " + links[-1]}),
        "queued": (prose, {**plan, "status": "queued"}),
        "text_link_structured_plan": (json.dumps(issued), plan),
        "text_plan_structured_link": (json.dumps(plan), linked),
    }[shape]
    tool_name, contract_id, args = case
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        tool_name=tool_name,
        contract_id=contract_id,
        args=args,
        upstream=StructuredLinkUpstream,
        link_delivery=_link_policy(),
        document={"text": text_value, "structured": structured},
        tools=[
            *DEFAULT_TOOLS,
            _tool(tool_name, confirm=True, plan_state=True, read_only=False),
        ],
    ) as relay:
        with pytest.raises(AWebRejected) as caught:
            await _run_through_gates(relay)

        assert caught.value.code == "write_result_unknown"
        assert caught.value.write_outcome_unknown is True
        row = relay.handoff()
        assert row.status == "BOUND"
        task = _task(engine, row.task_id)
        assert task.state == "unknown"
        assert "plan_changed" not in task.result
        before = relay.snapshot()
        with pytest.raises(AWebRejected):
            await relay.run()
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1
        _assert_not_persisted(engine, *links)


# --- TH-39-6 / 8：摘要漂移与重复绑定 ------------------------------------------


@pytest.mark.anyio
async def test_th39_6_changed_plan_state_is_not_sent(
    write_world, engine, monkeypatch
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        await relay.run()
        relay.decide()
        # plan_state 只在进程内存中，直接替换以模拟绑定后的漂移。
        deadline, _ = relay.service._plan_states[relay.bundle.handoff_id]
        relay.service._plan_states[relay.bundle.handoff_id] = (deadline, PLAN_NEW)
        before = relay.snapshot()

        await relay.refused(409, "payload_hash_mismatch")

        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


@pytest.mark.anyio
async def test_th39_6_upstream_plan_change_is_not_retried(
    write_world, engine, monkeypatch
):
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        tool_name="files_share",
        contract_id="nextcloud.files.share",
        args=SHARE_ARGS,
        stale_on_confirm=True,
    ) as relay:
        await relay.run()
        relay.decide()
        await relay.run()
        relay.decide()
        task_id = relay.handoff().task_id
        tasks_before = relay.task_count()

        await relay.refused(409, "plan_changed")

        assert len(_write_arguments(relay)) == 1
        assert relay.handoff().status == "BOUND"
        assert relay.handoff().write_call_id is not None
        assert relay.handoff().task_id == task_id
        assert _task(engine, task_id).state == "failed"
        assert relay.task_count() == tasks_before
        task = _task(engine, task_id)
        assert task.result["side_effect_conclusion"] == "UNKNOWN"
        before = relay.snapshot()
        await relay.refused(409, "plan_changed")
        assert relay.snapshot() == before
        assert len(_write_arguments(relay)) == 1
        _assert_not_persisted(engine, PLAN_OLD, PLAN_NEW)


@pytest.mark.anyio
async def test_th39_8_reopening_keeps_one_binding(write_world, engine, monkeypatch):
    """顺序重开接力链接。并发绑定由 handoff 层测试覆盖。"""
    async with relay_for(engine, write_world, monkeypatch) as relay:
        assert (await relay.run()).code == "awaiting_confirmation"
        before = relay.snapshot()

        assert (await relay.run()).code == "awaiting_confirmation"

        assert relay.snapshot() == before
        assert relay.calls() == 1


@pytest.mark.anyio
@pytest.mark.parametrize("loss", ["restart", "deadline"])
async def test_lost_or_expired_preview_releases_handoff_without_write(
    write_world, engine, monkeypatch, loss
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        await relay.run()
        relay.decide()
        old_task_id = relay.handoff().task_id
        tasks_before, calls_before = relay.task_count(), relay.calls()
        service = None
        expected = (409, "preview_state_lost")
        if loss == "restart":
            service = nextcloud_relay.NextcloudRelayService(
                relay.service._gateway,
                session_factory=relay.service._session_factory,
            )
        else:
            # 期限的计算由 handoff 层测试覆盖，这里只验证到期后的处理。
            passed = datetime.now(UTC) - timedelta(seconds=1)
            monkeypatch.setattr(
                handoffs, "bound_send_deadline", lambda _session, *, handoff: passed
            )
            expected = (410, "grant_expired")

        await relay.refused(*expected, service=service)

        row = relay.handoff()
        assert row.status == "EXPIRED"
        assert row.write_call_id is None
        assert _task(engine, old_task_id).state == "cancelled"
        assert (relay.task_count(), relay.calls()) == (tasks_before, calls_before)
        assert _write_arguments(relay) == []
        await relay.refused(410, "handoff_closed", service=service)


@pytest.mark.anyio
async def test_cancelled_handoff_does_not_invite_resubmission(
    write_world, engine, monkeypatch
):
    async with relay_for(engine, write_world, monkeypatch) as relay:
        with Session(engine) as session:
            handoffs.close_handoff(
                session,
                actor=resolve_employee_principal(
                    session, employee_id=write_world.employee_id
                ),
                handoff_id=relay.bundle.handoff_id,
            )
            session.commit()
        before = relay.snapshot()

        with pytest.raises(AWebRejected) as caught:
            await relay.preflight()

        assert (caught.value.status_code, caught.value.code) == (
            410,
            "handoff_cancelled",
        )
        await relay.refused(410, "handoff_cancelled")
        assert relay.snapshot() == before
        assert _write_arguments(relay) == []


@pytest.mark.anyio
async def test_preview_without_plan_state_survives_restart(
    write_world, engine, monkeypatch
):
    """没有 plan_state 就没有可丢失的预览状态：重启后沿用原任务写一次。"""
    async with relay_for(
        engine, write_world, monkeypatch, preview_plan_state=None
    ) as relay:
        await relay.run()
        relay.decide()
        task_id = relay.handoff().task_id
        tasks_before = relay.task_count()
        restarted = nextcloud_relay.NextcloudRelayService(
            relay.service._gateway,
            session_factory=relay.service._session_factory,
        )
        relay.service = restarted

        assert (await relay.run()).code == "completed"

        assert relay.handoff().task_id == task_id
        assert relay.task_count() == tasks_before
        assert len(_write_arguments(relay)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("approval", "runtime_budget"),
    # 600 秒即 Hub 中继两步各 300 秒组装出的计划运行预算。
    [(True, 600), (False, 300), (True, 300)],
)
async def test_only_approval_gated_relay_waits_past_the_preview_ttl(
    write_world, engine, monkeypatch, approval, runtime_budget
):
    """需审批的 A-Web 接力在预算内按任务期限等待，仅确认或预算用尽则过期。"""
    budget_spec = flow.PlanBudgetSpec
    monkeypatch.setattr(
        flow,
        "PlanBudgetSpec",
        lambda **kwargs: budget_spec(
            **{**kwargs, "max_runtime_seconds": runtime_budget}
        ),
    )
    options: dict[str, Any] = (
        {
            "tool_name": "files_share",
            "contract_id": "nextcloud.files.share",
            "args": SHARE_ARGS,
        }
        if approval
        else {}
    )
    async with relay_for(engine, write_world, monkeypatch, **options) as relay:
        await relay.run()
        relay.decide()
        if approval:
            await relay.run()
            relay.decide()
        task_id = relay.handoff().task_id
        shift = timedelta(seconds=handoffs.PREVIEW_TTL_SECONDS + 1)
        original_utcnow = handoffs._utcnow
        original_clock = relay.service._clock

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + shift

        relay.service._clock = lambda: original_clock() + shift.total_seconds()
        monkeypatch.setattr(nextcloud_relay, "datetime", Later)
        monkeypatch.setattr(
            handoffs, "_utcnow", lambda now=None: original_utcnow(now) + shift
        )

        if not approval or runtime_budget <= shift.total_seconds():
            await relay.refused(410, "grant_expired")
            assert relay.handoff().status == "EXPIRED"
            assert _write_arguments(relay) == []
            return

        assert (await relay.run()).code == "completed"

        assert relay.handoff().task_id == task_id
        [arguments] = _write_arguments(relay)
        assert arguments["plan_state"] == PLAN_OLD


# --- 结果未知 -----------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize(
    "fault", [httpx2.ReadTimeout, httpx2.RemoteProtocolError]
)
async def test_unknown_write_result_is_never_resent(
    write_world, engine, monkeypatch, fault
):
    async with relay_for(
        engine,
        write_world,
        monkeypatch,
        upstream=flow.ConfirmFaultUpstream,
        confirm_error=fault("synthetic write fault"),
        preview_plan_state=None,
    ) as relay:
        await relay.run()
        relay.decide()

        await relay.refused(409, "write_result_unknown")

        row = relay.handoff()
        assert row.status == "BOUND"
        assert row.write_call_id is not None
        assert row.completed_at is None
        assert _task(engine, row.task_id).state == "unknown"
        assert len(_write_arguments(relay)) == 1
        before = relay.snapshot()
        await relay.refused(409, "task_not_executable")
        assert relay.snapshot() == before


@pytest.mark.anyio
async def test_settle_failure_after_send_is_reported_as_unknown(
    write_world, engine, monkeypatch
):
    """上游已返回成功但结算失败：不能按未接受处理，也不能重发。"""
    async with relay_for(engine, write_world, monkeypatch) as relay:
        await relay.run()
        relay.decide()

        def fail_settle(*_args: Any, **_kwargs: Any) -> None:
            raise TaskError("evidence_missing", "synthetic settle failure")

        monkeypatch.setattr(handoffs, "settle_call", fail_settle)

        with pytest.raises(AWebRejected) as caught:
            await relay.run()

        assert (caught.value.status_code, caught.value.code) == (
            409,
            "write_result_unknown",
        )
        assert caught.value.write_outcome_unknown is True
        row = relay.handoff()
        assert row.status == "BOUND"
        assert row.write_call_id is not None
        assert len(_write_arguments(relay)) == 1
