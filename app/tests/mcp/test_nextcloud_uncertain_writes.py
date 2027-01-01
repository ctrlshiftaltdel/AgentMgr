"""Nextcloud 写入只在明确终态证据下记成功（#240）。

旧直连入口与 A-Web 任务/接力各走一遍：空对象、排队态、文本与结构化内容冲突的
回执不得记成功，结果未知后占用保持、同一写入不再发送；上游 1.4.0 形状的合法
回执仍须完成任务。

治理、任务、Hub、接力与受信页面服务均为真实实现，使用隔离测试库；只有
Nextcloud 上游与 OAuth 令牌端点是进程内合成实现。运行会清空业务表。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import anyio
import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.plans.models import BusinessOperation
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task
from app.tests.api.test_nextcloud_requests import (
    PATH,
    _body,
    _get,
    _schema,  # noqa: F401 - pytest fixture
    _submit,
    _world,
    session,  # noqa: F401 - pytest fixture
)
from app.tests.integrations.nextcloud.fake_upstream import DEFAULT_TOOLS, _tool
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    RESULT_HEADER,
    SHARE_ARGS,
    SHARE_TOOL,
    _assert_unknown_write_page,
    _confirmed_writes,
    _handoff,
    _hub_and_relay,
    _open_and_confirm,
    _open_relay,
    _per_tool_world,
    _task,
    _writer_facts,
)
from app.tests.mcp.test_nextcloud_write_gates import (
    B2_BASIC,
    PLAN_NEW,
    PLAN_OLD,
    _app,
    _approve_on_trusted_page,
    _base_env,
    _clear_audit_ledger,  # noqa: F401 - autouse pytest fixture
    _confirm_on_trusted_page,
    _forwarded_calls,
    _tool_error_code,
    _tool_json,
    _tool_text,
    open_b2_session,
    write_world,  # noqa: F401 - pytest fixture
)
from app.tests.mcp.test_p4_3_handoff_flow import PreviewPlanUpstream

UNVERIFIED = "upstream_write_unverified"


@dataclass(frozen=True)
class Receipt:
    """一次不带错误标记的确认写入回复。"""

    text: str
    structured: dict[str, Any] | None = None


# 上游 1.4.0 的成功形状：files_mkdir 只给 JSON 文本，files_share 的文本与
# structuredContent 是同一份内容。
MKDIR_DONE = {"path": PATH, "created": True, "created_paths": [PATH]}
SHARE_DONE = {
    "shareId": "ocinternal:1",
    "type": "user",
    "with": {"id": "synthetic-recipient", "displayName": "Synthetic Recipient"},
    "permission": "view",
    "reshare": False,
    "expires": None,
    "hasPassword": False,
    "removable": True,
    "path": SHARE_ARGS["path"],
    "action": "create",
    "changed": True,
}
DONE_DOCUMENTS = {"files_mkdir": MKDIR_DONE, "files_share": SHARE_DONE}
GOOD_RECEIPTS = {
    "files_mkdir": Receipt(json.dumps(MKDIR_DONE)),
    "files_share": Receipt(json.dumps(SHARE_DONE), SHARE_DONE),
}

BAD_RECEIPTS = (
    "empty_object_text",
    "empty_object_structured",
    "queued_status",
    "queued_outcome",
    "queued_with_success_fields",
    "text_done_structured_queued",
    "text_queued_structured_done",
    # 结构化确认回执只要带写入、排队、链接或矛盾，就不能按“计划已变”放行。
    "confirm_structured_queued",
    "confirm_mirrored_queued_outcome",
    "confirm_structured_changed",
    "confirm_mirrored_created_paths",
    "confirm_structured_link",
    "confirm_mirrored_link",
    "confirm_text_queued_structured_plan",
    "confirm_text_done_structured_plan",
    "confirm_text_plan_structured_done",
)

#: 不带任何写入迹象的新计划信封。
NEW_PLAN = {"requiresConfirmation": True, "plan_state": PLAN_NEW}


def _mirrored(document: dict[str, Any]) -> Receipt:
    """文本与 structuredContent 是同一份内容。"""
    return Receipt(json.dumps(document), document)


def _bad_receipt(tool_name: str, case: str) -> Receipt:
    done = DONE_DOCUMENTS[tool_name]
    queued = {"status": "queued"}
    linked = {**NEW_PLAN, "uploadUrl": _checkout_link("c")}
    return {
        "empty_object_text": Receipt("{}"),
        "empty_object_structured": Receipt("synthetic receipt", {}),
        "queued_status": Receipt(json.dumps(queued)),
        "queued_outcome": Receipt(json.dumps({"outcome": "queued"})),
        "queued_with_success_fields": Receipt(json.dumps({**done, **queued})),
        "text_done_structured_queued": Receipt(json.dumps(done), queued),
        "text_queued_structured_done": Receipt(json.dumps(queued), done),
        "confirm_structured_queued": Receipt(
            "synthetic plan", {**NEW_PLAN, **queued}
        ),
        "confirm_mirrored_queued_outcome": _mirrored(
            {**NEW_PLAN, "outcome": "queued"}
        ),
        "confirm_structured_changed": Receipt(
            "synthetic plan", {**NEW_PLAN, "changed": True}
        ),
        "confirm_mirrored_created_paths": _mirrored(
            {**NEW_PLAN, "created_paths": [PATH]}
        ),
        "confirm_structured_link": Receipt("synthetic plan", linked),
        "confirm_mirrored_link": _mirrored(linked),
        "confirm_text_queued_structured_plan": Receipt(json.dumps(queued), NEW_PLAN),
        "confirm_text_done_structured_plan": Receipt(json.dumps(done), NEW_PLAN),
        "confirm_text_plan_structured_done": Receipt(json.dumps(NEW_PLAN), done),
    }[case]


class ReceiptUpstream(PreviewPlanUpstream):
    """预览沿用计划信封；确认写入返回指定回执。"""

    def __init__(
        self, *, receipt: Receipt, is_error: bool = False, **kwargs: Any
    ) -> None:
        self.receipt = receipt
        self.is_error = is_error
        super().__init__(**kwargs)

    def _tools_call(self, request, response_headers):
        params = request.get("params") or {}
        if (params.get("arguments") or {}).get("confirm") is not True:
            return super()._tools_call(request, response_headers)
        result: dict[str, Any] = {
            "isError": self.is_error,
            "content": [{"type": "text", "text": self.receipt.text}],
        }
        if self.receipt.structured is not None:
            result["structuredContent"] = self.receipt.structured
        return self._result_response(request.get("id"), result, response_headers)


# --- 旧直连入口 ----------------------------------------------------------------


def _direct_arguments(tool_name: str) -> dict[str, Any]:
    base = (
        {"path": "/synthetic/direct-dir"}
        if tool_name == "files_mkdir"
        else dict(SHARE_ARGS)
    )
    return {**base, "confirm": True, "plan_state": PLAN_OLD}


async def _pass_direct_gates(
    mcp_session: Any,
    engine: Engine,
    employee_id: int,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    """开门禁并完成确认（共享另需独立审批）；返回待执行任务编号。"""
    gate = _tool_json(await mcp_session.call_tool(tool_name, arguments))
    assert gate["status"] == "awaiting_confirmation"
    task_id = gate["task_id"]
    _confirm_on_trusted_page(
        engine, task_id, gate["confirmation_id"], employee_id=employee_id
    )
    if tool_name == "files_share":
        waiting = _task(engine, task_id)
        assert waiting.state == "awaiting_approval"
        _approve_on_trusted_page(
            engine, task_id, employee_id=waiting.approver_employee_id
        )
    assert _task(engine, task_id).state == "queued"
    return task_id


@pytest.mark.anyio
@pytest.mark.parametrize("case", BAD_RECEIPTS)
@pytest.mark.parametrize("tool_name", ["files_mkdir", "files_share"])
async def test_direct_write_without_terminal_proof_stays_unknown(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
    case: str,
) -> None:
    _base_env(monkeypatch)
    upstream = ReceiptUpstream(receipt=_bad_receipt(tool_name, case))
    adapter = make_adapter(upstream)
    app = _app(monkeypatch, adapter)
    arguments = _direct_arguments(tool_name)
    async with open_b2_session(app, headers=B2_BASIC) as mcp_session:
        task_id = await _pass_direct_gates(
            mcp_session, engine, write_world.employee_id, tool_name, arguments
        )
        answered = await mcp_session.call_tool(tool_name, arguments)
        assert answered.is_error is True
        task = _task(engine, task_id)
        assert task.state == "unknown"
        assert task.stop_confirmed is False
        assert task.result["error_code"] == UNVERIFIED
        assert "plan_changed" not in task.result
        assert "write_not_applied" not in task.result

        # 原样重试和换一份预览状态都不能再发。
        for retry in (
            arguments,
            {**arguments, "plan_state": "synthetic-other"},
            {**arguments, "plan_state": PLAN_NEW},
        ):
            refused = await mcp_session.call_tool(tool_name, retry)
            assert refused.is_error is True
            assert _tool_error_code(refused) == UNVERIFIED
    assert len(_forwarded_calls(upstream)) == 1
    with Session(engine) as db:
        assert list(db.scalars(select(Task.task_id))) == [task_id]
    await adapter.aclose()


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", ["files_mkdir", "files_share"])
async def test_direct_write_with_upstream_success_receipt_completes(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
) -> None:
    _base_env(monkeypatch)
    receipt = GOOD_RECEIPTS[tool_name]
    upstream = ReceiptUpstream(receipt=receipt)
    adapter = make_adapter(upstream)
    app = _app(monkeypatch, adapter)
    arguments = _direct_arguments(tool_name)
    async with open_b2_session(app, headers=B2_BASIC) as mcp_session:
        task_id = await _pass_direct_gates(
            mcp_session, engine, write_world.employee_id, tool_name, arguments
        )
        answered = await mcp_session.call_tool(tool_name, arguments)
        assert answered.is_error is False, _tool_text(answered)
        assert _tool_text(answered) == receipt.text
    assert _task(engine, task_id).state == "succeeded"
    assert len(_forwarded_calls(upstream)) == 1
    await adapter.aclose()


# --- A-Web 任务与接力 ----------------------------------------------------------

RELAY_VARIANTS = ("mkdir_shared", "mkdir_per_tool", "share")


def _relay_tool(variant: str) -> str:
    return "files_share" if variant == "share" else "files_mkdir"


def _relay_body(variant: str, key: str) -> dict[str, Any]:
    if variant != "share":
        return _body(key)
    steps = [
        {
            "step_id": "share_preview",
            "action_id": f"{SHARE_TOOL}.preview",
            "depends_on": [],
            "arguments": SHARE_ARGS,
        },
        {
            "step_id": "share_write",
            "action_id": SHARE_TOOL,
            "depends_on": ["share_preview"],
            "arguments": SHARE_ARGS,
        },
    ]
    return {"idempotency_key": key, "plan": {"proposed_steps": steps}}


@contextmanager
def _relay_world(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    variant: str,
    receipt: Receipt,
) -> Iterator[tuple[Any, Any, Any, Any]]:
    options: dict[str, Any] = {}
    if variant == "share":
        options = {"publish_share": True, "preview_plan_state": PLAN_OLD}
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        build_world=_per_tool_world if variant == "mkdir_per_tool" else _world,
        upstream_class=ReceiptUpstream,
        receipt=receipt,
        **options,
    ) as (hub, browser, issued, upstream, _access_token):
        yield hub, browser, issued, upstream


def _queue_relay_write(engine: Engine, browser: Any, relay: Any, variant: str) -> str:
    """预览并通过门禁，此时尚未写入；返回写任务编号。"""
    task_id = _open_and_confirm(engine, browser, relay)
    if variant == "share":
        waiting = _task(engine, task_id)
        assert waiting.state == "awaiting_approval"
        _approve_on_trusted_page(
            engine, task_id, employee_id=waiting.approver_employee_id
        )
    assert _task(engine, task_id).state == "queued"
    return task_id


def _assert_direct_entry_blocked(engine: Engine, variant: str) -> None:
    """接力结果未知时，旧直连的任务入口不得为同一写入另开任务。"""
    tool_name = _relay_tool(variant)
    arguments = {"path": PATH} if tool_name == "files_mkdir" else SHARE_ARGS
    operation = "create" if tool_name == "files_mkdir" else "share"
    config = connector.B2ConnectorConfig()
    plan = connector.build_write_call_plan(
        capability=f"nextcloud.files.{operation}@1.4.0",
        tool_name=tool_name,
        arguments={**arguments, "confirm": True, "plan_state": "synthetic-other"},
        config=config,
    )
    employee_id = _handoff(engine).employee_id
    with Session(engine) as db:
        actor = resolve_employee_principal(db, employee_id=employee_id)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector.open_write_task(db, actor=actor, plan=plan, config=config)
        assert excinfo.value.code == "handoff_task_bound"


@pytest.mark.parametrize("case", BAD_RECEIPTS)
@pytest.mark.parametrize("variant", RELAY_VARIANTS)
def test_relay_write_without_terminal_proof_stays_unknown(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    variant: str,
    case: str,
) -> None:
    tool_name = _relay_tool(variant)
    receipt = _bad_receipt(tool_name, case)
    with _relay_world(engine, session, monkeypatch, variant, receipt) as (
        hub,
        browser,
        issued,
        upstream,
    ):
        body = _relay_body(variant, "nc-unproven-write")
        submitted = _submit(hub, issued, body)
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        task_id = _queue_relay_write(engine, browser, relay, variant)

        executed = _open_relay(browser, relay["url"])
        assert executed.status_code == 409, executed.text
        assert executed.headers[RESULT_HEADER] == "write_result_unknown"
        _assert_unknown_write_page(executed.text)
        task = _task(engine, task_id)
        assert task.state == "unknown"
        assert task.stop_confirmed is False
        assert task.result["error_code"] == UNVERIFIED

        facts = _writer_facts(engine, relay["handoff_id"])
        status, sent, operation_status, writer = facts
        assert (status, sent, writer) == ("BOUND", True, task_id)
        assert operation_status != "succeeded"

        for response in (
            _get(hub, issued, request_id),
            _submit(hub, issued, body),
        ):
            assert response.status_code == 200, response.text
            assert response.json()["status"] != "completed"
            [entry] = response.json()["relays"]
            assert entry["status"] == "RECONCILING"
            assert entry["handoff_id"] == relay["handoff_id"]
            assert "url" not in entry

        reopened = browser.get(relay["url"])
        assert reopened.status_code == 409, reopened.text
        assert reopened.headers[RESULT_HEADER] == "task_not_executable"
        _assert_unknown_write_page(reopened.text)
        _assert_direct_entry_blocked(engine, variant)

        # 换幂等键重新提交同样的内容，也不能越过占用。
        second = _submit(hub, issued, _relay_body(variant, "nc-unproven-again"))
        assert second.status_code in {200, 409}, second.text
        if second.status_code == 200:
            for entry in second.json().get("relays", []):
                if "url" in entry:
                    opened = _open_relay(browser, entry["url"])
                    assert opened.status_code != 200, opened.text

        assert _confirmed_writes(upstream) == [tool_name]
        with Session(engine) as db:
            operation = db.scalars(
                select(BusinessOperation).where(
                    BusinessOperation.active_writer_task_id == task_id
                )
            ).one()
            assert operation.status != "succeeded"
        assert _task(engine, task_id).state == "unknown"


def test_direct_unknown_write_blocks_relay(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    """旧直连结果未知后，经 Hub 接力的同一写入不得发送。"""
    with _hub_and_relay(
        engine,
        session,
        monkeypatch,
        upstream_class=ReceiptUpstream,
        receipt=_bad_receipt("files_mkdir", "empty_object_text"),
    ) as (hub, browser, issued, upstream, access_token):
        employee_id = session.scalars(
            select(EmployeeChannelBinding.employee_id)
        ).one()
        session.commit()
        adapter = make_adapter(upstream)
        app = _app(monkeypatch, adapter)
        arguments = {"path": PATH, "confirm": True}

        async def write_directly() -> str:
            headers = {"Authorization": f"Bearer {access_token}"}
            async with open_b2_session(app, headers=headers) as mcp_session:
                task_id = await _pass_direct_gates(
                    mcp_session, engine, employee_id, "files_mkdir", arguments
                )
                answered = await mcp_session.call_tool("files_mkdir", arguments)
                assert answered.is_error is True
            await adapter.aclose()
            return task_id

        task_id = anyio.run(write_directly)
        assert _task(engine, task_id).state == "unknown"

        submitted = _submit(hub, issued, _body("nc-after-direct"))
        assert submitted.status_code in {200, 409}, submitted.text
        if submitted.status_code == 200:
            for entry in submitted.json().get("relays", []):
                if "url" in entry:
                    opened = _open_relay(browser, entry["url"])
                    assert opened.status_code != 200, opened.text
        assert _confirmed_writes(upstream) == ["files_mkdir"]
        assert _task(engine, task_id).state == "unknown"


@pytest.mark.parametrize("variant", RELAY_VARIANTS)
def test_relay_write_with_upstream_success_receipt_completes(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    variant: str,
) -> None:
    tool_name = _relay_tool(variant)
    receipt = GOOD_RECEIPTS[tool_name]
    with _relay_world(engine, session, monkeypatch, variant, receipt) as (
        hub,
        browser,
        issued,
        upstream,
    ):
        submitted = _submit(hub, issued, _relay_body(variant, "nc-proven-write"))
        assert submitted.status_code == 200, submitted.text
        request_id = submitted.json()["request_id"]
        [relay] = submitted.json()["relays"]
        task_id = _queue_relay_write(engine, browser, relay, variant)

        executed = _open_relay(browser, relay["url"])
        assert executed.status_code == 200, executed.text
        assert executed.headers[RESULT_HEADER] == "completed"
        queried = _get(hub, issued, request_id)
        assert queried.status_code == 200, queried.text
        assert queried.json()["status"] == "completed"
        [entry] = queried.json()["relays"]
        assert entry["status"] == "COMPLETED"
        assert _task(engine, task_id).state == "succeeded"
        assert _confirmed_writes(upstream) == [tool_name]


# --- 旧直连传输链接：成功只代表链接已签发 ------------------------------------

LINK_TOOLS = ("files_upload", "files_checkout")
LINK_EXPIRES = "2027-01-01T00:15:00Z"


def _checkout_link(kind: str) -> str:
    token = "_".join(("ncmcp", "co", kind, "a" * 43))
    return "https://cloud.example.invalid/index.php/apps/mcp/checkout/" + token


def _link_document(tool_name: str) -> dict[str, Any]:
    """上游 1.4.0 签发链接时的回执形状；链接与令牌运行时拼出。"""
    if tool_name == "files_upload":
        return {
            "path": "/synthetic/new.txt",
            "uploadUrl": _checkout_link("c"),
            "method": "PUT",
            "expiresAt": LINK_EXPIRES,
            "maxBytes": 1024,
        }
    return {
        "path": "/synthetic/old.txt",
        "etag": "synthetic-etag",
        "download_url": _checkout_link("d"),
        "upload_url": _checkout_link("u"),
        "expires_at": LINK_EXPIRES,
    }


def _bad_link_receipt(tool_name: str, case: str) -> Receipt:
    document = _link_document(tool_name)
    link_field = "uploadUrl" if tool_name == "files_upload" else "upload_url"
    kind = "c" if tool_name == "files_upload" else "u"
    confirm = {"requiresConfirmation": True, "requiresSharedConfirmation": True}
    changed = {
        "queued_with_link": {**document, "status": "queued"},
        "confirmation_with_link": {**document, **confirm},
        "shared_confirmation_with_link": {
            **document,
            "requiresSharedConfirmation": True,
        },
        "error_field_with_link": {**document, "error": "synthetic"},
        "missing_link": {k: v for k, v in document.items() if k != link_field},
        "wrong_kind": {**document, link_field: _checkout_link("x")},
        "plain_http": {
            **document,
            link_field: _checkout_link(kind).replace("https://", "http://"),
        },
    }
    if case in changed:
        return Receipt(json.dumps(changed[case]))
    return {
        "empty_object": Receipt("{}"),
        "queued_only": Receipt(json.dumps({"status": "queued"})),
        "plain_text": Receipt("synthetic ok"),
        "contradiction": Receipt(json.dumps(document), {"status": "queued"}),
        "confirmation_only": Receipt(json.dumps(confirm)),
    }[case]


BAD_LINK_CASES = (
    "empty_object",
    "queued_only",
    "plain_text",
    "contradiction",
    "queued_with_link",
    "confirmation_with_link",
    "shared_confirmation_with_link",
    "error_field_with_link",
    "missing_link",
    "wrong_kind",
    "plain_http",
    "confirmation_only",
)


async def _direct_link_call(
    engine: Engine,
    monkeypatch,
    employee_id: int,
    tool_name: str,
    receipt: Receipt,
    *,
    is_error: bool = False,
    resends: list[Any] | None = None,
) -> tuple[str, Any, ReceiptUpstream]:
    upstream = ReceiptUpstream(
        receipt=receipt,
        is_error=is_error,
        tools=[
            *DEFAULT_TOOLS,
            _tool(tool_name, confirm=True, plan_state=True, read_only=False),
        ],
    )
    adapter = make_adapter(upstream)
    app = _app(monkeypatch, adapter)
    path = _link_document(tool_name)["path"]
    arguments = {"path": path, "confirm": True, "plan_state": PLAN_OLD}
    async with open_b2_session(app, headers=B2_BASIC) as mcp_session:
        gate = _tool_json(await mcp_session.call_tool(tool_name, arguments))
        task_id = gate["task_id"]
        _confirm_on_trusted_page(
            engine, task_id, gate["confirmation_id"], employee_id=employee_id
        )
        waiting = _task(engine, task_id)
        if waiting.state == "awaiting_approval":
            _approve_on_trusted_page(
                engine, task_id, employee_id=waiting.approver_employee_id
            )
        answered = await mcp_session.call_tool(tool_name, arguments)
        if resends is not None:
            for state in (PLAN_OLD, PLAN_NEW):
                retry = {**arguments, "plan_state": state}
                resends.append(await mcp_session.call_tool(tool_name, retry))
    await adapter.aclose()
    return task_id, answered, upstream


def _call_audit(engine: Engine, task_id: str) -> dict[str, Any]:
    with Session(engine) as db:
        rows = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.action == "nextcloud.tool_call")
            .order_by(AuditEvent.id)
        )
        return [r.details for r in rows if r.details.get("task_id") == task_id][-1]


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", LINK_TOOLS)
async def test_direct_issued_link_is_recorded_as_issued_only(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
) -> None:
    _base_env(monkeypatch)
    receipt = Receipt(json.dumps(_link_document(tool_name)))
    task_id, answered, upstream = await _direct_link_call(
        engine, monkeypatch, write_world.employee_id, tool_name, receipt
    )
    assert answered.is_error is False, _tool_text(answered)
    assert _tool_text(answered) == receipt.text
    task = _task(engine, task_id)
    assert task.state == "succeeded"
    assert task.result["link_issued"] is True
    assert task.result["transfer_verified"] is False
    audit = _call_audit(engine, task_id)
    assert audit["outcome_code"] == "link_issued"
    persisted = json.dumps([task.result, audit])
    assert "ncmcp_co_" not in persisted
    assert len(_forwarded_calls(upstream)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("case", BAD_LINK_CASES)
@pytest.mark.parametrize("tool_name", LINK_TOOLS)
async def test_direct_answer_without_legal_link_is_never_success(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
    case: str,
) -> None:
    _base_env(monkeypatch)
    task_id, answered, upstream = await _direct_link_call(
        engine,
        monkeypatch,
        write_world.employee_id,
        tool_name,
        _bad_link_receipt(tool_name, case),
    )
    assert answered.is_error is True
    task = _task(engine, task_id)
    # 只有不带任何链接的确认提示能证明什么都没做。
    refused = case == "confirmation_only"
    assert task.state == ("failed" if refused else "unknown")
    assert task.result["error_code"] == (
        "upstream_write_refused" if refused else UNVERIFIED
    )
    assert "link_issued" not in task.result
    assert len(_forwarded_calls(upstream)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", LINK_TOOLS)
async def test_direct_error_flag_with_link_is_never_success(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
) -> None:
    _base_env(monkeypatch)
    receipt = Receipt(json.dumps(_link_document(tool_name)))
    task_id, answered, upstream = await _direct_link_call(
        engine,
        monkeypatch,
        write_world.employee_id,
        tool_name,
        receipt,
        is_error=True,
    )
    assert answered.is_error is True
    task = _task(engine, task_id)
    assert task.state == "unknown"
    assert "link_issued" not in task.result
    assert len(_forwarded_calls(upstream)) == 1


# --- 结构化确认回执：链接工具与合法的重新预览 --------------------------------

STRUCTURED_LINK_CASES = (
    "link_fields",
    "mirrored_link_fields",
    "link_in_curl",
    "link_in_message",
    "link_in_prose",
    "queued",
    "changed",
    "text_link_structured_plan",
    "text_plan_structured_link",
)


def _structured_link_receipt(tool_name: str, case: str) -> Receipt:
    document = _link_document(tool_name)
    link = _checkout_link("c" if tool_name == "files_upload" else "u")
    linked = {**NEW_PLAN, **document}
    return {
        "link_fields": Receipt("synthetic plan", linked),
        "mirrored_link_fields": _mirrored(linked),
        "link_in_curl": Receipt(
            "synthetic plan", {**NEW_PLAN, "curl": "curl -T x " + link}
        ),
        "link_in_message": Receipt(
            "synthetic plan", {**NEW_PLAN, "message": "use " + link}
        ),
        "link_in_prose": Receipt("use " + link, NEW_PLAN),
        "queued": Receipt("synthetic plan", {**NEW_PLAN, "status": "queued"}),
        "changed": Receipt("synthetic plan", {**NEW_PLAN, "changed": True}),
        "text_link_structured_plan": Receipt(json.dumps(document), NEW_PLAN),
        "text_plan_structured_link": Receipt(json.dumps(NEW_PLAN), linked),
    }[case]


@pytest.mark.anyio
@pytest.mark.parametrize("case", STRUCTURED_LINK_CASES)
@pytest.mark.parametrize("tool_name", LINK_TOOLS)
async def test_direct_structured_confirmation_with_traces_blocks_resend(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
    case: str,
) -> None:
    _base_env(monkeypatch)
    resends: list[Any] = []
    task_id, answered, upstream = await _direct_link_call(
        engine,
        monkeypatch,
        write_world.employee_id,
        tool_name,
        _structured_link_receipt(tool_name, case),
        resends=resends,
    )
    assert answered.is_error is True
    task = _task(engine, task_id)
    assert task.state == "unknown"
    assert task.stop_confirmed is False
    assert task.result["error_code"] == UNVERIFIED
    assert "plan_changed" not in task.result
    assert "link_issued" not in task.result
    assert "ncmcp_co_" not in json.dumps([task.result, _call_audit(engine, task_id)])
    for refused in resends:
        assert refused.is_error is True
        assert _tool_error_code(refused) == UNVERIFIED
    assert len(_forwarded_calls(upstream)) == 1
    with Session(engine) as db:
        assert list(db.scalars(select(Task.task_id))) == [task_id]


def _plan_envelope(tool_name: str, path: str) -> dict[str, Any]:
    """带常见说明字段的合法新计划（字段名参照 W3-38 §3.8）。"""
    return {
        **NEW_PLAN,
        "recoverable": True,
        "tool": tool_name,
        "action": "create",
        "path": path,
        "title": "synthetic title",
        "message": "Nothing was changed. Confirm to execute.",
        "shared": False,
    }


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["structured_only", "mirrored"])
@pytest.mark.parametrize("tool_name", ["files_share", "files_upload"])
async def test_direct_clean_structured_plan_can_be_confirmed_again(
    write_world,  # noqa: F811
    engine: Engine,
    monkeypatch,
    tool_name: str,
    shape: str,
) -> None:
    _base_env(monkeypatch)
    if tool_name == "files_share":
        arguments = _direct_arguments(tool_name)
        success = GOOD_RECEIPTS[tool_name]
    else:
        document = _link_document(tool_name)
        arguments = {"path": document["path"], "confirm": True, "plan_state": PLAN_OLD}
        success = Receipt(json.dumps(document))
    envelope = _plan_envelope(tool_name, arguments["path"])
    stale = (
        _mirrored(envelope)
        if shape == "mirrored"
        else Receipt("synthetic new plan", envelope)
    )
    tools = list(DEFAULT_TOOLS)
    if tool_name == "files_upload":
        tools.append(_tool(tool_name, confirm=True, plan_state=True, read_only=False))
    upstream = ReceiptUpstream(receipt=stale, tools=tools)
    adapter = make_adapter(upstream)
    app = _app(monkeypatch, adapter)
    employee_id = write_world.employee_id

    def confirm(task_id: str, confirmation_id: str) -> None:
        _confirm_on_trusted_page(
            engine, task_id, confirmation_id, employee_id=employee_id
        )
        waiting = _task(engine, task_id)
        if waiting.state == "awaiting_approval":
            _approve_on_trusted_page(
                engine, task_id, employee_id=waiting.approver_employee_id
            )

    async with open_b2_session(app, headers=B2_BASIC) as mcp_session:
        gate = _tool_json(await mcp_session.call_tool(tool_name, arguments))
        confirm(gate["task_id"], gate["confirmation_id"])

        changed = await mcp_session.call_tool(tool_name, arguments)
        assert changed.is_error is False, _tool_text(changed)
        replan = _tool_json(changed)
        assert replan["plan_changed"] is True
        assert replan["plan_state"] == PLAN_NEW
        assert replan["status"] == "awaiting_confirmation"
        assert replan["task_id"] != gate["task_id"]
        old = _task(engine, gate["task_id"])
        assert old.state == "failed"
        assert old.result["error_code"] == "upstream_plan_changed"

        upstream.receipt = success
        confirm(replan["task_id"], replan["confirmation_id"])
        answered = await mcp_session.call_tool(
            tool_name, {**arguments, "plan_state": PLAN_NEW}
        )
        assert answered.is_error is False, _tool_text(answered)
        assert _tool_text(answered) == success.text
    assert _task(engine, replan["task_id"]).state == "succeeded"
    assert len(_forwarded_calls(upstream)) == 2
    await adapter.aclose()


@pytest.mark.parametrize("shape", ["structured_only", "mirrored"])
@pytest.mark.parametrize("variant", RELAY_VARIANTS)
def test_relay_clean_structured_plan_is_reported_as_plan_change(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    variant: str,
    shape: str,
) -> None:
    """接力不自动开新任务；合法新计划记为计划已变，且不重发。"""
    tool_name = _relay_tool(variant)
    path = SHARE_ARGS["path"] if tool_name == "files_share" else PATH
    envelope = _plan_envelope(tool_name, path)
    receipt = (
        _mirrored(envelope)
        if shape == "mirrored"
        else Receipt("synthetic new plan", envelope)
    )
    with _relay_world(engine, session, monkeypatch, variant, receipt) as (
        hub,
        browser,
        issued,
        upstream,
    ):
        submitted = _submit(hub, issued, _relay_body(variant, "nc-clean-replan"))
        assert submitted.status_code == 200, submitted.text
        [relay] = submitted.json()["relays"]
        task_id = _queue_relay_write(engine, browser, relay, variant)

        executed = _open_relay(browser, relay["url"])
        assert executed.status_code == 409, executed.text
        assert executed.headers[RESULT_HEADER] == "plan_changed"
        task = _task(engine, task_id)
        assert task.state == "failed"
        assert task.result["error_code"] == "upstream_plan_changed"
        assert task.result["plan_changed"] is True

        reopened = browser.get(relay["url"])
        assert reopened.headers[RESULT_HEADER] == "plan_changed"
        assert _confirmed_writes(upstream) == [tool_name]
