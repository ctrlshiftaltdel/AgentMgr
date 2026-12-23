"""治理通知投递 Worker 的真实 PostgreSQL + 真实 B2 生产者测试（Issue #115）。

ADR-011 §5.1 负向用例：

* ㉓ ``test_adr_5_1_23_*``：同一门禁事件重复入队 → 单条通知、单次发送；Worker
  重启不重复发送；运营 requeue 到 ``pending`` 后也不重复发送（第二层幂等）。
* ㉔ ``test_adr_5_1_24_*``：渠道持续失败 → 退避到 ``MAX_ATTEMPTS`` 后事件与通知
  ``failed``、``last_error`` 只含稳定码；带内门禁文档仍返回、任务/确认/任务事件
  未被 Worker 改动。
* ㉕ ``test_adr_5_1_25_*``：payload 携带禁字段哨兵值 → 发送文本、落库 payload、
  审计 details、Worker 日志都不含哨兵；非法白名单字段 → ``notification_content_invalid``
  且不发送。

门禁事件由 #113 的真实 B2 写调用（``files_mkdir`` with ``confirm``）经进程内
ASGI MCP 会话产生；测试只用假上游与假渠道，不发起任何真实网络/微信请求。
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

import app.integrations.wechat.notification_worker as worker_module
from app.api.mcp import nextcloud_gateway
from app.audit.models import AuditEvent
from app.governance.nextcloud_policy import publish_initial_policy
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding
from app.identity.seed import seed_permission_catalog
from app.integrations.wechat.notification_content import (
    CONTENT_INVALID_CODE,
    GATE_CONFIRMATION_REQUIRED,
    build_notification_content,
    notification_projection,
    render_notification_text,
)
from app.integrations.wechat.notification_worker import (
    AUDIT_FAILED_ACTION,
    AUDIT_SENT_ACTION,
    GovernanceNotificationWorker,
)
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task, TaskConfirmation, TaskEvent
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import make_org
from app.tests.integrations.nextcloud.fake_upstream import (
    SYNTHETIC_BASIC,
    SYNTHETIC_UID,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.integrations.wechat.notification_test_helpers import (
    FailingChannel,
    RecordingChannel,
    bind_channel,
    confirmation_payload,
    enqueue_gate_event,
    make_notification_task_world,
    submit_notification_task,
)
from app.tests.tasks.conftest import reset_task_state
from app.workflow.models import Notification, OutboxEvent
from app.workflow.service import MAX_ATTEMPTS, enqueue_event

RESOURCE_METADATA_URL = (
    "https://nextcloud.example.com/apps/mcp/.well-known/oauth-protected-resource"
)
TRUSTED_PAGE_REDIRECT_URI = (
    "https://agentmgr.example/admin/governance/oauth/callback"
)
TRUSTED_PAGE_BASE = "https://agentmgr.example"
B2_BASIC = {"Authorization": SYNTHETIC_BASIC}
SECOND_UID = "synthetic-second"
REQUESTER_WX_ID = "wx-requester-synthetic"
APPROVER_WX_ID = "wx-approver-synthetic"


@dataclass(frozen=True)
class B2NotifyWorld:
    company_id: int
    requester_employee_id: int
    approver_employee_id: int
    requester_wx_id: str = REQUESTER_WX_ID
    approver_wx_id: str = APPROVER_WX_ID


def _base_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", RESOURCE_METADATA_URL
    )
    monkeypatch.setenv(
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI", TRUSTED_PAGE_REDIRECT_URI
    )
    monkeypatch.setenv("AJAIMGR_IDENTITY_HASH_SALT", "synthetic-notify-salt-0001")
    for name in (
        "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN",
        "AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS",
        "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS",
        "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS",
        "AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS",
        "AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS", "0")


@pytest.fixture(autouse=True)
def _clean_state(engine):
    with engine.begin() as connection:
        connection.execute(
            text("TRUNCATE TABLE audit_events RESTART IDENTITY CASCADE")
        )
    reset_task_state(engine)
    try:
        yield
    finally:
        reset_task_state(engine)
        with engine.begin() as connection:
            connection.execute(
                text("TRUNCATE TABLE audit_events RESTART IDENTITY CASCADE")
            )


@pytest.fixture()
def b2_world(engine) -> B2NotifyWorld:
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
        now = datetime.now(UTC)
        session.add_all(
            [
                EmployeeChannelBinding(
                    employee_id=org.employee.id,
                    channel_type="nextcloud",
                    external_user_id=SYNTHETIC_UID,
                    verified_at=now,
                    status="active",
                ),
                EmployeeChannelBinding(
                    employee_id=org.manager.id,
                    channel_type="nextcloud",
                    external_user_id=SECOND_UID,
                    verified_at=now,
                    status="active",
                ),
                EmployeeChannelBinding(
                    employee_id=org.employee.id,
                    channel_type="weixin",
                    external_user_id=REQUESTER_WX_ID,
                    verified_at=now,
                    status="active",
                ),
                EmployeeChannelBinding(
                    employee_id=org.manager.id,
                    channel_type="weixin",
                    external_user_id=APPROVER_WX_ID,
                    verified_at=now,
                    status="active",
                ),
            ]
        )
        session.commit()
        world = B2NotifyWorld(
            company_id=org.company.id,
            requester_employee_id=org.employee.id,
            approver_employee_id=org.manager.id,
        )
    return world


@asynccontextmanager
async def _open_b2_session(app, headers=None, *, base_url="http://127.0.0.1:8000"):
    async with app.router.lifespan_context(app):
        transport = httpx2.ASGITransport(app=app, client=("127.0.0.1", 43210))
        async with httpx2.AsyncClient(
            transport=transport, base_url=base_url, headers=headers or {}
        ) as http_client:
            async with streamable_http_client(
                base_url.rstrip("/") + "/apps/mcp/", http_client=http_client
            ) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    yield session


def _app(monkeypatch: pytest.MonkeyPatch, adapter: Any) -> Any:
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "127.0.0.1:8000")
    monkeypatch.setattr(
        nextcloud_gateway, "build_shared_adapter", lambda: adapter
    )
    return nextcloud_gateway.create_b2_app()


def _tool_text(result: Any) -> str:
    return result.content[0].text


def _tool_json(result: Any) -> dict[str, Any]:
    return json.loads(_tool_text(result))


def _forwarded_calls(fake: FakeUpstream) -> list[dict[str, Any]]:
    return [item for item in fake.received if item["rpc_method"] == "tools/call"]


def _worker(engine, world: B2NotifyWorld, channel: Any) -> GovernanceNotificationWorker:
    return GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=world.company_id,
        poll_seconds=0.1,
        batch_size=10,
    )


def _outbox_events(engine, event_type: str | None = None) -> list[OutboxEvent]:
    with Session(engine) as session:
        stmt = select(OutboxEvent).order_by(OutboxEvent.id)
        if event_type is not None:
            stmt = stmt.where(OutboxEvent.event_type == event_type)
        rows = list(session.scalars(stmt))
        for row in rows:
            session.expunge(row)
        return rows


def _gate_events(
    engine, event_type: str | None = None
) -> list[OutboxEvent]:
    """Gate Outbox events written by #113 (payload carries the ``gate`` key)."""
    return [
        row
        for row in _outbox_events(engine, event_type)
        if isinstance(row.payload, dict) and "gate" in row.payload
    ]


def _notifications(engine) -> list[Notification]:
    with Session(engine) as session:
        rows = list(session.scalars(select(Notification).order_by(Notification.id)))
        for row in rows:
            session.expunge(row)
        return rows


def _audits(engine, action: str | None = None) -> list[AuditEvent]:
    with Session(engine) as session:
        stmt = select(AuditEvent).order_by(AuditEvent.id)
        if action is not None:
            stmt = stmt.where(AuditEvent.action == action)
        rows = list(session.scalars(stmt))
        for row in rows:
            session.expunge(row)
        return rows


def _fast_forward_pending(engine) -> None:
    with Session(engine) as session:
        rows = list(
            session.scalars(
                select(OutboxEvent).where(OutboxEvent.status == "pending")
            )
        )
        for row in rows:
            row.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()


def _snapshot_inband(
    engine, task_id: str, confirmation_id: str
) -> dict[str, Any]:
    with Session(engine) as session:
        task = session.scalar(select(Task).where(Task.task_id == task_id))
        confirmation = session.scalar(
            select(TaskConfirmation).where(
                TaskConfirmation.confirmation_id == confirmation_id
            )
        )
        events = list(
            session.scalars(
                select(TaskEvent)
                .where(TaskEvent.task_id == task_id)
                .order_by(TaskEvent.id)
            )
        )
        assert task is not None and confirmation is not None
        return {
            "task": (
                task.task_id,
                task.state,
                task.state_revision,
                task.payload_hash,
                dict(task.payload),
                dict(task.confirmation_ref or {}),
                task.result,
                task.attempt,
                task.updated_at,
            ),
            "confirmation": (
                confirmation.confirmation_id,
                confirmation.task_id,
                confirmation.status,
                confirmation.payload_hash,
                confirmation.channel_binding,
                confirmation.consumed_at,
                confirmation.consumed_by_call_id,
                confirmation.single_use,
            ),
            "task_events": [
                (
                    event.event_id,
                    event.task_id,
                    event.event_type,
                    event.sequence,
                    event.from_state,
                    event.to_state,
                    event.payload,
                )
                for event in events
            ],
            "counts": (
                session.scalar(select(func.count()).select_from(Task)),
                session.scalar(
                    select(func.count()).select_from(TaskConfirmation)
                ),
                session.scalar(select(func.count()).select_from(TaskEvent)),
            ),
        }


# ---------------------------------------------------------------------------
# ㉓ 同一门禁事件重复入队 → 单条通知；重启/requeue 不重复发送
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_adr_5_1_23_duplicate_gate_event_single_notification_and_single_send(
    engine, b2_world, monkeypatch
):
    """㉓ 重复入队去重 + Worker 重启幂等 + requeue 第二层幂等。"""
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    args = {"path": "/Team/Reports/synthetic.pdf", "confirm": True}

    async with _open_b2_session(app, headers=B2_BASIC) as session:
        gate = _tool_json(await session.call_tool("files_mkdir", args))
        repeated = _tool_json(await session.call_tool("files_mkdir", args))
        assert repeated["task_id"] == gate["task_id"]
        assert repeated["confirmation_id"] == gate["confirmation_id"]
        assert _forwarded_calls(fake) == []

        events = _gate_events(engine, GATE_CONFIRMATION_REQUIRED)
        assert len(events) == 1
        event = events[0]
        assert event.aggregate_id == gate["task_id"]
        # The task state machine also writes a same-named transition event;
        # it carries no ``gate`` key and must stay untouched by this Worker.
        all_same_type = _outbox_events(engine, GATE_CONFIRMATION_REQUIRED)
        transitions = [row for row in all_same_type if "gate" not in row.payload]
        assert len(transitions) == 1
        transition_id = transitions[0].id

        # Explicit re-enqueue with the same key must stay one row.
        with Session(engine) as db:
            again = enqueue_event(
                db,
                event_type=event.event_type,
                aggregate_type=event.aggregate_type,
                aggregate_id=event.aggregate_id,
                idempotency_key=event.idempotency_key,
                payload={"probe": True},
            )
            assert again.id == event.id
            db.commit()
        assert len(_gate_events(engine, GATE_CONFIRMATION_REQUIRED)) == 1

        expected_content = build_notification_content(
            GATE_CONFIRMATION_REQUIRED, event.payload
        )
        channel = RecordingChannel()
        worker = _worker(engine, b2_world, channel)

        assert await worker.run_once() == 1
        notifications = _notifications(engine)
        assert len(notifications) == 1
        notification = notifications[0]
        assert notification.recipient_id == b2_world.requester_employee_id
        assert notification.channel_type == "weixin"
        assert notification.event_type == GATE_CONFIRMATION_REQUIRED
        assert notification.dedup_key == (
            f"{event.event_type}:{event.idempotency_key}"
        )
        assert notification.delivery_status == "sent"
        assert notification.attempt_count == 1
        assert notification.last_error is None
        assert notification.payload == notification_projection(expected_content)

        assert len(channel.sent) == 1
        external_user_id, text = channel.sent[0]
        assert external_user_id == b2_world.requester_wx_id
        assert text == render_notification_text(expected_content)
        assert gate["task_id"] in text
        assert gate["decision_url"] in text

        with Session(engine) as db:
            row = db.get(OutboxEvent, event.id)
            assert row is not None
            assert row.status == "published"
            assert row.published_at is not None
            assert row.last_error is None

        audits = _audits(engine, AUDIT_SENT_ACTION)
        assert len(audits) == 1
        assert audits[0].actor_id is None
        assert audits[0].resource_type == "task"
        assert audits[0].resource_id == gate["task_id"]
        assert audits[0].details == {
            "event_type": GATE_CONFIRMATION_REQUIRED,
            "gate": "confirmation",
            "channel": "weixin",
            "code": "sent",
            "attempt": 1,
        }
        with Session(engine) as db:
            transition_row = db.get(OutboxEvent, transition_id)
            assert transition_row.status == "pending"
            assert transition_row.attempt_count == 0
            assert transition_row.last_error is None

        # "Restart": a brand-new Worker over the same data must not re-claim
        # or re-send the already-published event.
        restarted = _worker(engine, b2_world, channel)
        assert await restarted.run_once() == 0
        assert len(_notifications(engine)) == 1
        assert len(channel.sent) == 1
        assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1

        # Second idempotency layer: operator puts the event back to pending;
        # the already-sent notification must not be sent again.
        with Session(engine) as db:
            row = db.get(OutboxEvent, event.id)
            row.status = "pending"
            row.published_at = None
            row.available_at = datetime.now(UTC) - timedelta(seconds=1)
            db.commit()

        assert await restarted.run_once() == 1
        assert len(channel.sent) == 1
        assert len(_notifications(engine)) == 1
        with Session(engine) as db:
            row = db.get(OutboxEvent, event.id)
            assert row.status == "published"
            assert row.published_at is not None
        assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1

    await adapter.aclose()


# ---------------------------------------------------------------------------
# ㉔ 投递失败达上限 → failed 且带内仍在
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_adr_5_1_24_delivery_failure_reaches_cap_and_in_band_gate_remains(
    engine, b2_world, monkeypatch
):
    """㉔ 渠道持续失败按 Outbox 退避到上限；带内门禁文档/任务行保持原样。"""
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    args = {"path": "/Team/Reports/synthetic.pdf", "confirm": True}

    async with _open_b2_session(app, headers=B2_BASIC) as session:
        gate = _tool_json(await session.call_tool("files_mkdir", args))
        assert _forwarded_calls(fake) == []
        events = _gate_events(engine, GATE_CONFIRMATION_REQUIRED)
        assert len(events) == 1
        event_id = events[0].id
        snapshot = _snapshot_inband(
            engine, gate["task_id"], gate["confirmation_id"]
        )

        channel = FailingChannel(code="wechat_no_context")
        worker = _worker(engine, b2_world, channel)

        for attempt in range(1, MAX_ATTEMPTS + 1):
            if attempt > 1:
                _fast_forward_pending(engine)
            assert await worker.run_once() == 1
            with Session(engine) as db:
                event = db.get(OutboxEvent, event_id)
                notifications = list(db.scalars(select(Notification)))
                assert len(notifications) == 1
                notification = notifications[0]
                event_values = (
                    event.attempt_count,
                    event.status,
                    event.last_error,
                    event.available_at,
                )
                notification_values = (
                    notification.attempt_count,
                    notification.delivery_status,
                    notification.last_error,
                )
            ev_attempt, ev_status, ev_error, ev_available = event_values
            n_attempt, n_status, n_error = notification_values
            assert ev_attempt == attempt
            assert n_attempt == attempt
            assert ev_error == "wechat_no_context"
            assert n_error == "wechat_no_context"
            if attempt < MAX_ATTEMPTS:
                assert ev_status == "pending"
                assert ev_available > datetime.now(UTC)
                assert n_status == "pending"
            else:
                assert ev_status == "failed"
                assert n_status == "failed"

        assert len(channel.sent) == MAX_ATTEMPTS
        audits = _audits(engine, AUDIT_FAILED_ACTION)
        assert len(audits) == MAX_ATTEMPTS
        assert [audit.details["attempt"] for audit in audits] == list(
            range(1, MAX_ATTEMPTS + 1)
        )
        assert {audit.details["code"] for audit in audits} == {
            "wechat_no_context"
        }
        assert {audit.details["event_type"] for audit in audits} == {
            GATE_CONFIRMATION_REQUIRED
        }
        assert _audits(engine, AUDIT_SENT_ACTION) == []
        with Session(engine) as db:
            event = db.get(OutboxEvent, event_id)
            assert event.published_at is None
            assert event.last_error == "wechat_no_context"

        # In-band is intact: no task/confirmation/task_event row was changed.
        assert (
            _snapshot_inband(engine, gate["task_id"], gate["confirmation_id"])
            == snapshot
        )

        # The in-band gate document is still returned by governance.get_task.
        view = _tool_json(
            await session.call_tool(
                "governance.get_task", {"task_id": gate["task_id"]}
            )
        )
        assert view["state"] == "awaiting_confirmation"
        pending = view["pending_gate"]
        assert pending["gate"] == "confirmation"
        assert pending["confirmation_id"] == gate["confirmation_id"]
        assert pending["payload_hash"] == gate["payload_hash"]
        assert pending["decision_path"] == gate["decision_path"]
        assert pending["decision_url"] == gate["decision_url"]

        with Session(engine) as db:
            task = db.scalar(
                select(Task).where(Task.task_id == gate["task_id"])
            )
            assert task is not None
            descriptor = connector.describe_write_gate(
                task, session=db, base_url=TRUSTED_PAGE_BASE
            )
            assert descriptor is not None
            assert descriptor["task_id"] == gate["task_id"]
            assert descriptor["confirmation_id"] == gate["confirmation_id"]
            assert descriptor["decision_url"] == gate["decision_url"]

        assert _forwarded_calls(fake) == []

    await adapter.aclose()


# ---------------------------------------------------------------------------
# ㉕ 通知 payload 禁字段 → 构造断言/白名单拒绝与不泄漏
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_adr_5_1_25_forbidden_fields_never_reach_text_payload_audit_or_log(
    engine, b2_world, monkeypatch, caplog
):
    """㉕ 禁字段哨兵值不会进入文本、notifications.payload、审计或日志。"""
    _base_env(monkeypatch)
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    args = {"path": "/Team/Reports/synthetic.pdf", "confirm": True}

    logger = worker_module.logger
    previous_disabled = logger.disabled
    logger.disabled = False
    try:
        caplog.set_level(logging.INFO, logger=logger.name)
        async with _open_b2_session(app, headers=B2_BASIC) as session:
            gate = _tool_json(await session.call_tool("files_mkdir", args))
            event = _gate_events(engine, GATE_CONFIRMATION_REQUIRED)[0]
            original_payload = dict(event.payload)
            sentinel_dir = "/SYNTHETIC-SENTINEL-N115-DIR"
            sentinel_file = "SYNTHETIC-SENTINEL-N115-reports.pdf"
            sentinels = [
                f"{sentinel_dir}/{sentinel_file}",
                sentinel_dir,
                sentinel_file,
                "SYNTHETIC-SENTINEL-N115-CONTENT",
                "SYNTHETIC-SENTINEL-N115-TOKEN",
                "SYNTHETIC-SENTINEL-N115-AUTH",
                "SYNTHETIC-SENTINEL-N115-EMPLOYEE",
                "SYNTHETIC-SENTINEL-N115-WX",
                "SYNTHETIC-SENTINEL-N115-TOOL",
                "SYNTHETIC-SENTINEL-N115-HASH",
                "SYNTHETIC-SENTINEL-N115-REASON",
                "987654",
            ]
            with Session(engine) as db:
                row = db.get(OutboxEvent, event.id)
                payload = dict(row.payload)
                payload.update(
                    {
                        "summary": f"{sentinel_dir}/{sentinel_file}",
                        "arguments": {"path": f"{sentinel_dir}/{sentinel_file}"},
                        "filename": sentinel_file,
                        "content": "SYNTHETIC-SENTINEL-N115-CONTENT",
                        "token": "SYNTHETIC-SENTINEL-N115-TOKEN",
                        "authorization": "Bearer SYNTHETIC-SENTINEL-N115-AUTH",
                        "employee_name": "SYNTHETIC-SENTINEL-N115-EMPLOYEE",
                        "employee_id": 987654,
                        "external_user_id": "SYNTHETIC-SENTINEL-N115-WX",
                        "tool_name": "SYNTHETIC-SENTINEL-N115-TOOL",
                        "payload_hash": "SYNTHETIC-SENTINEL-N115-HASH",
                        "reason_code": "SYNTHETIC-SENTINEL-N115-REASON",
                    }
                )
                row.payload = payload
                db.commit()

            expected_content = build_notification_content(
                GATE_CONFIRMATION_REQUIRED, original_payload
            )
            channel = RecordingChannel()
            worker = _worker(engine, b2_world, channel)

            assert await worker.run_once() == 1
            assert len(channel.sent) == 1
            external_user_id, text = channel.sent[0]
            assert external_user_id == b2_world.requester_wx_id
            assert text == render_notification_text(expected_content)

            notifications = _notifications(engine)
            assert len(notifications) == 1
            notification = notifications[0]
            assert notification.payload == notification_projection(
                expected_content
            )
            audits = _audits(engine, AUDIT_SENT_ACTION)
            assert len(audits) == 1
            audit = audits[0]
            assert audit.details == {
                "event_type": GATE_CONFIRMATION_REQUIRED,
                "gate": "confirmation",
                "channel": "weixin",
                "code": "sent",
                "attempt": 1,
            }
            assert audit.resource_type == "task"
            assert audit.resource_id == gate["task_id"]
            assert audit.actor_id is None

            blob = json.dumps(
                {
                    "text": text,
                    "payload": notification.payload,
                    "audit": audit.details,
                    "log": caplog.text,
                },
                ensure_ascii=False,
                default=str,
            )
            for sentinel in sentinels:
                assert sentinel not in blob
            assert gate["task_id"] in text
            assert "操作类别：files.create" in text
            assert gate["decision_url"] in text
            assert "受信页面：" in text
            assert "不构成授权" in text
            assert "Nextcloud 身份核验" in text
            assert "在微信中回复“同意”等文字不会生效" in text
    finally:
        logger.disabled = previous_disabled
    await adapter.aclose()


@pytest.mark.anyio
async def test_adr_5_1_25_invalid_whitelisted_fields_fail_content_and_send_nothing(
    engine,
):
    """㉕ 非法白名单字段（坏 task_id / 不匹配的 decision_path）→ 构造断言拒绝。"""
    event_ids: list[int] = []
    with Session(engine) as db:
        bad_path_payload = confirmation_payload(
            "task_ABC12345", confirmation_id="conf_CONF1234"
        )
        bad_path_payload["decision_path"] = (
            "/admin/governance/tasks/task_ABC12345"
            "?confirmation_id=conf_WRONG1234"
        )
        bad_path_event = enqueue_gate_event(
            db,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id="task_ABC12345",
            payload=bad_path_payload,
            key_suffix="confirmation:bad-path",
        )
        event_ids.append(bad_path_event.id)
        bad_task_payload = confirmation_payload(
            "task_ABC12345", confirmation_id="conf_CONF1234"
        )
        bad_task_payload["task_id"] = "task_BAD\nINJECT"
        bad_task_event = enqueue_gate_event(
            db,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id="task_ABC12345",
            payload=bad_task_payload,
            key_suffix="confirmation:bad-task-id",
        )
        event_ids.append(bad_task_event.id)

    channel = RecordingChannel()
    worker = GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=1,
        poll_seconds=0.1,
        batch_size=10,
    )
    for _attempt in range(MAX_ATTEMPTS):
        _fast_forward_pending(engine)
        await worker.run_once()

    assert channel.sent == []
    assert _notifications(engine) == []
    for event_id in event_ids:
        with Session(engine) as db:
            row = db.get(OutboxEvent, event_id)
            assert row is not None
            assert row.status == "failed"
            assert row.attempt_count == MAX_ATTEMPTS
            assert row.last_error == CONTENT_INVALID_CODE
    audits = _audits(engine, AUDIT_FAILED_ACTION)
    assert len(audits) == len(event_ids) * MAX_ATTEMPTS
    assert {audit.details["code"] for audit in audits} == {
        CONTENT_INVALID_CODE
    }
    assert all(audit.resource_type == "task" for audit in audits)
    assert all(audit.actor_id is None for audit in audits)
    assert _audits(engine, AUDIT_SENT_ACTION) == []


def test_record_delivery_error_leaves_non_processing_event_untouched(engine):
    """A settled (non-processing) event must never be rewritten by the fallback."""
    published_at = datetime.now(UTC)
    with Session(engine) as db:
        event = enqueue_event(
            db,
            event_type=GATE_CONFIRMATION_REQUIRED,
            aggregate_type="task",
            aggregate_id="task_ABC12345",
            idempotency_key=(
                "governance.confirmation_required:"
                "task_ABC12345:confirmation:conf_ALREADY"
            ),
            payload={"task_id": "task_ABC12345", "gate": "confirmation"},
        )
        event.status = "published"
        event.attempt_count = 2
        event.published_at = published_at
        db.commit()
        event_id = event.id

    channel = RecordingChannel()
    worker = GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=1,
        poll_seconds=0.1,
        batch_size=10,
    )
    worker._record_delivery_error(event_id)  # noqa: SLF001 - focused regression

    with Session(engine) as db:
        row = db.get(OutboxEvent, event_id)
        assert row.status == "published"
        assert row.attempt_count == 2
        assert row.published_at == published_at
        assert row.last_error is None
    assert _audits(engine, AUDIT_FAILED_ACTION) == []
    assert channel.sent == []


# ---------------------------------------------------------------------------
# 未知事件类型保持 pending 不动（与门禁事件同表）
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_unknown_event_types_stay_pending_while_gate_event_is_processed(
    engine,
):
    with Session(engine) as db:
        world = make_notification_task_world(db)
        task = submit_notification_task(
            db, world, key="idem_notify_unknown_0001"
        )
        bind_channel(
            engine,
            employee_id=world.requester_employee_id,
            external_user_id="wx-unknown-case-user",
        )
        other_events = [
            enqueue_event(
                db,
                event_type="approval.requested",
                aggregate_type="workflow_instance",
                aggregate_id="1",
                idempotency_key="N115-UNKNOWN-APPROVAL-REQUESTED",
                payload={"approver_id": world.approver_employee_id},
            ),
            enqueue_event(
                db,
                event_type="approval.decided",
                aggregate_type="workflow_instance",
                aggregate_id="1",
                idempotency_key="N115-UNKNOWN-APPROVAL-DECIDED",
                payload={"decision": "approve"},
            ),
            enqueue_event(
                db,
                event_type="unknown.event.type",
                aggregate_type="task",
                aggregate_id=task.task_id,
                idempotency_key="N115-UNKNOWN-GENERIC",
                payload={"task_id": task.task_id},
            ),
        ]
        other_ids = [event.id for event in other_events]
        gate_event = enqueue_gate_event(
            db,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id=task.task_id,
            payload=confirmation_payload(task.task_id),
            key_suffix="confirmation:unknown-mix",
        )
        gate_event_id = gate_event.id

    channel = RecordingChannel()
    worker = GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=world.company_id,
        poll_seconds=0.1,
        batch_size=10,
    )
    assert await worker.run_once() == 1
    assert len(channel.sent) == 1
    assert channel.sent[0][0] == "wx-unknown-case-user"
    assert len(_notifications(engine)) == 1
    assert _notifications(engine)[0].delivery_status == "sent"
    with Session(engine) as db:
        gate_row = db.get(OutboxEvent, gate_event_id)
        assert gate_row.status == "published"
        for other_id in other_ids:
            row = db.get(OutboxEvent, other_id)
            assert row.status == "pending"
            assert row.attempt_count == 0
            assert row.last_error is None
    assert len(_notifications(engine)) == 1
