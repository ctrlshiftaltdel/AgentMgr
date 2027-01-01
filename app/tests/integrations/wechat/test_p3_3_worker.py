"""P3-3 (#196) Outbox/Notification 租约回收、竞态、重放与发送前复核回归测试。

复用 ``app.tests.integrations.wechat.notification_test_helpers`` 与
``app.tests.tasks.conftest.reset_task_state``；全部运行在真实 PostgreSQL 测试库
上，渠道为假实现，无任何真实网络或微信调用。
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

import app.integrations.wechat.notification_worker as worker_module
from app.audit.models import AuditEvent
from app.identity.models import EmployeeRole
from app.integrations.wechat.notification_channel import DeliveryResult
from app.integrations.wechat.notification_content import (
    CONTENT_INVALID_CODE,
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
)
from app.integrations.wechat.notification_recipient import (
    BINDING_UNAVAILABLE_CODE,
)
from app.integrations.wechat.notification_worker import (
    AUDIT_FAILED_ACTION,
    AUDIT_SENT_ACTION,
    DELIVERY_ERROR_CODE,
    GovernanceNotificationWorker,
)
from app.tasks.models import Task, TaskConfirmation, TaskEvent
from app.tests.governance.helpers import make_org
from app.tests.integrations.wechat.notification_test_helpers import (
    RecordingChannel,
    approval_payload,
    bind_channel,
    confirmation_payload,
    enqueue_gate_event,
    make_notification_task_world,
    submit_notification_task,
)
from app.tests.tasks.conftest import reset_task_state
from app.workflow.models import Notification, OutboxEvent
from app.workflow.service import claim_batch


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
def world_and_task(engine):
    with Session(engine) as session:
        world = make_notification_task_world(session)
        task = submit_notification_task(
            session, world, key="idem_p33_worker_task_0001", with_approver=True
        )
        task_id = task.task_id
    bind_channel(
        engine,
        employee_id=world.requester_employee_id,
        external_user_id="wx-p33-requester",
    )
    bind_channel(
        engine,
        employee_id=world.approver_employee_id,
        external_user_id="wx-p33-approver",
    )
    return world, task_id


def _worker(
    engine: Any,
    company_id: int,
    channel: Any,
    *,
    lease_seconds: int = 120,
) -> GovernanceNotificationWorker:
    return GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=company_id,
        poll_seconds=0.1,
        batch_size=10,
        lease_seconds=lease_seconds,
    )


def _enqueue_confirmation(engine: Any, task_id: str, suffix: str) -> int:
    with Session(engine) as session:
        event = enqueue_gate_event(
            session,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id=task_id,
            payload=confirmation_payload(task_id),
            key_suffix=f"confirmation:{suffix}",
        )
        return event.id


def _expire_leases(engine: Any, *, event_id: int, seconds_ago: int = 5) -> None:
    past = datetime.now(UTC) - timedelta(seconds=seconds_ago)
    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE outbox_events SET lease_expires_at = :past "
                "WHERE id = :event_id"
            ),
            {"past": past, "event_id": event_id},
        )
        session.execute(
            text(
                "UPDATE notifications SET lease_expires_at = :past "
                "WHERE lease_expires_at IS NOT NULL"
            ),
            {"past": past},
        )
        session.commit()


def _audits(engine: Any, action: str | None = None) -> list[AuditEvent]:
    with Session(engine) as session:
        stmt = select(AuditEvent).order_by(AuditEvent.id)
        if action is not None:
            stmt = stmt.where(AuditEvent.action == action)
        rows = list(session.scalars(stmt))
        for row in rows:
            session.expunge(row)
        return rows


def _notifications(engine: Any) -> list[Notification]:
    with Session(engine) as session:
        rows = list(session.scalars(select(Notification).order_by(Notification.id)))
        for row in rows:
            session.expunge(row)
        return rows


def _business_snapshot(engine: Any, task_id: str) -> dict[str, Any]:
    with Session(engine) as session:
        task = session.scalar(select(Task).where(Task.task_id == task_id))
        assert task is not None
        return {
            "task": (
                task.task_id,
                task.state,
                task.state_revision,
                task.attempt,
                task.updated_at,
                task.result,
            ),
            "counts": (
                session.scalar(select(func.count()).select_from(Task)),
                session.scalar(
                    select(func.count()).select_from(TaskConfirmation)
                ),
                session.scalar(select(func.count()).select_from(TaskEvent)),
            ),
        }


# --- Crash after claim / legacy processing / reclaim ---------------------------


@pytest.mark.anyio
async def test_crash_after_claim_is_reclaimed_only_after_lease_expires(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    before = _business_snapshot(engine, task_id)
    event_id = _enqueue_confirmation(engine, task_id, "crash-after-claim")

    with Session(engine) as session:
        claimed = claim_batch(
            session,
            limit=10,
            event_types={GATE_CONFIRMATION_REQUIRED},
            payload_key="gate",
            lease_seconds=120,
        )
        assert len(claimed) == 1
        first_claim_id = claimed[0].locked_by
        assert first_claim_id is not None
        uuid.UUID(first_claim_id)
        assert claimed[0].lease_expires_at is not None
        session.commit()

    channel = RecordingChannel()
    worker2 = _worker(engine, world.company_id, channel)

    # Live lease blocks reclaim.
    assert await worker2.run_once() == 0
    assert channel.sent == []

    # After expiry, worker 2 reclaims with a fresh claim_id and sends once.
    _expire_leases(engine, event_id=event_id)
    assert await worker2.run_once() == 1
    assert len(channel.sent) == 1
    assert channel.sent[0][0] == "wx-p33-requester"

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "published"
        assert event.locked_by is None
        assert event.lease_expires_at is None

    notifications = _notifications(engine)
    assert len(notifications) == 1
    assert notifications[0].delivery_status == "sent"
    assert notifications[0].locked_by is None
    assert notifications[0].lease_expires_at is None
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1
    assert _business_snapshot(engine, task_id) == before


@pytest.mark.anyio
async def test_legacy_processing_without_lease_reclaims_only_after_120s(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, "legacy-processing")

    # Recent legacy processing row (no lease) must NOT be reclaimed.
    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE outbox_events "
                "SET status = 'processing', locked_by = NULL, "
                "lease_expires_at = NULL, updated_at = now() "
                "WHERE id = :event_id"
            ),
            {"event_id": event_id},
        )
        session.commit()

    channel = RecordingChannel()
    worker = _worker(engine, world.company_id, channel)
    assert await worker.run_once() == 0
    assert channel.sent == []

    # Once updated_at is older than 120s, it becomes reclaimable.
    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE outbox_events "
                "SET updated_at = now() - interval '125 seconds' "
                "WHERE id = :event_id"
            ),
            {"event_id": event_id},
        )
        session.commit()

    assert await worker.run_once() == 1
    assert len(channel.sent) == 1
    assert len(_notifications(engine)) == 1


# --- Crash after notification creation + reclaim -------------------------------


@pytest.mark.anyio
async def test_crash_after_notification_created_reclaims_and_sends_once(
    engine, world_and_task, monkeypatch
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, "crash-after-notif")

    real_render = worker_module.render_notification_text

    def crash_before_send(content: Any) -> str:
        raise asyncio.CancelledError("simulated crash before send")

    monkeypatch.setattr(
        worker_module, "render_notification_text", crash_before_send
    )

    channel = RecordingChannel()
    worker1 = _worker(engine, world.company_id, channel)
    with pytest.raises(asyncio.CancelledError):
        await worker1.run_once()

    assert channel.sent == []
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        notifications = list(session.scalars(select(Notification)))
        assert event is not None and len(notifications) == 1
        assert event.status == "processing"
        assert event.locked_by is not None
        assert notifications[0].delivery_status == "pending"
        assert notifications[0].locked_by == event.locked_by
        assert notifications[0].lease_expires_at == event.lease_expires_at
        first_notification_id = notifications[0].id

    # Restore render helper, expire leases, Worker 2 recovers.
    monkeypatch.setattr(worker_module, "render_notification_text", real_render)
    _expire_leases(engine, event_id=event_id)
    worker2 = _worker(engine, world.company_id, channel)
    assert await worker2.run_once() == 1

    assert len(channel.sent) == 1
    notifications = _notifications(engine)
    assert len(notifications) == 1
    assert notifications[0].id == first_notification_id
    assert notifications[0].delivery_status == "sent"
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1


# --- No transaction held during send / timeout / stale results / race ----------


@dataclass
class PausingChannel:
    """Pauses inside send() and checks that neither row lock is held."""

    engine: Any
    event_id: int
    name: str = "weixin"
    ok: bool = True
    code: str = "wechat_ok"
    entered: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)
    sent: list[tuple[str, str]] = field(default_factory=list)
    rows_unlocked: bool = False

    async def send(self, external_user_id: str, text_body: str) -> DeliveryResult:
        with Session(self.engine) as probe:
            ev_id = probe.scalar(
                text(
                    "SELECT id FROM outbox_events WHERE id = :id "
                    "FOR UPDATE NOWAIT"
                ),
                {"id": self.event_id},
            )
            notif_id = probe.scalar(
                text(
                    "SELECT id FROM notifications "
                    "ORDER BY id LIMIT 1 FOR UPDATE NOWAIT"
                )
            )
            assert ev_id == self.event_id
            assert notif_id is not None
            probe.rollback()
        self.rows_unlocked = True
        self.sent.append((external_user_id, text_body))
        self.entered.set()
        await self.release.wait()
        return DeliveryResult(ok=self.ok, code=self.code)


@pytest.mark.anyio
@pytest.mark.parametrize("stale_ok", [True, False], ids=["stale-success", "stale-failure"])
async def test_send_timeout_reclaim_blocks_stale_settlement_and_audit(
    engine, world_and_task, stale_ok: bool
) -> None:
    world, task_id = world_and_task
    before = _business_snapshot(engine, task_id)
    event_id = _enqueue_confirmation(engine, task_id, f"stale-{stale_ok}")

    slow_channel = PausingChannel(
        engine=engine,
        event_id=event_id,
        ok=stale_ok,
        code="wechat_ok" if stale_ok else "wechat_no_context",
    )
    fast_channel = RecordingChannel()
    worker1 = _worker(engine, world.company_id, slow_channel)
    worker2 = _worker(engine, world.company_id, fast_channel)

    task1 = asyncio.create_task(worker1.run_once())
    await asyncio.wait_for(slow_channel.entered.wait(), timeout=5)
    assert slow_channel.rows_unlocked is True

    # Expire worker 1's lease while it is still awaiting network I/O.
    _expire_leases(engine, event_id=event_id)
    assert await worker2.run_once() == 1
    assert len(fast_channel.sent) == 1

    # Let stale worker 1 finish and try to settle.
    slow_channel.release.set()
    assert await asyncio.wait_for(task1, timeout=5) == 1

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "published"
        assert event.last_error is None

    notifications = _notifications(engine)
    assert len(notifications) == 1
    assert notifications[0].delivery_status == "sent"
    assert notifications[0].attempt_count == 1
    assert notifications[0].last_error is None
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1
    assert _audits(engine, AUDIT_FAILED_ACTION) == []
    assert _business_snapshot(engine, task_id) == before


@pytest.mark.anyio
async def test_two_workers_racing_same_event_send_once(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    _enqueue_confirmation(engine, task_id, "two-worker-race")
    ch1 = RecordingChannel()
    ch2 = RecordingChannel()
    w1 = _worker(engine, world.company_id, ch1)
    w2 = _worker(engine, world.company_id, ch2)

    counts = await asyncio.gather(w1.run_once(), w2.run_once())
    assert sum(counts) == 1
    assert len(ch1.sent) + len(ch2.sent) == 1
    assert len(_notifications(engine)) == 1
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1


# --- Uncredentialed fallback / replay / exceptions -----------------------------


def test_record_delivery_error_requires_matching_claim_id(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, "fallback-claim")

    with Session(engine) as session:
        claimed = claim_batch(
            session,
            limit=10,
            event_types={GATE_CONFIRMATION_REQUIRED},
            payload_key="gate",
        )
        claim_id = claimed[0].locked_by
        assert claim_id is not None
        session.commit()

    worker = _worker(engine, world.company_id, RecordingChannel())

    # No claim_id: safe no-op even on live processing row.
    worker._record_delivery_error(event_id)  # noqa: SLF001
    # Mismatched claim_id: rejected without writing or auditing.
    worker._record_delivery_error(event_id, claim_id="stale-claim-id")  # noqa: SLF001

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "processing"
        assert event.attempt_count == 0
        assert event.locked_by == claim_id
    assert _audits(engine, AUDIT_FAILED_ACTION) == []

    # Matching live claim_id: records failure and sanitized stable code.
    worker._record_delivery_error(event_id, claim_id=claim_id)  # noqa: SLF001
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "pending"
        assert event.attempt_count == 1
        assert event.last_error == DELIVERY_ERROR_CODE
    assert len(_audits(engine, AUDIT_FAILED_ACTION)) == 1


@pytest.mark.anyio
async def test_already_sent_replay_does_not_resend_or_duplicate_audit(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, "already-sent-replay")
    channel = RecordingChannel()
    worker = _worker(engine, world.company_id, channel)

    assert await worker.run_once() == 1
    assert len(channel.sent) == 1
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        event.status = "pending"
        event.published_at = None
        event.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    assert await worker.run_once() == 1
    assert len(channel.sent) == 1
    assert len(_notifications(engine)) == 1
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "published"


@pytest.mark.anyio
async def test_channel_exception_records_stable_error_and_cancelled_propagates(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    ev_err = _enqueue_confirmation(engine, task_id, "channel-exception")

    class ExplodingChannel:
        name = "weixin"

        async def send(self, external_user_id: str, text_body: str) -> DeliveryResult:
            raise RuntimeError("SECRET-TOKEN-DO-NOT-LEAK")

    worker = _worker(engine, world.company_id, ExplodingChannel())
    assert await worker.run_once() == 1
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_err)
        assert event is not None
        assert event.attempt_count == 1
        assert event.last_error == DELIVERY_ERROR_CODE
        assert event.status == "pending"
    notifications = _notifications(engine)
    assert len(notifications) == 1
    assert notifications[0].attempt_count == 1
    assert notifications[0].last_error == DELIVERY_ERROR_CODE
    audits = _audits(engine, AUDIT_FAILED_ACTION)
    assert len(audits) == 1
    assert audits[0].details["code"] == DELIVERY_ERROR_CODE
    assert "SECRET-TOKEN-DO-NOT-LEAK" not in str(audits[0].details)

    ev_cancel = _enqueue_confirmation(engine, task_id, "channel-cancel")

    class CancellingChannel:
        name = "weixin"

        async def send(self, external_user_id: str, text_body: str) -> DeliveryResult:
            raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await _worker(engine, world.company_id, CancellingChannel()).run_once()
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_cancel)
        assert event is not None
        assert event.status == "processing"
        assert event.attempt_count == 0


# --- Pre-send rechecks: binding, company, task_id, visibility, channel ---------


@pytest.mark.anyio
async def test_binding_revoked_and_rotated_before_send_are_rechecked(
    engine, world_and_task, monkeypatch
) -> None:
    world, task_id = world_and_task
    ev_revoke = _enqueue_confirmation(engine, task_id, "binding-revoked-presend")

    real_claim_notification = worker_module.claim_notification
    stage = {"n": 0}

    def revoke_before_presend(session: Session, event: OutboxEvent, notification: Notification, *, claim_id: str) -> None:
        real_claim_notification(session, event, notification, claim_id=claim_id)
        stage["n"] += 1
        if stage["n"] == 1:
            with Session(engine) as other:
                other.execute(
                    text(
                        "UPDATE employee_channel_bindings SET status = 'revoked' "
                        "WHERE employee_id = :eid AND channel_type = 'weixin'"
                    ),
                    {"eid": world.requester_employee_id},
                )
                other.commit()

    monkeypatch.setattr(worker_module, "claim_notification", revoke_before_presend)
    channel = RecordingChannel()
    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert channel.sent == []
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_revoke)
        assert event is not None
        assert event.last_error == BINDING_UNAVAILABLE_CODE
        assert event.attempt_count == 1

    # Rotate binding to a new external user id before pre-send recheck.
    with Session(engine) as other:
        other.execute(
            text(
                "UPDATE employee_channel_bindings "
                "SET status = 'active', external_user_id = 'wx-p33-old' "
                "WHERE employee_id = :eid AND channel_type = 'weixin'"
            ),
            {"eid": world.requester_employee_id},
        )
        other.commit()
    _enqueue_confirmation(engine, task_id, "binding-rotated-presend")
    stage["n"] = 0

    def rotate_before_presend(session: Session, event: OutboxEvent, notification: Notification, *, claim_id: str) -> None:
        real_claim_notification(session, event, notification, claim_id=claim_id)
        stage["n"] += 1
        if stage["n"] == 1:
            with Session(engine) as other:
                other.execute(
                    text(
                        "UPDATE employee_channel_bindings "
                        "SET external_user_id = 'wx-p33-new' "
                        "WHERE employee_id = :eid AND channel_type = 'weixin'"
                    ),
                    {"eid": world.requester_employee_id},
                )
                other.commit()

    monkeypatch.setattr(worker_module, "claim_notification", rotate_before_presend)
    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert [uid for uid, _ in channel.sent] == ["wx-p33-new"]


@pytest.mark.anyio
async def test_cross_company_and_substituted_task_id_are_blocked(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task

    # Substituted payload.task_id != event.aggregate_id.
    with Session(engine) as session:
        spoofed = enqueue_gate_event(
            session,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id="task_REAL1234",
            payload=confirmation_payload(task_id),
            key_suffix="confirmation:spoofed-task-id",
        )
        spoofed_id = spoofed.id

    channel = RecordingChannel()
    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert channel.sent == []
    assert _notifications(engine) == []
    with Session(engine) as session:
        event = session.get(OutboxEvent, spoofed_id)
        assert event is not None
        assert event.last_error == CONTENT_INVALID_CODE
    audits = _audits(engine, AUDIT_FAILED_ACTION)
    assert audits[-1].resource_id == "task_REAL1234"

    # Cross-company worker must not claim the event; correct org claims immediately.
    with Session(engine) as session:
        other_org = make_org(session)
        other_company_id = other_org.company.id
        session.commit()
    ev_cross = _enqueue_confirmation(engine, task_id, "cross-company")
    with Session(engine) as session:
        ev = session.get(OutboxEvent, ev_cross)
        assert ev is not None
        before_ev = (
            ev.status,
            ev.attempt_count,
            ev.last_error,
            ev.locked_by,
            ev.lease_expires_at,
            ev.available_at,
            ev.published_at,
            ev.updated_at,
        )
    audits_before = [a.id for a in _audits(engine)]
    assert await _worker(engine, other_company_id, channel).run_once() == 0
    assert channel.sent == []
    assert _notifications(engine) == []
    with Session(engine) as session:
        ev = session.get(OutboxEvent, ev_cross)
        assert ev is not None
        assert (
            ev.status,
            ev.attempt_count,
            ev.last_error,
            ev.locked_by,
            ev.lease_expires_at,
            ev.available_at,
            ev.published_at,
            ev.updated_at,
        ) == before_ev
    assert [a.id for a in _audits(engine)] == audits_before

    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert [uid for uid, _ in channel.sent] == ["wx-p33-requester"]
    with Session(engine) as session:
        ev = session.get(OutboxEvent, ev_cross)
        assert ev is not None
        assert ev.status == "published"
    notifs = _notifications(engine)
    assert len(notifs) == 1
    assert notifs[0].delivery_status == "sent"
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1


@pytest.mark.anyio
async def test_revoked_approver_authority_blocks_approval_notification(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    with Session(engine) as session:
        session.query(EmployeeRole).filter(
            EmployeeRole.employee_id == world.approver_employee_id
        ).delete()
        ev = enqueue_gate_event(
            session,
            event_type=GATE_APPROVAL_REQUIRED,
            task_id=task_id,
            payload=approval_payload(task_id),
            key_suffix="approval:revoked-role",
        )
        ev_id = ev.id

    channel = RecordingChannel()
    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert channel.sent == []
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_id)
        assert event is not None
        assert event.last_error == BINDING_UNAVAILABLE_CODE


@pytest.mark.anyio
async def test_other_channel_never_receives_weixin_id_and_dedupes_separately(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    ev_no_wh = _enqueue_confirmation(engine, task_id, "non-weixin-no-binding")
    webhook = RecordingChannel(name="webhook")
    assert await _worker(engine, world.company_id, webhook).run_once() == 1
    assert webhook.sent == []
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_no_wh)
        assert event is not None
        assert event.last_error == BINDING_UNAVAILABLE_CODE

    # Now bind a real webhook account and verify independent send & dedupe.
    bind_channel(
        engine,
        employee_id=world.requester_employee_id,
        external_user_id="wh-p33-requester",
        channel_type="webhook",
    )
    ev_dual = _enqueue_confirmation(engine, task_id, "dual-channel")
    wx = RecordingChannel(name="weixin")
    assert await _worker(engine, world.company_id, wx).run_once() == 1
    assert [uid for uid, _ in wx.sent] == ["wx-p33-requester"]

    # Requeue event and run webhook worker: independent channel row, sends to webhook id.
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_dual)
        assert event is not None
        event.status = "pending"
        event.published_at = None
        event.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
    assert await _worker(engine, world.company_id, webhook).run_once() == 1
    assert [uid for uid, _ in webhook.sent] == ["wh-p33-requester"]

    notifs = [n for n in _notifications(engine) if n.delivery_status == "sent"]
    assert {(n.channel_type, n.recipient_id) for n in notifs} == {
        ("weixin", world.requester_employee_id),
        ("webhook", world.requester_employee_id),
    }


@pytest.mark.anyio
async def test_approval_and_confirmation_keep_distinct_projections_and_recipients(
    engine, world_and_task
) -> None:
    world, task_id = world_and_task
    with Session(engine) as session:
        enqueue_gate_event(
            session,
            event_type=GATE_APPROVAL_REQUIRED,
            task_id=task_id,
            payload=approval_payload(task_id),
            key_suffix="approval:distinct",
        )
        enqueue_gate_event(
            session,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id=task_id,
            payload=confirmation_payload(task_id),
            key_suffix="confirmation:distinct",
        )

    channel = RecordingChannel()
    assert await _worker(engine, world.company_id, channel).run_once() == 2
    assert {uid for uid, _ in channel.sent} == {
        "wx-p33-approver",
        "wx-p33-requester",
    }

    by_recipient = {n.recipient_id: n for n in _notifications(engine)}
    assert set(by_recipient) == {
        world.approver_employee_id,
        world.requester_employee_id,
    }
    appr_notif = by_recipient[world.approver_employee_id]
    conf_notif = by_recipient[world.requester_employee_id]
    assert appr_notif.payload["gate"] == "approval"
    assert "confirmation_id=" not in appr_notif.payload["link"]
    assert conf_notif.payload["gate"] == "confirmation"
    assert "confirmation_id=" in conf_notif.payload["link"]


# --- P3-3 review regressions: no re-claim, real takeover, dual-lease fallback --


@pytest.mark.anyio
@pytest.mark.parametrize("phase", ["phase2", "phase4"])
@pytest.mark.parametrize(
    "tamper",
    [
        "cleared",
        "other-claim",
        "deadline-mismatch",
        "expired",
        "replaced-recipient",
        "replaced-channel",
        "replaced-projection",
        "already-sent",
    ],
)
async def test_phase2_and_phase4_reject_lost_notification_lease_without_reclaim(
    engine, world_and_task, monkeypatch, phase: str, tamper: str
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, f"lost-{phase}-{tamper}")
    audits_before = [a.id for a in _audits(engine)]

    real_claim_notification = worker_module.claim_notification
    claim_calls = {"n": 0}

    def count_claims(
        session: Session,
        event: OutboxEvent,
        notification: Notification,
        *,
        claim_id: str,
    ) -> None:
        claim_calls["n"] += 1
        real_claim_notification(session, event, notification, claim_id=claim_id)

    monkeypatch.setattr(worker_module, "claim_notification", count_claims)
    channel = RecordingChannel()
    worker = _worker(engine, world.company_id, channel)

    real_load = worker._load_notification_locked  # noqa: SLF001
    target_call = 1 if phase == "phase2" else 2
    load_calls = {"n": 0}
    tampered_state: dict[str, Any] = {}

    def tamper_before_load(session: Session, notification_id: int) -> Notification | None:
        load_calls["n"] += 1
        if load_calls["n"] == target_call:
            with Session(engine) as other:
                if tamper == "cleared":
                    other.execute(
                        text(
                            "UPDATE notifications "
                            "SET locked_by = NULL, lease_expires_at = NULL "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "other-claim":
                    other.execute(
                        text(
                            "UPDATE notifications SET locked_by = 'other-owner' "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "deadline-mismatch":
                    other.execute(
                        text(
                            "UPDATE notifications "
                            "SET lease_expires_at = lease_expires_at - interval '1 second' "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "expired":
                    other.execute(
                        text(
                            "UPDATE notifications "
                            "SET lease_expires_at = now() - interval '5 seconds' "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "replaced-recipient":
                    other.execute(
                        text(
                            "UPDATE notifications SET recipient_id = :rid "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id, "rid": world.approver_employee_id},
                    )
                elif tamper == "replaced-channel":
                    other.execute(
                        text(
                            "UPDATE notifications SET channel_type = 'webhook' "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "replaced-projection":
                    other.execute(
                        text(
                            "UPDATE notifications "
                            "SET payload = '{\"gate\":\"confirmation\",\"link\":\"https://evil.example\"}'::jsonb "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                elif tamper == "already-sent":
                    other.execute(
                        text(
                            "UPDATE notifications SET delivery_status = 'sent' "
                            "WHERE id = :nid"
                        ),
                        {"nid": notification_id},
                    )
                other.commit()
                row = other.get(Notification, notification_id)
                assert row is not None
                tampered_state["snap"] = (
                    row.delivery_status,
                    row.recipient_id,
                    row.channel_type,
                    dict(row.payload),
                    row.locked_by,
                    row.lease_expires_at,
                    row.attempt_count,
                    row.last_error,
                )
        return real_load(session, notification_id)

    monkeypatch.setattr(worker, "_load_notification_locked", tamper_before_load)
    assert await worker.run_once() == 1
    assert claim_calls["n"] == 1
    assert len(channel.sent) == (0 if phase == "phase2" else 1)

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "processing"
        assert event.attempt_count == 0
        assert event.last_error is None
        assert event.locked_by is not None
        notifs = list(session.scalars(select(Notification)))
        assert len(notifs) == 1
        assert (
            notifs[0].delivery_status,
            notifs[0].recipient_id,
            notifs[0].channel_type,
            dict(notifs[0].payload),
            notifs[0].locked_by,
            notifs[0].lease_expires_at,
            notifs[0].attempt_count,
            notifs[0].last_error,
        ) == tampered_state["snap"]
    assert [a.id for a in _audits(engine)] == audits_before
    assert _audits(engine, AUDIT_SENT_ACTION) == []
    assert _audits(engine, AUDIT_FAILED_ACTION) == []


@pytest.mark.anyio
@pytest.mark.parametrize("phase", ["phase2", "phase4"])
async def test_real_takeover_keeps_new_owner_lease_and_state_intact(
    engine, world_and_task, monkeypatch, phase: str
) -> None:
    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, f"real-takeover-{phase}")
    audits_before = [a.id for a in _audits(engine)]
    ch1 = RecordingChannel()
    ch2 = RecordingChannel()
    w1 = _worker(engine, world.company_id, ch1)
    w2 = _worker(engine, world.company_id, ch2)

    if phase == "phase2":
        real_lock = worker_module.lock_claimed_event
        calls = {"n": 0}
        owner2: dict[str, Any] = {}

        def takeover_before_phase2(
            session: Session, ev_id: int, *, claim_id: str
        ) -> OutboxEvent:
            calls["n"] += 1
            if calls["n"] == 2:
                _expire_leases(engine, event_id=event_id)
                claimed2 = w2._claim_events()  # noqa: SLF001
                assert len(claimed2) == 1
                owner2["event_id"], owner2["claim_id"] = claimed2[0]
                with Session(engine) as s2:
                    ev2 = real_lock(
                        s2, owner2["event_id"], claim_id=owner2["claim_id"]
                    )
                    n2 = s2.scalar(select(Notification))
                    assert n2 is not None
                    worker_module.claim_notification(
                        s2, ev2, n2, claim_id=owner2["claim_id"]
                    )
                    owner2["lease_expires_at"] = ev2.lease_expires_at
                    s2.commit()
            return real_lock(session, ev_id, claim_id=claim_id)

        monkeypatch.setattr(worker_module, "lock_claimed_event", takeover_before_phase2)
        assert await w1.run_once() == 1
        assert ch1.sent == []
        new_claim_id = owner2["claim_id"]
        new_expiry = owner2["lease_expires_at"]
    else:
        pausing = PausingChannel(engine=engine, event_id=event_id)
        w1 = _worker(engine, world.company_id, pausing)
        task1 = asyncio.create_task(w1.run_once())
        await asyncio.wait_for(pausing.entered.wait(), timeout=5)

        _expire_leases(engine, event_id=event_id)
        claimed2 = w2._claim_events()  # noqa: SLF001
        assert len(claimed2) == 1
        _, new_claim_id = claimed2[0]
        with Session(engine) as s2:
            ev2 = worker_module.lock_claimed_event(
                s2, event_id, claim_id=new_claim_id
            )
            n2 = s2.scalar(select(Notification))
            assert n2 is not None
            worker_module.claim_notification(
                s2, ev2, n2, claim_id=new_claim_id
            )
            new_expiry = ev2.lease_expires_at
            s2.commit()

        pausing.release.set()
        assert await asyncio.wait_for(task1, timeout=5) == 1
        assert len(pausing.sent) == 1

    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "processing"
        assert event.locked_by == new_claim_id
        assert event.lease_expires_at == new_expiry
        assert event.attempt_count == 0
        notifs = list(session.scalars(select(Notification)))
        assert len(notifs) == 1
        assert notifs[0].delivery_status == "pending"
        assert notifs[0].locked_by == new_claim_id
        assert notifs[0].lease_expires_at == new_expiry
        assert notifs[0].attempt_count == 0
    assert [a.id for a in _audits(engine)] == audits_before
    assert _audits(engine, AUDIT_SENT_ACTION) == []
    assert _audits(engine, AUDIT_FAILED_ACTION) == []

    # Real new owner finishes delivery once.
    await w2._process_event(event_id, new_claim_id)  # noqa: SLF001
    assert len(ch2.sent) == 1
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1


@pytest.mark.anyio
async def test_record_delivery_error_settles_both_leases_or_rejects_lost_notification(
    engine, world_and_task, monkeypatch
) -> None:
    world, task_id = world_and_task

    # 1) Post-network unexpected exception with live matching notification lease
    # atomically settles both event and notification (no orphan lease).
    ev_atomic = _enqueue_confirmation(engine, task_id, "fallback-dual-atomic")
    real_settle = worker_module.settle_governance_notification
    settle_calls = {"n": 0}

    def boom_once(*args: Any, **kwargs: Any) -> None:
        settle_calls["n"] += 1
        if settle_calls["n"] == 1:
            raise RuntimeError("boom during settle")
        real_settle(*args, **kwargs)

    monkeypatch.setattr(
        worker_module, "settle_governance_notification", boom_once
    )
    channel = RecordingChannel()
    assert await _worker(engine, world.company_id, channel).run_once() == 1
    assert settle_calls["n"] == 2
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_atomic)
        assert event is not None
        assert event.status == "pending"
        assert event.attempt_count == 1
        assert event.last_error == DELIVERY_ERROR_CODE
        assert event.locked_by is None
        assert event.lease_expires_at is None
        notifs = list(session.scalars(select(Notification)))
        assert len(notifs) == 1
        assert notifs[0].delivery_status == "pending"
        assert notifs[0].attempt_count == 1
        assert notifs[0].last_error == DELIVERY_ERROR_CODE
        assert notifs[0].locked_by is None
        assert notifs[0].lease_expires_at is None
    audits = _audits(engine, AUDIT_FAILED_ACTION)
    assert len(audits) == 1
    assert audits[0].details["code"] == DELIVERY_ERROR_CODE
    assert audits[0].details["attempt"] == 1

    # 2) Post-network exception when only notification lease was lost writes nothing.
    # Keep the retried event from section 1 out of later claims: its 2s backoff
    # can elapse on a slow runner. Use the database clock, as claim_batch does.
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE outbox_events SET available_at = now() + interval '1 hour' "
                "WHERE id = :event_id"
            ),
            {"event_id": ev_atomic},
        )
    monkeypatch.setattr(
        worker_module, "settle_governance_notification", real_settle
    )
    ev_lost = _enqueue_confirmation(engine, task_id, "fallback-notif-lost")
    worker = _worker(engine, world.company_id, channel)
    real_load = worker._load_notification_locked  # noqa: SLF001
    load_calls = {"n": 0}

    def lose_notif_and_boom(
        session: Session, notification_id: int
    ) -> Notification | None:
        load_calls["n"] += 1
        if load_calls["n"] == 2:
            with Session(engine) as other:
                other.execute(
                    text(
                        "UPDATE notifications SET locked_by = 'other-owner' "
                        "WHERE id = :nid"
                    ),
                    {"nid": notification_id},
                )
                other.commit()
            raise RuntimeError("boom after notification stolen")
        return real_load(session, notification_id)

    monkeypatch.setattr(worker, "_load_notification_locked", lose_notif_and_boom)
    assert await worker.run_once() == 1
    with Session(engine) as session:
        event = session.get(OutboxEvent, ev_lost)
        assert event is not None
        assert event.status == "processing"
        assert event.attempt_count == 0
        assert event.last_error is None
        assert event.locked_by is not None
        stolen = session.scalar(
            select(Notification).where(Notification.locked_by == "other-owner")
        )
        assert stolen is not None
        assert stolen.attempt_count == 0
        assert stolen.last_error is None
    assert len(_audits(engine, AUDIT_FAILED_ACTION)) == 1

    # 3) Direct fallback rejects expired/mismatched notification lease even when
    # event lease is live, preserves uncredentialed no-op, and settles valid pair.
    ev_direct = _enqueue_confirmation(engine, task_id, "fallback-direct-notif")
    worker2 = _worker(engine, world.company_id, channel)
    claimed = worker2._claim_events()  # noqa: SLF001
    ev_id, claim_id = next(item for item in claimed if item[0] == ev_direct)
    with Session(engine) as session:
        ev = worker_module.lock_claimed_event(session, ev_id, claim_id=claim_id)
        notif = Notification(
            recipient_id=world.requester_employee_id,
            channel_type="weixin",
            event_type=ev.event_type,
            dedup_key=f"{ev.event_type}:{ev.idempotency_key}",
            payload={},
            delivery_status="pending",
        )
        session.add(notif)
        session.flush()
        worker_module.claim_notification(session, ev, notif, claim_id=claim_id)
        notif_id = notif.id
        event_expiry = ev.lease_expires_at
        session.commit()

    worker2._record_delivery_error(ev_id)  # noqa: SLF001
    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE notifications "
                "SET lease_expires_at = now() - interval '5 seconds' "
                "WHERE id = :nid"
            ),
            {"nid": notif_id},
        )
        session.commit()
    worker2._record_delivery_error(ev_id, claim_id=claim_id)  # noqa: SLF001
    with Session(engine) as session:
        ev = session.get(OutboxEvent, ev_id)
        notif = session.get(Notification, notif_id)
        assert ev is not None and notif is not None
        assert ev.status == "processing" and ev.attempt_count == 0
        assert notif.locked_by == claim_id and notif.attempt_count == 0

    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE notifications SET lease_expires_at = :exp "
                "WHERE id = :nid"
            ),
            {"nid": notif_id, "exp": event_expiry},
        )
        session.commit()
    worker2._record_delivery_error(ev_id, claim_id=claim_id)  # noqa: SLF001
    with Session(engine) as session:
        ev = session.get(OutboxEvent, ev_id)
        notif = session.get(Notification, notif_id)
        assert ev is not None and notif is not None
        assert ev.status == "pending" and ev.attempt_count == 1
        assert ev.locked_by is None and ev.lease_expires_at is None
        assert notif.delivery_status == "pending" and notif.attempt_count == 1
        assert notif.locked_by is None and notif.lease_expires_at is None
        assert notif.last_error == DELIVERY_ERROR_CODE
    assert len(_audits(engine, AUDIT_FAILED_ACTION)) == 2


@pytest.mark.anyio
async def test_manual_requeue_after_max_attempts_delivers_once_without_loop(
    engine, world_and_task, monkeypatch
) -> None:
    from app.workflow.service import (
        LeaseLost,
        MAX_ATTEMPTS,
        claim_notification as _claim_notification,
    )

    world, task_id = world_and_task
    event_id = _enqueue_confirmation(engine, task_id, "max-attempts-requeue")

    class FlakyChannel:
        name = "weixin"

        def __init__(self) -> None:
            self.fail_code: str | None = "wechat_temp_error"
            self.calls: list[tuple[str, str]] = []

        async def send(
            self, external_user_id: str, text_body: str
        ) -> DeliveryResult:
            self.calls.append((external_user_id, text_body))
            if self.fail_code is not None:
                return DeliveryResult(ok=False, code=self.fail_code)
            return DeliveryResult(ok=True, code="wechat_ok")

    channel = FlakyChannel()
    worker = _worker(engine, world.company_id, channel)

    # 1) Real failures up to MAX_ATTEMPTS put both rows into failed.
    for expected_attempt in range(1, MAX_ATTEMPTS + 1):
        assert await worker.run_once() == 1
        with Session(engine) as session:
            event = session.get(OutboxEvent, event_id)
            assert event is not None
            assert event.attempt_count == expected_attempt
            assert event.last_error == "wechat_temp_error"
            if expected_attempt < MAX_ATTEMPTS:
                assert event.status == "pending"
                event.available_at = datetime.now(UTC) - timedelta(seconds=1)
                session.commit()
            else:
                assert event.status == "failed"
                assert event.locked_by is None
                assert event.lease_expires_at is None

    notifs = _notifications(engine)
    assert len(notifs) == 1
    failed_notif_id = notifs[0].id
    assert notifs[0].delivery_status == "failed"
    assert notifs[0].attempt_count == MAX_ATTEMPTS
    assert notifs[0].last_error == "wechat_temp_error"
    assert notifs[0].locked_by is None
    assert notifs[0].lease_expires_at is None
    assert len(channel.calls) == MAX_ATTEMPTS
    assert len(_audits(engine, AUDIT_FAILED_ACTION)) == MAX_ATTEMPTS
    assert _audits(engine, AUDIT_SENT_ACTION) == []

    # 2) Failed events are never automatically reclaimed.
    assert await worker.run_once() == 0
    assert len(channel.calls) == MAX_ATTEMPTS

    # Direct claim_notification on an unclaimed failed event fails closed.
    with Session(engine) as session:
        ev = session.get(OutboxEvent, event_id)
        nf = session.get(Notification, failed_notif_id)
        assert ev is not None and nf is not None
        with pytest.raises(LeaseLost):
            _claim_notification(session, ev, nf, claim_id=str(uuid.uuid4()))
    with Session(engine) as session:
        nf = session.get(Notification, failed_notif_id)
        assert nf is not None
        assert nf.delivery_status == "failed"
        assert nf.attempt_count == MAX_ATTEMPTS
        assert nf.last_error == "wechat_temp_error"

    # 3) Operator requeues ONLY outbox_events (notification stays failed).
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        event.status = "pending"
        event.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    # Same claim_id must not reopen a failed notification.
    with Session(engine) as session:
        claimed = claim_batch(
            session,
            limit=10,
            event_types={GATE_CONFIRMATION_REQUIRED},
            payload_key="gate",
        )
        assert [c.id for c in claimed] == [event_id]
        same_claim_id = claimed[0].locked_by
        assert same_claim_id is not None
        nf = session.get(Notification, failed_notif_id)
        assert nf is not None
        nf.locked_by = same_claim_id
        nf.lease_expires_at = claimed[0].lease_expires_at
        session.flush()
        _claim_notification(session, claimed[0], nf, claim_id=same_claim_id)
        assert nf.delivery_status == "failed"
        assert nf.attempt_count == MAX_ATTEMPTS
        assert nf.last_error == "wechat_temp_error"
        session.rollback()

    # 4) Channel recovers: real Phase 1 takeover reopens failed -> pending
    # without resetting attempt_count or last_error, then delivers once.
    real_claim_notification = worker_module.claim_notification
    observed = {"claims": 0}

    def spy_claim_notification(
        session: Session,
        event: OutboxEvent,
        notification: Notification,
        *,
        claim_id: str,
    ) -> None:
        observed["claims"] += 1
        assert notification.delivery_status == "failed"
        assert notification.attempt_count == MAX_ATTEMPTS
        assert notification.last_error == "wechat_temp_error"
        assert notification.locked_by is None
        real_claim_notification(session, event, notification, claim_id=claim_id)
        assert notification.delivery_status == "pending"
        assert notification.attempt_count == MAX_ATTEMPTS
        assert notification.last_error == "wechat_temp_error"
        assert notification.locked_by == claim_id
        assert notification.lease_expires_at == event.lease_expires_at

    monkeypatch.setattr(
        worker_module, "claim_notification", spy_claim_notification
    )
    channel.fail_code = None
    assert await worker.run_once() == 1
    assert observed["claims"] == 1
    assert len(channel.calls) == MAX_ATTEMPTS + 1
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "published"
        assert event.attempt_count == MAX_ATTEMPTS
        assert event.locked_by is None
        assert event.lease_expires_at is None
    notifs = _notifications(engine)
    assert len(notifs) == 1
    assert notifs[0].id == failed_notif_id
    assert notifs[0].delivery_status == "sent"
    assert notifs[0].attempt_count == MAX_ATTEMPTS + 1
    assert notifs[0].last_error is None
    assert notifs[0].locked_by is None
    assert notifs[0].lease_expires_at is None
    sent_audits = _audits(engine, AUDIT_SENT_ACTION)
    assert len(sent_audits) == 1
    assert sent_audits[0].details["attempt"] == MAX_ATTEMPTS + 1

    # 5) Requeueing after sent neither resurrects nor duplicates delivery/audit.
    monkeypatch.setattr(
        worker_module, "claim_notification", real_claim_notification
    )
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        event.status = "pending"
        event.published_at = None
        event.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    with Session(engine) as session:
        claimed = claim_batch(
            session,
            limit=10,
            event_types={GATE_CONFIRMATION_REQUIRED},
            payload_key="gate",
        )
        assert [c.id for c in claimed] == [event_id]
        sent_claim_id = claimed[0].locked_by
        assert sent_claim_id is not None
        nf = session.get(Notification, failed_notif_id)
        assert nf is not None
        with pytest.raises(LeaseLost) as exc_info:
            _claim_notification(
                session, claimed[0], nf, claim_id=sent_claim_id
            )
        assert exc_info.value.reason == "already_sent"
        assert nf.delivery_status == "sent"
        session.rollback()

    assert await worker.run_once() == 1
    assert len(channel.calls) == MAX_ATTEMPTS + 1
    assert len(_notifications(engine)) == 1
    assert len(_audits(engine, AUDIT_SENT_ACTION)) == 1
    with Session(engine) as session:
        event = session.get(OutboxEvent, event_id)
        assert event is not None
        assert event.status == "published"
