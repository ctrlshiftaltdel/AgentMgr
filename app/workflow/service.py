"""流程审批服务层：幂等发起、事务性 Outbox、SKIP LOCKED 抢占、失败退避与事件处理。

本模块把 ``docs/archive/LEGACY_EXPENSE_PLAN.md`` §8/§12 与 ``docs/PROJECT-CHARTER.md`` D5
（事务性 Outbox + Worker）落成**确定性的后端服务**：

* **事务性 Outbox**：业务变更（发起审批、审批决定）与 Outbox 事件在**同一
  ``session``** 内写入，调用方一次 ``commit`` 原子落库——不会出现「业务成功但事件
  丢失」或反之（D5；PLAN §8「审批、财务同步和通知通过事务及 Outbox 保证状态一致
  性」）；
* **幂等入队**：``enqueue_event`` 以 ``idempotency_key`` 去重，已存在则**直接返回
  既有行**，绝不新建（PLAN §12「重复事件、断线和重试不会重复创建业务记录」）；
* **并发抢占**：``claim_batch`` 用 ``SELECT ... FOR UPDATE SKIP LOCKED`` 抢占
  ``pending`` 且 ``available_at <= now()`` 的事件，多 Worker 并发互不阻塞、也不
  重复消费同一条；
* **失败退避**：``mark_failed`` 递增 ``attempt_count``，未达 ``MAX_ATTEMPTS`` 时
  回到 ``pending`` 并把 ``available_at`` 推到未来（指数退避，上限 300 秒），达到
  上限则置 ``failed``；
* **幂等处理**：``process_event`` 对 ``approval.requested`` 以
  ``dedup_key = f"{event_type}:{idempotency_key}"`` 去重创建通知，重复处理不产生
  第二条。

事务边界由调用方控制：本模块所有函数只 ``flush``，**绝不 ``commit``**（与
``app.audit.service.record_event``、``app.expense.service`` 一致），使业务变更、
审计与 Outbox 写入处于同一事务。

幂等键约定：

* 发起审批的步骤事件：``f"{workflow_type}:{business_type}:{business_id}:step1"``；
* 审批决定事件：``f"approval.decided:{step_id}:{decision}"``；
* 通知去重键：``f"{event.event_type}:{event.idempotency_key}"``。
"""

from __future__ import annotations

import hashlib
import json
import math
import uuid
from collections.abc import Collection, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, event as sa_event, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.workflow.models import (
    ApprovalStep,
    Notification,
    OutboxEvent,
    WorkflowInstance,
)

__all__ = [
    "DEFAULT_LEASE_SECONDS",
    "InvalidDecisionError",
    "LEGACY_PROCESSING_STALE_SECONDS",
    "LeaseLost",
    "MAX_ATTEMPTS",
    "StepAlreadyDecidedError",
    "WorkflowError",
    "WorkflowInstanceNotFoundError",
    "claim_batch",
    "claim_notification",
    "enqueue_event",
    "get_or_create_governance_notification",
    "lock_claimed_event",
    "mark_failed",
    "mark_published",
    "process_event",
    "record_decision",
    "settle_governance_notification",
    "start_approval",
]

#: 事件处理的最大尝试次数；达到后 ``mark_failed`` 置 ``failed``（不再重试）。
MAX_ATTEMPTS = 5

#: 退避上限（秒）：``available_at = now() + min(2**attempt_count, 300)``。
MAX_BACKOFF_SECONDS = 300

#: Outbox / 通知默认租约时长（秒）。
DEFAULT_LEASE_SECONDS = 120

#: 无租约历史 ``processing`` 事件允许回收前的最小停滞时长（秒）。
LEGACY_PROCESSING_STALE_SECONDS = 120

#: 同事务 ``claim_batch`` 兼容映射键（保存在 ``session.info``，随根事务结束清空）。
_SESSION_CLAIMS_KEY = "_workflow_tx_outbox_claims"

#: 显式渠道/收件人通知去重键前缀（不含冒号，绝不与 ``legacy`` 键碰撞）。
_SCOPED_NOTIFICATION_KEY_PREFIX = "notif_scoped_v1_"

#: 审批决定允许的取值。
ALLOWED_DECISIONS = ("approve", "reject", "return")

#: 决定 → 步骤状态。
_DECISION_STEP_STATUS = {
    "approve": "approved",
    "reject": "rejected",
    "return": "returned",
}

#: 决定 → 实例状态。
_DECISION_INSTANCE_STATUS = {
    "approve": "approved",
    "reject": "rejected",
    "return": "in_progress",
}


class WorkflowError(Exception):
    """流程审批服务层错误基类。"""


class WorkflowInstanceNotFoundError(WorkflowError):
    """指定的审批实例不存在。"""

    def __init__(self, instance_id: int) -> None:
        self.instance_id = instance_id
        super().__init__(f"workflow instance {instance_id!r} not found")


class InvalidDecisionError(WorkflowError):
    """``decision`` 不在允许集合（``approve`` / ``reject`` / ``return``）内。"""

    def __init__(self, decision: str) -> None:
        self.decision = decision
        super().__init__(f"invalid decision {decision!r}")


class StepAlreadyDecidedError(WorkflowError):
    """当前实例已无 ``pending`` 步骤：不得对已决定的步骤重复决定。"""

    def __init__(self, instance_id: int) -> None:
        self.instance_id = instance_id
        super().__init__(
            f"workflow instance {instance_id!r} has no pending step to decide"
        )


class LeaseLost(WorkflowError):
    """当前持有者已失去事件或通知租约（失效、过期、不存在或凭据不匹配）。"""

    def __init__(
        self,
        resource: str = "outbox_event",
        resource_id: int | None = None,
        reason: str = "lease_lost",
    ) -> None:
        self.resource = resource
        self.resource_id = resource_id
        self.reason = reason
        super().__init__(f"lease lost for {resource} id={resource_id}: {reason}")


@sa_event.listens_for(Session, "after_transaction_end")
def _clear_tx_outbox_claims(session: Session, transaction: Any) -> None:
    if transaction.parent is None:
        session.info.pop(_SESSION_CLAIMS_KEY, None)


# --- 内部辅助 -----------------------------------------------------------------


def _db_now(session: Session) -> datetime:
    """Return the current PostgreSQL wall-clock timestamp."""
    return session.execute(select(func.clock_timestamp())).scalar_one()


def _validate_lease_seconds(lease_seconds: int | float) -> float:
    if (
        isinstance(lease_seconds, bool)
        or not isinstance(lease_seconds, (int, float))
        or not math.isfinite(lease_seconds)
        or lease_seconds <= 0
    ):
        raise ValueError("lease_seconds must be a positive finite number")
    return float(lease_seconds)


def _validate_claim_id(
    resource: str, resource_id: int | None, claim_id: Any
) -> str:
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise LeaseLost(resource, resource_id, "invalid_claim_id")
    return claim_id


def _record_tx_claim(session: Session, event_id: int, claim_id: str) -> None:
    claims = session.info.get(_SESSION_CLAIMS_KEY)
    if not isinstance(claims, dict):
        claims = {}
        session.info[_SESSION_CLAIMS_KEY] = claims
    claims[event_id] = claim_id


def _get_tx_claim(session: Session, event_id: int) -> str | None:
    claims = session.info.get(_SESSION_CLAIMS_KEY)
    if not isinstance(claims, dict):
        return None
    value = claims.get(event_id)
    return value if isinstance(value, str) else None


def _pop_tx_claim(session: Session, event_id: int) -> None:
    claims = session.info.get(_SESSION_CLAIMS_KEY)
    if isinstance(claims, dict):
        claims.pop(event_id, None)


def _lock_event(session: Session, event_id: int) -> OutboxEvent | None:
    return session.scalar(
        select(OutboxEvent)
        .where(OutboxEvent.id == event_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _lock_notification(
    session: Session, notification_id: int
) -> Notification | None:
    return session.scalar(
        select(Notification)
        .where(Notification.id == notification_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _assert_active_event_lease(
    event: OutboxEvent | None,
    *,
    event_id: int,
    claim_id: str,
    db_now: datetime,
) -> OutboxEvent:
    if event is None:
        raise LeaseLost("outbox_event", event_id, "not_found")
    if event.status != "processing":
        raise LeaseLost("outbox_event", event_id, "not_processing")
    if event.locked_by is None or event.locked_by != claim_id:
        raise LeaseLost("outbox_event", event_id, "claim_mismatch")
    if event.lease_expires_at is None or event.lease_expires_at <= db_now:
        raise LeaseLost("outbox_event", event_id, "lease_expired")
    return event


def _authorize_locked_event(
    session: Session,
    locked_event: OutboxEvent | None,
    *,
    event_id: int,
    claim_id: str | None,
    db_now: datetime,
) -> OutboxEvent:
    if claim_id is not None:
        return _assert_active_event_lease(
            locked_event,
            event_id=event_id,
            claim_id=claim_id,
            db_now=db_now,
        )
    if locked_event is None:
        raise LeaseLost("outbox_event", event_id, "not_found")
    if (
        locked_event.status == "pending"
        and locked_event.locked_by is None
        and locked_event.lease_expires_at is None
    ):
        return locked_event
    tx_claim_id = _get_tx_claim(session, event_id)
    if tx_claim_id is not None:
        return _assert_active_event_lease(
            locked_event,
            event_id=event_id,
            claim_id=tx_claim_id,
            db_now=db_now,
        )
    raise LeaseLost("outbox_event", event_id, "claim_required")


def _apply_published(
    session: Session, event: OutboxEvent, *, db_now: datetime
) -> None:
    event.status = "published"
    event.published_at = db_now
    event.locked_by = None
    event.lease_expires_at = None
    event.updated_at = db_now
    _pop_tx_claim(session, event.id)


def _apply_failed(
    session: Session, event: OutboxEvent, error: str, *, db_now: datetime
) -> None:
    event.attempt_count = event.attempt_count + 1
    event.last_error = error
    event.locked_by = None
    event.lease_expires_at = None
    event.updated_at = db_now
    if event.attempt_count >= MAX_ATTEMPTS:
        event.status = "failed"
    else:
        event.status = "pending"
        backoff = min(2 ** event.attempt_count, MAX_BACKOFF_SECONDS)
        event.available_at = db_now + timedelta(seconds=backoff)
    _pop_tx_claim(session, event.id)


def _normalize_channel_type(channel_type: str) -> str:
    if (
        not isinstance(channel_type, str)
        or not channel_type
        or channel_type != channel_type.strip()
        or any(ch.isspace() or ch == ":" for ch in channel_type)
    ):
        raise ValueError("channel_type must be a non-empty token without ':' or whitespace")
    return channel_type


def _legacy_notification_dedup_key(event: OutboxEvent) -> str:
    return f"{event.event_type}:{event.idempotency_key}"


def _scoped_notification_dedup_key(
    event: OutboxEvent,
    *,
    channel: str,
    recipient_id: int,
) -> str:
    canonical = json.dumps(
        [event.event_type, event.idempotency_key, channel, recipient_id],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return f"{_SCOPED_NOTIFICATION_KEY_PREFIX}{digest}"


def _notification_matches_binding(
    notification: Notification,
    *,
    event_type: str,
    recipient_id: int,
    channel_type: str,
) -> bool:
    return (
        notification.event_type == event_type
        and notification.recipient_id == recipient_id
        and notification.channel_type == channel_type
    )


def _assert_notification_belongs_to_event(
    event: OutboxEvent, notification: Notification
) -> None:
    if notification.event_type != event.event_type:
        raise LeaseLost("notification", notification.id, "event_mismatch")
    try:
        channel = _normalize_channel_type(notification.channel_type)
    except ValueError as exc:
        raise LeaseLost(
            "notification", notification.id, "event_mismatch"
        ) from exc
    legacy_key = _legacy_notification_dedup_key(event)
    scoped_key = _scoped_notification_dedup_key(
        event,
        channel=channel,
        recipient_id=notification.recipient_id,
    )
    if notification.dedup_key == scoped_key:
        return
    if channel == "weixin" and notification.dedup_key == legacy_key:
        return
    raise LeaseLost("notification", notification.id, "event_mismatch")


def _insert_notification_if_absent(
    session: Session,
    *,
    recipient_id: int,
    channel_type: str,
    event_type: str,
    dedup_key: str,
    payload: Mapping[str, Any],
) -> tuple[Notification, bool]:
    """Concurrency-safe insert using ``ON CONFLICT (dedup_key) DO NOTHING``."""
    session.flush()
    stmt = (
        pg_insert(Notification)
        .values(
            recipient_id=recipient_id,
            channel_type=channel_type,
            event_type=event_type,
            dedup_key=dedup_key,
            payload=dict(payload),
            delivery_status="pending",
        )
        .on_conflict_do_nothing(index_elements=[Notification.dedup_key])
        .returning(Notification.id)
    )
    inserted_id = session.execute(stmt).scalar_one_or_none()
    if inserted_id is not None:
        notification = session.scalar(
            select(Notification)
            .where(Notification.id == inserted_id)
            .execution_options(populate_existing=True)
        )
        assert notification is not None
        return notification, True

    existing = session.scalar(
        select(Notification)
        .where(Notification.dedup_key == dedup_key)
        .execution_options(populate_existing=True)
    )
    assert existing is not None
    return existing, False


def _existing_event(session: Session, idempotency_key: str) -> OutboxEvent | None:
    """按 ``idempotency_key`` 查既有事件行；无则返回 ``None``。"""
    return session.scalar(
        select(OutboxEvent).where(
            OutboxEvent.idempotency_key == idempotency_key
        )
    )


# --- Outbox：入队 / 抢占 / 标记 -------------------------------------------------


def enqueue_event(
    session: Session,
    *,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    idempotency_key: str,
    payload: dict[str, Any] | None = None,
) -> OutboxEvent:
    """幂等写入一条 Outbox 事件并返回它（不 commit）。

    **幂等**：若 ``idempotency_key`` 已存在，**直接返回既有行**，不新建、不覆盖
    （PLAN §12「重复事件、断线和重试不会重复创建业务记录」）。
    """
    existing = _existing_event(session, idempotency_key)
    if existing is not None:
        return existing

    event = OutboxEvent(
        event_type=event_type,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        idempotency_key=idempotency_key,
        payload=payload if payload is not None else {},
        status="pending",
    )
    session.add(event)
    session.flush()
    return event


def claim_batch(
    session: Session,
    *,
    limit: int = 10,
    event_types: Collection[str] | None = None,
    payload_key: str | None = None,
    task_company_id: int | None = None,
    lease_seconds: int | float = DEFAULT_LEASE_SECONDS,
) -> list[OutboxEvent]:
    """抢占一批可处理事件：``pending``、租约已过期的 ``processing``、
    以及 ``updated_at`` 已超过 120 秒的无租约历史 ``processing``。

    用 ``ORDER BY id`` + ``FOR UPDATE SKIP LOCKED`` 按数据库当前时间选取
    ``limit`` 条，并**在同一事务内**为每行写入全新 UUID ``locked_by`` 与
    ``lease_expires_at``、置为 ``processing`` 后 ``flush``；返回被抢占的事件列表。

    ``event_types`` 给定时只抢占这些 ``event_type`` 的事件；``payload_key`` 给定时
    只抢占 JSON payload 含该键的事件（用于区分 #113 的门禁事件与任务状态机写入
    的同名任务生命周期事件）；``task_company_id`` 给定时，仅针对
    ``aggregate_type='task'`` 在 SQL ``LIMIT`` 之前排除存在且 ``company_id`` 不匹配
    或为空的 ``Task``（不存在的 ``Task`` 仍被认领，交由 Worker 按原 unresolved
    流程处理，且绝不锁定 ``tasks`` 行）。三者默认均为 ``None``，保持原有行为。

    ``SKIP LOCKED`` 让并发的多个 Worker 跳过已被他人锁定的行，互不阻塞、也不会
    重复消费同一条事件。锁在调用方 ``commit``/``rollback`` 时释放。
    """
    duration = _validate_lease_seconds(lease_seconds)
    if task_company_id is not None:
        if (
            isinstance(task_company_id, bool)
            or not isinstance(task_company_id, int)
            or task_company_id <= 0
        ):
            raise ValueError("task_company_id must be a positive integer")
    db_now = _db_now(session)
    stale_before = db_now - timedelta(seconds=LEGACY_PROCESSING_STALE_SECONDS)
    lease_expires_at = db_now + timedelta(seconds=duration)

    stmt = select(OutboxEvent).where(
        or_(
            and_(
                OutboxEvent.status == "pending",
                OutboxEvent.available_at <= db_now,
                OutboxEvent.locked_by.is_(None),
                OutboxEvent.lease_expires_at.is_(None),
            ),
            and_(
                OutboxEvent.status == "processing",
                or_(
                    and_(
                        OutboxEvent.lease_expires_at.is_not(None),
                        OutboxEvent.lease_expires_at <= db_now,
                    ),
                    and_(
                        OutboxEvent.locked_by.is_(None),
                        OutboxEvent.lease_expires_at.is_(None),
                        OutboxEvent.updated_at < stale_before,
                    ),
                ),
            ),
        )
    )
    if event_types is not None:
        stmt = stmt.where(OutboxEvent.event_type.in_(tuple(event_types)))
    if payload_key is not None:
        stmt = stmt.where(OutboxEvent.payload.has_key(payload_key))
    if task_company_id is not None:
        from app.tasks.models import Task

        foreign_or_unscoped_task = (
            select(1)
            .select_from(Task)
            .where(
                Task.task_id == OutboxEvent.aggregate_id,
                or_(
                    Task.company_id.is_(None),
                    Task.company_id != task_company_id,
                ),
            )
            .exists()
        )
        stmt = stmt.where(
            or_(
                OutboxEvent.aggregate_type != "task",
                ~foreign_or_unscoped_task,
            )
        )
    stmt = (
        stmt.order_by(OutboxEvent.id)
        .limit(limit)
        .with_for_update(skip_locked=True, of=OutboxEvent)
        .execution_options(populate_existing=True)
    )
    events = list(session.scalars(stmt))
    for event in events:
        claim_id = str(uuid.uuid4())
        event.status = "processing"
        event.locked_by = claim_id
        event.lease_expires_at = lease_expires_at
        event.updated_at = db_now
        _record_tx_claim(session, event.id, claim_id)
    session.flush()
    return events


def lock_claimed_event(
    session: Session,
    event_id: int,
    *,
    claim_id: str,
) -> OutboxEvent:
    """按 ``FOR UPDATE`` 锁行并刷新，校验该事件仍由 ``claim_id`` 持有活租约。"""
    valid_claim_id = _validate_claim_id("outbox_event", event_id, claim_id)
    event = _lock_event(session, event_id)
    db_now = _db_now(session)
    return _assert_active_event_lease(
        event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )


def claim_notification(
    session: Session,
    event: OutboxEvent,
    notification: Notification,
    *,
    claim_id: str,
) -> None:
    """按事件→通知顺序锁行并刷新，校验活租约并把通知租约对齐为同一
    ``claim_id`` 与到期时间（不 commit）。

    当已重新领取的事件以新 ``claim_id`` 接管归属正确且处于 ``failed`` 的通知时，
    将 ``delivery_status`` 置为 ``pending``，保留既有 ``attempt_count`` 与
    ``last_error``；``sent`` 通知与未重新领取的事件一律拒绝。
    """
    event_id = event.id
    notification_id = notification.id
    valid_claim_id = _validate_claim_id("outbox_event", event_id, claim_id)

    locked_event = _lock_event(session, event_id)
    db_now = _db_now(session)
    checked_event = _assert_active_event_lease(
        locked_event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )

    locked_notification = _lock_notification(session, notification_id)
    db_now = _db_now(session)
    _assert_active_event_lease(
        checked_event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )
    if locked_notification is None:
        raise LeaseLost("notification", notification_id, "not_found")
    _assert_notification_belongs_to_event(checked_event, locked_notification)
    if locked_notification.delivery_status == "sent":
        raise LeaseLost("notification", notification_id, "already_sent")

    if locked_notification.locked_by is not None:
        if locked_notification.locked_by == valid_claim_id:
            if (
                locked_notification.lease_expires_at is None
                or locked_notification.lease_expires_at <= db_now
            ):
                raise LeaseLost(
                    "notification", notification_id, "lease_expired"
                )
        elif (
            locked_notification.lease_expires_at is not None
            and locked_notification.lease_expires_at > db_now
        ):
            raise LeaseLost(
                "notification", notification_id, "held_by_other"
            )

    if (
        locked_notification.locked_by != valid_claim_id
        or locked_notification.lease_expires_at != checked_event.lease_expires_at
    ):
        if (
            locked_notification.delivery_status == "failed"
            and locked_notification.locked_by != valid_claim_id
        ):
            locked_notification.delivery_status = "pending"
        locked_notification.locked_by = valid_claim_id
        locked_notification.lease_expires_at = checked_event.lease_expires_at
        locked_notification.updated_at = db_now
        session.flush()


def mark_published(
    session: Session,
    event: OutboxEvent,
    *,
    claim_id: str | None = None,
) -> None:
    """标记事件已成功发布：``status='published'``、``published_at=db_now``
    并释放租约（不 commit）。

    Worker 必须传入 ``claim_id``；仅保留无租约 ``pending`` 及同事务
    ``claim_batch`` 的无凭据兼容调用。
    """
    event_id = event.id
    valid_claim_id = (
        _validate_claim_id("outbox_event", event_id, claim_id)
        if claim_id is not None
        else None
    )
    locked_event = _lock_event(session, event_id)
    db_now = _db_now(session)
    checked_event = _authorize_locked_event(
        session,
        locked_event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )
    _apply_published(session, checked_event, db_now=db_now)
    session.flush()


def mark_failed(
    session: Session,
    event: OutboxEvent,
    error: str,
    *,
    claim_id: str | None = None,
) -> None:
    """标记一次处理失败并释放租约（不 commit）。

    递增 ``attempt_count``，写入 ``last_error``：

    * 未达 ``MAX_ATTEMPTS`` → ``status='pending'``，``available_at =
      db_now + min(2**attempt_count, 300)`` 秒（指数退避，供 Worker 稍后重试）；
    * 达到 ``MAX_ATTEMPTS`` → ``status='failed'``（不再重试）。

    Worker 必须传入 ``claim_id``；仅保留无租约 ``pending`` 及同事务
    ``claim_batch`` 的无凭据兼容调用。
    """
    event_id = event.id
    valid_claim_id = (
        _validate_claim_id("outbox_event", event_id, claim_id)
        if claim_id is not None
        else None
    )
    locked_event = _lock_event(session, event_id)
    db_now = _db_now(session)
    checked_event = _authorize_locked_event(
        session,
        locked_event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )
    _apply_failed(session, checked_event, error, db_now=db_now)
    session.flush()


def process_event(session: Session, event: OutboxEvent) -> Notification | None:
    """处理一条 Outbox 事件，返回产生的通知（无则 ``None``）。

    目前只处理 ``event_type='approval.requested'``：取 ``payload['approver_id']``
    作为收件人，创建一条 ``channel_type='weixin'`` 的通知，
    ``dedup_key = f"{event.event_type}:{event.idempotency_key}"``。

    **幂等**：若该 ``dedup_key`` 已存在，**直接返回既有通知**，不重复创建（PLAN
    §12）。其它 ``event_type`` 返回 ``None``。
    """
    if event.event_type != "approval.requested":
        return None

    approver_id = event.payload["approver_id"]
    dedup_key = _legacy_notification_dedup_key(event)
    notification, _ = _insert_notification_if_absent(
        session,
        recipient_id=approver_id,
        channel_type="weixin",
        event_type=event.event_type,
        dedup_key=dedup_key,
        payload=event.payload,
    )
    return notification


def get_or_create_governance_notification(
    session: Session,
    event: OutboxEvent,
    *,
    recipient_id: int,
    payload: Mapping[str, Any],
    channel_type: str | None = None,
) -> tuple[Notification, bool]:
    """幂等创建治理通知并返回 ``(notification, created)``（不 commit）。

    * 未传 ``channel_type``（``None``）时保持原兼容语义：
      ``dedup_key = f"{event.event_type}:{event.idempotency_key}"``、
      ``channel_type="weixin"``，已存在则原样返回既有行；
    * 显式传入 ``channel_type`` 时按 ``(event, recipient_id, channel_type)``
      并发安全去重：
      - ``weixin`` 优先沿用既有 ``dedup_key = f"{event.event_type}:{event.idempotency_key}"``
        （保留首个 ``weixin`` 键与 ``sent`` 重放保护），但若该键已被其他事件类型、
        收件人或渠道占用，则绝不误复用，改用独立去重键；
      - 其他渠道及回退的 ``weixin`` 统一使用无冒号固定前缀 + 规范元组 SHA-256
        摘要键（绝不与 ``legacy`` 键碰撞），并校验冲突行归属。

    ``payload`` 必须是调用方已按白名单投影好的内容（**不是** ``event.payload``
    全文——Outbox 事件可能携带文件名、凭据或其它禁字段）。本函数只负责去重与
    落库，不解释任何敏感字段。
    """
    legacy_dedup_key = _legacy_notification_dedup_key(event)
    if channel_type is None:
        return _insert_notification_if_absent(
            session,
            recipient_id=recipient_id,
            channel_type="weixin",
            event_type=event.event_type,
            dedup_key=legacy_dedup_key,
            payload=payload,
        )

    channel = _normalize_channel_type(channel_type)
    scoped_dedup_key = _scoped_notification_dedup_key(
        event,
        channel=channel,
        recipient_id=recipient_id,
    )

    if channel != "weixin":
        candidate, created = _insert_notification_if_absent(
            session,
            recipient_id=recipient_id,
            channel_type=channel,
            event_type=event.event_type,
            dedup_key=scoped_dedup_key,
            payload=payload,
        )
        if not created and not _notification_matches_binding(
            candidate,
            event_type=event.event_type,
            recipient_id=recipient_id,
            channel_type=channel,
        ):
            raise WorkflowError(
                f"notification dedup_key conflict for {scoped_dedup_key!r}"
            )
        return candidate, created

    legacy_existing = session.scalar(
        select(Notification)
        .where(Notification.dedup_key == legacy_dedup_key)
        .execution_options(populate_existing=True)
    )
    if legacy_existing is not None and _notification_matches_binding(
        legacy_existing,
        event_type=event.event_type,
        recipient_id=recipient_id,
        channel_type="weixin",
    ):
        return legacy_existing, False

    scoped_existing = session.scalar(
        select(Notification)
        .where(Notification.dedup_key == scoped_dedup_key)
        .execution_options(populate_existing=True)
    )
    if scoped_existing is not None:
        if _notification_matches_binding(
            scoped_existing,
            event_type=event.event_type,
            recipient_id=recipient_id,
            channel_type="weixin",
        ):
            return scoped_existing, False
        raise WorkflowError(
            f"notification dedup_key conflict for {scoped_dedup_key!r}"
        )

    if legacy_existing is None:
        candidate, created = _insert_notification_if_absent(
            session,
            recipient_id=recipient_id,
            channel_type="weixin",
            event_type=event.event_type,
            dedup_key=legacy_dedup_key,
            payload=payload,
        )
        if created or _notification_matches_binding(
            candidate,
            event_type=event.event_type,
            recipient_id=recipient_id,
            channel_type="weixin",
        ):
            return candidate, created

    scoped_candidate, created = _insert_notification_if_absent(
        session,
        recipient_id=recipient_id,
        channel_type="weixin",
        event_type=event.event_type,
        dedup_key=scoped_dedup_key,
        payload=payload,
    )
    if not created and not _notification_matches_binding(
        scoped_candidate,
        event_type=event.event_type,
        recipient_id=recipient_id,
        channel_type="weixin",
    ):
        raise WorkflowError(
            f"notification dedup_key conflict for {scoped_dedup_key!r}"
        )
    return scoped_candidate, created


def settle_governance_notification(
    session: Session,
    event: OutboxEvent,
    notification: Notification,
    *,
    delivered: bool,
    code: str | None,
    claim_id: str | None = None,
) -> None:
    """在一次投递尝试后同步结算通知与 Outbox 事件（不 commit）。

    按事件→通知顺序锁行并复核租约；任一失效/过期/不匹配直接抛
    :class:`LeaseLost` 且不写入任何列。

    * 成功（``delivered=True``）：``notification.delivery_status='sent'``、
      ``last_error=None``，``notification.attempt_count += 1``，清除两端租约，并
      发布 ``event``；
    * 失败：``notification.attempt_count += 1``、``last_error=code``，清除两端
      租约，并按既有 ``MAX_ATTEMPTS`` 退避失败 ``event``；事件在达到上限前保持
      ``pending``（通知也随之 ``pending``），达上限事件 ``failed`` 时通知置
      ``failed``。

    ``code`` 必须是稳定码（不含渠道用户标识、消息正文或异常原文）；缺失时使用
    稳定回退码 ``notification_delivery_failed``。
    """
    event_id = event.id
    notification_id = notification.id
    valid_claim_id = (
        _validate_claim_id("outbox_event", event_id, claim_id)
        if claim_id is not None
        else None
    )

    locked_event = _lock_event(session, event_id)
    locked_notification = _lock_notification(session, notification_id)
    db_now = _db_now(session)

    checked_event = _authorize_locked_event(
        session,
        locked_event,
        event_id=event_id,
        claim_id=valid_claim_id,
        db_now=db_now,
    )
    if locked_notification is None:
        raise LeaseLost("notification", notification_id, "not_found")
    _assert_notification_belongs_to_event(checked_event, locked_notification)
    if locked_notification.delivery_status == "sent":
        raise LeaseLost("notification", notification_id, "already_sent")
    if valid_claim_id is not None:
        if (
            locked_notification.locked_by is None
            or locked_notification.locked_by != valid_claim_id
        ):
            raise LeaseLost("notification", notification_id, "claim_mismatch")
        if (
            locked_notification.lease_expires_at is None
            or locked_notification.lease_expires_at <= db_now
        ):
            raise LeaseLost("notification", notification_id, "lease_expired")
    elif (
        locked_notification.locked_by is not None
        or locked_notification.lease_expires_at is not None
    ):
        raise LeaseLost("notification", notification_id, "claim_required")

    locked_notification.attempt_count = locked_notification.attempt_count + 1
    locked_notification.locked_by = None
    locked_notification.lease_expires_at = None
    locked_notification.updated_at = db_now
    if delivered:
        locked_notification.delivery_status = "sent"
        locked_notification.last_error = None
        _apply_published(session, checked_event, db_now=db_now)
    else:
        error_code = code if code else "notification_delivery_failed"
        _apply_failed(session, checked_event, error_code, db_now=db_now)
        locked_notification.last_error = error_code
        locked_notification.delivery_status = (
            "failed" if checked_event.status == "failed" else "pending"
        )
    session.flush()


# --- 审批流程：发起 / 决定 ------------------------------------------------------


def start_approval(
    session: Session,
    *,
    business_type: str,
    business_id: int,
    workflow_type: str,
    approver_id: int,
) -> WorkflowInstance:
    """幂等发起一条审批流程（不 commit）。

    若 ``(business_type, business_id, workflow_type)`` 已存在实例，**直接返回既有
    实例**，不重复创建审批步骤、也不重复入队事件（PLAN §12「重复消息不会重复创建
    报销单/审批任务」）。

    否则创建：实例（``status='in_progress'``）+ 第 1 步（``pending``，指定
    ``approver_id``）+ 一条 ``approval.requested`` 事件（``idempotency_key =
    f"{workflow_type}:{business_type}:{business_id}:step1"``，``payload`` 含
    ``approver_id``）。
    """
    existing = session.scalar(
        select(WorkflowInstance).where(
            WorkflowInstance.business_type == business_type,
            WorkflowInstance.business_id == business_id,
            WorkflowInstance.workflow_type == workflow_type,
        )
    )
    if existing is not None:
        return existing

    instance = WorkflowInstance(
        business_type=business_type,
        business_id=business_id,
        workflow_type=workflow_type,
        status="in_progress",
    )
    session.add(instance)
    session.flush()

    step = ApprovalStep(
        instance_id=instance.id,
        step_no=1,
        approver_id=approver_id,
        status="pending",
    )
    session.add(step)
    session.flush()

    enqueue_event(
        session,
        event_type="approval.requested",
        aggregate_type="workflow_instance",
        aggregate_id=str(instance.id),
        idempotency_key=(
            f"{workflow_type}:{business_type}:{business_id}:step1"
        ),
        payload={"approver_id": approver_id, "step_id": step.id},
    )
    return instance


def record_decision(
    session: Session,
    *,
    instance_id: int,
    decision: str,
    actor_id: int,
) -> WorkflowInstance:
    """记录一次审批决定并推进实例状态（不 commit）。

    ``decision`` 限 ``approve`` / ``reject`` / ``return``。只处理**当前 pending
    的那一步**（``step_no`` 最小且 ``status='pending'``）：更新步骤状态
    （``approved`` / ``rejected`` / ``returned``）与 ``acted_at``；实例状态
    ``approve→approved``、``reject→rejected``、``return→in_progress``；入队一条
    ``approval.decided`` 事件（``idempotency_key`` 含 ``step_id`` 与 ``decision``）。

    **不得重复决定**：若当前已无 ``pending`` 步骤（该步已非 pending），抛
    ``StepAlreadyDecidedError``，且不产生任何写入。
    """
    if decision not in ALLOWED_DECISIONS:
        raise InvalidDecisionError(decision)

    instance = session.get(WorkflowInstance, instance_id)
    if instance is None:
        raise WorkflowInstanceNotFoundError(instance_id)

    step = session.scalar(
        select(ApprovalStep)
        .where(
            ApprovalStep.instance_id == instance_id,
            ApprovalStep.status == "pending",
        )
        .order_by(ApprovalStep.step_no)
        .limit(1)
    )
    if step is None:
        raise StepAlreadyDecidedError(instance_id)

    step.status = _DECISION_STEP_STATUS[decision]
    step.acted_at = datetime.now(UTC)
    instance.status = _DECISION_INSTANCE_STATUS[decision]

    enqueue_event(
        session,
        event_type="approval.decided",
        aggregate_type="workflow_instance",
        aggregate_id=str(instance.id),
        idempotency_key=f"approval.decided:{step.id}:{decision}",
        payload={
            "instance_id": instance.id,
            "step_id": step.id,
            "decision": decision,
            "actor_id": actor_id,
        },
    )
    session.flush()
    return instance
