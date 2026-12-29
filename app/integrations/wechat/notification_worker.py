"""治理通知投递 Worker（Issue #115，ADR-011 §3.8）。

每个周期：

1. 在自己的事务里 ``claim_batch(event_types=GATE_EVENT_TYPES)`` 并提交，只记住
   事件 ID（未知事件类型保持 ``pending`` 不动）；
2. 逐事件、逐会话处理：构造白名单内容 → 解析收件人 → 幂等创建通知并提交；
   已发送过的通知直接 ``mark_published``，不再发送（第二层幂等）；无可用微信
   绑定时按失败结算且不发送；
3. **不持有数据库事务**地调用渠道 ``send``（网络等待期间不占事务）；
4. 在新事务里 :func:`settle_governance_notification` 结算并写审计、提交；
5. 单事件异常只回滚该事件并记录 ``notification_delivery_error``，继续下一个。

循环永不把 Bridge 进程带倒：认领失败（例如数据库不可用）只记稳定码，下个周期
再试；``run`` 可被 ``asyncio.CancelledError`` 取消。日志、审计 ``details``、
``last_error`` 只含稳定码/事件类型/门禁/渠道/尝试次数，绝不含消息正文、链接、
WeChat 用户标识或员工身份。
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.integrations.wechat.notification_channel import (
    DeliveryResult,
    NotificationChannel,
)
from app.integrations.wechat.notification_content import (
    GATE_EVENT_TYPES,
    NotificationContent,
    NotificationContentError,
    build_notification_content,
    is_valid_task_id,
    notification_projection,
    render_notification_text,
)
from app.integrations.wechat.notification_recipient import (
    RECIPIENT_UNRESOLVED_CODE,
    RecipientResolutionError,
    ResolvedRecipient,
    resolve_recipient,
)
from app.tasks.models import Task
from app.workflow.models import Notification, OutboxEvent
from app.workflow.service import (
    LeaseLost,
    claim_batch,
    claim_notification,
    get_or_create_governance_notification,
    lock_claimed_event,
    mark_failed,
    mark_published,
    settle_governance_notification,
)

__all__ = [
    "AUDIT_FAILED_ACTION",
    "AUDIT_SENT_ACTION",
    "DEFAULT_LEASE_SECONDS",
    "DELIVERY_ERROR_CODE",
    "GovernanceNotificationWorker",
]

logger = logging.getLogger("app.integrations.wechat.notification_worker")

#: 审计动作（只记「已通知 / 通知失败」与稳定码）。
AUDIT_SENT_ACTION = "governance.notification.sent"
AUDIT_FAILED_ACTION = "governance.notification.failed"

#: 单事件意外异常时写入 Outbox 的稳定码。
DELIVERY_ERROR_CODE = "notification_delivery_error"

#: 默认认领租约时长（秒）。
DEFAULT_LEASE_SECONDS = 120

_SAFE_CODE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
_SAFE_GATES = frozenset({"confirmation", "approval", "execution"})


def _stable_code(value: object) -> str:
    """Return ``value`` only if it is a short lowercase stable code."""
    if (
        isinstance(value, str)
        and value
        and len(value) <= 64
        and all(ch in _SAFE_CODE_CHARS for ch in value)
    ):
        return value
    return DELIVERY_ERROR_CODE


class GovernanceNotificationWorker:
    """Outbox delivery loop for governance gate notifications (best effort)."""

    def __init__(
        self,
        *,
        session_factory: Callable[[], Session],
        channel: NotificationChannel,
        company_id: int,
        poll_seconds: float = 5,
        batch_size: int = 10,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        log: logging.Logger | None = None,
    ) -> None:
        if isinstance(company_id, bool) or not isinstance(company_id, int):
            raise ValueError("company_id must be a positive integer")
        if company_id <= 0:
            raise ValueError("company_id must be a positive integer")
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be positive")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int):
            raise ValueError("batch_size must be a positive integer")
        if batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int):
            raise ValueError("lease_seconds must be a positive integer")
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be a positive integer")
        self._session_factory = session_factory
        self._channel = channel
        self._company_id = company_id
        self._poll_seconds = float(poll_seconds)
        self._batch_size = batch_size
        self._lease_seconds = lease_seconds
        self._log = log if log is not None else logger
        self._channel_name = str(getattr(channel, "name", "weixin"))

    # -- loop -----------------------------------------------------------

    async def run(self) -> None:
        """Endless loop: one cycle then sleep; cancellable via ``CancelledError``."""
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - loop never kills the Bridge
                self._log.warning(
                    "wechat_notification loop_error exception=%s",
                    type(exc).__name__,
                )
            await asyncio.sleep(self._poll_seconds)

    async def run_once(self) -> int:
        """Run one claim/process/settle cycle; return the claimed event count."""
        try:
            claimed = self._claim_events()
        except Exception as exc:  # noqa: BLE001 - database down: retry next cycle
            self._log.warning(
                "wechat_notification claim_failed exception=%s",
                type(exc).__name__,
            )
            return 0

        for event_id, claim_id in claimed:
            try:
                await self._process_event(event_id, claim_id)
            except asyncio.CancelledError:
                raise
            except LeaseLost:
                self._log.warning(
                    "wechat_notification lease_lost event_id=%s",
                    event_id,
                )
            except Exception as exc:  # noqa: BLE001 - isolate one bad event
                self._log.warning(
                    "wechat_notification event_error exception=%s",
                    type(exc).__name__,
                )
                self._record_delivery_error(event_id, claim_id=claim_id)
        return len(claimed)

    # -- cycle internals ------------------------------------------------

    def _claim_events(self) -> list[tuple[int, str]]:
        with self._session_factory() as session:
            events = claim_batch(
                session,
                limit=self._batch_size,
                event_types=GATE_EVENT_TYPES,
                payload_key="gate",
                lease_seconds=self._lease_seconds,
                task_company_id=self._company_id,
            )
            claimed: list[tuple[int, str]] = []
            for event in events:
                if not isinstance(event.locked_by, str) or not event.locked_by:
                    raise RuntimeError("claimed outbox event missing locked_by")
                claimed.append((event.id, event.locked_by))
            session.commit()
        return claimed

    @staticmethod
    def _load_notification_locked(
        session: Session, notification_id: int
    ) -> Notification | None:
        return session.scalar(
            select(Notification)
            .where(Notification.id == notification_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

    @staticmethod
    def _assert_notification_lease(
        session: Session,
        event: OutboxEvent,
        notification: Notification | None,
        *,
        notification_id: int,
        claim_id: str,
        recipient_id: int | None = None,
        channel_type: str | None = None,
        projection: Mapping[str, Any] | None = None,
    ) -> Notification:
        """Verify live, aligned, unreplaced notification lease without reclaiming."""
        if notification is None:
            raise LeaseLost("notification", notification_id, "not_found")
        if notification.delivery_status != "pending":
            raise LeaseLost("notification", notification.id, "not_pending")
        if notification.locked_by != claim_id:
            raise LeaseLost("notification", notification.id, "claim_mismatch")
        if (
            notification.lease_expires_at is None
            or event.lease_expires_at is None
            or notification.lease_expires_at != event.lease_expires_at
        ):
            raise LeaseLost("notification", notification.id, "lease_mismatch")
        db_now = session.execute(select(func.clock_timestamp())).scalar_one()
        if notification.lease_expires_at <= db_now:
            raise LeaseLost("notification", notification.id, "lease_expired")
        if recipient_id is not None and notification.recipient_id != recipient_id:
            raise LeaseLost("notification", notification.id, "recipient_mismatch")
        if channel_type is not None and notification.channel_type != channel_type:
            raise LeaseLost("notification", notification.id, "channel_mismatch")
        if projection is not None and (
            not isinstance(notification.payload, Mapping)
            or dict(notification.payload) != dict(projection)
        ):
            raise LeaseLost("notification", notification.id, "projection_mismatch")
        return notification

    def _release_own_notification_lease(
        self, notification: Notification, *, claim_id: str
    ) -> None:
        if notification.locked_by == claim_id:
            notification.locked_by = None
            notification.lease_expires_at = None

    def _validate_content(self, event: OutboxEvent) -> NotificationContent:
        payload = event.payload if isinstance(event.payload, Mapping) else {}
        content = build_notification_content(event.event_type, payload)
        if event.aggregate_id != content.task_id:
            raise NotificationContentError()
        return content

    def _resolve_for_company(
        self, session: Session, event: OutboxEvent, content: NotificationContent
    ) -> ResolvedRecipient:
        task = session.scalar(select(Task).where(Task.task_id == content.task_id))
        if task is None or task.company_id != self._company_id:
            raise RecipientResolutionError(RECIPIENT_UNRESOLVED_CODE)
        return resolve_recipient(
            session,
            event_type=event.event_type,
            task_id=content.task_id,
            company_id=self._company_id,
            channel_type=self._channel_name,
        )

    def _settle_notification_failure(
        self,
        session: Session,
        event: OutboxEvent,
        notification: Notification,
        *,
        claim_id: str,
        content: NotificationContent,
        code: str,
    ) -> None:
        settle_governance_notification(
            session,
            event,
            notification,
            delivered=False,
            code=code,
            claim_id=claim_id,
        )
        self._record_audit(
            session,
            action=AUDIT_FAILED_ACTION,
            task_id=content.task_id,
            event_type=event.event_type,
            gate=content.gate,
            code=code,
            attempt=notification.attempt_count,
        )
        self._log.warning(
            "wechat_notification delivery_failed code=%s event_type=%s",
            code,
            event.event_type,
        )

    async def _process_event(self, event_id: int, claim_id: str) -> None:
        # Phase 1 (own transaction): lock claimed event, validate content and
        # task company/recipient, create/dedupe notification, align lease.
        with self._session_factory() as session:
            event = lock_claimed_event(session, event_id, claim_id=claim_id)
            event_type = event.event_type
            payload = event.payload if isinstance(event.payload, Mapping) else {}

            try:
                content = self._validate_content(event)
            except NotificationContentError:
                self._fail_without_notification(
                    session,
                    event,
                    claim_id=claim_id,
                    code=NotificationContentError.code,
                    payload=payload,
                )
                session.commit()
                return

            projection = notification_projection(content)
            try:
                recipient = self._resolve_for_company(session, event, content)
            except RecipientResolutionError as exc:
                if (
                    exc.code == RECIPIENT_UNRESOLVED_CODE
                    or exc.employee_id is None
                ):
                    self._fail_without_notification(
                        session,
                        event,
                        claim_id=claim_id,
                        code=exc.code,
                        payload=payload,
                        content=content,
                    )
                    session.commit()
                    return
                notification, _created = get_or_create_governance_notification(
                    session,
                    event,
                    recipient_id=exc.employee_id,
                    payload=projection,
                    channel_type=self._channel_name,
                )
                if notification.delivery_status == "sent":
                    mark_published(session, event, claim_id=claim_id)
                    session.commit()
                    self._log.info(
                        "wechat_notification already_sent event_type=%s",
                        event_type,
                    )
                    return
                claim_notification(
                    session, event, notification, claim_id=claim_id
                )
                self._settle_notification_failure(
                    session,
                    event,
                    notification,
                    claim_id=claim_id,
                    content=content,
                    code=exc.code,
                )
                session.commit()
                return

            notification, _created = get_or_create_governance_notification(
                session,
                event,
                recipient_id=recipient.employee_id,
                payload=projection,
                channel_type=self._channel_name,
            )
            if notification.delivery_status == "sent":
                # Second idempotency layer: an operator requeue must not send
                # the same notification twice.
                mark_published(session, event, claim_id=claim_id)
                session.commit()
                self._log.info(
                    "wechat_notification already_sent event_type=%s", event_type
                )
                return

            claim_notification(session, event, notification, claim_id=claim_id)
            notification_id = notification.id
            recipient_employee_id = recipient.employee_id
            session.commit()

        # Phase 2–4: never re-claim notification lease; on unexpected error
        # fall back with known notification_id for atomic dual-lease settlement.
        try:
            # Phase 2 (pre-send recheck, short transaction): re-verify live
            # aligned leases, unreplaced notification identity/projection, task
            # company, target recipient, and binding before network I/O.
            with self._session_factory() as session:
                event = lock_claimed_event(session, event_id, claim_id=claim_id)
                payload = event.payload if isinstance(event.payload, Mapping) else {}
                notification = self._assert_notification_lease(
                    session,
                    event,
                    self._load_notification_locked(session, notification_id),
                    notification_id=notification_id,
                    claim_id=claim_id,
                    recipient_id=recipient_employee_id,
                    channel_type=self._channel_name,
                    projection=projection,
                )
                try:
                    content = self._validate_content(event)
                except NotificationContentError:
                    self._release_own_notification_lease(
                        notification, claim_id=claim_id
                    )
                    self._fail_without_notification(
                        session,
                        event,
                        claim_id=claim_id,
                        code=NotificationContentError.code,
                        payload=payload,
                    )
                    session.commit()
                    return

                try:
                    recipient = self._resolve_for_company(session, event, content)
                except RecipientResolutionError as exc:
                    if (
                        exc.code == RECIPIENT_UNRESOLVED_CODE
                        or exc.employee_id is None
                        or exc.employee_id != recipient_employee_id
                    ):
                        self._release_own_notification_lease(
                            notification, claim_id=claim_id
                        )
                        self._fail_without_notification(
                            session,
                            event,
                            claim_id=claim_id,
                            code=exc.code,
                            payload=payload,
                            content=content,
                        )
                        session.commit()
                        return
                    self._settle_notification_failure(
                        session,
                        event,
                        notification,
                        claim_id=claim_id,
                        content=content,
                        code=exc.code,
                    )
                    session.commit()
                    return

                expected_projection = notification_projection(content)
                if (
                    notification.recipient_id != recipient.employee_id
                    or notification.channel_type != self._channel_name
                ):
                    self._release_own_notification_lease(
                        notification, claim_id=claim_id
                    )
                    self._fail_without_notification(
                        session,
                        event,
                        claim_id=claim_id,
                        code=RECIPIENT_UNRESOLVED_CODE,
                        payload=payload,
                        content=content,
                    )
                    session.commit()
                    return
                if dict(notification.payload) != expected_projection:
                    self._release_own_notification_lease(
                        notification, claim_id=claim_id
                    )
                    self._fail_without_notification(
                        session,
                        event,
                        claim_id=claim_id,
                        code=NotificationContentError.code,
                        payload=payload,
                        content=content,
                    )
                    session.commit()
                    return

                external_user_id = recipient.external_user_id
                text = render_notification_text(content)
                session.commit()

            # Phase 3: network/channel wait with NO open database transaction.
            try:
                raw_result: DeliveryResult = await self._channel.send(
                    external_user_id, text
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate channel error
                self._log.warning(
                    "wechat_notification channel_error exception=%s",
                    type(exc).__name__,
                )
                delivered = False
                code: str | None = DELIVERY_ERROR_CODE
            else:
                if isinstance(raw_result, DeliveryResult):
                    delivered = bool(raw_result.ok)
                    raw_code = raw_result.code
                else:
                    delivered = bool(getattr(raw_result, "ok", False))
                    raw_code = getattr(raw_result, "code", None)
                code = None if delivered else _stable_code(raw_code)

            # Phase 4 (fresh transaction): re-verify live aligned leases and
            # unreplaced notification identity/projection, settle atomically,
            # and write audit. Never re-claim or bypass via a 'sent' shortcut.
            with self._session_factory() as session:
                event = lock_claimed_event(session, event_id, claim_id=claim_id)
                notification = self._assert_notification_lease(
                    session,
                    event,
                    self._load_notification_locked(session, notification_id),
                    notification_id=notification_id,
                    claim_id=claim_id,
                    recipient_id=recipient_employee_id,
                    channel_type=self._channel_name,
                    projection=projection,
                )
                settle_governance_notification(
                    session,
                    event,
                    notification,
                    delivered=delivered,
                    code=code,
                    claim_id=claim_id,
                )
                self._record_audit(
                    session,
                    action=AUDIT_SENT_ACTION if delivered else AUDIT_FAILED_ACTION,
                    task_id=content.task_id,
                    event_type=event_type,
                    gate=content.gate,
                    code="sent" if delivered else code,
                    attempt=notification.attempt_count,
                )
                session.commit()
        except (asyncio.CancelledError, LeaseLost):
            raise
        except Exception as exc:  # noqa: BLE001 - isolate one bad event
            self._log.warning(
                "wechat_notification event_error exception=%s",
                type(exc).__name__,
            )
            self._record_delivery_error(
                event_id,
                claim_id=claim_id,
                notification_id=notification_id,
                recipient_id=recipient_employee_id,
                projection=projection,
            )
            return

        if delivered:
            self._log.info(
                "wechat_notification delivered event_type=%s", event_type
            )
        else:
            self._log.warning(
                "wechat_notification delivery_failed code=%s event_type=%s",
                code,
                event_type,
            )

    def _fail_without_notification(
        self,
        session: Session,
        event: OutboxEvent,
        *,
        claim_id: str,
        code: str,
        payload: Mapping[str, Any],
        content: NotificationContent | None = None,
    ) -> None:
        mark_failed(session, event, code, claim_id=claim_id)
        self._record_audit(
            session,
            action=AUDIT_FAILED_ACTION,
            task_id=self._audit_task_id(event, payload, content),
            event_type=event.event_type,
            gate=self._audit_gate(payload, content),
            code=code,
            attempt=event.attempt_count,
        )
        self._log.warning(
            "wechat_notification delivery_failed code=%s event_type=%s",
            code,
            event.event_type,
        )

    def _record_delivery_error(
        self,
        event_id: int,
        claim_id: str | None = None,
        *,
        notification_id: int | None = None,
        recipient_id: int | None = None,
        projection: Mapping[str, Any] | None = None,
    ) -> None:
        """Fresh-session fallback when one event raised unexpectedly.

        Uncredentialed calls (``claim_id`` missing) are a safe no-op. When a
        notification owned by ``claim_id`` exists (or ``notification_id`` is
        given), both leases are verified and settled atomically; any expired
        or replaced lease raises ``LeaseLost`` with zero writes.
        """
        if not isinstance(claim_id, str) or not claim_id:
            return
        try:
            with self._session_factory() as session:
                event = lock_claimed_event(
                    session, event_id, claim_id=claim_id
                )
                payload = (
                    event.payload if isinstance(event.payload, Mapping) else {}
                )
                notification: Notification | None = None
                if notification_id is not None:
                    notification = self._assert_notification_lease(
                        session,
                        event,
                        self._load_notification_locked(session, notification_id),
                        notification_id=notification_id,
                        claim_id=claim_id,
                        recipient_id=recipient_id,
                        channel_type=self._channel_name,
                        projection=projection,
                    )
                else:
                    matches = list(
                        session.scalars(
                            select(Notification)
                            .where(Notification.locked_by == claim_id)
                            .order_by(Notification.id)
                            .with_for_update()
                            .execution_options(populate_existing=True)
                        )
                    )
                    if len(matches) > 1:
                        raise LeaseLost(
                            "notification", None, "ambiguous_claim"
                        )
                    if matches:
                        notification = self._assert_notification_lease(
                            session,
                            event,
                            matches[0],
                            notification_id=matches[0].id,
                            claim_id=claim_id,
                            channel_type=self._channel_name,
                        )
                if notification is not None:
                    settle_governance_notification(
                        session,
                        event,
                        notification,
                        delivered=False,
                        code=DELIVERY_ERROR_CODE,
                        claim_id=claim_id,
                    )
                    attempt = notification.attempt_count
                else:
                    mark_failed(
                        session, event, DELIVERY_ERROR_CODE, claim_id=claim_id
                    )
                    attempt = event.attempt_count
                self._record_audit(
                    session,
                    action=AUDIT_FAILED_ACTION,
                    task_id=self._audit_task_id(event, payload, None),
                    event_type=event.event_type,
                    gate=self._audit_gate(payload, None),
                    code=DELIVERY_ERROR_CODE,
                    attempt=attempt,
                )
                session.commit()
                self._log.warning(
                    "wechat_notification delivery_failed code=%s event_type=%s",
                    DELIVERY_ERROR_CODE,
                    event.event_type,
                )
        except LeaseLost:
            return
        except Exception as exc:  # noqa: BLE001 - never take the process down
            self._log.warning(
                "wechat_notification error_record_failed exception=%s",
                type(exc).__name__,
            )

    # -- audit helpers --------------------------------------------------

    @staticmethod
    def _audit_task_id(
        event: OutboxEvent,
        payload: Mapping[str, Any],
        content: NotificationContent | None,
    ) -> str | None:
        if content is not None:
            return content.task_id
        if is_valid_task_id(event.aggregate_id):
            return event.aggregate_id
        raw_task_id = payload.get("task_id") if isinstance(payload, Mapping) else None
        if is_valid_task_id(raw_task_id):
            return raw_task_id
        return None

    @staticmethod
    def _audit_gate(
        payload: Mapping[str, Any],
        content: NotificationContent | None,
    ) -> str | None:
        if content is not None:
            return content.gate
        raw_gate = payload.get("gate") if isinstance(payload, Mapping) else None
        if isinstance(raw_gate, str) and raw_gate in _SAFE_GATES:
            return raw_gate
        return None

    def _record_audit(
        self,
        session: Session,
        *,
        action: str,
        task_id: str | None,
        event_type: str,
        gate: str | None,
        code: str | None,
        attempt: int,
    ) -> None:
        details: dict[str, Any] = {
            "event_type": event_type,
            "channel": self._channel_name,
            "code": code if code is not None else DELIVERY_ERROR_CODE,
            "attempt": int(attempt),
        }
        if gate is not None:
            details["gate"] = gate
        record_event(
            session,
            actor_id=None,
            action=action,
            resource_type="task",
            resource_id=task_id,
            details=details,
        )
