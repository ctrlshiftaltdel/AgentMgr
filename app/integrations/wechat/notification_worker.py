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
    resolve_recipient,
)
from app.workflow.models import Notification, OutboxEvent
from app.workflow.service import (
    claim_batch,
    get_or_create_governance_notification,
    mark_failed,
    mark_published,
    settle_governance_notification,
)

__all__ = [
    "AUDIT_FAILED_ACTION",
    "AUDIT_SENT_ACTION",
    "DELIVERY_ERROR_CODE",
    "GovernanceNotificationWorker",
]

logger = logging.getLogger("app.integrations.wechat.notification_worker")

#: 审计动作（只记「已通知 / 通知失败」与稳定码）。
AUDIT_SENT_ACTION = "governance.notification.sent"
AUDIT_FAILED_ACTION = "governance.notification.failed"

#: 单事件意外异常时写入 Outbox 的稳定码。
DELIVERY_ERROR_CODE = "notification_delivery_error"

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
        self._session_factory = session_factory
        self._channel = channel
        self._company_id = company_id
        self._poll_seconds = float(poll_seconds)
        self._batch_size = batch_size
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
            event_ids = self._claim_event_ids()
        except Exception as exc:  # noqa: BLE001 - database down: retry next cycle
            self._log.warning(
                "wechat_notification claim_failed exception=%s",
                type(exc).__name__,
            )
            return 0

        for event_id in event_ids:
            try:
                await self._process_event(event_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate one bad event
                self._log.warning(
                    "wechat_notification event_error exception=%s",
                    type(exc).__name__,
                )
                self._record_delivery_error(event_id)
        return len(event_ids)

    # -- cycle internals ------------------------------------------------

    def _claim_event_ids(self) -> list[int]:
        with self._session_factory() as session:
            events = claim_batch(
                session,
                limit=self._batch_size,
                event_types=GATE_EVENT_TYPES,
                payload_key="gate",
            )
            event_ids = [event.id for event in events]
            session.commit()
        return event_ids

    async def _process_event(self, event_id: int) -> None:
        # Phase 1 (own transaction): validate content, resolve recipient,
        # create/dedupe notification, and remember only plain values.
        with self._session_factory() as session:
            event = session.get(OutboxEvent, event_id)
            if event is None:
                return
            event_type = event.event_type
            payload = event.payload if isinstance(event.payload, Mapping) else {}

            try:
                content = build_notification_content(event_type, payload)
            except NotificationContentError:
                self._fail_without_notification(
                    session,
                    event,
                    code=NotificationContentError.code,
                    payload=payload,
                )
                session.commit()
                return

            try:
                recipient = resolve_recipient(
                    session,
                    event_type=event_type,
                    task_id=content.task_id,
                    company_id=self._company_id,
                )
            except RecipientResolutionError as exc:
                if (
                    exc.code == RECIPIENT_UNRESOLVED_CODE
                    or exc.employee_id is None
                ):
                    self._fail_without_notification(
                        session,
                        event,
                        code=exc.code,
                        payload=payload,
                        content=content,
                    )
                    session.commit()
                    return
                # The employee is resolvable but has no usable WeChat binding:
                # record the attempt on the notification too, never send.
                notification, _created = get_or_create_governance_notification(
                    session,
                    event,
                    recipient_id=exc.employee_id,
                    payload=notification_projection(content),
                )
                settle_governance_notification(
                    session,
                    event,
                    notification,
                    delivered=False,
                    code=exc.code,
                )
                self._record_audit(
                    session,
                    action=AUDIT_FAILED_ACTION,
                    task_id=content.task_id,
                    event_type=event_type,
                    gate=content.gate,
                    code=exc.code,
                    attempt=notification.attempt_count,
                )
                session.commit()
                self._log.warning(
                    "wechat_notification delivery_failed code=%s event_type=%s",
                    exc.code,
                    event_type,
                )
                return

            notification, _created = get_or_create_governance_notification(
                session,
                event,
                recipient_id=recipient.employee_id,
                payload=notification_projection(content),
            )
            if notification.delivery_status == "sent":
                # Second idempotency layer: an operator requeue must not send
                # the same notification twice.
                mark_published(session, event)
                session.commit()
                self._log.info(
                    "wechat_notification already_sent event_type=%s", event_type
                )
                return

            notification_id = notification.id
            external_user_id = recipient.external_user_id
            text = render_notification_text(content)
            session.commit()

        # Phase 2: network/channel wait with NO open database transaction.
        try:
            raw_result: DeliveryResult = await self._channel.send(
                external_user_id, text
            )
        except asyncio.CancelledError:
            raise
        if isinstance(raw_result, DeliveryResult):
            delivered = bool(raw_result.ok)
            raw_code = raw_result.code
        else:
            ok = bool(getattr(raw_result, "ok", False))
            delivered = ok
            raw_code = getattr(raw_result, "code", None)
        code = None if delivered else _stable_code(raw_code)

        # Phase 3 (fresh transaction): settle both rows and audit.
        with self._session_factory() as session:
            event = session.get(OutboxEvent, event_id)
            notification = session.get(Notification, notification_id)
            if event is None or notification is None:
                raise RuntimeError("notification rows disappeared")
            settle_governance_notification(
                session,
                event,
                notification,
                delivered=delivered,
                code=code,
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
        code: str,
        payload: Mapping[str, Any],
        content: NotificationContent | None = None,
    ) -> None:
        mark_failed(session, event, code)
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

    def _record_delivery_error(self, event_id: int) -> None:
        """Fresh-session fallback when one event raised unexpectedly."""
        try:
            with self._session_factory() as session:
                event = session.get(OutboxEvent, event_id)
                if event is None:
                    return
                if event.status != "processing":
                    # Phase 3 may already have committed (published/failed)
                    # before a late exception reached this fallback; never
                    # rewrite a settled event from here.
                    return
                payload = (
                    event.payload if isinstance(event.payload, Mapping) else {}
                )
                mark_failed(session, event, DELIVERY_ERROR_CODE)
                self._record_audit(
                    session,
                    action=AUDIT_FAILED_ACTION,
                    task_id=self._audit_task_id(event, payload, None),
                    event_type=event.event_type,
                    gate=self._audit_gate(payload, None),
                    code=DELIVERY_ERROR_CODE,
                    attempt=event.attempt_count,
                )
                session.commit()
                self._log.warning(
                    "wechat_notification delivery_failed code=%s event_type=%s",
                    DELIVERY_ERROR_CODE,
                    event.event_type,
                )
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
        raw_task_id = payload.get("task_id") if isinstance(payload, Mapping) else None
        if is_valid_task_id(raw_task_id):
            return raw_task_id
        if is_valid_task_id(event.aggregate_id):
            return event.aggregate_id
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
