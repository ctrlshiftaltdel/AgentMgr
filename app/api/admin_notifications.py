"""Admin console sub-router for the read-only Notification Center (Issue #216).

Mounted onto :data:`app.api.admin.router` (prefix ``/admin``), producing the
single route ``GET /admin/notifications``. The page is strictly read-only: it
never enqueues, retries, or sends notifications, so refreshing it cannot alter
delivery state or Outbox ownership.

Every request requires ``identity/manage/company`` and records ``admin.deny``
on denial. Notifications have no ``company_id`` column, so isolation is done
through the recipient employee's company. Linked tasks and originating
requests are resolved from company-scoped rows only. Untrusted values in
``payload``, ``last_error``, channel names, or event types are mapped through
closed whitelists and never echoed into the HTML.

Listing is keyset-paginated by Notification.id descending (timeline order).
The first screen pins its largest id as an inclusive upper bound (max_id),
the next-page link carries the smallest id shown as an exclusive upper
bound (before_id), and the previous-page link carries the largest id shown
as an exclusive lower bound (after_id). Notifications inserted while an
operator pages get larger ids, stay outside the pinned window, and never
shift or duplicate pages in either direction. Malformed or out-of-range
cursor and bigint parameters are ignored instead of failing the request.
"""

from __future__ import annotations

import re

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlencode

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.admin_auth import AdminForbidden, get_admin_principal
from app.api.deps import get_request_id
from app.audit.service import record_event
from app.db.models.organization import Employee
from app.db.session import get_session
from app.identity.authorization import Principal, has_permission
from app.plans.models import HubRequest, PlanStepTask
from app.tasks.models import Task
from app.workflow.models import Notification

__all__ = ["router"]

router = APIRouter(tags=["admin-notifications"])

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)

_READ_SCOPES_WIDEST_FIRST: tuple[str, ...] = (
    "company",
    "team",
    "authorized",
    "own",
)
_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
}

_DEFAULT_PAGE_SIZE = 50
_MAX_PAGE_SIZE = 200
_MAX_BIGINT = (1 << 63) - 1

#: Governance gate event types rendered on this page. String values mirror
#: the dispatch contract; redeclared locally so the admin console layer
#: does not import the WeChat integration package.
_GATE_CONFIRMATION_REQUIRED = "governance.confirmation_required"
_GATE_APPROVAL_REQUIRED = "governance.approval_required"
_GATE_DECIDED = "governance.gate_decided"

#: Task id shape, identical to the dispatcher contract (``task_`` prefix,
#: 4-64 chars of ``[A-Za-z0-9_-]`` with a leading alphanumeric).
_TASK_ID_RE = re.compile(r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


def _is_valid_task_id(value: object) -> bool:
    """Whether ``value`` is a well-formed task id (raw input never echoed)."""
    if not isinstance(value, str):
        return False
    return _TASK_ID_RE.fullmatch(value) is not None


#: Closed whitelist for event types rendered on the page.
_EVENT_TYPE_LABELS: dict[str, str] = {
    _GATE_CONFIRMATION_REQUIRED: "确认待处理",
    _GATE_APPROVAL_REQUIRED: "审批待处理",
    _GATE_DECIDED: "门禁已决定",
}
_EVENT_TYPE_UNKNOWN = "未知事件"

#: Closed whitelist for delivery channel names.
_CHANNEL_LABELS: dict[str, str] = {"weixin": "微信"}
_CHANNEL_UNKNOWN = "未知渠道"

#: Closed whitelist for delivery statuses.
_DELIVERY_STATUS_LABELS: dict[str, str] = {
    "pending": "待投递",
    "sent": "已发送",
    "failed": "投递失败",
}
_DELIVERY_STATUS_UNKNOWN = "未知状态"
_DELIVERY_BADGE_CLASSES: dict[str, str] = {
    "pending": "inactive",
    "sent": "active",
    "failed": "left",
}

#: Chinese labels for the frozen 18-state task vocabulary.
_TASK_STATE_LABELS: dict[str, str] = {
    "draft": "草稿",
    "evaluated": "已评估",
    "awaiting_clarification": "待澄清",
    "awaiting_confirmation": "待确认",
    "awaiting_approval": "待审批",
    "queued": "排队中",
    "dispatched": "已派发",
    "running": "执行中",
    "verifying": "校验中",
    "succeeded": "已成功",
    "denied": "已拒绝",
    "cancel_requested": "已请求取消",
    "cancelled": "已取消",
    "failed": "已失败",
    "timed_out": "已超时",
    "needs_human": "待人工处理",
    "partial_success": "部分成功",
    "unknown": "未知",
}
_TASK_STATE_UNKNOWN = "未知状态"
_TASK_ACTIVE_STATES: frozenset[str] = frozenset(
    {
        "queued",
        "dispatched",
        "running",
        "verifying",
        "awaiting_confirmation",
        "awaiting_approval",
    }
)
_TASK_FAILED_STATES: frozenset[str] = frozenset(
    {"failed", "denied", "cancelled", "timed_out"}
)

#: Closed whitelist for stable delivery-failure codes (never echo last_error).
_FAILURE_CATEGORY_LABELS: dict[str, str] = {
    "notification_recipient_unresolved": "收件人未解析",
    "wechat_binding_unavailable": "微信绑定不可用",
    "notification_content_invalid": "通知内容未通过校验",
    "notification_channel_unknown": "渠道未注册",
    "notification_delivery_error": "投递处理异常",
    "notification_delivery_failed": "投递失败",
    "wechat_no_context": "微信会话不可用",
    "wechat_not_logged_in": "微信未登录",
    "wechat_not_ready": "微信未就绪",
    "wechat_session_expired": "微信会话已过期",
    "wechat_send_failed": "微信发送失败",
    "wechat_bridge_unavailable": "微信桥接不可用",
}
_FAILURE_CATEGORY_OTHER = "其他失败"


def _render(
    template_name: str, *, status_code: int = 200, **context: object
) -> HTMLResponse:
    html = _env.get_template(template_name).render(**context)
    return HTMLResponse(
        content=html, status_code=status_code, headers=_SECURITY_HEADERS
    )


def _widest_scope(
    session: Session, principal: Principal, resource: str, action: str
) -> str | None:
    for scope in _READ_SCOPES_WIDEST_FIRST:
        if has_permission(session, principal, resource, action, scope):
            return scope
    return None


def _employee_label(employee: Employee | None) -> str:
    if employee is None:
        return "（已删除）"
    return f"#{employee.id} {employee.employee_no}"


def _mask_employee_no(employee_no: str | None) -> str:
    cleaned = (employee_no or "").strip()
    if not cleaned:
        return "***"
    return f"{cleaned[0]}***"


def _masked_recipient_label(employee: Employee | None) -> str:
    if employee is None:
        return "（已删除）"
    return f"#{employee.id} {_mask_employee_no(employee.employee_no)}"


def _format_time(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _page_context(
    session: Session,
    principal: Principal,
    *,
    title: str,
    active_nav: str = "notifications",
) -> dict[str, object]:
    employee = session.get(Employee, principal.employee_id)
    return {
        "title": title,
        "active_nav": active_nav,
        "principal": principal,
        "employee_label": _employee_label(employee),
        "nav_identity": has_permission(
            session, principal, "identity", "manage", "company"
        ),
        "nav_bindings": has_permission(
            session, principal, "channel_binding", "manage", "company"
        ),
        "nav_audit": _widest_scope(session, principal, "audit", "read") is not None,
        "nav_claims": _widest_scope(session, principal, "expense_claim", "read")
        is not None,
    }


def _forbid(
    session: Session,
    principal: Principal,
    *,
    resource_type: str,
    attempted_action: str,
    request_id: str | None,
    resource_id: str | None = None,
    message: str = "无权访问该页面",
) -> NoReturn:
    try:
        record_event(
            session,
            actor_id=principal.employee_id,
            action="admin.deny",
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            details={
                "attempted_action": attempted_action,
                "reason": "missing_permission",
            },
        )
        session.commit()
    except Exception:  # noqa: BLE001 - default deny wins
        session.rollback()
    raise AdminForbidden(message)


def _require_identity_manage(
    session: Session,
    principal: Principal,
    *,
    resource_type: str,
    attempted_action: str,
    request_id: str | None,
    resource_id: str | None = None,
) -> None:
    if not has_permission(session, principal, "identity", "manage", "company"):
        _forbid(
            session,
            principal,
            resource_type=resource_type,
            resource_id=resource_id,
            attempted_action=attempted_action,
            request_id=request_id,
        )


def _parse_positive_int(raw: str | None) -> int | None:
    cleaned = (raw or "").strip()
    if (
        not cleaned
        or len(cleaned) > 10
        or not cleaned.isascii()
        or not cleaned.isdigit()
    ):
        return None
    value = int(cleaned)
    if value < 1 or value > (1 << 31) - 1:
        return None
    return value


def _parse_cursor_id(raw: str | None) -> int | None:
    # Keyset cursor: only safe positive bigint values are accepted; anything
    # malformed or beyond 2^63-1 is ignored so the request falls back to the
    # first page instead of failing with a server error.
    cleaned = (raw or "").strip()
    if (
        not cleaned
        or len(cleaned) > 19
        or not cleaned.isascii()
        or not cleaned.isdigit()
    ):
        return None
    value = int(cleaned)
    if value <= 0 or value > _MAX_BIGINT:
        return None
    return value


def _clamp_page_size(raw: int) -> int:
    return max(1, min(_MAX_PAGE_SIZE, raw))


def _build_notifications_url(
    *,
    event_type: str = "",
    channel: str = "",
    delivery_status: str = "",
    recipient_id: str = "",
    task_id: str = "",
    page_size: int = _DEFAULT_PAGE_SIZE,
    max_id: int = 0,
    before_id: int = 0,
    after_id: int = 0,
) -> str:
    params: dict[str, str | int] = {}
    if event_type:
        params["event_type"] = event_type
    if channel:
        params["channel"] = channel
    if delivery_status:
        params["delivery_status"] = delivery_status
    if recipient_id:
        params["recipient_id"] = recipient_id
    if task_id:
        params["task_id"] = task_id
    if page_size != _DEFAULT_PAGE_SIZE:
        params["page_size"] = page_size
    if max_id > 0:
        params["max_id"] = max_id
    if before_id > 0:
        params["before_id"] = before_id
    if after_id > 0:
        params["after_id"] = after_id
    if not params:
        return "/admin/notifications"
    return f"/admin/notifications?{urlencode(params)}"


def _failure_category(last_error: str | None, delivery_status: str) -> str:
    if not isinstance(delivery_status, str):
        delivery_status = ""
    if delivery_status == "sent":
        return "—"
    if isinstance(last_error, str) and last_error in _FAILURE_CATEGORY_LABELS:
        return _FAILURE_CATEGORY_LABELS[last_error]
    if last_error or delivery_status == "failed":
        return _FAILURE_CATEGORY_OTHER
    return "—"


def _whitelist_label(mapping: dict[str, str], value: object, unknown: str) -> str:
    if isinstance(value, str):
        return mapping.get(value, unknown)
    return unknown


def _task_state_badge_class(state: str) -> str:
    if not isinstance(state, str):
        return "neutral"
    if state == "succeeded":
        return "active"
    if state in _TASK_ACTIVE_STATES:
        return "inactive"
    if state in _TASK_FAILED_STATES:
        return "left"
    return "neutral"


@router.get("/notifications", response_class=HTMLResponse)
def notifications_list(
    event_type: str | None = None,
    channel: str | None = None,
    delivery_status: str | None = None,
    recipient_id: str | None = None,
    task_id: str | None = None,
    max_id: str | None = None,
    before_id: str | None = None,
    after_id: str | None = None,
    page_size: int = _DEFAULT_PAGE_SIZE,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="notification",
        attempted_action="list",
        request_id=request_id,
    )

    clean_event = event_type if event_type in _EVENT_TYPE_LABELS else ""
    clean_channel = channel if channel in _CHANNEL_LABELS else ""
    clean_status = (
        delivery_status if delivery_status in _DELIVERY_STATUS_LABELS else ""
    )
    parsed_recipient = _parse_positive_int(recipient_id)
    clean_recipient = str(parsed_recipient) if parsed_recipient is not None else ""
    clean_task = (task_id or "").strip()
    if clean_task and not _is_valid_task_id(clean_task):
        clean_task = ""

    eff_page_size = _clamp_page_size(page_size)
    cursor_max = _parse_cursor_id(max_id)
    cursor_before = _parse_cursor_id(before_id)
    cursor_after = _parse_cursor_id(after_id)

    conditions: list[Any] = [Employee.company_id == principal.company_id]
    if cursor_max is not None:
        # First-screen upper bound: notifications inserted later have larger
        # ids and stay outside the paging window, so pages never repeat.
        conditions.append(Notification.id <= cursor_max)
    if clean_event:
        conditions.append(Notification.event_type == clean_event)
    if clean_channel:
        conditions.append(Notification.channel_type == clean_channel)
    if clean_status:
        conditions.append(Notification.delivery_status == clean_status)
    if parsed_recipient is not None:
        conditions.append(Notification.recipient_id == parsed_recipient)
    if clean_task:
        visible_filter_task = session.scalar(
            select(Task.id)
            .where(
                Task.task_id == clean_task,
                Task.company_id == principal.company_id,
            )
            .limit(1)
        )
        if visible_filter_task is None:
            conditions.append(Notification.id.is_(None))
        else:
            conditions.append(Notification.payload["task_id"].astext == clean_task)

    total_count = int(
        session.scalar(
            select(func.count())
            .select_from(Notification)
            .join(Employee, Employee.id == Notification.recipient_id)
            .where(*conditions)
        )
        or 0
    )
    if cursor_before is not None:
        notifications = list(
            session.scalars(
                select(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions, Notification.id < cursor_before)
                .order_by(Notification.id.desc())
                .limit(eff_page_size)
            ).all()
        )
        rows_above_cursor = int(
            session.scalar(
                select(func.count())
                .select_from(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions, Notification.id >= cursor_before)
            )
            or 0
        )
    elif cursor_after is not None:
        forward_rows = list(
            session.scalars(
                select(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions, Notification.id > cursor_after)
                .order_by(Notification.id.asc())
                .limit(eff_page_size)
            ).all()
        )
        notifications = list(reversed(forward_rows))
        rows_above_cursor = int(
            session.scalar(
                select(func.count())
                .select_from(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions, Notification.id > cursor_after)
            )
            or 0
        )
    else:
        notifications = list(
            session.scalars(
                select(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions)
                .order_by(Notification.id.desc())
                .limit(eff_page_size)
            ).all()
        )
        rows_above_cursor = 0
    if cursor_before is not None:
        first_position = rows_above_cursor + 1
    elif cursor_after is not None:
        first_position = max(1, rows_above_cursor - eff_page_size + 1)
    else:
        first_position = 1
    total_pages = max(1, (total_count + eff_page_size - 1) // eff_page_size)
    page_number = min(
        total_pages,
        max(1, (first_position + eff_page_size - 1) // eff_page_size),
    )

    recipient_ids = {row.recipient_id for row in notifications}
    employees_by_id: dict[int, Employee] = {}
    if recipient_ids:
        for employee in session.scalars(
            select(Employee).where(
                Employee.id.in_(recipient_ids),
                Employee.company_id == principal.company_id,
            )
        ).all():
            employees_by_id[employee.id] = employee

    payload_task_ids: set[str] = set()
    for notification in notifications:
        payload = notification.payload
        if not isinstance(payload, dict):
            continue
        raw_task_id = payload.get("task_id")
        if isinstance(raw_task_id, str) and _is_valid_task_id(raw_task_id):
            payload_task_ids.add(raw_task_id)

    tasks_by_id: dict[str, Task] = {}
    if payload_task_ids and has_permission(
        session, principal, "identity", "manage", "company"
    ):
        for task in session.scalars(
            select(Task).where(
                Task.task_id.in_(payload_task_ids),
                Task.company_id == principal.company_id,
            )
        ).all():
            tasks_by_id[task.task_id] = task

    requests_by_task: dict[str, HubRequest] = {}
    if tasks_by_id:
        linked_rows = session.execute(
            select(PlanStepTask.task_id, HubRequest)
            .join(PlanStepTask, PlanStepTask.request_id == HubRequest.id)
            .where(
                PlanStepTask.task_id.in_(set(tasks_by_id)),
                PlanStepTask.company_id == principal.company_id,
                HubRequest.company_id == principal.company_id,
            )
            .order_by(PlanStepTask.id.desc())
        ).all()
        for linked_task_id, hub_request in linked_rows:
            requests_by_task.setdefault(linked_task_id, hub_request)

    rows: list[dict[str, object]] = []
    for notification in notifications:
        payload = (
            notification.payload
            if isinstance(notification.payload, dict)
            else {}
        )
        raw_task_id = payload.get("task_id")
        visible_task = (
            tasks_by_id.get(raw_task_id) if isinstance(raw_task_id, str) else None
        )
        hub_request = (
            requests_by_task.get(visible_task.task_id)
            if visible_task is not None
            else None
        )
        recipient = employees_by_id.get(notification.recipient_id)
        attempt_count = int(notification.attempt_count or 0)
        rows.append(
            {
                "id": notification.id,
                "event_label": _whitelist_label(
                    _EVENT_TYPE_LABELS,
                    notification.event_type,
                    _EVENT_TYPE_UNKNOWN,
                ),
                "recipient_label": _masked_recipient_label(recipient),
                "channel_label": _whitelist_label(
                    _CHANNEL_LABELS,
                    notification.channel_type,
                    _CHANNEL_UNKNOWN,
                ),
                "delivery_label": _whitelist_label(
                    _DELIVERY_STATUS_LABELS,
                    notification.delivery_status,
                    _DELIVERY_STATUS_UNKNOWN,
                ),
                "delivery_class": _whitelist_label(
                    _DELIVERY_BADGE_CLASSES,
                    notification.delivery_status,
                    "neutral",
                ),
                "business_label": (
                    _whitelist_label(
                        _TASK_STATE_LABELS,
                        visible_task.state,
                        _TASK_STATE_UNKNOWN,
                    )
                    if visible_task is not None
                    else ""
                ),
                "business_class": (
                    _task_state_badge_class(visible_task.state)
                    if visible_task is not None
                    else "neutral"
                ),
                "attempt_text": (
                    f"已尝试 {attempt_count} 次" if attempt_count else "尚未尝试"
                ),
                "last_attempt_at": (
                    _format_time(notification.updated_at) if attempt_count else "—"
                ),
                "failure_label": _failure_category(
                    notification.last_error, notification.delivery_status
                ),
                "task_id": (
                    visible_task.task_id if visible_task is not None else ""
                ),
                "task_url": (
                    f"/admin/tasks/{visible_task.task_id}"
                    if visible_task is not None
                    else ""
                ),
                "request_id": (
                    hub_request.request_id if hub_request is not None else ""
                ),
                "request_url": (
                    f"/admin/requests/{hub_request.request_id}"
                    if hub_request is not None
                    else ""
                ),
            }
        )

    shown_ids = [
        int(row.id) for row in notifications if isinstance(row.id, int)
    ]
    anchor_max_id = cursor_max
    if (
        anchor_max_id is None
        and cursor_before is None
        and cursor_after is None
        and shown_ids
    ):
        # Pin the paging window to the first screen's largest id.
        anchor_max_id = max(shown_ids)
    anchor_param = anchor_max_id or 0
    has_prev = first_position > 1
    has_next = False
    if shown_ids:
        rows_after_last = int(
            session.scalar(
                select(func.count())
                .select_from(Notification)
                .join(Employee, Employee.id == Notification.recipient_id)
                .where(*conditions, Notification.id < min(shown_ids))
            )
            or 0
        )
        has_next = rows_after_last > 0
    prev_url = ""
    prev_cursor = max(shown_ids) if shown_ids else (cursor_before or 0)
    if has_prev and prev_cursor:
        prev_url = _build_notifications_url(
            event_type=clean_event,
            channel=clean_channel,
            delivery_status=clean_status,
            recipient_id=clean_recipient,
            task_id=clean_task,
            page_size=eff_page_size,
            max_id=anchor_param,
            after_id=prev_cursor,
        )
    next_url = ""
    if has_next and shown_ids:
        next_url = _build_notifications_url(
            event_type=clean_event,
            channel=clean_channel,
            delivery_status=clean_status,
            recipient_id=clean_recipient,
            task_id=clean_task,
            page_size=eff_page_size,
            max_id=anchor_param,
            before_id=min(shown_ids),
        )
    first_url = _build_notifications_url(
        event_type=clean_event,
        channel=clean_channel,
        delivery_status=clean_status,
        recipient_id=clean_recipient,
        task_id=clean_task,
        page_size=eff_page_size,
    )

    recipient_options = [
        {"value": str(employee.id), "label": _masked_recipient_label(employee)}
        for employee in session.scalars(
            select(Employee)
            .where(Employee.company_id == principal.company_id)
            .order_by(Employee.id.asc())
        ).all()
    ]

    return _render(
        "notifications.html",
        **_page_context(
            session, principal, title="通知中心", active_nav="notifications"
        ),
        rows=rows,
        event_options=[
            {"value": key, "label": label}
            for key, label in _EVENT_TYPE_LABELS.items()
        ],
        channel_options=[
            {"value": key, "label": label}
            for key, label in _CHANNEL_LABELS.items()
        ],
        delivery_options=[
            {"value": key, "label": label}
            for key, label in _DELIVERY_STATUS_LABELS.items()
        ],
        recipient_options=recipient_options,
        event_filter=clean_event,
        channel_filter=clean_channel,
        delivery_filter=clean_status,
        recipient_filter=clean_recipient,
        task_filter=clean_task,
        has_filters=bool(
            clean_event
            or clean_channel
            or clean_status
            or clean_recipient
            or clean_task
        ),
        page=page_number,
        page_size=eff_page_size,
        page_count=len(rows),
        total_count=total_count,
        total_pages=total_pages,
        prev_url=prev_url,
        next_url=next_url,
        first_url=first_url,
    )
