"""管理后台只读「系统状态」页（Issue #216 · ADMIN_CONSOLE_DESIGN §4 P0）。

挂载到 app.api.admin.router（前缀 /admin）。唯一的 GET /admin/system-status 路由：

* 仅允许 identity/manage/company；无权限一律写 admin.deny 拒绝审计并渲染 403
  页面（fail closed，与兄弟模块同一模式）；
* 所有统计严格限定在 principal.company_id 本组织范围内；服务可见性直接复用
  app.api.admin_services._is_service_visible 的既有 fail-closed 规则（显式绑定，
  或未绑定且由本组织注册），并批量预取绑定关系，避免逐服务公司查询；
* 只使用可信信号：当前管理进程（本次请求）、服务目录记录（生命周期与健康
  状态及其检查时间）、本组织 Hub 令牌生命周期、本组织渠道绑定与投递记录；
* 不推断健康：无健康检查时间即未知，已禁用服务不展示健康，历史失败不视为
  当前异常（仅近 24 小时内的失败投递记为异常）；
* 脱敏：未知渠道类型不原样回显；失败码仅接受自身契约的静态白名单，其余一律
  显示通用码；不做网络探测，不读取凭据，不渲染环境配置原文（DSN、endpoint、
  令牌摘要、渠道外部标识一律不出现）；独立 Hub 与模型路由在管理进程内没有
  可靠信号时明确显示「未知」。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NoReturn

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.api.admin_auth import AdminForbidden, get_admin_principal
from app.api.admin_services import _is_service_visible
from app.api.deps import get_request_id
from app.audit.service import record_event
from app.db.models.organization import Employee
from app.db.session import get_session
from app.dispatch.catalog.models import DispatchService, DispatchServiceCompany
from app.identity.authorization import Principal, has_permission
from app.identity.models import EmployeeChannelBinding, HubToken
from app.workflow.models import Notification

__all__ = ["router"]

router = APIRouter(tags=["admin-status"])

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)

_READ_SCOPES_WIDEST_FIRST: tuple[str, ...] = ("company", "team", "authorized", "own")
_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
}

# --- 状态词表（ADMIN_CONSOLE_DESIGN §4 P0：区分未配置 / 已禁用 / 异常 / 未知）---

_STATUS_LABELS: dict[str, str] = {
    "responsive": "运行中",
    "not_configured": "未配置",
    "disabled": "已禁用",
    "error": "异常",
    "unknown": "未知",
}

_STATUS_BADGES: dict[str, str] = {
    "responsive": "active",
    "not_configured": "neutral",
    "disabled": "inactive",
    "error": "revoked",
    "unknown": "neutral",
}

_LIFECYCLE_LABELS: dict[str, str] = {
    "REGISTERED": "已注册",
    "VERIFIED": "已校验",
    "PUBLISHED": "已发布",
    "SUSPENDED": "已暂停（已禁用）",
    "REMOVED": "已退役（已禁用）",
}

_LIFECYCLE_BADGES: dict[str, str] = {
    "REGISTERED": "neutral",
    "VERIFIED": "inactive",
    "PUBLISHED": "active",
    "SUSPENDED": "inactive",
    "REMOVED": "revoked",
}

# 已禁用（暂停 / 退役）的服务不展示健康状态。
_DISABLED_LIFECYCLES: frozenset[str] = frozenset({"SUSPENDED", "REMOVED"})

# 目录健康状态是已记录的管理值：展示时注明「目录记录」与最近检查时间，
# 页面自身不做任何健康推断；无检查时间或未知取值一律显示未知。
_HEALTH_LABELS: dict[str, str] = {
    "healthy": "正常（目录记录）",
    "degraded": "降级（目录记录）",
    "unhealthy": "异常（目录记录）",
    "unknown": "未知",
}

_HEALTH_BADGES: dict[str, str] = {
    "healthy": "active",
    "degraded": "inactive",
    "unhealthy": "revoked",
    "unknown": "neutral",
}

# 渠道类型白名单：白名单之外的渠道类型合并展示为「未识别渠道」，不回显原值。
_CHANNEL_LABELS: dict[str, str] = {
    "weixin": "微信",
}
_UNKNOWN_CHANNEL_LABEL = "未识别渠道"

# 失败码静态白名单：仅展示本项目投递链路自身契约内的稳定码；渠道 SDK 返回的
# 任意错误码或数据库中的其他任意文本一律替换为通用码，绝不原样导出。
_DELIVERY_ERROR_CODES: frozenset[str] = frozenset(
    {
        "notification_content_invalid",
        "notification_recipient_unresolved",
        "notification_delivery_error",
        "notification_delivery_failed",
    }
)
_FALLBACK_DELIVERY_ERROR = "notification_delivery_failed"

# 历史失败不推断为当前异常：仅最近窗口内的失败投递才标记异常。
_FAILURE_RECENCY_WINDOW = timedelta(hours=24)


def _fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        # 存储层约定 naive 值即 UTC（与 _as_utc 一致），先补齐时区。
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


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
    return "#{} {}".format(employee.id, employee.employee_no)


def _page_context(
    session: Session,
    principal: Principal,
    *,
    title: str,
    active_nav: str = "system_status",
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
    resource_type: str = "admin_system_status",
    attempted_action: str = "view",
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


# --- 可信信号采集（仅限本组织；不做网络探测、不读凭据） -------------------------


def _visible_services(session: Session, company_id: int) -> list[DispatchService]:
    """复用 admin_services 的可见性规则，并批量预取绑定关系避免 N+1。"""
    services = session.scalars(
        select(DispatchService).order_by(DispatchService.id.asc())
    ).all()
    if not services:
        return []
    company_map: dict[int, set[int]] = {}
    for service_id, cid in session.execute(
        select(DispatchServiceCompany.service_id, DispatchServiceCompany.company_id)
    ).all():
        company_map.setdefault(int(service_id), set()).add(int(cid))
    visible: list[DispatchService] = []
    for svc in services:
        is_visible, _companies = _is_service_visible(
            session,
            svc,
            company_id,
            service_companies=company_map.get(svc.id, set()),
        )
        if is_visible:
            visible.append(svc)
    return visible


def _binding_counts_by_channel(
    session: Session, company_id: int
) -> dict[str, dict[str, int]]:
    """本组织成员的渠道绑定统计（按归属员工限定公司），含 verified_at 计数。"""
    rows = session.execute(
        select(
            EmployeeChannelBinding.channel_type,
            EmployeeChannelBinding.status,
            func.count(),
            func.sum(
                case(
                    (EmployeeChannelBinding.verified_at.is_not(None), 1),
                    else_=0,
                )
            ),
        )
        .join(Employee, Employee.id == EmployeeChannelBinding.employee_id)
        .where(Employee.company_id == company_id)
        .group_by(EmployeeChannelBinding.channel_type, EmployeeChannelBinding.status)
    ).all()
    counts: dict[str, dict[str, int]] = {}
    for channel_type, status, count, verified in rows:
        entry = counts.setdefault(
            channel_type, {"active": 0, "revoked": 0, "verified": 0}
        )
        entry[status] = int(count)
        entry["verified"] = int(entry["verified"]) + int(verified or 0)
    return counts


def _delivery_stats_by_channel(
    session: Session, company_id: int
) -> dict[str, dict[str, object]]:
    rows = session.execute(
        select(
            Notification.channel_type,
            Notification.delivery_status,
            func.count(),
            func.max(Notification.updated_at),
        )
        .join(Employee, Employee.id == Notification.recipient_id)
        .where(Employee.company_id == company_id)
        .group_by(Notification.channel_type, Notification.delivery_status)
    ).all()
    stats: dict[str, dict[str, object]] = {}
    for channel_type, delivery_status, count, last_at in rows:
        entry = stats.setdefault(
            channel_type,
            {
                "sent": 0,
                "pending": 0,
                "failed": 0,
                "total": 0,
                "last_sent_at": None,
                "last_failed_at": None,
            },
        )
        entry[delivery_status] = int(count)
        entry["total"] = int(entry["total"]) + int(count)
        if delivery_status == "sent" and last_at is not None:
            entry["last_sent_at"] = last_at
        if delivery_status == "failed" and last_at is not None:
            entry["last_failed_at"] = last_at
    return stats


def _last_delivery_error(
    session: Session, company_id: int, channel_types: tuple[str, ...]
) -> str:
    """最近一次失败投递的错误码，经静态白名单过滤，任意值一律回退通用码。"""
    code = session.scalar(
        select(Notification.last_error)
        .join(Employee, Employee.id == Notification.recipient_id)
        .where(
            Employee.company_id == company_id,
            Notification.channel_type.in_(channel_types),
            Notification.delivery_status == "failed",
        )
        .order_by(Notification.updated_at.desc(), Notification.id.desc())
        .limit(1)
    )
    normalized = str(code or "").strip()
    if normalized in _DELIVERY_ERROR_CODES:
        return normalized
    return _FALLBACK_DELIVERY_ERROR


def _recent_failure(deliveries: dict[str, object], now: datetime) -> bool:
    last_failed = deliveries.get("last_failed_at")
    if not isinstance(last_failed, datetime):
        return False
    return (now - _as_utc(last_failed)) <= _FAILURE_RECENCY_WINDOW


def _channel_status_key(
    bindings: dict[str, int], deliveries: dict[str, object], now: datetime
) -> str:
    """配置状态优先（绑定记录）；仅近期失败投递记为异常；其余一律未知。"""
    active = bindings.get("active", 0)
    revoked = bindings.get("revoked", 0)
    if active == 0 and revoked > 0:
        return "disabled"
    if active == 0:
        return "not_configured"
    if int(deliveries.get("failed", 0)) > 0 and _recent_failure(deliveries, now):
        return "error"
    return "unknown"


def _channel_source_text(
    status_key: str, *, has_history_failure: bool = False
) -> str:
    if status_key == "disabled":
        return "渠道绑定记录"
    if status_key == "not_configured":
        return "无本组织渠道绑定与投递记录"
    if status_key == "error":
        return "本组织投递记录（近 24 小时内存在失败投递）"
    if has_history_failure:
        return "渠道绑定与本组织投递记录（仅历史失败，不推断当前异常）"
    return "渠道绑定与本组织投递记录"


_EMPTY_DELIVERY_STATS: dict[str, object] = {
    "sent": 0,
    "pending": 0,
    "failed": 0,
    "total": 0,
    "last_sent_at": None,
    "last_failed_at": None,
}


def _make_channel_row(
    session: Session,
    company_id: int,
    *,
    label: str,
    channel_types: tuple[str, ...],
    bindings: dict[str, int],
    deliveries: dict[str, object],
    now: datetime,
) -> dict[str, object]:
    status_key = _channel_status_key(bindings, deliveries, now)
    failed = int(deliveries.get("failed", 0))
    historical_failure = failed > 0 and status_key != "error"
    return {
        "channel_label": label,
        "status_key": status_key,
        "status_label": _STATUS_LABELS[status_key],
        "status_badge": _STATUS_BADGES[status_key],
        "source": _channel_source_text(
            status_key, has_history_failure=historical_failure
        ),
        "active_bindings": bindings.get("active", 0),
        "revoked_bindings": bindings.get("revoked", 0),
        "verified_bindings": bindings.get("verified", 0),
        "sent": deliveries.get("sent", 0),
        "pending": deliveries.get("pending", 0),
        "failed": failed,
        "last_sent_at": _fmt_dt(deliveries.get("last_sent_at")),
        "last_failed_at": _fmt_dt(deliveries.get("last_failed_at")),
        "historical_failure": historical_failure,
        "last_error_code": (
            _last_delivery_error(session, company_id, channel_types)
            if failed > 0
            else None
        ),
    }


def _merge_channel_inputs(
    entries: list[tuple[dict[str, int], dict[str, object]]],
) -> tuple[dict[str, int], dict[str, object]]:
    bindings = {"active": 0, "revoked": 0, "verified": 0}
    deliveries = dict(_EMPTY_DELIVERY_STATS)
    for b, d in entries:
        for key in bindings:
            bindings[key] += int(b.get(key, 0))
        for key in ("sent", "pending", "failed", "total"):
            deliveries[key] = int(deliveries[key]) + int(d.get(key, 0))
        for key in ("last_sent_at", "last_failed_at"):
            mine = deliveries.get(key)
            theirs = d.get(key)
            if isinstance(theirs, datetime) and (
                not isinstance(mine, datetime) or theirs > mine
            ):
                deliveries[key] = theirs
    return bindings, deliveries


def _channel_rows(
    session: Session, company_id: int, now: datetime
) -> list[dict[str, object]]:
    bindings = _binding_counts_by_channel(session, company_id)
    deliveries = _delivery_stats_by_channel(session, company_id)
    all_types = sorted(set(bindings) | set(deliveries))
    rows: list[dict[str, object]] = []
    unknown_entries: list[tuple[dict[str, int], dict[str, object]]] = []
    for channel_type in all_types:
        b = bindings.get(channel_type, {"active": 0, "revoked": 0, "verified": 0})
        d = deliveries.get(channel_type, dict(_EMPTY_DELIVERY_STATS))
        if channel_type in _CHANNEL_LABELS:
            rows.append(
                _make_channel_row(
                    session,
                    company_id,
                    label=_CHANNEL_LABELS[channel_type],
                    channel_types=(channel_type,),
                    bindings=b,
                    deliveries=d,
                    now=now,
                )
            )
        else:
            unknown_entries.append((b, d))
    if unknown_entries:
        merged_b, merged_d = _merge_channel_inputs(unknown_entries)
        unknown_types = tuple(
            ct for ct in all_types if ct not in _CHANNEL_LABELS
        )
        rows.append(
            _make_channel_row(
                session,
                company_id,
                label=_UNKNOWN_CHANNEL_LABEL,
                channel_types=unknown_types,
                bindings=merged_b,
                deliveries=merged_d,
                now=now,
            )
        )
    return rows


def _hub_stats(session: Session, company_id: int, now: datetime) -> dict[str, object]:
    return {
        "active_tokens": int(
            session.scalar(
                select(func.count())
                .select_from(HubToken)
                .where(
                    HubToken.company_id == company_id,
                    HubToken.revoked_at.is_(None),
                    HubToken.expires_at > now,
                )
            )
            or 0
        ),
        "total_tokens": int(
            session.scalar(
                select(func.count())
                .select_from(HubToken)
                .where(HubToken.company_id == company_id)
            )
            or 0
        ),
        "last_issued_at": session.scalar(
            select(func.max(HubToken.issued_at)).where(
                HubToken.company_id == company_id
            )
        ),
        "last_revoked_at": session.scalar(
            select(func.max(HubToken.revoked_at)).where(
                HubToken.company_id == company_id
            )
        ),
    }


def _service_rows(session: Session, company_id: int) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for svc in _visible_services(session, company_id):
        lifecycle = (
            svc.lifecycle_status
            if svc.lifecycle_status in _LIFECYCLE_LABELS
            else ""
        )
        if lifecycle in _DISABLED_LIFECYCLES:
            # 已禁用服务不展示健康，避免把禁用状态误读为健康信号。
            health_label = "—"
            health_badge = "neutral"
            health_checked_at = "—"
        else:
            # 无检查时间即无可靠信号，一律未知；有检查时间才展示目录记录值。
            if svc.health_checked_at is None:
                health = "unknown"
            elif svc.health_status in _HEALTH_LABELS:
                health = svc.health_status
            else:
                health = "unknown"
            health_label = _HEALTH_LABELS[health]
            health_badge = _HEALTH_BADGES[health]
            health_checked_at = _fmt_dt(svc.health_checked_at)
        rows.append(
            {
                "service_id": svc.id,
                "service_key": svc.service_key,
                "name": svc.name or "—",
                "lifecycle_label": _LIFECYCLE_LABELS.get(
                    lifecycle, lifecycle or "未知"
                ),
                "lifecycle_badge": _LIFECYCLE_BADGES.get(lifecycle, "neutral"),
                "health_label": health_label,
                "health_badge": health_badge,
                "health_checked_at": health_checked_at,
                "updated_at": _fmt_dt(svc.updated_at),
            }
        )
    return rows


def _aggregate_channel_status(channel_rows: list[dict[str, object]]) -> str:
    if not channel_rows:
        return "not_configured"
    status_keys = {str(row["status_key"]) for row in channel_rows}
    if "error" in status_keys:
        return "error"
    if status_keys <= {"disabled"}:
        return "disabled"
    if status_keys == {"not_configured"}:
        return "not_configured"
    return "unknown"


def _component_cards(
    *,
    now: datetime,
    channel_rows: list[dict[str, object]],
    hub: dict[str, object],
) -> list[dict[str, str]]:
    """四列总览：管理入口 / 独立 Hub / 可选渠道 / 模型路由（P0 设计列）。"""
    now_text = _fmt_dt(now)
    channel_key = _aggregate_channel_status(channel_rows)
    has_history_failure = any(
        bool(row.get("historical_failure")) for row in channel_rows
    )
    return [
        {
            "key": "admin_entry",
            "name": "管理入口",
            "status_label": _STATUS_LABELS["responsive"],
            "badge": _STATUS_BADGES["responsive"],
            "source": "当前管理进程（本次请求已通过会话与权限校验）",
            "note": "该状态仅反映本次请求，不代表长期健康。",
            "checked_at": now_text,
        },
        {
            "key": "hub",
            "name": "独立 Hub",
            "status_label": _STATUS_LABELS["unknown"],
            "badge": _STATUS_BADGES["unknown"],
            "source": "管理进程内无独立 Hub 进程信号（不做网络探测）",
            "note": (
                "独立 Hub 是独立入口进程；下方令牌记录仅是生命周期参考，"
                "当前共 {} 条（不代表进程健康）。".format(hub["total_tokens"])
            ),
            "checked_at": now_text,
        },
        {
            "key": "channels",
            "name": "可选渠道",
            "status_label": _STATUS_LABELS[channel_key],
            "badge": _STATUS_BADGES[channel_key],
            "source": _channel_source_text(
                channel_key, has_history_failure=has_history_failure
            ),
            "note": "投递记录只反映历史结果，不代表渠道当前健康。",
            "checked_at": now_text,
        },
        {
            "key": "model_routing",
            "name": "模型路由",
            "status_label": _STATUS_LABELS["unknown"],
            "badge": _STATUS_BADGES["unknown"],
            "source": "管理进程内无模型路由信号（不做探测）",
            "note": "模型路由由独立入口装配；结构化提交不依赖该状态。",
            "checked_at": now_text,
        },
    ]


@router.get("/system-status", response_class=HTMLResponse)
def system_status(
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """只读系统状态页：本组织范围、可信信号、未知不推断健康。"""
    _require_identity_manage(
        session,
        principal,
        resource_type="admin_system_status",
        attempted_action="view",
        request_id=request_id,
    )
    now = datetime.now(UTC)
    company_id = int(principal.company_id)
    channels = _channel_rows(session, company_id, now)
    hub = _hub_stats(session, company_id, now)
    services = _service_rows(session, company_id)
    cards = _component_cards(now=now, channel_rows=channels, hub=hub)
    return _render(
        "system_status.html",
        **_page_context(session, principal, title="系统状态", active_nav="system_status"),
        component_cards=cards,
        channel_rows=channels,
        hub_stats=hub,
        hub_last_issued_at=_fmt_dt(hub["last_issued_at"]),
        hub_last_revoked_at=_fmt_dt(hub["last_revoked_at"]),
        service_rows=services,
        generated_at=_fmt_dt(now),
    )
