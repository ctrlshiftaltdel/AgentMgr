"""审计日志检索辅助（Issue #216：时间窗 / 操作主体 / 动作 / 资源标识筛选与稳定翻页）。

职责边界（避免循环导入）：

* 路由注册、``audit/read`` 最宽 scope 门禁、拒绝审计（``admin.deny``）与页面
  组装仍留在 ``app.api.admin.audit_list``；本模块**不导入** ``app.api.admin``，
  只依赖模型层，供路由层以纯函数方式组合调用。
* 翻页采用**键集游标**（``before_id``，按 ``id`` 降序取「小于游标」的前 N 条）：
  审计账本是追加式的，偏移翻页在新事件插入头部时会重复或漏行；键集游标在
  翻页期间无论新增多少事件都保持「无重复、无遗漏」。

脱敏红线：``AuditEvent.details`` 是结构化 JSON，但各域写入的键集差异很大，
个别键（如租约的 ``fencing_token``）属于运营敏感值。页面**绝不渲染 JSON 原文**，
只展示白名单键的标量值；其余键一律折叠为「已省略 N 项」。JSONB 顶层的标量 /
列表等异常形态也按同一规则整体省略，绝不抛错、绝不输出原文。

关联链接红线：``request_id`` 字段常存 HTTP trace id，并非总是 Hub 请求。
请求/任务链接**必须先验证真实记录**——``HubRequest`` / ``Task`` 行存在**且**
属于查看者公司（与 ``/admin/requests/{req_id}``、``/admin/tasks/{task_id}``
详情页「identity/manage/company + 本公司记录」门禁完全一致）；验证不到时只
显示纯文本标识，绝不凭权限把任意字符串渲染成可点击链接。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import quote, urlencode

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.plans.models import HubRequest
from app.tasks.models import Task

__all__ = [
    "AuditSearchFilters",
    "AuditSearchResult",
    "build_page_url",
    "build_rows",
    "parse_audit_filters",
    "parse_pagination",
    "search_events",
    "summarize_details",
]

_MAX_BIGINT = (1 << 63) - 1
_DEFAULT_PAGE_SIZE = 50
_MAX_PAGE_SIZE = 200
_MAX_FILTER_CHARS = 200

#: 详情摘要白名单：仅展示这些键的标量值（标识与状态类），其余一律省略。
_DETAILS_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "attempted_action",
        "channel_type",
        "employee_no",
        "external_user_id_hash",
        "from_state",
        "from_status",
        "marker",
        "operation",
        "reason",
        "reason_code",
        "role_name",
        "state",
        "status",
        "to_state",
        "to_status",
        "verified_at",
        "verification_status",
    }
)
_DETAILS_MAX_ITEMS = 6
_DETAILS_MAX_VALUE_CHARS = 80


def _clean(raw: str | None) -> str:
    return (raw or "").strip()


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@dataclass
class AuditSearchFilters:
    """解析后的筛选条件；``errors`` 汇总非法输入的中文提示（逐条忽略）。

    ``echo`` 是已清洗条件的字符串回显，用于表单回填与翻页链接；非法输入
    不回填，其错误信息单独提示，避免把非法值固化为可复制的查询状态。
    """

    event_id: int | None = None
    actor_ids: set[int] | None = None
    action_like: str = ""
    resource_type: str = ""
    resource_id: str = ""
    created_from: datetime | None = None
    created_to: datetime | None = None
    errors: list[str] = field(default_factory=list)
    echo: dict[str, str] = field(default_factory=dict)


def _parse_positive_int_filter(
    raw: str | None, *, label: str, errors: list[str]
) -> int | None:
    cleaned = _clean(raw)
    if not cleaned:
        return None
    if not cleaned.isascii() or not cleaned.isdigit():
        errors.append(f"「{label}」必须是正整数，已忽略该条件。")
        return None
    value = int(cleaned)
    if value < 1 or value > _MAX_BIGINT:
        errors.append(f"「{label}」必须是正整数，已忽略该条件。")
        return None
    return value


def _parse_datetime_filter(
    raw: str | None,
    *,
    label: str,
    end_of_day: bool,
    errors: list[str],
) -> datetime | None:
    """解析时间筛选；无时区输入按 UTC 解释，日期形式的「时间至」含当日全天。"""
    cleaned = _clean(raw)
    if not cleaned:
        return None
    iso_text = cleaned.replace(" ", "T", 1) if " " in cleaned else cleaned
    try:
        value = datetime.fromisoformat(iso_text)
    except ValueError:
        errors.append(
            f"「{label}」格式不正确，请使用 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS，"
            "已忽略该条件。"
        )
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    if end_of_day and len(cleaned) == 10:
        value = value.replace(hour=23, minute=59, second=59, microsecond=999_999)
    return value


def _parse_actor_filter(
    session: Session, raw: str | None, *, errors: list[str]
) -> set[int] | None:
    """解析操作主体：纯数字按员工编号，否则按工号精确匹配。

    返回 ``None`` 表示未启用该筛选；返回空集合表示「找不到匹配主体」，结果为空。
    工号匹配不限定公司（跨公司同号可能存在），命中集合随后仍会被可见范围
    过滤收窄，因此不会泄露其他公司的任何事件或字段。
    """
    cleaned = _clean(raw)
    if not cleaned:
        return None
    if cleaned.isascii() and cleaned.isdigit():
        value = _parse_positive_int_filter(cleaned, label="操作主体", errors=errors)
        return None if value is None else {value}
    if len(cleaned) > _MAX_FILTER_CHARS:
        errors.append("「操作主体」过长，已忽略该条件。")
        return None
    matched = set(
        session.scalars(
            select(Employee.id).where(Employee.employee_no == cleaned)
        ).all()
    )
    if not matched:
        errors.append("未找到匹配的操作主体，请改用工号或员工编号。")
        return set()
    return matched


def parse_audit_filters(
    session: Session,
    *,
    event_id: str | None = None,
    actor: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    created_from: str | None = None,
    created_to: str | None = None,
) -> AuditSearchFilters:
    """把 GET 查询参数解析为筛选条件；非法输入逐条提示并忽略。"""
    filters = AuditSearchFilters()

    filters.event_id = _parse_positive_int_filter(
        event_id, label="事件编号", errors=filters.errors
    )
    if filters.event_id is not None:
        filters.echo["event_id"] = str(filters.event_id)

    filters.actor_ids = _parse_actor_filter(session, actor, errors=filters.errors)
    if filters.actor_ids is not None:
        filters.echo["actor"] = _clean(actor)

    action_cleaned = _clean(action)
    if len(action_cleaned) > _MAX_FILTER_CHARS:
        filters.errors.append("「动作」过长，已忽略该条件。")
    elif action_cleaned:
        filters.action_like = action_cleaned
        filters.echo["action"] = action_cleaned

    resource_type_cleaned = _clean(resource_type)
    if len(resource_type_cleaned) > _MAX_FILTER_CHARS:
        filters.errors.append("「资源类型」过长，已忽略该条件。")
    elif resource_type_cleaned:
        filters.resource_type = resource_type_cleaned
        filters.echo["resource_type"] = resource_type_cleaned

    resource_id_cleaned = _clean(resource_id)
    if len(resource_id_cleaned) > _MAX_FILTER_CHARS:
        filters.errors.append("「资源标识」过长，已忽略该条件。")
    elif resource_id_cleaned:
        filters.resource_id = resource_id_cleaned
        filters.echo["resource_id"] = resource_id_cleaned

    from_value = _parse_datetime_filter(
        created_from, label="时间自", end_of_day=False, errors=filters.errors
    )
    if from_value is not None:
        filters.created_from = from_value
        filters.echo["created_from"] = from_value.astimezone(UTC).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    to_value = _parse_datetime_filter(
        created_to, label="时间至", end_of_day=True, errors=filters.errors
    )
    if to_value is not None:
        filters.created_to = to_value
        filters.echo["created_to"] = to_value.astimezone(UTC).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    return filters


def parse_pagination(
    *,
    before_id: str | None = None,
    page_size: str | None = None,
) -> tuple[int, int | None, list[str]]:
    """解析游标与每页条数；返回 ``(page_size, before_id, errors)``。"""
    errors: list[str] = []
    size = _DEFAULT_PAGE_SIZE
    cleaned_size = _clean(page_size)
    if cleaned_size:
        if not cleaned_size.isascii() or not cleaned_size.isdigit():
            errors.append("「每页条数」必须是正整数，已按默认值处理。")
        else:
            size = max(1, min(_MAX_PAGE_SIZE, int(cleaned_size)))
    cursor = _parse_positive_int_filter(before_id, label="翻页游标", errors=errors)
    return size, cursor, errors


@dataclass
class AuditSearchResult:
    """一次筛选查询的结果页（键集游标，``id`` 降序）。"""

    events: list[AuditEvent]
    total_count: int
    page_size: int
    before_id: int | None
    has_more: bool


def search_events(
    session: Session,
    *,
    visible_ids: set[int],
    filters: AuditSearchFilters,
    page_size: int = _DEFAULT_PAGE_SIZE,
    before_id: int | None = None,
) -> AuditSearchResult:
    """在给定可见员工集合内执行筛选查询。

    可见范围条件（``actor_id.in_(visible_ids)``）恒定叠加在任何筛选之上，
    因此筛选与翻页都不会放宽 ``audit/read`` 的可见范围。
    """
    stmt = select(AuditEvent).where(AuditEvent.actor_id.in_(visible_ids))
    if filters.event_id is not None:
        stmt = stmt.where(AuditEvent.id == filters.event_id)
    if filters.actor_ids is not None:
        stmt = stmt.where(AuditEvent.actor_id.in_(filters.actor_ids))
    if filters.action_like:
        stmt = stmt.where(
            AuditEvent.action.ilike(
                f"%{_escape_like(filters.action_like)}%", escape="\\"
            )
        )
    if filters.resource_type:
        stmt = stmt.where(AuditEvent.resource_type == filters.resource_type)
    if filters.resource_id:
        stmt = stmt.where(AuditEvent.resource_id == filters.resource_id)
    if filters.created_from is not None:
        stmt = stmt.where(AuditEvent.created_at >= filters.created_from)
    if filters.created_to is not None:
        stmt = stmt.where(AuditEvent.created_at <= filters.created_to)
    total_count = int(
        session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    )
    page_stmt = stmt
    if before_id is not None:
        page_stmt = page_stmt.where(AuditEvent.id < before_id)
    fetched = list(
        session.scalars(
            page_stmt.order_by(AuditEvent.id.desc()).limit(page_size + 1)
        ).all()
    )
    has_more = len(fetched) > page_size
    return AuditSearchResult(
        events=fetched[:page_size],
        total_count=total_count,
        page_size=page_size,
        before_id=before_id,
        has_more=has_more,
    )


def summarize_details(details: object | None) -> list[tuple[str, str]]:
    """按白名单抽取标量摘要；绝不输出 JSON 原文。

    非 dict（JSONB 顶层标量 / 列表等异常形态）时安全返回空摘要，绝不抛错；
    省略计数见 ``_details_hidden_count``。
    """
    if not isinstance(details, Mapping):
        return []
    items: list[tuple[str, str]] = []
    for key in sorted(details, key=str):
        if key not in _DETAILS_ALLOWED_KEYS:
            continue
        value = details[key]
        if not isinstance(value, (bool, int, float, str)):
            continue
        rendered = str(value)
        if len(rendered) > _DETAILS_MAX_VALUE_CHARS:
            rendered = rendered[: _DETAILS_MAX_VALUE_CHARS - 1] + "…"
        items.append((key, rendered))
        if len(items) >= _DETAILS_MAX_ITEMS:
            break
    return items


def _details_hidden_count(details: object | None, shown: int) -> int:
    """计算「已省略 N 项」的计数；非 dict 的 JSON 值整体视为一项。"""
    if isinstance(details, Mapping):
        return max(0, len(details) - shown)
    if details is None:
        return 0
    return max(0, 1 - shown)


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S") + " UTC"


def build_rows(
    session: Session,
    events: list[AuditEvent],
    *,
    can_open_runtime: bool,
    company_id: int,
) -> list[dict[str, object]]:
    """把事件组装成模板行：操作主体标签、脱敏详情摘要与受权关联链接。

    * 操作主体 ID 已经过可见范围过滤，按编号回查员工标签不会泄露范围外信息；
      查不到（人员记录已删除）时显示「（记录已删除）」占位，保留原编号。
    * 关联链接**必须验证真实记录**：``request_id`` 常存 HTTP trace id，
      不能凭权限把任意字符串造链接。请求链接只在 ``HubRequest`` 存在且属于
      ``company_id`` 公司时生成；任务链接只在 ``Task`` 存在且属于该公司时
      生成——与对应详情页的门禁查询完全一致。跨公司记录或虚构标识一律只
      显示纯文本。
    """
    actor_ids = {event.actor_id for event in events if event.actor_id is not None}
    actors: dict[int, Employee] = {}
    if actor_ids:
        actors = {
            employee.id: employee
            for employee in session.scalars(
                select(Employee).where(Employee.id.in_(actor_ids))
            ).all()
        }

    request_ids = {event.request_id for event in events if event.request_id}
    task_ids = {
        event.resource_id
        for event in events
        if event.resource_type == "task" and event.resource_id
    }
    known_request_ids: set[str] = set()
    known_task_ids: set[str] = set()
    if can_open_runtime:
        if request_ids:
            known_request_ids = set(
                session.scalars(
                    select(HubRequest.request_id).where(
                        HubRequest.company_id == company_id,
                        HubRequest.request_id.in_(request_ids),
                    )
                ).all()
            )
        if task_ids:
            known_task_ids = set(
                session.scalars(
                    select(Task.task_id).where(
                        Task.company_id == company_id,
                        Task.task_id.in_(task_ids),
                    )
                ).all()
            )

    rows: list[dict[str, object]] = []
    for event in events:
        shown = summarize_details(event.details)
        omitted = _details_hidden_count(event.details, len(shown))
        actor = actors.get(event.actor_id) if event.actor_id is not None else None
        if actor is not None:
            actor_label = f"#{actor.id} {actor.employee_no}"
        elif event.actor_id is not None:
            actor_label = f"#{event.actor_id}（记录已删除）"
        else:
            actor_label = "（系统）"
        request_url = (
            f"/admin/requests/{quote(event.request_id, safe='')}"
            if can_open_runtime and event.request_id in known_request_ids
            else ""
        )
        task_url = (
            f"/admin/tasks/{quote(event.resource_id, safe='')}"
            if can_open_runtime
            and event.resource_type == "task"
            and event.resource_id in known_task_ids
            else ""
        )
        rows.append(
            {
                "id": event.id,
                "time_label": _format_utc(event.created_at),
                "actor_label": actor_label,
                "action": event.action,
                "resource_type": event.resource_type,
                "resource_id": event.resource_id or "",
                "request_id": event.request_id or "",
                "request_url": request_url,
                "task_url": task_url,
                "detail_items": shown,
                "omitted_count": omitted,
            }
        )
    return rows


def build_page_url(
    *,
    echo: dict[str, str],
    before_id: int | None = None,
    page_size: int = _DEFAULT_PAGE_SIZE,
) -> str:
    """用已清洗的筛选回显构造分页链接，保证翻页保留当前查询条件。"""
    params = {key: value for key, value in echo.items() if value}
    if page_size != _DEFAULT_PAGE_SIZE:
        params["page_size"] = str(page_size)
    if before_id is not None:
        params["before_id"] = str(before_id)
    if not params:
        return "/admin/audit"
    return "/admin/audit?" + urlencode(params)
