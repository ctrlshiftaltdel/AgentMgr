"""最小化 Web 管理后台：服务端渲染（FastAPI + Jinja2）。

本模块是 ``docs/archive/LEGACY_EXPENSE_PLAN.md`` §3「Web 管理界面：主要用于审核、查询、权限、配置
和审计」与 §10 阶段 1「最小化 Web 管理后台」在 API 层的落点。它**只做**三件事：

1. **认证编排**：登录 / 登出（凭据校验与会话签发委托给 ``app.api.admin_auth``）；
2. **页面渲染**：仪表盘、报销单列表与详情、员工与角色、渠道绑定、审计日志；
3. **权限闸门**：每个页面与每个动作都调用 ``app.identity.authorization`` 的权限
   函数；无权限时渲染 **403 页面**且不泄露任何数据、不改变任何业务状态。

关键约束（不得违反）：

* **授权逐页/逐动作生效**：登录只回答「是谁」，**不授予任何业务权限**（PLAN §9
  「后端对每次调用执行授权」「管理员不因管理服务器而获得财务批准权」）。因此
  ``sysadmin`` 能管理角色与渠道绑定，却**看不到**报销单，也**不能**审批。
* **审批动作必须复用服务层**：``approve`` / ``return`` / ``reject`` /
  ``finance_review`` 一律调用 ``app.expense.service`` 中对应的函数——**绝不**在
  本层自行实现状态迁移、跳过授权或省略审计。服务层抛出的
  ``AuthorizationDeniedError`` 映射为 403 页面，``InvalidTransitionError`` 映射为
  409 页面，``ValidationError`` 映射为 422 页面。
* **响应不泄露内部信息**：页面与错误页都**不含**堆栈、DSN、SQL 或异常 ``repr``
  （对齐 ``docs/DEPLOYMENT-REQUIREMENTS.md`` §7 与 ``app.api.errors`` 的约定）。
* **变更可审计**：角色授予/撤销、渠道绑定/解绑都在同一事务内写 ``audit_events``；
  ``details`` 只放结构化、非敏感字段——**渠道用户 ID 以加盐哈希出现**，绝不写
  明文（``app.audit.service`` 的禁令）。
* **拒绝可审计**：每个页面与每个动作的权限拒绝都在**同一事务内**写一条
  ``admin.deny`` 事件（含 ``actor_id`` / ``action`` / ``resource_type`` /
  ``resource_id`` / ``request_id`` / ``details``），并**随拒绝一起提交**，因此
  拒绝不会因为异常回滚而丢失审计（PLAN §12「权限拒绝可审计」）。**写审计失败绝不
  放行**：审计写入或提交抛出的任何异常都被吞掉，随后仍抛 ``AdminForbidden``——
  默认拒绝优先，宁可少一条审计，也不放行、也不把 403 变成 500。
* **登录失败单独记事件、绝不记凭据**：登录凭据错误写**独立的事件类型**
  ``admin.login_failed``（``actor_id=None``：凭据未通过验证，没有可归因的已核验
  人员），``details`` 只含结构化原因；**绝不记录**令牌、cookie、会话值或任何凭据
  原文。``AdminAuthRequired``（未登录 / 篡改 / 过期 / 主体失效）**不写审计**，理由
  见 ``register_admin_exception_handlers`` 的 docstring。

审批类动作（approve / return / reject / finance-review）的权限拒绝**由**
``app.expense.service`` 在同一事务内写 ``expense_claim.deny``（``app.api.claims``
的 API 层写的是同一条），本层不重复记录，避免一次拒绝产生两条事件。

认证的过渡方案（共享内部令牌 + 操作员自报员工号）详见 ``app.api.admin_auth`` 的
模块 docstring；生产必须接入公司 SSO，本模块不得作为最终形态。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn

from fastapi import APIRouter, Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_audit import (
    build_page_url,
    build_rows,
    parse_audit_filters,
    parse_pagination,
    search_events,
)
from app.api.admin_auth import (
    SESSION_COOKIE_NAME,
    AdminAuthRequired,
    AdminForbidden,
    configured_token,
    create_session_token,
    get_admin_principal,
    session_cookie_kwargs,
    verify_login,
)
from app.api.admin_governance import router as governance_router
from app.api.admin_governance_console import router as governance_console_router
from app.api.admin_members import router as members_router
from app.api.admin_nextcloud import router as nextcloud_router
from app.api.admin_notifications import router as notifications_router
from app.api.admin_runtime import router as runtime_router
from app.api.admin_services import router as services_router
from app.api.admin_status import router as status_router
from app.api.deps import get_request_id
from app.audit.models import AuditEvent
from app.audit.service import record_event
from app.db.models.organization import Company, Department, Employee
from app.db.session import get_session
from app.dispatch.catalog.models import DispatchService, DispatchServiceCompany
from app.plans import upstream_connections
from app.expense.models import ExpenseClaim, ExpenseLine
from app.expense.service import (
    AuthorizationDeniedError,
    ClaimNotFoundError,
    ExpenseServiceError,
    ValidationError,
    approve,
    finance_review,
    reject,
    return_for_fix,
)
from app.expense.state_machine import InvalidTransitionError
from app.identity.authorization import (
    Principal,
    can_approve,
    has_permission,
    visible_employee_ids,
)
from app.identity.channel_routing import hash_channel_identity
from app.identity.member_lifecycle import (
    MemberLifecycleError,
    change_member_role,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.models import HubRequest
from app.tasks.models import TASK_ACTIVE_STATES, Task

__all__ = ["register_admin_exception_handlers", "router"]

router = APIRouter(prefix="/admin", tags=["admin"])
# 受信治理决策页面（Issue #114）：挂在既有后台路由下（/admin/governance/...），
# 使用独立签名会话与 Nextcloud OAuth 核验，不依赖后台登录态。
router.include_router(governance_router)
# 成员全生命周期、部门与 Hub 令牌管理（Issue #210）。
router.include_router(members_router)
# 服务治理、请求/计划/任务执行与策略/授权治理控制台（Issue #212）。
# Nextcloud 批量接入（Issue #230）：须排在 /services/{service_id} 路由之前。
router.include_router(nextcloud_router)
router.include_router(services_router)
router.include_router(runtime_router)
router.include_router(governance_console_router)
# 通知中心与系统状态只读观测页（Issue #216）：路由规则与 admin_runtime 一致
# （identity/manage/company 门禁、GET 只读、拒绝写 admin.deny）。
router.include_router(notifications_router)
router.include_router(status_router)

#: 读取范围由宽到窄的优先级（与 ``app.api.claims`` 一致，最宽者胜出）。
_READ_SCOPES_WIDEST_FIRST: tuple[str, ...] = ("company", "team", "authorized", "own")

#: 仪表盘可见所需的最小能力集合（任一命中即可）。
_DASHBOARD_PERMISSIONS: tuple[tuple[str, str, str], ...] = (
    ("expense_claim", "read", "own"),
    ("expense_claim", "read", "team"),
    ("expense_claim", "read", "company"),
    ("expense_claim", "read", "authorized"),
    ("identity", "manage", "company"),
    ("channel_binding", "manage", "company"),
    ("audit", "read", "authorized"),
)

#: 审批动作名 → 服务层函数（复用 ``app.expense.service``，绝不自行实现）。
_ACTION_HANDLERS: dict[str, Callable[..., ExpenseClaim]] = {
    "approve": approve,
    "return": return_for_fix,
    "reject": reject,
    "finance-review": finance_review,
}

#: 后台页面 / 动作的权限被拒时写入的动作名（PLAN §12「权限拒绝可审计」）。
_DENY_ACTION = "admin.deny"

#: 登录凭据错误的事件名。与业务操作（``admin.login`` / ``admin.deny``）明确区分，
#: 且**绝不**携带令牌、cookie 或任何凭据原文。
_LOGIN_FAILED_ACTION = "admin.login_failed"

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


# --- 渲染与事务辅助 -----------------------------------------------------------


_MAX_BIGINT = (1 << 63) - 1
_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
}


def _parse_positive_int(raw: str) -> int | None:
    cleaned = (raw or "").strip()
    if not cleaned or not cleaned.isascii() or not cleaned.isdigit():
        return None
    val = int(cleaned)
    if val < 1 or val > _MAX_BIGINT:
        return None
    return val


def _render(template_name: str, *, status_code: int = 200, **context: object) -> HTMLResponse:
    """渲染模板为 HTML 响应；页面内容绝不含内部细节。"""
    html = _env.get_template(template_name).render(**context)
    return HTMLResponse(
        content=html, status_code=status_code, headers=_SECURITY_HEADERS
    )


@contextmanager
def _unit_of_work(session: Session) -> Iterator[None]:
    """统一事务边界：成功或业务域拒绝都 ``commit``，未预期异常则 ``rollback``。

    与 ``app.api.claims._unit_of_work`` 同一策略：业务域异常意味着服务层已写入一条
    拒绝审计事件但业务状态未变，此时 ``commit`` 只持久化该审计，随后原样抛出交由
    本层映射为页面。
    """
    try:
        yield
    except (ExpenseServiceError, InvalidTransitionError):
        session.commit()
        raise
    except Exception:
        session.rollback()
        raise
    else:
        session.commit()


def _widest_scope(
    session: Session, principal: Principal, resource: str, action: str
) -> str | None:
    """返回主体在 ``resource/action`` 下拥有的最宽 scope；无则 ``None``。

    优先级 ``company > team > authorized > own``：一旦命中更宽的 scope 即返回，
    不再考虑更窄者。判定完全交给 ``app.identity.authorization.has_permission``
    （默认拒绝）。
    """
    for scope in _READ_SCOPES_WIDEST_FIRST:
        if has_permission(session, principal, resource, action, scope):
            return scope
    return None


def _widest_read_scope(session: Session, principal: Principal) -> str | None:
    """返回主体在 ``expense_claim/read`` 下拥有的最宽 scope；无则 ``None``。"""
    return _widest_scope(session, principal, "expense_claim", "read")


def _visible_read_ids(session: Session, principal: Principal) -> set[int] | None:
    """返回主体可读取的员工 ID 集合；无任何读取权限时返回 ``None``。"""
    scope = _widest_read_scope(session, principal)
    if scope is None:
        return None
    return visible_employee_ids(session, principal, scope)


def _record_denial(
    session: Session,
    principal: Principal,
    *,
    resource_type: str,
    attempted_action: str,
    request_id: str | None,
    resource_id: str | None = None,
    reason: str = "missing_permission",
) -> None:
    """在同一事务内写一条 ``admin.deny`` 事件并**提交**它（PLAN §12）。

    与 ``app.api.claims._authorize_read`` / ``app.expense.service._record_deny``
    同一模式：``details`` 只含结构化的 ``attempted_action`` 与 ``reason``，绝不写
    敏感字段原文。区别在于本层在**抛出** ``AdminForbidden`` 之前必须自己
    ``commit``——页面路径的拒绝以异常收尾，若等到事务边界再提交就会随回滚丢失，
    而 PLAN §12 要求拒绝可审计。

    **默认拒绝优先**：写入或提交抛出的任何异常都被吞掉并 ``rollback``，调用方随后
    仍抛 ``AdminForbidden``。审计后端故障**不得**把 403 变成 500，更不得放行请求。
    """
    try:
        record_event(
            session,
            actor_id=principal.employee_id,
            action=_DENY_ACTION,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            details={"attempted_action": attempted_action, "reason": reason},
        )
        session.commit()
    except Exception:  # noqa: BLE001 - 审计失败一律降级为「仍然拒绝」
        session.rollback()


def _forbid(
    session: Session,
    principal: Principal,
    *,
    resource_type: str,
    attempted_action: str,
    request_id: str | None,
    resource_id: str | None = None,
    reason: str = "missing_permission",
    message: str = "无权访问该页面",
) -> NoReturn:
    """记录拒绝审计后抛 ``AdminForbidden``（渲染 403 页面，不泄露数据）。"""
    _record_denial(
        session,
        principal,
        resource_type=resource_type,
        resource_id=resource_id,
        attempted_action=attempted_action,
        request_id=request_id,
        reason=reason,
    )
    raise AdminForbidden(message)


def _require_or_forbidden(
    session: Session,
    principal: Principal,
    resource: str,
    action: str,
    scope: str,
    *,
    resource_type: str,
    attempted_action: str,
    request_id: str | None,
    resource_id: str | None = None,
) -> None:
    """要求指定权限，否则记一条拒绝审计并抛 ``AdminForbidden``。

    ``resource`` / ``action`` / ``scope`` 用于 ``has_permission`` 判定；
    ``resource_type`` / ``resource_id`` / ``attempted_action`` 描述被拒的审计对象。
    """
    if not has_permission(session, principal, resource, action, scope):
        _forbid(
            session,
            principal,
            resource_type=resource_type,
            resource_id=resource_id,
            attempted_action=attempted_action,
            request_id=request_id,
        )


def _binding_audit_details(
    channel_type: str,
    external_user_id: str,
    *,
    status: str,
    verified_at: datetime | None = None,
) -> dict[str, object]:
    details: dict[str, object] = {
        "channel_type": channel_type,
        "status": status,
    }
    ext_hash = hash_channel_identity(channel_type, external_user_id)
    if ext_hash is not None:
        details["external_user_id_hash"] = ext_hash
    if verified_at is not None:
        details["verified_at"] = verified_at.isoformat()
    return details


def _employee_label(employee: Employee | None) -> str:
    """员工的可读标签：``#<id> <employee_no>``；``None`` 显示占位。"""
    if employee is None:
        return "（已删除）"
    return f"#{employee.id} {employee.employee_no}"


def _nav(session: Session, principal: Principal) -> dict[str, bool]:
    """按权限计算导航链接可见性（不可见者不渲染链接，页面本身也仍会 403）。"""
    return {
        "nav_identity": has_permission(
            session, principal, "identity", "manage", "company"
        ),
        "nav_bindings": has_permission(
            session, principal, "channel_binding", "manage", "company"
        ),
        "nav_audit": _widest_scope(session, principal, "audit", "read") is not None,
        "nav_claims": _widest_read_scope(session, principal) is not None,
    }


def _page_context(
    session: Session,
    principal: Principal,
    *,
    title: str,
    active_nav: str = "",
) -> dict[str, object]:
    """构造所有已登录页面共用的模板上下文。"""
    employee = session.get(Employee, principal.employee_id)
    context: dict[str, object] = {
        "title": title,
        "active_nav": active_nav,
        "principal": principal,
        "employee_label": _employee_label(employee),
    }
    context.update(_nav(session, principal))
    return context


# --- 认证：登录 / 登出 --------------------------------------------------------


def _record_login_failure(session: Session, *, request_id: str | None) -> None:
    """记录一次登录凭据失败（``admin.login_failed``），**绝不**写凭据原文。

    设计取舍（PLAN §9「审批记录关联实际人员」与 ``app.audit.service.record_event``
    对 ``actor_id`` 的约束）：

    * ``actor_id=None``：提交的令牌与员工号都**未通过验证**，此刻没有可归因的
      **已核验**人员。把自报的 ``employee_no`` 记成主体，等于把一次匿名尝试错误地
      归到某个员工名下——审计的主体必须是已核验的实际人员，因此宁可为空。
    * 事件类型 ``admin.login_failed`` 与业务操作（``admin.login`` / ``admin.deny``）
      **明确区分**，不会被误读为一次成功的业务操作。
    * ``details`` 只含结构化的失败原因；**不记录**令牌、员工号、cookie、会话值或
      任何凭据原文（``app.audit.service`` 的脱敏禁令）。
    * 与拒绝审计同样**尽力而为**：写入失败一律降级为「照常返回 401」，绝不放行。
    """
    try:
        record_event(
            session,
            actor_id=None,
            action=_LOGIN_FAILED_ACTION,
            resource_type="admin_session",
            resource_id=None,
            request_id=request_id,
            details={"reason": "invalid_credentials"},
        )
        session.commit()
    except Exception:  # noqa: BLE001 - 审计失败不得改变 401 的结果
        session.rollback()


@router.get("/login", response_class=HTMLResponse)
def login_form() -> HTMLResponse:
    """渲染登录表单。GET 始终可访问（POST 在令牌未配置时 503）。"""
    return _render("login.html", title="管理后台登录", principal=None)


@router.post("/login")
def login_submit(
    token: str = Form(default=""),
    employee_no: str = Form(default=""),
    session: Session = Depends(get_session),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """校验凭据并下发签名会话 cookie。

    内部令牌未配置 → **503**（fail closed）；令牌不符或员工号无效 → **401**，
    并写一条**独立事件类型** ``admin.login_failed``（绝不写凭据原文）。

    失败路径的审计写入是**尽力而为**的：写审计抛错也只降级为「照常返回 401」，
    绝不放行、绝不变成 500。
    """
    if configured_token() is None:
        return _render(
            "login.html",
            status_code=503,
            title="管理后台登录",
            principal=None,
            error="服务未配置内部令牌，登录已拒绝（fail closed）。",
        )

    employee = verify_login(session, token=token, employee_no=employee_no)
    if employee is None:
        _record_login_failure(session, request_id=request_id)
        return _render(
            "login.html",
            status_code=401,
            title="管理后台登录",
            principal=None,
            error="凭据无效。",
        )

    with _unit_of_work(session):
        record_event(
            session,
            actor_id=employee.id,
            action="admin.login",
            resource_type="admin_session",
            request_id=request_id,
            details={},
        )

    response = RedirectResponse(url="/admin", status_code=303)
    response.set_cookie(value=create_session_token(employee.id), **session_cookie_kwargs())
    return response


@router.post("/logout")
def logout() -> RedirectResponse:
    """清除会话 cookie 并重定向到登录页。"""
    response = RedirectResponse(url="/admin/login", status_code=303)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/admin")
    return response


# --- 页面：仪表盘 -------------------------------------------------------------


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse)
def dashboard(
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """平台控制台总览：按权限展示平台治理指标与可选业务模块待办。"""
    if not any(
        has_permission(session, principal, *perm) for perm in _DASHBOARD_PERMISSIONS
    ):
        _forbid(
            session,
            principal,
            resource_type="admin_console",
            attempted_action="dashboard",
            request_id=request_id,
        )

    now = datetime.now(timezone.utc)
    ctx = _page_context(session, principal, title="仪表盘", active_nav="dashboard")

    # Platform-level governance metrics scoped strictly to principal.company_id
    platform_metrics: dict[str, int] = {
        "active_members": 0,
        "total_members": 0,
        "departments": 0,
        "active_tokens": 0,
        "active_bindings": 0,
        "published_services": 0,
        "active_requests": 0,
        "active_tasks": 0,
    }
    if ctx["nav_identity"]:
        platform_metrics["total_members"] = int(
            session.scalar(
                select(func.count())
                .select_from(Employee)
                .where(Employee.company_id == principal.company_id)
            )
            or 0
        )
        platform_metrics["active_members"] = int(
            session.scalar(
                select(func.count())
                .select_from(Employee)
                .where(
                    Employee.company_id == principal.company_id,
                    Employee.status == "active",
                )
            )
            or 0
        )
        platform_metrics["departments"] = int(
            session.scalar(
                select(func.count())
                .select_from(Department)
                .where(Department.company_id == principal.company_id)
            )
            or 0
        )
        platform_metrics["active_tokens"] = int(
            session.scalar(
                select(func.count())
                .select_from(HubToken)
                .where(
                    HubToken.company_id == principal.company_id,
                    HubToken.revoked_at.is_(None),
                    HubToken.expires_at > now,
                )
            )
            or 0
        )
        platform_metrics["published_services"] = int(
            session.scalar(
                select(func.count())
                .select_from(DispatchService)
                .join(
                    DispatchServiceCompany,
                    DispatchServiceCompany.service_id == DispatchService.id,
                )
                .where(
                    DispatchServiceCompany.company_id == principal.company_id,
                    DispatchService.lifecycle_status == "PUBLISHED",
                )
            )
            or 0
        )
        platform_metrics["active_requests"] = int(
            session.scalar(
                select(func.count())
                .select_from(HubRequest)
                .where(
                    HubRequest.company_id == principal.company_id,
                    HubRequest.status.in_(("accepted", "awaiting_input", "in_progress")),
                )
            )
            or 0
        )
        platform_metrics["active_tasks"] = int(
            session.scalar(
                select(func.count())
                .select_from(Task)
                .where(
                    Task.company_id == principal.company_id,
                    Task.state.in_(TASK_ACTIVE_STATES),
                )
            )
            or 0
        )
    if ctx["nav_bindings"]:
        platform_metrics["active_bindings"] = int(
            session.scalar(
                select(func.count())
                .select_from(EmployeeChannelBinding)
                .join(Employee, Employee.id == EmployeeChannelBinding.employee_id)
                .where(
                    Employee.company_id == principal.company_id,
                    EmployeeChannelBinding.status == "active",
                )
            )
            or 0
        )

    visible = _visible_read_ids(session, principal)
    claim_count = 0
    pending_approvals = 0
    if visible:
        claim_count = session.scalar(
            select(func.count())
            .select_from(ExpenseClaim)
            .where(ExpenseClaim.employee_id.in_(visible))
        ) or 0
        submitted = session.scalars(
            select(ExpenseClaim).where(
                ExpenseClaim.status == "submitted",
                ExpenseClaim.employee_id.in_(visible),
            )
        ).all()
        pending_approvals = sum(
            1 for claim in submitted if can_approve(session, principal, claim.employee_id)
        )

    return _render(
        "dashboard.html",
        **ctx,
        platform_metrics=platform_metrics,
        claim_count=claim_count,
        pending_approvals=pending_approvals,
    )


# --- 页面：报销单列表与详情 ---------------------------------------------------


@router.get("/claims", response_class=HTMLResponse)
def claims_list(
    status: str | None = None,
    employee_no: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """报销单列表：按 Principal 数据范围过滤，支持状态与员工号筛选。"""
    visible = _visible_read_ids(session, principal)
    if visible is None:
        # 无任何读取权限：记拒绝审计并渲染 403 页面，不返回任何数据。
        _forbid(
            session,
            principal,
            resource_type="expense_claim",
            attempted_action="list",
            request_id=request_id,
        )

    stmt = select(ExpenseClaim).where(ExpenseClaim.employee_id.in_(visible))
    if status:
        stmt = stmt.where(ExpenseClaim.status == status)
    if employee_no:
        matching = session.scalars(
            select(Employee.id).where(Employee.employee_no == employee_no.strip())
        ).all()
        stmt = stmt.where(ExpenseClaim.employee_id.in_(matching))

    claims = session.scalars(stmt.order_by(ExpenseClaim.id)).all()
    rows = [
        {
            "claim": claim,
            "owner_label": _employee_label(session.get(Employee, claim.employee_id)),
        }
        for claim in claims
    ]
    return _render(
        "claims.html",
        **_page_context(session, principal, title="报销单"),
        rows=rows,
        status_filter=status or "",
        employee_no_filter=employee_no or "",
        statuses=(
            "draft",
            "submitted",
            "approved",
            "finance_reviewed",
            "paid",
            "withdrawn",
            "rejected",
        ),
    )


@router.get("/claims/{claim_id}", response_class=HTMLResponse)
def claim_detail(
    claim_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """报销单详情：明细、总额、状态与审计轨迹（先授权、后读取）。"""
    claim = session.get(ExpenseClaim, claim_id)
    if claim is None:
        return _render(
            "message.html",
            status_code=404,
            title="未找到",
            heading="未找到该报销单",
            detail="请求的报销单不存在或已被移除。",
            principal=principal,
        )

    visible = _visible_read_ids(session, principal)
    if visible is None or claim.employee_id not in visible:
        reason = "missing_permission" if visible is None else "not_in_scope"
        _forbid(
            session,
            principal,
            resource_type="expense_claim",
            resource_id=str(claim.id),
            attempted_action="read",
            request_id=request_id,
            reason=reason,
        )

    lines = session.scalars(
        select(ExpenseLine)
        .where(ExpenseLine.claim_id == claim.id)
        .order_by(ExpenseLine.id)
    ).all()
    events = session.scalars(
        select(AuditEvent)
        .where(
            AuditEvent.resource_type == "expense_claim",
            AuditEvent.resource_id == str(claim.id),
        )
        .order_by(AuditEvent.id)
    ).all()

    return _render(
        "claim_detail.html",
        **_page_context(session, principal, title=f"报销单 {claim.claim_no}"),
        claim=claim,
        lines=lines,
        events=events,
        owner_label=_employee_label(session.get(Employee, claim.employee_id)),
        can_approve_flag=can_approve(session, principal, claim.employee_id),
        can_finance_review=has_permission(
            session, principal, "expense_claim", "finance_review", "company"
        ),
    )


def _run_action(
    session: Session,
    principal: Principal,
    claim_id: int,
    *,
    action: str,
    request_id: str | None,
) -> Response:
    """把审批类动作分派到服务层并映射结果为页面响应。

    授权与状态迁移**全部**在 ``app.expense.service`` 中执行；本函数只做错误到
    页面的映射，绝不自行改写业务状态。
    """
    handler = _ACTION_HANDLERS[action]
    try:
        with _unit_of_work(session):
            claim = handler(session, principal, claim_id, request_id=request_id)
    except ClaimNotFoundError:
        return _render(
            "message.html",
            status_code=404,
            title="未找到",
            heading="未找到该报销单",
            detail="请求的报销单不存在或已被移除。",
            principal=principal,
        )
    except AuthorizationDeniedError:
        return _render(
            "forbidden.html",
            status_code=403,
            title="无权限",
            message="你无权对该报销单执行此操作。",
            principal=principal,
        )
    except InvalidTransitionError:
        return _render(
            "message.html",
            status_code=409,
            title="状态不允许",
            heading="当前状态不允许该操作",
            detail="该报销单的状态已变化，无法执行所选动作。",
            principal=principal,
        )
    except ValidationError:
        return _render(
            "message.html",
            status_code=422,
            title="校验失败",
            heading="操作未通过业务校验",
            detail="请检查报销单内容后重试。",
            principal=principal,
        )
    return RedirectResponse(url=f"/admin/claims/{claim.id}", status_code=303)


@router.post("/claims/{claim_id}/approve")
def claim_approve(
    claim_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """审批（复用 ``expense.service.approve``：团队范围、非本人）。"""
    return _run_action(
        session, principal, claim_id, action="approve", request_id=request_id
    )


@router.post("/claims/{claim_id}/return")
def claim_return(
    claim_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """退回补件（复用 ``expense.service.return_for_fix``）。"""
    return _run_action(
        session, principal, claim_id, action="return", request_id=request_id
    )


@router.post("/claims/{claim_id}/reject")
def claim_reject(
    claim_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """拒绝（复用 ``expense.service.reject``）。"""
    return _run_action(
        session, principal, claim_id, action="reject", request_id=request_id
    )


@router.post("/claims/{claim_id}/finance-review")
def claim_finance_review(
    claim_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """财务复核（复用 ``expense.service.finance_review``：公司范围）。"""
    return _run_action(
        session, principal, claim_id, action="finance-review", request_id=request_id
    )


# --- 页面：员工角色快速变更（保留既有 POST 路径，委托给生命周期服务） --------


@router.post("/employees/{employee_id}/roles")
def employee_role_change(
    employee_id: int,
    role: str = Form(default=""),
    action: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """授予或撤销某员工的角色（含 SoD 与最后一位 sysadmin 保护），并在同一事务内写审计。"""
    _require_or_forbidden(
        session,
        principal,
        "identity",
        "manage",
        "company",
        resource_type="employee_role",
        resource_id=str(employee_id),
        attempted_action="role_change",
        request_id=request_id,
    )
    try:
        with _unit_of_work(session):
            change_member_role(
                session,
                principal,
                employee_id,
                role_name=role,
                action=action,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _render(
            "message.html",
            status_code=exc.http_status,
            **_page_context(session, principal, title="校验失败", active_nav="employees"),
            heading="角色变更未通过校验",
            detail=exc.message,
            back_url="/admin/employees",
            back_label="返回成员管理",
        )
    except IntegrityError:
        return _render(
            "message.html",
            status_code=409,
            **_page_context(session, principal, title="数据冲突", active_nav="employees"),
            heading="角色变更发生并发冲突",
            detail="目标成员的角色记录已被并发修改，请刷新页面后重试。",
            back_url="/admin/employees",
            back_label="返回成员管理",
        )

    return RedirectResponse(url="/admin/employees", status_code=303)


# --- 页面：渠道身份绑定 -------------------------------------------------------


@router.get("/bindings", response_class=HTMLResponse)
def bindings_list(
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """渠道身份绑定列表（需 ``channel_binding/manage/company``，严格按公司隔离）。"""
    _require_or_forbidden(
        session,
        principal,
        "channel_binding",
        "manage",
        "company",
        resource_type="employee_channel_binding",
        attempted_action="manage",
        request_id=request_id,
    )

    bindings = session.scalars(
        select(EmployeeChannelBinding)
        .join(Employee, Employee.id == EmployeeChannelBinding.employee_id)
        .where(Employee.company_id == principal.company_id)
        .order_by(EmployeeChannelBinding.id)
    ).all()
    rows = [
        {
            "binding": binding,
            "employee_label": _employee_label(session.get(Employee, binding.employee_id)),
        }
        for binding in bindings
    ]
    employees = session.scalars(
        select(Employee)
        .where(
            Employee.company_id == principal.company_id,
            Employee.status == "active",
        )
        .order_by(Employee.id)
    ).all()
    return _render(
        "bindings.html",
        **_page_context(session, principal, title="渠道绑定", active_nav="bindings"),
        rows=rows,
        employees=[
            {"id": employee.id, "label": _employee_label(employee)}
            for employee in employees
        ],
    )


@router.post("/bindings")
def bindings_change(
    action: str = Form(default=""),
    binding_id: str = Form(default=""),
    employee_id: str = Form(default=""),
    channel_type: str = Form(default=""),
    external_user_id: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """绑定或解绑渠道身份，并在同一事务内写审计（渠道 ID 只写哈希）。"""
    _require_or_forbidden(
        session,
        principal,
        "channel_binding",
        "manage",
        "company",
        resource_type="employee_channel_binding",
        attempted_action="manage",
        request_id=request_id,
    )

    if action == "bind":
        return _bind_channel(
            session,
            principal,
            employee_id=employee_id,
            channel_type=channel_type,
            external_user_id=external_user_id,
            request_id=request_id,
        )
    if action == "unbind":
        return _unbind_channel(
            session, principal, binding_id=binding_id, request_id=request_id
        )
    return _render(
        "message.html",
        status_code=422,
        **_page_context(session, principal, title="校验失败", active_nav="bindings"),
        heading="无法识别的绑定操作",
        detail="允许的操作只有 bind 与 unbind。",
        back_url="/admin/bindings",
        back_label="返回渠道绑定",
    )


def _bind_channel(
    session: Session,
    principal: Principal,
    *,
    employee_id: str,
    channel_type: str,
    external_user_id: str,
    request_id: str | None,
) -> Response:
    """把 ``(channel_type, external_user_id)`` 绑定到目标在职员工（同公司内安全绑定）。"""
    emp_id = _parse_positive_int(employee_id)
    cleaned_channel = channel_type.strip()
    cleaned_external = external_user_id.strip()
    if emp_id is None or not cleaned_channel or not cleaned_external:
        return _render(
            "message.html",
            status_code=422,
            **_page_context(session, principal, title="校验失败", active_nav="bindings"),
            heading="绑定参数不完整",
            detail="需要有效的员工、渠道类型与渠道用户 ID。",
            back_url="/admin/bindings",
            back_label="返回渠道绑定",
        )

    try:
        with _unit_of_work(session):
            # 8-level global lock order: Company (FOR KEY SHARE) -> Employee (FOR UPDATE)
            # -> EmployeeChannelBinding (FOR UPDATE) -> UpstreamOAuthConnection (FOR UPDATE).
            session.scalar(
                select(Company)
                .where(Company.id == principal.company_id)
                .with_for_update(read=True, key_share=True)
                .execution_options(populate_existing=True)
            )
            target = session.scalar(
                select(Employee)
                .where(
                    Employee.id == emp_id,
                    Employee.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if target is None:
                return _render(
                    "message.html",
                    status_code=404,
                    **_page_context(session, principal, title="未找到", active_nav="bindings"),
                    heading="未找到该员工",
                    detail="目标员工不存在或不属于当前公司。",
                    back_url="/admin/bindings",
                    back_label="返回渠道绑定",
                )
            if target.status != "active":
                return _render(
                    "message.html",
                    status_code=409,
                    **_page_context(session, principal, title="状态不允许", active_nav="bindings"),
                    heading="非在职成员不可绑定渠道",
                    detail="只能为在职（active）成员建立或激活渠道身份绑定。",
                    back_url="/admin/bindings",
                    back_label="返回渠道绑定",
                )

            existing = session.scalar(
                select(EmployeeChannelBinding)
                .where(
                    EmployeeChannelBinding.channel_type == cleaned_channel,
                    EmployeeChannelBinding.external_user_id == cleaned_external,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if existing is not None:
                existing_owner = session.get(Employee, existing.employee_id)
                if (
                    existing_owner is None
                    or existing_owner.company_id != principal.company_id
                ):
                    return _render(
                        "message.html",
                        status_code=409,
                        **_page_context(session, principal, title="绑定冲突", active_nav="bindings"),
                        heading="渠道标识已被其他组织占用",
                        detail="禁止跨组织接管或覆盖渠道身份绑定。",
                        back_url="/admin/bindings",
                        back_label="返回渠道绑定",
                    )
                if existing.status == "active" and existing.employee_id != target.id:
                    return _render(
                        "message.html",
                        status_code=409,
                        **_page_context(session, principal, title="绑定冲突", active_nav="bindings"),
                        heading="渠道标识已绑定到其他在职成员",
                        detail="该渠道标识当前处于激活状态并归属其他成员，请先显式解绑后再重新绑定。",
                        back_url="/admin/bindings",
                        back_label="返回渠道绑定",
                    )

            # 管理员在受权后台执行绑定本身**就是**核验行为（W0-2 §4.2 步骤 3：绑定由
            # 系统管理员在最小管理后台维护）。因此写入 verified_at，使该绑定对
            # app.identity.channel_routing.resolve_principal 成为「已核验」而可解析；
            # 否则解析器会按「未验证」fail closed，后台建出的绑定将无法认证任何人。
            verified_at = datetime.now(timezone.utc)
            if existing is None:
                session.add(
                    EmployeeChannelBinding(
                        employee_id=target.id,
                        channel_type=cleaned_channel,
                        external_user_id=cleaned_external,
                        status="active",
                        verified_at=verified_at,
                    )
                )
            else:
                existing.employee_id = target.id
                existing.status = "active"
                existing.verified_at = verified_at
            session.flush()
            if cleaned_channel == "nextcloud":
                active_nc = session.scalars(
                    select(EmployeeChannelBinding)
                    .where(
                        EmployeeChannelBinding.employee_id == target.id,
                        EmployeeChannelBinding.channel_type == "nextcloud",
                        EmployeeChannelBinding.status == "active",
                    )
                    .execution_options(populate_existing=True)
                ).all()
                keep = (
                    active_nc[0]
                    if len(active_nc) == 1 and active_nc[0].verified_at is not None
                    else None
                )
                upstream_connections.revoke_live_connections_for_subject(
                    session,
                    company_id=principal.company_id,
                    employee_id=target.id,
                    reason="channel_binding_changed",
                    now=verified_at,
                    keep_binding=keep,
                )
            record_event(
                session,
                actor_id=principal.employee_id,
                action="channel_binding.bind",
                resource_type="employee_channel_binding",
                resource_id=str(target.id),
                request_id=request_id,
                details=_binding_audit_details(
                    cleaned_channel,
                    cleaned_external,
                    status="active",
                    verified_at=verified_at,
                ),
            )
    except IntegrityError:
        return _render(
            "message.html",
            status_code=409,
            **_page_context(session, principal, title="绑定冲突", active_nav="bindings"),
            heading="渠道绑定发生并发冲突",
            detail="该渠道标识可能已被并发绑定，请刷新页面后重试。",
            back_url="/admin/bindings",
            back_label="返回渠道绑定",
        )
    return RedirectResponse(url="/admin/bindings", status_code=303)


def _unbind_channel(
    session: Session,
    principal: Principal,
    *,
    binding_id: str,
    request_id: str | None,
) -> Response:
    """把本组织的某条绑定置为 ``revoked``（不物理删除，保留审计价值）。"""
    bid = _parse_positive_int(binding_id)
    if bid is None:
        return _render(
            "message.html",
            status_code=422,
            **_page_context(session, principal, title="校验失败", active_nav="bindings"),
            heading="绑定参数不完整",
            detail="解绑需要有效的绑定 ID。",
            back_url="/admin/bindings",
            back_label="返回渠道绑定",
        )
    try:
        with _unit_of_work(session):
            # Lock-free pre-lookup of owner so locks follow the 8-level global order:
            # Company (FOR KEY SHARE) -> Employee (FOR UPDATE) -> Binding (FOR UPDATE)
            # -> UpstreamOAuthConnection (FOR UPDATE).
            pre_owner = session.execute(
                select(EmployeeChannelBinding.employee_id, Employee.company_id)
                .join(Employee, Employee.id == EmployeeChannelBinding.employee_id)
                .where(EmployeeChannelBinding.id == bid)
                .execution_options(populate_existing=True)
            ).one_or_none()
            if pre_owner is None or pre_owner[1] != principal.company_id:
                return _render(
                    "message.html",
                    status_code=404,
                    **_page_context(session, principal, title="未找到", active_nav="bindings"),
                    heading="未找到该绑定",
                    detail="请求的渠道绑定不存在或不属于当前组织。",
                    back_url="/admin/bindings",
                    back_label="返回渠道绑定",
                )
            owner_employee_id, owner_company_id = pre_owner
            session.scalar(
                select(Company)
                .where(Company.id == owner_company_id)
                .with_for_update(read=True, key_share=True)
                .execution_options(populate_existing=True)
            )
            owner = session.scalar(
                select(Employee)
                .where(
                    Employee.id == owner_employee_id,
                    Employee.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            binding = session.scalar(
                select(EmployeeChannelBinding)
                .where(EmployeeChannelBinding.id == bid)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if binding is None:
                return _render(
                    "message.html",
                    status_code=404,
                    **_page_context(session, principal, title="未找到", active_nav="bindings"),
                    heading="未找到该绑定",
                    detail="请求的渠道绑定不存在。",
                    back_url="/admin/bindings",
                    back_label="返回渠道绑定",
                )
            if (
                owner is None
                or owner.company_id != principal.company_id
                or binding.employee_id != owner.id
            ):
                return _render(
                    "message.html",
                    status_code=404,
                    **_page_context(session, principal, title="未找到", active_nav="bindings"),
                    heading="未找到该绑定",
                    detail="请求的渠道绑定不存在或不属于当前组织。",
                    back_url="/admin/bindings",
                    back_label="返回渠道绑定",
                )

            binding.status = "revoked"
            session.flush()
            if binding.channel_type == "nextcloud":
                remaining_nc = session.scalars(
                    select(EmployeeChannelBinding)
                    .where(
                        EmployeeChannelBinding.employee_id == owner.id,
                        EmployeeChannelBinding.channel_type == "nextcloud",
                        EmployeeChannelBinding.status == "active",
                    )
                    .execution_options(populate_existing=True)
                ).all()
                keep = (
                    remaining_nc[0]
                    if len(remaining_nc) == 1
                    and remaining_nc[0].verified_at is not None
                    else None
                )
                upstream_connections.revoke_live_connections_for_subject(
                    session,
                    company_id=principal.company_id,
                    employee_id=owner.id,
                    reason="channel_binding_revoked",
                    now=datetime.now(timezone.utc),
                    keep_binding=keep,
                )
            record_event(
                session,
                actor_id=principal.employee_id,
                action="channel_binding.unbind",
                resource_type="employee_channel_binding",
                resource_id=str(binding.employee_id),
                request_id=request_id,
                details=_binding_audit_details(
                    binding.channel_type,
                    binding.external_user_id,
                    status="revoked",
                ),
            )
    except IntegrityError:
        return _render(
            "message.html",
            status_code=409,
            **_page_context(session, principal, title="解绑冲突", active_nav="bindings"),
            heading="解绑发生并发冲突",
            detail="该绑定状态已被并发修改，请刷新页面后重试。",
            back_url="/admin/bindings",
            back_label="返回渠道绑定",
        )
    return RedirectResponse(url="/admin/bindings", status_code=303)


# --- 页面：审计日志 -----------------------------------------------------------


@router.get("/audit", response_class=HTMLResponse)
def audit_list(
    event_id: str | None = None,
    actor: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    created_from: str | None = None,
    created_to: str | None = None,
    before_id: str | None = None,
    page_size: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """审计日志检索：按主体在 ``audit/read`` 下**最宽的** scope 过滤事件。

    可见范围规则（与 ``app.api.claims`` 同模式，模块级不变量，筛选**不得**放宽）：

    * 取主体在 ``audit/read`` 下拥有的最宽 scope，优先级
      ``company > team > authorized > own``；一旦命中更宽者即采用，不再考虑更窄者；
    * 用 ``app.identity.authorization.visible_employee_ids(session, principal,
      scope)`` 解析出该 scope 下可见的员工 ID 集合，所有查询（含筛选与翻页）
      都恒定叠加 ``AuditEvent.actor_id`` 落在该集合内这一条件；
    * 主体**没有任何** ``audit/read`` 权限时抛 ``AdminForbidden``（渲染 403 页面，
      不返回任何事件，也不泄露存在性）。

    **已知限制（必须显式声明，不得假装已支持）**：当最宽 scope 为 ``authorized``
    时，``visible_employee_ids`` 对 ``authorized`` 是**占位实现**——显式授权表
    （把具体资源实例显式授予某员工，如「审计人员只读特定单据」）**尚未实现**，该
    分支当前只返回 ``{principal.employee_id}``。因此此情形下页面实际只显示
    ``actor_id == principal.employee_id`` 的事件（即「仅自身」），**并非**「只看被
    授权单据」的语义；这正是它比「公司范围审计查看」（``company`` scope）**更窄**
    的原因。待显式授权表落地后，此处的 ``authorized`` 分支才会真正收窄到被授权
    单据范围（对齐 ``app.identity.authorization.visible_employee_ids`` 的占位说明；
    权限目录与 PLAN §9 的对齐属独立任务 W1-13）。

    筛选与翻页（解析、查询、脱敏与关联链接均委托 ``app.api.admin_audit``，
    避免循环导入）：

    * 支持事件编号、操作主体（工号或员工编号）、动作（转义后的部分匹配）、
      资源类型与资源标识（精确匹配）、时间窗（``created_from`` / ``created_to``，
      无时区输入按 UTC 解释，日期形式的「时间至」按当日全天理解）；
    * 翻页为**键集游标**（``before_id``，``id`` 降序）：审计账本追加式写入，
      偏移翻页会因新事件插入头部而重复或漏行，游标翻页保持无重复、无遗漏；
    * 非法输入（非正整数编号、无法解析的时间、找不到的主体等）不报 500：
      逐条给出中文提示并忽略该条件，其余条件继续生效；
    * ``details`` 按白名单键展示标量摘要，绝不渲染 JSON 原文；
    * 请求/任务关联链接只在查看者拥有 ``identity/manage/company`` **且**
      ``HubRequest`` / ``Task`` 真实记录属于本公司时生成（与对应详情页门禁
      一致）；``request_id`` 常存 HTTP trace id，验证不到真实记录时只显示
      纯文本标识，绝不凭任意字符串造链接。
    """
    scope = _widest_scope(session, principal, "audit", "read")
    if scope is None:
        # 无任何 audit/read 权限：记拒绝审计并渲染 403 页面，不返回任何事件。
        _forbid(
            session,
            principal,
            resource_type="audit",
            attempted_action="read",
            request_id=request_id,
        )

    visible = visible_employee_ids(session, principal, scope)
    filters = parse_audit_filters(
        session,
        event_id=event_id,
        actor=actor,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        created_from=created_from,
        created_to=created_to,
    )
    effective_page_size, cursor, page_errors = parse_pagination(
        before_id=before_id, page_size=page_size
    )
    errors = [*filters.errors, *page_errors]
    result = search_events(
        session,
        visible_ids=visible,
        filters=filters,
        page_size=effective_page_size,
        before_id=cursor,
    )
    # 关联链接与对应运行页面同一门禁（identity/manage/company），且必须验证
    # 本公司真实记录；无权限或无真实记录时只显示纯文本标识。
    can_open_runtime = has_permission(
        session, principal, "identity", "manage", "company"
    )
    rows = build_rows(
        session,
        result.events,
        can_open_runtime=can_open_runtime,
        company_id=principal.company_id,
    )
    last_id = rows[-1]["id"] if rows else None
    next_url = (
        build_page_url(
            echo=filters.echo,
            before_id=int(last_id) if last_id is not None else None,
            page_size=result.page_size,
        )
        if result.has_more and last_id is not None
        else ""
    )
    top_url = (
        build_page_url(echo=filters.echo, page_size=result.page_size)
        if cursor is not None
        else ""
    )
    return _render(
        "audit.html",
        **_page_context(session, principal, title="审计日志", active_nav="audit"),
        rows=rows,
        total_count=result.total_count,
        page_size=result.page_size,
        form_values=filters.echo,
        errors=errors,
        page_size_options=(25, 50, 100, 200),
        next_url=next_url,
        top_url=top_url,
    )


# --- 异常处理注册 -------------------------------------------------------------


def register_admin_exception_handlers(app: FastAPI) -> None:
    """注册管理后台专用的异常处理器（重定向登录页 / 渲染 403 页面）。

    ``AdminForbidden`` → 403 页面：拒绝审计**已在**抛出点（``_forbid`` /
    ``_require_or_forbidden``）随拒绝一起提交，处理器本身不再写审计，只负责渲染，
    因此 403 页面内容与改动前完全一致。

    ``AdminAuthRequired`` → 重定向登录页，**刻意不写审计**（PLAN §12 允许，理由如下）：

    1. **没有可归因的主体**：未登录 / 篡改 / 过期 / 主体失效的请求里没有**已核验**
       的人员，而 ``app.audit.service.record_event`` 要求 ``actor_id`` 必须是已验证
       的实际人员（``None`` 仅用于系统自身发起、确无人员主体的操作）。为一次匿名
       请求写审计会把未经核验的请求伪装成有主体的事件。
    2. **未认证写放大**：该分支对**任何**匿名请求都会触发（含爬虫、健康检查与预取），
       而 ``audit_events`` 是只增不改、数据库触发器强制的表——按请求写事件等于给
       未认证流量一个无界的写放大面，得不偿失。
    3. **无可误读风险**：这里没有写任何业务事件，因此不存在「被误读为业务操作」的
       问题；登录凭据错误仍由 ``admin.login_failed`` 独立记录。

    ``AdminAuthRequired`` 与登录失败都**绝不**记录令牌、cookie 或会话值明文。
    """

    async def _login_required(_request: Request, _exc: Exception) -> RedirectResponse:
        # 不写审计：见本函数 docstring 的三条理由。
        return RedirectResponse(url="/admin/login", status_code=303)

    async def _forbidden(_request: Request, exc: Exception) -> HTMLResponse:
        message = getattr(exc, "message", "无权访问该页面")
        return _render(
            "forbidden.html",
            status_code=403,
            title="无权限",
            message=message,
            principal=None,
        )

    app.add_exception_handler(AdminAuthRequired, _login_required)
    app.add_exception_handler(AdminForbidden, _forbidden)
