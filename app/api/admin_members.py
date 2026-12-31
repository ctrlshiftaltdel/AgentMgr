"""Admin console sub-router for member lifecycle, departments, and Hub tokens (Issue #210).

Mounted onto :data:`app.api.admin.router` (prefix ``/admin``).  Every route
enforces ``identity/manage/company`` via :func:`app.identity.authorization.has_permission`,
records ``admin.deny`` on unauthorized access, enforces strict company
isolation, and delegates mutations to :mod:`app.identity.member_lifecycle` or
:mod:`app.identity.hub_tokens`.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

from fastapi import APIRouter, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_auth import (
    AdminForbidden,
    get_admin_principal,
)
from app.api.deps import get_request_id
from app.audit.service import record_event
from app.db.models.organization import Department, Employee
from app.db.session import get_session
from app.identity.authorization import Principal, has_permission
from app.identity.hub_tokens import (
    MAX_TTL_SECONDS,
    MIN_TTL_SECONDS,
    HubTokenRejectedError,
    issue_token,
    revoke_token,
)
from app.identity.member_lifecycle import (
    MAX_BATCH_IMPORT_ROWS,
    MemberLifecycleError,
    commit_batch_import,
    create_department,
    create_member,
    delete_department,
    disable_member,
    get_member_impact,
    precheck_batch_import,
    remove_member,
    restore_member,
    update_department,
    update_member,
)
from app.identity.models import EmployeeChannelBinding, EmployeeRole, HubToken, Role

__all__ = ["router"]

router = APIRouter(tags=["admin-members"])

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)

_MAX_BIGINT = (1 << 63) - 1
_READ_SCOPES_WIDEST_FIRST: tuple[str, ...] = ("company", "team", "authorized", "own")

_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
}

_HUB_TOKEN_ERROR_MESSAGES: dict[str, str] = {
    "permission_denied": "无权操作 Hub 令牌。",
    "issuer_inactive": "签发人账号非在职状态。",
    "revoker_inactive": "操作人账号非在职状态。",
    "principal_mismatch": "主体组织信息不匹配。",
    "company_inactive": "当前组织未处于激活状态。",
    "target_not_found": "目标成员不存在或不属于当前组织。",
    "target_inactive": "目标成员非在职状态，禁止签发令牌。",
    "cross_company_target": "目标成员不存在或不属于当前组织。",
    "invalid_ttl": f"TTL 必须在 {MIN_TTL_SECONDS} 秒至 {MAX_TTL_SECONDS} 秒（30 天）之间。",
    "invalid_scopes": "范围（scopes）格式无效：需为 1–32 项小写标识符（如 hub.read, hub.write）。",
    "invalid_revocation_reason": "撤销原因必须为小写字母/数字/下划线短标识（且不能为 rotated）。",
    "unknown_token": "未找到该令牌或不属于当前组织。",
    "already_revoked": "该令牌已被撤销。",
    "expired": "该令牌已过期。",
    "concurrent_update": "令牌状态发生并发变更，请刷新后重试。",
}


def _render(
    template_name: str, *, status_code: int = 200, **context: object
) -> HTMLResponse:
    html = _env.get_template(template_name).render(**context)
    return HTMLResponse(
        content=html, status_code=status_code, headers=_SECURITY_HEADERS
    )


@contextmanager
def _unit_of_work(session: Session) -> Iterator[None]:
    try:
        yield
    except Exception:
        session.rollback()
        raise
    else:
        session.commit()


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


def _page_context(
    session: Session,
    principal: Principal,
    *,
    title: str,
    active_nav: str = "",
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
    resource_type: str = "identity",
    attempted_action: str = "manage",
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


def _parse_positive_int(raw: str) -> int | None:
    cleaned = (raw or "").strip()
    if not cleaned or not cleaned.isascii() or not cleaned.isdigit():
        return None
    val = int(cleaned)
    if val < 1 or val > _MAX_BIGINT:
        return None
    return val


def _parse_optional_int(raw: str) -> int | None:
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    val = _parse_positive_int(cleaned)
    if val is None:
        raise MemberLifecycleError(
            "invalid_id", "标识参数必须为有效的正整数。", http_status=422
        )
    return val


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _error_page(
    session: Session,
    principal: Principal,
    exc: MemberLifecycleError,
    *,
    back_url: str = "/admin/employees",
    back_label: str = "返回成员管理",
) -> HTMLResponse:
    return _render(
        "message.html",
        status_code=exc.http_status,
        **_page_context(session, principal, title="操作未完成", active_nav="employees"),
        heading="操作未通过校验",
        detail=exc.message,
        back_url=back_url,
        back_label=back_label,
    )


def _conflict_page(
    session: Session,
    principal: Principal,
    *,
    back_url: str = "/admin/employees",
    back_label: str = "返回成员管理",
) -> HTMLResponse:
    return _render(
        "message.html",
        status_code=409,
        **_page_context(session, principal, title="数据冲突", active_nav="employees"),
        heading="数据发生并发冲突或唯一性冲突",
        detail="目标数据已被并发修改或违反唯一性约束，请刷新页面后重试。",
        back_url=back_url,
        back_label=back_label,
    )


def _parse_batch_csv(csv_text: str) -> list[dict[str, object]]:
    """Parse CSV text with columns ``employee_no,department_name,manager_employee_no,roles``."""
    stripped = (csv_text or "").strip()
    if not stripped:
        return []
    reader = csv.reader(io.StringIO(stripped))
    rows: list[dict[str, object]] = []
    first = True
    for raw in reader:
        if not raw or all(not cell.strip() for cell in raw):
            continue
        if first and raw[0].strip().lower() in {"employee_no", "员工号"}:
            first = False
            continue
        first = False
        emp_no = raw[0].strip() if len(raw) > 0 else ""
        dept_name = raw[1].strip() if len(raw) > 1 else ""
        mgr_no = raw[2].strip() if len(raw) > 2 else ""
        roles_str = raw[3].strip() if len(raw) > 3 else ""
        rows.append(
            {
                "employee_no": emp_no,
                "department_name": dept_name,
                "manager_employee_no": mgr_no,
                "roles": roles_str,
            }
        )
        if len(rows) > MAX_BATCH_IMPORT_ROWS:
            raise MemberLifecycleError(
                "batch_too_large",
                f"单次批量导入最多支持 {MAX_BATCH_IMPORT_ROWS} 行。",
                http_status=422,
            )
    return rows


# --- Members Directory & Create ----------------------------------------------


@router.get("/employees", response_class=HTMLResponse)
def employees_list(
    q: str | None = None,
    status: str | None = None,
    department_id: str | None = None,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    """Members directory with search, filters, lifecycle controls, and role management."""
    _require_identity_manage(
        session,
        principal,
        resource_type="identity",
        attempted_action="manage",
        request_id=request_id,
    )

    now = datetime.now(UTC)
    stmt = select(Employee).where(Employee.company_id == principal.company_id)
    if status in {"active", "inactive", "left"}:
        stmt = stmt.where(Employee.status == status)
    parsed_dept_filter = _parse_positive_int(department_id or "")
    if parsed_dept_filter is not None:
        stmt = stmt.where(Employee.department_id == parsed_dept_filter)
    if q and q.strip():
        escaped_q = _escape_like(q.strip())
        stmt = stmt.where(Employee.employee_no.ilike(f"%{escaped_q}%", escape="\\"))

    employees = session.scalars(stmt.order_by(Employee.id)).all()
    all_company_employees = session.scalars(
        select(Employee)
        .where(Employee.company_id == principal.company_id)
        .order_by(Employee.id)
    ).all()
    emp_by_id = {e.id: e for e in all_company_employees}
    active_managers = [e for e in all_company_employees if e.status == "active"]

    departments = session.scalars(
        select(Department)
        .where(Department.company_id == principal.company_id)
        .order_by(Department.id)
    ).all()
    dept_by_id = {d.id: d for d in departments}

    roles = session.scalars(select(Role).order_by(Role.id)).all()
    role_names = {role.id: role.name for role in roles}
    emp_ids = [e.id for e in employees]

    by_employee_roles: dict[int, list[str]] = {}
    token_counts: dict[int, int] = {}
    binding_counts: dict[int, int] = {}

    if emp_ids:
        granted = session.scalars(
            select(EmployeeRole).where(EmployeeRole.employee_id.in_(emp_ids))
        ).all()
        for link in granted:
            name = role_names.get(link.role_id)
            if name is not None:
                by_employee_roles.setdefault(link.employee_id, []).append(name)

        tok_rows = session.execute(
            select(HubToken.employee_id, func.count())
            .where(
                HubToken.company_id == principal.company_id,
                HubToken.employee_id.in_(emp_ids),
                HubToken.revoked_at.is_(None),
                HubToken.expires_at > now,
            )
            .group_by(HubToken.employee_id)
        ).all()
        token_counts = {int(eid): int(cnt) for eid, cnt in tok_rows}

        bind_rows = session.execute(
            select(EmployeeChannelBinding.employee_id, func.count())
            .where(
                EmployeeChannelBinding.employee_id.in_(emp_ids),
                EmployeeChannelBinding.status == "active",
            )
            .group_by(EmployeeChannelBinding.employee_id)
        ).all()
        binding_counts = {int(eid): int(cnt) for eid, cnt in bind_rows}

    status_counts = {
        "total": len(all_company_employees),
        "active": sum(1 for e in all_company_employees if e.status == "active"),
        "inactive": sum(1 for e in all_company_employees if e.status == "inactive"),
        "left": sum(1 for e in all_company_employees if e.status == "left"),
    }

    rows = [
        {
            "employee": emp,
            "department_name": (
                dept_by_id[emp.department_id].name
                if emp.department_id in dept_by_id
                else "—"
            ),
            "manager_label": (
                _employee_label(emp_by_id.get(emp.manager_id))
                if emp.manager_id is not None
                else "—"
            ),
            "roles": sorted(by_employee_roles.get(emp.id, [])),
            "active_tokens": token_counts.get(emp.id, 0),
            "active_bindings": binding_counts.get(emp.id, 0),
            "is_self": emp.id == principal.employee_id,
        }
        for emp in employees
    ]

    return _render(
        "employees.html",
        **_page_context(
            session, principal, title="成员与角色", active_nav="employees"
        ),
        rows=rows,
        all_roles=[role.name for role in roles],
        departments=departments,
        active_managers=active_managers,
        status_counts=status_counts,
        q_filter=q or "",
        status_filter=status or "",
        department_filter=str(parsed_dept_filter) if parsed_dept_filter else "",
        notice=notice or "",
    )


@router.post("/employees/create")
def employee_create(
    employee_no: str = Form(default=""),
    department_id: str = Form(default=""),
    manager_id: str = Form(default=""),
    roles: list[str] = Form(default=[]),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        attempted_action="create",
        request_id=request_id,
    )
    try:
        dept_id = _parse_optional_int(department_id)
        mgr_id = _parse_optional_int(manager_id)
        with _unit_of_work(session):
            create_member(
                session,
                principal,
                employee_no=employee_no,
                department_id=dept_id,
                manager_id=mgr_id,
                role_names=roles,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(session, principal, exc)
    except IntegrityError:
        return _conflict_page(session, principal)
    return RedirectResponse(url="/admin/employees?notice=created", status_code=303)


# --- Batch Import (Precheck & Commit) ----------------------------------------


@router.get("/employees/import", response_class=HTMLResponse)
def employee_import_form(
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        attempted_action="batch_import",
        request_id=request_id,
    )
    return _render(
        "employee_import.html",
        **_page_context(
            session, principal, title="批量导入成员", active_nav="employees"
        ),
        csv_text="",
        preview=None,
        rows_json="",
    )


@router.post("/employees/import/precheck", response_class=HTMLResponse)
def employee_import_precheck(
    csv_text: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        attempted_action="batch_import_precheck",
        request_id=request_id,
    )
    try:
        parsed_rows = _parse_batch_csv(csv_text)
        preview = precheck_batch_import(session, principal, rows=parsed_rows)
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url="/admin/employees/import",
            back_label="返回批量导入",
        )
    return _render(
        "employee_import.html",
        **_page_context(
            session, principal, title="批量导入预检", active_nav="employees"
        ),
        csv_text=csv_text,
        preview=preview,
        rows_json=json.dumps(parsed_rows, ensure_ascii=False),
    )


@router.post("/employees/import/commit")
def employee_import_commit(
    rows_json: str = Form(default=""),
    mode: str = Form(default="all_or_nothing"),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        attempted_action="batch_import_commit",
        request_id=request_id,
    )
    try:
        try:
            parsed = json.loads(rows_json or "[]")
        except json.JSONDecodeError as exc:
            raise MemberLifecycleError(
                "invalid_import_payload", "导入数据 JSON 解析失败。", http_status=422
            ) from exc
        if not isinstance(parsed, list) or not all(
            isinstance(item, Mapping) for item in parsed
        ):
            raise MemberLifecycleError(
                "invalid_import_payload", "导入数据格式无效。", http_status=422
            )
        if len(parsed) > MAX_BATCH_IMPORT_ROWS:
            raise MemberLifecycleError(
                "batch_too_large",
                f"单次批量导入最多支持 {MAX_BATCH_IMPORT_ROWS} 行。",
                http_status=422,
            )
        with _unit_of_work(session):
            commit_batch_import(
                session,
                principal,
                rows=parsed,
                mode=mode,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url="/admin/employees/import",
            back_label="返回批量导入",
        )
    except IntegrityError:
        return _conflict_page(
            session,
            principal,
            back_url="/admin/employees/import",
            back_label="返回批量导入",
        )
    return RedirectResponse(url="/admin/employees?notice=imported", status_code=303)


# --- Edit / Transfer / Disable / Restore / Remove ----------------------------


@router.get("/employees/{employee_id}/edit", response_class=HTMLResponse)
def employee_edit_form(
    employee_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="edit",
        request_id=request_id,
    )
    target = session.scalar(
        select(Employee).where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
    )
    if target is None:
        return _error_page(
            session,
            principal,
            MemberLifecycleError(
                "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
            ),
        )
    departments = session.scalars(
        select(Department)
        .where(Department.company_id == principal.company_id)
        .order_by(Department.id)
    ).all()
    active_managers = session.scalars(
        select(Employee)
        .where(
            Employee.company_id == principal.company_id,
            Employee.status == "active",
            Employee.id != target.id,
        )
        .order_by(Employee.id)
    ).all()
    active_manager_ids = {m.id for m in active_managers}
    inactive_current_manager: Employee | None = None
    if target.manager_id is not None and target.manager_id not in active_manager_ids:
        mgr = session.get(Employee, target.manager_id)
        if mgr is not None and mgr.company_id == principal.company_id:
            inactive_current_manager = mgr

    all_roles = session.scalars(select(Role).order_by(Role.id)).all()
    current_role_ids = set(
        session.scalars(
            select(EmployeeRole.role_id).where(EmployeeRole.employee_id == target.id)
        ).all()
    )
    return _render(
        "employee_edit.html",
        **_page_context(
            session,
            principal,
            title=f"编辑成员 {target.employee_no}",
            active_nav="employees",
        ),
        target=target,
        departments=departments,
        active_managers=active_managers,
        inactive_current_manager=inactive_current_manager,
        all_roles=all_roles,
        current_role_ids=current_role_ids,
    )


@router.post("/employees/{employee_id}/edit")
def employee_edit_submit(
    employee_id: int,
    department_id: str = Form(default=""),
    manager_id: str = Form(default=""),
    roles: list[str] = Form(default=[]),
    update_roles: str = Form(default="1"),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="edit",
        request_id=request_id,
    )
    try:
        dept_id = _parse_optional_int(department_id)
        mgr_id = _parse_optional_int(manager_id)
        role_arg = roles if update_roles == "1" else None
        with _unit_of_work(session):
            update_member(
                session,
                principal,
                employee_id,
                department_id=dept_id,
                manager_id=mgr_id,
                role_names=role_arg,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(session, principal, exc)
    except IntegrityError:
        return _conflict_page(session, principal)
    return RedirectResponse(url="/admin/employees?notice=updated", status_code=303)


@router.post("/employees/{employee_id}/disable")
def employee_disable_submit(
    employee_id: int,
    reason: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="disable",
        request_id=request_id,
    )
    try:
        with _unit_of_work(session):
            disable_member(
                session,
                principal,
                employee_id,
                reason=reason,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(session, principal, exc)
    except IntegrityError:
        return _conflict_page(session, principal)
    return RedirectResponse(url="/admin/employees?notice=disabled", status_code=303)


@router.post("/employees/{employee_id}/restore")
def employee_restore_submit(
    employee_id: int,
    reason: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="restore",
        request_id=request_id,
    )
    try:
        with _unit_of_work(session):
            restore_member(
                session,
                principal,
                employee_id,
                reason=reason,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(session, principal, exc)
    except IntegrityError:
        return _conflict_page(session, principal)
    return RedirectResponse(url="/admin/employees?notice=restored", status_code=303)


@router.get("/employees/{employee_id}/remove", response_class=HTMLResponse)
def employee_remove_form(
    employee_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="remove",
        request_id=request_id,
    )
    try:
        impact = get_member_impact(session, principal, employee_id)
    except MemberLifecycleError as exc:
        return _error_page(session, principal, exc)

    handover_candidates = session.scalars(
        select(Employee)
        .where(
            Employee.company_id == principal.company_id,
            Employee.status == "active",
            Employee.id != employee_id,
        )
        .order_by(Employee.id)
    ).all()
    return _render(
        "employee_remove.html",
        **_page_context(
            session,
            principal,
            title=f"离职移交与移除 {impact.employee_no}",
            active_nav="employees",
        ),
        impact=impact,
        handover_candidates=handover_candidates,
    )


@router.post("/employees/{employee_id}/remove")
def employee_remove_submit(
    employee_id: int,
    confirm_employee_no: str = Form(default=""),
    reason: str = Form(default=""),
    handover_manager_id: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="employee",
        resource_id=str(employee_id),
        attempted_action="remove",
        request_id=request_id,
    )
    try:
        mgr_id = _parse_optional_int(handover_manager_id)
        with _unit_of_work(session):
            remove_member(
                session,
                principal,
                employee_id,
                confirm_employee_no=confirm_employee_no,
                reason=reason,
                handover_manager_id=mgr_id,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url=f"/admin/employees/{employee_id}/remove",
            back_label="返回离职移交确认",
        )
    except IntegrityError:
        return _conflict_page(
            session,
            principal,
            back_url=f"/admin/employees/{employee_id}/remove",
            back_label="返回离职移交确认",
        )
    return RedirectResponse(url="/admin/employees?notice=removed", status_code=303)


# --- Departments -------------------------------------------------------------


@router.get("/departments", response_class=HTMLResponse)
def departments_list(
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="department",
        attempted_action="list",
        request_id=request_id,
    )
    departments = session.scalars(
        select(Department)
        .where(Department.company_id == principal.company_id)
        .order_by(Department.id)
    ).all()
    dept_by_id = {d.id: d for d in departments}

    emp_counts = dict(
        session.execute(
            select(Employee.department_id, func.count())
            .where(
                Employee.company_id == principal.company_id,
                Employee.department_id.is_not(None),
            )
            .group_by(Employee.department_id)
        ).all()
    )
    child_counts = dict(
        session.execute(
            select(Department.parent_id, func.count())
            .where(
                Department.company_id == principal.company_id,
                Department.parent_id.is_not(None),
            )
            .group_by(Department.parent_id)
        ).all()
    )

    rows = [
        {
            "dept": d,
            "parent_name": dept_by_id[d.parent_id].name
            if d.parent_id in dept_by_id
            else "（顶级部门）",
            "member_count": int(emp_counts.get(d.id, 0)),
            "child_count": int(child_counts.get(d.id, 0)),
        }
        for d in departments
    ]
    return _render(
        "departments.html",
        **_page_context(
            session, principal, title="部门管理", active_nav="departments"
        ),
        rows=rows,
        departments=departments,
        notice=notice or "",
    )


@router.post("/departments/create")
def department_create_submit(
    name: str = Form(default=""),
    parent_id: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="department",
        attempted_action="create",
        request_id=request_id,
    )
    try:
        pid = _parse_optional_int(parent_id)
        with _unit_of_work(session):
            create_department(
                session, principal, name=name, parent_id=pid, request_id=request_id
            )
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    except IntegrityError:
        return _conflict_page(
            session,
            principal,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    return RedirectResponse(url="/admin/departments?notice=created", status_code=303)


@router.post("/departments/{dept_id}/edit")
def department_edit_submit(
    dept_id: int,
    name: str = Form(default=""),
    parent_id: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="department",
        resource_id=str(dept_id),
        attempted_action="edit",
        request_id=request_id,
    )
    try:
        pid = _parse_optional_int(parent_id)
        with _unit_of_work(session):
            update_department(
                session,
                principal,
                dept_id,
                name=name,
                parent_id=pid,
                request_id=request_id,
            )
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    except IntegrityError:
        return _conflict_page(
            session,
            principal,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    return RedirectResponse(url="/admin/departments?notice=updated", status_code=303)


@router.post("/departments/{dept_id}/delete")
def department_delete_submit(
    dept_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="department",
        resource_id=str(dept_id),
        attempted_action="delete",
        request_id=request_id,
    )
    try:
        with _unit_of_work(session):
            delete_department(session, principal, dept_id, request_id=request_id)
    except MemberLifecycleError as exc:
        return _error_page(
            session,
            principal,
            exc,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    except IntegrityError:
        return _conflict_page(
            session,
            principal,
            back_url="/admin/departments",
            back_label="返回部门管理",
        )
    return RedirectResponse(url="/admin/departments?notice=deleted", status_code=303)


# --- Hub Tokens --------------------------------------------------------------


def _render_tokens_page(
    session: Session,
    principal: Principal,
    *,
    status_filter: str = "",
    issued_plaintext: str | None = None,
    issued_token_id: int | None = None,
    error_message: str | None = None,
    notice: str = "",
    status_code: int = 200,
) -> HTMLResponse:
    now = datetime.now(UTC)
    stmt = select(HubToken).where(HubToken.company_id == principal.company_id)
    if status_filter == "active":
        stmt = stmt.where(HubToken.revoked_at.is_(None), HubToken.expires_at > now)
    elif status_filter == "revoked":
        stmt = stmt.where(HubToken.revoked_at.is_not(None))
    elif status_filter == "expired":
        stmt = stmt.where(HubToken.revoked_at.is_(None), HubToken.expires_at <= now)

    tokens = session.scalars(
        stmt.order_by(HubToken.token_id.desc()).limit(200)
    ).all()

    employees = session.scalars(
        select(Employee)
        .where(Employee.company_id == principal.company_id)
        .order_by(Employee.id)
    ).all()
    emp_by_id = {e.id: e for e in employees}
    active_employees = [e for e in employees if e.status == "active"]

    rows = []
    for tok in tokens:
        expires_at = (
            tok.expires_at.replace(tzinfo=UTC)
            if tok.expires_at.tzinfo is None
            else tok.expires_at.astimezone(UTC)
        )
        if tok.revoked_at is not None:
            derived_status = "revoked"
        elif now >= expires_at:
            derived_status = "expired"
        else:
            derived_status = "active"
        rows.append(
            {
                "token": tok,
                "status": derived_status,
                "owner_label": _employee_label(emp_by_id.get(tok.employee_id)),
                "issuer_label": _employee_label(
                    emp_by_id.get(tok.issued_by_employee_id)
                ),
            }
        )

    return _render(
        "tokens.html",
        status_code=status_code,
        **_page_context(
            session, principal, title="Hub 令牌管理", active_nav="tokens"
        ),
        rows=rows,
        active_employees=active_employees,
        status_filter=status_filter,
        issued_plaintext=issued_plaintext,
        issued_token_id=issued_token_id,
        error_message=error_message,
        notice=notice,
        min_ttl=MIN_TTL_SECONDS,
        max_ttl=MAX_TTL_SECONDS,
    )


@router.get("/tokens", response_class=HTMLResponse)
def tokens_list(
    status: str | None = None,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="hub_token",
        attempted_action="list",
        request_id=request_id,
    )
    valid_status = status if status in {"active", "revoked", "expired"} else ""
    return _render_tokens_page(
        session,
        principal,
        status_filter=valid_status,
        notice=notice or "",
    )


@router.post("/tokens/issue", response_class=HTMLResponse)
def tokens_issue(
    employee_id: str = Form(default=""),
    scopes: str = Form(default=""),
    ttl_seconds: str = Form(default="86400"),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="hub_token",
        attempted_action="issue",
        request_id=request_id,
    )
    emp_id = _parse_positive_int(employee_id)
    ttl_val = _parse_positive_int(ttl_seconds)
    if emp_id is None or ttl_val is None:
        return _render_tokens_page(
            session,
            principal,
            error_message="目标成员与有效期（秒）必须为正整数。",
            status_code=422,
        )
    scope_list = [s.strip() for s in scopes.replace("\n", ",").split(",") if s.strip()]
    try:
        with _unit_of_work(session):
            # Lock target employee scoped to principal.company_id so concurrent
            # disable_member/remove_member serializes AND missing/foreign targets
            # return a uniform 404 without leaking cross-company existence/status.
            target_emp = session.scalar(
                select(Employee)
                .where(
                    Employee.id == emp_id,
                    Employee.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if target_emp is None:
                raise HubTokenRejectedError("target_not_found")
            issued = issue_token(
                session,
                principal=principal,
                employee_id=target_emp.id,
                scopes=scope_list,
                ttl=ttl_val,
                request_id=request_id,
            )
    except HubTokenRejectedError as exc:
        if exc.code in {"target_not_found", "cross_company_target"}:
            status_code = 404
        elif exc.code in {"invalid_ttl", "invalid_scopes"}:
            status_code = 422
        else:
            status_code = 409
        return _render_tokens_page(
            session,
            principal,
            error_message=_HUB_TOKEN_ERROR_MESSAGES.get(
                exc.code, f"令牌签发被拒绝（{exc.code}）。"
            ),
            status_code=status_code,
        )
    except IntegrityError:
        return _render_tokens_page(
            session,
            principal,
            error_message="令牌签发发生并发冲突，请刷新后重试。",
            status_code=409,
        )

    return _render_tokens_page(
        session,
        principal,
        issued_plaintext=issued.plaintext_token,
        issued_token_id=issued.token_id,
        notice="issued",
    )


@router.post("/tokens/{token_id}/revoke")
def tokens_revoke(
    token_id: int,
    reason: str = Form(default="admin_revoked"),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="hub_token",
        resource_id=str(token_id),
        attempted_action="revoke",
        request_id=request_id,
    )
    try:
        with _unit_of_work(session):
            revoke_token(
                session,
                principal=principal,
                token_id=token_id,
                reason=reason.strip() or "admin_revoked",
                request_id=request_id,
            )
    except HubTokenRejectedError as exc:
        return _render_tokens_page(
            session,
            principal,
            error_message=_HUB_TOKEN_ERROR_MESSAGES.get(
                exc.code, f"令牌撤销被拒绝（{exc.code}）。"
            ),
            status_code=404 if exc.code == "unknown_token" else 409,
        )
    except IntegrityError:
        return _render_tokens_page(
            session,
            principal,
            error_message="令牌撤销发生并发冲突，请刷新后重试。",
            status_code=409,
        )
    return RedirectResponse(url="/admin/tokens?notice=revoked", status_code=303)
