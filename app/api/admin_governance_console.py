"""Admin console sub-router for Governance Console: Policies, Grants, Decisions,
Delegations, and Service Identities (Issue #212).

Mounted onto :data:`app.api.admin.router` under ``/admin/governance-console``
so it stays cleanly separated from the OAuth-verified ``/admin/governance/...``
decision confirmation endpoints in :mod:`app.api.admin_governance`.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_auth import AdminForbidden, get_admin_principal
from app.api.deps import get_request_id
from app.audit.service import record_event
from app.db.models.organization import Employee
from app.db.session import get_session
from app.governance import grants as gov_grants
from app.governance import policies as gov_policies
from app.governance.errors import GRANT_REVOCATION_REASONS, GovernanceError
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernanceDelegation,
    GovernancePolicyVersion,
    ServiceIdentity,
    ServiceIdentityRole,
)
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal, has_permission
from app.identity.models import Role

__all__ = ["router"]

router = APIRouter(tags=["admin-governance-console"])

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

_VALID_TABS: tuple[str, ...] = (
    "policies",
    "grants",
    "decisions",
    "delegations",
    "service_identities",
)

_DEFAULT_PAGE_SIZE = 50
_MAX_PAGE_SIZE = 200


def _clamp_page(raw: int) -> int:
    return max(1, raw)


def _clamp_page_size(raw: int) -> int:
    return max(1, min(_MAX_PAGE_SIZE, raw))


def _build_console_url(
    *,
    tab: str,
    page: int = 1,
    page_size: int = _DEFAULT_PAGE_SIZE,
    notice: str | None = None,
) -> str:
    params: dict[str, str | int] = {"tab": tab}
    if page > 1:
        params["page"] = page
    if page_size != _DEFAULT_PAGE_SIZE:
        params["page_size"] = page_size
    if notice:
        params["notice"] = notice
    return f"/admin/governance-console?{urlencode(params)}"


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
    active_nav: str = "governance",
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
    resource_type: str = "governance_console",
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


def _message_page(
    session: Session,
    principal: Principal,
    *,
    status_code: int,
    title: str,
    heading: str,
    detail: str,
    tab: str = "policies",
    page: int = 1,
    page_size: int = _DEFAULT_PAGE_SIZE,
) -> HTMLResponse:
    return _render(
        "message.html",
        status_code=status_code,
        **_page_context(session, principal, title=title, active_nav="governance"),
        heading=heading,
        detail=detail,
        back_url=_build_console_url(tab=tab, page=page, page_size=page_size),
        back_label="返回策略与授权治理",
    )


# --- Governance Console View -------------------------------------------------


@router.get("/governance-console", response_class=HTMLResponse)
def governance_console_view(
    tab: str = "policies",
    page: int = 1,
    page_size: int = _DEFAULT_PAGE_SIZE,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="governance_console",
        attempted_action="read",
        request_id=request_id,
    )

    active_tab = tab if tab in _VALID_TABS else "policies"
    company_id = principal.company_id
    eff_page_size = _clamp_page_size(page_size)
    req_page = _clamp_page(page)

    policy_rows: list[GovernancePolicyVersion] = []
    grant_rows: list[ExecutionGrant] = []
    decision_rows: list[GovernanceDecisionRecord] = []
    delegation_rows: list[dict[str, object]] = []
    service_identity_rows: list[dict[str, object]] = []
    total_count = 0

    if active_tab == "policies":
        total_count = int(
            session.scalar(
                select(func.count())
                .select_from(GovernancePolicyVersion)
                .where(GovernancePolicyVersion.company_id == company_id)
            )
            or 0
        )
    elif active_tab == "grants":
        total_count = int(
            session.scalar(
                select(func.count())
                .select_from(ExecutionGrant)
                .where(ExecutionGrant.company_id == company_id)
            )
            or 0
        )
    elif active_tab == "decisions":
        total_count = int(
            session.scalar(
                select(func.count())
                .select_from(GovernanceDecisionRecord)
                .where(GovernanceDecisionRecord.company_id == company_id)
            )
            or 0
        )
    elif active_tab == "delegations":
        total_count = int(
            session.scalar(
                select(func.count())
                .select_from(GovernanceDelegation)
                .where(GovernanceDelegation.company_id == company_id)
            )
            or 0
        )
    elif active_tab == "service_identities":
        total_count = int(
            session.scalar(
                select(func.count())
                .select_from(ServiceIdentity)
                .where(ServiceIdentity.company_id == company_id)
            )
            or 0
        )

    total_pages = max(1, (total_count + eff_page_size - 1) // eff_page_size)
    eff_page = min(req_page, total_pages)
    offset = (eff_page - 1) * eff_page_size

    if active_tab == "policies":
        policy_rows = list(
            session.scalars(
                select(GovernancePolicyVersion)
                .where(GovernancePolicyVersion.company_id == company_id)
                .order_by(
                    GovernancePolicyVersion.policy_set_id.asc(),
                    GovernancePolicyVersion.id.desc(),
                )
                .offset(offset)
                .limit(eff_page_size)
            ).all()
        )
        page_count = len(policy_rows)
    elif active_tab == "grants":
        grant_rows = list(
            session.scalars(
                select(ExecutionGrant)
                .where(ExecutionGrant.company_id == company_id)
                .order_by(ExecutionGrant.id.desc())
                .offset(offset)
                .limit(eff_page_size)
            ).all()
        )
        page_count = len(grant_rows)
    elif active_tab == "decisions":
        decision_rows = list(
            session.scalars(
                select(GovernanceDecisionRecord)
                .where(GovernanceDecisionRecord.company_id == company_id)
                .order_by(GovernanceDecisionRecord.id.desc())
                .offset(offset)
                .limit(eff_page_size)
            ).all()
        )
        page_count = len(decision_rows)
    elif active_tab == "delegations":
        delegations = session.scalars(
            select(GovernanceDelegation)
            .where(GovernanceDelegation.company_id == company_id)
            .order_by(GovernanceDelegation.id.desc())
            .offset(offset)
            .limit(eff_page_size)
        ).all()
        emp_ids = {d.delegator_employee_id for d in delegations} | {
            d.delegatee_employee_id
            for d in delegations
            if d.delegatee_employee_id is not None
        }
        emp_map = {
            e.id: e
            for e in session.scalars(
                select(Employee).where(
                    Employee.company_id == company_id,
                    Employee.id.in_(emp_ids) if emp_ids else False,
                )
            ).all()
        }
        svc_ids = {
            d.delegatee_service_identity_id
            for d in delegations
            if d.delegatee_service_identity_id is not None
        }
        svc_map = {
            s.id: s
            for s in session.scalars(
                select(ServiceIdentity).where(
                    ServiceIdentity.company_id == company_id,
                    ServiceIdentity.id.in_(svc_ids) if svc_ids else False,
                )
            ).all()
        }
        for d in delegations:
            if d.delegatee_employee_id is not None:
                delegatee_label = _employee_label(emp_map.get(d.delegatee_employee_id))
            elif d.delegatee_service_identity_id is not None:
                svc = svc_map.get(d.delegatee_service_identity_id)
                delegatee_label = (
                    f"svc:{svc.name}"
                    if svc is not None
                    else f"svc#{d.delegatee_service_identity_id}"
                )
            else:
                delegatee_label = "—"
            delegation_rows.append(
                {
                    "delegation": d,
                    "delegator_label": _employee_label(
                        emp_map.get(d.delegator_employee_id)
                    ),
                    "delegatee_label": delegatee_label,
                }
            )
        page_count = len(delegation_rows)
    else:
        identities = session.scalars(
            select(ServiceIdentity)
            .where(ServiceIdentity.company_id == company_id)
            .order_by(ServiceIdentity.id.desc())
            .offset(offset)
            .limit(eff_page_size)
        ).all()
        owner_ids = {s.owner_employee_id for s in identities}
        owner_map = {
            e.id: e
            for e in session.scalars(
                select(Employee).where(
                    Employee.company_id == company_id,
                    Employee.id.in_(owner_ids) if owner_ids else False,
                )
            ).all()
        }
        si_ids = [s.id for s in identities]
        roles_by_si: dict[int, list[str]] = {}
        if si_ids:
            role_name_by_id = {
                r.id: r.name for r in session.scalars(select(Role)).all()
            }
            for link in session.scalars(
                select(ServiceIdentityRole).where(
                    ServiceIdentityRole.service_identity_id.in_(si_ids)
                )
            ).all():
                rname = role_name_by_id.get(link.role_id)
                if rname:
                    roles_by_si.setdefault(link.service_identity_id, []).append(rname)
        for si in identities:
            service_identity_rows.append(
                {
                    "identity": si,
                    "owner_label": _employee_label(owner_map.get(si.owner_employee_id)),
                    "roles": sorted(roles_by_si.get(si.id, [])),
                }
            )
        page_count = len(service_identity_rows)

    prev_url = (
        _build_console_url(tab=active_tab, page=eff_page - 1, page_size=eff_page_size)
        if eff_page > 1
        else ""
    )
    next_url = (
        _build_console_url(tab=active_tab, page=eff_page + 1, page_size=eff_page_size)
        if eff_page < total_pages
        else ""
    )

    return _render(
        "governance_console.html",
        **_page_context(
            session, principal, title="策略与授权治理", active_nav="governance"
        ),
        active_tab=active_tab,
        policy_rows=policy_rows,
        grant_rows=grant_rows,
        decision_rows=decision_rows,
        delegation_rows=delegation_rows,
        service_identity_rows=service_identity_rows,
        revocation_reasons=sorted(GRANT_REVOCATION_REASONS),
        page=eff_page,
        page_size=eff_page_size,
        page_count=page_count,
        total_count=total_count,
        total_pages=total_pages,
        prev_url=prev_url,
        next_url=next_url,
        notice=notice or "",
    )


# --- Policy Publish & Rollback -----------------------------------------------


@router.post("/governance-console/policies/{policy_version_id}/publish")
def policy_publish_submit(
    policy_version_id: int,
    page: int = Form(default=1),
    page_size: int = Form(default=_DEFAULT_PAGE_SIZE),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="governance_policy_version",
        resource_id=str(policy_version_id),
        attempted_action="publish",
        request_id=request_id,
    )

    eff_page = _clamp_page(page)
    eff_page_size = _clamp_page_size(page_size)

    try:
        with _unit_of_work(session):
            row = session.scalar(
                select(GovernancePolicyVersion).where(
                    GovernancePolicyVersion.id == policy_version_id,
                    GovernancePolicyVersion.company_id == principal.company_id,
                )
            )
            if row is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到策略版本",
                    heading="未找到该策略版本",
                    detail="目标策略版本不存在或不属于当前组织。",
                    tab="policies",
                    page=eff_page,
                    page_size=eff_page_size,
                )
            gov_principal = resolve_employee_principal(
                session,
                principal.employee_id,
                identity_assurance="verified_session",
            )
            gov_policies.publish(
                session,
                policy_version_id=row.id,
                principal=gov_principal,
            )
    except GovernanceError as exc:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="策略发布失败",
            heading="策略发布未通过校验",
            detail=f"策略发布被系统拒绝（{exc.reason_code}）。",
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="策略版本发生并发修改",
            detail="请刷新页面后重试。",
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
        )

    return RedirectResponse(
        url=_build_console_url(
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
            notice="published",
        ),
        status_code=303,
    )


@router.post("/governance-console/policies/{policy_set_id}/rollback")
def policy_rollback_submit(
    policy_set_id: str,
    target_version: str = Form(default=""),
    page: int = Form(default=1),
    page_size: int = Form(default=_DEFAULT_PAGE_SIZE),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="governance_policy_version",
        resource_id=policy_set_id,
        attempted_action="rollback",
        request_id=request_id,
    )

    eff_page = _clamp_page(page)
    eff_page_size = _clamp_page_size(page_size)

    cleaned_target = target_version.strip()
    if not cleaned_target:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="校验失败",
            heading="缺少目标版本号",
            detail="回滚操作必须指定有效的语义化目标版本号（例如 1.0.0）。",
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
        )

    try:
        with _unit_of_work(session):
            target = gov_policies.get_version(
                session,
                policy_set_id,
                cleaned_target,
                company_id=principal.company_id,
            )
            if target is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到策略版本",
                    heading="未找到目标回滚版本",
                    detail="目标策略集或版本不存在或不属于当前组织。",
                    tab="policies",
                    page=eff_page,
                    page_size=eff_page_size,
                )
            gov_principal = resolve_employee_principal(
                session,
                principal.employee_id,
                identity_assurance="verified_session",
            )
            gov_policies.rollback(
                session,
                principal=gov_principal,
                policy_set_id=policy_set_id,
                target_version=cleaned_target,
            )
    except GovernanceError as exc:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="策略回滚失败",
            heading="策略回滚未通过校验",
            detail=f"策略回滚被系统拒绝（{exc.reason_code}）。",
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="策略版本发生并发修改",
            detail="请刷新页面后重试。",
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
        )

    return RedirectResponse(
        url=_build_console_url(
            tab="policies",
            page=eff_page,
            page_size=eff_page_size,
            notice="rolled_back",
        ),
        status_code=303,
    )


# --- Grant Revoke ------------------------------------------------------------


@router.post("/governance-console/grants/{grant_id}/revoke")
def grant_revoke_submit(
    grant_id: str,
    reason_code: str = Form(default="manual_revoke"),
    page: int = Form(default=1),
    page_size: int = Form(default=_DEFAULT_PAGE_SIZE),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="execution_grant",
        resource_id=grant_id,
        attempted_action="revoke",
        request_id=request_id,
    )

    eff_page = _clamp_page(page)
    eff_page_size = _clamp_page_size(page_size)

    cleaned_reason = reason_code.strip() or "manual_revoke"
    if cleaned_reason not in GRANT_REVOCATION_REASONS:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="校验失败",
            heading="撤销原因代码无效",
            detail="请从系统预定义的授权撤销原因列表中选择。",
            tab="grants",
            page=eff_page,
            page_size=eff_page_size,
        )

    try:
        with _unit_of_work(session):
            grant = session.scalar(
                select(ExecutionGrant)
                .where(
                    ExecutionGrant.grant_id == grant_id,
                    ExecutionGrant.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if grant is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到授权",
                    heading="未找到该执行授权",
                    detail="目标执行授权不存在或不属于当前组织。",
                    tab="grants",
                    page=eff_page,
                    page_size=eff_page_size,
                )
            gov_principal = resolve_employee_principal(
                session,
                principal.employee_id,
                identity_assurance="verified_session",
            )
            gov_grants.revoke_grant(
                session,
                grant_id=grant.grant_id,
                reason_code=cleaned_reason,
                principal=gov_principal,
            )
    except GovernanceError as exc:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="授权撤销失败",
            heading="执行授权撤销未通过校验",
            detail=f"授权撤销被系统拒绝（{exc.reason_code}）。",
            tab="grants",
            page=eff_page,
            page_size=eff_page_size,
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="授权状态发生并发修改",
            detail="请刷新页面后重试。",
            tab="grants",
            page=eff_page,
            page_size=eff_page_size,
        )

    return RedirectResponse(
        url=_build_console_url(
            tab="grants",
            page=eff_page,
            page_size=eff_page_size,
            notice="grant_revoked",
        ),
        status_code=303,
    )


# --- Delegation Revoke -------------------------------------------------------


@router.post("/governance-console/delegations/{delegation_row_id}/revoke")
def delegation_revoke_submit(
    delegation_row_id: int,
    reason: str = Form(default="admin_revoked"),
    page: int = Form(default=1),
    page_size: int = Form(default=_DEFAULT_PAGE_SIZE),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="governance_delegation",
        resource_id=str(delegation_row_id),
        attempted_action="revoke",
        request_id=request_id,
    )

    eff_page = _clamp_page(page)
    eff_page_size = _clamp_page_size(page_size)

    cleaned_reason = reason.strip() or "admin_revoked"
    if len(cleaned_reason) > 200:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="校验失败",
            heading="撤销说明过长",
            detail="撤销原因长度不得超过 200 个字符。",
            tab="delegations",
            page=eff_page,
            page_size=eff_page_size,
        )

    try:
        with _unit_of_work(session):
            actor = session.scalar(
                select(Employee)
                .where(
                    Employee.id == principal.employee_id,
                    Employee.company_id == principal.company_id,
                )
                .execution_options(populate_existing=True)
            )
            if actor is None or actor.status != "active" or not has_permission(
                session, principal, "identity", "manage", "company"
            ):
                _forbid(
                    session,
                    principal,
                    resource_type="governance_delegation",
                    resource_id=str(delegation_row_id),
                    attempted_action="revoke",
                    request_id=request_id,
                )

            delegation = session.scalar(
                select(GovernanceDelegation)
                .where(
                    GovernanceDelegation.id == delegation_row_id,
                    GovernanceDelegation.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if delegation is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到委派记录",
                    heading="未找到该委派授权",
                    detail="目标委派记录不存在或不属于当前组织。",
                    tab="delegations",
                    page=eff_page,
                    page_size=eff_page_size,
                )
            if delegation.status != "active":
                return _message_page(
                    session,
                    principal,
                    status_code=409,
                    title="状态不允许",
                    heading="仅可撤销处于激活状态的委派",
                    detail=f"当前委派状态为 {delegation.status}，无法重复撤销。",
                    tab="delegations",
                    page=eff_page,
                    page_size=eff_page_size,
                )

            now = datetime.now(UTC)
            delegation.status = "revoked"
            delegation.revoked_at = now
            delegation.reason = cleaned_reason
            session.flush()
            record_event(
                session,
                actor_id=principal.employee_id,
                action="governance.delegation.revoked",
                resource_type="governance_delegation",
                resource_id=delegation.delegation_id or f"dlg_{delegation.id}",
                request_id=request_id,
                details={
                    "delegation_row_id": delegation.id,
                    "company_id": delegation.company_id,
                    "reason": cleaned_reason,
                },
            )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="委派记录发生并发修改",
            detail="请刷新页面后重试。",
            tab="delegations",
            page=eff_page,
            page_size=eff_page_size,
        )

    return RedirectResponse(
        url=_build_console_url(
            tab="delegations",
            page=eff_page,
            page_size=eff_page_size,
            notice="delegation_revoked",
        ),
        status_code=303,
    )
