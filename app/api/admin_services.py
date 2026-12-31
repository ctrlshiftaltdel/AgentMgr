"""Admin console sub-router for Service Catalog governance (Issue #212).

Mounted onto :data:`app.api.admin.router` (prefix ``/admin``). Every route
enforces ``identity/manage/company``, records ``admin.deny`` on unauthorized
access, enforces fail-closed company isolation on service visibility, protects
multi-company shared services from single-company mutations (409 Conflict), and
delegates lifecycle state transitions to :mod:`app.dispatch.catalog.lifecycle`.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NoReturn

from fastapi import APIRouter, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_auth import AdminForbidden, get_admin_principal
from app.api.deps import get_request_id
from app.audit.models import AuditEvent
from app.audit.service import record_event
from app.db.models.organization import Employee
from app.db.session import get_session
from app.dispatch.catalog.contract import HEALTH_STATUSES
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.lifecycle import (
    publish_capability,
    publish_service,
    remove_capability,
    remove_service,
    resume_capability,
    resume_service,
    suspend_capability,
    suspend_service,
    update_service_health,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.identity.authorization import Principal, has_permission

__all__ = ["router"]

router = APIRouter(tags=["admin-services"])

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

_LIFECYCLE_STATUSES: tuple[str, ...] = (
    "REGISTERED",
    "VERIFIED",
    "PUBLISHED",
    "SUSPENDED",
    "REMOVED",
)

_CATALOG_ERROR_MESSAGES: dict[str, str] = {
    "service_not_found": "未找到该服务或不属于当前组织。",
    "capability_not_found": "未找到该能力或不属于当前服务。",
    "invalid_state_transition": "当前生命周期状态不允许执行该操作。",
    "contract_hash_mismatch": "契约哈希校验不一致，拒绝发布或恢复。",
    "service_not_published": "所属服务尚未发布，无法发布该能力。",
    "capability_already_published": "该能力已处于发布状态。",
    "service_already_published": "该服务已处于发布状态。",
    "invalid_health_status": "健康状态取值无效。",
    "invalid_declaration": "声明内容未通过校验。",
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
    active_nav: str = "services",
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
    resource_type: str = "dispatch_service",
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


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _message_page(
    session: Session,
    principal: Principal,
    *,
    status_code: int,
    title: str,
    heading: str,
    detail: str,
    back_url: str = "/admin/services",
    back_label: str = "返回服务治理",
) -> HTMLResponse:
    return _render(
        "message.html",
        status_code=status_code,
        **_page_context(session, principal, title=title, active_nav="services"),
        heading=heading,
        detail=detail,
        back_url=back_url,
        back_label=back_label,
    )


def _catalog_error_status(code: str) -> int:
    if code in {"service_not_found", "capability_not_found"}:
        return 404
    if code in {
        "invalid_state_transition",
        "contract_hash_mismatch",
        "service_not_published",
        "capability_already_published",
        "service_already_published",
    }:
        return 409
    return 422


def _service_company_ids(session: Session, service_id: int) -> set[int]:
    rows = session.scalars(
        select(DispatchServiceCompany.company_id).where(
            DispatchServiceCompany.service_id == service_id
        )
    ).all()
    return {int(cid) for cid in rows}


def _service_registrar_company_id(session: Session, service_key: str) -> int | None:
    evt = session.scalar(
        select(AuditEvent)
        .where(
            AuditEvent.action == "dispatch.service.registered",
            AuditEvent.resource_type == "dispatch_service",
            AuditEvent.resource_id == service_key,
        )
        .order_by(AuditEvent.id.asc())
        .limit(1)
    )
    if evt is None or evt.actor_id is None:
        return None
    actor = session.get(Employee, evt.actor_id)
    return int(actor.company_id) if actor is not None else None


def _is_service_visible(
    session: Session,
    service: DispatchService,
    company_id: int,
    *,
    service_companies: set[int] | None = None,
) -> tuple[bool, set[int]]:
    """Fail-closed visibility: company is explicitly bound, OR unbound and registered by this company."""
    companies = (
        service_companies
        if service_companies is not None
        else _service_company_ids(session, service.id)
    )
    if company_id in companies:
        return True, companies
    if not companies:
        reg_company = _service_registrar_company_id(session, service.service_key)
        if reg_company == company_id:
            return True, companies
    return False, companies


def _lock_and_authorize_service_write(
    session: Session,
    principal: Principal,
    service_id: int,
    *,
    request_id: str | None,
    attempted_action: str,
) -> tuple[DispatchService | None, HTMLResponse | None]:
    """Lock service row, re-verify actor active/permission, check visibility and shared-service guard."""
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
            resource_type="dispatch_service",
            resource_id=str(service_id),
            attempted_action=attempted_action,
            request_id=request_id,
        )

    service = session.scalar(
        select(DispatchService)
        .where(DispatchService.id == service_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if service is None:
        return None, _message_page(
            session,
            principal,
            status_code=404,
            title="未找到服务",
            heading="未找到该服务",
            detail="目标服务不存在或不属于当前组织。",
        )

    visible, companies = _is_service_visible(session, service, principal.company_id)
    if not visible:
        return None, _message_page(
            session,
            principal,
            status_code=404,
            title="未找到服务",
            heading="未找到该服务",
            detail="目标服务不存在或不属于当前组织。",
        )

    # Protect multi-company shared services from single-company mutations
    if any(cid != principal.company_id for cid in companies):
        return None, _message_page(
            session,
            principal,
            status_code=409,
            title="跨组织共享服务保护",
            heading="禁止单组织管理员修改多组织共享服务",
            detail="该服务已发布至多个组织，为避免影响其他组织运行，禁止在单组织后台直接变更其生命周期或健康状态。",
            back_url=f"/admin/services/{service.id}",
            back_label="返回服务详情",
        )

    return service, None


# --- Routes: Service List & Detail -------------------------------------------


@router.get("/services", response_class=HTMLResponse)
def services_list(
    status: str | None = None,
    q: str | None = None,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="dispatch_service",
        attempted_action="list",
        request_id=request_id,
    )

    stmt = select(DispatchService)
    if status in _LIFECYCLE_STATUSES:
        stmt = stmt.where(DispatchService.lifecycle_status == status)
    if q and q.strip():
        escaped = _escape_like(q.strip())
        stmt = stmt.where(
            DispatchService.service_key.ilike(f"%{escaped}%", escape="\\")
            | DispatchService.name.ilike(f"%{escaped}%", escape="\\")
        )

    all_candidates = session.scalars(stmt.order_by(DispatchService.id.desc())).all()
    candidate_ids = [s.id for s in all_candidates]

    companies_by_service: dict[int, set[int]] = {}
    cap_counts: dict[int, int] = {}
    if candidate_ids:
        for svc_id, cid in session.execute(
            select(
                DispatchServiceCompany.service_id,
                DispatchServiceCompany.company_id,
            ).where(DispatchServiceCompany.service_id.in_(candidate_ids))
        ).all():
            companies_by_service.setdefault(int(svc_id), set()).add(int(cid))

        for cap in session.scalars(
            select(DispatchCapability).where(
                DispatchCapability.service_id.in_(candidate_ids)
            )
        ).all():
            cap_counts[cap.service_id] = cap_counts.get(cap.service_id, 0) + 1

    rows = []
    status_counts = {st: 0 for st in _LIFECYCLE_STATUSES}
    for svc in all_candidates:
        visible, bound_companies = _is_service_visible(
            session,
            svc,
            principal.company_id,
            service_companies=companies_by_service.get(svc.id, set()),
        )
        if not visible:
            continue
        if svc.lifecycle_status in status_counts:
            status_counts[svc.lifecycle_status] += 1
        rows.append(
            {
                "service": svc,
                "capability_count": cap_counts.get(svc.id, 0),
                "is_shared": any(cid != principal.company_id for cid in bound_companies),
                "bound_company_count": len(bound_companies),
            }
        )

    return _render(
        "services.html",
        **_page_context(session, principal, title="服务治理", active_nav="services"),
        rows=rows,
        status_counts=status_counts,
        statuses=_LIFECYCLE_STATUSES,
        status_filter=status or "",
        q_filter=q or "",
        notice=notice or "",
    )


@router.get("/services/{service_id}", response_class=HTMLResponse)
def service_detail(
    service_id: int,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="dispatch_service",
        resource_id=str(service_id),
        attempted_action="read",
        request_id=request_id,
    )

    service = session.get(DispatchService, service_id)
    if service is None:
        return _message_page(
            session,
            principal,
            status_code=404,
            title="未找到服务",
            heading="未找到该服务",
            detail="目标服务不存在或不属于当前组织。",
        )
    visible, companies = _is_service_visible(session, service, principal.company_id)
    if not visible:
        return _message_page(
            session,
            principal,
            status_code=404,
            title="未找到服务",
            heading="未找到该服务",
            detail="目标服务不存在或不属于当前组织。",
        )

    is_shared = any(cid != principal.company_id for cid in companies)
    capabilities = session.scalars(
        select(DispatchCapability)
        .where(DispatchCapability.service_id == service.id)
        .order_by(DispatchCapability.id)
    ).all()
    cap_ids = [c.id for c in capabilities]
    cap_companies_map: dict[int, set[int]] = {}
    if cap_ids:
        for cap_id, cid in session.execute(
            select(
                DispatchCapabilityCompany.capability_id,
                DispatchCapabilityCompany.company_id,
            ).where(DispatchCapabilityCompany.capability_id.in_(cap_ids))
        ).all():
            cap_companies_map.setdefault(int(cap_id), set()).add(int(cid))

    cap_rows = [
        {
            "capability": cap,
            "is_shared": any(
                cid != principal.company_id
                for cid in cap_companies_map.get(cap.id, set())
            ),
            "bound_company_count": len(cap_companies_map.get(cap.id, set())),
        }
        for cap in capabilities
    ]

    return _render(
        "service_detail.html",
        **_page_context(
            session,
            principal,
            title=f"服务详情 · {service.service_key}",
            active_nav="services",
        ),
        service=service,
        is_shared=is_shared,
        bound_company_count=len(companies),
        cap_rows=cap_rows,
        health_statuses=sorted(HEALTH_STATUSES),
        notice=notice or "",
    )


# --- Routes: Service Lifecycle Actions ---------------------------------------


@router.post("/services/{service_id}/{action}")
def service_lifecycle_action(
    service_id: int,
    action: str,
    reason: str = Form(default=""),
    health_status: str = Form(default=""),
    expected_contract_hash: str = Form(default=""),
    observed_contract_hash: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    if action not in {"verify", "publish", "suspend", "resume", "remove", "health"}:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="无效操作",
            heading="不支持的服务治理操作",
            detail="允许的操作包括：verify、publish、suspend、resume、remove、health。",
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )

    _require_identity_manage(
        session,
        principal,
        resource_type="dispatch_service",
        resource_id=str(service_id),
        attempted_action=action,
        request_id=request_id,
    )

    try:
        with _unit_of_work(session):
            service, error_resp = _lock_and_authorize_service_write(
                session,
                principal,
                service_id,
                request_id=request_id,
                attempted_action=action,
            )
            if error_resp is not None or service is None:
                return error_resp  # type: ignore[return-value]

            if action == "verify":
                verify_service(session, service.id, actor_id=principal.employee_id)
            elif action == "publish":
                publish_service(
                    session,
                    service.id,
                    approver_employee_id=principal.employee_id,
                    company_ids=[principal.company_id],
                    expected_contract_hash=expected_contract_hash.strip()
                    or service.contract_hash,
                )
            elif action == "suspend":
                suspend_service(
                    session,
                    service.id,
                    actor_id=principal.employee_id,
                    reason=reason.strip() or "admin_suspended",
                )
            elif action == "resume":
                resume_service(
                    session,
                    service.id,
                    actor_id=principal.employee_id,
                    observed_contract_hash=observed_contract_hash.strip()
                    or service.contract_hash,
                )
            elif action == "remove":
                remove_service(session, service.id, actor_id=principal.employee_id)
            elif action == "health":
                cleaned_health = health_status.strip()
                if cleaned_health not in HEALTH_STATUSES:
                    return _message_page(
                        session,
                        principal,
                        status_code=422,
                        title="校验失败",
                        heading="健康状态取值无效",
                        detail="允许的健康状态为：healthy、degraded、unhealthy、unknown。",
                        back_url=f"/admin/services/{service.id}",
                        back_label="返回服务详情",
                    )
                update_service_health(
                    session,
                    service.id,
                    health_status=cleaned_health,
                    actor_id=principal.employee_id,
                    reason=reason.strip() or "admin_health_update",
                )
    except CatalogError as exc:
        return _message_page(
            session,
            principal,
            status_code=_catalog_error_status(exc.code),
            title="操作未完成",
            heading="服务治理操作未通过校验",
            detail=_CATALOG_ERROR_MESSAGES.get(
                exc.code, f"服务治理操作被拒绝（{exc.code}）。"
            ),
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="数据冲突",
            heading="服务状态发生并发冲突",
            detail="目标服务已被并发修改，请刷新页面后重试。",
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )

    return RedirectResponse(
        url=f"/admin/services/{service_id}?notice={action}", status_code=303
    )


# --- Routes: Capability Lifecycle Actions ------------------------------------


@router.post("/services/{service_id}/capabilities/{capability_id}/{action}")
def capability_lifecycle_action(
    service_id: int,
    capability_id: int,
    action: str,
    reason: str = Form(default=""),
    expected_contract_hash: str = Form(default=""),
    observed_contract_hash: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    if action not in {"verify", "publish", "suspend", "resume", "remove"}:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="无效操作",
            heading="不支持的能力治理操作",
            detail="允许的操作包括：verify、publish、suspend、resume、remove。",
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )

    _require_identity_manage(
        session,
        principal,
        resource_type="dispatch_capability",
        resource_id=str(capability_id),
        attempted_action=action,
        request_id=request_id,
    )

    try:
        with _unit_of_work(session):
            service, error_resp = _lock_and_authorize_service_write(
                session,
                principal,
                service_id,
                request_id=request_id,
                attempted_action=f"capability.{action}",
            )
            if error_resp is not None or service is None:
                return error_resp  # type: ignore[return-value]

            cap = session.scalar(
                select(DispatchCapability)
                .where(
                    DispatchCapability.id == capability_id,
                    DispatchCapability.service_id == service.id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if cap is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到能力",
                    heading="未找到该能力",
                    detail="目标能力不存在或不属于当前服务。",
                    back_url=f"/admin/services/{service.id}",
                    back_label="返回服务详情",
                )

            cap_companies = {
                int(cid)
                for cid in session.scalars(
                    select(DispatchCapabilityCompany.company_id).where(
                        DispatchCapabilityCompany.capability_id == cap.id
                    )
                ).all()
            }
            if any(cid != principal.company_id for cid in cap_companies):
                return _message_page(
                    session,
                    principal,
                    status_code=409,
                    title="跨组织共享能力保护",
                    heading="禁止单组织管理员修改多组织共享能力",
                    detail="该能力已发布至多个组织，禁止在单组织后台直接变更其生命周期。",
                    back_url=f"/admin/services/{service.id}",
                    back_label="返回服务详情",
                )

            if action == "verify":
                verify_capability(session, cap.id, actor_id=principal.employee_id)
            elif action == "publish":
                publish_capability(
                    session,
                    cap.id,
                    approver_employee_id=principal.employee_id,
                    company_ids=[principal.company_id],
                    expected_contract_hash=expected_contract_hash.strip()
                    or cap.tool_contract_hash,
                )
            elif action == "suspend":
                suspend_capability(
                    session,
                    cap.id,
                    actor_id=principal.employee_id,
                    reason=reason.strip() or "admin_suspended",
                )
            elif action == "resume":
                resume_capability(
                    session,
                    cap.id,
                    actor_id=principal.employee_id,
                    observed_contract_hash=observed_contract_hash.strip()
                    or cap.tool_contract_hash,
                )
            elif action == "remove":
                remove_capability(session, cap.id, actor_id=principal.employee_id)
    except CatalogError as exc:
        return _message_page(
            session,
            principal,
            status_code=_catalog_error_status(exc.code),
            title="操作未完成",
            heading="能力治理操作未通过校验",
            detail=_CATALOG_ERROR_MESSAGES.get(
                exc.code, f"能力治理操作被拒绝（{exc.code}）。"
            ),
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="数据冲突",
            heading="能力状态发生并发冲突",
            detail="目标能力已被并发修改，请刷新页面后重试。",
            back_url=f"/admin/services/{service_id}",
            back_label="返回服务详情",
        )

    return RedirectResponse(
        url=f"/admin/services/{service_id}?notice=cap_{action}", status_code=303
    )
