"""Admin console sub-router for Requests, Plans, Online Handoffs, and Tasks (Issue #212).

Mounted onto :data:`app.api.admin.router` (prefix ``/admin``). Every route
enforces ``identity/manage/company``, records ``admin.deny`` on unauthorized
access, enforces strict ``company_id`` isolation, and delegates task mutations
(cancel / escalate) to :mod:`app.tasks.service`.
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
from app.governance.errors import GovernanceError
from app.governance.models import ExecutionGrant
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal, has_permission
from app.plans.models import (
    ClarificationQuestion,
    HubRequest,
    OnlineHandoff,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.tasks._service.core import _ESCALATABLE_STATES
from app.tasks.errors import TaskError, TaskStateConflict
from app.tasks.models import (
    TASK_ACTIVE_STATES,
    TASK_STATES,
    Task,
    TaskAttempt,
    TaskConfirmation,
    TaskEvent,
    TaskLease,
)
from app.tasks.service import escalate_task, request_cancel

__all__ = ["router"]

router = APIRouter(tags=["admin-runtime"])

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

_REQUEST_STATUSES: tuple[str, ...] = (
    "accepted",
    "awaiting_input",
    "in_progress",
    "completed",
    "failed",
    "cancelled",
)

# Exact domain cancelable states from app.tasks.state_machine (T03/T09/T13/T17/T21/T24/T32/T39/T47)
_CANCELABLE_STATES: frozenset[str] = frozenset(
    {
        "draft",
        "evaluated",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
        "queued",
        "dispatched",
        "running",
        "verifying",
    }
)


def _can_admin_escalate(session: Session, task: Task) -> bool:
    """Return whether a human admin without a worker lease can escalate ``task``."""
    if task.state not in _ESCALATABLE_STATES:
        return False
    if task.dispatch_mode == "online" or task.execution_mode in {
        "managed_execution",
        "governed_resource_access",
    }:
        if task.state in {"dispatched", "running", "cancel_requested"}:
            return False
        if task.state == "queued":
            has_live_lease = (
                session.scalar(
                    select(TaskLease.id)
                    .where(
                        TaskLease.task_id == task.task_id,
                        TaskLease.released_at.is_(None),
                        TaskLease.lease_expires_at > datetime.now(UTC),
                    )
                    .limit(1)
                )
                is not None
            )
            if has_live_lease:
                return False
    return True


def _build_requests_list_url(*, status: str | None = None, q: str | None = None) -> str:
    params: dict[str, str] = {}
    if status and status in _REQUEST_STATUSES:
        params["status"] = status
    if q and q.strip():
        params["q"] = q.strip()
    if not params:
        return "/admin/requests"
    return f"/admin/requests?{urlencode(params)}"


def _build_request_detail_url(
    req_id: str, *, status: str | None = None, q: str | None = None
) -> str:
    params: dict[str, str] = {}
    if status and status in _REQUEST_STATUSES:
        params["status"] = status
    if q and q.strip():
        params["q"] = q.strip()
    if not params:
        return f"/admin/requests/{req_id}"
    return f"/admin/requests/{req_id}?{urlencode(params)}"


def _build_tasks_list_url(*, state: str | None = None, q: str | None = None) -> str:
    params: dict[str, str] = {}
    if state and state in TASK_STATES:
        params["state"] = state
    if q and q.strip():
        params["q"] = q.strip()
    if not params:
        return "/admin/tasks"
    return f"/admin/tasks?{urlencode(params)}"


def _build_task_detail_url(
    task_id: str,
    *,
    state: str | None = None,
    q: str | None = None,
    notice: str | None = None,
) -> str:
    params: dict[str, str] = {}
    if notice:
        params["notice"] = notice
    if state and state in TASK_STATES:
        params["state"] = state
    if q and q.strip():
        params["q"] = q.strip()
    if not params:
        return f"/admin/tasks/{task_id}"
    return f"/admin/tasks/{task_id}?{urlencode(params)}"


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
    active_nav: str = "requests",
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


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_non_negative_int(raw: str) -> int | None:
    cleaned = (raw or "").strip()
    if not cleaned or not cleaned.isascii() or not cleaned.isdigit():
        return None
    val = int(cleaned)
    if val < 0 or val > (1 << 31) - 1:
        return None
    return val


def _message_page(
    session: Session,
    principal: Principal,
    *,
    status_code: int,
    title: str,
    heading: str,
    detail: str,
    active_nav: str = "tasks",
    back_url: str = "/admin/tasks",
    back_label: str = "返回任务列表",
) -> HTMLResponse:
    return _render(
        "message.html",
        status_code=status_code,
        **_page_context(session, principal, title=title, active_nav=active_nav),
        heading=heading,
        detail=detail,
        back_url=back_url,
        back_label=back_label,
    )


# --- Requests, Plans & Online Handoffs ---------------------------------------


@router.get("/requests", response_class=HTMLResponse)
def requests_list(
    status: str | None = None,
    q: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="hub_request",
        attempted_action="list",
        request_id=request_id,
    )

    clean_status = status if status in _REQUEST_STATUSES else ""
    clean_q = q.strip() if q and q.strip() else ""

    stmt = select(HubRequest).where(HubRequest.company_id == principal.company_id)
    if clean_status:
        stmt = stmt.where(HubRequest.status == clean_status)
    if clean_q:
        escaped = _escape_like(clean_q)
        stmt = stmt.where(
            HubRequest.request_id.ilike(f"%{escaped}%", escape="\\")
            | HubRequest.source.ilike(f"%{escaped}%", escape="\\")
        )

    items = session.scalars(stmt.order_by(HubRequest.id.desc()).limit(200)).all()
    req_row_ids = [r.id for r in items]
    emp_ids = {
        r.requester_employee_id
        for r in items
        if r.requester_employee_id is not None
    }

    emp_by_id: dict[int, Employee] = {}
    if emp_ids:
        for emp in session.scalars(
            select(Employee).where(
                Employee.company_id == principal.company_id,
                Employee.id.in_(emp_ids),
            )
        ).all():
            emp_by_id[emp.id] = emp

    plan_counts: dict[int, int] = {}
    handoff_counts: dict[int, int] = {}
    if req_row_ids:
        for rid, cnt in session.execute(
            select(Plan.request_id, func.count())
            .where(
                Plan.company_id == principal.company_id,
                Plan.request_id.in_(req_row_ids),
            )
            .group_by(Plan.request_id)
        ).all():
            plan_counts[int(rid)] = int(cnt)
        for rid, cnt in session.execute(
            select(OnlineHandoff.request_id, func.count())
            .where(
                OnlineHandoff.company_id == principal.company_id,
                OnlineHandoff.request_id.in_(req_row_ids),
            )
            .group_by(OnlineHandoff.request_id)
        ).all():
            handoff_counts[int(rid)] = int(cnt)

    rows = [
        {
            "req": r,
            "requester_label": _employee_label(emp_by_id.get(r.requester_employee_id))
            if r.requester_employee_id is not None
            else r.requester_principal_id,
            "plan_count": plan_counts.get(r.id, 0),
            "handoff_count": handoff_counts.get(r.id, 0),
            "detail_url": _build_request_detail_url(
                r.request_id, status=clean_status, q=clean_q
            ),
        }
        for r in items
    ]

    return _render(
        "requests.html",
        **_page_context(session, principal, title="请求与计划", active_nav="requests"),
        rows=rows,
        statuses=_REQUEST_STATUSES,
        status_filter=clean_status,
        q_filter=clean_q,
    )


@router.get("/requests/{req_id}", response_class=HTMLResponse)
def request_detail(
    req_id: str,
    status: str | None = None,
    q: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="hub_request",
        resource_id=req_id,
        attempted_action="read",
        request_id=request_id,
    )

    clean_status = status if status in _REQUEST_STATUSES else ""
    clean_q = q.strip() if q and q.strip() else ""
    back_list_url = _build_requests_list_url(status=clean_status, q=clean_q)

    hub_req = session.scalar(
        select(HubRequest).where(
            HubRequest.request_id == req_id,
            HubRequest.company_id == principal.company_id,
        )
    )
    if hub_req is None:
        return _message_page(
            session,
            principal,
            status_code=404,
            title="未找到请求",
            heading="未找到该请求",
            detail="目标请求不存在或不属于当前组织。",
            active_nav="requests",
            back_url=back_list_url,
            back_label="返回请求与计划",
        )

    requester = (
        session.scalar(
            select(Employee).where(
                Employee.id == hub_req.requester_employee_id,
                Employee.company_id == principal.company_id,
            )
        )
        if hub_req.requester_employee_id is not None
        else None
    )
    plans = session.scalars(
        select(Plan)
        .where(
            Plan.company_id == principal.company_id,
            Plan.request_id == hub_req.id,
        )
        .order_by(Plan.revision.desc(), Plan.id.desc())
    ).all()
    steps = session.scalars(
        select(PlanStep)
        .where(
            PlanStep.company_id == principal.company_id,
            PlanStep.request_id == hub_req.id,
        )
        .order_by(PlanStep.revision.desc(), PlanStep.step_order.asc())
    ).all()
    step_tasks = session.scalars(
        select(PlanStepTask)
        .where(
            PlanStepTask.company_id == principal.company_id,
            PlanStepTask.request_id == hub_req.id,
        )
        .order_by(PlanStepTask.id.desc())
    ).all()
    budget_ledger_count = int(
        session.scalar(
            select(func.count())
            .select_from(PlanBudgetLedger)
            .where(
                PlanBudgetLedger.company_id == principal.company_id,
                PlanBudgetLedger.request_id == hub_req.id,
            )
        )
        or 0
    )
    clarifications = session.scalars(
        select(ClarificationQuestion)
        .where(
            ClarificationQuestion.company_id == principal.company_id,
            ClarificationQuestion.request_id == hub_req.id,
        )
        .order_by(ClarificationQuestion.id.desc())
    ).all()
    handoffs = session.scalars(
        select(OnlineHandoff)
        .where(
            OnlineHandoff.company_id == principal.company_id,
            OnlineHandoff.request_id == hub_req.id,
        )
        .order_by(OnlineHandoff.id.desc())
    ).all()

    return _render(
        "request_detail.html",
        **_page_context(
            session,
            principal,
            title=f"请求详情 · {hub_req.request_id}",
            active_nav="requests",
        ),
        hub_req=hub_req,
        requester_label=(
            _employee_label(requester)
            if hub_req.requester_employee_id is not None
            else hub_req.requester_principal_id
        ),
        plans=plans,
        steps=steps,
        step_tasks=step_tasks,
        budget_ledger_count=budget_ledger_count,
        clarifications=clarifications,
        handoffs=handoffs,
        back_list_url=back_list_url,
    )


# --- Tasks Execution, Cancel & Escalate --------------------------------------


@router.get("/tasks", response_class=HTMLResponse)
def tasks_list(
    state: str | None = None,
    q: str | None = None,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="task",
        attempted_action="list",
        request_id=request_id,
    )

    clean_state = state if state in TASK_STATES else ""
    clean_q = q.strip() if q and q.strip() else ""

    stmt = select(Task).where(Task.company_id == principal.company_id)
    if clean_state:
        stmt = stmt.where(Task.state == clean_state)
    if clean_q:
        escaped = _escape_like(clean_q)
        stmt = stmt.where(
            Task.task_id.ilike(f"%{escaped}%", escape="\\")
            | Task.summary.ilike(f"%{escaped}%", escape="\\")
        )

    tasks = session.scalars(stmt.order_by(Task.id.desc()).limit(200)).all()
    task_rows = [
        {
            "task": t,
            "detail_url": _build_task_detail_url(
                t.task_id, state=clean_state, q=clean_q
            ),
        }
        for t in tasks
    ]
    active_count = int(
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
    needs_human_count = int(
        session.scalar(
            select(func.count())
            .select_from(Task)
            .where(
                Task.company_id == principal.company_id,
                Task.state == "needs_human",
            )
        )
        or 0
    )

    return _render(
        "tasks.html",
        **_page_context(session, principal, title="任务执行", active_nav="tasks"),
        task_rows=task_rows,
        all_states=TASK_STATES,
        state_filter=clean_state,
        q_filter=clean_q,
        active_count=active_count,
        needs_human_count=needs_human_count,
        notice=notice or "",
    )


@router.get("/tasks/{task_id}", response_class=HTMLResponse)
def task_detail(
    task_id: str,
    state: str | None = None,
    q: str | None = None,
    notice: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        resource_type="task",
        resource_id=task_id,
        attempted_action="read",
        request_id=request_id,
    )

    clean_state = state if state in TASK_STATES else ""
    clean_q = q.strip() if q and q.strip() else ""
    back_list_url = _build_tasks_list_url(state=clean_state, q=clean_q)

    task = session.scalar(
        select(Task).where(
            Task.task_id == task_id,
            Task.company_id == principal.company_id,
        )
    )
    if task is None:
        return _message_page(
            session,
            principal,
            status_code=404,
            title="未找到任务",
            heading="未找到该任务",
            detail="目标任务不存在或不属于当前组织。",
            active_nav="tasks",
            back_url=back_list_url,
            back_label="返回任务列表",
        )

    attempts = session.scalars(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == task.task_id)
        .order_by(TaskAttempt.attempt_number.desc())
    ).all()
    event_total_count = int(
        session.scalar(
            select(func.count())
            .select_from(TaskEvent)
            .where(TaskEvent.task_id == task.task_id)
        )
        or 0
    )
    events = session.scalars(
        select(TaskEvent)
        .where(TaskEvent.task_id == task.task_id)
        .order_by(TaskEvent.sequence.desc())
        .limit(100)
    ).all()
    confirmations = session.scalars(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == task.task_id)
        .order_by(TaskConfirmation.id.desc())
    ).all()
    grants = session.scalars(
        select(ExecutionGrant)
        .where(
            ExecutionGrant.task_id == task.task_id,
            ExecutionGrant.company_id == principal.company_id,
        )
        .order_by(ExecutionGrant.id.desc())
    ).all()

    can_cancel = task.state in _CANCELABLE_STATES
    can_escalate = _can_admin_escalate(session, task)

    return _render(
        "task_detail.html",
        **_page_context(
            session,
            principal,
            title=f"任务详情 · {task.task_id}",
            active_nav="tasks",
        ),
        task=task,
        can_cancel=can_cancel,
        can_escalate=can_escalate,
        attempts=attempts,
        events=events,
        event_total_count=event_total_count,
        confirmations=confirmations,
        grants=grants,
        back_list_url=back_list_url,
        state_filter=clean_state,
        q_filter=clean_q,
        notice=notice or "",
    )


@router.post("/tasks/{task_id}/cancel")
def task_cancel_submit(
    task_id: str,
    expected_revision: str = Form(default=""),
    return_state: str = Form(default=""),
    return_q: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="task",
        resource_id=task_id,
        attempted_action="cancel",
        request_id=request_id,
    )

    clean_state = return_state if return_state in TASK_STATES else ""
    clean_q = return_q.strip() if return_q and return_q.strip() else ""
    back_detail_url = _build_task_detail_url(
        task_id, state=clean_state, q=clean_q
    )

    parsed_rev: int | None = None
    if expected_revision.strip():
        parsed_rev = _parse_non_negative_int(expected_revision)
        if parsed_rev is None:
            return _message_page(
                session,
                principal,
                status_code=422,
                title="校验失败",
                heading="版本号参数无效",
                detail="expected_revision 必须为非负整数。",
                back_url=back_detail_url,
                back_label="返回任务详情",
            )

    resulting_state = "cancel_requested"
    try:
        with _unit_of_work(session):
            task = session.scalar(
                select(Task)
                .where(
                    Task.task_id == task_id,
                    Task.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if task is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到任务",
                    heading="未找到该任务",
                    detail="目标任务不存在或不属于当前组织。",
                    back_url=_build_tasks_list_url(state=clean_state, q=clean_q),
                    back_label="返回任务列表",
                )
            if parsed_rev is None:
                return _message_page(
                    session,
                    principal,
                    status_code=422,
                    title="校验失败",
                    heading="缺少版本号参数",
                    detail="expected_revision 为必填非负整数，请刷新任务详情后重试。",
                    back_url=back_detail_url,
                    back_label="返回任务详情",
                )
            gov_principal = resolve_employee_principal(
                session,
                principal.employee_id,
                identity_assurance="verified_session",
            )
            updated = request_cancel(
                session,
                task_id=task.task_id,
                actor=gov_principal,
                expected_revision=parsed_rev,
            )
            resulting_state = updated.state
    except TaskStateConflict:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="状态冲突",
            heading="任务状态不允许取消或版本已变化",
            detail="请刷新任务详情确认当前状态后重试。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )
    except (TaskError, GovernanceError) as exc:
        code = getattr(exc, "code", None) or getattr(exc, "reason_code", "rejected")
        return _message_page(
            session,
            principal,
            status_code=409,
            title="操作被拒绝",
            heading="任务取消操作未通过校验",
            detail=f"任务取消被系统拒绝（{code}）。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="任务发生并发修改",
            detail="请刷新任务详情后重试。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )

    notice_value = "cancelled" if resulting_state == "cancelled" else "cancel_requested"
    return RedirectResponse(
        url=_build_task_detail_url(
            task_id, state=clean_state, q=clean_q, notice=notice_value
        ),
        status_code=303,
    )


@router.post("/tasks/{task_id}/escalate")
def task_escalate_submit(
    task_id: str,
    reason_code: str = Form(default="admin_escalated"),
    expected_revision: str = Form(default=""),
    return_state: str = Form(default=""),
    return_q: str = Form(default=""),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_admin_principal),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    _require_identity_manage(
        session,
        principal,
        resource_type="task",
        resource_id=task_id,
        attempted_action="escalate",
        request_id=request_id,
    )

    clean_state = return_state if return_state in TASK_STATES else ""
    clean_q = return_q.strip() if return_q and return_q.strip() else ""
    back_detail_url = _build_task_detail_url(
        task_id, state=clean_state, q=clean_q
    )

    cleaned_reason = reason_code.strip()
    if not cleaned_reason or len(cleaned_reason) > 64:
        return _message_page(
            session,
            principal,
            status_code=422,
            title="校验失败",
            heading="升级原因无效",
            detail="请提供 1–64 字符的有效升级原因代码。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )

    parsed_rev: int | None = None
    if expected_revision.strip():
        parsed_rev = _parse_non_negative_int(expected_revision)
        if parsed_rev is None:
            return _message_page(
                session,
                principal,
                status_code=422,
                title="校验失败",
                heading="版本号参数无效",
                detail="expected_revision 必须为非负整数。",
                back_url=back_detail_url,
                back_label="返回任务详情",
            )

    try:
        with _unit_of_work(session):
            task = session.scalar(
                select(Task)
                .where(
                    Task.task_id == task_id,
                    Task.company_id == principal.company_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if task is None:
                return _message_page(
                    session,
                    principal,
                    status_code=404,
                    title="未找到任务",
                    heading="未找到该任务",
                    detail="目标任务不存在或不属于当前组织。",
                    back_url=_build_tasks_list_url(state=clean_state, q=clean_q),
                    back_label="返回任务列表",
                )
            if parsed_rev is None:
                return _message_page(
                    session,
                    principal,
                    status_code=422,
                    title="校验失败",
                    heading="缺少版本号参数",
                    detail="expected_revision 为必填非负整数，请刷新任务详情后重试。",
                    back_url=back_detail_url,
                    back_label="返回任务详情",
                )
            gov_principal = resolve_employee_principal(
                session,
                principal.employee_id,
                identity_assurance="verified_session",
            )
            escalate_task(
                session,
                task_id=task.task_id,
                actor=gov_principal,
                reason_code=cleaned_reason,
                expected_revision=parsed_rev,
            )
    except TaskStateConflict:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="状态冲突",
            heading="任务状态不允许升级人工处理或版本已变化",
            detail="请刷新任务详情确认当前状态后重试。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )
    except (TaskError, GovernanceError) as exc:
        code = getattr(exc, "code", None) or getattr(exc, "reason_code", "rejected")
        return _message_page(
            session,
            principal,
            status_code=409,
            title="操作被拒绝",
            heading="任务升级操作未通过校验",
            detail=f"任务升级被系统拒绝（{code}）。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )
    except IntegrityError:
        return _message_page(
            session,
            principal,
            status_code=409,
            title="并发冲突",
            heading="任务发生并发修改",
            detail="请刷新任务详情后重试。",
            back_url=back_detail_url,
            back_label="返回任务详情",
        )

    return RedirectResponse(
        url=_build_task_detail_url(
            task_id, state=clean_state, q=clean_q, notice="escalated"
        ),
        status_code=303,
    )
