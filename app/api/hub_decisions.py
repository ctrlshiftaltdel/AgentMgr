"""Independent Hub human decision routes under ``/decisions/`` (Issue #174 / ADR-012).

Mounted ONLY on :func:`app.api.hub_app.create_hub_app`:
* ``GET  /decisions/tasks/{task_id}``
* ``GET  /decisions/auth/start``
* ``GET  /decisions/auth/callback``
* ``POST /decisions/tasks/{task_id}/confirm``
* ``POST /decisions/tasks/{task_id}/approve``
* ``POST /decisions/logout``

Hard security boundaries:
* Rejects ANY ``Authorization`` header (Hub Opaque Token, B1 internal token, B2
  resource credential, Basic) with 403 ``agent_impersonation_forbidden`` so an
  agent can never use a Hub token to view or sign human decisions.
* Rejects ANY forged identity header (``X-Employee-Id``, ``X-Company-Id``, etc.)
  with 403 ``forged_identity_header``.
* Requires a single valid ``Origin`` header matching the Hub entry's allowlist
  on every state-changing ``POST /decisions/...`` request (absent or mismatched
  ``Origin`` fails closed with 403 ``origin_invalid``).
* Never reads or trusts legacy ``ajaimgr_governance_session`` or
  ``ajaimgr_admin_session`` cookies, and never redirects from
  ``/admin/governance/...``.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any
import uuid

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.api.entry_security import EntrySecurityConfig
from app.api.hub_auth import find_forged_identity_headers
from app.db.session import SessionLocal
from app.dispatch.registry import ConnectorRegistry, scoped_connector_registry
from app.security.decisions.service import (
    DecisionHtmlResult,
    DecisionRedirectResult,
    HubDecisionService,
    TEMPLATE_HUB_NOTICE,
    build_default_hub_decision_service,
)
from app.security.decisions.session import (
    DECISION_FLOW_COOKIE_NAME,
    DECISION_SESSION_COOKIE_NAME,
)

__all__ = ["DECISION_SECURITY_HEADERS", "build_hub_decisions_router"]

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

DECISION_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


def _apply_security_headers(response: Response, extra: dict[str, str] | None = None) -> Response:
    for key, value in DECISION_SECURITY_HEADERS.items():
        response.headers[key] = value
    if extra:
        for key, value in extra.items():
            response.headers[key] = value
    return response


def _request_id(request: Request) -> str:
    existing = getattr(request.state, "hub_request_id", None)
    if isinstance(existing, str) and existing:
        return existing
    minted = f"hubdec_{uuid.uuid4().hex[:24]}"
    request.state.hub_request_id = minted
    return minted


def _render_result(
    request: Request,
    result: DecisionHtmlResult | DecisionRedirectResult,
) -> Response:
    if isinstance(result, DecisionRedirectResult):
        response: Response = RedirectResponse(
            url=result.location, status_code=result.status_code
        )
        for op in result.cookies:
            response.set_cookie(op.name, op.value, **dict(op.options))
        for delete_op in result.deleted_cookies:
            response.delete_cookie(
                delete_op.name,
                path=delete_op.path,
                secure=True,
                httponly=True,
                samesite="lax",
            )
        return _apply_security_headers(response, result.headers)

    ctx: dict[str, Any] = {"request": request, **result.context}
    response = _templates.TemplateResponse(
        request,
        result.template,
        ctx,
        status_code=result.status_code,
    )
    for op in result.cookies:
        response.set_cookie(op.name, op.value, **dict(op.options))
    for delete_op in result.deleted_cookies:
        response.delete_cookie(
            delete_op.name,
            path=delete_op.path,
            secure=True,
            httponly=True,
            samesite="lax",
        )
    return _apply_security_headers(response, result.headers)


def _reject_html(
    request: Request,
    *,
    status_code: int,
    heading: str,
    detail: str,
    reason: str,
) -> HTMLResponse:
    response = _templates.TemplateResponse(
        request,
        TEMPLATE_HUB_NOTICE,
        {
            "request": request,
            "title": heading,
            "heading": heading,
            "detail": detail,
            "action_url": None,
            "action_label": None,
        },
        status_code=status_code,
    )
    return _apply_security_headers(response, {"X-Decision-Reason": reason})  # type: ignore[return-value]


def _header_values(request: Request, name: str) -> list[str]:
    target = name.lower().encode("latin-1")
    raw_headers = request.scope.get("headers") or ()
    return [
        val.decode("latin-1")
        for key, val in raw_headers
        if key.lower() == target
    ]


def _check_human_surface_guards(
    request: Request,
    *,
    security_config: EntrySecurityConfig,
    require_origin: bool,
) -> Response | None:
    """Enforce zero-agent-impersonation, no forged headers, and strict POST Origin."""
    raw_headers = request.scope.get("headers") or ()
    if _header_values(request, "authorization"):
        return _reject_html(
            request,
            status_code=403,
            heading="禁止使用令牌代签",
            detail="独立人类决策页面不接受 Authorization 令牌（包括 Hub Token 或下游资源令牌），请使用人类身份会话。",
            reason="agent_impersonation_forbidden",
        )
    if find_forged_identity_headers(raw_headers):
        return _reject_html(
            request,
            status_code=403,
            heading="禁止伪造身份请求头",
            detail="请求包含被禁止的身份请求头，已被拒绝。",
            reason="forged_identity_header",
        )
    if require_origin:
        origins = _header_values(request, "origin")
        if len(origins) != 1 or not security_config.origin_allowed(origins[0]):
            return _reject_html(
                request,
                status_code=403,
                heading="请求来源未通过校验",
                detail="缺少或非法的 Origin 请求头，跨源提交已被拒绝。",
                reason="origin_invalid",
            )
    return None


def build_hub_decisions_router(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    security_config: EntrySecurityConfig,
    service: HubDecisionService | None = None,
    registry: ConnectorRegistry | None = None,
) -> APIRouter:
    """Construct the ``/decisions`` router for the independent Hub app."""
    svc = service or build_default_hub_decision_service()
    router = APIRouter(prefix="/decisions", tags=["hub-decisions"])

    @router.get("/auth/start")
    def start_auth(
        request: Request,
        task_id: str | None = Query(default=None),
        confirmation_id: str | None = Query(default=None),
        reauth: bool = Query(default=False),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=False
        )
        if guard is not None:
            return guard
        result = svc.start_authorization(
            task_id=task_id,
            confirmation_id=confirmation_id,
            force_reauth=reauth,
            existing_session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
        )
        return _render_result(request, result)

    @router.get("/auth/callback")
    async def auth_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
        error: str | None = Query(default=None),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=False
        )
        if guard is not None:
            return guard
        session = session_factory()
        try:
            result = await svc.complete_authorization(
                session,
                code=code,
                state=state,
                error=error,
                flow_cookie=request.cookies.get(DECISION_FLOW_COOKIE_NAME),
                existing_session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                request_id=_request_id(request),
            )
            return _render_result(request, result)
        finally:
            session.close()

    @router.get("/tasks/{task_id}")
    def get_decision_page(
        request: Request,
        task_id: str,
        confirmation_id: str | None = Query(default=None),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=False
        )
        if guard is not None:
            return guard
        session = session_factory()
        try:
            result = svc.load_page(
                session,
                task_id=task_id,
                confirmation_id=confirmation_id,
                session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                request_id=_request_id(request),
            )
            return _render_result(request, result)
        finally:
            session.close()

    @router.post("/tasks/{task_id}/confirm")
    def post_confirm(
        request: Request,
        task_id: str,
        csrf_token: str = Form(default=""),
        confirmation_id: str = Form(default=""),
        expected_revision: str = Form(default=""),
        payload_hash: str = Form(default=""),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        session = session_factory()
        try:
            with scoped_connector_registry(registry):
                result = svc.submit_confirmation(
                    session,
                    task_id=task_id,
                    confirmation_id=confirmation_id,
                    csrf_token=csrf_token,
                    expected_revision=expected_revision,
                    submitted_payload_hash=payload_hash,
                    session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                    request_id=_request_id(request),
                )
            return _render_result(request, result)
        finally:
            session.close()

    @router.post("/tasks/{task_id}/approve")
    def post_approve(
        request: Request,
        task_id: str,
        csrf_token: str = Form(default=""),
        decision: str = Form(default=""),
        expected_revision: str = Form(default=""),
        payload_hash: str = Form(default=""),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        session = session_factory()
        try:
            with scoped_connector_registry(registry):
                result = svc.submit_approval(
                    session,
                    task_id=task_id,
                    decision=decision,
                    reason=None,
                    csrf_token=csrf_token,
                    expected_revision=expected_revision,
                    submitted_payload_hash=payload_hash,
                    session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                    request_id=_request_id(request),
                )
            return _render_result(request, result)
        finally:
            session.close()

    @router.post("/logout")
    def post_logout(
        request: Request,
        csrf_token: str = Form(default=""),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        result = svc.logout(
            session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
            csrf_token=csrf_token,
        )
        return _render_result(request, result)

    return router
