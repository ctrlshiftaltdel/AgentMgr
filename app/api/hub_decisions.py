"""Independent Hub human decision routes under ``/decisions/`` (Issue #174 / ADR-012).

Mounted ONLY on :func:`app.api.hub_app.create_hub_app`:
* ``GET  /decisions/tasks/{task_id}``
* ``GET  /decisions/questions/{question_id}``
* ``GET  /decisions/auth/start``
* ``GET  /decisions/auth/callback``
* ``POST /decisions/tasks/{task_id}/confirm``
* ``POST /decisions/tasks/{task_id}/reject-confirm``
* ``POST /decisions/tasks/{task_id}/reissue``
* ``POST /decisions/tasks/{task_id}/approve``
* ``POST /decisions/questions/{question_id}/answer``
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
* Rejects duplicate, undeclared, or explicitly blank query parameters on GET
  routes (preserving standard OIDC callback parameters on
  ``/decisions/auth/callback``) and any query parameters,
  duplicate/extra/oversized fields, or file uploads on POST routes.
* Never executes synchronous SQLAlchemy I/O on the async event loop for POST
  routes (full sync session lifecycle runs inside ``run_in_threadpool``).
* Never reads or trusts legacy ``ajaimgr_governance_session`` or
  ``ajaimgr_admin_session`` cookies, and never redirects from
  ``/admin/governance/...``.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl
import uuid

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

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

_MAX_FORM_BODY_BYTES = 64 * 1024
_MAX_FORM_FIELD_VALUE_BYTES = 4096
_MAX_MULTIPART_PARSE_FIELDS = 64
_ANSWER_FIELD_PREFIX = "answer."
_MAX_ANSWER_FIELDS = 20

_AUTH_START_QUERY_KEYS: frozenset[str] = frozenset(
    {"task_id", "confirmation_id", "question_id", "reauth"}
)
_AUTH_CALLBACK_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "code",
        "state",
        "error",
        "error_description",
        "error_uri",
        "iss",
        "session_state",
    }
)
_TASK_PAGE_QUERY_KEYS: frozenset[str] = frozenset({"confirmation_id"})
_QUESTION_PAGE_QUERY_KEYS: frozenset[str] = frozenset()

_CONFIRM_FORM_KEYS: frozenset[str] = frozenset(
    {"csrf_token", "confirmation_id", "expected_revision", "payload_hash"}
)
_REJECT_CONFIRM_FORM_KEYS: frozenset[str] = _CONFIRM_FORM_KEYS
_REISSUE_FORM_KEYS: frozenset[str] = frozenset(
    {"csrf_token", "expected_revision", "payload_hash"}
)
_APPROVE_FORM_KEYS: frozenset[str] = frozenset(
    {"csrf_token", "decision", "expected_revision", "payload_hash", "reason"}
)
_QUESTION_FORM_KEYS: frozenset[str] = frozenset(
    {
        "csrf_token",
        "expected_revision",
        "expected_task_revision",
        "expected_task_payload_hash",
    }
)
_LOGOUT_FORM_KEYS: frozenset[str] = frozenset({"csrf_token"})


def _apply_security_headers(
    response: Response, extra: dict[str, str] | None = None
) -> Response:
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
    else:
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


def _check_query_params(
    request: Request,
    *,
    allowed_keys: frozenset[str],
    reject_empty_keys: frozenset[str] = frozenset(),
) -> Response | None:
    """Reject duplicate, undeclared, or explicitly blank query parameters."""
    items = request.query_params.multi_items()
    seen: set[str] = set()
    for key, _val in items:
        if key in seen:
            return _reject_html(
                request,
                status_code=400,
                heading="检测到重复查询参数",
                detail="请求包含重复查询参数，已被拒绝。",
                reason="duplicate_query_parameter",
            )
        seen.add(key)
    for key, val in items:
        if key not in allowed_keys:
            return _reject_html(
                request,
                status_code=400,
                heading="检测到未允许的查询参数",
                detail="请求包含未在端点白名单内的查询参数，已被拒绝。",
                reason="invalid_query_parameter",
            )
        if key in reject_empty_keys and not val.strip():
            return _reject_html(
                request,
                status_code=400,
                heading="查询参数无效",
                detail="请求包含空值的查询参数，已被拒绝。",
                reason="invalid_query_parameter",
            )
    return None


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


def _make_body_receive(body: bytes) -> Callable[[], Any]:
    sent = False

    async def _receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    return _receive


async def _read_bounded_body(request: Request, *, max_bytes: int) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


async def _parse_strict_form(
    request: Request,
    *,
    allowed_keys: frozenset[str],
    prefix_allowed: str | None = None,
    max_prefixed_keys: int = 0,
) -> tuple[dict[str, str] | None, Response | None]:
    """Parse bounded form body rejecting query params, duplicates, uploads, and extra keys."""
    if request.query_params.multi_items() or request.scope.get("query_string"):
        return None, _reject_html(
            request,
            status_code=400,
            heading="请求参数无效",
            detail="表单提交不接受额外查询参数。",
            reason="form_parameters_invalid",
        )
    content_type = (
        (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    )
    if content_type not in {"application/x-www-form-urlencoded", "multipart/form-data"}:
        return None, _reject_html(
            request,
            status_code=400,
            heading="请求格式无效",
            detail="仅接受表单提交格式。",
            reason="form_parameters_invalid",
        )
    cl_values = _header_values(request, "content-length")
    if len(cl_values) > 1:
        return None, _reject_html(
            request,
            status_code=400,
            heading="请求参数无效",
            detail="请求包含多个 Content-Length 头。",
            reason="form_parameters_invalid",
        )
    if len(cl_values) == 1:
        try:
            declared_length = int(cl_values[0].strip())
        except ValueError:
            return None, _reject_html(
                request,
                status_code=400,
                heading="请求参数无效",
                detail="非法的 Content-Length 头。",
                reason="form_parameters_invalid",
            )
        if declared_length < 0:
            return None, _reject_html(
                request,
                status_code=400,
                heading="请求参数无效",
                detail="非法的 Content-Length 头。",
                reason="form_parameters_invalid",
            )
        if declared_length > _MAX_FORM_BODY_BYTES:
            return None, _reject_html(
                request,
                status_code=413,
                heading="请求体超出上限",
                detail="表单内容体积超出允许上限。",
                reason="form_too_large",
            )

    raw_body = await _read_bounded_body(request, max_bytes=_MAX_FORM_BODY_BYTES)
    if raw_body is None:
        return None, _reject_html(
            request,
            status_code=413,
            heading="请求体超出上限",
            detail="表单内容体积超出允许上限。",
            reason="form_too_large",
        )

    max_fields = len(allowed_keys) + (max_prefixed_keys if prefix_allowed else 0)
    raw_items: list[tuple[str, str]]
    if content_type == "application/x-www-form-urlencoded":
        try:
            decoded = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return None, _reject_html(
                request,
                status_code=400,
                heading="请求参数无效",
                detail="表单编码无效。",
                reason="form_parameters_invalid",
            )
        raw_items = parse_qsl(decoded, keep_blank_values=True, strict_parsing=False)
    else:
        bounded_request = Request(request.scope, _make_body_receive(raw_body))
        form = None
        try:
            parse_max_fields = max(max_fields * 2, _MAX_MULTIPART_PARSE_FIELDS)
            form = await bounded_request.form(max_files=0, max_fields=parse_max_fields)
            raw_items = []
            for key, value in form.multi_items():
                if not isinstance(value, str):
                    return None, _reject_html(
                        request,
                        status_code=400,
                        heading="请求参数无效",
                        detail="表单不接受文件或非文本字段。",
                        reason="form_parameters_invalid",
                    )
                raw_items.append((key, value))
        except Exception:  # noqa: BLE001
            return None, _reject_html(
                request,
                status_code=400,
                heading="请求参数无效",
                detail="无法解析表单内容或包含不允许的文件上传。",
                reason="form_parameters_invalid",
            )
        finally:
            if form is not None:
                await form.close()

    seen_keys: set[str] = set()
    for key, value in raw_items:
        if len(value.encode("utf-8")) > _MAX_FORM_FIELD_VALUE_BYTES:
            return None, _reject_html(
                request,
                status_code=413,
                heading="字段内容超出上限",
                detail="单个表单字段体积超出允许上限。",
                reason="form_too_large",
            )
        if key in seen_keys:
            return None, _reject_html(
                request,
                status_code=400,
                heading="检测到重复表单参数",
                detail="请求包含重复字段，已被拒绝。",
                reason="form_duplicate_parameter",
            )
        seen_keys.add(key)

    if len(raw_items) > max_fields:
        return None, _reject_html(
            request,
            status_code=400,
            heading="表单字段超出上限",
            detail="提交字段数量超出允许上限。",
            reason="form_extra_parameter",
        )

    parsed: dict[str, str] = {}
    prefixed_count = 0
    for key, value in raw_items:
        if key in allowed_keys:
            parsed[key] = value
        elif prefix_allowed is not None and key.startswith(prefix_allowed):
            if not key[len(prefix_allowed) :]:
                return None, _reject_html(
                    request,
                    status_code=400,
                    heading="请求参数无效",
                    detail="补充字段名称为空。",
                    reason="form_extra_parameter",
                )
            prefixed_count += 1
            if max_prefixed_keys and prefixed_count > max_prefixed_keys:
                return None, _reject_html(
                    request,
                    status_code=400,
                    heading="补充字段超出上限",
                    detail="提交字段数量超出允许上限。",
                    reason="form_extra_parameter",
                )
            parsed[key] = value
        else:
            return None, _reject_html(
                request,
                status_code=400,
                heading="检测到未允许的表单参数",
                detail="请求包含未在动作白名单内的额外字段，已被拒绝。",
                reason="form_extra_parameter",
            )
    return parsed, None


def _run_in_sync_session(
    session_factory: Callable[[], Session],
    registry: ConnectorRegistry | None,
    fn: Callable[[Session], DecisionHtmlResult | DecisionRedirectResult],
) -> DecisionHtmlResult | DecisionRedirectResult:
    """Own the entire synchronous SQLAlchemy session lifecycle in a worker thread."""
    session = session_factory()
    try:
        with scoped_connector_registry(registry):
            return fn(session)
    finally:
        session.close()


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
        question_id: str | None = Query(default=None),
        reauth: bool = Query(default=False),
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=False
        ) or _check_query_params(
            request,
            allowed_keys=_AUTH_START_QUERY_KEYS,
            reject_empty_keys=_AUTH_START_QUERY_KEYS,
        )
        if guard is not None:
            return guard
        result = svc.start_authorization(
            task_id=task_id,
            confirmation_id=confirmation_id,
            question_id=question_id,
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
        ) or _check_query_params(
            request,
            allowed_keys=_AUTH_CALLBACK_QUERY_KEYS,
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
        ) or _check_query_params(
            request,
            allowed_keys=_TASK_PAGE_QUERY_KEYS,
            reject_empty_keys=_TASK_PAGE_QUERY_KEYS,
        )
        if guard is not None:
            return guard
        req_id = _request_id(request)
        session = session_factory()
        try:
            result = svc.load_page(
                session,
                task_id=task_id,
                confirmation_id=confirmation_id,
                session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                request_id=req_id,
            )
            return _render_result(request, result)
        finally:
            session.close()

    @router.get("/questions/{question_id}")
    def get_question_page(
        request: Request,
        question_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=False
        ) or _check_query_params(
            request,
            allowed_keys=_QUESTION_PAGE_QUERY_KEYS,
        )
        if guard is not None:
            return guard
        req_id = _request_id(request)
        session = session_factory()
        try:
            result = svc.load_question_page(
                session,
                question_id=question_id,
                session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
                request_id=req_id,
            )
            return _render_result(request, result)
        finally:
            session.close()

    @router.post("/questions/{question_id}/answer")
    async def post_answer_question(
        request: Request,
        question_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request,
            allowed_keys=_QUESTION_FORM_KEYS,
            prefix_allowed=_ANSWER_FIELD_PREFIX,
            max_prefixed_keys=_MAX_ANSWER_FIELDS,
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        raw_answers = {
            k[len(_ANSWER_FIELD_PREFIX) :]: v
            for k, v in parsed.items()
            if k.startswith(_ANSWER_FIELD_PREFIX)
        }
        session_cookie = request.cookies.get(DECISION_SESSION_COOKIE_NAME)
        req_id = _request_id(request)
        result = await run_in_threadpool(
            _run_in_sync_session,
            session_factory,
            registry,
            lambda session: svc.submit_clarification(
                session,
                question_id=question_id,
                csrf_token=parsed.get("csrf_token", ""),
                expected_revision=parsed.get("expected_revision", ""),
                expected_task_revision=parsed.get("expected_task_revision", ""),
                expected_task_payload_hash=parsed.get("expected_task_payload_hash", ""),
                raw_answers=raw_answers,
                session_cookie=session_cookie,
                request_id=req_id,
            ),
        )
        return _render_result(request, result)

    @router.post("/tasks/{task_id}/confirm")
    async def post_confirm(
        request: Request,
        task_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request, allowed_keys=_CONFIRM_FORM_KEYS
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        session_cookie = request.cookies.get(DECISION_SESSION_COOKIE_NAME)
        req_id = _request_id(request)
        result = await run_in_threadpool(
            _run_in_sync_session,
            session_factory,
            registry,
            lambda session: svc.submit_confirmation(
                session,
                task_id=task_id,
                confirmation_id=parsed.get("confirmation_id", ""),
                csrf_token=parsed.get("csrf_token", ""),
                expected_revision=parsed.get("expected_revision", ""),
                submitted_payload_hash=parsed.get("payload_hash", ""),
                session_cookie=session_cookie,
                request_id=req_id,
            ),
        )
        return _render_result(request, result)

    @router.post("/tasks/{task_id}/reject-confirm")
    async def post_reject_confirm(
        request: Request,
        task_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request, allowed_keys=_REJECT_CONFIRM_FORM_KEYS
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        session_cookie = request.cookies.get(DECISION_SESSION_COOKIE_NAME)
        req_id = _request_id(request)
        result = await run_in_threadpool(
            _run_in_sync_session,
            session_factory,
            registry,
            lambda session: svc.submit_reject_confirmation(
                session,
                task_id=task_id,
                confirmation_id=parsed.get("confirmation_id", ""),
                csrf_token=parsed.get("csrf_token", ""),
                expected_revision=parsed.get("expected_revision", ""),
                submitted_payload_hash=parsed.get("payload_hash", ""),
                session_cookie=session_cookie,
                request_id=req_id,
            ),
        )
        return _render_result(request, result)

    @router.post("/tasks/{task_id}/reissue")
    async def post_reissue(
        request: Request,
        task_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request, allowed_keys=_REISSUE_FORM_KEYS
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        session_cookie = request.cookies.get(DECISION_SESSION_COOKIE_NAME)
        req_id = _request_id(request)
        result = await run_in_threadpool(
            _run_in_sync_session,
            session_factory,
            registry,
            lambda session: svc.submit_reissue(
                session,
                task_id=task_id,
                csrf_token=parsed.get("csrf_token", ""),
                expected_revision=parsed.get("expected_revision", ""),
                submitted_payload_hash=parsed.get("payload_hash", ""),
                session_cookie=session_cookie,
                request_id=req_id,
            ),
        )
        return _render_result(request, result)

    @router.post("/tasks/{task_id}/approve")
    async def post_approve(
        request: Request,
        task_id: str,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request, allowed_keys=_APPROVE_FORM_KEYS
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        session_cookie = request.cookies.get(DECISION_SESSION_COOKIE_NAME)
        req_id = _request_id(request)
        result = await run_in_threadpool(
            _run_in_sync_session,
            session_factory,
            registry,
            lambda session: svc.submit_approval(
                session,
                task_id=task_id,
                decision=parsed.get("decision", ""),
                reason=None,
                csrf_token=parsed.get("csrf_token", ""),
                expected_revision=parsed.get("expected_revision", ""),
                submitted_payload_hash=parsed.get("payload_hash", ""),
                session_cookie=session_cookie,
                request_id=req_id,
            ),
        )
        return _render_result(request, result)

    @router.post("/logout")
    async def post_logout(
        request: Request,
    ) -> Response:
        guard = _check_human_surface_guards(
            request, security_config=security_config, require_origin=True
        )
        if guard is not None:
            return guard
        parsed, form_error = await _parse_strict_form(
            request, allowed_keys=_LOGOUT_FORM_KEYS
        )
        if form_error is not None or parsed is None:
            return form_error  # type: ignore[return-value]
        result = svc.logout(
            session_cookie=request.cookies.get(DECISION_SESSION_COOKIE_NAME),
            csrf_token=parsed.get("csrf_token", ""),
        )
        return _render_result(request, result)

    return router
