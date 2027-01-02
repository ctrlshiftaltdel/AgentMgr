"""Isolated B2 browser relay: authorization entry and OAuth callback (#171 A-Web).

The module only drives the browser OAuth round trip.  It is meant to be
included in an isolated, same-origin B2 application by the caller and is
never mounted on the Hub.  It reads no environment variables and stays
disabled (404) until both the OAuth settings and a trusted service are
injected.

The caller-supplied ``AWebHandoffService`` owns every identity and
governance decision: verifying the Nextcloud identity, matching it to the
handoff requester, rechecking the Hub authorization, PDP / Grant, and any
upstream tool call.  The access token exists only for the duration of one
callback request and is passed to that service alone.  The refresh token is
dropped inside ``OAuthTokenClient``.

One-time state lives in process memory, so the application must run as a
single process.  The callback query carries the authorization code, so the
deployment must keep it out of access logs.
"""

from __future__ import annotations

import hmac
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from typing import Protocol
from urllib.parse import parse_qs, urlsplit

import httpx2
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud_b2.link_delivery import TransferLinks
from app.integrations.nextcloud_b2.read_view import ReadView
from app.integrations.nextcloud_b2.text_delivery import (
    PendingConsentStore,
    render_consent_preview_html,
)
from app.security.approval.config import TrustedPageSettings
from app.security.approval.oauth import (
    OAuthTokenClient,
    TokenExchangeError,
    build_authorization_url,
    code_challenge_s256,
    generate_code_verifier,
)
from app.security.approval.store import OneTimeStore, OneTimeStoreFull

__all__ = [
    "AWEB_CALLBACK_PATH",
    "AWEB_CONSENT_COOKIE_NAME",
    "AWEB_FLOW_COOKIE_NAME",
    "AWEB_RESULT_HEADER",
    "AWebHandoffService",
    "AWebOutcome",
    "AWebRejected",
    "aweb_connect_path",
    "aweb_handoff_path",
    "aweb_read_consent_path",
    "aweb_read_path",
    "create_aweb_router",
]

logger = logging.getLogger(__name__)

_PATH_PREFIX = "/aweb/nextcloud"
_HANDOFF_ROUTE = f"{_PATH_PREFIX}/handoffs/{{handoff_id}}"
_READ_ROUTE = f"{_PATH_PREFIX}/reads/{{handoff_id}}"
_CONNECT_ROUTE = f"{_PATH_PREFIX}/connect/{{handoff_id}}"
_READ_CONSENT_ROUTE = f"{_PATH_PREFIX}/reads/{{handoff_id}}/consent"
AWEB_CALLBACK_PATH = f"{_PATH_PREFIX}/oauth/callback"
AWEB_FLOW_COOKIE_NAME = "ajaimgr_aweb_flow"
AWEB_CONSENT_COOKIE_NAME = "ajaimgr_aweb_consent"
_FLOW_COOKIE_PATH = f"{_PATH_PREFIX}/"
AWEB_RESULT_HEADER = "X-AgentMgr-AWeb-Result"
_MAX_CONSENT_BODY_BYTES = 16 * 1024

_HANDOFF_ID_RE = re.compile(r"hof_[A-Za-z0-9][A-Za-z0-9_-]{3,63}")
_READ_ID_RE = re.compile(r"rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}")
_CONNECT_ID_RE = re.compile(r"ncc_[0-9a-f]{32}")
_RESULT_CODE_RE = re.compile(r"[a-z0-9_]{1,64}")
_REJECTION_STATUSES = frozenset({400, 403, 404, 409, 410, 503})
_SUCCESS_PARAMS = frozenset({"code", "state", "iss"})
_ERROR_PARAMS = frozenset(
    {"error", "state", "iss", "error_description", "error_uri"}
)
_MAX_NEXT_URL_LENGTH = 2048
# Upstream contract (W3-38 section 3.11): the issuer is <nextcloud-url>/apps/mcp
# and the authorization endpoint is <issuer>/oauth/authorize.
_AUTHORIZE_SUFFIX = "/apps/mcp/oauth/authorize"
_AUTHORIZE_ENDPOINT_PATH = "/oauth/authorize"
_DEFAULT_MAX_PENDING_PER_HANDOFF = 3

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    ),
}
_CONSENT_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}
_CONSENT_MESSAGES = {
    "origin_invalid": "请求来源校验未通过，未执行任何变更。",
    "invalid_action": "请求操作参数无效，未执行任何变更。",
    "consent_expired": "确认会话已过期或已被使用。如需交付，请回到客户端用新幂等键重新读取。",
    "csrf_invalid": "安全令牌无效，已作废本次待确认内容。如需交付，请重新读取。",
    "consent_approved": "已确认交付。请回到 AI 客户端取回内容。",
    "consent_declined": "已拒绝交付，正文未入库。",
    "consent_denied": "当前授权条件不再满足，未持久化正文。",
    "request_cancelled": "该读单已取消，未持久化正文。",
    "consent_unavailable": "确认保存失败（未提交）。如需交付，请回到客户端用新幂等键重新读取。",
    "consent_outcome_unknown": "确认提交结果暂不确定。请先通过 MCP 查询原读单状态，再决定是否重新读取。",
}

_REVOKE_REMINDER = (
    "请在 Nextcloud 个人设置的 Your connected clients 中撤销本次连接。"
)


# Handoffs that the Hub can only move forward through the original request.
_RESUBMIT_CODES = frozenset(
    {"preview_state_lost", "grant_expired", "handoff_closed"}
)
_RESUBMIT_MESSAGE = "请回到客户端，用原幂等键和原内容重新提交原请求。"
# A read handoff is single use, so another read needs a new request.
_READ_RESUBMIT_CODES = frozenset(
    {"handoff_expired", "grant_expired", "handoff_closed", "read_not_completed"}
)
_READ_RESUBMIT_MESSAGE = "请回到客户端，用新的幂等键重新提交读取请求。"
_WRITE_UNKNOWN_MESSAGE = "写入可能已经发生。请勿重复提交，请等待核对结果。"
# Resubmitting the original request changes nothing for these outcomes.
_FINAL_MESSAGES = {
    "handoff_completed": "该步骤已完成，无需重新提交。请回到客户端查看状态。",
    "handoff_cancelled": (
        "该步骤已取消，重新提交原请求不会恢复。"
        "如仍需操作，请回到客户端发起新请求。"
    ),
    "plan_changed": (
        "本次未写入：Nextcloud 内容已变化，操作已失败。"
        "需由授权人员核对后才能解除阻断，请勿重新提交，系统不会重发。"
    ),
}


class AWebRejected(Exception):
    """A stable refusal raised by the injected service.

    ``code`` is shown to the browser, so it must never carry request data.
    ``write_outcome_unknown`` marks a refusal after a write may have been
    sent; the page then never reports it as refused or asks to resubmit.
    """

    def __init__(
        self,
        code: str,
        status_code: int = 403,
        *,
        write_outcome_unknown: bool = False,
    ) -> None:
        if not _RESULT_CODE_RE.fullmatch(code):
            raise ValueError("invalid rejection code")
        if status_code not in _REJECTION_STATUSES:
            raise ValueError("invalid rejection status")
        self.code = code
        self.status_code = status_code
        self.write_outcome_unknown = write_outcome_unknown
        super().__init__(code)


@dataclass(frozen=True)
class AWebOutcome:
    """Redacted result of one online step.

    ``next_url`` may point to a trusted decision page.  It must be an
    absolute https URL or a path starting with a single slash.
    """

    code: str = "completed"
    next_url: str | None = None
    #: Sensitive read content, rendered once on the callback page.
    view: ReadView | None = None
    #: Bearer transfer links, rendered once on the callback page.
    links: TransferLinks | None = field(default=None, repr=False)
    #: Track 2 PRG consent redirect target and path-scoped session cookie.
    consent_redirect_path: str | None = None
    consent_session_id: str | None = field(default=None, repr=False)
    consent_expires_at: datetime | None = None


class AWebHandoffService(Protocol):
    """Trusted B2 online execution service supplied by the caller."""

    async def preflight(self, *, handoff_id: str) -> None:
        """Refuse unusable handoffs before authorization and code exchange.

        Passing grants nothing.  ``run_online`` must recheck everything.
        """
        ...

    async def run_online(
        self,
        *,
        handoff_id: str,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome | None:
        """Verify identity and governance, then run the current handoff step.

        Implementations must finish all credential use before returning.
        They must not persist, cache, log or hand the credentials to a
        background task or another service.
        """
        ...


@dataclass(frozen=True)
class _PendingFlow:
    flow_id: str = field(repr=False)
    handoff_id: str
    code_verifier: str = field(repr=False)
    redirect_uri: str


def aweb_handoff_path(handoff_id: str) -> str:
    """Return the credential-free browser path for a handoff."""
    if not isinstance(handoff_id, str) or not _HANDOFF_ID_RE.fullmatch(handoff_id):
        raise ValueError("invalid handoff_id")
    return _HANDOFF_ROUTE.format(handoff_id=handoff_id)


def aweb_read_path(handoff_id: str) -> str:
    """Return the credential-free browser path for a one-time read."""
    if not isinstance(handoff_id, str) or not _READ_ID_RE.fullmatch(handoff_id):
        raise ValueError("invalid handoff_id")
    return _READ_ROUTE.format(handoff_id=handoff_id)


def aweb_connect_path(handoff_id: str) -> str:
    """Return the credential-free browser path for a one-time OAuth connect."""
    if not isinstance(handoff_id, str) or not _CONNECT_ID_RE.fullmatch(handoff_id):
        raise ValueError("invalid handoff_id")
    return _CONNECT_ROUTE.format(handoff_id=handoff_id)


def aweb_read_consent_path(handoff_id: str) -> str:
    """Return the per-handoff consent preview/submit path."""
    if not isinstance(handoff_id, str) or not _READ_ID_RE.fullmatch(handoff_id):
        raise ValueError("invalid handoff_id")
    return _READ_CONSENT_ROUTE.format(handoff_id=handoff_id)


def _trusted_issuer(authorize_url: str) -> str | None:
    """Derive the expected ``iss`` from configuration, never from a request."""
    parts = urlsplit(authorize_url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.query
        or parts.fragment
        or not authorize_url.endswith(_AUTHORIZE_SUFFIX)
    ):
        return None
    return authorize_url.removesuffix(_AUTHORIZE_ENDPOINT_PATH)


class _PendingLimiter:
    """Cap the unconsumed, unexpired authorizations of each handoff.

    A full handoff refuses new flows and keeps the existing ones.
    """

    def __init__(self, limit: int, clock: Callable[[], float]) -> None:
        self._limit = limit
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: dict[str, dict[str, float]] = {}

    def _purge_expired(self) -> None:
        now = self._clock()
        for handoff_id, flows in list(self._pending.items()):
            for flow_id, expires_at in list(flows.items()):
                if expires_at <= now:
                    del flows[flow_id]
            if not flows:
                del self._pending[handoff_id]

    def issue(
        self, store: OneTimeStore, flow: _PendingFlow, *, ttl_seconds: float
    ) -> str | None:
        """Check the cap and issue the state as one step; None when full."""
        with self._lock:
            self._purge_expired()
            if len(self._pending.get(flow.handoff_id, ())) >= self._limit:
                return None
            state = store.issue(flow, ttl_seconds=ttl_seconds)
            flows = self._pending.setdefault(flow.handoff_id, {})
            flows[flow.flow_id] = self._clock() + ttl_seconds
            return state

    def release(self, flow: _PendingFlow) -> None:
        with self._lock:
            flows = self._pending.get(flow.handoff_id)
            if flows is not None:
                flows.pop(flow.flow_id, None)
                if not flows:
                    del self._pending[flow.handoff_id]


def _is_valid_redirect_uri(value: str) -> bool:
    parts = urlsplit(value)
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
        and parts.path == AWEB_CALLBACK_PATH
        and not parts.query
        and not parts.fragment
    )


def _safe_next_url(value: str | None) -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _MAX_NEXT_URL_LENGTH
        or "\\" in value
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value)
    ):
        return None
    if value.startswith("/"):
        return None if value.startswith("//") else value
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
    ):
        return None
    return value


def _page(
    status_code: int,
    code: str,
    message: str,
    *,
    next_url: str | None = None,
    remind_revoke: bool = False,
    view: ReadView | None = None,
    links: TransferLinks | None = None,
) -> HTMLResponse:
    body = [f"<p>{escape(message)}</p>", f"<p><code>{escape(code)}</code></p>"]
    if next_url is not None:
        body.append(
            f'<p><a href="{escape(next_url)}" rel="noreferrer">继续下一步</a></p>'
        )
    if remind_revoke:
        body.append(f"<p>{escape(_REVOKE_REMINDER)}</p>")
    if view is not None:
        body.extend(_view_body(view))
    if links is not None:
        body.extend(_link_body(links))
    content = (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>Nextcloud 在线授权</title></head><body>"
        f"{''.join(body)}</body></html>"
    )
    headers = {**_SECURITY_HEADERS, AWEB_RESULT_HEADER: code}
    return HTMLResponse(content=content, status_code=status_code, headers=headers)


def _view_body(view: ReadView) -> list[str]:
    body = ["<p>以下内容只显示这一次。</p>"]
    if view.incomplete:
        body.append("<p>部分内容过大或类型不支持，未全部显示。</p>")
    body.extend(f"<pre>{escape(text)}</pre>" for text in view.texts)
    body.extend(
        f'<p><a download="{escape(name)}" '
        f'href="data:application/octet-stream;base64,{escape(data)}">'
        f"{escape(name)}</a></p>"
        for name, data in view.downloads
    )
    return body


def _link_body(links: TransferLinks) -> list[str]:
    body = [
        "<p>以下链接只显示这一次，持有链接即可使用，请勿转发或粘贴给他人或模型。</p>",
        "<p>传输结果尚未核对，任务还没有记为成功。</p>",
        f"<p>上传链接过期时间 <code>{escape(links.expires_at)}</code></p>",
    ]
    if links.download_url is not None:
        body.append(
            f'<p><a href="{escape(links.download_url)}" rel="noreferrer noopener">'
            "下载文件</a>（签发后 5 分钟内有效）</p>"
        )
    body.append(
        "<p>用 PUT 方法上传到以下地址。</p>"
        f"<pre>{escape(links.upload_url)}</pre>"
    )
    return body


def _disabled() -> HTMLResponse:
    return _page(404, "aweb_disabled", "在线授权未启用。")


def _rejection_message(
    exc: AWebRejected, default: str, *, read: bool = False
) -> str:
    if exc.write_outcome_unknown:
        return _WRITE_UNKNOWN_MESSAGE
    if read:
        return _READ_RESUBMIT_MESSAGE if exc.code in _READ_RESUBMIT_CODES else default
    if exc.code in _FINAL_MESSAGES:
        return _FINAL_MESSAGES[exc.code]
    return _RESUBMIT_MESSAGE if exc.code in _RESUBMIT_CODES else default


async def _preflight(
    service: AWebHandoffService, handoff_id: str
) -> HTMLResponse | None:
    try:
        await service.preflight(handoff_id=handoff_id)
    except AWebRejected as exc:
        message = _rejection_message(
            exc,
            "当前无法进行在线授权。",
            read=handoff_id.startswith("rdh_"),
        )
        return _page(exc.status_code, exc.code, message)
    except Exception as exc:  # noqa: BLE001 - never expose service details
        logger.error("nextcloud A-Web preflight failed: %s", type(exc).__name__)
        return _page(503, "preflight_unavailable", "服务暂时不可用，请稍后重试。")
    return None


def _consent_page(status_code: int, code: str, message: str | None = None) -> HTMLResponse:
    text = message or _CONSENT_MESSAGES.get(code, "请求未被接受。")
    content = (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>Nextcloud 交付确认</title></head><body>"
        f"<p>{escape(text)}</p><p><code>{escape(code)}</code></p>"
        f"<p>{escape(_REVOKE_REMINDER)}</p></body></html>"
    )
    headers = {**_CONSENT_SECURITY_HEADERS, AWEB_RESULT_HEADER: code}
    return HTMLResponse(content=content, status_code=status_code, headers=headers)


def _delete_consent_cookie(response: Response, handoff_id: str) -> None:
    response.delete_cookie(
        AWEB_CONSENT_COOKIE_NAME,
        path=aweb_read_consent_path(handoff_id),
        secure=True,
        httponly=True,
        samesite="lax",
    )


def _expected_origin(redirect_uri: str) -> str | None:
    parts = urlsplit(redirect_uri)
    if parts.scheme != "https" or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}"


def create_aweb_router(
    *,
    settings: TrustedPageSettings | None = None,
    service: AWebHandoffService | None = None,
    read_service: AWebHandoffService | None = None,
    connect_service: object | None = None,
    state_store: OneTimeStore | None = None,
    consent_store: PendingConsentStore | None = None,
    token_transport: httpx2.AsyncBaseTransport | None = None,
    max_pending_per_handoff: int = _DEFAULT_MAX_PENDING_PER_HANDOFF,
    clock: Callable[[], float] = time.monotonic,
) -> APIRouter:
    """Build the relay routes; disabled unless settings and service are given.

    ``settings`` reuses the trusted page OAuth type with its own callback
    ``redirect_uri``.  Its session fields are not used here.
    ``clock`` times the per-handoff cap and must agree with the clock of an
    injected ``state_store``.
    """
    if type(max_pending_per_handoff) is not int or max_pending_per_handoff < 1:
        raise ValueError("max_pending_per_handoff must be a positive integer")
    router = APIRouter()
    store = state_store if state_store is not None else OneTimeStore(clock=clock)
    limiter = _PendingLimiter(max_pending_per_handoff, clock)
    issuer = None if settings is None else _trusted_issuer(settings.authorize_url)
    expected_origin = None if settings is None else _expected_origin(settings.redirect_uri)
    enabled = (
        settings is not None
        and service is not None
        and issuer is not None
        and _is_valid_redirect_uri(settings.redirect_uri)
    )

    def service_for(handoff_id: str) -> AWebHandoffService:
        if handoff_id.startswith("ncc_"):
            return connect_service  # type: ignore[return-value]
        if handoff_id.startswith("rdh_"):
            return read_service
        return service

    async def start(handoff_id: str, pattern: re.Pattern[str]) -> Response:
        if not pattern.fullmatch(handoff_id):
            return _page(400, "invalid_handoff_id", "链接无效。")
        refused = await _preflight(service_for(handoff_id), handoff_id)
        if refused is not None:
            return refused

        flow = _PendingFlow(
            flow_id=secrets.token_urlsafe(32),
            handoff_id=handoff_id,
            code_verifier=generate_code_verifier(),
            redirect_uri=settings.redirect_uri,
        )
        try:
            state = limiter.issue(
                store, flow, ttl_seconds=settings.state_ttl_seconds
            )
        except OneTimeStoreFull:
            return _page(503, "busy", "当前无法开始授权，请稍后重试。")
        if state is None:
            return _page(
                429, "too_many_pending", "未完成的授权过多，请稍后重试。"
            )
        response = RedirectResponse(
            url=build_authorization_url(
                settings,
                state=state,
                code_challenge=code_challenge_s256(flow.code_verifier),
            ),
            status_code=303,
            headers=_SECURITY_HEADERS,
        )
        response.set_cookie(
            AWEB_FLOW_COOKIE_NAME,
            flow.flow_id,
            max_age=settings.state_ttl_seconds,
            path=_FLOW_COOKIE_PATH,
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    @router.get(_HANDOFF_ROUTE, include_in_schema=False)
    async def start_authorization(handoff_id: str) -> Response:
        if not enabled:
            return _disabled()
        return await start(handoff_id, _HANDOFF_ID_RE)

    @router.get(_READ_ROUTE, include_in_schema=False)
    async def start_read_authorization(handoff_id: str) -> Response:
        if not enabled or read_service is None:
            return _disabled()
        return await start(handoff_id, _READ_ID_RE)

    @router.get(_CONNECT_ROUTE, include_in_schema=False)
    async def start_connect_authorization(handoff_id: str) -> Response:
        if not enabled or connect_service is None:
            return _disabled()
        return await start(handoff_id, _CONNECT_ID_RE)

    async def complete_flow(request: Request, flow: _PendingFlow) -> Response:
        params = request.query_params
        # iss is optional, but a present value must equal the trusted issuer.
        if "iss" in params and params["iss"] != issuer:
            return _page(400, "issuer_mismatch", "回调请求无效。")
        code = params.get("code")
        if "error" in params or not code:
            return _page(400, "authorization_incomplete", "授权未完成。")
        if flow.handoff_id.startswith("ncc_"):
            if connect_service is None:
                return _disabled()
            refused = await _preflight(connect_service, flow.handoff_id)  # type: ignore[arg-type]
            if refused is not None:
                return refused
            from app.integrations.nextcloud_b2.oauth_connection import (
                OAuthConnectionTokenClient,
            )

            pair = None
            try:
                try:
                    pair = await OAuthConnectionTokenClient(
                        settings, transport=token_transport
                    ).exchange_code_with_refresh(
                        code=code, code_verifier=flow.code_verifier
                    )
                except TokenExchangeError as exc:
                    if exc.code == "token_endpoint_unreachable":
                        return _page(
                            503,
                            "token_endpoint_unreachable",
                            "授权服务暂时不可用，请重新打开连接链接。",
                        )
                    return _page(
                        403,
                        "token_exchange_failed",
                        "授权未通过。",
                        remind_revoke=True,
                    )
                client = request.client
                outcome = await connect_service.complete_connect(  # type: ignore[attr-defined]
                    handoff_id=flow.handoff_id,
                    pair=pair,
                    client_addr=client.host if client is not None else None,
                    forwarded_for=request.headers.get("x-forwarded-for"),
                )
                return _page(
                    200,
                    outcome.code,
                    "Nextcloud 连接已建立（有效期最长 90 天），请回到 AI 客户端继续操作。",
                )
            except AWebRejected as exc:
                return _page(
                    exc.status_code,
                    exc.code,
                    "连接建立未通过，请回到客户端重新发起连接。",
                    remind_revoke=True,
                )
            except Exception as exc:  # noqa: BLE001 - never expose token or details
                logger.error(
                    "nextcloud A-Web connect failed: %s", type(exc).__name__
                )
                return _page(
                    500,
                    "connect_execution_failed",
                    "连接结果暂不确定，请回到客户端重试查询。",
                    remind_revoke=True,
                )
            finally:
                pair = None
        refused = await _preflight(service_for(flow.handoff_id), flow.handoff_id)
        if refused is not None:
            return refused

        access_token = ""
        credentials: NextcloudCredentials | None = None
        try:
            try:
                access_token = await OAuthTokenClient(
                    settings, transport=token_transport
                ).exchange_code(code=code, code_verifier=flow.code_verifier)
            except TokenExchangeError as exc:
                if exc.code == "token_endpoint_unreachable":
                    return _page(
                        503,
                        "token_endpoint_unreachable",
                        "授权服务暂时不可用，请重新打开接力链接。",
                    )
                # The upstream may have recorded a connection before refusing.
                return _page(
                    403, "token_exchange_failed", "授权未通过。", remind_revoke=True
                )

            credentials = NextcloudCredentials(f"Bearer {access_token}")
            client = request.client
            outcome = await service_for(flow.handoff_id).run_online(
                handoff_id=flow.handoff_id,
                credentials=credentials,
                client_addr=client.host if client is not None else None,
                forwarded_for=request.headers.get("x-forwarded-for"),
            )
            if outcome is None:
                outcome = AWebOutcome()
            if not _RESULT_CODE_RE.fullmatch(outcome.code):
                raise ValueError("invalid outcome code")
            if (
                outcome.consent_redirect_path is not None
                and outcome.consent_session_id is not None
                and outcome.consent_expires_at is not None
            ):
                safe_consent_path = _safe_next_url(outcome.consent_redirect_path)
                if safe_consent_path is None or not safe_consent_path.startswith(
                    f"{_PATH_PREFIX}/reads/"
                ):
                    raise ValueError("invalid consent redirect path")
                expires = (
                    outcome.consent_expires_at.replace(tzinfo=UTC)
                    if outcome.consent_expires_at.tzinfo is None
                    else outcome.consent_expires_at.astimezone(UTC)
                )
                remaining = int((expires - datetime.now(UTC)).total_seconds())
                max_age = max(1, min(120, remaining))
                redirect = RedirectResponse(
                    url=safe_consent_path,
                    status_code=303,
                    headers={**_SECURITY_HEADERS, AWEB_RESULT_HEADER: outcome.code},
                )
                redirect.set_cookie(
                    AWEB_CONSENT_COOKIE_NAME,
                    outcome.consent_session_id,
                    max_age=max_age,
                    path=safe_consent_path,
                    secure=True,
                    httponly=True,
                    samesite="lax",
                )
                return redirect
            return _page(
                200,
                outcome.code,
                "在线步骤已处理，请回到客户端查看状态。",
                next_url=_safe_next_url(outcome.next_url),
                remind_revoke=True,
                view=outcome.view,
                links=outcome.links,
            )
        except AWebRejected as exc:
            return _page(
                exc.status_code,
                exc.code,
                _rejection_message(
                    exc,
                    "请求未被接受，请回到客户端查看状态。",
                    read=flow.handoff_id.startswith("rdh_"),
                ),
                remind_revoke=True,
            )
        except Exception as exc:  # noqa: BLE001 - never expose token or details
            logger.error(
                "nextcloud A-Web online execution failed: %s", type(exc).__name__
            )
            return _page(
                500,
                "online_execution_failed",
                "结果可能尚未确定。请回到客户端查询状态，不要重复提交。",
                remind_revoke=True,
            )
        finally:
            # Drop this frame's references, including on cancellation.
            access_token = ""
            credentials = None

    @router.get(AWEB_CALLBACK_PATH, include_in_schema=False)
    async def oauth_callback(request: Request) -> Response:
        if not enabled:
            return _disabled()
        keys = [key for key, _value in request.query_params.multi_items()]
        allowed = _ERROR_PARAMS if "error" in keys else _SUCCESS_PARAMS
        if len(keys) != len(set(keys)) or not set(keys) <= allowed:
            return _page(400, "callback_invalid", "回调请求无效。")

        flow = store.consume(request.query_params.get("state"))
        if isinstance(flow, _PendingFlow):
            limiter.release(flow)
        cookie = request.cookies.get(AWEB_FLOW_COOKIE_NAME)
        if (
            not isinstance(flow, _PendingFlow)
            or flow.redirect_uri != settings.redirect_uri
            or not cookie
            or not hmac.compare_digest(
                cookie.encode("utf-8"), flow.flow_id.encode("utf-8")
            )
        ):
            return _page(400, "state_invalid", "授权请求已失效，请重新打开接力链接。")

        response = await complete_flow(request, flow)
        response.delete_cookie(
            AWEB_FLOW_COOKIE_NAME,
            path=_FLOW_COOKIE_PATH,
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    @router.get(_READ_CONSENT_ROUTE, include_in_schema=False)
    async def get_read_consent(handoff_id: str, request: Request) -> Response:
        if not enabled or read_service is None or consent_store is None:
            return _disabled()
        if not _READ_ID_RE.fullmatch(handoff_id):
            return _consent_page(400, "invalid_handoff_id", "链接无效。")
        cookie = request.cookies.get(AWEB_CONSENT_COOKIE_NAME)
        peeked = consent_store.peek(handoff_id=handoff_id, session_id=cookie)
        if peeked is None:
            return _consent_page(410, "consent_expired")
        entry, csrf_token = peeked
        body = render_consent_preview_html(
            entry,
            csrf_token=csrf_token,
            action_url=aweb_read_consent_path(handoff_id),
        )
        headers = {**_CONSENT_SECURITY_HEADERS, AWEB_RESULT_HEADER: "consent_preview"}
        return HTMLResponse(content=body, status_code=200, headers=headers)

    @router.post(_READ_CONSENT_ROUTE, include_in_schema=False)
    async def post_read_consent(handoff_id: str, request: Request) -> Response:
        if not enabled or read_service is None or consent_store is None:
            return _disabled()
        if not _READ_ID_RE.fullmatch(handoff_id):
            return _consent_page(400, "invalid_handoff_id", "链接无效。")

        # Row 1: exact Origin & optional Sec-Fetch-Site (no consume, no cookie clear).
        origin = request.headers.get("origin")
        sec_fetch_site = request.headers.get("sec-fetch-site")
        if (
            expected_origin is None
            or not origin
            or origin != expected_origin
            or (sec_fetch_site is not None and sec_fetch_site != "same-origin")
        ):
            return _consent_page(403, "origin_invalid")

        # Row 2: bounded form body & closed action set (no consume, no cookie clear).
        raw_body = await request.body()
        if len(raw_body) > _MAX_CONSENT_BODY_BYTES:
            return _consent_page(413, "payload_too_large", "请求体过大。")
        content_type = request.headers.get("content-type", "")
        if content_type.split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return _consent_page(400, "invalid_action")
        try:
            form = parse_qs(
                raw_body.decode("utf-8"),
                keep_blank_values=True,
                strict_parsing=False,
            )
        except UnicodeDecodeError:
            return _consent_page(400, "invalid_action")
        actions = form.get("action", [])
        if len(actions) != 1 or actions[0] not in ("approve", "decline"):
            return _consent_page(400, "invalid_action")
        action = actions[0]
        csrf_values = form.get("csrf_token", [])
        csrf_token = csrf_values[0] if len(csrf_values) == 1 else ""

        # Rows 3, 4 and 9a loser: atomic consume; always clear exact-path cookie.
        cookie = request.cookies.get(AWEB_CONSENT_COOKIE_NAME)
        consumed = consent_store.consume(
            handoff_id=handoff_id,
            session_id=cookie,
            csrf_token=csrf_token,
        )
        if consumed.entry is None:
            if consumed.error_code == "csrf_invalid":
                response = _consent_page(403, "csrf_invalid")
            else:
                response = _consent_page(410, "consent_expired")
            _delete_consent_cookie(response, handoff_id)
            return response

        # Rows 5, 6, 7, 8, 9b, 9c: persist decision & always clear exact-path cookie.
        try:
            persist = read_service.submit_consent_decision(
                entry=consumed.entry, action=action
            )
            response = _consent_page(persist.status_code, persist.code)
        except Exception as exc:  # noqa: BLE001 - never leak internal details
            logger.error("nextcloud consent handler failed: %s", type(exc).__name__)
            response = _consent_page(503, "consent_outcome_unknown")
        _delete_consent_cookie(response, handoff_id)
        return response

    return router
