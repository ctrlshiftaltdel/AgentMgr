"""Independent Hub trusted human decision service (Issue #174 / P1H-A).

Orchestrates:
* Scheme A OIDC / Enterprise IdP Authorization Code + PKCE S256 + nonce + state
  (with pluggable local/CI verifier);
* Server-signed ``ajaimgr_hub_decision_session`` cookie (``Path=/decisions``,
  ``HttpOnly; Secure; SameSite=Lax``) enforcing:
  - 15-minute idle TTL (sliding refresh on valid GET, bounded by absolute TTL),
  - 30-minute absolute TTL (never extended),
  - 5-minute high-risk re-auth window for confirmation / approval POSTs;
* Strict server-side resolution of ``company_id`` and ``employee_id`` from the
  verified session + live database records (rejecting inactive employees,
  inactive companies, revoked/unverified bindings, and cross-company access);
* One-time CSRF tokens bound to ``(sid, employee_id, company_id, action,
  task_id, confirmation_id, expected_revision, payload_hash)``;
* Atomic confirmation (``confirm_task(..., channel="web", expected_revision=...)``)
  and approval (``record_approval(..., expected_revision=...)``) with sanitized
  audit events (zero plaintext tokens, codes, verifiers, or sensitive payloads).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.governance.errors import GovernanceError
from app.governance.principal import GovernancePrincipal
from app.identity.authorization import Principal
from app.identity.channel_routing import (
    ChannelIdentityRejectedError,
    hash_channel_identity,
    resolve_principal,
)
from app.identity.models import EmployeeChannelBinding
from app.security.approval.store import OneTimeStore, OneTimeStoreFull
from app.security.approval.summary import build_operation_summary
from app.security.decisions.config import (
    HubDecisionConfigError,
    HubDecisionSettings,
    hub_decision_settings_from_env,
)
from app.security.decisions.identity import (
    hub_approval_eligibility,
    hub_channel_identity_ref_for_binding,
    hub_company_scope_denial,
    hub_confirmation_binding_denial,
    hub_confirmation_eligibility,
    hub_task_access_denial,
    resolve_hub_human_binding,
    resolve_hub_human_principal,
)
from app.security.decisions.links import (
    hub_decision_auth_start_path,
    hub_decision_task_path,
)
from app.security.decisions.oidc import (
    HumanIdentityVerificationError,
    HumanIdentityVerifier,
    StandardOidcVerifier,
    build_oidc_authorization_url,
    code_challenge_s256,
    generate_code_verifier,
    generate_nonce,
)
from app.security.decisions.session import (
    DECISION_FLOW_COOKIE_NAME,
    DECISION_SESSION_COOKIE_NAME,
    DECISION_SESSION_COOKIE_PATH,
    ActiveSessionStore,
    DecisionSessionData,
    SessionRevocationStore,
    create_decision_session_token,
    decision_session_cookie_kwargs,
    is_within_reauth_window,
    refresh_decision_session_token,
    verify_decision_session_token,
)
from app.plans.errors import PlanError
from app.plans.models import BusinessOperation, BusinessOperationTask, HubRequest
from app.plans.service import lock_business_operation_scope, release_operation_writer
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import (
    confirm_task,
    record_approval,
    resolve_task_decision_domain,
)

__all__ = [
    "AUDIT_HUB_DECISION_REJECTED",
    "AUDIT_HUB_IDENTITY_REJECTED",
    "AUDIT_HUB_IDENTITY_VERIFIED",
    "TEMPLATE_HUB_DECISION",
    "TEMPLATE_HUB_LOGIN",
    "TEMPLATE_HUB_NOTICE",
    "DecisionCookieOp",
    "DecisionDeleteCookieOp",
    "DecisionHtmlResult",
    "DecisionRedirectResult",
    "HubDecisionService",
    "build_default_hub_decision_service",
]

TEMPLATE_HUB_LOGIN = "hub_decision_login.html"
TEMPLATE_HUB_DECISION = "hub_decision_page.html"
TEMPLATE_HUB_NOTICE = "hub_decision_notice.html"

AUDIT_HUB_IDENTITY_VERIFIED = "hub_decision.identity_verified"
AUDIT_HUB_IDENTITY_REJECTED = "hub_decision.identity_rejected"
AUDIT_HUB_DECISION_REJECTED = "hub_decision.decision_rejected"
_AUDIT_RESOURCE_TYPE = "hub_decision_surface"

_HEADING_CONFIG = "独立决策页面未完成配置"
_DETAIL_CONFIG = "独立决策页面当前不可用（认证或会话配置缺失或无效）。"
_HEADING_STATE_INVALID = "身份认证已失效"
_DETAIL_STATE_INVALID = "认证请求已失效、重放或无效，请重新从决策页面发起认证。"
_HEADING_AUTH_INCOMPLETE = "身份认证未完成"
_DETAIL_AUTH_INCOMPLETE = "身份认证未完成，请重新发起认证。"
_HEADING_AUTH_FAILED = "身份认证未通过"
_DETAIL_AUTH_FAILED = "独立人类身份认证未通过，请重新认证。"
_HEADING_AUTH_UNAVAILABLE = "身份认证暂时不可用"
_DETAIL_AUTH_UNAVAILABLE = "身份认证服务暂时不可用，请稍后重试。"
_HEADING_NOT_FOUND = "未找到任务"
_DETAIL_NOT_FOUND = "请求的任务不存在或当前不可用。"
_HEADING_NOT_ELIGIBLE = "无权处理该任务"
_DETAIL_NOT_ELIGIBLE = "当前已认证的人类身份不是该任务的合格决策人。"
_HEADING_DECISION_REJECTED = "决定未被接受"
_DETAIL_DECISION_REJECTED = "该决定未通过服务端校验，任务未被执行。"


@dataclass(frozen=True)
class DecisionCookieOp:
    name: str
    value: str
    options: Mapping[str, Any]


@dataclass(frozen=True)
class DecisionDeleteCookieOp:
    name: str
    path: str


@dataclass(frozen=True)
class DecisionRedirectResult:
    location: str
    status_code: int = 303
    cookies: tuple[DecisionCookieOp, ...] = ()
    deleted_cookies: tuple[DecisionDeleteCookieOp, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DecisionHtmlResult:
    status_code: int
    template: str
    context: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)
    cookies: tuple[DecisionCookieOp, ...] = ()
    deleted_cookies: tuple[DecisionDeleteCookieOp, ...] = ()


@dataclass(frozen=True)
class _PendingOidcFlow:
    flow_id: str = field(repr=False)
    task_id: str = ""
    confirmation_id: str | None = None
    code_verifier: str = field(default="", repr=False)
    nonce: str = ""
    redirect_uri: str = ""
    force_reauth: bool = False
    created_at: int = 0


_LOGOUT_CSRF_CONTEXT = b"ajaimgr-hub-decision-logout-csrf-v1"
_AUTH_TIME_SKEW_SECONDS = 5


def _ct_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _domain_denial(task: Task, settings: HubDecisionSettings) -> str | None:
    try:
        domain = resolve_task_decision_domain(
            task, hub_channel_type=settings.channel_type
        )
    except (TaskError, ValueError):
        return "decision_domain_mismatch"
    if domain != "hub":
        return "decision_domain_mismatch"
    return None


@dataclass(frozen=True)
class _VerifiedHumanSession:
    session_data: DecisionSessionData
    identity: Principal
    governance: GovernancePrincipal
    binding: EmployeeChannelBinding
    expected_ref: str


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _short_text(value: str | None, limit: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _parse_int_field(raw: str | int | None) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _notice(
    status_code: int,
    heading: str,
    detail: str,
    *,
    reason: str | None = None,
    action_url: str | None = None,
    action_label: str | None = None,
    deleted_cookies: tuple[DecisionDeleteCookieOp, ...] = (),
) -> DecisionHtmlResult:
    headers = {"X-Decision-Reason": reason} if reason else {}
    return DecisionHtmlResult(
        status_code=status_code,
        template=TEMPLATE_HUB_NOTICE,
        context={
            "title": heading,
            "heading": heading,
            "detail": detail,
            "action_url": action_url,
            "action_label": action_label,
        },
        headers=headers,
        deleted_cookies=deleted_cookies,
    )


def _login_page(
    status_code: int,
    *,
    auth_url: str | None,
    reauth: bool = False,
    error: str | None = None,
    reason: str | None = None,
) -> DecisionHtmlResult:
    headers = {"X-Decision-Reason": reason} if reason else {}
    return DecisionHtmlResult(
        status_code=status_code,
        template=TEMPLATE_HUB_LOGIN,
        context={
            "title": "重新验证身份" if reauth else "独立受信决策认证",
            "auth_url": auth_url,
            "reauth": reauth,
            "error": error,
        },
        headers=headers,
    )


def _config_notice() -> DecisionHtmlResult:
    return _notice(503, _HEADING_CONFIG, _DETAIL_CONFIG, reason="decision_config_invalid")


def _consequence_description(task: Task) -> str:
    if task.state == "awaiting_confirmation":
        return "提交确认后，系统将原子消费本次确认并按当前载荷哈希推进任务治理评估；若任务后续无需独立审批，可能进入执行队列。"
    if task.state == "awaiting_approval":
        return "提交批准后，系统将原子记录独立审批决定并重新评估任务，通过后任务将进入执行队列；提交拒绝后，任务将立即终止为已拒绝状态。"
    return "当前任务不在待决策状态。"


def _step_label(task: Task) -> str:
    if task.state == "awaiting_confirmation":
        return "步骤 1 / 2：本人意图确认（awaiting_confirmation）"
    if task.state == "awaiting_approval":
        return "步骤 2 / 2：独立审批人审批（awaiting_approval）"
    return f"当前状态：{task.state}"


class HubDecisionService:
    """Service layer for independent Hub ``/decisions/`` human decision pages."""

    def __init__(
        self,
        *,
        settings: HubDecisionSettings | None = None,
        settings_provider: Callable[[], HubDecisionSettings] = hub_decision_settings_from_env,
        verifier: HumanIdentityVerifier | None = None,
        state_store: OneTimeStore | None = None,
        csrf_store: OneTimeStore | None = None,
        revocations: SessionRevocationStore | None = None,
        active_sessions: ActiveSessionStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._explicit_settings = settings
        self._settings_provider = settings_provider
        self._verifier: HumanIdentityVerifier = verifier or StandardOidcVerifier()
        self._state_store = state_store or OneTimeStore(clock=clock)
        self._csrf_store = csrf_store or OneTimeStore(clock=clock)
        self._revocations = revocations or SessionRevocationStore()
        self._active_sessions = active_sessions or ActiveSessionStore()
        self._clock = clock

    @staticmethod
    def _logout_csrf_token(
        settings: HubDecisionSettings,
        data: DecisionSessionData,
    ) -> str:
        key = hmac.new(
            settings.session_secret, _LOGOUT_CSRF_CONTEXT, hashlib.sha256
        ).digest()
        msg = f"{data.session_id}:{data.employee_id}:{data.company_id}:{data.issued_at}".encode(
            "utf-8"
        )
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def _now_int(self) -> int:
        return int(self._clock())

    def _now_dt(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), tz=UTC)

    def _settings(self) -> HubDecisionSettings:
        if self._explicit_settings is not None:
            return self._explicit_settings
        return self._settings_provider()

    @staticmethod
    def _commit_quietly(session: Session) -> None:
        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()

    @staticmethod
    def _load_task(session: Session, task_id: str) -> Task | None:
        if not isinstance(task_id, str) or not task_id:
            return None
        return session.scalar(
            select(Task)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        )

    @staticmethod
    def _load_confirmation(
        session: Session, *, task_id: str, confirmation_id: str
    ) -> TaskConfirmation | None:
        if not isinstance(confirmation_id, str) or not confirmation_id:
            return None
        return session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == task_id,
                TaskConfirmation.confirmation_id == confirmation_id,
            )
            .execution_options(populate_existing=True)
        )

    @staticmethod
    def _find_matching_pending_confirmation(
        session: Session, *, task: Task, expected_ref: str
    ) -> TaskConfirmation | None:
        rows = session.scalars(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id)
            .execution_options(populate_existing=True)
        ).all()
        matches = [
            row
            for row in rows
            if hub_confirmation_binding_denial(row, expected_ref=expected_ref) is None
        ]
        if len(matches) == 1 and matches[0].payload_hash == task.payload_hash:
            return matches[0]
        return None

    # -- Sanitized audit helpers (zero plaintext tokens/codes/subjects) --------

    def _record_identity_verified(
        self,
        session: Session,
        *,
        governance: GovernancePrincipal,
        method: str,
        channel_type: str,
        identity_hash: str | None,
        request_id: str | None,
    ) -> None:
        details: dict[str, Any] = {
            "method": method,
            "channel_type": channel_type,
            "employee_ref": governance.principal_id,
            "company_id": governance.company_id,
        }
        if identity_hash is not None:
            details["identity_hash"] = identity_hash
        record_event(
            session,
            actor_id=governance.employee_id,
            action=AUDIT_HUB_IDENTITY_VERIFIED,
            resource_type=_AUDIT_RESOURCE_TYPE,
            resource_id=governance.principal_id,
            request_id=request_id,
            details=details,
        )

    def _record_identity_rejected(
        self,
        session: Session,
        *,
        governance: GovernancePrincipal,
        method: str,
        channel_type: str,
        identity_hash: str | None,
        task_id: str,
        gate: str,
        reason_code: str,
        request_id: str | None,
    ) -> None:
        details: dict[str, Any] = {
            "method": method,
            "channel_type": channel_type,
            "employee_ref": governance.principal_id,
            "company_id": governance.company_id,
            "result": "rejected",
            "reason_code": reason_code,
            "task_id": task_id,
            "gate": gate,
        }
        if identity_hash is not None:
            details["identity_hash"] = identity_hash
        try:
            record_event(
                session,
                actor_id=governance.employee_id,
                action=AUDIT_HUB_IDENTITY_REJECTED,
                resource_type=_AUDIT_RESOURCE_TYPE,
                resource_id=governance.principal_id,
                request_id=request_id,
                details=details,
            )
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()

    def _record_decision_rejected(
        self,
        session: Session,
        *,
        governance: GovernancePrincipal,
        task: Task,
        gate: str,
        reason_code: str,
        confirmation_id: str | None,
        request_id: str | None,
    ) -> None:
        details: dict[str, Any] = {
            "task_id": task.task_id,
            "gate": gate,
            "payload_hash": task.payload_hash,
            "state_revision": task.state_revision,
            "result": "rejected",
            "reason_code": reason_code,
        }
        if confirmation_id:
            details["confirmation_id"] = _short_text(confirmation_id, 80)
        try:
            record_event(
                session,
                actor_id=governance.employee_id,
                action=AUDIT_HUB_DECISION_REJECTED,
                resource_type="task",
                resource_id=task.task_id,
                request_id=request_id,
                details=details,
            )
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()

    # -- Live session resolution ----------------------------------------------

    def _resolve_session(
        self,
        session: Session,
        settings: HubDecisionSettings,
        cookie_value: str | None,
    ) -> _VerifiedHumanSession | None:
        now = self._now_int()
        data = verify_decision_session_token(
            settings.session_secret,
            cookie_value,
            now=now,
            revocations=self._revocations,
        )
        if data is None:
            return None
        if not self._active_sessions.is_active(data.session_id, now=now):
            return None
        if data.channel_type != settings.channel_type:
            return None

        binding = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == data.binding_id)
            .execution_options(populate_existing=True)
        )
        if (
            binding is None
            or binding.employee_id != data.employee_id
            or binding.channel_type != settings.channel_type
            or binding.status != "active"
            or binding.verified_at is None
        ):
            return None

        resolved = resolve_hub_human_principal(
            session,
            employee_id=data.employee_id,
            expected_company_id=data.company_id,
            expected_principal_id=data.principal_id,
        )
        if resolved is None:
            self._commit_quietly(session)
            return None
        identity, governance = resolved

        try:
            expected_ref = hub_channel_identity_ref_for_binding(binding.id)
        except ValueError:
            return None

        return _VerifiedHumanSession(
            session_data=data,
            identity=identity,
            governance=governance,
            binding=binding,
            expected_ref=expected_ref,
        )

    def _refreshed_cookie(
        self,
        settings: HubDecisionSettings,
        data: DecisionSessionData,
    ) -> DecisionCookieOp:
        now = self._now_int()
        token, refreshed = refresh_decision_session_token(
            settings.session_secret,
            data,
            idle_ttl_seconds=settings.idle_ttl_seconds,
            now=now,
        )
        remaining = max(1, refreshed.absolute_expires_at - now)
        return DecisionCookieOp(
            name=DECISION_SESSION_COOKIE_NAME,
            value=token,
            options=decision_session_cookie_kwargs(
                max_age=remaining,
                secure=settings.cookie_secure,
            ),
        )

    # -- OIDC Auth Flow -------------------------------------------------------

    def start_authorization(
        self,
        *,
        task_id: str | None,
        confirmation_id: str | None = None,
        force_reauth: bool = False,
        existing_session_cookie: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()
        if not isinstance(task_id, str) or not task_id.strip():
            return _notice(400, "链接不完整", "决策页面链接缺少任务标识。", reason="invalid_task_id")
        normalized_conf = (
            confirmation_id.strip()
            if isinstance(confirmation_id, str) and confirmation_id.strip()
            else None
        )
        try:
            hub_decision_auth_start_path(task_id, confirmation_id=normalized_conf)
        except ValueError:
            return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")

        now = self._now_int()
        effective_force_reauth = bool(force_reauth)
        if not effective_force_reauth and existing_session_cookie:
            prior = verify_decision_session_token(
                settings.session_secret,
                existing_session_cookie,
                now=now,
                revocations=self._revocations,
            )
            if prior is not None and self._active_sessions.is_active(prior.session_id, now=now):
                effective_force_reauth = True

        verifier = generate_code_verifier()
        challenge = code_challenge_s256(verifier)
        nonce = generate_nonce()
        flow_id = secrets.token_urlsafe(32)
        record = _PendingOidcFlow(
            flow_id=flow_id,
            task_id=task_id,
            confirmation_id=normalized_conf,
            code_verifier=verifier,
            nonce=nonce,
            redirect_uri=settings.oidc_redirect_uri,
            force_reauth=effective_force_reauth,
            created_at=now,
        )
        try:
            state = self._state_store.issue(record, ttl_seconds=settings.state_ttl_seconds)
        except OneTimeStoreFull:
            return _notice(
                503,
                _HEADING_AUTH_UNAVAILABLE,
                "当前无法开始新的身份认证，请稍后重试。",
                reason="state_store_full",
            )
        location = build_oidc_authorization_url(
            settings,
            state=state,
            nonce=nonce,
            code_challenge=challenge,
            force_reauth=effective_force_reauth,
        )
        return DecisionRedirectResult(
            location=location,
            status_code=303,
            cookies=(
                DecisionCookieOp(
                    name=DECISION_FLOW_COOKIE_NAME,
                    value=flow_id,
                    options={
                        "path": DECISION_SESSION_COOKIE_PATH,
                        "httponly": True,
                        "secure": settings.cookie_secure,
                        "samesite": "lax",
                        "max_age": settings.state_ttl_seconds,
                    },
                ),
            ),
        )

    async def complete_authorization(
        self,
        session: Session,
        *,
        code: str | None,
        state: str | None,
        error: str | None,
        flow_cookie: str | None,
        existing_session_cookie: str | None = None,
        request_id: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        delete_flow = (DecisionDeleteCookieOp(DECISION_FLOW_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),)

        record = self._state_store.consume(state)
        if not isinstance(record, _PendingOidcFlow):
            return _notice(
                400,
                _HEADING_STATE_INVALID,
                _DETAIL_STATE_INVALID,
                reason="state_invalid",
                deleted_cookies=delete_flow,
            )
        if record.redirect_uri != settings.oidc_redirect_uri:
            return _notice(
                400,
                _HEADING_STATE_INVALID,
                _DETAIL_STATE_INVALID,
                reason="redirect_uri_mismatch",
                deleted_cookies=delete_flow,
            )
        if (
            not isinstance(flow_cookie, str)
            or not flow_cookie
            or not _ct_eq(flow_cookie, record.flow_id)
        ):
            return _notice(
                400,
                _HEADING_STATE_INVALID,
                _DETAIL_STATE_INVALID,
                reason="flow_cookie_mismatch",
                deleted_cookies=delete_flow,
            )
        if error is not None or not isinstance(code, str) or not code:
            return _notice(
                400,
                _HEADING_AUTH_INCOMPLETE,
                _DETAIL_AUTH_INCOMPLETE,
                reason="auth_incomplete",
                deleted_cookies=delete_flow,
            )

        now = self._now_int()
        try:
            verified = await self._verifier.verify_callback(
                settings=settings,
                code=code,
                code_verifier=record.code_verifier,
                expected_nonce=record.nonce,
                redirect_uri=record.redirect_uri,
                flow_started_at=record.created_at,
                force_reauth=record.force_reauth,
                now=now,
            )
        except HumanIdentityVerificationError as exc:
            status = 503 if exc.transient else 403
            heading = _HEADING_AUTH_UNAVAILABLE if exc.transient else _HEADING_AUTH_FAILED
            detail = _DETAIL_AUTH_UNAVAILABLE if exc.transient else _DETAIL_AUTH_FAILED
            return _notice(status, heading, detail, reason=exc.code, deleted_cookies=delete_flow)
        except Exception:  # noqa: BLE001
            return _notice(
                503,
                _HEADING_AUTH_UNAVAILABLE,
                _DETAIL_AUTH_UNAVAILABLE,
                reason="verifier_error",
                deleted_cookies=delete_flow,
            )

        if verified.issuer != settings.oidc_issuer:
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="issuer_mismatch",
                deleted_cookies=delete_flow,
            )
        if (
            isinstance(verified.auth_time, bool)
            or not isinstance(verified.auth_time, int)
            or verified.auth_time > now + _AUTH_TIME_SKEW_SECONDS
        ):
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="auth_time_invalid",
                deleted_cookies=delete_flow,
            )
        if record.force_reauth and verified.auth_time < record.created_at - _AUTH_TIME_SKEW_SECONDS:
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="reauth_required",
                deleted_cookies=delete_flow,
            )
        if (now - verified.auth_time) > settings.reauth_window_seconds:
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="reauth_required",
                deleted_cookies=delete_flow,
            )

        try:
            principal = resolve_principal(
                session,
                channel_type=settings.channel_type,
                external_user_id=verified.subject,
            )
        except ChannelIdentityRejectedError:
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="channel_identity_rejected",
                deleted_cookies=delete_flow,
            )

        resolved_pair = resolve_hub_human_principal(
            session,
            employee_id=principal.employee_id,
            expected_company_id=principal.company_id,
        )
        if resolved_pair is None:
            self._commit_quietly(session)
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="principal_inactive",
                deleted_cookies=delete_flow,
            )
        _identity, governance = resolved_pair

        identity_hash = hash_channel_identity(settings.channel_type, verified.subject)
        binding = resolve_hub_human_binding(
            session,
            channel_type=settings.channel_type,
            external_user_id=verified.subject,
            employee_id=principal.employee_id,
        )
        if binding is None:
            self._record_identity_rejected(
                session,
                governance=governance,
                method=verified.method,
                channel_type=settings.channel_type,
                identity_hash=identity_hash,
                task_id=record.task_id,
                gate="unknown",
                reason_code="hub_binding_unresolved",
                request_id=request_id,
            )
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="hub_binding_unresolved",
                deleted_cookies=delete_flow,
            )

        try:
            expected_ref = hub_channel_identity_ref_for_binding(binding.id)
        except ValueError:
            return _notice(
                403,
                _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_FAILED,
                reason="hub_binding_unresolved",
                deleted_cookies=delete_flow,
            )

        task = self._load_task(session, record.task_id)
        if task is None:
            self._record_identity_rejected(
                session,
                governance=governance,
                method=verified.method,
                channel_type=settings.channel_type,
                identity_hash=identity_hash,
                task_id=record.task_id,
                gate="unknown",
                reason_code="task_not_found",
                request_id=request_id,
            )
            return _notice(
                404,
                _HEADING_NOT_FOUND,
                _DETAIL_NOT_FOUND,
                reason="task_not_found",
                deleted_cookies=delete_flow,
            )

        gate = _gate_for(task)
        confirmation: TaskConfirmation | None = None
        denial: str | None = hub_company_scope_denial(governance, task)
        if denial is None:
            denial = _domain_denial(task, settings)
        if denial is not None:
            pass
        elif task.state == "awaiting_confirmation":
            denial = hub_confirmation_eligibility(governance, task)
            if denial is None:
                if record.confirmation_id is not None:
                    confirmation = self._load_confirmation(
                        session,
                        task_id=task.task_id,
                        confirmation_id=record.confirmation_id,
                    )
                    if confirmation is None:
                        denial = "task_confirmation_not_found"
                    else:
                        denial = self._pending_confirmation_denial(
                            confirmation,
                            governance=governance,
                            expected_ref=expected_ref,
                        )
                else:
                    confirmation = self._find_matching_pending_confirmation(
                        session, task=task, expected_ref=expected_ref
                    )
                    if confirmation is None:
                        denial = "task_confirmation_not_found"
                    else:
                        denial = self._pending_confirmation_denial(
                            confirmation,
                            governance=governance,
                            expected_ref=expected_ref,
                        )
        elif task.state == "awaiting_approval":
            if task.workflow_instance_id is None:
                denial = "task_approval_not_found"
            else:
                denial = hub_approval_eligibility(governance, task)
        else:
            denial = hub_task_access_denial(governance, task)

        if denial is not None:
            self._record_identity_rejected(
                session,
                governance=governance,
                method=verified.method,
                channel_type=settings.channel_type,
                identity_hash=identity_hash,
                task_id=task.task_id,
                gate=gate or "none",
                reason_code=denial,
                request_id=request_id,
            )
            return _notice(
                403,
                _HEADING_NOT_ELIGIBLE,
                _DETAIL_NOT_ELIGIBLE,
                reason=denial,
                deleted_cookies=delete_flow,
            )

        try:
            self._record_identity_verified(
                session,
                governance=governance,
                method=verified.method,
                channel_type=settings.channel_type,
                identity_hash=identity_hash,
                request_id=request_id,
            )
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
            return _notice(
                500,
                "身份认证未完成",
                "暂时无法保存认证结果，请稍后重试。",
                reason="audit_commit_failed",
                deleted_cookies=delete_flow,
            )

        if existing_session_cookie:
            prior = verify_decision_session_token(
                settings.session_secret,
                existing_session_cookie,
                now=now,
                revocations=None,
            )
            if prior is not None:
                self._revocations.revoke(
                    prior.session_id, expires_at=prior.absolute_expires_at, now=now
                )
                self._active_sessions.remove(prior.session_id)

        token, session_data = create_decision_session_token(
            settings.session_secret,
            employee_id=principal.employee_id,
            company_id=principal.company_id,
            principal_id=governance.principal_id,
            binding_id=binding.id,
            channel_type=settings.channel_type,
            auth_method=verified.method,
            auth_time=verified.auth_time,
            idle_ttl_seconds=settings.idle_ttl_seconds,
            absolute_ttl_seconds=settings.absolute_ttl_seconds,
            now=now,
        )
        if not self._active_sessions.register(
            session_data.session_id,
            expires_at=session_data.absolute_expires_at,
            now=now,
        ):
            return _notice(
                503,
                _HEADING_AUTH_UNAVAILABLE,
                "当前无法创建新的决策会话，请稍后重试。",
                reason="session_store_full",
                deleted_cookies=delete_flow,
            )
        location = hub_decision_task_path(
            task.task_id,
            confirmation_id=confirmation.confirmation_id if confirmation is not None else None,
        )
        return DecisionRedirectResult(
            location=location,
            status_code=303,
            cookies=(
                DecisionCookieOp(
                    name=DECISION_SESSION_COOKIE_NAME,
                    value=token,
                    options=decision_session_cookie_kwargs(
                        max_age=session_data.absolute_expires_at - now,
                        secure=settings.cookie_secure,
                    ),
                ),
            ),
            deleted_cookies=delete_flow,
        )

    def _pending_confirmation_denial(
        self,
        confirmation: TaskConfirmation,
        *,
        governance: GovernancePrincipal,
        expected_ref: str,
    ) -> str | None:
        denial = hub_confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return denial
        if confirmation.status == "pending":
            if _as_utc(confirmation.expires_at) <= self._now_dt():
                return "task_confirmation_expired"
            return None
        if confirmation.status == "satisfied":
            if confirmation.confirmed_by_principal_id == governance.principal_id:
                return None
            return "replay_detected"
        if confirmation.status == "consumed":
            return "replay_detected"
        if confirmation.status == "expired":
            return "task_confirmation_expired"
        return "confirmation_missing"

    # -- Decision Page Rendering ----------------------------------------------

    @staticmethod
    def _safe_auth_url(
        task_id: str, confirmation_id: str | None, *, reauth: bool = False
    ) -> str | None:
        try:
            return hub_decision_auth_start_path(
                task_id, confirmation_id=confirmation_id or None, reauth=reauth
            )
        except (ValueError, TypeError):
            return None

    def load_page(
        self,
        session: Session,
        *,
        task_id: str,
        confirmation_id: str | None,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        auth_url = self._safe_auth_url(task_id, confirmation_id, reauth=False)
        if auth_url is None:
            return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        refreshed_cookies = (self._refreshed_cookie(settings, resolved.session_data),)
        governance = resolved.governance
        expected_ref = resolved.expected_ref
        verified_label = f"员工 #{governance.employee_id}（公司 #{governance.company_id}）"
        logout_csrf = self._logout_csrf_token(settings, resolved.session_data)
        auth_chrome = {
            "verified_label": verified_label,
            "logout_csrf": logout_csrf,
        }
        task = self._load_task(session, task_id)
        if task is None:
            return DecisionHtmlResult(
                status_code=404,
                template=TEMPLATE_HUB_NOTICE,
                context={
                    **auth_chrome,
                    "title": _HEADING_NOT_FOUND,
                    "heading": _HEADING_NOT_FOUND,
                    "detail": _DETAIL_NOT_FOUND,
                    "action_url": None,
                    "action_label": None,
                },
                headers={"X-Decision-Reason": "task_not_found"},
            )

        scope_denial = hub_company_scope_denial(governance, task)
        if scope_denial is not None:
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="access",
                reason_code=scope_denial,
                confirmation_id=confirmation_id,
                request_id=request_id,
            )
            return DecisionHtmlResult(
                status_code=403,
                template=TEMPLATE_HUB_NOTICE,
                context={
                    **auth_chrome,
                    "title": "无权访问该决策页面",
                    "heading": "无权访问该决策页面",
                    "detail": "当前认证身份不属于该任务的所属组织。",
                    "action_url": None,
                    "action_label": None,
                },
                headers={"X-Decision-Reason": scope_denial},
            )

        domain_denial = _domain_denial(task, settings)
        if domain_denial is not None:
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="access",
                reason_code=domain_denial,
                confirmation_id=confirmation_id,
                request_id=request_id,
            )
            return DecisionHtmlResult(
                status_code=403,
                template=TEMPLATE_HUB_NOTICE,
                context={
                    **auth_chrome,
                    "title": "认证域不匹配",
                    "heading": "认证域不匹配",
                    "detail": "该任务不属于当前独立 Hub 人类决策认证域。",
                    "action_url": None,
                    "action_label": None,
                },
                headers={"X-Decision-Reason": domain_denial},
            )

        now = self._now_int()
        reauth_fresh = is_within_reauth_window(
            resolved.session_data,
            reauth_window_seconds=settings.reauth_window_seconds,
            now=now,
        )
        reauth_url = self._safe_auth_url(task_id, confirmation_id, reauth=True)
        summary = build_operation_summary(task)

        if task.state == "awaiting_confirmation":
            denial = hub_confirmation_eligibility(governance, task)
            confirmation: TaskConfirmation | None = None
            if denial is None:
                if confirmation_id:
                    try:
                        hub_decision_task_path(task.task_id, confirmation_id=confirmation_id)
                    except ValueError:
                        return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")
                    confirmation = self._load_confirmation(
                        session, task_id=task.task_id, confirmation_id=confirmation_id
                    )
                    if confirmation is None:
                        return DecisionHtmlResult(
                            status_code=409,
                            template=TEMPLATE_HUB_NOTICE,
                            context={
                                **auth_chrome,
                                "title": "未找到待确认记录",
                                "heading": "未找到待确认记录",
                                "detail": "该任务没有对应的待确认记录。",
                                "action_url": None,
                                "action_label": None,
                            },
                            headers={"X-Decision-Reason": "task_confirmation_not_found"},
                            cookies=refreshed_cookies,
                        )
                else:
                    confirmation = self._find_matching_pending_confirmation(
                        session, task=task, expected_ref=expected_ref
                    )
                    if confirmation is None:
                        return DecisionHtmlResult(
                            status_code=409,
                            template=TEMPLATE_HUB_NOTICE,
                            context={
                                **auth_chrome,
                                "title": "未找到待确认记录",
                                "heading": "未找到待确认记录",
                                "detail": "该任务没有可由当前身份确认的待确认记录。",
                                "action_url": None,
                                "action_label": None,
                            },
                            headers={"X-Decision-Reason": "task_confirmation_not_found"},
                            cookies=refreshed_cookies,
                        )
                denial = hub_confirmation_binding_denial(
                    confirmation, expected_ref=expected_ref
                )
            if denial is not None:
                return DecisionHtmlResult(
                    status_code=403,
                    template=TEMPLATE_HUB_NOTICE,
                    context={
                        **auth_chrome,
                        "title": "无权确认该任务",
                        "heading": "无权确认该任务",
                        "detail": "当前已认证身份不能对该任务作出确认。",
                        "action_url": None,
                        "action_label": None,
                    },
                    headers={"X-Decision-Reason": denial},
                )
            assert confirmation is not None
            if confirmation.status != "pending":
                return DecisionHtmlResult(
                    status_code=200,
                    template=TEMPLATE_HUB_NOTICE,
                    context={
                        **auth_chrome,
                        "title": "该确认已处理",
                        "heading": "该确认已处理",
                        "detail": f"该确认当前状态为 {confirmation.status}，无需再次提交。",
                        "action_url": None,
                        "action_label": None,
                    },
                    cookies=refreshed_cookies,
                )
            if not reauth_fresh:
                return DecisionHtmlResult(
                    status_code=401,
                    template=TEMPLATE_HUB_LOGIN,
                    context={
                        **auth_chrome,
                        "title": "需要重新验证身份",
                        "auth_url": reauth_url,
                        "reauth": True,
                        "error": "高风险确认需在 5 分钟重认证窗口内完成，请重新验证身份后提交。",
                    },
                    headers={"X-Decision-Reason": "reauth_required"},
                    cookies=refreshed_cookies,
                )

            csrf_ttl = max(
                1,
                min(
                    settings.idle_ttl_seconds,
                    settings.reauth_window_seconds - max(0, now - resolved.session_data.auth_time),
                ),
            )
            try:
                csrf = self._csrf_store.issue(
                    {
                        "session_id": resolved.session_data.session_id,
                        "employee_id": governance.employee_id,
                        "company_id": governance.company_id,
                        "action": "confirm",
                        "task_id": task.task_id,
                        "confirmation_id": confirmation.confirmation_id,
                        "expected_revision": task.state_revision,
                        "payload_hash": task.payload_hash or "",
                    },
                    ttl_seconds=csrf_ttl,
                )
            except OneTimeStoreFull:
                return _notice(
                    503,
                    "独立决策页面暂时不可用",
                    "当前无法打开新的决定表单，请稍后重试。",
                    reason="csrf_store_full",
                )
            expired = _as_utc(confirmation.expires_at) <= self._now_dt()
            return DecisionHtmlResult(
                status_code=200,
                template=TEMPLATE_HUB_DECISION,
                context=self._decision_context(
                    governance=governance,
                    session_data=resolved.session_data,
                    settings=settings,
                    task=task,
                    summary=summary,
                    action="confirm",
                    confirmation=confirmation,
                    csrf_token=csrf,
                    logout_csrf=logout_csrf,
                    expired_warning=(
                        "该确认已超过有效期，提交将被拒绝。" if expired else None
                    ),
                ),
                cookies=refreshed_cookies,
            )

        if task.state == "awaiting_approval":
            denial = hub_approval_eligibility(governance, task)
            if denial is None and task.workflow_instance_id is None:
                denial = "task_approval_not_found"
            if denial is not None:
                if denial in {"self_approval_forbidden", "task_approval_not_found"} and (
                    governance.principal_id
                    in {task.requester_principal_id, task.owner_principal_id}
                ):
                    return DecisionHtmlResult(
                        status_code=200,
                        template=TEMPLATE_HUB_NOTICE,
                        context={
                            **auth_chrome,
                            "title": "等待独立审批",
                            "heading": "等待独立审批",
                            "detail": "确认已记录，当前等待独立审批人处理。",
                            "action_url": None,
                            "action_label": None,
                        },
                        cookies=refreshed_cookies,
                    )
                return DecisionHtmlResult(
                    status_code=403,
                    template=TEMPLATE_HUB_NOTICE,
                    context={
                        **auth_chrome,
                        "title": "无权审批该任务",
                        "heading": "无权审批该任务",
                        "detail": "当前已认证身份不能对该任务作出审批决定。",
                        "action_url": None,
                        "action_label": None,
                    },
                    headers={"X-Decision-Reason": denial},
                )
            if not reauth_fresh:
                return DecisionHtmlResult(
                    status_code=401,
                    template=TEMPLATE_HUB_LOGIN,
                    context={
                        **auth_chrome,
                        "title": "需要重新验证身份",
                        "auth_url": reauth_url,
                        "reauth": True,
                        "error": "高风险审批需在 5 分钟重认证窗口内完成，请重新验证身份后提交。",
                    },
                    headers={"X-Decision-Reason": "reauth_required"},
                    cookies=refreshed_cookies,
                )
            csrf_ttl = max(
                1,
                min(
                    settings.idle_ttl_seconds,
                    settings.reauth_window_seconds - max(0, now - resolved.session_data.auth_time),
                ),
            )
            try:
                csrf = self._csrf_store.issue(
                    {
                        "session_id": resolved.session_data.session_id,
                        "employee_id": governance.employee_id,
                        "company_id": governance.company_id,
                        "action": "approve",
                        "task_id": task.task_id,
                        "confirmation_id": "",
                        "expected_revision": task.state_revision,
                        "payload_hash": task.payload_hash or "",
                    },
                    ttl_seconds=csrf_ttl,
                )
            except OneTimeStoreFull:
                return _notice(
                    503,
                    "独立决策页面暂时不可用",
                    "当前无法打开新的决定表单，请稍后重试。",
                    reason="csrf_store_full",
                )
            return DecisionHtmlResult(
                status_code=200,
                template=TEMPLATE_HUB_DECISION,
                context=self._decision_context(
                    governance=governance,
                    session_data=resolved.session_data,
                    settings=settings,
                    task=task,
                    summary=summary,
                    action="approve",
                    confirmation=None,
                    csrf_token=csrf,
                    logout_csrf=logout_csrf,
                    expired_warning=None,
                ),
                cookies=refreshed_cookies,
            )

        denial = hub_task_access_denial(governance, task)
        if denial is not None:
            return DecisionHtmlResult(
                status_code=403,
                template=TEMPLATE_HUB_NOTICE,
                context={
                    **auth_chrome,
                    "title": "无权访问该决策页面",
                    "heading": "无权访问该决策页面",
                    "detail": "当前已认证身份不是该任务的合格决策人。",
                    "action_url": None,
                    "action_label": None,
                },
                headers={"X-Decision-Reason": denial},
            )
        return DecisionHtmlResult(
            status_code=200,
            template=TEMPLATE_HUB_NOTICE,
            context={
                **auth_chrome,
                "title": "当前无需决定",
                "heading": "当前无需决定",
                "detail": f"任务当前状态为 {task.state}，没有需要在独立决策页面提交的决定。",
                "action_url": None,
                "action_label": None,
            },
            cookies=refreshed_cookies,
        )

    def _decision_context(
        self,
        *,
        governance: GovernancePrincipal,
        session_data: DecisionSessionData,
        settings: HubDecisionSettings,
        task: Task,
        summary: Any,
        action: str,
        confirmation: TaskConfirmation | None,
        csrf_token: str,
        logout_csrf: str,
        expired_warning: str | None,
    ) -> dict[str, Any]:
        now = self._now_int()
        expires_text = None
        if confirmation is not None:
            expires_text = _as_utc(confirmation.expires_at).strftime("%Y-%m-%d %H:%M:%S UTC")
        reauth_remaining = max(
            0, settings.reauth_window_seconds - max(0, now - session_data.auth_time)
        )
        return {
            "title": "独立受信决策",
            "task_id": task.task_id,
            "task_state": task.state,
            "state_revision": task.state_revision,
            "step_label": _step_label(task),
            "consequence": _consequence_description(task),
            "task_summary": _short_text(task.summary),
            "verified_label": f"员工 #{governance.employee_id}（公司 #{governance.company_id}）",
            "verified_ref": governance.principal_id,
            "summary": summary,
            "payload_hash": task.payload_hash or "",
            "confirmation_id": confirmation.confirmation_id if confirmation is not None else None,
            "confirmation_expires_at": expires_text,
            "reauth_remaining_seconds": reauth_remaining,
            "action": action,
            "csrf_token": csrf_token,
            "logout_csrf": logout_csrf,
            "expired_warning": expired_warning,
        }

    # -- Atomic Decision Submission -------------------------------------------

    @staticmethod
    def _lock_active_operation_for_task(
        session: Session, task: Task
    ) -> BusinessOperation | None:
        if task.company_id is None:
            return None
        active_op = session.scalar(
            select(BusinessOperation)
            .where(
                BusinessOperation.company_id == task.company_id,
                BusinessOperation.active_writer_task_id == task.task_id,
            )
            .execution_options(populate_existing=True)
        )
        if active_op is not None:
            locked_op, _siblings, _parent = lock_business_operation_scope(
                session,
                company_id=task.company_id,
                operation_id=active_op.id,
                include_parent=False,
            )
            return locked_op
        return None

    @staticmethod
    def _finalize_operation_and_requests(
        session: Session,
        *,
        updated_task: Task,
        active_op: BusinessOperation | None,
        now_dt: datetime,
    ) -> None:
        if (
            active_op is not None
            and active_op.active_writer_task_id == updated_task.task_id
            and updated_task.state == "denied"
            and updated_task.attempt == 0
        ):
            release_operation_writer(
                session,
                company_id=updated_task.company_id,
                operation_id=active_op.id,
                task_id=updated_task.task_id,
                outcome_status="failed_no_side_effects",
                now=now_dt,
            )
        req_status: str | None = None
        if updated_task.state == "denied":
            req_status = "failed"
        elif updated_task.state == "queued":
            req_status = "in_progress"
        elif updated_task.state in {"awaiting_confirmation", "awaiting_approval"}:
            req_status = "awaiting_input"
        if req_status is None or updated_task.company_id is None:
            return
        links = list(
            session.scalars(
                select(BusinessOperationTask)
                .where(
                    BusinessOperationTask.company_id == updated_task.company_id,
                    BusinessOperationTask.task_id == updated_task.task_id,
                    BusinessOperationTask.request_id.is_not(None),
                )
                .execution_options(populate_existing=True)
            ).all()
        )
        for link in links:
            if link.request_id is None:
                continue
            req_row = session.get(
                HubRequest, link.request_id, populate_existing=True
            )
            if req_row is not None and req_row.company_id == updated_task.company_id:
                req_row.status = req_status
                req_row.updated_at = now_dt
        session.flush()

    def submit_confirmation(
        self,
        session: Session,
        *,
        task_id: str,
        confirmation_id: str,
        csrf_token: str,
        expected_revision: str | int | None,
        submitted_payload_hash: str | None,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        conf_val = (confirmation_id or "").strip()
        auth_url = self._safe_auth_url(task_id, conf_val)
        if auth_url is None:
            return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        governance = resolved.governance
        expected_ref = resolved.expected_ref
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reason="task_not_found")

        def reject(reason: str, status_code: int) -> DecisionHtmlResult:
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="confirmation",
                reason_code=reason,
                confirmation_id=conf_val or None,
                request_id=request_id,
            )
            return _notice(
                status_code,
                _HEADING_DECISION_REJECTED,
                _DETAIL_DECISION_REJECTED,
                reason=reason,
            )

        scope_denial = hub_company_scope_denial(governance, task)
        if scope_denial is not None:
            return reject(scope_denial, 403)

        domain_denial = _domain_denial(task, settings)
        if domain_denial is not None:
            return reject(domain_denial, 403)

        now = self._now_int()
        if not is_within_reauth_window(
            resolved.session_data,
            reauth_window_seconds=settings.reauth_window_seconds,
            now=now,
        ):
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="confirmation",
                reason_code="reauth_required",
                confirmation_id=conf_val or None,
                request_id=request_id,
            )
            return _login_page(
                401,
                auth_url=self._safe_auth_url(task_id, conf_val, reauth=True),
                reauth=True,
                error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交确认。",
                reason="reauth_required",
            )

        parsed_rev = _parse_int_field(expected_revision)
        submitted_hash = (submitted_payload_hash or "").strip()
        consumed_csrf = self._csrf_store.consume(csrf_token)
        if not isinstance(consumed_csrf, dict):
            return reject("csrf_token_invalid", 403)

        if (
            consumed_csrf.get("session_id") != resolved.session_data.session_id
            or consumed_csrf.get("employee_id") != governance.employee_id
            or consumed_csrf.get("company_id") != governance.company_id
            or consumed_csrf.get("action") != "confirm"
            or consumed_csrf.get("task_id") != task.task_id
            or consumed_csrf.get("confirmation_id") != conf_val
        ):
            return reject("csrf_token_invalid", 403)

        if parsed_rev is None or parsed_rev != consumed_csrf.get("expected_revision") or parsed_rev != task.state_revision:
            return reject("revision_mismatch", 409)

        if (
            not submitted_hash
            or not _ct_eq(submitted_hash, str(consumed_csrf.get("payload_hash") or ""))
            or not _ct_eq(submitted_hash, str(task.payload_hash or ""))
        ):
            return reject("payload_hash_mismatch", 409)

        if task.state != "awaiting_confirmation":
            return reject("task_invalid_transition", 409)

        denial = hub_confirmation_eligibility(governance, task)
        if denial is not None:
            return reject(denial, 403)

        confirmation = self._load_confirmation(
            session, task_id=task.task_id, confirmation_id=conf_val
        )
        if confirmation is None:
            return reject("task_confirmation_not_found", 409)

        denial = hub_confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return reject(denial, 403)

        if confirmation.status == "expired":
            return reject("task_confirmation_expired", 409)
        if confirmation.status in {"satisfied", "consumed"}:
            return reject("replay_detected", 409)
        if confirmation.status != "pending":
            return reject("confirmation_missing", 409)

        try:
            with session.begin_nested():
                now_dt = self._now_dt()
                active_op = self._lock_active_operation_for_task(session, task)
                updated_task = confirm_task(
                    session,
                    task_id=task.task_id,
                    actor=governance,
                    confirmation_id=confirmation.confirmation_id,
                    channel="web",
                    expected_revision=parsed_rev,
                    expected_payload_hash=submitted_hash,
                    now=now_dt,
                )
                self._finalize_operation_and_requests(
                    session,
                    updated_task=updated_task,
                    active_op=active_op,
                    now_dt=now_dt,
                )
        except (TaskError, GovernanceError, PlanError) as exc:
            reason = getattr(exc, "reason_code", None) or "task_rejected"
            status_code = (
                409
                if reason
                in {
                    "payload_hash_mismatch",
                    "task_confirmation_expired",
                    "replay_detected",
                    "task_invalid_transition",
                    "task_revision_conflict",
                    "task_state_revision_conflict",
                }
                else 403
            )
            return reject(reason, status_code)

        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
            return _notice(500, "提交失败", "服务暂时无法保存该决定，请稍后重试。", reason="commit_failed")

        return DecisionRedirectResult(
            location=hub_decision_task_path(
                task.task_id, confirmation_id=confirmation.confirmation_id
            ),
            status_code=303,
            cookies=(self._refreshed_cookie(settings, resolved.session_data),),
        )

    def submit_approval(
        self,
        session: Session,
        *,
        task_id: str,
        decision: str,
        reason: str | None,
        csrf_token: str,
        expected_revision: str | int | None,
        submitted_payload_hash: str | None,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        auth_url = self._safe_auth_url(task_id, None)
        if auth_url is None:
            return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        governance = resolved.governance
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reason="task_not_found")

        def reject(reason_code: str, status_code: int) -> DecisionHtmlResult:
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="approval",
                reason_code=reason_code,
                confirmation_id=None,
                request_id=request_id,
            )
            return _notice(
                status_code,
                _HEADING_DECISION_REJECTED,
                _DETAIL_DECISION_REJECTED,
                reason=reason_code,
            )

        scope_denial = hub_company_scope_denial(governance, task)
        if scope_denial is not None:
            return reject(scope_denial, 403)

        domain_denial = _domain_denial(task, settings)
        if domain_denial is not None:
            return reject(domain_denial, 403)

        now = self._now_int()
        if not is_within_reauth_window(
            resolved.session_data,
            reauth_window_seconds=settings.reauth_window_seconds,
            now=now,
        ):
            self._record_decision_rejected(
                session,
                governance=governance,
                task=task,
                gate="approval",
                reason_code="reauth_required",
                confirmation_id=None,
                request_id=request_id,
            )
            return _login_page(
                401,
                auth_url=self._safe_auth_url(task_id, None, reauth=True),
                reauth=True,
                error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交审批。",
                reason="reauth_required",
            )

        parsed_rev = _parse_int_field(expected_revision)
        submitted_hash = (submitted_payload_hash or "").strip()
        consumed_csrf = self._csrf_store.consume(csrf_token)
        if not isinstance(consumed_csrf, dict):
            return reject("csrf_token_invalid", 403)

        if (
            consumed_csrf.get("session_id") != resolved.session_data.session_id
            or consumed_csrf.get("employee_id") != governance.employee_id
            or consumed_csrf.get("company_id") != governance.company_id
            or consumed_csrf.get("action") != "approve"
            or consumed_csrf.get("task_id") != task.task_id
            or consumed_csrf.get("confirmation_id") != ""
        ):
            return reject("csrf_token_invalid", 403)

        if decision not in {"approve", "reject"}:
            return reject("required_input_missing", 422)

        if parsed_rev is None or parsed_rev != consumed_csrf.get("expected_revision") or parsed_rev != task.state_revision:
            return reject("revision_mismatch", 409)

        if (
            not submitted_hash
            or not _ct_eq(submitted_hash, str(consumed_csrf.get("payload_hash") or ""))
            or not _ct_eq(submitted_hash, str(task.payload_hash or ""))
        ):
            return reject("payload_hash_mismatch", 409)

        if task.state != "awaiting_approval":
            return reject("task_invalid_transition", 409)
        if task.workflow_instance_id is None:
            return reject("task_approval_not_found", 409)

        denial = hub_approval_eligibility(governance, task)
        if denial is not None:
            return reject(denial, 403)

        try:
            with session.begin_nested():
                now_dt = self._now_dt()
                active_op = self._lock_active_operation_for_task(session, task)
                updated_task = record_approval(
                    session,
                    task_id=task.task_id,
                    actor=governance,
                    decision=decision,
                    reason=None,
                    expected_revision=parsed_rev,
                    expected_payload_hash=submitted_hash,
                    now=now_dt,
                )
                self._finalize_operation_and_requests(
                    session,
                    updated_task=updated_task,
                    active_op=active_op,
                    now_dt=now_dt,
                )
        except (TaskError, GovernanceError, PlanError) as exc:
            reason_code = getattr(exc, "reason_code", None) or "task_rejected"
            status_code = (
                403
                if reason_code
                in {
                    "self_approval_forbidden",
                    "separation_of_duties_violation",
                    "task_approver_unresolved",
                }
                else 409
            )
            return reject(reason_code, status_code)

        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
            return _notice(500, "提交失败", "服务暂时无法保存该决定，请稍后重试。", reason="commit_failed")

        return DecisionRedirectResult(
            location=hub_decision_task_path(task.task_id),
            status_code=303,
            cookies=(self._refreshed_cookie(settings, resolved.session_data),),
        )

    def logout(
        self,
        *,
        session_cookie: str | None,
        csrf_token: str,
    ) -> DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        now = self._now_int()
        data = verify_decision_session_token(
            settings.session_secret,
            session_cookie,
            now=now,
            revocations=self._revocations,
        )
        if data is not None:
            expected_logout_csrf = self._logout_csrf_token(settings, data)
            if (
                not isinstance(csrf_token, str)
                or not csrf_token
                or not _ct_eq(csrf_token, expected_logout_csrf)
            ):
                return _notice(403, "退出失败", "无效的退出请求令牌。", reason="csrf_token_invalid")
            self._revocations.revoke(
                data.session_id, expires_at=data.absolute_expires_at, now=now
            )
            self._active_sessions.remove(data.session_id)

        deleted = (
            DecisionDeleteCookieOp(DECISION_SESSION_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),
            DecisionDeleteCookieOp(DECISION_FLOW_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),
        )
        return _notice(
            200,
            "已退出独立决策会话",
            "当前人类决策会话已注销，如需继续处理任务请重新验证身份。",
            deleted_cookies=deleted,
        )


def _gate_for(task: Task) -> str | None:
    if task.state == "awaiting_confirmation":
        return "confirmation"
    if task.state == "awaiting_approval":
        return "approval"
    return None


def build_default_hub_decision_service() -> HubDecisionService:
    """Default service reading ``AJAIMGR_HUB_DECISION_*`` from the environment."""
    return HubDecisionService()
