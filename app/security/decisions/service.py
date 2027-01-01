"""Independent Hub trusted human decision service (Issue #174 / P1H-A / P3-2).

Orchestrates:
* Scheme A OIDC / Enterprise IdP Authorization Code + PKCE S256 + nonce + state;
* Server-signed ``ajaimgr_hub_decision_session`` cookie (15m idle, 30m absolute,
  5m high-risk re-auth window for state-changing POSTs);
* Strict live resolution of ``company_id`` / ``employee_id`` / channel binding;
* One-time CSRF tokens bound to session, identity, action, target ID, revision,
  and payload hash;
* Strict DAG lock ordering (``HubRequest -> BusinessOperation ->
  AuthorizationSource -> Task (-> TaskConfirmation / TaskLease)``) with
  post-lock clock sampling and full
  post-lock re-verification (session, 5m re-auth, company/domain, live
  authorization source, original IDs, revision, and recomputed JCS payload hash).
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
from app.governance.errors import GovernanceError, PolicyError
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    get_active,
    parse_policy_row,
    payload_hash,
)
from app.governance.principal import (
    GovernancePrincipal,
    resolve_principal as resolve_governance_principal,
)
from app.identity.authorization import Principal
from app.identity.channel_routing import (
    ChannelIdentityRejectedError,
    hash_channel_identity,
    resolve_principal,
)
from app.identity.models import EmployeeChannelBinding
from app.plans.clarifications import (
    ClarificationError,
    answer_clarification_question,
    get_clarification_question,
)
from app.plans.errors import PlanError
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    ClarificationQuestion,
    HubRequest,
)
from app.plans.service import lock_business_operation_scope, release_operation_writer
from app.security.approval.store import OneTimeStore, OneTimeStoreFull
from app.security.approval.summary import (
    TARGETS_REFUSED_DETAIL,
    TARGETS_REFUSED_HEADING,
    build_operation_summary,
)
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
    hub_question_channel_binding_denial,
    hub_task_access_denial,
    resolve_hub_human_binding,
    resolve_hub_human_principal,
)
from app.security.decisions.links import (
    hub_decision_auth_start_path,
    hub_decision_question_auth_start_path,
    hub_decision_question_path,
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
from app.tasks._service.context import (
    _approver_has_live_business_authority,
    _approver_is_independent,
    _decision_record,
    _has_committed_call_intent_for_pending_dispatch,
    _has_consumed_confirmation,
    _has_open_attempt,
    _live_approval_ref,
    _task_dual_gate_order,
)
from app.tasks.auth_source import (
    auth_source_identity,
    extract_task_auth_source,
    is_task_auth_source_live,
    lock_auth_source_row,
    peek_task_auth_source_unlocked,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.sealed_payload import is_sealed, payload_intact
from app.tasks.service import (
    confirm_task,
    record_approval,
    reissue_confirmation,
    reject_confirmation,
    resolve_task_decision_domain,
    web_channel_binding_for_task,
)
from app.workflow.models import WorkflowInstance

__all__ = [
    "AUDIT_HUB_CLARIFICATION_ANSWERED",
    "AUDIT_HUB_CONFIRMATION_REISSUED",
    "AUDIT_HUB_CONFIRMATION_REJECTED",
    "AUDIT_HUB_DECISION_REJECTED",
    "AUDIT_HUB_IDENTITY_REJECTED",
    "AUDIT_HUB_IDENTITY_VERIFIED",
    "TEMPLATE_HUB_CLARIFICATION",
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
TEMPLATE_HUB_CLARIFICATION = "hub_decision_clarification.html"

AUDIT_HUB_IDENTITY_VERIFIED = "hub_decision.identity_verified"
AUDIT_HUB_IDENTITY_REJECTED = "hub_decision.identity_rejected"
AUDIT_HUB_DECISION_REJECTED = "hub_decision.decision_rejected"
AUDIT_HUB_CONFIRMATION_REISSUED = "hub_decision.confirmation_reissued"
AUDIT_HUB_CONFIRMATION_REJECTED = "hub_decision.confirmation_rejected"
AUDIT_HUB_CLARIFICATION_ANSWERED = "hub_decision.clarification_answered"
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

_LOGOUT_CSRF_CONTEXT = b"ajaimgr-hub-decision-logout-csrf-v1"
_AUTH_TIME_SKEW_SECONDS = 5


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
    question_id: str | None = None
    code_verifier: str = field(default="", repr=False)
    nonce: str = ""
    redirect_uri: str = ""
    force_reauth: bool = False
    created_at: int = 0


@dataclass(frozen=True)
class _VerifiedHumanSession:
    session_data: DecisionSessionData
    identity: Principal
    governance: GovernancePrincipal
    binding: EmployeeChannelBinding
    expected_ref: str


class _PostLockAuthError(Exception):
    """Sentinel raised inside a savepoint when post-lock session/reauth fails."""

    def __init__(self, reason_code: str, *, reauth: bool) -> None:
        self.reason_code = reason_code
        self.reauth = reauth
        super().__init__(reason_code)


class _PostLockRejection(Exception):
    """Sentinel raised when a post-lock domain/identity/binding guard rejects."""

    def __init__(self, reason_code: str, status_code: int) -> None:
        self.reason_code = reason_code
        self.status_code = status_code
        super().__init__(reason_code)


_DELETE_FLOW_COOKIE = (
    DecisionDeleteCookieOp(DECISION_FLOW_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),
)
_CONFLICT_REASONS: frozenset[str] = frozenset(
    {
        "approval_missing",
        "confirmation_missing",
        "confirmation_round_changed",
        "payload_hash_mismatch",
        "policy_version_invalid",
        "replay_detected",
        "task_active_attempt_unreconciled",
        "task_confirmation_expired",
        "task_confirmation_not_found",
        "task_deadline_exceeded",
        "task_invalid_transition",
        "task_reconcile_evidence_missing",
        "task_revision_conflict",
        "task_state_revision_conflict",
    }
)
_EXACT_TASK_EXC_REASONS: frozenset[str] = frozenset(
    {
        "company_scope_mismatch",
        "company_scope_missing",
        "decision_domain_mismatch",
        "confirmation_round_changed",
    }
)
_TERMINAL_REQUEST_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled"}
)


def _ct_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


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


def _domain_denial(task: Task, settings: HubDecisionSettings) -> str | None:
    try:
        domain = resolve_task_decision_domain(task, hub_channel_type=settings.channel_type)
    except (TaskError, ValueError):
        return "decision_domain_mismatch"
    return None if domain == "hub" else "decision_domain_mismatch"


def _task_payload_hash_matches(task: Task, expected_hash: str) -> bool:
    """Verify ``expected_hash == task.payload_hash == payload_hash(dict(task.payload or {}))``."""
    cached = str(task.payload_hash or "")
    if not expected_hash or not cached or not _ct_eq(expected_hash, cached):
        return False
    try:
        if is_sealed(task):
            return payload_intact(task)
        recomputed = payload_hash(dict(task.payload or {}))
    except (TypeError, ValueError):
        return False
    return _ct_eq(expected_hash, recomputed) and _ct_eq(cached, recomputed)


def _gate_for(task: Task) -> str | None:
    if task.state == "awaiting_confirmation":
        return "confirmation"
    if task.state == "awaiting_approval":
        return "approval"
    return None


def _notice(
    status_code: int,
    heading: str,
    detail: str,
    *,
    reason: str | None = None,
    action_url: str | None = None,
    action_label: str | None = None,
    cookies: tuple[DecisionCookieOp, ...] = (),
    deleted_cookies: tuple[DecisionDeleteCookieOp, ...] = (),
    extra_context: Mapping[str, Any] | None = None,
) -> DecisionHtmlResult:
    ctx: dict[str, Any] = {
        **(dict(extra_context) if extra_context else {}),
        "title": heading,
        "heading": heading,
        "detail": detail,
        "action_url": action_url,
        "action_label": action_label,
    }
    return DecisionHtmlResult(
        status_code=status_code,
        template=TEMPLATE_HUB_NOTICE,
        context=ctx,
        headers={"X-Decision-Reason": reason} if reason else {},
        cookies=cookies,
        deleted_cookies=deleted_cookies,
    )


def _login_page(
    status_code: int,
    *,
    auth_url: str | None,
    reauth: bool = False,
    error: str | None = None,
    reason: str | None = None,
    cookies: tuple[DecisionCookieOp, ...] = (),
    extra_context: Mapping[str, Any] | None = None,
) -> DecisionHtmlResult:
    ctx: dict[str, Any] = {
        **(dict(extra_context) if extra_context else {}),
        "title": "重新验证身份" if reauth else "独立受信决策认证",
        "auth_url": auth_url,
        "reauth": reauth,
        "error": error,
    }
    return DecisionHtmlResult(
        status_code=status_code,
        template=TEMPLATE_HUB_LOGIN,
        context=ctx,
        headers={"X-Decision-Reason": reason} if reason else {},
        cookies=cookies,
    )


def _config_notice() -> DecisionHtmlResult:
    return _notice(503, _HEADING_CONFIG, _DETAIL_CONFIG, reason="decision_config_invalid")


def _consequence_description(task: Task, *, action: str = "") -> str:
    if action == "reissue":
        if task.state == "queued":
            return "确认已自然过期。提交重签后，系统将撤销当前过期 Grant、释放未开始执行的排队租约，按 T74 回退至待确认并生成一条全新短时确认链接；重签不会延长审批有效期，也不会重置预算或截止时间。"
        return "确认已自然过期。提交重签后，系统将生成一条全新短时确认链接；重签不会延长审批有效期，也不会重置预算或截止时间。"
    if task.state == "awaiting_confirmation":
        return "提交确认后，系统将原子消费本次确认并按当前载荷哈希推进任务治理评估；若任务后续无需独立审批，可能进入执行队列。明确拒绝将立即通过 T16 终止任务。"
    if task.state == "awaiting_approval":
        return "提交批准后，系统将原子记录独立审批决定并重新评估任务，通过后任务将进入执行队列；提交拒绝后，任务将立即终止为已拒绝状态。"
    return "当前任务不在待决策状态。"


def _step_label(task: Task, *, action: str = "") -> str:
    if action == "reissue":
        return (
            "排队期确认自然过期 · 重签确认（T74 → awaiting_confirmation）"
            if task.state == "queued"
            else "等待期确认自然过期 · 重签确认（生成新确认链接）"
        )
    if task.state == "awaiting_confirmation":
        return "本人意图确认 / 明确拒绝（awaiting_confirmation）"
    if task.state == "awaiting_approval":
        return "独立审批人审批（awaiting_approval）"
    return f"当前状态：{task.state}"


def _old_confirmation_reason(conf: TaskConfirmation | None, now_dt: datetime) -> str:
    if conf is None:
        return "task_confirmation_not_found"
    if conf.status == "expired" or _as_utc(conf.expires_at) <= now_dt:
        return "task_confirmation_expired"
    if conf.status in {"satisfied", "consumed"}:
        return "replay_detected"
    return "task_invalid_transition"


def _extract_task_error_reason(exc: Exception) -> str:
    msg = str(exc)
    if msg in _EXACT_TASK_EXC_REASONS:
        return msg
    return getattr(exc, "reason_code", None) or "task_rejected"


def _peek_task_link_scope(
    session: Session,
    task_id: str,
    *,
    company_id: int | None,
) -> tuple[int | None, tuple[int, ...]]:
    """Unlocked read of ``(operation_id, sorted_request_ids)`` for ``task_id``."""
    op_id = session.scalar(
        select(BusinessOperationTask.operation_id)
        .where(BusinessOperationTask.task_id == task_id)
        .order_by(BusinessOperationTask.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if op_id is None and company_id is not None:
        op_id = session.scalar(
            select(BusinessOperation.id)
            .where(
                BusinessOperation.company_id == company_id,
                BusinessOperation.active_writer_task_id == task_id,
            )
            .order_by(BusinessOperation.id.asc())
            .limit(1)
            .execution_options(populate_existing=True)
        )
    if company_id is None:
        return op_id, ()
    request_ids = tuple(
        sorted(
            {
                int(req_id)
                for req_id in session.scalars(
                    select(BusinessOperationTask.request_id)
                    .where(
                        BusinessOperationTask.company_id == company_id,
                        BusinessOperationTask.task_id == task_id,
                        BusinessOperationTask.request_id.is_not(None),
                    )
                    .execution_options(populate_existing=True)
                )
                if req_id is not None
            }
        )
    )
    return op_id, request_ids


def _lock_task_for_decision(
    session: Session,
    task_id: str,
    *,
    confirmation_id: str | None = None,
    lock_all_confirmations: bool = False,
) -> tuple[Task, BusinessOperation | None, list[TaskConfirmation], dict[int, HubRequest]]:
    """Acquire ``HubRequest -> BusinessOperation -> AuthorizationSource -> Task (-> TaskConfirmation)``.

    Never pre-locks ``Task`` or acquires upper-layer locks while holding ``Task``.
    Pre-reads associated ``HubRequest`` IDs unlocked, locks them in ascending
    primary-key order, then locks ``BusinessOperation``, ``AuthorizationSource``,
    and ``Task``.  Verifies post-lock that the company, linkage, request set,
    and ``hub_authorization`` have not changed concurrently (failing closed).
    """
    peeked_auth = peek_task_auth_source_unlocked(session, task_id)
    with session.no_autoflush:
        task_company_id = session.scalar(
            select(Task.company_id)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        )
        op_id, pre_request_ids = _peek_task_link_scope(
            session, task_id, company_id=task_company_id
        )

    locked_requests: dict[int, HubRequest] = {}
    if pre_request_ids:
        assert task_company_id is not None
        req_rows = session.scalars(
            select(HubRequest)
            .where(
                HubRequest.company_id == task_company_id,
                HubRequest.id.in_(pre_request_ids),
            )
            .order_by(HubRequest.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        locked_requests = {row.id: row for row in req_rows}
        if tuple(sorted(locked_requests.keys())) != pre_request_ids:
            raise TaskError(
                "task_state_revision_conflict",
                "task associated requests changed concurrently",
            )

    locked_op: BusinessOperation | None = None
    if op_id is not None and task_company_id is not None:
        locked_op, _siblings, _parent = lock_business_operation_scope(
            session,
            company_id=task_company_id,
            operation_id=op_id,
            include_parent=False,
        )
    if peeked_auth is not None:
        lock_auth_source_row(session, peeked_auth)
    locked_task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if locked_task is None:
        raise TaskError("task_not_found", "task not found")
    if locked_task.company_id != task_company_id:
        raise TaskError(
            "task_state_revision_conflict",
            "task company scope changed concurrently",
        )
    if locked_op is not None and locked_op.company_id != locked_task.company_id:
        raise TaskError("task_unauthorized_actor", "company_scope_mismatch")
    if any(req.company_id != locked_task.company_id for req in locked_requests.values()):
        raise TaskError("task_unauthorized_actor", "company_scope_mismatch")
    if auth_source_identity(peeked_auth) != auth_source_identity(
        extract_task_auth_source(locked_task.result)
    ):
        raise TaskError(
            "identity_unverified",
            "task authorization source changed concurrently",
        )
    with session.no_autoflush:
        post_op_id, post_request_ids = _peek_task_link_scope(
            session, locked_task.task_id, company_id=locked_task.company_id
        )
    if post_request_ids != pre_request_ids:
        raise TaskError(
            "task_state_revision_conflict",
            "task associated requests changed concurrently",
        )
    if post_op_id != op_id:
        raise TaskError(
            "task_state_revision_conflict",
            "task associated business operation changed concurrently",
        )
    locked_confs: list[TaskConfirmation] = []
    if lock_all_confirmations:
        locked_confs = list(
            session.scalars(
                select(TaskConfirmation)
                .where(TaskConfirmation.task_id == locked_task.task_id)
                .order_by(TaskConfirmation.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
    elif confirmation_id is not None:
        row = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == locked_task.task_id,
                TaskConfirmation.confirmation_id == confirmation_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is not None:
            locked_confs = [row]
    return locked_task, locked_op, locked_confs, locked_requests


def _finalize_operation_and_requests(
    session: Session,
    *,
    updated_task: Task,
    active_op: BusinessOperation | None,
    locked_requests: Mapping[int, HubRequest],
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
    req_status = (
        "failed"
        if updated_task.state == "denied"
        else (
            "in_progress"
            if updated_task.state == "queued"
            else (
                "awaiting_input"
                if updated_task.state in {"awaiting_confirmation", "awaiting_approval"}
                else None
            )
        )
    )
    if req_status is None or updated_task.company_id is None or not locked_requests:
        return
    with session.no_autoflush:
        current_request_ids = {
            int(req_id)
            for req_id in session.scalars(
                select(BusinessOperationTask.request_id)
                .where(
                    BusinessOperationTask.company_id == updated_task.company_id,
                    BusinessOperationTask.task_id == updated_task.task_id,
                    BusinessOperationTask.request_id.is_not(None),
                )
                .execution_options(populate_existing=True)
            )
            if req_id is not None
        }
    updated_any = False
    for req_id in sorted(locked_requests):
        if req_id not in current_request_ids:
            continue
        req_row = locked_requests[req_id]
        if req_row.company_id != updated_task.company_id:
            continue
        if req_row.status in _TERMINAL_REQUEST_STATUSES:
            continue
        req_row.status = req_status
        req_row.updated_at = now_dt
        updated_any = True
    if updated_any:
        session.flush()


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
    def _logout_csrf_token(settings: HubDecisionSettings, data: DecisionSessionData) -> str:
        key = hmac.new(settings.session_secret, _LOGOUT_CSRF_CONTEXT, hashlib.sha256).digest()
        msg = f"{data.session_id}:{data.employee_id}:{data.company_id}:{data.issued_at}".encode("utf-8")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def _now_int(self) -> int:
        return int(self._clock())

    def _now_dt(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), tz=UTC)

    def _sample_clock(self) -> tuple[int, datetime]:
        ts = self._clock()
        return int(ts), datetime.fromtimestamp(ts, tz=UTC)

    def _settings(self) -> HubDecisionSettings:
        return (
            self._explicit_settings
            if self._explicit_settings is not None
            else self._settings_provider()
        )

    @staticmethod
    def _commit_quietly(session: Session) -> None:
        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()

    @staticmethod
    def _csrf_ttl(settings: HubDecisionSettings, data: DecisionSessionData, now: int) -> int:
        return max(
            1,
            min(
                settings.idle_ttl_seconds,
                settings.reauth_window_seconds - max(0, now - data.auth_time),
            ),
        )

    @staticmethod
    def _auth_chrome(settings: HubDecisionSettings, resolved: _VerifiedHumanSession) -> dict[str, Any]:
        g = resolved.governance
        return {
            "verified_label": f"员工 #{g.employee_id}（公司 #{g.company_id}）",
            "logout_csrf": HubDecisionService._logout_csrf_token(settings, resolved.session_data),
        }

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

    @staticmethod
    def _safe_question_auth_url(question_id: str, *, reauth: bool = False) -> str | None:
        try:
            return hub_decision_question_auth_start_path(question_id, reauth=reauth)
        except (ValueError, TypeError):
            return None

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
        session: Session,
        *,
        task: Task,
        expected_ref: str,
        now_dt: datetime,
    ) -> TaskConfirmation | None:
        rows = session.scalars(
            select(TaskConfirmation)
            .where(TaskConfirmation.task_id == task.task_id, TaskConfirmation.status == "pending")
            .order_by(TaskConfirmation.id)
            .execution_options(populate_existing=True)
        ).all()
        matches = [
            row
            for row in rows
            if hub_confirmation_binding_denial(row, expected_ref=expected_ref) is None
            and _as_utc(row.expires_at) > now_dt
        ]
        if len(matches) == 1 and matches[0].payload_hash == task.payload_hash:
            return matches[0]
        return None

    def _consume_csrf(
        self,
        csrf_token: str,
        *,
        expected: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        consumed = self._csrf_store.consume(csrf_token)
        if not isinstance(consumed, dict):
            return None
        for key, value in expected.items():
            if consumed.get(key) != value:
                return None
        return consumed

    def _reissue_preview_check(
        self,
        session: Session,
        *,
        task: Task,
        governance: GovernancePrincipal,
        expected_ref: str,
        now_dt: datetime,
    ) -> tuple[TaskConfirmation | None, str | None]:
        """Unlocked GET preview for re-sign eligibility (POST re-verifies under full DAG locks)."""
        denial = hub_confirmation_eligibility(governance, task)
        if denial is not None:
            return None, denial
        if task.state not in {"awaiting_confirmation", "queued"}:
            return None, "task_invalid_transition"
        if task.due_at is not None and _as_utc(task.due_at) <= now_dt:
            return None, "task_deadline_exceeded"
        try:
            gate_order = _task_dual_gate_order(session, task)
        except TaskError as exc:
            return None, exc.reason_code
        if gate_order != DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
            return None, "policy_version_invalid"
        if not is_task_auth_source_live(session, task, now=now_dt)[0]:
            return None, "identity_unverified"
        if _has_consumed_confirmation(session, task):
            return None, "replay_detected"
        if _has_open_attempt(session, task):
            return None, "task_active_attempt_unreconciled"
        if _has_committed_call_intent_for_pending_dispatch(session, task):
            return None, "task_reconcile_evidence_missing"

        record = _decision_record(session, task)
        constraints = dict(record.constraints) if record is not None else {}
        confirmation_required = bool(constraints.get("required_confirmation")) or (
            task.decision_type == "needs_confirmation"
        )
        approval_required = bool(constraints.get("required_approval"))
        if task.policy_set_id and task.policy_version:
            policy_row = get_active(
                session, task.policy_set_id, task.policy_version, company_id=task.company_id
            )
            if policy_row is not None:
                try:
                    rule = parse_policy_row(session, policy_row).rule_for(
                        (task.requested_capabilities or [""])[0]
                    )
                except PolicyError:
                    return None, "policy_version_invalid"
                if rule is not None:
                    confirmation_required = confirmation_required or rule.required_confirmation
                    approval_required = approval_required or rule.required_approval
        if not confirmation_required:
            return None, "task_invalid_transition"
        if approval_required and not self._preview_approval_live(session, task, now_dt=now_dt):
            return None, "approval_missing"

        try:
            derived = web_channel_binding_for_task(session, task)
        except TaskError as exc:
            return None, exc.reason_code
        if derived != {"channel": "web", "channel_identity_ref": expected_ref}:
            return None, "task_confirmation_channel_mismatch"

        rows = list(
            session.scalars(
                select(TaskConfirmation)
                .where(TaskConfirmation.task_id == task.task_id)
                .order_by(TaskConfirmation.id.asc())
                .execution_options(populate_existing=True)
            )
        )
        if not rows:
            return None, "task_confirmation_not_found"

        if task.state == "queued":
            bound_id = (task.confirmation_ref or {}).get("confirmation_id")
            bound = next((r for r in rows if r.confirmation_id == bound_id), None)
            if (
                bound is None
                or bound.payload_hash != task.payload_hash
                or bound.consumed_at is not None
                or bound.consumed_by_call_id is not None
                or bound.satisfied_at is None
                or bound.status not in {"satisfied", "expired"}
            ):
                return None, "confirmation_missing"
            if _as_utc(bound.expires_at) > now_dt:
                return None, "task_invalid_transition"
            return (
                (None, binding_denial)
                if (binding_denial := hub_confirmation_binding_denial(bound, expected_ref=expected_ref))
                else (bound, None)
            )

        if any(r.status == "pending" and _as_utc(r.expires_at) > now_dt for r in rows):
            return None, "task_confirmation_pending"
        matching = [r for r in rows if r.payload_hash == task.payload_hash]
        if not matching:
            return None, "task_confirmation_not_found"
        latest = matching[-1]
        ref_id = (task.confirmation_ref or {}).get("confirmation_id")
        if isinstance(ref_id, str) and ref_id and latest.confirmation_id != ref_id:
            return None, "task_confirmation_not_found"
        if latest.status not in {"expired", "pending"} or _as_utc(latest.expires_at) > now_dt:
            return None, "task_confirmation_not_found"
        if latest.consumed_at is not None or latest.consumed_by_call_id is not None:
            return None, "replay_detected"
        binding_denial = hub_confirmation_binding_denial(latest, expected_ref=expected_ref)
        return (None, binding_denial) if binding_denial else (latest, None)

    @staticmethod
    def _preview_approval_live(session: Session, task: Task, *, now_dt: datetime) -> bool:
        live = _live_approval_ref(task, now=now_dt)
        if live is None or task.workflow_instance_id is None:
            return False
        wf = session.scalar(
            select(WorkflowInstance)
            .where(WorkflowInstance.id == task.workflow_instance_id)
            .execution_options(populate_existing=True)
        )
        if wf is None or wf.status != "approved":
            return False
        approver_id = live.get("approver_principal_id")
        if not isinstance(approver_id, str) or not approver_id.startswith("prin_"):
            return False
        if task.approver_principal_id is not None and approver_id != task.approver_principal_id:
            return False
        try:
            approver = resolve_governance_principal(session, approver_id, principal_type="person")
        except (GovernanceError, TaskError):
            return False
        if task.approver_employee_id is not None and approver.employee_id != task.approver_employee_id:
            return False
        cap = (task.requested_capabilities or [None])[0] if task.requested_capabilities else None
        return _approver_is_independent(approver, task) and _approver_has_live_business_authority(
            session, approver, company_id=task.company_id, capability=cap
        )

    # -- Sanitized audit helpers ----------------------------------------------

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
        task: Task | None,
        gate: str,
        reason_code: str,
        confirmation_id: str | None,
        request_id: str | None,
        question_id: str | None = None,
    ) -> None:
        details: dict[str, Any] = {"gate": gate, "result": "rejected", "reason_code": reason_code}
        resource_type = "task"
        resource_id = ""
        if task is not None:
            details.update(
                {
                    "task_id": task.task_id,
                    "payload_hash": task.payload_hash,
                    "state_revision": task.state_revision,
                }
            )
            resource_id = task.task_id
        if question_id:
            details["question_id"] = _short_text(question_id, 80)
            if task is None:
                resource_type = "clarification_question"
                resource_id = question_id
        if confirmation_id:
            details["confirmation_id"] = _short_text(confirmation_id, 80)
        try:
            record_event(
                session,
                actor_id=governance.employee_id,
                action=AUDIT_HUB_DECISION_REJECTED,
                resource_type=resource_type,
                resource_id=resource_id or governance.principal_id,
                request_id=request_id,
                details=details,
            )
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()

    # -- Live session & post-lock re-verification -----------------------------

    def _resolve_session(
        self,
        session: Session,
        settings: HubDecisionSettings,
        cookie_value: str | None,
        *,
        now_int: int | None = None,
        commit_on_inactive: bool = False,
    ) -> _VerifiedHumanSession | None:
        now = self._now_int() if now_int is None else now_int
        data = verify_decision_session_token(
            settings.session_secret,
            cookie_value,
            now=now,
            revocations=self._revocations,
        )
        if data is None or not self._active_sessions.is_active(data.session_id, now=now):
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
            if commit_on_inactive:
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

    def _reverify_session_post_lock(
        self,
        session: Session,
        settings: HubDecisionSettings,
        session_cookie: str | None,
        original: _VerifiedHumanSession,
        *,
        post_now_int: int,
    ) -> _VerifiedHumanSession:
        """Re-check session liveness and 5m re-auth window under lock (never commits)."""
        live = self._resolve_session(
            session,
            settings,
            session_cookie,
            now_int=post_now_int,
            commit_on_inactive=False,
        )
        if (
            live is None
            or live.session_data.session_id != original.session_data.session_id
            or live.governance.employee_id != original.governance.employee_id
            or live.governance.company_id != original.governance.company_id
            or live.governance.principal_id != original.governance.principal_id
            or live.expected_ref != original.expected_ref
        ):
            raise _PostLockAuthError("session_required", reauth=False)
        if not is_within_reauth_window(
            live.session_data,
            reauth_window_seconds=settings.reauth_window_seconds,
            now=post_now_int,
        ):
            raise _PostLockAuthError("reauth_required", reauth=True)
        return live

    def _refreshed_cookie(
        self, settings: HubDecisionSettings, data: DecisionSessionData
    ) -> DecisionCookieOp:
        now = self._now_int()
        token, refreshed = refresh_decision_session_token(
            settings.session_secret,
            data,
            idle_ttl_seconds=settings.idle_ttl_seconds,
            now=now,
        )
        return DecisionCookieOp(
            name=DECISION_SESSION_COOKIE_NAME,
            value=token,
            options=decision_session_cookie_kwargs(
                max_age=max(1, refreshed.absolute_expires_at - now),
                secure=settings.cookie_secure,
            ),
        )

    def _rotate_and_issue_session(
        self,
        settings: HubDecisionSettings,
        *,
        existing_session_cookie: str | None,
        employee_id: int,
        company_id: int,
        principal_id: str,
        binding_id: int,
        auth_method: str,
        auth_time: int,
        now: int,
        location: str,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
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
            employee_id=employee_id,
            company_id=company_id,
            principal_id=principal_id,
            binding_id=binding_id,
            channel_type=settings.channel_type,
            auth_method=auth_method,
            auth_time=auth_time,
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
                deleted_cookies=_DELETE_FLOW_COOKIE,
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
            deleted_cookies=_DELETE_FLOW_COOKIE,
        )

    # -- OIDC Auth Flow -------------------------------------------------------

    def start_authorization(
        self,
        *,
        task_id: str | None = None,
        confirmation_id: str | None = None,
        question_id: str | None = None,
        force_reauth: bool = False,
        existing_session_cookie: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        has_task = isinstance(task_id, str) and bool(task_id.strip())
        has_question = isinstance(question_id, str) and bool(question_id.strip())
        if has_task == has_question:
            return _notice(
                400, "链接不完整", "认证请求必须且只能指定一个任务或一个补充问题。", reason="invalid_target"
            )

        normalized_conf: str | None = None
        normalized_task = ""
        normalized_question: str | None = None
        if has_question:
            assert question_id is not None
            if confirmation_id is not None and str(confirmation_id).strip():
                return _notice(400, "链接无效", "问题登录链接不接受 confirmation_id。", reason="invalid_link")
            normalized_question = question_id.strip()
            if self._safe_question_auth_url(normalized_question, reauth=bool(force_reauth)) is None:
                return _notice(400, "链接无效", "补充问题链接无效。", reason="invalid_link")
        else:
            assert task_id is not None
            normalized_task = task_id.strip()
            normalized_conf = (
                confirmation_id.strip()
                if isinstance(confirmation_id, str) and confirmation_id.strip()
                else None
            )
            if self._safe_auth_url(normalized_task, normalized_conf) is None:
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
        flow_id = secrets.token_urlsafe(32)
        nonce = generate_nonce()
        record = _PendingOidcFlow(
            flow_id=flow_id,
            task_id=normalized_task,
            confirmation_id=normalized_conf,
            question_id=normalized_question,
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
                503, _HEADING_AUTH_UNAVAILABLE, "当前无法开始新的身份认证，请稍后重试。", reason="state_store_full"
            )
        location = build_oidc_authorization_url(
            settings,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge_s256(verifier),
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

        record = self._state_store.consume(state)
        if not isinstance(record, _PendingOidcFlow):
            return _notice(
                400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID,
                reason="state_invalid", deleted_cookies=_DELETE_FLOW_COOKIE,
            )
        if record.redirect_uri != settings.oidc_redirect_uri:
            return _notice(
                400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID,
                reason="redirect_uri_mismatch", deleted_cookies=_DELETE_FLOW_COOKIE,
            )
        if not isinstance(flow_cookie, str) or not flow_cookie or not _ct_eq(flow_cookie, record.flow_id):
            return _notice(
                400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID,
                reason="flow_cookie_mismatch", deleted_cookies=_DELETE_FLOW_COOKIE,
            )
        if error is not None or not isinstance(code, str) or not code:
            return _notice(
                400, _HEADING_AUTH_INCOMPLETE, _DETAIL_AUTH_INCOMPLETE,
                reason="auth_incomplete", deleted_cookies=_DELETE_FLOW_COOKIE,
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
            return _notice(
                503 if exc.transient else 403,
                _HEADING_AUTH_UNAVAILABLE if exc.transient else _HEADING_AUTH_FAILED,
                _DETAIL_AUTH_UNAVAILABLE if exc.transient else _DETAIL_AUTH_FAILED,
                reason=exc.code,
                deleted_cookies=_DELETE_FLOW_COOKIE,
            )
        except Exception:  # noqa: BLE001
            return _notice(
                503, _HEADING_AUTH_UNAVAILABLE, _DETAIL_AUTH_UNAVAILABLE,
                reason="verifier_error", deleted_cookies=_DELETE_FLOW_COOKIE,
            )

        fail_reason: str | None = None
        if verified.issuer != settings.oidc_issuer:
            fail_reason = "issuer_mismatch"
        elif (
            isinstance(verified.auth_time, bool)
            or not isinstance(verified.auth_time, int)
            or verified.auth_time > now + _AUTH_TIME_SKEW_SECONDS
        ):
            fail_reason = "auth_time_invalid"
        elif record.force_reauth and verified.auth_time < record.created_at - _AUTH_TIME_SKEW_SECONDS:
            fail_reason = "reauth_required"
        elif (now - verified.auth_time) > settings.reauth_window_seconds:
            fail_reason = "reauth_required"
        if fail_reason is not None:
            return _notice(
                403, _HEADING_AUTH_FAILED, _DETAIL_AUTH_FAILED,
                reason=fail_reason, deleted_cookies=_DELETE_FLOW_COOKIE,
            )

        try:
            principal = resolve_principal(
                session, channel_type=settings.channel_type, external_user_id=verified.subject
            )
        except ChannelIdentityRejectedError:
            return _notice(
                403, _HEADING_AUTH_FAILED, _DETAIL_AUTH_FAILED,
                reason="channel_identity_rejected", deleted_cookies=_DELETE_FLOW_COOKIE,
            )

        resolved_pair = resolve_hub_human_principal(
            session, employee_id=principal.employee_id, expected_company_id=principal.company_id
        )
        if resolved_pair is None:
            self._commit_quietly(session)
            return _notice(
                403, _HEADING_AUTH_FAILED, _DETAIL_AUTH_FAILED,
                reason="principal_inactive", deleted_cookies=_DELETE_FLOW_COOKIE,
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
                session, governance=governance, method=verified.method,
                channel_type=settings.channel_type, identity_hash=identity_hash,
                task_id=record.task_id or (record.question_id or ""), gate="unknown",
                reason_code="hub_binding_unresolved", request_id=request_id,
            )
            return _notice(
                403, _HEADING_AUTH_FAILED, _DETAIL_AUTH_FAILED,
                reason="hub_binding_unresolved", deleted_cookies=_DELETE_FLOW_COOKIE,
            )
        try:
            expected_ref = hub_channel_identity_ref_for_binding(binding.id)
        except ValueError:
            return _notice(
                403, _HEADING_AUTH_FAILED, _DETAIL_AUTH_FAILED,
                reason="hub_binding_unresolved", deleted_cookies=_DELETE_FLOW_COOKIE,
            )

        location, err_result = self._authorize_callback_target(
            session,
            settings=settings,
            record=record,
            governance=governance,
            expected_ref=expected_ref,
            method=verified.method,
            identity_hash=identity_hash,
            request_id=request_id,
        )
        if err_result is not None or location is None:
            return err_result  # type: ignore[return-value]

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
                500, "身份认证未完成", "暂时无法保存认证结果，请稍后重试。",
                reason="audit_commit_failed", deleted_cookies=_DELETE_FLOW_COOKIE,
            )

        return self._rotate_and_issue_session(
            settings,
            existing_session_cookie=existing_session_cookie,
            employee_id=principal.employee_id,
            company_id=principal.company_id,
            principal_id=governance.principal_id,
            binding_id=binding.id,
            auth_method=verified.method,
            auth_time=verified.auth_time,
            now=self._now_int(),
            location=location,
        )

    def _authorize_callback_target(
        self,
        session: Session,
        *,
        settings: HubDecisionSettings,
        record: _PendingOidcFlow,
        governance: GovernancePrincipal,
        expected_ref: str,
        method: str,
        identity_hash: str,
        request_id: str | None,
    ) -> tuple[str | None, DecisionHtmlResult | None]:
        def reject_target(
            status: int, heading: str, detail: str, *, target_id: str, gate: str, reason: str
        ) -> tuple[None, DecisionHtmlResult]:
            self._record_identity_rejected(
                session, governance=governance, method=method,
                channel_type=settings.channel_type, identity_hash=identity_hash,
                task_id=target_id, gate=gate, reason_code=reason, request_id=request_id,
            )
            return None, _notice(status, heading, detail, reason=reason, deleted_cookies=_DELETE_FLOW_COOKIE)

        if record.question_id is not None:
            question = get_clarification_question(session, question_id=record.question_id)
            if question is None:
                return reject_target(
                    404, "未找到补充问题", "请求的补充问题不存在或当前不可用。",
                    target_id=record.question_id, gate="clarification", reason="clarification_not_found",
                )
            q_denial = self._question_access_denial(session, settings, question, governance, expected_ref)
            if q_denial is not None:
                return reject_target(
                    403, _HEADING_NOT_ELIGIBLE, _DETAIL_NOT_ELIGIBLE,
                    target_id=question.task_id or question.question_id,
                    gate="clarification",
                    reason=q_denial,
                )
            q_target_id = question.task_id or question.question_id
            req_row = session.scalar(
                select(HubRequest)
                .where(HubRequest.id == question.request_id)
                .execution_options(populate_existing=True)
            )
            if req_row is None or req_row.company_id != question.company_id:
                return reject_target(
                    404, "未找到关联请求", "关联的请求记录不存在。",
                    target_id=q_target_id, gate="clarification", reason="clarification_not_found",
                )
            now_dt = self._now_dt()
            if question.status == "answered":
                return reject_target(
                    403, "补充问题已处理", "该补充问题已处理，旧链接不能再用于发起认证会话。",
                    target_id=q_target_id, gate="clarification", reason="replay_detected",
                )
            if question.status == "expired" or (
                question.status == "pending" and _as_utc(question.expires_at) <= now_dt
            ):
                return reject_target(
                    403, "补充问题已过期", "该补充问题已超过有效期，不再接受认证或提交。",
                    target_id=q_target_id, gate="clarification", reason="clarification_expired",
                )
            if question.status == "cancelled":
                return reject_target(
                    403, "补充问题已取消", "该补充问题已取消，不再接受认证或提交。",
                    target_id=q_target_id, gate="clarification", reason="clarification_cancelled",
                )
            if question.status != "pending":
                return reject_target(
                    403, "补充问题已失效", "该补充问题当前不可作答，不再接受认证或提交。",
                    target_id=q_target_id, gate="clarification", reason="clarification_revision_mismatch",
                )
            task_row = self._load_task(session, question.task_id or "") if question.scope == "task" else None
            if question.scope == "task" and task_row is None:
                return reject_target(
                    404, "未找到关联任务", "关联的任务不存在。",
                    target_id=q_target_id, gate="clarification", reason="task_not_found",
                )
            if req_row.plan_revision != question.plan_revision or (
                task_row is not None
                and (
                    task_row.state != "awaiting_clarification"
                    or task_row.state_revision != question.task_state_revision
                    or task_row.payload_hash != question.task_payload_hash
                )
            ):
                return reject_target(
                    403, "问题版本已过期", "关联请求或任务的版本状态已发生变化，无法使用旧问题链接。",
                    target_id=q_target_id, gate="clarification", reason="clarification_revision_mismatch",
                )
            return hub_decision_question_path(question.question_id), None

        task = self._load_task(session, record.task_id)
        if task is None:
            return reject_target(
                404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND,
                target_id=record.task_id, gate="unknown", reason="task_not_found",
            )
        gate = _gate_for(task)
        confirmation: TaskConfirmation | None = None
        denial = hub_company_scope_denial(governance, task) or _domain_denial(task, settings)
        now_dt = self._now_dt()
        if denial is None:
            if task.state == "awaiting_confirmation":
                denial = hub_confirmation_eligibility(governance, task)
                if denial is None:
                    if record.confirmation_id is not None:
                        confirmation = self._load_confirmation(
                            session, task_id=task.task_id, confirmation_id=record.confirmation_id
                        )
                        denial = (
                            "task_confirmation_not_found"
                            if confirmation is None
                            else self._pending_confirmation_denial(
                                confirmation, governance=governance, expected_ref=expected_ref, now_dt=now_dt
                            )
                        )
                    else:
                        confirmation = self._find_matching_pending_confirmation(
                            session, task=task, expected_ref=expected_ref, now_dt=now_dt
                        )
                        if confirmation is not None:
                            denial = self._pending_confirmation_denial(
                                confirmation, governance=governance, expected_ref=expected_ref, now_dt=now_dt
                            )
                        else:
                            reissue_prev, reissue_denial = self._reissue_preview_check(
                                session, task=task, governance=governance, expected_ref=expected_ref, now_dt=now_dt
                            )
                            if reissue_prev is None or reissue_denial is not None:
                                denial = reissue_denial or "task_confirmation_not_found"
            elif record.confirmation_id is not None:
                denial = hub_confirmation_eligibility(governance, task)
                if denial is None:
                    old_conf = self._load_confirmation(
                        session, task_id=task.task_id, confirmation_id=record.confirmation_id
                    )
                    if (
                        old_conf is not None
                        and hub_confirmation_binding_denial(old_conf, expected_ref=expected_ref) is not None
                    ):
                        denial = "task_confirmation_not_found"
                    else:
                        denial = _old_confirmation_reason(old_conf, now_dt)
            elif task.state == "awaiting_approval":
                denial = (
                    "task_approval_not_found"
                    if task.workflow_instance_id is None
                    else hub_approval_eligibility(governance, task)
                )
            else:
                denial = hub_task_access_denial(governance, task)

        if denial is not None:
            return reject_target(
                403, _HEADING_NOT_ELIGIBLE, _DETAIL_NOT_ELIGIBLE,
                target_id=task.task_id, gate=gate or "none", reason=denial,
            )
        return (
            hub_decision_task_path(
                task.task_id,
                confirmation_id=confirmation.confirmation_id if confirmation is not None else None,
            ),
            None,
        )

    @staticmethod
    def _pending_confirmation_denial(
        confirmation: TaskConfirmation,
        *,
        governance: GovernancePrincipal,
        expected_ref: str,
        now_dt: datetime,
    ) -> str | None:
        denial = hub_confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return denial
        if confirmation.status == "pending":
            return "task_confirmation_expired" if _as_utc(confirmation.expires_at) <= now_dt else None
        if confirmation.status == "satisfied":
            return None if confirmation.confirmed_by_principal_id == governance.principal_id else "replay_detected"
        if confirmation.status == "consumed":
            return "replay_detected"
        if confirmation.status == "expired":
            return "task_confirmation_expired"
        return "confirmation_missing"

    def _question_access_denial(
        self,
        session: Session,
        settings: HubDecisionSettings,
        question: ClarificationQuestion,
        governance: GovernancePrincipal,
        expected_ref: str,
    ) -> str | None:
        if question.company_id != governance.company_id:
            return "company_scope_mismatch"
        if (
            question.requester_employee_id != governance.employee_id
            or question.requester_principal_id != governance.principal_id
        ):
            return "clarification_actor_invalid"
        bind_denial = hub_question_channel_binding_denial(question.channel_binding, expected_ref=expected_ref)
        if bind_denial is not None:
            return bind_denial
        if question.scope == "task":
            q_task = self._load_task(session, question.task_id or "")
            if q_task is None:
                return "task_not_found"
            denial = hub_company_scope_denial(governance, q_task) or _domain_denial(q_task, settings)
            if denial is not None:
                return denial
            link_id = session.scalar(
                select(BusinessOperationTask.id)
                .where(
                    BusinessOperationTask.company_id == question.company_id,
                    BusinessOperationTask.request_id == question.request_id,
                    BusinessOperationTask.task_id == q_task.task_id,
                )
                .limit(1)
            )
            if link_id is None:
                return "clarification_task_link_missing"
        return None

    # -- Decision Page Rendering ----------------------------------------------

    def _decision_context(
        self,
        *,
        settings: HubDecisionSettings,
        resolved: _VerifiedHumanSession,
        task: Task,
        summary: Any,
        action: str,
        confirmation: TaskConfirmation | None,
        csrf_token: str,
        reject_csrf_token: str | None,
        expired_warning: str | None,
        now: int,
    ) -> dict[str, Any]:
        g = resolved.governance
        sd = resolved.session_data
        return {
            "title": "独立受信决策",
            "task_id": task.task_id,
            "task_state": task.state,
            "state_revision": task.state_revision,
            "step_label": _step_label(task, action=action),
            "consequence": _consequence_description(task, action=action),
            "task_summary": _short_text(task.summary),
            "verified_label": f"员工 #{g.employee_id}（公司 #{g.company_id}）",
            "verified_ref": g.principal_id,
            "summary": summary,
            "payload_hash": task.payload_hash or "",
            "confirmation_id": confirmation.confirmation_id if confirmation is not None else None,
            "confirmation_expires_at": (
                _as_utc(confirmation.expires_at).strftime("%Y-%m-%d %H:%M:%S UTC")
                if confirmation is not None
                else None
            ),
            "reauth_remaining_seconds": max(
                0, settings.reauth_window_seconds - max(0, now - sd.auth_time)
            ),
            "action": action,
            "csrf_token": csrf_token,
            "reject_csrf_token": reject_csrf_token,
            "logout_csrf": self._logout_csrf_token(settings, sd),
            "expired_warning": expired_warning,
        }

    def _issue_csrf(
        self,
        settings: HubDecisionSettings,
        resolved: _VerifiedHumanSession,
        *,
        now: int,
        payload: Mapping[str, Any],
    ) -> str:
        base = {
            "session_id": resolved.session_data.session_id,
            "employee_id": resolved.governance.employee_id,
            "company_id": resolved.governance.company_id,
            **dict(payload),
        }
        return self._csrf_store.issue(base, ttl_seconds=self._csrf_ttl(settings, resolved.session_data, now))

    def _render_reissue_page(
        self,
        *,
        settings: HubDecisionSettings,
        resolved: _VerifiedHumanSession,
        auth_chrome: Mapping[str, Any],
        task: Task,
        prev_confirmation: TaskConfirmation,
        summary: Any,
        reauth_fresh: bool,
        reauth_url: str | None,
        refreshed_cookies: tuple[DecisionCookieOp, ...],
        now: int,
    ) -> DecisionHtmlResult:
        if not reauth_fresh:
            return _login_page(
                401, auth_url=reauth_url, reauth=True,
                error="重签确认需在 5 分钟重认证窗口内完成，请重新验证身份后提交。",
                reason="reauth_required", cookies=refreshed_cookies, extra_context=auth_chrome,
            )
        try:
            reissue_csrf = self._issue_csrf(
                settings,
                resolved,
                now=now,
                payload={
                    "action": "reissue",
                    "task_id": task.task_id,
                    "confirmation_id": "",
                    "previous_confirmation_id": prev_confirmation.confirmation_id,
                    "expected_revision": task.state_revision,
                    "payload_hash": task.payload_hash or "",
                },
            )
        except OneTimeStoreFull:
            return _notice(503, "独立决策页面暂时不可用", "当前无法打开重签确认表单，请稍后重试。", reason="csrf_store_full")
        return DecisionHtmlResult(
            status_code=200,
            template=TEMPLATE_HUB_DECISION,
            context=self._decision_context(
                settings=settings, resolved=resolved, task=task, summary=summary,
                action="reissue", confirmation=None, csrf_token=reissue_csrf,
                reject_csrf_token=None,
                expired_warning="上一轮确认已自然过期，旧确认链接已永久失效；请由本人显式提交重签以生成全新短时确认链接。",
                now=now,
            ),
            cookies=refreshed_cookies,
        )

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

        resolved = self._resolve_session(session, settings, session_cookie, commit_on_inactive=True)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        refreshed = (self._refreshed_cookie(settings, resolved.session_data),)
        chrome = self._auth_chrome(settings, resolved)
        governance = resolved.governance
        expected_ref = resolved.expected_ref
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reason="task_not_found", extra_context=chrome)

        for denial, title, detail in (
            (hub_company_scope_denial(governance, task), "无权访问该决策页面", "当前认证身份不属于该任务的所属组织。"),
            (_domain_denial(task, settings), "认证域不匹配", "该任务不属于当前独立 Hub 人类决策认证域。"),
        ):
            if denial is not None:
                self._record_decision_rejected(
                    session, governance=governance, task=task, gate="access",
                    reason_code=denial, confirmation_id=confirmation_id, request_id=request_id,
                )
                return _notice(403, title, detail, reason=denial, extra_context=chrome)

        now, now_dt = self._sample_clock()
        reauth_fresh = is_within_reauth_window(
            resolved.session_data, reauth_window_seconds=settings.reauth_window_seconds, now=now
        )
        reauth_url = self._safe_auth_url(task_id, confirmation_id, reauth=True)
        summary = build_operation_summary(task)

        # "queued" covers the reissue form of an expired confirmation.
        if summary.targets_unpresentable and task.state in (
            "awaiting_confirmation",
            "awaiting_approval",
            "queued",
        ):
            return _notice(
                409,
                TARGETS_REFUSED_HEADING,
                TARGETS_REFUSED_DETAIL,
                reason="decision_targets_unpresentable",
                extra_context=chrome,
            )

        if task.state == "awaiting_confirmation":
            return self._render_confirmation_state(
                session, settings=settings, resolved=resolved, chrome=chrome, task=task,
                confirmation_id=confirmation_id, expected_ref=expected_ref, summary=summary,
                reauth_fresh=reauth_fresh, reauth_url=reauth_url, refreshed=refreshed,
                now=now, now_dt=now_dt,
            )

        if confirmation_id is not None:
            if hub_confirmation_eligibility(governance, task) is not None:
                reason = "task_invalid_transition"
            else:
                old_conf = self._load_confirmation(
                    session, task_id=task.task_id, confirmation_id=confirmation_id
                )
                if (
                    old_conf is not None
                    and hub_confirmation_binding_denial(old_conf, expected_ref=expected_ref) is not None
                ):
                    reason = "task_confirmation_not_found"
                else:
                    reason = _old_confirmation_reason(old_conf, now_dt)
            return _notice(
                409,
                "旧确认链接已拒绝",
                (
                    "排队期确认链接不可重用或自动换签，请通过任务入口重新发起确认重签。"
                    if task.state == "queued"
                    else "旧确认链接在当前任务状态下不可重用或降级为任务入口，请使用不含 confirmation_id 的任务入口。"
                ),
                reason=reason,
                cookies=refreshed,
                extra_context=chrome,
            )

        if task.state == "awaiting_approval":
            denial = hub_approval_eligibility(governance, task)
            if denial is None and task.workflow_instance_id is None:
                denial = "task_approval_not_found"
            if denial is not None:
                if denial in {"self_approval_forbidden", "task_approval_not_found"} and governance.principal_id in {
                    task.requester_principal_id, task.owner_principal_id
                }:
                    return _notice(
                        200, "等待独立审批", "确认已记录，当前等待独立审批人处理。",
                        cookies=refreshed, extra_context=chrome,
                    )
                return _notice(403, "无权审批该任务", "当前已认证身份不能对该任务作出审批决定。", reason=denial, extra_context=chrome)
            if not reauth_fresh:
                return _login_page(
                    401, auth_url=reauth_url, reauth=True,
                    error="高风险审批需在 5 分钟重认证窗口内完成，请重新验证身份后提交。",
                    reason="reauth_required", cookies=refreshed, extra_context=chrome,
                )
            try:
                csrf = self._issue_csrf(
                    settings, resolved, now=now,
                    payload={
                        "action": "approve", "task_id": task.task_id, "confirmation_id": "",
                        "expected_revision": task.state_revision, "payload_hash": task.payload_hash or "",
                    },
                )
            except OneTimeStoreFull:
                return _notice(503, "独立决策页面暂时不可用", "当前无法打开新的决定表单，请稍后重试。", reason="csrf_store_full")
            return DecisionHtmlResult(
                status_code=200,
                template=TEMPLATE_HUB_DECISION,
                context=self._decision_context(
                    settings=settings, resolved=resolved, task=task, summary=summary,
                    action="approve", confirmation=None, csrf_token=csrf,
                    reject_csrf_token=None, expired_warning=None, now=now,
                ),
                cookies=refreshed,
            )

        if task.state == "queued":
            prev_conf, reissue_denial = self._reissue_preview_check(
                session, task=task, governance=governance, expected_ref=expected_ref, now_dt=now_dt
            )
            if prev_conf is not None and reissue_denial is None:
                return self._render_reissue_page(
                    settings=settings, resolved=resolved, auth_chrome=chrome, task=task,
                    prev_confirmation=prev_conf, summary=summary, reauth_fresh=reauth_fresh,
                    reauth_url=reauth_url, refreshed_cookies=refreshed, now=now,
                )

        denial = hub_task_access_denial(governance, task)
        if denial is not None:
            return _notice(403, "无权访问该决策页面", "当前已认证身份不是该任务的合格决策人。", reason=denial, extra_context=chrome)
        return _notice(
            200, "当前无需决定",
            f"任务当前状态为 {task.state}，没有需要在独立决策页面提交的决定。",
            cookies=refreshed, extra_context=chrome,
        )

    def _render_confirmation_state(
        self,
        session: Session,
        *,
        settings: HubDecisionSettings,
        resolved: _VerifiedHumanSession,
        chrome: Mapping[str, Any],
        task: Task,
        confirmation_id: str | None,
        expected_ref: str,
        summary: Any,
        reauth_fresh: bool,
        reauth_url: str | None,
        refreshed: tuple[DecisionCookieOp, ...],
        now: int,
        now_dt: datetime,
    ) -> DecisionHtmlResult:
        denial = hub_confirmation_eligibility(resolved.governance, task)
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
                    return _notice(
                        409, "未找到待确认记录", "该任务没有对应的待确认记录。",
                        reason="task_confirmation_not_found", cookies=refreshed, extra_context=chrome,
                    )
            else:
                confirmation = self._find_matching_pending_confirmation(
                    session, task=task, expected_ref=expected_ref, now_dt=now_dt
                )
                if confirmation is None:
                    prev_conf, reissue_denial = self._reissue_preview_check(
                        session, task=task, governance=resolved.governance,
                        expected_ref=expected_ref, now_dt=now_dt,
                    )
                    if prev_conf is not None and reissue_denial is None:
                        return self._render_reissue_page(
                            settings=settings, resolved=resolved, auth_chrome=chrome, task=task,
                            prev_confirmation=prev_conf, summary=summary, reauth_fresh=reauth_fresh,
                            reauth_url=reauth_url, refreshed_cookies=refreshed, now=now,
                        )
                    return _notice(
                        409, "未找到待确认记录", "该任务没有可由当前身份确认或重签的待确认记录。",
                        reason=reissue_denial or "task_confirmation_not_found",
                        cookies=refreshed, extra_context=chrome,
                    )
            denial = hub_confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return _notice(403, "无权确认该任务", "当前已认证身份不能对该任务作出确认。", reason=denial, extra_context=chrome)
        assert confirmation is not None
        if confirmation.status != "pending":
            reason_header = (
                "task_confirmation_expired"
                if confirmation.status == "expired"
                else ("replay_detected" if confirmation.status in {"satisfied", "consumed"} else "confirmation_missing")
            )
            return _notice(
                409 if confirmation.status == "expired" else 200,
                "该确认已失效或已处理",
                f"该确认当前状态为 {confirmation.status}，旧链接不再接受提交。",
                reason=reason_header, cookies=refreshed, extra_context=chrome,
            )
        if _as_utc(confirmation.expires_at) <= now_dt:
            return _notice(
                409, "确认链接已过期", "该确认已超过有效期，旧链接不再接受确认或重签。",
                reason="task_confirmation_expired", cookies=refreshed, extra_context=chrome,
            )
        if not reauth_fresh:
            return _login_page(
                401, auth_url=reauth_url, reauth=True,
                error="高风险确认需在 5 分钟重认证窗口内完成，请重新验证身份后提交。",
                reason="reauth_required", cookies=refreshed, extra_context=chrome,
            )
        try:
            csrf = self._issue_csrf(
                settings, resolved, now=now,
                payload={
                    "action": "confirm", "task_id": task.task_id,
                    "confirmation_id": confirmation.confirmation_id,
                    "expected_revision": task.state_revision, "payload_hash": task.payload_hash or "",
                },
            )
            reject_csrf = self._issue_csrf(
                settings, resolved, now=now,
                payload={
                    "action": "reject_confirm", "task_id": task.task_id,
                    "confirmation_id": confirmation.confirmation_id,
                    "expected_revision": task.state_revision, "payload_hash": task.payload_hash or "",
                },
            )
        except OneTimeStoreFull:
            return _notice(503, "独立决策页面暂时不可用", "当前无法打开新的决定表单，请稍后重试。", reason="csrf_store_full")
        return DecisionHtmlResult(
            status_code=200,
            template=TEMPLATE_HUB_DECISION,
            context=self._decision_context(
                settings=settings, resolved=resolved, task=task, summary=summary,
                action="confirm", confirmation=confirmation, csrf_token=csrf,
                reject_csrf_token=reject_csrf, expired_warning=None, now=now,
            ),
            cookies=refreshed,
        )

    # -- Atomic Task Decision Submission (shared DAG-lock + post-lock checks) -

    def _run_task_decision_post(
        self,
        session: Session,
        *,
        task_id: str,
        gate: str,
        action: str,
        confirmation_id: str | None,
        csrf_token: str,
        expected_revision: str | int | None,
        submitted_payload_hash: str | None,
        session_cookie: str | None,
        request_id: str | None,
        reauth_error: str,
        commit_error: str,
        lock_all_confirmations: bool = False,
        require_prev_conf_id: bool = False,
        pre_csrf_check: Callable[[Task, GovernancePrincipal], tuple[str, int] | None] | None = None,
        execute_locked: Callable[
            [
                _VerifiedHumanSession,
                Task,
                BusinessOperation | None,
                list[TaskConfirmation],
                dict[int, HubRequest],
                dict[str, Any],
                int,
                str,
                datetime,
                int,
            ],
            str,
        ],
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        conf_val = (confirmation_id or "").strip() if confirmation_id is not None else None
        auth_url = self._safe_auth_url(task_id, conf_val)
        if auth_url is None:
            return _notice(400, "链接无效", "决策页面链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie, commit_on_inactive=True)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        governance = resolved.governance
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reason="task_not_found")

        def reject(reason: str, status_code: int, conf_id: str | None = conf_val or None) -> DecisionHtmlResult:
            self._record_decision_rejected(
                session, governance=governance, task=task, gate=gate,
                reason_code=reason, confirmation_id=conf_id, request_id=request_id,
            )
            return _notice(status_code, _HEADING_DECISION_REJECTED, _DETAIL_DECISION_REJECTED, reason=reason)

        def reauth_page() -> DecisionHtmlResult:
            self._record_decision_rejected(
                session, governance=governance, task=task, gate=gate,
                reason_code="reauth_required", confirmation_id=conf_val or None, request_id=request_id,
            )
            return _login_page(
                401, auth_url=self._safe_auth_url(task_id, conf_val, reauth=True),
                reauth=True, error=reauth_error, reason="reauth_required",
            )

        scope_denial = hub_company_scope_denial(governance, task) or _domain_denial(task, settings)
        if scope_denial is not None:
            return reject(scope_denial, 403)
        if not is_within_reauth_window(
            resolved.session_data, reauth_window_seconds=settings.reauth_window_seconds, now=self._now_int()
        ):
            return reauth_page()

        parsed_rev = _parse_int_field(expected_revision)
        submitted_hash = (submitted_payload_hash or "").strip()
        consumed_csrf = self._consume_csrf(
            csrf_token,
            expected={
                "session_id": resolved.session_data.session_id,
                "employee_id": governance.employee_id,
                "company_id": governance.company_id,
                "action": action,
                "task_id": task.task_id,
                "confirmation_id": conf_val or "",
            },
        )
        if consumed_csrf is None:
            return reject("csrf_token_invalid", 403)

        audit_conf_id = conf_val or None
        if require_prev_conf_id:
            prev_conf_id = consumed_csrf.get("previous_confirmation_id")
            if not isinstance(prev_conf_id, str) or not prev_conf_id:
                return reject("csrf_token_invalid", 403)
            audit_conf_id = prev_conf_id

        if pre_csrf_check is not None:
            pre_err = pre_csrf_check(task, governance)
            if pre_err is not None:
                return reject(pre_err[0], pre_err[1], audit_conf_id)

        if parsed_rev is None or parsed_rev != consumed_csrf.get("expected_revision"):
            return reject("revision_mismatch", 409, audit_conf_id)
        if not submitted_hash or not _ct_eq(submitted_hash, str(consumed_csrf.get("payload_hash") or "")):
            return reject("payload_hash_mismatch", 409, audit_conf_id)

        try:
            with session.begin_nested():
                locked_task, locked_op, locked_confs, locked_requests = _lock_task_for_decision(
                    session,
                    task.task_id,
                    confirmation_id=None if lock_all_confirmations else (conf_val or None),
                    lock_all_confirmations=lock_all_confirmations,
                )
                # Sample clock strictly AFTER acquiring HubRequest -> BusinessOperation
                # -> AuthorizationSource -> Task (-> TaskConfirmation) locks.
                post_now_int, post_now_dt = self._sample_clock()
                live = self._reverify_session_post_lock(
                    session, settings, session_cookie, resolved, post_now_int=post_now_int
                )
                if locked_task.task_id != task.task_id:
                    raise _PostLockRejection("task_invalid_transition", 409)
                locked_scope = hub_company_scope_denial(live.governance, locked_task)
                if locked_scope is not None:
                    raise _PostLockRejection(locked_scope, 403)
                locked_domain = _domain_denial(locked_task, settings)
                if locked_domain is not None:
                    raise _PostLockRejection(locked_domain, 403)
                if not is_task_auth_source_live(session, locked_task, now=post_now_dt)[0]:
                    raise _PostLockRejection("identity_unverified", 403)
                if locked_task.state_revision != parsed_rev:
                    raise _PostLockRejection("revision_mismatch", 409)
                if not _task_payload_hash_matches(locked_task, submitted_hash):
                    raise _PostLockRejection("payload_hash_mismatch", 409)

                redirect_location = execute_locked(
                    live, locked_task, locked_op, locked_confs, locked_requests,
                    consumed_csrf, parsed_rev, submitted_hash, post_now_dt, post_now_int,
                )
        except _PostLockAuthError as auth_exc:
            if auth_exc.reauth:
                return reauth_page()
            return _login_page(401, auth_url=auth_url, reauth=False, reason=auth_exc.reason_code)
        except _PostLockRejection as rej_exc:
            return reject(rej_exc.reason_code, rej_exc.status_code, audit_conf_id)
        except (TaskError, GovernanceError, PlanError) as exc:
            reason_code = _extract_task_error_reason(exc)
            status_code = 409 if reason_code in _CONFLICT_REASONS or reason_code == "revision_mismatch" else 403
            return reject(reason_code, status_code, audit_conf_id)

        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
            return _notice(500, "提交失败", commit_error, reason="commit_failed")

        return DecisionRedirectResult(
            location=redirect_location,
            status_code=303,
            cookies=(self._refreshed_cookie(settings, resolved.session_data),),
        )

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
        conf_val = (confirmation_id or "").strip()

        def execute_locked(
            live: _VerifiedHumanSession,
            locked_task: Task,
            locked_op: BusinessOperation | None,
            locked_confs: list[TaskConfirmation],
            locked_requests: dict[int, HubRequest],
            _csrf: dict[str, Any],
            parsed_rev: int,
            submitted_hash: str,
            post_now_dt: datetime,
            _post_now_int: int,
        ) -> str:
            if locked_task.state != "awaiting_confirmation":
                raise _PostLockRejection("task_invalid_transition", 409)
            denial = hub_confirmation_eligibility(live.governance, locked_task)
            if denial is not None:
                raise _PostLockRejection(denial, 403)
            if not locked_confs or locked_confs[0].confirmation_id != conf_val:
                raise _PostLockRejection("task_confirmation_not_found", 409)
            locked_conf = locked_confs[0]
            bind_denial = hub_confirmation_binding_denial(locked_conf, expected_ref=live.expected_ref)
            if bind_denial is not None:
                raise _PostLockRejection(bind_denial, 403)
            if locked_conf.status == "expired":
                raise _PostLockRejection("task_confirmation_expired", 409)
            if locked_conf.status in {"satisfied", "consumed"}:
                raise _PostLockRejection("replay_detected", 409)
            if locked_conf.status != "pending":
                raise _PostLockRejection("confirmation_missing", 409)
            if not _ct_eq(submitted_hash, str(locked_conf.payload_hash or "")):
                raise _PostLockRejection("payload_hash_mismatch", 409)

            updated = confirm_task(
                session,
                task_id=locked_task.task_id,
                actor=live.governance,
                confirmation_id=locked_conf.confirmation_id,
                channel="web",
                expected_revision=parsed_rev,
                expected_payload_hash=submitted_hash,
                now=post_now_dt,
            )
            _finalize_operation_and_requests(
                session,
                updated_task=updated,
                active_op=locked_op,
                locked_requests=locked_requests,
                now_dt=post_now_dt,
            )
            return hub_decision_task_path(locked_task.task_id)

        return self._run_task_decision_post(
            session,
            task_id=task_id,
            gate="confirmation",
            action="confirm",
            confirmation_id=conf_val,
            csrf_token=csrf_token,
            expected_revision=expected_revision,
            submitted_payload_hash=submitted_payload_hash,
            session_cookie=session_cookie,
            request_id=request_id,
            reauth_error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交确认。",
            commit_error="服务暂时无法保存该决定，请稍后重试。",
            execute_locked=execute_locked,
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
        del reason  # Free-text reason is intentionally dropped on the Hub decision surface.

        def pre_check(_task: Task, _gov: GovernancePrincipal) -> tuple[str, int] | None:
            return ("required_input_missing", 422) if decision not in {"approve", "reject"} else None

        def execute_locked(
            live: _VerifiedHumanSession,
            locked_task: Task,
            locked_op: BusinessOperation | None,
            _locked_confs: list[TaskConfirmation],
            locked_requests: dict[int, HubRequest],
            _csrf: dict[str, Any],
            parsed_rev: int,
            submitted_hash: str,
            post_now_dt: datetime,
            _post_now_int: int,
        ) -> str:
            if locked_task.state != "awaiting_approval":
                raise _PostLockRejection("task_invalid_transition", 409)
            if locked_task.workflow_instance_id is None:
                raise _PostLockRejection("task_approval_not_found", 409)
            denial = hub_approval_eligibility(live.governance, locked_task)
            if denial is not None:
                raise _PostLockRejection(denial, 403)
            updated = record_approval(
                session,
                task_id=locked_task.task_id,
                actor=live.governance,
                decision=decision,
                reason=None,
                expected_revision=parsed_rev,
                expected_payload_hash=submitted_hash,
                now=post_now_dt,
            )
            _finalize_operation_and_requests(
                session,
                updated_task=updated,
                active_op=locked_op,
                locked_requests=locked_requests,
                now_dt=post_now_dt,
            )
            return hub_decision_task_path(locked_task.task_id)

        return self._run_task_decision_post(
            session,
            task_id=task_id,
            gate="approval",
            action="approve",
            confirmation_id=None,
            csrf_token=csrf_token,
            expected_revision=expected_revision,
            submitted_payload_hash=submitted_payload_hash,
            session_cookie=session_cookie,
            request_id=request_id,
            reauth_error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交审批。",
            commit_error="服务暂时无法保存该决定，请稍后重试。",
            pre_csrf_check=pre_check,
            execute_locked=execute_locked,
        )

    def submit_reject_confirmation(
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
        conf_val = (confirmation_id or "").strip()

        def execute_locked(
            live: _VerifiedHumanSession,
            locked_task: Task,
            locked_op: BusinessOperation | None,
            locked_confs: list[TaskConfirmation],
            locked_requests: dict[int, HubRequest],
            _csrf: dict[str, Any],
            parsed_rev: int,
            submitted_hash: str,
            post_now_dt: datetime,
            _post_now_int: int,
        ) -> str:
            elig_denial = hub_confirmation_eligibility(live.governance, locked_task)
            if elig_denial is not None:
                raise _PostLockRejection(elig_denial, 403)
            if not locked_confs or locked_confs[0].confirmation_id != conf_val:
                raise _PostLockRejection("task_confirmation_not_found", 409)
            locked_conf = locked_confs[0]
            bind_denial = hub_confirmation_binding_denial(locked_conf, expected_ref=live.expected_ref)
            if bind_denial is not None:
                raise _PostLockRejection(bind_denial, 403)
            if locked_conf.status == "expired" or _as_utc(locked_conf.expires_at) <= post_now_dt:
                raise _PostLockRejection("task_confirmation_expired", 409)
            if locked_conf.status in {"satisfied", "consumed"}:
                raise _PostLockRejection("replay_detected", 409)
            if locked_conf.status != "pending":
                raise _PostLockRejection("confirmation_missing", 409)
            if not _ct_eq(submitted_hash, str(locked_conf.payload_hash or "")):
                raise _PostLockRejection("payload_hash_mismatch", 409)

            updated = reject_confirmation(
                session,
                task_id=locked_task.task_id,
                actor=live.governance,
                confirmation_id=locked_conf.confirmation_id,
                reason="confirmation_missing",
                expected_revision=parsed_rev,
                now=post_now_dt,
            )
            _finalize_operation_and_requests(
                session,
                updated_task=updated,
                active_op=locked_op,
                locked_requests=locked_requests,
                now_dt=post_now_dt,
            )
            record_event(
                session,
                actor_id=live.governance.employee_id,
                action=AUDIT_HUB_CONFIRMATION_REJECTED,
                resource_type="task",
                resource_id=updated.task_id,
                request_id=request_id,
                details={
                    "task_id": updated.task_id,
                    "confirmation_id": conf_val,
                    "state_revision": updated.state_revision,
                    "payload_hash": updated.payload_hash,
                    "result": "denied",
                },
            )
            return hub_decision_task_path(locked_task.task_id)

        return self._run_task_decision_post(
            session,
            task_id=task_id,
            gate="confirmation_reject",
            action="reject_confirm",
            confirmation_id=conf_val,
            csrf_token=csrf_token,
            expected_revision=expected_revision,
            submitted_payload_hash=submitted_payload_hash,
            session_cookie=session_cookie,
            request_id=request_id,
            reauth_error="距离上次身份认证已超过 5 分钟，请重新验证身份后再拒绝确认。",
            commit_error="服务暂时无法保存拒绝决定，请稍后重试。",
            execute_locked=execute_locked,
        )

    def submit_reissue(
        self,
        session: Session,
        *,
        task_id: str,
        csrf_token: str,
        expected_revision: str | int | None,
        submitted_payload_hash: str | None,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        """Reissue a naturally expired confirmation via the clean task entry."""

        def execute_locked(
            live: _VerifiedHumanSession,
            locked_task: Task,
            locked_op: BusinessOperation | None,
            locked_confs: list[TaskConfirmation],
            locked_requests: dict[int, HubRequest],
            consumed_csrf: dict[str, Any],
            parsed_rev: int,
            _submitted_hash: str,
            post_now_dt: datetime,
            _post_now_int: int,
        ) -> str:
            prev_conf_id = str(consumed_csrf["previous_confirmation_id"])
            elig_denial = hub_confirmation_eligibility(live.governance, locked_task)
            if elig_denial is not None:
                raise _PostLockRejection(elig_denial, 403)
            if locked_task.state not in {"awaiting_confirmation", "queued"}:
                raise _PostLockRejection("task_invalid_transition", 409)

            prev_row = next((r for r in locked_confs if r.confirmation_id == prev_conf_id), None)
            if prev_row is None or prev_row.payload_hash != locked_task.payload_hash:
                raise _PostLockRejection("confirmation_round_changed", 409)
            bind_denial = hub_confirmation_binding_denial(prev_row, expected_ref=live.expected_ref)
            if bind_denial is not None:
                raise _PostLockRejection(bind_denial, 403)

            if locked_task.state == "queued":
                if (locked_task.confirmation_ref or {}).get("confirmation_id") != prev_conf_id:
                    raise _PostLockRejection("confirmation_round_changed", 409)
                if (
                    prev_row.consumed_at is not None
                    or prev_row.consumed_by_call_id is not None
                    or prev_row.satisfied_at is None
                    or prev_row.status not in {"satisfied", "expired"}
                    or _as_utc(prev_row.expires_at) > post_now_dt
                ):
                    raise _PostLockRejection("confirmation_missing", 409)
            else:
                if any(r.status == "pending" and _as_utc(r.expires_at) > post_now_dt for r in locked_confs):
                    raise _PostLockRejection("confirmation_round_changed", 409)
                matching = [r for r in locked_confs if r.payload_hash == locked_task.payload_hash]
                ref_id = (locked_task.confirmation_ref or {}).get("confirmation_id")
                if (
                    not matching
                    or matching[-1].confirmation_id != prev_conf_id
                    or (isinstance(ref_id, str) and ref_id and ref_id != prev_conf_id)
                ):
                    raise _PostLockRejection("confirmation_round_changed", 409)
                if (
                    prev_row.consumed_at is not None
                    or prev_row.consumed_by_call_id is not None
                    or prev_row.status not in {"expired", "pending"}
                    or _as_utc(prev_row.expires_at) > post_now_dt
                ):
                    raise _PostLockRejection("confirmation_missing", 409)

            derived_binding = web_channel_binding_for_task(session, locked_task)
            if derived_binding != {"channel": "web", "channel_identity_ref": live.expected_ref}:
                raise _PostLockRejection("task_confirmation_channel_mismatch", 403)

            from_state = locked_task.state
            from_rev = locked_task.state_revision
            new_conf = reissue_confirmation(
                session,
                task_id=locked_task.task_id,
                actor=live.governance,
                channel_binding=derived_binding,
                expected_revision=parsed_rev,
                now=post_now_dt,
            )
            if (
                new_conf.confirmation_id == prev_conf_id
                or new_conf.status != "pending"
                or _as_utc(new_conf.expires_at) <= post_now_dt
                or new_conf.payload_hash != locked_task.payload_hash
            ):
                raise _PostLockRejection("confirmation_round_changed", 409)

            _finalize_operation_and_requests(
                session,
                updated_task=locked_task,
                active_op=locked_op,
                locked_requests=locked_requests,
                now_dt=post_now_dt,
            )
            record_event(
                session,
                actor_id=live.governance.employee_id,
                action=AUDIT_HUB_CONFIRMATION_REISSUED,
                resource_type="task",
                resource_id=locked_task.task_id,
                request_id=request_id,
                details={
                    "task_id": locked_task.task_id,
                    "previous_confirmation_id": prev_conf_id,
                    "new_confirmation_id": new_conf.confirmation_id,
                    "from_state": from_state,
                    "previous_state_revision": from_rev,
                    "new_state_revision": locked_task.state_revision,
                    "payload_hash": locked_task.payload_hash,
                },
            )
            return hub_decision_task_path(locked_task.task_id, confirmation_id=new_conf.confirmation_id)

        return self._run_task_decision_post(
            session,
            task_id=task_id,
            gate="confirmation_reissue",
            action="reissue",
            confirmation_id=None,
            csrf_token=csrf_token,
            expected_revision=expected_revision,
            submitted_payload_hash=submitted_payload_hash,
            session_cookie=session_cookie,
            request_id=request_id,
            reauth_error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交重签。",
            commit_error="服务暂时无法保存重签结果，请稍后重试。",
            lock_all_confirmations=True,
            require_prev_conf_id=True,
            execute_locked=execute_locked,
        )

    # -- Clarification Question GET / POST ------------------------------------

    def load_question_page(
        self,
        session: Session,
        *,
        question_id: str,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        auth_url = self._safe_question_auth_url(question_id, reauth=False)
        if auth_url is None:
            return _notice(400, "链接无效", "补充问题链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie, commit_on_inactive=True)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        refreshed = (self._refreshed_cookie(settings, resolved.session_data),)
        chrome = self._auth_chrome(settings, resolved)
        governance = resolved.governance
        question = get_clarification_question(session, question_id=question_id)
        if question is None:
            return _notice(404, "未找到补充问题", "请求的补充问题不存在或当前不可用。", reason="clarification_not_found", extra_context=chrome)

        if question.company_id != governance.company_id:
            self._record_decision_rejected(
                session, governance=governance, task=None, gate="clarification",
                reason_code="company_scope_mismatch", confirmation_id=None,
                request_id=request_id, question_id=question.question_id,
            )
            return _notice(403, "无权访问该问题", "当前认证身份不属于该问题的所属组织。", reason="company_scope_mismatch", extra_context=chrome)
        if (
            question.requester_employee_id != governance.employee_id
            or question.requester_principal_id != governance.principal_id
        ):
            self._record_decision_rejected(
                session, governance=governance, task=None, gate="clarification",
                reason_code="clarification_actor_invalid", confirmation_id=None,
                request_id=request_id, question_id=question.question_id,
            )
            return _notice(403, "无权回答该问题", "仅原请求人本人可补充该问题所需信息。", reason="clarification_actor_invalid", extra_context=chrome)
        bind_denial = hub_question_channel_binding_denial(question.channel_binding, expected_ref=resolved.expected_ref)
        if bind_denial is not None:
            return _notice(403, "渠道绑定不匹配", "当前人类认证渠道与问题绑定不符。", reason=bind_denial, extra_context=chrome)

        req_row = session.scalar(
            select(HubRequest).where(HubRequest.id == question.request_id).execution_options(populate_existing=True)
        )
        if req_row is None or req_row.company_id != question.company_id:
            return _notice(404, "未找到关联请求", "关联的请求记录不存在。", reason="clarification_not_found", extra_context=chrome)

        task_row: Task | None = None
        if question.scope == "task":
            task_row = self._load_task(session, question.task_id or "")
            if task_row is None:
                return _notice(404, "未找到关联任务", "关联的任务不存在。", reason="task_not_found", extra_context=chrome)
            domain_denial = _domain_denial(task_row, settings)
            if domain_denial is not None:
                return _notice(403, "认证域不匹配", "该任务不属于当前独立 Hub 人类决策认证域。", reason=domain_denial, extra_context=chrome)
            link_id = session.scalar(
                select(BusinessOperationTask.id)
                .where(
                    BusinessOperationTask.company_id == question.company_id,
                    BusinessOperationTask.request_id == question.request_id,
                    BusinessOperationTask.task_id == task_row.task_id,
                )
                .limit(1)
            )
            if link_id is None:
                return _notice(409, "任务关联已失效", "该问题与任务的绑定关系未通过核验。", reason="clarification_task_link_missing", extra_context=chrome)

        if question.status == "answered":
            action_url = (
                hub_decision_task_path(task_row.task_id)
                if task_row is not None and task_row.state in {"awaiting_confirmation", "queued"}
                else None
            )
            detail = (
                f"该补充问题已处理（输入版本 v{question.result_input_revision} / 计划版本 v{question.result_plan_revision}，未激活 DAG）。"
                if question.scope == "plan"
                else f"该补充问题已处理（任务版本 v{question.result_task_revision}）。"
            )
            return _notice(
                200, "补充问题已处理", detail,
                action_url=action_url, action_label="前往任务决策页" if action_url else None,
                cookies=refreshed, extra_context=chrome,
            )

        now, now_dt = self._sample_clock()
        if question.status == "expired" or (question.status == "pending" and _as_utc(question.expires_at) <= now_dt):
            return _notice(409, "补充问题已过期", "该补充问题已超过有效期，不再接受提交。", reason="clarification_expired", cookies=refreshed, extra_context=chrome)
        if question.status == "cancelled":
            return _notice(409, "补充问题已取消", "该补充问题已取消，不再接受提交。", reason="clarification_cancelled", cookies=refreshed, extra_context=chrome)
        if req_row.plan_revision != question.plan_revision or (
            task_row is not None
            and (
                task_row.state != "awaiting_clarification"
                or task_row.state_revision != question.task_state_revision
                or task_row.payload_hash != question.task_payload_hash
            )
        ):
            return _notice(409, "问题版本已过期", "关联请求或任务的版本状态已发生变化，无法提交旧问题。", reason="clarification_revision_mismatch", cookies=refreshed, extra_context=chrome)
        if not is_within_reauth_window(
            resolved.session_data, reauth_window_seconds=settings.reauth_window_seconds, now=now
        ):
            return _login_page(
                401, auth_url=self._safe_question_auth_url(question_id, reauth=True), reauth=True,
                error="提交补充信息需在 5 分钟重认证窗口内完成，请重新验证身份后继续。",
                reason="reauth_required", cookies=refreshed, extra_context=chrome,
            )
        try:
            csrf = self._issue_csrf(
                settings, resolved, now=now,
                payload={
                    "action": "answer_clarification",
                    "question_id": question.question_id,
                    "request_id": req_row.request_id,
                    "expected_revision": question.plan_revision,
                    "expected_task_revision": question.task_state_revision,
                    "expected_task_payload_hash": question.task_payload_hash or "",
                    "scope": question.scope,
                },
            )
        except OneTimeStoreFull:
            return _notice(503, "独立决策页面暂时不可用", "当前无法打开补充问题表单，请稍后重试。", reason="csrf_store_full")

        return DecisionHtmlResult(
            status_code=200,
            template=TEMPLATE_HUB_CLARIFICATION,
            context={
                **chrome,
                "title": "补充必要信息",
                "question_id": question.question_id,
                "request_id": req_row.request_id,
                "scope": question.scope,
                "plan_revision": question.plan_revision,
                "input_revision": req_row.input_revision,
                "step_id": question.step_id,
                "task_id": question.task_id,
                "task_state_revision": question.task_state_revision,
                "task_payload_hash": question.task_payload_hash or "",
                "prompt": _short_text(question.prompt, 1000) or "",
                "fields": [{"name": k, **dict(question.field_schema[k])} for k in sorted(question.field_schema.keys())],
                "expires_at": _as_utc(question.expires_at).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "reauth_remaining_seconds": max(
                    0, settings.reauth_window_seconds - max(0, now - resolved.session_data.auth_time)
                ),
                "verified_ref": governance.principal_id,
                "csrf_token": csrf,
            },
            cookies=refreshed,
        )

    def submit_clarification(
        self,
        session: Session,
        *,
        question_id: str,
        csrf_token: str,
        expected_revision: str | int | None,
        expected_task_revision: str | int | None,
        expected_task_payload_hash: str | None,
        raw_answers: dict[str, str],
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> DecisionRedirectResult | DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        auth_url = self._safe_question_auth_url(question_id)
        if auth_url is None:
            return _notice(400, "链接无效", "补充问题链接无效。", reason="invalid_link")

        resolved = self._resolve_session(session, settings, session_cookie, commit_on_inactive=True)
        if resolved is None:
            return _login_page(401, auth_url=auth_url, reauth=False, reason="session_required")

        governance = resolved.governance
        expected_ref = resolved.expected_ref
        question = get_clarification_question(session, question_id=question_id)
        if question is None:
            return _notice(404, "未找到补充问题", "请求的补充问题不存在或当前不可用。", reason="clarification_not_found")

        q_task: Task | None = None

        def reject(reason: str, status_code: int, task_obj: Task | None = None) -> DecisionHtmlResult:
            self._record_decision_rejected(
                session, governance=governance, task=task_obj if task_obj is not None else q_task,
                gate="clarification", reason_code=reason, confirmation_id=None,
                request_id=request_id, question_id=question.question_id,
            )
            return _notice(status_code, _HEADING_DECISION_REJECTED, _DETAIL_DECISION_REJECTED, reason=reason)

        if question.company_id != governance.company_id:
            return reject("company_scope_mismatch", 403)
        if (
            question.requester_employee_id != governance.employee_id
            or question.requester_principal_id != governance.principal_id
        ):
            return reject("clarification_actor_invalid", 403)
        bind_denial = hub_question_channel_binding_denial(question.channel_binding, expected_ref=expected_ref)
        if bind_denial is not None:
            return reject(bind_denial, 403)

        if question.scope == "task":
            q_task = self._load_task(session, question.task_id or "")
            if q_task is None:
                return reject("task_not_found", 404)
            dom_denial = _domain_denial(q_task, settings)
            if dom_denial is not None:
                return reject(dom_denial, 403, q_task)
            if (q_task.sla or {}).get("confirmation_channel") == "web":
                try:
                    derived = web_channel_binding_for_task(session, q_task)
                except TaskError as exc:
                    return reject(exc.reason_code, 403, q_task)
                if derived != {"channel": "web", "channel_identity_ref": expected_ref}:
                    return reject("clarification_channel_mismatch", 403, q_task)

        if not is_within_reauth_window(
            resolved.session_data, reauth_window_seconds=settings.reauth_window_seconds, now=self._now_int()
        ):
            self._record_decision_rejected(
                session, governance=governance, task=q_task, gate="clarification",
                reason_code="reauth_required", confirmation_id=None,
                request_id=request_id, question_id=question.question_id,
            )
            return _login_page(
                401, auth_url=self._safe_question_auth_url(question_id, reauth=True), reauth=True,
                error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交补充信息。",
                reason="reauth_required",
            )

        parsed_rev = _parse_int_field(expected_revision)
        parsed_task_rev = _parse_int_field(expected_task_revision)
        submitted_task_hash = (expected_task_payload_hash or "").strip()
        consumed_csrf = self._consume_csrf(
            csrf_token,
            expected={
                "session_id": resolved.session_data.session_id,
                "employee_id": governance.employee_id,
                "company_id": governance.company_id,
                "action": "answer_clarification",
                "question_id": question.question_id,
                "scope": question.scope,
            },
        )
        if consumed_csrf is None:
            return reject("csrf_token_invalid", 403, q_task)
        if parsed_rev is None or parsed_rev != consumed_csrf.get("expected_revision"):
            return reject("clarification_revision_mismatch", 409, q_task)
        if question.scope == "task":
            if parsed_task_rev is None or parsed_task_rev != consumed_csrf.get("expected_task_revision"):
                return reject("clarification_revision_mismatch", 409, q_task)
            if not submitted_task_hash or not _ct_eq(
                submitted_task_hash, str(consumed_csrf.get("expected_task_payload_hash") or "")
            ):
                return reject("clarification_revision_mismatch", 409, q_task)
        elif parsed_task_rev is not None or submitted_task_hash:
            return reject("clarification_invalid_field", 400, q_task)

        try:
            # Pass dynamic clock callback so TTL evaluation samples strictly AFTER locking.
            ans_result = answer_clarification_question(
                session,
                question_id=question.question_id,
                actor=governance,
                answers=raw_answers,
                channel="web",
                expected_channel_identity_ref=expected_ref,
                expected_revision=parsed_rev,
                expected_task_revision=parsed_task_rev if question.scope == "task" else None,
                expected_task_payload_hash=submitted_task_hash if question.scope == "task" else None,
                coerce_strings=True,
                clock=self._now_dt,
            )
            # Post-lock re-verification in the same transaction before commit.
            post_now_int, post_now_dt = self._sample_clock()
            live = self._reverify_session_post_lock(
                session, settings, session_cookie, resolved, post_now_int=post_now_int
            )
            if (
                ans_result.question.question_id != question.question_id
                or ans_result.question.company_id != live.governance.company_id
                or ans_result.question.requester_employee_id != live.governance.employee_id
                or ans_result.question.requester_principal_id != live.governance.principal_id
                or hub_question_channel_binding_denial(
                    ans_result.question.channel_binding, expected_ref=live.expected_ref
                )
                is not None
            ):
                raise _PostLockRejection("clarification_actor_invalid", 403)
            if ans_result.scope == "task":
                ans_task = ans_result.task
                if ans_task is None or ans_task.task_id != question.task_id:
                    raise _PostLockRejection("task_not_found", 404)
                scope_denial = hub_company_scope_denial(live.governance, ans_task)
                if scope_denial is not None:
                    raise _PostLockRejection(scope_denial, 403)
                dom_denial = _domain_denial(ans_task, settings)
                if dom_denial is not None:
                    raise _PostLockRejection(dom_denial, 403)
                if not _ct_eq(submitted_task_hash, str(ans_result.question.task_payload_hash or "")):
                    raise _PostLockRejection("payload_hash_mismatch", 409)
                if not _task_payload_hash_matches(ans_task, str(ans_task.payload_hash or "")):
                    raise _PostLockRejection("payload_hash_mismatch", 409)
                if not is_task_auth_source_live(session, ans_task, now=post_now_dt)[0]:
                    raise _PostLockRejection("identity_unverified", 403)
                if (ans_task.sla or {}).get("confirmation_channel") == "web":
                    derived = web_channel_binding_for_task(session, ans_task)
                    if derived != {"channel": "web", "channel_identity_ref": live.expected_ref}:
                        raise _PostLockRejection("clarification_channel_mismatch", 403)

            record_event(
                session,
                actor_id=live.governance.employee_id,
                action=AUDIT_HUB_CLARIFICATION_ANSWERED,
                resource_type="clarification_question",
                resource_id=question.question_id,
                request_id=request_id,
                details={
                    "question_id": question.question_id,
                    "scope": ans_result.scope,
                    "input_revision": ans_result.input_revision,
                    "plan_revision": ans_result.plan_revision,
                    "task_id": ans_result.task.task_id if ans_result.task is not None else None,
                    "result_task_revision": ans_result.question.result_task_revision,
                    "dag_activated": False,
                },
            )
            session.commit()
        except _PostLockAuthError as auth_exc:
            session.rollback()
            if auth_exc.reauth:
                self._record_decision_rejected(
                    session, governance=governance, task=q_task, gate="clarification",
                    reason_code="reauth_required", confirmation_id=None,
                    request_id=request_id, question_id=question.question_id,
                )
                return _login_page(
                    401, auth_url=self._safe_question_auth_url(question_id, reauth=True), reauth=True,
                    error="距离上次身份认证已超过 5 分钟，请重新验证身份后再提交补充信息。",
                    reason="reauth_required",
                )
            return _login_page(401, auth_url=auth_url, reauth=False, reason=auth_exc.reason_code)
        except _PostLockRejection as rej_exc:
            session.rollback()
            return reject(rej_exc.reason_code, rej_exc.status_code, q_task)
        except ClarificationError as exc:
            if exc.reason_code == "clarification_expired":
                self._commit_quietly(session)
            else:
                session.rollback()
            status_code = (
                403
                if exc.reason_code in {
                    "clarification_company_mismatch", "clarification_actor_invalid",
                    "clarification_channel_mismatch", "clarification_forbidden_field",
                }
                else (
                    422
                    if exc.reason_code in {
                        "clarification_invalid_field", "clarification_invalid_value",
                        "clarification_invalid_schema",
                    }
                    else 409
                )
            )
            return reject(exc.reason_code, status_code, q_task)
        except (TaskError, GovernanceError, PlanError) as exc:
            session.rollback()
            reason_code = _extract_task_error_reason(exc)
            status_code = 409 if reason_code in _CONFLICT_REASONS or reason_code == "clarification_revision_mismatch" else 403
            return reject(reason_code, status_code, q_task)
        except Exception:  # noqa: BLE001
            session.rollback()
            return _notice(500, "提交失败", "服务暂时无法保存补充信息，请稍后重试。", reason="commit_failed")

        return DecisionRedirectResult(
            location=hub_decision_question_path(question.question_id),
            status_code=303,
            cookies=(self._refreshed_cookie(settings, resolved.session_data),),
        )

    def logout(self, *, session_cookie: str | None, csrf_token: str) -> DecisionHtmlResult:
        try:
            settings = self._settings()
        except HubDecisionConfigError:
            return _config_notice()

        now = self._now_int()
        data = verify_decision_session_token(
            settings.session_secret, session_cookie, now=now, revocations=self._revocations
        )
        if data is not None:
            expected_logout_csrf = self._logout_csrf_token(settings, data)
            if not isinstance(csrf_token, str) or not csrf_token or not _ct_eq(csrf_token, expected_logout_csrf):
                return _notice(403, "退出失败", "无效的退出请求令牌。", reason="csrf_token_invalid")
            self._revocations.revoke(data.session_id, expires_at=data.absolute_expires_at, now=now)
            self._active_sessions.remove(data.session_id)

        return _notice(
            200,
            "已退出独立决策会话",
            "当前人类决策会话已注销，如需继续处理任务请重新验证身份。",
            deleted_cookies=(
                DecisionDeleteCookieOp(DECISION_SESSION_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),
                DecisionDeleteCookieOp(DECISION_FLOW_COOKIE_NAME, DECISION_SESSION_COOKIE_PATH),
            ),
        )


def build_default_hub_decision_service() -> HubDecisionService:
    """Default service reading ``AJAIMGR_HUB_DECISION_*`` from the environment."""
    return HubDecisionService()
