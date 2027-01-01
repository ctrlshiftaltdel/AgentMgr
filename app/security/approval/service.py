"""受信治理决策页面的服务编排（身份核验、会话、决策提交与审计）。

流程（方案 B，ADR-011 §3.7）
---------------------------

1. 决策人打开受信链接 ``/admin/governance/tasks/<task_id>``；无有效受信会话时
   只看到「需要 Nextcloud 身份核验」的引导页（**不展示任务详情**，仅凭链接或
   仅凭后台会话都不够）。
2. 点击核验：``start_authorization`` 生成一次性 ``state``、一次性浏览器
   ``flow`` cookie 与 PKCE ``S256`` verifier/challenge，303 跳到上游授权端点
   （``scope=mcp``，不请求 ``offline_access``，无客户端秘密）。
3. 上游回调：``complete_authorization`` **原子消费** state（一次性；重放/不符
   即拒）→ 核对 flow cookie → 以授权码 + verifier 在令牌端点换取访问令牌 →
   访问令牌只经 ``resolve_actor_from_nextcloud``（#109 适配器 + #110 解析入口）
   做**一次**回验 → 取已验证 uid 对应的 active/verified ``nextcloud`` 绑定 →
   **按任务当前门禁核对合格决策人**（确认：requester/accountable owner；审批：
   配置的独立审批人）→ 写身份核验审计 → 签发受信会话 cookie → 303 回决策页。
   刷新令牌、授权码、访问令牌、verifier 均不落库、不进日志/审计/会话。
4. 决策页：展示操作摘要（工具名、操作类别、参数摘要——敏感键隐藏）、载荷哈希、
   确认有效期与「请自行在 Nextcloud 个人设置 Your connected clients 点 Revoke」
   提示；渲染带一次性 CSRF 令牌的表单。
5. 决策提交（POST）：校验受信会话（重新读库复核员工/绑定/主体）→ 一次性消费
   CSRF 令牌（绑定员工、动作、任务、确认号）→ 预检任务状态与决策人资格 →
   调用既有服务层 ``confirm_task``（内部 ``satisfy_confirmation(channel="web")``）
   或 ``record_approval``。**成功决定沿用服务层审计，页面不重复记录**；任何被拒
   的决定写 ``governance.trusted_page.decision_rejected``（含决策人、任务、
   ``payload_hash``、结果与原因码）。

审计事件（契约文档 §6 定稿）
----------------------------

* ``governance.trusted_page.identity_verified``：身份证明成功。``resource_type =
  "governance_trusted_page"``、``resource_id = <prin_*>``、``actor_id = 员工 ID``；
  ``details`` **只含** ``method``（固定 ``nextcloud_oauth_pkce_s256``）、
  ``employee_ref``（治理主体引用 ``prin_*``）与 ``identity_hash``（上游
  Nextcloud uid 的加盐 HMAC；盐未配置时省略，绝不写明文）。
* ``governance.trusted_page.identity_rejected``：身份已核验但**不是该任务的合格
  决策人**（或绑定/任务不可用）。``details`` 含 ``method``、``employee_ref``、
  ``identity_hash``（如有）、``result="rejected"``、``reason_code``、``task_id``、
  ``gate``；不含 uid / 令牌 / 授权码明文。
* ``governance.trusted_page.decision_rejected``：页面入口被拒的决定（含 CSRF、
  状态不符、决策人不符、哈希不符、过期、重放、服务层拒绝）。``resource_type =
  "task"``、``resource_id = <task_id>``、``actor_id = 已核验决策人员工 ID``；
  ``details`` 含 ``task_id``、``gate``、``payload_hash``、``result="rejected"``、
  ``reason_code``（以及确认门禁的 ``confirmation_id``）。
* 未认证的回调失败（state 不符/重放、令牌端点失败、回验失败）**不写页面审计**
  （没有可归因的已核验人员，且避免匿名写放大）；回验失败由 #110 解析器按既有
  ``channel_identity.rejected`` 记录（带 60 秒去重窗口）。
* 上游授权（身份证明）事件与受信页面决定事件分开记录：身份事件用
  ``identity_*``；决定成功用服务层 ``task.confirmation.satisfied`` /
  ``task.event.*``，页面不写第二条成功决定事件。
"""

from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AuthError, ServiceUnavailableError
from app.api.rest.principal import (
    TrustedActor,
    nextcloud_adapter_from_env,
    resolve_actor_from_nextcloud,
)
from app.audit.service import record_event
from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.channel_routing import hash_channel_identity
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud import NextcloudConfigError
from app.plans.errors import PlanError
from app.security.approval.config import (
    TrustedPageConfigError,
    TrustedPageSettings,
    trusted_page_settings_from_env,
)
from app.security.approval.identity import (
    CHANNEL_TYPE_NEXTCLOUD,
    approval_eligibility,
    channel_identity_ref_for_binding,
    company_scope_denial,
    confirmation_binding_denial,
    confirmation_eligibility,
    nextcloud_binding_for_verified_uid,
    task_access_denial,
)
from app.security.approval.links import (
    trusted_decision_path,
    trusted_verify_path,
)
from app.security.approval.oauth import (
    OAuthTokenClient,
    TokenExchangeError,
    build_authorization_url,
    code_challenge_s256,
    generate_code_verifier,
)
from app.security.approval.session import (
    TRUSTED_SESSION_COOKIE_NAME,
    TRUSTED_SESSION_COOKIE_PATH,
    create_session_token,
    session_cookie_kwargs,
    verify_session_token,
)
from app.security.approval.store import OneTimeStore, OneTimeStoreFull
from app.security.approval.summary import (
    TARGETS_REFUSED_DETAIL,
    TARGETS_REFUSED_HEADING,
    build_operation_summary,
)
from app.security.decisions.service import (
    _finalize_operation_and_requests,
    _lock_task_for_decision,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import (
    confirm_task,
    record_approval,
    resolve_task_decision_domain,
)

__all__ = [
    "AUDIT_DECISION_REJECTED",
    "AUDIT_IDENTITY_REJECTED",
    "AUDIT_IDENTITY_VERIFIED",
    "FLOW_COOKIE_NAME",
    "IDENTITY_METHOD",
    "TEMPLATE_DECISION",
    "TEMPLATE_NOTICE",
    "TEMPLATE_VERIFY",
    "CookieOp",
    "DeleteCookieOp",
    "HtmlPageResult",
    "RedirectPageResult",
    "TrustedGovernanceService",
    "build_default_governance_service",
]

# --- 模板与 cookie 名 --------------------------------------------------------

TEMPLATE_VERIFY = "governance_verify.html"
TEMPLATE_NOTICE = "governance_notice.html"
TEMPLATE_DECISION = "governance_decision.html"

#: 一次性浏览器绑定 cookie（Lax：上游回跳的顶层跨站 GET 需要携带）。
FLOW_COOKIE_NAME = "ajaimgr_governance_flow"

# --- 审计事件名与常量 --------------------------------------------------------

AUDIT_IDENTITY_VERIFIED = "governance.trusted_page.identity_verified"
AUDIT_IDENTITY_REJECTED = "governance.trusted_page.identity_rejected"
AUDIT_DECISION_REJECTED = "governance.trusted_page.decision_rejected"
IDENTITY_METHOD = "nextcloud_oauth_pkce_s256"
_AUDIT_RESOURCE_TYPE = "governance_trusted_page"

# --- 稳定页面文案（不泄露配置名、内部异常或凭据） -----------------------------

_HEADING_CONFIG = "受信决策页面未完成配置"
_DETAIL_CONFIG = "受信治理决策页面当前不可用（配置缺失或无效）。"

_HEADING_VERIFY_REQUIRED = "需要 Nextcloud 身份核验"
_DETAIL_VERIFY_REQUIRED = (
    "查看任务摘要或提交确认 / 审批决定前，必须先完成 Nextcloud 身份核验"
    "（OAuth 授权码 + PKCE）。"
)

_HEADING_STATE_INVALID = "身份核验已失效"
_DETAIL_STATE_INVALID = "身份核验请求已失效或无效，请重新从受信页面开始。"

_HEADING_VERIFY_INCOMPLETE = "身份核验未完成"
_DETAIL_VERIFY_INCOMPLETE = "身份核验未完成，请重新开始。"

_HEADING_VERIFY_FAILED = "身份核验未通过"
_DETAIL_VERIFY_FAILED = "Nextcloud 身份核验未通过，请重新开始。"

_HEADING_VERIFY_UNAVAILABLE = "身份核验暂时不可用"
_DETAIL_VERIFY_UNAVAILABLE = "身份核验服务暂时不可用，请稍后重试。"

_HEADING_NOT_FOUND = "未找到任务"
_DETAIL_NOT_FOUND = "请求的任务不存在或当前不可用。"

_HEADING_NOT_ELIGIBLE = "无权处理该任务"
_DETAIL_NOT_ELIGIBLE = "当前核验的 Nextcloud 身份不是该任务的合格决策人。"

_HEADING_DECISION_REJECTED = "决定未被接受"
_DETAIL_DECISION_REJECTED = "该决定未通过服务端校验，任务未被执行。"


# --- 结果类型 -----------------------------------------------------------------


@dataclass(frozen=True)
class CookieOp:
    """设置一个 cookie（``options`` 传给 Starlette ``set_cookie`` 的关键字参数）。"""

    name: str
    value: str
    options: Mapping[str, Any]


@dataclass(frozen=True)
class DeleteCookieOp:
    name: str
    path: str


@dataclass(frozen=True)
class RedirectPageResult:
    location: str
    status_code: int = 303
    cookies: tuple[CookieOp, ...] = ()
    deleted_cookies: tuple[DeleteCookieOp, ...] = ()


@dataclass(frozen=True)
class HtmlPageResult:
    status_code: int
    template: str
    context: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)


# --- 内部状态 -----------------------------------------------------------------


@dataclass(frozen=True)
class _PendingAuthorization:
    flow_id: str
    task_id: str
    confirmation_id: str | None
    code_verifier: str
    redirect_uri: str
    created_at: float


@dataclass(frozen=True)
class _SessionIdentity:
    actor: TrustedActor
    binding: EmployeeChannelBinding
    expected_ref: str


class _UidCapturingAdapter:
    """包装注入的共享适配器，只把已回验的 uid 暂存到调用栈局部 holder。"""

    def __init__(self, inner: Any, holder: dict[str, str]) -> None:
        self._inner = inner
        self._holder = holder

    async def verify_identity(self, credentials: Any, *, client_addr=None, forwarded_for=None):
        result = await self._inner.verify_identity(
            credentials, client_addr=client_addr, forwarded_for=forwarded_for
        )
        uid = getattr(result, "uid", None)
        if isinstance(uid, str):
            self._holder["uid"] = uid
        return result


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _domain_denial(task: Task) -> str | None:
    try:
        domain = resolve_task_decision_domain(task)
    except (TaskError, ValueError):
        return "decision_domain_mismatch"
    if domain != "nextcloud":
        return "decision_domain_mismatch"
    return None


def _short_text(value: str | None, limit: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _config_notice() -> HtmlPageResult:
    return HtmlPageResult(
        status_code=503,
        template=TEMPLATE_NOTICE,
        context={
            "title": _HEADING_CONFIG,
            "heading": _HEADING_CONFIG,
            "detail": _DETAIL_CONFIG,
            "show_connection_notice": False,
        },
    )


def _notice(
    status_code: int,
    heading: str,
    detail: str,
    *,
    reason: str | None = None,
    reminder: bool = False,
) -> HtmlPageResult:
    headers = {"X-Governance-Reason": reason} if reason else {}
    return HtmlPageResult(
        status_code=status_code,
        template=TEMPLATE_NOTICE,
        context={
            "title": heading,
            "heading": heading,
            "detail": detail,
            "show_connection_notice": reminder,
        },
        headers=headers,
    )


def _save_failed() -> HtmlPageResult:
    return _notice(
        500,
        "提交失败",
        "服务暂时无法保存该决定，请稍后重试。",
        reminder=True,
    )


def _verify_page(
    status_code: int,
    *,
    verify_url: str | None,
    error: str | None = None,
    reason: str | None = None,
) -> HtmlPageResult:
    headers = {"X-Governance-Reason": reason} if reason else {}
    return HtmlPageResult(
        status_code=status_code,
        template=TEMPLATE_VERIFY,
        context={
            "title": "受信治理决策页面",
            "principal": None,
            "verify_url": verify_url,
            "error": error,
        },
        headers=headers,
    )


class TrustedGovernanceService:
    """受信页面服务（每个应用实例一个；测试可注入显式配置、桩适配器与令牌传输）。"""

    def __init__(
        self,
        *,
        settings: TrustedPageSettings | None = None,
        settings_provider: Callable[[], TrustedPageSettings] = trusted_page_settings_from_env,
        adapter: Any | None = None,
        adapter_factory: Callable[[], Any] = nextcloud_adapter_from_env,
        token_transport: Any | None = None,
        state_store: OneTimeStore | None = None,
        csrf_store: OneTimeStore | None = None,
    ) -> None:
        self._explicit_settings = settings
        self._settings_provider = settings_provider
        self._adapter = adapter
        self._adapter_factory = adapter_factory
        self._token_transport = token_transport
        self._state_store = state_store or OneTimeStore()
        self._csrf_store = csrf_store or OneTimeStore()

    # -- 配置 -----------------------------------------------------------------

    def _settings(self) -> TrustedPageSettings:
        if self._explicit_settings is not None:
            return self._explicit_settings
        return self._settings_provider()

    def _adapter_for_request(self) -> Any | None:
        """取进程级共享适配器（首次需要时按环境构建并缓存，不每请求新建）。"""
        if self._adapter is not None:
            return self._adapter
        try:
            self._adapter = self._adapter_factory()
        except NextcloudConfigError:
            return None
        except Exception:  # noqa: BLE001 - 配置/构建失败一律 fail closed
            return None
        return self._adapter

    # -- 审计（不泄露凭据；失败不改变拒绝结果） ----------------------------------

    def _record_identity_verified(
        self,
        session: Session,
        *,
        actor: TrustedActor,
        identity_hash: str | None,
        request_id: str | None,
    ) -> None:
        governance = actor.governance
        details: dict[str, Any] = {
            "method": IDENTITY_METHOD,
            "employee_ref": governance.principal_id,
        }
        if identity_hash is not None:
            details["identity_hash"] = identity_hash
        record_event(
            session,
            actor_id=governance.employee_id,
            action=AUDIT_IDENTITY_VERIFIED,
            resource_type=_AUDIT_RESOURCE_TYPE,
            resource_id=governance.principal_id,
            request_id=request_id,
            details=details,
        )

    def _record_identity_rejected(
        self,
        session: Session,
        *,
        actor: TrustedActor,
        identity_hash: str | None,
        task_id: str,
        gate: str,
        reason_code: str,
        request_id: str | None,
    ) -> None:
        governance = actor.governance
        details: dict[str, Any] = {
            "method": IDENTITY_METHOD,
            "employee_ref": governance.principal_id,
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
                action=AUDIT_IDENTITY_REJECTED,
                resource_type=_AUDIT_RESOURCE_TYPE,
                resource_id=governance.principal_id,
                request_id=request_id,
                details=details,
            )
            session.commit()
        except Exception:  # noqa: BLE001 - 审计失败仍拒绝
            session.rollback()

    def _record_decision_rejected(
        self,
        session: Session,
        *,
        actor: TrustedActor,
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
            "result": "rejected",
            "reason_code": reason_code,
        }
        if confirmation_id:
            details["confirmation_id"] = _short_text(confirmation_id, 80)
        try:
            record_event(
                session,
                actor_id=actor.employee_id,
                action=AUDIT_DECISION_REJECTED,
                resource_type="task",
                resource_id=task.task_id,
                request_id=request_id,
                details=details,
            )
            session.commit()
        except Exception:  # noqa: BLE001 - 审计失败仍拒绝
            session.rollback()

    @staticmethod
    def _commit_quietly(session: Session) -> None:
        try:
            session.commit()
        except Exception:  # noqa: BLE001 - 由调用方决定后续稳定页
            session.rollback()

    # -- 查询辅助 -------------------------------------------------------------

    @staticmethod
    def _settle_denial(session: Session, locked: tuple | None) -> bool:
        """决定结果为拒绝时，按 Hub 决策页的规则收尾请求与写占用。

        须在同一事务内、以 _lock_task_for_decision 取得的锁调用。只有从未尝试
        执行（attempt == 0）的拒绝任务才释放写占用。失败时回滚整个决定。
        """
        if locked is None:
            return True
        task, operation, _confirmations, requests = locked
        if task.state != "denied":
            return True
        try:
            _finalize_operation_and_requests(
                session,
                updated_task=task,
                active_op=operation,
                locked_requests=requests,
                now_dt=_utcnow(),
            )
        except Exception:  # noqa: BLE001 - 不泄露内部细节
            session.rollback()
            return False
        return True

    @staticmethod
    def _load_task(session: Session, task_id: str) -> Task | None:
        if not isinstance(task_id, str) or not task_id:
            return None
        return session.scalar(select(Task).where(Task.task_id == task_id))

    @staticmethod
    def _load_confirmation(
        session: Session, *, task_id: str, confirmation_id: str
    ) -> TaskConfirmation | None:
        if not isinstance(confirmation_id, str) or not confirmation_id:
            return None
        return session.scalar(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == task_id,
                TaskConfirmation.confirmation_id == confirmation_id,
            )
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
        ).all()
        matches = [
            row
            for row in rows
            if confirmation_binding_denial(row, expected_ref=expected_ref) is None
        ]
        if len(matches) == 1 and matches[0].payload_hash == task.payload_hash:
            return matches[0]
        return None

    # -- 受信会话解析 ----------------------------------------------------------

    def _resolve_session(
        self,
        session: Session,
        settings: TrustedPageSettings,
        cookie_value: str | None,
    ) -> _SessionIdentity | None:
        data = verify_session_token(settings.session_secret, cookie_value)
        if data is None:
            return None
        employee = session.get(Employee, data.employee_id)
        if employee is None or employee.status != "active":
            return None
        binding = session.get(EmployeeChannelBinding, data.binding_id)
        if (
            binding is None
            or binding.employee_id != employee.id
            or binding.channel_type != CHANNEL_TYPE_NEXTCLOUD
            or binding.status != "active"
            or binding.verified_at is None
        ):
            return None
        try:
            expected_ref = channel_identity_ref_for_binding(binding.id)
        except ValueError:
            return None
        try:
            governance = resolve_employee_principal(
                session,
                employee_id=employee.id,
                identity_assurance="verified_signed_token",
                principal_type="person",
            )
            governance.require_active()
        except GovernanceError:
            # 主体解析失败（如已停用）已由解析器写审计；会话视为失效。
            self._commit_quietly(session)
            return None
        if governance.principal_id != data.principal_id:
            return None
        actor = TrustedActor(
            identity=Principal(
                employee_id=employee.id, company_id=employee.company_id
            ),
            governance=governance,
        )
        return _SessionIdentity(actor=actor, binding=binding, expected_ref=expected_ref)

    # -- 核验入口 -------------------------------------------------------------

    def start_authorization(
        self,
        *,
        task_id: str | None,
        confirmation_id: str | None = None,
    ) -> RedirectPageResult | HtmlPageResult:
        """开始一次 Nextcloud OAuth（授权码 + PKCE S256）身份核验。"""
        try:
            settings = self._settings()
        except TrustedPageConfigError:
            return _config_notice()
        if not isinstance(task_id, str) or not task_id.strip():
            return _notice(400, "链接不完整", "受信页面链接缺少任务标识。")
        normalized_confirmation = (
            confirmation_id.strip()
            if isinstance(confirmation_id, str) and confirmation_id.strip()
            else None
        )
        try:
            trusted_verify_path(task_id, confirmation_id=normalized_confirmation)
        except ValueError:
            return _notice(400, "链接无效", "受信页面链接无效。")

        verifier = generate_code_verifier()
        challenge = code_challenge_s256(verifier)
        flow_id = secrets.token_urlsafe(32)
        record = _PendingAuthorization(
            flow_id=flow_id,
            task_id=task_id,
            confirmation_id=normalized_confirmation,
            code_verifier=verifier,
            redirect_uri=settings.redirect_uri,
            created_at=time.time(),
        )
        try:
            state = self._state_store.issue(
                record, ttl_seconds=settings.state_ttl_seconds
            )
        except OneTimeStoreFull:
            return _notice(
                503, "身份核验暂时不可用", "当前无法开始新的身份核验，请稍后重试。"
            )
        location = build_authorization_url(
            settings, state=state, code_challenge=challenge
        )
        return RedirectPageResult(
            location=location,
            status_code=303,
            cookies=(
                CookieOp(
                    name=FLOW_COOKIE_NAME,
                    value=flow_id,
                    options={
                        "path": TRUSTED_SESSION_COOKIE_PATH,
                        "httponly": True,
                        "secure": True,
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
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        request_id: str | None = None,
    ) -> RedirectPageResult | HtmlPageResult:
        """处理上游回调：核对 state → 换令牌 → 一次回验 → 资格比对 → 签发会话。"""
        try:
            settings = self._settings()
        except TrustedPageConfigError:
            return _config_notice()

        record = self._state_store.consume(state)
        if not isinstance(record, _PendingAuthorization):
            return _notice(400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID)
        if record.redirect_uri != settings.redirect_uri:
            return _notice(400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID)
        if (
            not isinstance(flow_cookie, str)
            or not flow_cookie
            or not hmac.compare_digest(flow_cookie, record.flow_id)
        ):
            return _notice(400, _HEADING_STATE_INVALID, _DETAIL_STATE_INVALID)
        if error is not None:
            return _notice(400, _HEADING_VERIFY_INCOMPLETE, _DETAIL_VERIFY_INCOMPLETE)
        if not isinstance(code, str) or not code:
            return _notice(400, _HEADING_VERIFY_INCOMPLETE, _DETAIL_VERIFY_INCOMPLETE)

        token_client = OAuthTokenClient(settings, transport=self._token_transport)
        try:
            access_token = await token_client.exchange_code(
                code=code, code_verifier=record.code_verifier
            )
        except TokenExchangeError as exc:
            if exc.code == "token_endpoint_unreachable":
                return _notice(503, _HEADING_VERIFY_UNAVAILABLE, _DETAIL_VERIFY_UNAVAILABLE)
            return _notice(403, _HEADING_VERIFY_FAILED, _DETAIL_VERIFY_FAILED)

        adapter = self._adapter_for_request()
        if adapter is None:
            access_token = ""
            return _notice(503, _HEADING_VERIFY_UNAVAILABLE, _DETAIL_VERIFY_UNAVAILABLE)

        holder: dict[str, str] = {}
        try:
            actor = await resolve_actor_from_nextcloud(
                session,
                authorization=f"Bearer {access_token}",
                adapter=_UidCapturingAdapter(adapter, holder),
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )
        except AuthError:
            return _notice(403, _HEADING_VERIFY_FAILED, _DETAIL_VERIFY_FAILED)
        except ServiceUnavailableError:
            return _notice(503, _HEADING_VERIFY_UNAVAILABLE, _DETAIL_VERIFY_UNAVAILABLE)
        finally:
            access_token = ""

        uid = holder.get("uid")
        if not isinstance(uid, str) or not uid:
            # 回验成功却拿不到 uid 不可能通过主体解析；仍按 fail closed 处理。
            self._commit_quietly(session)
            return _notice(403, _HEADING_VERIFY_FAILED, _DETAIL_VERIFY_FAILED)
        identity_hash = hash_channel_identity(CHANNEL_TYPE_NEXTCLOUD, uid)
        binding = nextcloud_binding_for_verified_uid(
            session, uid=uid, employee_id=actor.employee_id
        )
        if binding is None:
            self._record_identity_rejected(
                session,
                actor=actor,
                identity_hash=identity_hash,
                task_id=record.task_id,
                gate="unknown",
                reason_code="nextcloud_binding_unresolved",
                request_id=request_id,
            )
            return _notice(
                403, _HEADING_VERIFY_FAILED, _DETAIL_VERIFY_FAILED, reminder=True
            )
        try:
            expected_ref = channel_identity_ref_for_binding(binding.id)
        except ValueError:
            self._record_identity_rejected(
                session,
                actor=actor,
                identity_hash=identity_hash,
                task_id=record.task_id,
                gate="unknown",
                reason_code="nextcloud_binding_unresolved",
                request_id=request_id,
            )
            return _notice(
                403, _HEADING_VERIFY_FAILED, _DETAIL_VERIFY_FAILED, reminder=True
            )

        task = self._load_task(session, record.task_id)
        if task is None:
            self._record_identity_rejected(
                session,
                actor=actor,
                identity_hash=identity_hash,
                task_id=record.task_id,
                gate="unknown",
                reason_code="task_not_found",
                request_id=request_id,
            )
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reminder=True)

        gate = _gate_for(task)
        confirmation: TaskConfirmation | None = None
        denial: str | None = _domain_denial(task)
        if denial is not None:
            pass
        elif task.state == "awaiting_confirmation":
            denial = confirmation_eligibility(actor, task)
            if denial is None:
                if record.confirmation_id is None:
                    denial = "task_confirmation_not_found"
                else:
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
                            actor=actor,
                            expected_ref=expected_ref,
                        )
        elif task.state == "awaiting_approval":
            if task.workflow_instance_id is None:
                denial = "task_approval_not_found"
            else:
                denial = approval_eligibility(actor, task)
        else:
            denial = task_access_denial(actor, task)

        if denial is not None:
            self._record_identity_rejected(
                session,
                actor=actor,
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
                reminder=True,
            )

        try:
            self._record_identity_verified(
                session,
                actor=actor,
                identity_hash=identity_hash,
                request_id=request_id,
            )
            session.commit()
        except Exception:  # noqa: BLE001 - 无法落审计则拒绝签发会话
            session.rollback()
            return _notice(500, "身份核验未完成", "暂时无法保存核验结果，请稍后重试。")

        token = create_session_token(
            settings.session_secret,
            employee_id=actor.employee_id,
            principal_id=actor.principal_id,
            binding_id=binding.id,
            ttl_seconds=settings.session_ttl_seconds,
        )
        location = trusted_decision_path(
            task.task_id,
            confirmation_id=confirmation.confirmation_id
            if confirmation is not None
            else None,
        )
        return RedirectPageResult(
            location=location,
            status_code=303,
            cookies=(
                CookieOp(
                    name=TRUSTED_SESSION_COOKIE_NAME,
                    value=token,
                    options=session_cookie_kwargs(settings.session_ttl_seconds),
                ),
            ),
            deleted_cookies=(DeleteCookieOp(FLOW_COOKIE_NAME, TRUSTED_SESSION_COOKIE_PATH),),
        )

    @staticmethod
    def _pending_confirmation_denial(
        confirmation: TaskConfirmation,
        *,
        actor: TrustedActor,
        expected_ref: str,
    ) -> str | None:
        denial = confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return denial
        if confirmation.status == "pending":
            if _as_utc(confirmation.expires_at) <= _utcnow():
                return "task_confirmation_expired"
            return None
        if confirmation.status == "satisfied":
            if confirmation.confirmed_by_principal_id == actor.principal_id:
                return None
            return "replay_detected"
        if confirmation.status == "consumed":
            return "replay_detected"
        if confirmation.status == "expired":
            return "task_confirmation_expired"
        return "confirmation_missing"

    # -- 决策页面 -------------------------------------------------------------

    def _safe_verify_url(
        self, task_id: str, confirmation_id: str | None
    ) -> str | None:
        try:
            return trusted_verify_path(task_id, confirmation_id=confirmation_id or None)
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
    ) -> HtmlPageResult:
        """渲染受信决策页面（无会话/哑会话只给核验引导，不泄露任务信息）。"""
        try:
            settings = self._settings()
        except TrustedPageConfigError:
            return _config_notice()
        verify_url = self._safe_verify_url(task_id, confirmation_id)
        if verify_url is None:
            return _notice(400, "链接无效", "受信页面链接无效。")
        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _verify_page(401, verify_url=verify_url)
        actor = resolved.actor
        expected_ref = resolved.expected_ref
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(
                404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reminder=True
            )
        scope_denial = company_scope_denial(actor, task)
        if scope_denial is not None:
            self._record_decision_rejected(
                session,
                actor=actor,
                task=task,
                gate="access",
                reason_code=scope_denial,
                confirmation_id=confirmation_id,
                request_id=request_id,
            )
            return _notice(
                403,
                "无权访问该决策页面",
                "当前核验的 Nextcloud 身份不属于该任务的所属组织。",
                reason=scope_denial,
                reminder=True,
            )
        domain_denial = _domain_denial(task)
        if domain_denial is not None:
            self._record_decision_rejected(
                session,
                actor=actor,
                task=task,
                gate="access",
                reason_code=domain_denial,
                confirmation_id=confirmation_id,
                request_id=request_id,
            )
            return _notice(
                403,
                "认证域不匹配",
                "该任务不属于旧版 Nextcloud 治理决策认证域。",
                reason=domain_denial,
                reminder=True,
            )
        summary = build_operation_summary(task)

        if summary.targets_unpresentable and task.state in (
            "awaiting_confirmation",
            "awaiting_approval",
        ):
            return _notice(
                409,
                TARGETS_REFUSED_HEADING,
                TARGETS_REFUSED_DETAIL,
                reason="decision_targets_unpresentable",
                reminder=True,
            )

        if task.state == "awaiting_confirmation":
            denial = confirmation_eligibility(actor, task)
            confirmation: TaskConfirmation | None = None
            if denial is None:
                if confirmation_id:
                    try:
                        trusted_decision_path(task.task_id, confirmation_id=confirmation_id)
                    except ValueError:
                        return _notice(400, "链接无效", "受信页面链接无效。", reminder=True)
                    confirmation = self._load_confirmation(
                        session,
                        task_id=task.task_id,
                        confirmation_id=confirmation_id,
                    )
                    if confirmation is None:
                        return _notice(
                            409,
                            "未找到待确认记录",
                            "该任务没有对应的待确认记录。",
                            reason="task_confirmation_not_found",
                            reminder=True,
                        )
                else:
                    confirmation = self._find_matching_pending_confirmation(
                        session, task=task, expected_ref=expected_ref
                    )
                    if confirmation is None:
                        return _notice(
                            409,
                            "未找到待确认记录",
                            "该任务没有可由当前身份确认的待确认记录。",
                            reason="task_confirmation_not_found",
                            reminder=True,
                        )
                denial = confirmation_binding_denial(
                    confirmation, expected_ref=expected_ref
                )
            if denial is not None:
                return _notice(
                    403,
                    "无权确认该任务",
                    "当前核验的 Nextcloud 身份不能对该任务作出确认。",
                    reason=denial,
                    reminder=True,
                )
            assert confirmation is not None
            if confirmation.status == "pending":
                try:
                    csrf = self._csrf_store.issue(
                        {
                            "employee_id": actor.employee_id,
                            "action": "confirm",
                            "task_id": task.task_id,
                            "confirmation_id": confirmation.confirmation_id,
                        },
                        ttl_seconds=settings.session_ttl_seconds,
                    )
                except OneTimeStoreFull:
                    return _notice(
                        503,
                        "受信决策页面暂时不可用",
                        "当前无法打开新的决定表单，请稍后重试。",
                        reminder=True,
                    )
                expired = _as_utc(confirmation.expires_at) <= _utcnow()
                return HtmlPageResult(
                    status_code=200,
                    template=TEMPLATE_DECISION,
                    context=self._decision_context(
                        actor=actor,
                        task=task,
                        summary=summary,
                        action="confirm",
                        confirmation=confirmation,
                        csrf_token=csrf,
                        expired_warning=(
                            "该确认已超过有效期，提交将被拒绝。" if expired else None
                        ),
                    ),
                )
            return _notice(
                200,
                "该确认已处理",
                f"该确认当前状态为 {confirmation.status}，无需再次提交。",
                reminder=True,
            )

        if task.state == "awaiting_approval":
            denial = approval_eligibility(actor, task)
            if denial is None and task.workflow_instance_id is None:
                denial = "task_approval_not_found"
            if denial is not None:
                if denial in {"self_approval_forbidden", "task_approval_not_found"} and (
                    actor.principal_id
                    in {task.requester_principal_id, task.owner_principal_id}
                ):
                    # 已确认的请求人/责任人：页面只给中性状态，不展示审批表单。
                    return _notice(
                        200,
                        "等待独立审批",
                        "确认已记录，当前等待独立审批人处理。",
                        reminder=True,
                    )
                return _notice(
                    403,
                    "无权审批该任务",
                    "当前核验的 Nextcloud 身份不能对该任务作出审批决定。",
                    reason=denial,
                    reminder=True,
                )
            try:
                csrf = self._csrf_store.issue(
                    {
                        "employee_id": actor.employee_id,
                        "action": "approve",
                        "task_id": task.task_id,
                        "confirmation_id": "",
                    },
                    ttl_seconds=settings.session_ttl_seconds,
                )
            except OneTimeStoreFull:
                return _notice(
                    503,
                    "受信决策页面暂时不可用",
                    "当前无法打开新的决定表单，请稍后重试。",
                    reminder=True,
                )
            return HtmlPageResult(
                status_code=200,
                template=TEMPLATE_DECISION,
                context=self._decision_context(
                    actor=actor,
                    task=task,
                    summary=summary,
                    action="approve",
                    confirmation=None,
                    csrf_token=csrf,
                    expired_warning=None,
                ),
            )

        denial = task_access_denial(actor, task)
        if denial is not None:
            return _notice(
                403,
                "无权访问该决策页面",
                "当前核验的 Nextcloud 身份不是该任务的合格决策人。",
                reason=denial,
                reminder=True,
            )
        return _notice(
            200,
            "当前无需决定",
            f"任务当前状态为 {task.state}，没有需要在受信页面提交的决定。",
            reminder=True,
        )

    def _decision_context(
        self,
        *,
        actor: TrustedActor,
        task: Task,
        summary: Any,
        action: str,
        confirmation: TaskConfirmation | None,
        csrf_token: str,
        expired_warning: str | None,
    ) -> dict[str, Any]:
        expires_text = None
        if confirmation is not None:
            expires_text = _as_utc(confirmation.expires_at).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
        return {
            "title": "受信治理决策",
            "principal": None,
            "task_id": task.task_id,
            "task_state": task.state,
            "task_summary": _short_text(task.summary),
            "verified_label": f"员工 #{actor.employee_id}",
            "verified_ref": actor.governance.principal_id,
            "summary": summary,
            "payload_hash": task.payload_hash or "",
            "confirmation_id": confirmation.confirmation_id
            if confirmation is not None
            else None,
            "confirmation_expires_at": expires_text,
            "action": action,
            "csrf_token": csrf_token,
            "expired_warning": expired_warning,
        }

    # -- 决策提交 -------------------------------------------------------------

    def submit_confirmation(
        self,
        session: Session,
        *,
        task_id: str,
        confirmation_id: str,
        csrf_token: str,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> RedirectPageResult | HtmlPageResult:
        """提交确认决定（一次性 POST；服务端调用 ``confirm_task(channel="web")``）。"""
        try:
            settings = self._settings()
        except TrustedPageConfigError:
            return _config_notice()
        confirmation_value = (confirmation_id or "").strip()
        verify_url = self._safe_verify_url(task_id, confirmation_value)
        if verify_url is None:
            return _notice(400, "链接无效", "受信页面链接无效。")
        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _verify_page(401, verify_url=verify_url)
        actor = resolved.actor
        expected_ref = resolved.expected_ref
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reminder=True)

        def reject(reason: str, status_code: int) -> HtmlPageResult:
            self._record_decision_rejected(
                session,
                actor=actor,
                task=task,
                gate="confirmation",
                reason_code=reason,
                confirmation_id=confirmation_value or None,
                request_id=request_id,
            )
            return _notice(
                status_code,
                _HEADING_DECISION_REJECTED,
                _DETAIL_DECISION_REJECTED,
                reason=reason,
                reminder=True,
            )

        expected_csrf = {
            "employee_id": actor.employee_id,
            "action": "confirm",
            "task_id": task.task_id,
            "confirmation_id": confirmation_value,
        }
        domain_denial = _domain_denial(task)
        if domain_denial is not None:
            return reject(domain_denial, 403)
        if self._csrf_store.consume(csrf_token) != expected_csrf:
            return reject("csrf_token_invalid", 403)
        if task.state != "awaiting_confirmation":
            return reject("task_invalid_transition", 409)
        denial = confirmation_eligibility(actor, task)
        if denial is not None:
            return reject(denial, 403)
        confirmation = self._load_confirmation(
            session, task_id=task.task_id, confirmation_id=confirmation_value
        )
        if confirmation is None:
            return reject("task_confirmation_not_found", 409)
        denial = confirmation_binding_denial(confirmation, expected_ref=expected_ref)
        if denial is not None:
            return reject(denial, 403)
        if confirmation.status == "pending":
            pass
        elif confirmation.status == "expired":
            return reject("task_confirmation_expired", 409)
        elif confirmation.status in {"satisfied", "consumed"}:
            return reject("replay_detected", 409)
        else:
            return reject("confirmation_missing", 409)

        locked = None
        try:
            locked = _lock_task_for_decision(
                session,
                task.task_id,
                confirmation_id=confirmation.confirmation_id,
            )
            confirm_task(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                confirmation_id=confirmation.confirmation_id,
                channel="web",
            )
        except (TaskError, GovernanceError, PlanError) as exc:
            reason = getattr(exc, "reason_code", None) or "task_rejected"
            # 服务层可能已写入拒绝后的状态迁移/审计（如 T16 denied），先提交再记页面拒绝。
            if not self._settle_denial(session, locked):
                return _save_failed()
            self._commit_quietly(session)
            status_code = (
                409
                if reason
                in {
                    "payload_hash_mismatch",
                    "task_confirmation_expired",
                    "replay_detected",
                    "task_invalid_transition",
                }
                else 403
            )
            return reject(reason, status_code)
        if not self._settle_denial(session, locked):
            return _save_failed()
        try:
            session.commit()
        except Exception:  # noqa: BLE001 - 不泄露内部细节
            session.rollback()
            return _save_failed()
        return RedirectPageResult(
            location=trusted_decision_path(
                task.task_id, confirmation_id=confirmation.confirmation_id
            ),
            status_code=303,
        )

    def submit_approval(
        self,
        session: Session,
        *,
        task_id: str,
        decision: str,
        csrf_token: str,
        session_cookie: str | None,
        request_id: str | None = None,
    ) -> RedirectPageResult | HtmlPageResult:
        """提交独立审批决定（一次性 POST；服务端调用 ``record_approval``）。"""
        try:
            settings = self._settings()
        except TrustedPageConfigError:
            return _config_notice()
        verify_url = self._safe_verify_url(task_id, None)
        if verify_url is None:
            return _notice(400, "链接无效", "受信页面链接无效。")
        resolved = self._resolve_session(session, settings, session_cookie)
        if resolved is None:
            return _verify_page(401, verify_url=verify_url)
        actor = resolved.actor
        task = self._load_task(session, task_id)
        if task is None:
            return _notice(404, _HEADING_NOT_FOUND, _DETAIL_NOT_FOUND, reminder=True)

        def reject(reason: str, status_code: int) -> HtmlPageResult:
            self._record_decision_rejected(
                session,
                actor=actor,
                task=task,
                gate="approval",
                reason_code=reason,
                confirmation_id=None,
                request_id=request_id,
            )
            return _notice(
                status_code,
                _HEADING_DECISION_REJECTED,
                _DETAIL_DECISION_REJECTED,
                reason=reason,
                reminder=True,
            )

        expected_csrf = {
            "employee_id": actor.employee_id,
            "action": "approve",
            "task_id": task.task_id,
            "confirmation_id": "",
        }
        domain_denial = _domain_denial(task)
        if domain_denial is not None:
            return reject(domain_denial, 403)
        if self._csrf_store.consume(csrf_token) != expected_csrf:
            return reject("csrf_token_invalid", 403)
        if decision not in {"approve", "reject"}:
            return reject("required_input_missing", 422)
        if task.state != "awaiting_approval":
            return reject("task_invalid_transition", 409)
        if task.workflow_instance_id is None:
            return reject("task_approval_not_found", 409)
        denial = approval_eligibility(actor, task)
        if denial is not None:
            return reject(denial, 403)

        locked = None
        try:
            if decision == "reject":
                locked = _lock_task_for_decision(session, task.task_id)
            record_approval(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                decision=decision,
            )
        except (TaskError, GovernanceError, PlanError) as exc:
            reason = getattr(exc, "reason_code", None) or "task_rejected"
            if not self._settle_denial(session, locked):
                return _save_failed()
            self._commit_quietly(session)
            status_code = (
                403
                if reason
                in {
                    "self_approval_forbidden",
                    "separation_of_duties_violation",
                    "task_approver_unresolved",
                }
                else 409
            )
            return reject(reason, status_code)
        if not self._settle_denial(session, locked):
            return _save_failed()
        try:
            session.commit()
        except Exception:  # noqa: BLE001 - 不泄露内部细节
            session.rollback()
            return _save_failed()
        return RedirectPageResult(
            location=trusted_decision_path(task.task_id), status_code=303
        )


def _gate_for(task: Task) -> str | None:
    if task.state == "awaiting_confirmation":
        return "confirmation"
    if task.state == "awaiting_approval":
        return "approval"
    return None


def build_default_governance_service() -> TrustedGovernanceService:
    """默认服务：每次请求从环境变量读取配置（缺失即 503），适配器惰性共享。"""
    return TrustedGovernanceService()
