"""Hub Opaque Token 生命周期服务（P1C-1，Issue #160）。

本模块实现 Hub 入口的不透明令牌（Opaque Token）签发、校验、轮换与撤销，以及
对应的只增审计。**不**实现鉴权中间件、渠道绑定映射或 REST / MCP 接口（归
``P1C-2``）；权限判定复用既有目录三元组 ``identity/manage/company``（单一常量
:data:`HUB_TOKEN_PERMISSION` 引用，经 :func:`app.identity.authorization.has_permission`
每次调用实时判定，不缓存）。

生成与保管
----------
* 明文由标准库 ``secrets.token_urlsafe(32)`` 生成（43 字符 base64url 字母表），
  只出现在签发 / 轮换的返回值 :class:`IssuedHubToken` 中（``repr`` 已隐藏）；
  不落库、不进审计、不进日志、不进异常消息、不进 ORM 对象。
* 摘要为 ``hashlib.sha256(plaintext.encode("utf-8")).hexdigest()``（64 位小写
  十六进制），数据库 ``hub_tokens.token_hash`` 唯一索引按摘要等值查找。
* **取舍说明**：令牌是 256 位熵的随机值，且查询走唯一索引的**等值匹配**，离线
  字典 / 彩虹表攻击不适用，因此**无需加盐或慢哈希**（加盐会破坏按摘要等值查找，
  慢哈希会给逐请求校验引入不必要的延迟）。明文在连接上一次性展示，丢失后重新
  签发，不提供明文找回。

校验与拒绝
----------
* :func:`verify_token` 返回判定对象 :class:`TokenVerificationDecision`
  （``allowed`` + 稳定 ``reason_code``），**不**用异常表达拒绝；拒绝原因码集合
  见 :data:`VERIFY_REASON_CODES`：
  ``unknown_token`` / ``audience_mismatch`` / ``expired`` / ``revoked`` /
  ``employee_inactive`` / ``company_inactive``。呈现值先做形制检查
  （``^[A-Za-z0-9_-]{43}$``），不符者直接按 ``unknown_token`` 拒绝且**不查库**。
* 签发 / 轮换 / 撤销的拒绝抛出类型化 :class:`HubTokenRejectedError`，``code``
  是稳定原因码（见 :data:`REJECTION_REASON_CODES`），``context`` 只含非敏感
  结构化标识（标识、原因码、组织 / 员工 ID），绝不含呈现值、摘要、范围原文或
  任意调用方输入原文。
* 任何失败路径都不改变令牌行状态；过期（``now >= expires_at``，边界即过期）、
  已撤销、员工非 active、组织非 active 一律拒绝。

事务与审计
----------
* 五类审计动作（:data:`AUDIT_ACTION_ISSUED` / ``_USED`` / ``_ROTATED`` /
  ``_REVOKED`` / ``_REJECTED``）均经 :func:`app.audit.service.record_event` 写入，
  ``resource_type = "hub_token"``、``resource_id = str(token_id)``（能定位到
  令牌时）。审计只放标识、原因码、范围、ISO 时间等结构化字段，**零明文、零摘要**。
* 签发 / 轮换 / 撤销 / 校验成功只 ``flush``（与对应写入在同一事务），事务边界
  由调用方提交控制；轮换全程一个事务。
* 拒绝审计沿用 :mod:`app.identity.channel_routing` 的约定：写入后立即 ``commit``
  （调用方随后 ``rollback`` 也不会丢失拒绝审计），写入失败吞掉异常并 ``rollback``，
  操作**仍然被拒绝**。去重窗口 :data:`REJECTION_DEDUPE_WINDOW_SECONDS` 秒内按
  ``(operation, reason_code, token_id, actor_id)`` 去重；``unknown_token`` 没有
  ``token_id``，去重键退化为 ``(operation, reason_code, None, None/actor)``，
  **不**由令牌原文或摘要派生。使用事件不去重。
* ``actor_id``：签发 = 签发人；轮换 / 使用 = 令牌所属员工（凭持有证明认证）；
  撤销 = 操作人；校验 / 轮换的拒绝 = ``None``（请求方未被认证）；签发 / 撤销的
  拒绝 = 已验证但未获授权 / 未通过校验的主体。
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.identity.authorization import Principal, has_permission
from app.identity.models import HubToken

__all__ = [
    "AUDIENCE_HUB",
    "AUDIT_ACTION_ISSUED",
    "AUDIT_ACTION_REJECTED",
    "AUDIT_ACTION_REVOKED",
    "AUDIT_ACTION_ROTATED",
    "AUDIT_ACTION_USED",
    "AUDIT_RESOURCE_TYPE",
    "HUB_TOKEN_PERMISSION",
    "MAX_TTL_SECONDS",
    "MIN_TTL_SECONDS",
    "REJECTION_DEDUPE_WINDOW_SECONDS",
    "REJECTION_REASON_CODES",
    "ROTATED_REVOCATION_REASON",
    "TOKEN_LENGTH",
    "TOKEN_PATTERN",
    "VERIFY_REASON_CODES",
    "HubTokenRejectedError",
    "IssuedHubToken",
    "TokenVerificationDecision",
    "hash_token",
    "is_valid_revocation_reason",
    "is_valid_token_format",
    "issue_token",
    "normalize_scopes",
    "revoke_token",
    "rotate_token",
    "validate_ttl",
    "verify_token",
]

# --- 常量 ---------------------------------------------------------------------

#: 本任务允许的唯一受众；数据库 CHECK 与迁移 0018 同步固定。
AUDIENCE_HUB = "hub"

#: 令牌签发 / 撤销复用的既有权限目录三元组（不新增权限点）。
HUB_TOKEN_PERMISSION: tuple[str, str, str] = ("identity", "manage", "company")

#: TTL 允许区间（秒）：60 秒 ≤ ttl ≤ 30 天；``ttl`` 无默认值。
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 2_592_000

#: ``secrets.token_urlsafe(32)`` 的输出长度与 base64url 形制。
TOKEN_BYTES = 32
TOKEN_LENGTH = 43
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")

#: 范围项语法：小写 ASCII 标识符、长度 ≤ 64、1–32 项。
SCOPE_PATTERN = re.compile(r"^[a-z][a-z0-9_.:-]*$")
SCOPE_MAX_LENGTH = 64
SCOPE_MIN_ITEMS = 1
SCOPE_MAX_ITEMS = 32

#: 撤销原因是短标识符，不允许自由文本进入审计。
REVOCATION_REASON_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
#: 轮换专用原因；撤销入口拒绝使用它。
ROTATED_REVOCATION_REASON = "rotated"

#: 审计动作与资源类型。
AUDIT_RESOURCE_TYPE = "hub_token"
AUDIT_ACTION_ISSUED = "hub_token.issued"
AUDIT_ACTION_USED = "hub_token.used"
AUDIT_ACTION_ROTATED = "hub_token.rotated"
AUDIT_ACTION_REVOKED = "hub_token.revoked"
AUDIT_ACTION_REJECTED = "hub_token.rejected"

#: 拒绝审计去重窗口（秒）：未认证流量对只增不改审计表的写入放大控制。
REJECTION_DEDUPE_WINDOW_SECONDS = 60

#: 校验拒绝原因码（稳定集合）。
VERIFY_REASON_CODES: frozenset[str] = frozenset(
    {
        "unknown_token",
        "audience_mismatch",
        "expired",
        "revoked",
        "employee_inactive",
        "company_inactive",
    }
)

#: 签发 / 轮换 / 撤销拒绝的全部稳定原因码。
REJECTION_REASON_CODES: frozenset[str] = frozenset(
    set(VERIFY_REASON_CODES)
    | {
        "permission_denied",
        "issuer_inactive",
        "principal_mismatch",
        "target_not_found",
        "target_inactive",
        "cross_company_target",
        "invalid_ttl",
        "invalid_scopes",
        "scope_not_subset",
        "expiry_extension_denied",
        "invalid_revocation_reason",
        "revoker_inactive",
        "already_revoked",
        "concurrent_update",
    }
)


# --- 类型 ---------------------------------------------------------------------


class HubTokenRejectedError(Exception):
    """签发 / 轮换 / 撤销被拒绝（稳定原因码 + 非敏感上下文）。

    ``code`` 是 :data:`REJECTION_REASON_CODES` 中的稳定标识；``context`` 只放
    结构化非敏感字段（操作名、原因码、标识 / 组织 / 员工 ID），绝不含令牌原文、
    摘要或任意调用方输入原文。消息只含原因码，始终可安全记录。
    """

    def __init__(self, code: str, *, context: Mapping[str, Any] | None = None) -> None:
        self.code = code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(f"hub token operation rejected: {code}")


@dataclass(frozen=True)
class IssuedHubToken:
    """签发 / 轮换的返回值：明文只在此出现一次，``repr`` 中隐藏。"""

    token_id: int
    plaintext_token: str = field(repr=False)
    company_id: int
    employee_id: int
    audience: str
    scopes: tuple[str, ...]
    issued_by_employee_id: int
    issued_at: datetime
    expires_at: datetime
    rotated_from_token_id: int | None = None


@dataclass(frozen=True)
class TokenVerificationDecision:
    """校验判定对象（拒绝不靠异常表达）。"""

    allowed: bool
    reason_code: str | None = None
    token_id: int | None = None
    company_id: int | None = None
    employee_id: int | None = None
    scopes: tuple[str, ...] | None = None
    expires_at: datetime | None = None


# --- 纯函数（不依赖数据库） ---------------------------------------------------


def hash_token(plaintext: str) -> str:
    """返回令牌明文的 SHA-256 十六进制小写摘要（64 位）。"""

    if not isinstance(plaintext, str):
        raise ValueError("token plaintext must be a string")
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def is_valid_token_format(presented: Any) -> bool:
    """呈现值形制检查：43 字符 base64url 字母表（``^[A-Za-z0-9_-]{43}$``）。"""

    return isinstance(presented, str) and TOKEN_PATTERN.fullmatch(presented) is not None


def normalize_scopes(scopes: Any) -> tuple[str, ...]:
    """校验并规范化范围：1–32 项、去重、按字典序返回。

    每项必须是长度 ≤ 64 的小写 ASCII 标识符（``^[a-z][a-z0-9_.:-]*$``）；任何
    非法输入（含大写、空白、控制字符、非 ASCII、空串、超长、超量、空列表）一律
    抛 :class:`ValueError`，消息不回显输入值。
    """

    if isinstance(scopes, (str, bytes)) or not isinstance(scopes, Iterable):
        raise ValueError("scopes must be a collection of scope identifiers")
    items = list(scopes)
    if len(items) < SCOPE_MIN_ITEMS or len(items) > SCOPE_MAX_ITEMS:
        raise ValueError("scopes count out of range")
    normalized: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            raise ValueError("scope must be a string")
        if len(item) > SCOPE_MAX_LENGTH or SCOPE_PATTERN.fullmatch(item) is None:
            raise ValueError("scope format is invalid")
        normalized.add(item)
    return tuple(sorted(normalized))


def validate_ttl(ttl: Any) -> int:
    """校验 TTL（秒）：必须是整数且 ``MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS``。"""

    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise ValueError("ttl must be an integer number of seconds")
    if ttl < MIN_TTL_SECONDS or ttl > MAX_TTL_SECONDS:
        raise ValueError("ttl out of allowed range")
    return ttl


def is_valid_revocation_reason(reason: Any) -> bool:
    """撤销原因形制：短标识符；轮换专用 ``rotated`` 不允许由撤销入口使用。"""

    if not isinstance(reason, str):
        return False
    if reason == ROTATED_REVOCATION_REASON:
        return False
    return REVOCATION_REASON_PATTERN.fullmatch(reason) is not None


# --- 内部工具 -----------------------------------------------------------------


def _normalize_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    return now.astimezone(UTC)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _aware(value).isoformat()


def _load_employee(session: Session, employee_id: Any) -> Employee | None:
    if isinstance(employee_id, bool) or not isinstance(employee_id, int):
        return None
    return session.scalar(
        select(Employee)
        .where(Employee.id == employee_id)
        .execution_options(populate_existing=True)
    )


def _load_company(session: Session, company_id: Any) -> Company | None:
    if isinstance(company_id, bool) or not isinstance(company_id, int):
        return None
    return session.scalar(
        select(Company)
        .where(Company.id == company_id)
        .execution_options(populate_existing=True)
    )


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _recent_rejection_exists(
    session: Session,
    *,
    operation: str,
    reason_code: str,
    token_id: int | None,
    actor_id: int | None,
) -> bool:
    """窗口内是否已有同一 ``(operation, reason, token_id, actor)`` 的拒绝审计。

    去重键完全由标识 / 原因码 / 主体构成，**不**由令牌原文或摘要派生。
    ``unknown_token``（无 ``token_id``）退化为按操作与原因去重。判定在库内完成。
    """

    stmt = (
        select(AuditEvent.id)
        .where(
            AuditEvent.action == AUDIT_ACTION_REJECTED,
            AuditEvent.resource_type == AUDIT_RESOURCE_TYPE,
            AuditEvent.created_at
            >= func.now()
            - text(f"interval '{REJECTION_DEDUPE_WINDOW_SECONDS} seconds'"),
            AuditEvent.details["operation"].astext == operation,
            AuditEvent.details["reason"].astext == reason_code,
        )
        .limit(1)
    )
    if token_id is None:
        stmt = stmt.where(AuditEvent.resource_id.is_(None))
    else:
        stmt = stmt.where(AuditEvent.resource_id == str(token_id))
    if actor_id is None:
        stmt = stmt.where(AuditEvent.actor_id.is_(None))
    else:
        stmt = stmt.where(AuditEvent.actor_id == actor_id)
    return session.scalar(stmt) is not None


def _record_rejection_audit(
    session: Session,
    *,
    operation: str,
    reason_code: str,
    actor_id: int | None,
    token_id: int | None,
    request_id: str | None,
    extra_details: Mapping[str, Any] | None = None,
) -> None:
    """写一条拒绝审计并**立即提交**；任何异常都被吞掉并 ``rollback``。

    提交是为了让拒绝审计不受调用方随后回滚影响（沿用
    :mod:`app.identity.channel_routing` 的约定）。``details`` 只含操作名、原因
    码、标识 / 组织 / 员工 ID 等结构化非敏感字段；绝不含令牌原文或摘要。
    """

    try:
        if _recent_rejection_exists(
            session,
            operation=operation,
            reason_code=reason_code,
            token_id=token_id,
            actor_id=actor_id,
        ):
            return
        details: dict[str, Any] = {"operation": operation, "reason": reason_code}
        for key, value in (extra_details or {}).items():
            if value is not None:
                details[key] = value
        record_event(
            session,
            actor_id=actor_id,
            action=AUDIT_ACTION_REJECTED,
            resource_type=AUDIT_RESOURCE_TYPE,
            resource_id=str(token_id) if token_id is not None else None,
            request_id=request_id,
            details=details,
        )
        session.commit()
    except Exception:  # noqa: BLE001 - 审计失败一律降级为「仍然拒绝」
        session.rollback()


def _reject(
    session: Session,
    *,
    operation: str,
    reason_code: str,
    actor_id: int | None,
    token_id: int | None,
    request_id: str | None,
    extra_details: Mapping[str, Any] | None = None,
    context: Mapping[str, Any] | None = None,
) -> HubTokenRejectedError:
    """记录拒绝审计（立即提交），回滚后返回待抛出的类型化拒绝异常。"""

    _record_rejection_audit(
        session,
        operation=operation,
        reason_code=reason_code,
        actor_id=actor_id,
        token_id=token_id,
        request_id=request_id,
        extra_details=extra_details,
    )
    # 确保调用方事务不残留未提交状态 / 锁（拒绝审计已单独提交）。
    session.rollback()
    payload: dict[str, Any] = {"operation": operation, "reason": reason_code}
    for key, value in (extra_details or {}).items():
        if key in {"token_id", "company_id", "employee_id", "target_employee_id"}:
            if value is not None:
                payload[key] = value
    for key, value in (context or {}).items():
        if value is not None:
            payload[key] = value
    return HubTokenRejectedError(reason_code, context=payload)


def _token_snapshot(row: HubToken) -> dict[str, Any]:
    """捕获令牌行的非敏感标识字段（在可能 rollback 前调用）。"""

    return {
        "token_id": row.token_id,
        "company_id": row.company_id,
        "employee_id": row.employee_id,
        "audience": row.audience,
        "scopes": tuple(row.scopes) if isinstance(row.scopes, list) else tuple(),
        "issued_by_employee_id": row.issued_by_employee_id,
        "issued_at": row.issued_at,
        "expires_at": row.expires_at,
        "rotated_from_token_id": row.rotated_from_token_id,
        "revoked_at": row.revoked_at,
        "revocation_reason": row.revocation_reason,
        "revoked_by_employee_id": row.revoked_by_employee_id,
    }


def _verify_row(
    session: Session,
    row: HubToken,
    *,
    audience: Any,
    now: datetime,
) -> tuple[str | None, dict[str, Any] | None]:
    """复核已定位的令牌行；通过返回 ``(None, None)``，否则返回原因码与快照。"""

    snapshot = _token_snapshot(row)
    if not isinstance(audience, str) or audience != row.audience:
        return "audience_mismatch", snapshot
    if now >= _aware(row.expires_at):
        return "expired", snapshot
    if row.revoked_at is not None:
        return "revoked", snapshot
    employee = _load_employee(session, row.employee_id)
    if employee is None or employee.status != "active":
        return "employee_inactive", snapshot
    company = _load_company(session, row.company_id)
    if company is None or company.status != "active":
        return "company_inactive", snapshot
    return None, snapshot


# --- 签发 ---------------------------------------------------------------------


def issue_token(
    session: Session,
    *,
    principal: Principal,
    employee_id: int,
    scopes: Iterable[str],
    ttl: int,
    now: datetime | None = None,
    request_id: str | None = None,
) -> IssuedHubToken:
    """为目标员工签发新的 Hub Opaque Token。

    仅允许已验证主体 :class:`Principal` 且持有本组织 ``identity/manage/company``
    权限者执行；逐项复核签发人在职、组织 ``active``、``principal.company_id`` 与
    员工记录一致、目标员工存在且在职且同组织、``ttl`` 在区间内、``scopes`` 合法。
    任一失败写拒绝审计并抛 :class:`HubTokenRejectedError`（不产生令牌行）。

    成功后返回 :class:`IssuedHubToken`（明文只在此返回值出现一次），令牌行与
    ``hub_token.issued`` 审计在同一事务 ``flush``，由调用方提交。
    """

    current = _normalize_now(now)
    actor_id = _safe_int(principal.employee_id)
    extra_id: dict[str, Any] = {}
    target_id = _safe_int(employee_id)
    if target_id is not None:
        extra_id["target_employee_id"] = target_id

    issuer = _load_employee(session, principal.employee_id)
    if issuer is None or issuer.status != "active":
        raise _reject(
            session,
            operation="issue",
            reason_code="issuer_inactive",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details=extra_id,
        )
    if issuer.company_id != principal.company_id:
        raise _reject(
            session,
            operation="issue",
            reason_code="principal_mismatch",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={**extra_id, "company_id": _safe_int(issuer.company_id)},
        )
    company = _load_company(session, issuer.company_id)
    if company is None or company.status != "active":
        raise _reject(
            session,
            operation="issue",
            reason_code="company_inactive",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={**extra_id, "company_id": _safe_int(issuer.company_id)},
        )
    if not has_permission(session, principal, *HUB_TOKEN_PERMISSION):
        raise _reject(
            session,
            operation="issue",
            reason_code="permission_denied",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={**extra_id, "company_id": _safe_int(issuer.company_id)},
        )

    target = _load_employee(session, employee_id)
    if target is None:
        raise _reject(
            session,
            operation="issue",
            reason_code="target_not_found",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details=extra_id,
        )
    if target.status != "active":
        raise _reject(
            session,
            operation="issue",
            reason_code="target_inactive",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={
                **extra_id,
                "company_id": _safe_int(issuer.company_id),
                "employee_id": _safe_int(target.id),
            },
        )
    if target.company_id != issuer.company_id:
        raise _reject(
            session,
            operation="issue",
            reason_code="cross_company_target",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={
                **extra_id,
                "company_id": _safe_int(issuer.company_id),
                "employee_id": _safe_int(target.id),
            },
        )

    try:
        ttl_seconds = validate_ttl(ttl)
    except ValueError:
        raise _reject(
            session,
            operation="issue",
            reason_code="invalid_ttl",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={**extra_id, "company_id": _safe_int(issuer.company_id)},
        ) from None

    try:
        normalized_scopes = normalize_scopes(scopes)
    except ValueError:
        raise _reject(
            session,
            operation="issue",
            reason_code="invalid_scopes",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={**extra_id, "company_id": _safe_int(issuer.company_id)},
        ) from None

    plaintext = secrets.token_urlsafe(TOKEN_BYTES)
    expires_at = current + timedelta(seconds=ttl_seconds)
    row = HubToken(
        token_hash=hash_token(plaintext),
        company_id=issuer.company_id,
        employee_id=target.id,
        audience=AUDIENCE_HUB,
        scopes=list(normalized_scopes),
        issued_by_employee_id=issuer.id,
        issued_at=current,
        expires_at=expires_at,
        rotated_from_token_id=None,
    )
    session.add(row)
    session.flush()

    record_event(
        session,
        actor_id=issuer.id,
        action=AUDIT_ACTION_ISSUED,
        resource_type=AUDIT_RESOURCE_TYPE,
        resource_id=str(row.token_id),
        request_id=request_id,
        details={
            "token_id": row.token_id,
            "company_id": row.company_id,
            "employee_id": row.employee_id,
            "issued_by_employee_id": row.issued_by_employee_id,
            "audience": row.audience,
            "scopes": list(normalized_scopes),
            "issued_at": _iso(current),
            "expires_at": _iso(expires_at),
            "rotated_from_token_id": None,
        },
    )
    session.flush()

    return IssuedHubToken(
        token_id=row.token_id,
        plaintext_token=plaintext,
        company_id=row.company_id,
        employee_id=row.employee_id,
        audience=row.audience,
        scopes=normalized_scopes,
        issued_by_employee_id=row.issued_by_employee_id,
        issued_at=_aware(current),
        expires_at=_aware(expires_at),
        rotated_from_token_id=None,
    )


# --- 校验 ---------------------------------------------------------------------


def verify_token(
    session: Session,
    *,
    presented_token: str,
    audience: str,
    now: datetime | None = None,
    request_id: str | None = None,
) -> TokenVerificationDecision:
    """校验呈现的令牌，返回判定对象（拒绝不抛异常）。

    呈现值先做形制检查（不符直接 ``unknown_token`` 且不查库），随后按 SHA-256
    摘要等值查找并逐项复核：``audience`` 相等、未过期（``now >= expires_at`` 即
    过期）、未撤销、所属员工 ``active``、所属组织 ``active``。通过时在同一事务
    写一条 ``hub_token.used`` 审计（``actor_id`` 为令牌所属员工，不去重）；拒绝时
    写一条拒绝审计（``actor_id=None``，立即提交）并返回 ``allowed=False`` 与稳定
    ``reason_code``。
    """

    current = _normalize_now(now)

    if not is_valid_token_format(presented_token):
        _record_rejection_audit(
            session,
            operation="verify",
            reason_code="unknown_token",
            actor_id=None,
            token_id=None,
            request_id=request_id,
        )
        return TokenVerificationDecision(allowed=False, reason_code="unknown_token")

    digest = hash_token(presented_token)
    row = session.scalar(
        select(HubToken)
        .where(HubToken.token_hash == digest)
        .execution_options(populate_existing=True)
    )
    if row is None:
        _record_rejection_audit(
            session,
            operation="verify",
            reason_code="unknown_token",
            actor_id=None,
            token_id=None,
            request_id=request_id,
        )
        return TokenVerificationDecision(allowed=False, reason_code="unknown_token")

    snapshot = _token_snapshot(row)
    reason_code, snapshot = _verify_row(
        session, row, audience=audience, now=current
    )
    if reason_code is not None:
        _record_rejection_audit(
            session,
            operation="verify",
            reason_code=reason_code,
            actor_id=None,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details={
                "token_id": snapshot["token_id"],
                "company_id": snapshot["company_id"],
                "employee_id": snapshot["employee_id"],
            },
        )
        return TokenVerificationDecision(
            allowed=False,
            reason_code=reason_code,
            token_id=snapshot["token_id"],
            company_id=snapshot["company_id"],
            employee_id=snapshot["employee_id"],
            scopes=snapshot["scopes"],
            expires_at=_aware(snapshot["expires_at"]),
        )

    record_event(
        session,
        actor_id=snapshot["employee_id"],
        action=AUDIT_ACTION_USED,
        resource_type=AUDIT_RESOURCE_TYPE,
        resource_id=str(snapshot["token_id"]),
        request_id=request_id,
        details={
            "token_id": snapshot["token_id"],
            "company_id": snapshot["company_id"],
            "employee_id": snapshot["employee_id"],
            "audience": snapshot["audience"],
            "scopes": list(snapshot["scopes"]),
            "expires_at": _iso(snapshot["expires_at"]),
        },
    )
    session.flush()
    return TokenVerificationDecision(
        allowed=True,
        reason_code=None,
        token_id=snapshot["token_id"],
        company_id=snapshot["company_id"],
        employee_id=snapshot["employee_id"],
        scopes=snapshot["scopes"],
        expires_at=_aware(snapshot["expires_at"]),
    )


# --- 轮换 ---------------------------------------------------------------------


def rotate_token(
    session: Session,
    *,
    presented_token: str,
    audience: str,
    scopes: Iterable[str] | None = None,
    ttl: int | None = None,
    now: datetime | None = None,
    request_id: str | None = None,
) -> IssuedHubToken:
    """由持有者以当前有效令牌的明文作为持有证明发起轮换。

    同一事务内：格式检查 → 按摘要 ``SELECT ... FOR UPDATE`` 锁定旧行并在锁内
    复核有效（受众 / 过期 / 撤销 / 员工在职 / 组织 active）→ 校验新范围
    （未指定则继承；指定则必须 ⊆ 旧范围且非空）与时限（未指定则等于旧到期时间；
    指定则必须在 TTL 区间内且不得晚于旧到期时间）→ 插入新行（新标识、新随机值、
    新摘要、``rotated_from_token_id`` = 旧标识）→ 旧行单条条件更新
    （``WHERE token_id = :id AND revoked_at IS NULL``，校验 ``rowcount == 1``）以
    ``rotated`` 撤销，操作人为令牌所属员工 → 写入 ``hub_token.rotated``（新标识）
    与 ``hub_token.revoked``（旧标识）两条审计。全程一个事务，调用方提交。

    任一拒绝写拒绝审计（``actor_id=None``，请求方未被认证）并抛
    :class:`HubTokenRejectedError`（原因码同校验，另有 ``invalid_scopes`` /
    ``scope_not_subset`` / ``invalid_ttl`` / ``expiry_extension_denied`` /
    ``concurrent_update``）。
    """

    current = _normalize_now(now)

    if not is_valid_token_format(presented_token):
        raise _reject(
            session,
            operation="rotate",
            reason_code="unknown_token",
            actor_id=None,
            token_id=None,
            request_id=request_id,
        )

    digest = hash_token(presented_token)
    old_row = session.scalar(
        select(HubToken)
        .where(HubToken.token_hash == digest)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if old_row is None:
        raise _reject(
            session,
            operation="rotate",
            reason_code="unknown_token",
            actor_id=None,
            token_id=None,
            request_id=request_id,
        )

    snapshot = _token_snapshot(old_row)
    token_identifiers = {
        "token_id": snapshot["token_id"],
        "company_id": snapshot["company_id"],
        "employee_id": snapshot["employee_id"],
    }

    reason_code, snapshot = _verify_row(
        session, old_row, audience=audience, now=current
    )
    if reason_code is not None:
        raise _reject(
            session,
            operation="rotate",
            reason_code=reason_code,
            actor_id=None,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details={
                "token_id": snapshot["token_id"],
                "company_id": snapshot["company_id"],
                "employee_id": snapshot["employee_id"],
            },
        )

    old_scopes = snapshot["scopes"]
    if scopes is None:
        new_scopes = old_scopes
    else:
        try:
            requested_scopes = normalize_scopes(scopes)
        except ValueError:
            raise _reject(
                session,
                operation="rotate",
                reason_code="invalid_scopes",
                actor_id=None,
                token_id=snapshot["token_id"],
                request_id=request_id,
                extra_details=token_identifiers,
            ) from None
        if not set(requested_scopes) <= set(old_scopes):
            raise _reject(
                session,
                operation="rotate",
                reason_code="scope_not_subset",
                actor_id=None,
                token_id=snapshot["token_id"],
                request_id=request_id,
                extra_details=token_identifiers,
            )
        new_scopes = requested_scopes

    old_expires_at = _aware(snapshot["expires_at"])
    if ttl is None:
        new_expires_at = old_expires_at
    else:
        try:
            ttl_seconds = validate_ttl(ttl)
        except ValueError:
            raise _reject(
                session,
                operation="rotate",
                reason_code="invalid_ttl",
                actor_id=None,
                token_id=snapshot["token_id"],
                request_id=request_id,
                extra_details=token_identifiers,
            ) from None
        candidate = current + timedelta(seconds=ttl_seconds)
        if candidate > old_expires_at:
            raise _reject(
                session,
                operation="rotate",
                reason_code="expiry_extension_denied",
                actor_id=None,
                token_id=snapshot["token_id"],
                request_id=request_id,
                extra_details=token_identifiers,
            )
        new_expires_at = candidate

    if new_expires_at <= current:
        # 旧令牌在 now 边界前有效（now >= expires_at 已拒绝），此处仅防御性兜底。
        raise _reject(
            session,
            operation="rotate",
            reason_code="expired",
            actor_id=None,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details=token_identifiers,
        )

    plaintext = secrets.token_urlsafe(TOKEN_BYTES)
    new_row = HubToken(
        token_hash=hash_token(plaintext),
        company_id=snapshot["company_id"],
        employee_id=snapshot["employee_id"],
        audience=snapshot["audience"],
        scopes=list(new_scopes),
        issued_by_employee_id=snapshot["employee_id"],
        issued_at=current,
        expires_at=new_expires_at,
        rotated_from_token_id=snapshot["token_id"],
    )
    session.add(new_row)
    session.flush()

    result = session.execute(
        update(HubToken)
        .where(
            HubToken.token_id == snapshot["token_id"],
            HubToken.revoked_at.is_(None),
        )
        .values(
            revoked_at=current,
            revocation_reason=ROTATED_REVOCATION_REASON,
            revoked_by_employee_id=snapshot["employee_id"],
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise HubTokenRejectedError(
            "concurrent_update",
            context={
                "operation": "rotate",
                "reason": "concurrent_update",
                **{k: v for k, v in token_identifiers.items() if v is not None},
            },
        )

    record_event(
        session,
        actor_id=snapshot["employee_id"],
        action=AUDIT_ACTION_ROTATED,
        resource_type=AUDIT_RESOURCE_TYPE,
        resource_id=str(new_row.token_id),
        request_id=request_id,
        details={
            "token_id": new_row.token_id,
            "rotated_from_token_id": snapshot["token_id"],
            "company_id": snapshot["company_id"],
            "employee_id": snapshot["employee_id"],
            "issued_by_employee_id": new_row.issued_by_employee_id,
            "audience": snapshot["audience"],
            "scopes": list(new_scopes),
            "issued_at": _iso(current),
            "expires_at": _iso(new_expires_at),
        },
    )
    record_event(
        session,
        actor_id=snapshot["employee_id"],
        action=AUDIT_ACTION_REVOKED,
        resource_type=AUDIT_RESOURCE_TYPE,
        resource_id=str(snapshot["token_id"]),
        request_id=request_id,
        details={
            "token_id": snapshot["token_id"],
            "revocation_reason": ROTATED_REVOCATION_REASON,
            "revoked_at": _iso(current),
            "revoked_by_employee_id": snapshot["employee_id"],
            "company_id": snapshot["company_id"],
            "employee_id": snapshot["employee_id"],
            "rotated_to_token_id": new_row.token_id,
        },
    )
    session.flush()

    return IssuedHubToken(
        token_id=new_row.token_id,
        plaintext_token=plaintext,
        company_id=new_row.company_id,
        employee_id=new_row.employee_id,
        audience=new_row.audience,
        scopes=tuple(new_scopes),
        issued_by_employee_id=new_row.issued_by_employee_id,
        issued_at=_aware(current),
        expires_at=_aware(new_expires_at),
        rotated_from_token_id=snapshot["token_id"],
    )


# --- 撤销 ---------------------------------------------------------------------


def revoke_token(
    session: Session,
    *,
    principal: Principal,
    token_id: int,
    reason: str,
    now: datetime | None = None,
    request_id: str | None = None,
) -> HubToken:
    """由已验证主体撤销一个当前有效的令牌。

    授权规则：主体必须为在职员工且 ``principal.company_id`` 与员工记录一致；且
    （持有 ``identity/manage/company`` 权限并与令牌同组织）或（为令牌所属员工
    本人，且与令牌同组织）。锁定令牌行后仅对当前有效令牌成立：已撤销
    （``already_revoked``）或已过期（``expired``）被拒绝且令牌行不变。拒绝抛
    :class:`HubTokenRejectedError`（``actor_id`` 为已验证主体），并写拒绝审计。

    成功时以单条条件更新写入撤销时间、原因与操作人，并写 ``hub_token.revoked``
    审计（同一事务 ``flush``，由调用方提交）；返回更新后的 :class:`HubToken`。
    """

    current = _normalize_now(now)
    actor_id = _safe_int(principal.employee_id)
    requested_token_id = _safe_int(token_id)

    if not is_valid_revocation_reason(reason):
        raise _reject(
            session,
            operation="revoke",
            reason_code="invalid_revocation_reason",
            actor_id=actor_id,
            token_id=requested_token_id,
            request_id=request_id,
        )

    revoker = _load_employee(session, principal.employee_id)
    if revoker is None or revoker.status != "active":
        raise _reject(
            session,
            operation="revoke",
            reason_code="revoker_inactive",
            actor_id=actor_id,
            token_id=requested_token_id,
            request_id=request_id,
        )
    if revoker.company_id != principal.company_id:
        raise _reject(
            session,
            operation="revoke",
            reason_code="principal_mismatch",
            actor_id=actor_id,
            token_id=requested_token_id,
            request_id=request_id,
            extra_details={"company_id": _safe_int(revoker.company_id)},
        )

    row = None
    if requested_token_id is not None:
        row = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == requested_token_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    if row is None:
        raise _reject(
            session,
            operation="revoke",
            reason_code="unknown_token",
            actor_id=actor_id,
            token_id=None,
            request_id=request_id,
            extra_details={"requested_token_id": requested_token_id}
            if requested_token_id is not None
            else None,
        )

    snapshot = _token_snapshot(row)
    identifiers = {
        "token_id": snapshot["token_id"],
        "company_id": snapshot["company_id"],
        "employee_id": snapshot["employee_id"],
    }

    has_manage = has_permission(session, principal, *HUB_TOKEN_PERMISSION)
    same_company = snapshot["company_id"] == principal.company_id
    is_owner = snapshot["employee_id"] == principal.employee_id
    if not (same_company and (has_manage or is_owner)):
        raise _reject(
            session,
            operation="revoke",
            reason_code="permission_denied",
            actor_id=actor_id,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details=identifiers,
        )

    if row.revoked_at is not None:
        raise _reject(
            session,
            operation="revoke",
            reason_code="already_revoked",
            actor_id=actor_id,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details=identifiers,
        )
    if current >= _aware(snapshot["expires_at"]):
        raise _reject(
            session,
            operation="revoke",
            reason_code="expired",
            actor_id=actor_id,
            token_id=snapshot["token_id"],
            request_id=request_id,
            extra_details=identifiers,
        )

    result = session.execute(
        update(HubToken)
        .where(
            HubToken.token_id == snapshot["token_id"],
            HubToken.revoked_at.is_(None),
        )
        .values(
            revoked_at=current,
            revocation_reason=reason,
            revoked_by_employee_id=revoker.id,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise HubTokenRejectedError(
            "concurrent_update",
            context={
                "operation": "revoke",
                "reason": "concurrent_update",
                **{k: v for k, v in identifiers.items() if v is not None},
            },
        )

    record_event(
        session,
        actor_id=revoker.id,
        action=AUDIT_ACTION_REVOKED,
        resource_type=AUDIT_RESOURCE_TYPE,
        resource_id=str(snapshot["token_id"]),
        request_id=request_id,
        details={
            "token_id": snapshot["token_id"],
            "revocation_reason": reason,
            "revoked_at": _iso(current),
            "revoked_by_employee_id": revoker.id,
            "company_id": snapshot["company_id"],
            "employee_id": snapshot["employee_id"],
        },
    )
    session.flush()
    session.refresh(row)
    return row
