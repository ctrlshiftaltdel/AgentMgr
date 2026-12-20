"""受信治理决策页面的会话签名（沿用 ``app/api/admin_auth.py`` 的会话机制）。

与后台会话的隔离
----------------

* **专用签名密钥**（``AJAIMGR_TRUSTED_PAGE_SESSION_SECRET``，部署注入），
  **不复用**内部令牌，也不复用后台会话的派生密钥；域分隔上下文不同。
* cookie 属性：``HttpOnly + SameSite=Strict + Secure + Path=/admin/governance``，
  服务端只在 ``/admin/governance`` 路由读取；后台 ``ajaimgr_admin_session``
  cookie 在这里**不被接受**，受信会话 cookie 也不会被后台路由当作登录态。
* 载荷只含：员工 ID、治理主体引用（``prin_*``）、``nextcloud`` 渠道绑定 ID、
  签发/过期时间（Unix 秒）。**不含**上游 uid、授权码、访问令牌、刷新令牌、
  PKCE verifier 或任何凭据材料。
* 签名：``base64url(JSON) + "." + HMAC-SHA256(key, payload_b64)``（十六进制）；
  校验用常量时间比较，任何结构 / 签名 / 过期 / 类型异常一律返回 ``None``。

TTL 很短（默认 600 秒，上限 1800 秒）；过期后必须重新完成 Nextcloud 身份核验。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass

__all__ = [
    "TRUSTED_SESSION_COOKIE_NAME",
    "TRUSTED_SESSION_COOKIE_PATH",
    "TrustedSession",
    "create_session_token",
    "session_cookie_kwargs",
    "verify_session_token",
]

#: 受信页面会话 cookie 名（与后台 ``ajaimgr_admin_session`` 明确区分）。
TRUSTED_SESSION_COOKIE_NAME = "ajaimgr_governance_session"

#: 受信页面 cookie 作用路径。
TRUSTED_SESSION_COOKIE_PATH = "/admin/governance"

#: 域分隔上下文（与后台会话密钥派生互不通用）。
_SIGNING_CONTEXT = b"ajaimgr-governance-trusted-page-session-v1"

#: ``prin_*`` 引用形态（与 ``app.governance.principal.principal_ref`` 一致）。
_PRINCIPAL_ID_PATTERN = re.compile(r"^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


@dataclass(frozen=True)
class TrustedSession:
    """已校验的受信页面会话（绑定核验出的主体与渠道绑定）。"""

    employee_id: int
    principal_id: str
    binding_id: int
    issued_at: int
    expires_at: int


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _signing_key(secret: str) -> bytes:
    return hmac.new(secret.encode("utf-8"), _SIGNING_CONTEXT, hashlib.sha256).digest()


def _valid_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def create_session_token(
    secret: str,
    *,
    employee_id: int,
    principal_id: str,
    binding_id: int,
    ttl_seconds: int,
    now: float | None = None,
) -> str:
    """构造签名受信会话值 ``<payload_b64>.<signature>``。

    ``ttl_seconds`` 允许为负（仅测试用来构造已过期会话）。``secret`` 为空或
    过短时抛 ``ValueError``（调用方应先做配置校验）。
    """
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise ValueError("session secret is not configured")
    if not _valid_int(employee_id) or employee_id <= 0:
        raise ValueError("employee_id must be a positive integer")
    if not _valid_int(binding_id) or binding_id <= 0:
        raise ValueError("binding_id must be a positive integer")
    if not isinstance(principal_id, str) or not _PRINCIPAL_ID_PATTERN.fullmatch(
        principal_id
    ):
        raise ValueError("principal_id is malformed")
    if not _valid_int(ttl_seconds):
        raise ValueError("ttl_seconds must be an integer")
    issued = int(time.time() if now is None else now)
    payload = {
        "exp": issued + int(ttl_seconds),
        "iat": issued,
        "bid": int(binding_id),
        "prin": principal_id,
        "sub": int(employee_id),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = _b64encode(raw)
    signature = hmac.new(
        _signing_key(secret), body.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{body}.{signature}"


def verify_session_token(
    secret: str,
    value: str | None,
    *,
    now: float | None = None,
) -> TrustedSession | None:
    """校验签名会话值；任何异常一律返回 ``None``（不抛可区分的错误）。"""
    if not value or not isinstance(value, str) or not isinstance(secret, str) or not secret:
        return None
    if len(secret.encode("utf-8")) < 32:
        return None
    try:
        body, signature = value.rsplit(".", 1)
    except ValueError:
        return None
    try:
        expected = hmac.new(
            _signing_key(secret), body.encode("ascii"), hashlib.sha256
        ).hexdigest()
    except UnicodeEncodeError:
        return None
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(_b64decode(body))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    sub = payload.get("sub")
    prin = payload.get("prin")
    bid = payload.get("bid")
    issued = payload.get("iat")
    expires = payload.get("exp")
    if not (_valid_int(sub) and sub > 0):
        return None
    if not isinstance(prin, str) or not _PRINCIPAL_ID_PATTERN.fullmatch(prin):
        return None
    if not (_valid_int(bid) and bid > 0):
        return None
    if not (_valid_int(issued) and _valid_int(expires)):
        return None
    current = int(time.time() if now is None else now)
    if current >= expires or issued > current + 60:
        # 过期即拒绝；签发时间明显在未来（时钟异常 / 篡改）同样拒绝。
        return None
    return TrustedSession(
        employee_id=int(sub),
        principal_id=prin,
        binding_id=int(bid),
        issued_at=int(issued),
        expires_at=int(expires),
    )


def session_cookie_kwargs(ttl_seconds: int) -> dict[str, object]:
    """受信会话 cookie 的安全属性：HttpOnly + SameSite=Strict + Secure。"""
    return {
        "key": TRUSTED_SESSION_COOKIE_NAME,
        "path": TRUSTED_SESSION_COOKIE_PATH,
        "httponly": True,
        "secure": True,
        "samesite": "strict",
        "max_age": int(ttl_seconds),
    }
