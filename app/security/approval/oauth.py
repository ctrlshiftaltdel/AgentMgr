"""Nextcloud OAuth 授权码 + PKCE（仅 ``S256``）客户端（方案 B，ADR-011 §3.7）。

上游事实（出处：W3-38 §3.11、补测.2；只引用事实）
------------------------------------------------

* 授权服务器：``<nextcloud-url>/apps/mcp``；授权端点 ``/apps/mcp/oauth/authorize``，
  令牌端点 ``/apps/mcp/oauth/token``；
* 纯公共客户端（``token_endpoint_auth_methods=["none"]``）——**没有客户端秘密**；
* PKCE 仅支持 ``S256``；授权请求带 ``scope=mcp``；回调参数含 ``code``/``state``/``iss``；
* 令牌响应含 ``access_token``（不透明串、``expires_in=3600``），即使**没有**请求
  ``offline_access`` 也会签发 ``refresh_token``——本模块立即丢弃刷新令牌：只从
  响应中取出 ``access_token``，其余字段不读取、不保存、不打印。

安全约束
--------

* 令牌请求与授权请求都**不会**出现 ``offline_access``（授权 ``scope=mcp``，令牌
  请求不带 ``scope``）；本模块不发起任何 MCP 工具调用。
* HTTP 客户端使用 ``httpx2.AsyncClient(trust_env=False, follow_redirects=False)``：
  忽略环境代理变量、不跟随重定向、TLS 校验保持默认开启；令牌端点地址由配置
  （环境变量）给出，不接受请求参数。
* 令牌响应体量上限 64 KiB；非 200、非 JSON、缺 ``access_token``、非 ``Bearer``
  一律映射为稳定的 :class:`TokenExchangeError`（只含内部代号，不含响应体、
  授权码、verifier 或令牌值）。
* 不重试（一次失败即拒绝，由用户重新发起授权流程）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx2

from app.security.approval.config import TrustedPageSettings

__all__ = [
    "AUTHORIZATION_SCOPE",
    "CODE_CHALLENGE_METHOD",
    "MAX_ACCESS_TOKEN_LENGTH",
    "MAX_TOKEN_RESPONSE_BYTES",
    "OAuthTokenClient",
    "TokenExchangeError",
    "build_authorization_url",
    "code_challenge_s256",
    "generate_code_verifier",
]

#: 授权请求 scope：固定 ``mcp``（请求 ``offline_access`` 会扩大上游授权，不被允许）。
AUTHORIZATION_SCOPE = "mcp"

#: PKCE 挑战方法：上游仅支持 ``S256``。
CODE_CHALLENGE_METHOD = "S256"

#: 令牌端点响应体量上限（字节）。
MAX_TOKEN_RESPONSE_BYTES = 64 * 1024

#: 访问令牌最大长度（防御异常上游响应；实测为 52 字符不透明串）。
MAX_ACCESS_TOKEN_LENGTH = 8192


class TokenExchangeError(Exception):
    """授权码换取访问令牌失败（稳定内部代号，不含凭据或上游响应）。"""

    def __init__(self, code: str = "token_exchange_failed") -> None:
        self.code = code
        super().__init__(code)


def generate_code_verifier() -> str:
    """生成 PKCE code verifier（43–128 字符、高熵 URL-safe 串）。"""
    verifier = secrets.token_urlsafe(64)
    if not (43 <= len(verifier) <= 128):
        raise RuntimeError("pkce verifier length out of range")
    return verifier


def code_challenge_s256(verifier: str) -> str:
    """``BASE64URL(SHA256(ASCII(verifier)))``，无填充（上游只接受 ``S256``）。"""
    if not isinstance(verifier, str) or not (43 <= len(verifier) <= 128):
        raise ValueError("invalid code verifier")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_authorization_url(
    settings: TrustedPageSettings,
    *,
    state: str,
    code_challenge: str,
) -> str:
    """构造上游授权请求 URL（``response_type=code`` + PKCE S256 + ``scope=mcp``）。"""
    if not state or not code_challenge:
        raise ValueError("state and code_challenge are required")
    parts = urlsplit(settings.authorize_url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    params = dict(existing)
    params.update(
        {
            "response_type": "code",
            "client_id": settings.client_id,
            "redirect_uri": settings.redirect_uri,
            "scope": AUTHORIZATION_SCOPE,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": CODE_CHALLENGE_METHOD,
        }
    )
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment)
    )


@dataclass(frozen=True)
class _TokenResponse:
    """内部最小结果：只带访问令牌（刷新令牌从不进入任何对象）。"""

    access_token: str


class OAuthTokenClient:
    """向配置的令牌端点发起一次授权码兑换（公共客户端，无客户端秘密）。"""

    def __init__(
        self,
        settings: TrustedPageSettings,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    async def exchange_code(self, *, code: str, code_verifier: str) -> str:
        """用授权码 + PKCE verifier 换访问令牌，返回 ``access_token``。

        不做任何持久化，也不返回 / 记录响应中的其它字段（含刷新令牌）。
        失败一律抛 :class:`TokenExchangeError`（稳定代号，不携带响应体）。
        """
        if (
            not isinstance(code, str)
            or not code
            or len(code) > 4096
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in code)
        ):
            raise TokenExchangeError("authorization_code_invalid")
        if not isinstance(code_verifier, str) or not (43 <= len(code_verifier) <= 128):
            raise TokenExchangeError("code_verifier_invalid")
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self._settings.redirect_uri,
            "client_id": self._settings.client_id,
            "code_verifier": code_verifier,
        }
        client_kwargs: dict[str, Any] = {
            "trust_env": False,
            "follow_redirects": False,
            "timeout": self._settings.token_timeout_seconds,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        try:
            async with httpx2.AsyncClient(**client_kwargs) as client:
                response = await client.post(
                    self._settings.token_url,
                    data=form,
                    headers={"Accept": "application/json"},
                )
        except httpx2.HTTPError:
            # 传输 / 超时 / 重定向（未跟随）等：不重试，不带出任何请求细节。
            raise TokenExchangeError("token_endpoint_unreachable") from None
        except Exception:  # noqa: BLE001 - 绝不把底层异常文本带出边界
            raise TokenExchangeError("token_endpoint_unreachable") from None
        if response.status_code != 200:
            raise TokenExchangeError("token_exchange_rejected")
        raw = response.content
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_TOKEN_RESPONSE_BYTES:
            raise TokenExchangeError("token_response_too_large")
        try:
            payload = json.loads(bytes(raw))
        except (ValueError, UnicodeDecodeError):
            raise TokenExchangeError("token_response_invalid") from None
        if not isinstance(payload, dict):
            raise TokenExchangeError("token_response_invalid")
        access_token = payload.get("access_token")
        token_type = payload.get("token_type")
        if (
            not isinstance(access_token, str)
            or not access_token.strip()
            or len(access_token) > MAX_ACCESS_TOKEN_LENGTH
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in access_token)
        ):
            raise TokenExchangeError("token_response_invalid")
        if not isinstance(token_type, str) or token_type.strip().lower() != "bearer":
            raise TokenExchangeError("token_response_invalid")
        # 只保留访问令牌；refresh_token 等其余字段在此丢弃（不存储、不使用、不记录）。
        return _TokenResponse(access_token=access_token).access_token
