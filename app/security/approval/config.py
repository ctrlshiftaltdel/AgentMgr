"""受信治理决策页面的部署配置（全部经 ``AJAIMGR_*`` 环境变量注入）。

变量清单（缺失或非法即 fail closed：页面返回稳定 503，不降级到其它认证方式）
-----------------------------------------------------------------------------

=====================================================  ======  ==========================================
环境变量                                               必填    说明
=====================================================  ======  ==========================================
``AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL``           是      上游 OAuth 授权端点（https），例如
                                                               ``https://<nextcloud-url>/apps/mcp/oauth/authorize``
``AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL``               是      上游 OAuth 令牌端点（https），例如
                                                               ``https://<nextcloud-url>/apps/mcp/oauth/token``
``AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID``               是      上游注册的公共客户端 ID（无客户端秘密）
``AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI``            是      回调地址（https），指向
                                                               ``<agentmgr-host>/admin/governance/oauth/callback``
``AJAIMGR_TRUSTED_PAGE_SESSION_SECRET``                是      受信页面会话 cookie 的专用签名密钥（≥32 字节）；
                                                               **不得**复用内部令牌或其它用途密钥
``AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS``           否      会话 TTL（秒），默认 600，允许 30–1800
``AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS``             否      OAuth ``state``/PKCE 一次性条目 TTL（秒），
                                                               默认 300，允许 30–900
``AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS``         否      令牌端点请求超时（秒），默认 10，允许 1–60
=====================================================  ======  ==========================================

部署所需的上游 Nextcloud 侧配置（注册 OAuth 公共客户端、重定向 URI）与主机
反向代理要求由运行手册统一提供（Issue #116）；本模块只读取上述变量。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

__all__ = [
    "DEFAULT_SESSION_TTL_SECONDS",
    "DEFAULT_STATE_TTL_SECONDS",
    "DEFAULT_TOKEN_TIMEOUT_SECONDS",
    "ENV_AUTHORIZE_URL",
    "ENV_CLIENT_ID",
    "ENV_REDIRECT_URI",
    "ENV_SESSION_SECRET",
    "ENV_SESSION_TTL",
    "ENV_STATE_TTL",
    "ENV_TOKEN_TIMEOUT",
    "ENV_TOKEN_URL",
    "MAX_SESSION_TTL_SECONDS",
    "MAX_STATE_TTL_SECONDS",
    "MIN_SESSION_TTL_SECONDS",
    "MIN_STATE_TTL_SECONDS",
    "SESSION_SECRET_MIN_BYTES",
    "TrustedPageConfigError",
    "TrustedPageSettings",
    "trusted_page_settings_from_env",
]

ENV_AUTHORIZE_URL = "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL"
ENV_TOKEN_URL = "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL"
ENV_CLIENT_ID = "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID"
ENV_REDIRECT_URI = "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI"
ENV_SESSION_SECRET = "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET"
ENV_SESSION_TTL = "AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS"
ENV_STATE_TTL = "AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS"
ENV_TOKEN_TIMEOUT = "AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS"

DEFAULT_SESSION_TTL_SECONDS = 600
MIN_SESSION_TTL_SECONDS = 30
MAX_SESSION_TTL_SECONDS = 1800
DEFAULT_STATE_TTL_SECONDS = 300
MIN_STATE_TTL_SECONDS = 30
MAX_STATE_TTL_SECONDS = 900
DEFAULT_TOKEN_TIMEOUT_SECONDS = 10.0
MIN_TOKEN_TIMEOUT_SECONDS = 1.0
MAX_TOKEN_TIMEOUT_SECONDS = 60.0
#: 会话签名密钥的最小字节长度（32 字节 = 256 bit）。
SESSION_SECRET_MIN_BYTES = 32
#: 公共客户端 ID 的最大长度。
MAX_CLIENT_ID_LENGTH = 256


class TrustedPageConfigError(Exception):
    """配置缺失或不合法（fail closed）。

    ``code`` 是稳定的内部代号（如 ``missing_config`` / ``invalid_config``），
    不含环境变量值；调用方不得把 ``code`` 或变量名回显到公开页面。
    """

    def __init__(self, code: str = "invalid_config") -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class TrustedPageSettings:
    """已校验的受信页面配置。

    ``session_secret`` 使用 ``repr=False``，不会出现在 ``repr`` / 异常文本中。
    """

    authorize_url: str
    token_url: str
    client_id: str
    redirect_uri: str
    session_secret: str = field(repr=False)
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS
    state_ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS
    token_timeout_seconds: float = DEFAULT_TOKEN_TIMEOUT_SECONDS


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if value is None or not value.strip():
        raise TrustedPageConfigError("missing_config")
    return value.strip()


def _optional_int(name: str, default: int, *, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip(), 10)
    except ValueError:
        raise TrustedPageConfigError("invalid_config") from None
    if value < low or value > high:
        raise TrustedPageConfigError("invalid_config")
    return value


def _optional_float(name: str, default: float, *, low: float, high: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        raise TrustedPageConfigError("invalid_config") from None
    if value != value or value < low or value > high:  # NaN / 越界
        raise TrustedPageConfigError("invalid_config")
    return value


def _validate_https_url(value: str, *, allow_query: bool) -> str:
    """校验绝对 https URL（无凭据、无 fragment）。"""
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise TrustedPageConfigError("invalid_config")
    if parts.username is not None or parts.password is not None:
        raise TrustedPageConfigError("invalid_config")
    if parts.fragment:
        raise TrustedPageConfigError("invalid_config")
    if not allow_query and parts.query:
        raise TrustedPageConfigError("invalid_config")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        raise TrustedPageConfigError("invalid_config")
    return value


def _validate_client_id(value: str) -> str:
    if not value or len(value) > MAX_CLIENT_ID_LENGTH:
        raise TrustedPageConfigError("invalid_config")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise TrustedPageConfigError("invalid_config")
    return value


def trusted_page_settings_from_env() -> TrustedPageSettings:
    """从环境变量读取并校验受信页面配置；缺失或非法抛 :class:`TrustedPageConfigError`。"""
    authorize_url = _validate_https_url(
        _require_env(ENV_AUTHORIZE_URL), allow_query=False
    )
    token_url = _validate_https_url(_require_env(ENV_TOKEN_URL), allow_query=False)
    client_id = _validate_client_id(_require_env(ENV_CLIENT_ID))
    redirect_uri = _validate_https_url(
        _require_env(ENV_REDIRECT_URI), allow_query=False
    )
    secret = _require_env(ENV_SESSION_SECRET)
    if len(secret.encode("utf-8")) < SESSION_SECRET_MIN_BYTES:
        raise TrustedPageConfigError("invalid_config")
    session_ttl = _optional_int(
        ENV_SESSION_TTL,
        DEFAULT_SESSION_TTL_SECONDS,
        low=MIN_SESSION_TTL_SECONDS,
        high=MAX_SESSION_TTL_SECONDS,
    )
    state_ttl = _optional_int(
        ENV_STATE_TTL,
        DEFAULT_STATE_TTL_SECONDS,
        low=MIN_STATE_TTL_SECONDS,
        high=MAX_STATE_TTL_SECONDS,
    )
    token_timeout = _optional_float(
        ENV_TOKEN_TIMEOUT,
        DEFAULT_TOKEN_TIMEOUT_SECONDS,
        low=MIN_TOKEN_TIMEOUT_SECONDS,
        high=MAX_TOKEN_TIMEOUT_SECONDS,
    )
    return TrustedPageSettings(
        authorize_url=authorize_url,
        token_url=token_url,
        client_id=client_id,
        redirect_uri=redirect_uri,
        session_secret=secret,
        session_ttl_seconds=session_ttl,
        state_ttl_seconds=state_ttl,
        token_timeout_seconds=token_timeout,
    )
