"""Configuration for the independent Hub human decision surface (Issue #174 / Scheme A).

Environment variables are strictly scoped to ``AJAIMGR_HUB_DECISION_*`` and
never fall back to ``AJAIMGR_GOVERNANCE_*``, ``AJAIMGR_ADMIN_*``,
``AJAIMGR_NEXTCLOUD_*``, or ``AJAIMGR_INTERNAL_TOKEN``.

Owner-approved session bounds (Issue #174):
* Idle TTL: default 900 s (15 minutes), max 900 s;
* Absolute TTL: default 1800 s (30 minutes), max 1800 s;
* High-risk confirmation / approval re-auth window: default 300 s (5 minutes),
  max 300 s.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

__all__ = [
    "DEFAULT_ABSOLUTE_TTL_SECONDS",
    "DEFAULT_CHANNEL_TYPE",
    "DEFAULT_IDLE_TTL_SECONDS",
    "DEFAULT_OIDC_SCOPE",
    "DEFAULT_REAUTH_WINDOW_SECONDS",
    "DEFAULT_STATE_TTL_SECONDS",
    "DEFAULT_TOKEN_TIMEOUT_SECONDS",
    "ENV_ABSOLUTE_TTL_SECONDS",
    "ENV_CHANNEL_TYPE",
    "ENV_COOKIE_SECURE",
    "ENV_IDLE_TTL_SECONDS",
    "ENV_OIDC_AUTHORIZE_URL",
    "ENV_OIDC_CLIENT_ID",
    "ENV_OIDC_CLIENT_SECRET",
    "ENV_OIDC_ISSUER",
    "ENV_OIDC_REDIRECT_URI",
    "ENV_OIDC_SCOPE",
    "ENV_OIDC_TOKEN_URL",
    "ENV_OIDC_USERINFO_URL",
    "ENV_REAUTH_WINDOW_SECONDS",
    "ENV_SESSION_SECRET",
    "ENV_STATE_TTL_SECONDS",
    "ENV_TOKEN_TIMEOUT_SECONDS",
    "HUB_DECISION_CALLBACK_PATH",
    "HubDecisionConfigError",
    "HubDecisionSettings",
    "hub_decision_channel_type",
    "hub_decision_settings_from_env",
]

ENV_OIDC_ISSUER = "AJAIMGR_HUB_DECISION_OIDC_ISSUER"
ENV_OIDC_AUTHORIZE_URL = "AJAIMGR_HUB_DECISION_OIDC_AUTHORIZE_URL"
ENV_OIDC_TOKEN_URL = "AJAIMGR_HUB_DECISION_OIDC_TOKEN_URL"
ENV_OIDC_USERINFO_URL = "AJAIMGR_HUB_DECISION_OIDC_USERINFO_URL"
ENV_OIDC_CLIENT_ID = "AJAIMGR_HUB_DECISION_OIDC_CLIENT_ID"
ENV_OIDC_CLIENT_SECRET = "AJAIMGR_HUB_DECISION_OIDC_CLIENT_SECRET"
ENV_OIDC_REDIRECT_URI = "AJAIMGR_HUB_DECISION_OIDC_REDIRECT_URI"
ENV_OIDC_SCOPE = "AJAIMGR_HUB_DECISION_OIDC_SCOPE"
ENV_SESSION_SECRET = "AJAIMGR_HUB_DECISION_SESSION_SECRET"
ENV_IDLE_TTL_SECONDS = "AJAIMGR_HUB_DECISION_IDLE_TTL_SECONDS"
ENV_ABSOLUTE_TTL_SECONDS = "AJAIMGR_HUB_DECISION_ABSOLUTE_TTL_SECONDS"
ENV_REAUTH_WINDOW_SECONDS = "AJAIMGR_HUB_DECISION_REAUTH_WINDOW_SECONDS"
ENV_STATE_TTL_SECONDS = "AJAIMGR_HUB_DECISION_STATE_TTL_SECONDS"
ENV_TOKEN_TIMEOUT_SECONDS = "AJAIMGR_HUB_DECISION_TOKEN_TIMEOUT_SECONDS"
ENV_CHANNEL_TYPE = "AJAIMGR_HUB_DECISION_CHANNEL_TYPE"
ENV_COOKIE_SECURE = "AJAIMGR_HUB_DECISION_COOKIE_SECURE"

HUB_DECISION_CALLBACK_PATH = "/decisions/auth/callback"
DEFAULT_CHANNEL_TYPE = "oidc"
DEFAULT_OIDC_SCOPE = "openid profile email"

DEFAULT_IDLE_TTL_SECONDS = 900
MAX_IDLE_TTL_SECONDS = 900
MIN_IDLE_TTL_SECONDS = 60

DEFAULT_ABSOLUTE_TTL_SECONDS = 1800
MAX_ABSOLUTE_TTL_SECONDS = 1800
MIN_ABSOLUTE_TTL_SECONDS = 60

DEFAULT_REAUTH_WINDOW_SECONDS = 300
MAX_REAUTH_WINDOW_SECONDS = 300
MIN_REAUTH_WINDOW_SECONDS = 30

DEFAULT_STATE_TTL_SECONDS = 300
MIN_STATE_TTL_SECONDS = 60
MAX_STATE_TTL_SECONDS = 600

DEFAULT_TOKEN_TIMEOUT_SECONDS = 10.0
MIN_TOKEN_TIMEOUT_SECONDS = 1.0
MAX_TOKEN_TIMEOUT_SECONDS = 30.0

MIN_SECRET_BYTES = 32
_CHANNEL_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_FORBIDDEN_CHANNEL_TYPES = frozenset({"nextcloud", "hub_token", "b1", "b2"})


class HubDecisionConfigError(ValueError):
    """Configuration for the independent Hub decision surface is missing or invalid."""


@dataclass(frozen=True)
class HubDecisionSettings:
    """Validated, immutable settings for ``/decisions/`` human authentication."""

    oidc_issuer: str
    oidc_authorize_url: str
    oidc_token_url: str
    oidc_userinfo_url: str | None
    oidc_client_id: str
    oidc_client_secret: str | None = field(repr=False)
    oidc_redirect_uri: str = ""
    oidc_scope: str = DEFAULT_OIDC_SCOPE
    session_secret: bytes = field(default=b"", repr=False)
    idle_ttl_seconds: int = DEFAULT_IDLE_TTL_SECONDS
    absolute_ttl_seconds: int = DEFAULT_ABSOLUTE_TTL_SECONDS
    reauth_window_seconds: int = DEFAULT_REAUTH_WINDOW_SECONDS
    state_ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS
    token_timeout_seconds: float = DEFAULT_TOKEN_TIMEOUT_SECONDS
    channel_type: str = DEFAULT_CHANNEL_TYPE
    cookie_secure: bool = True


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_https_url(value: str | None, *, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HubDecisionConfigError(f"missing {name}")
    cleaned = value.strip()
    if _has_control_chars(cleaned):
        raise HubDecisionConfigError(f"{name} must not contain control characters")
    parts = urlsplit(cleaned)
    if parts.scheme.lower() != "https" or not parts.netloc or not parts.hostname:
        raise HubDecisionConfigError(f"{name} must be an https URL")
    if parts.username is not None or parts.password is not None:
        raise HubDecisionConfigError(f"{name} must not contain embedded credentials")
    if parts.query:
        raise HubDecisionConfigError(f"{name} must not contain a query string")
    if parts.fragment:
        raise HubDecisionConfigError(f"{name} must not contain a fragment")
    return cleaned


def _parse_int_env(
    source: Mapping[str, str],
    name: str,
    *,
    default: int,
    low: int,
    high: int,
) -> int:
    raw = source.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise HubDecisionConfigError(f"{name} must be an integer") from exc
    if not (low <= value <= high):
        raise HubDecisionConfigError(f"{name} out of allowed range")
    return value


def _parse_float_env(
    source: Mapping[str, str],
    name: str,
    *,
    default: float,
    low: float,
    high: float,
) -> float:
    raw = source.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise HubDecisionConfigError(f"{name} must be a number") from exc
    if not (low <= value <= high):
        raise HubDecisionConfigError(f"{name} out of allowed range")
    return value


def _validate_channel_type(raw: str | None) -> str:
    value = DEFAULT_CHANNEL_TYPE if raw is None or not raw.strip() else raw.strip().lower()
    if not _CHANNEL_TYPE_RE.fullmatch(value) or value in _FORBIDDEN_CHANNEL_TYPES:
        raise HubDecisionConfigError(f"{ENV_CHANNEL_TYPE} is invalid or forbidden")
    return value


def hub_decision_channel_type(
    environ: Mapping[str, str] | None = None,
) -> str:
    """Return the configured Hub human IdP channel type (default ``'oidc'``)."""
    source = os.environ if environ is None else environ
    return _validate_channel_type(source.get(ENV_CHANNEL_TYPE))


def hub_decision_settings_from_env(
    environ: Mapping[str, str] | None = None,
) -> HubDecisionSettings:
    """Load and validate Hub decision settings from the environment (fail closed)."""
    source = os.environ if environ is None else environ

    issuer = _validate_https_url(source.get(ENV_OIDC_ISSUER), name=ENV_OIDC_ISSUER)
    authorize_url = _validate_https_url(
        source.get(ENV_OIDC_AUTHORIZE_URL), name=ENV_OIDC_AUTHORIZE_URL
    )
    token_url = _validate_https_url(
        source.get(ENV_OIDC_TOKEN_URL), name=ENV_OIDC_TOKEN_URL
    )
    raw_userinfo = source.get(ENV_OIDC_USERINFO_URL)
    userinfo_url = (
        _validate_https_url(raw_userinfo, name=ENV_OIDC_USERINFO_URL)
        if raw_userinfo is not None and raw_userinfo.strip()
        else None
    )

    client_id = (source.get(ENV_OIDC_CLIENT_ID) or "").strip()
    if not client_id or len(client_id) > 256 or _has_control_chars(client_id):
        raise HubDecisionConfigError(f"missing or invalid {ENV_OIDC_CLIENT_ID}")

    raw_client_secret = source.get(ENV_OIDC_CLIENT_SECRET)
    client_secret = (
        raw_client_secret.strip()
        if raw_client_secret is not None and raw_client_secret.strip()
        else None
    )
    if client_secret is not None and _has_control_chars(client_secret):
        raise HubDecisionConfigError(f"invalid {ENV_OIDC_CLIENT_SECRET}")

    redirect_uri = _validate_https_url(
        source.get(ENV_OIDC_REDIRECT_URI), name=ENV_OIDC_REDIRECT_URI
    )
    if urlsplit(redirect_uri).path != HUB_DECISION_CALLBACK_PATH:
        raise HubDecisionConfigError(
            f"{ENV_OIDC_REDIRECT_URI} path must be {HUB_DECISION_CALLBACK_PATH}"
        )

    raw_scope = (source.get(ENV_OIDC_SCOPE) or DEFAULT_OIDC_SCOPE).strip()
    scope_tokens = [tok for tok in raw_scope.split() if tok]
    if "openid" not in scope_tokens or "offline_access" in scope_tokens:
        raise HubDecisionConfigError(
            f"{ENV_OIDC_SCOPE} must include 'openid' and must not include 'offline_access'"
        )
    scope = " ".join(dict.fromkeys(scope_tokens))

    raw_secret = (source.get(ENV_SESSION_SECRET) or "").strip()
    secret_bytes = raw_secret.encode("utf-8")
    if len(secret_bytes) < MIN_SECRET_BYTES:
        raise HubDecisionConfigError(
            f"{ENV_SESSION_SECRET} must be at least {MIN_SECRET_BYTES} bytes"
        )

    idle_ttl = _parse_int_env(
        source,
        ENV_IDLE_TTL_SECONDS,
        default=DEFAULT_IDLE_TTL_SECONDS,
        low=MIN_IDLE_TTL_SECONDS,
        high=MAX_IDLE_TTL_SECONDS,
    )
    absolute_ttl = _parse_int_env(
        source,
        ENV_ABSOLUTE_TTL_SECONDS,
        default=DEFAULT_ABSOLUTE_TTL_SECONDS,
        low=MIN_ABSOLUTE_TTL_SECONDS,
        high=MAX_ABSOLUTE_TTL_SECONDS,
    )
    reauth_window = _parse_int_env(
        source,
        ENV_REAUTH_WINDOW_SECONDS,
        default=DEFAULT_REAUTH_WINDOW_SECONDS,
        low=MIN_REAUTH_WINDOW_SECONDS,
        high=MAX_REAUTH_WINDOW_SECONDS,
    )
    if idle_ttl > absolute_ttl:
        raise HubDecisionConfigError("idle TTL must not exceed absolute TTL")
    if reauth_window > idle_ttl:
        raise HubDecisionConfigError("re-auth window must not exceed idle TTL")

    state_ttl = _parse_int_env(
        source,
        ENV_STATE_TTL_SECONDS,
        default=DEFAULT_STATE_TTL_SECONDS,
        low=MIN_STATE_TTL_SECONDS,
        high=MAX_STATE_TTL_SECONDS,
    )
    token_timeout = _parse_float_env(
        source,
        ENV_TOKEN_TIMEOUT_SECONDS,
        default=DEFAULT_TOKEN_TIMEOUT_SECONDS,
        low=MIN_TOKEN_TIMEOUT_SECONDS,
        high=MAX_TOKEN_TIMEOUT_SECONDS,
    )
    channel_type = _validate_channel_type(source.get(ENV_CHANNEL_TYPE))

    raw_secure = (source.get(ENV_COOKIE_SECURE) or "true").strip().lower()
    if raw_secure not in {"true", "1", "yes"}:
        raise HubDecisionConfigError(f"{ENV_COOKIE_SECURE} must remain enabled")

    return HubDecisionSettings(
        oidc_issuer=issuer,
        oidc_authorize_url=authorize_url,
        oidc_token_url=token_url,
        oidc_userinfo_url=userinfo_url,
        oidc_client_id=client_id,
        oidc_client_secret=client_secret,
        oidc_redirect_uri=redirect_uri,
        oidc_scope=scope,
        session_secret=secret_bytes,
        idle_ttl_seconds=idle_ttl,
        absolute_ttl_seconds=absolute_ttl,
        reauth_window_seconds=reauth_window,
        state_ttl_seconds=state_ttl,
        token_timeout_seconds=token_timeout,
        channel_type=channel_type,
        cookie_secure=True,
    )
