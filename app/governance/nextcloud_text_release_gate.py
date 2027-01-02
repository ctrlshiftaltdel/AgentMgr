"""Default-closed 6-variable sandbox gate for Nextcloud read delivery (#245).

Core module: never imports ``app.integrations.*``, ``app.api.*`` or
``app.tasks.*``.  Leaves ``app.governance.nextcloud_link_gate`` untouched.
All environment values are checked fail-closed with zero placeholder leakage;
error codes never echo raw configuration values.
"""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.identity.models import EmployeeChannelBinding, HubToken

__all__ = [
    "DEFAULT_DIRECT_READ_MAX_DAYS",
    "DELIVERY_UPSTREAM_TOOLS",
    "ENV_DIRECT_READ_ENABLED",
    "ENV_DIRECT_READ_MAX_DAYS",
    "ENV_TEXT_RELEASE_COMPANY_ID",
    "ENV_TEXT_RELEASE_EMPLOYEE_ID",
    "ENV_TEXT_RELEASE_ENABLED",
    "ENV_TEXT_RELEASE_SANDBOX_URL",
    "ENV_TEXT_RELEASE_TEST_UID",
    "ENV_TEXT_RELEASE_TOKEN_ID",
    "MAX_DIRECT_READ_MAX_DAYS",
    "REQUIRED_READONLY_SCOPES",
    "TextReleaseGate",
    "direct_read_enabled_from_env",
    "direct_read_max_days_from_env",
    "is_dedicated_readonly_token",
    "is_sole_verified_nextcloud_binding",
    "normalize_https_origin",
    "text_release_gate_from_env",
    "url_matches_sandbox_origin",
    "validate_direct_read_env",
    "validate_text_release_env",
]

ENV_TEXT_RELEASE_ENABLED = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED"
ENV_TEXT_RELEASE_SANDBOX_URL = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL"
ENV_TEXT_RELEASE_COMPANY_ID = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_COMPANY_ID"
ENV_TEXT_RELEASE_EMPLOYEE_ID = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_EMPLOYEE_ID"
ENV_TEXT_RELEASE_TEST_UID = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TEST_UID"
ENV_TEXT_RELEASE_TOKEN_ID = "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TOKEN_ID"
ENV_DIRECT_READ_ENABLED = "AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED"
ENV_DIRECT_READ_MAX_DAYS = "AJAIMGR_NEXTCLOUD_DIRECT_READ_MAX_DAYS"
DEFAULT_DIRECT_READ_MAX_DAYS = 90
MAX_DIRECT_READ_MAX_DAYS = 90

_ALL_ENV_VARS = (
    ENV_TEXT_RELEASE_ENABLED,
    ENV_TEXT_RELEASE_SANDBOX_URL,
    ENV_TEXT_RELEASE_COMPANY_ID,
    ENV_TEXT_RELEASE_EMPLOYEE_ID,
    ENV_TEXT_RELEASE_TEST_UID,
    ENV_TEXT_RELEASE_TOKEN_ID,
)

DELIVERY_UPSTREAM_TOOLS: frozenset[str] = frozenset(
    {"files_list", "files_search", "files_read"}
)
REQUIRED_READONLY_SCOPES: tuple[str, ...] = ("hub.read",)
_REQUIRED_SCOPES_LIST = ["hub.read"]
_REQUIRED_SCOPES_SET = frozenset({"hub.read"})
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})


@dataclass(frozen=True)
class TextReleaseGate:
    """Validated non-secret sandbox configuration for authorized read delivery."""

    sandbox_url: str = field(repr=False)
    company_id: int
    employee_id: int
    test_uid: str = field(repr=False)
    token_id: int


def _has_placeholder(value: str) -> bool:
    return "<" in value or ">" in value


def _has_forbidden_unicode(value: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_positive_int(raw: str) -> int | None:
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    parsed = int(raw)
    return parsed if parsed > 0 else None


def _parse_sandbox_origin(raw: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or parts.path not in ("", "/")
    ):
        return None
    return (parts.scheme.lower(), parts.hostname.lower(), 443 if port is None else port)


def normalize_https_origin(url: str) -> str | None:
    """Return canonical ``https://host[:port]`` (omitting default ``:443``)."""
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if not raw or _has_placeholder(raw) or _has_forbidden_unicode(raw):
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
    ):
        return None
    host = parts.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port is None or port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def validate_direct_read_env(
    environ: Mapping[str, str] | None = None,
) -> tuple[bool, int | None, str | None]:
    """Validate Track 3 direct-read enable flag and max lifetime (1..90 days).

    Returns ``(enabled, max_days, error_code)`` without echoing raw values.
    """
    env = os.environ if environ is None else environ
    raw_enabled = env.get(ENV_DIRECT_READ_ENABLED, "")
    if _has_placeholder(raw_enabled):
        return False, None, "direct_read_env_invalid"
    enabled = raw_enabled.strip().lower()
    if enabled in ("", "false"):
        return False, None, None
    if enabled != "true":
        return False, None, "direct_read_env_invalid"

    raw_max_days = env.get(ENV_DIRECT_READ_MAX_DAYS)
    if raw_max_days is None or raw_max_days.strip() == "":
        max_days = DEFAULT_DIRECT_READ_MAX_DAYS
    else:
        stripped = raw_max_days.strip()
        if _has_placeholder(stripped):
            return False, None, "direct_read_max_days_invalid"
        parsed = _parse_positive_int(stripped)
        if parsed is None or parsed > MAX_DIRECT_READ_MAX_DAYS:
            return False, None, "direct_read_max_days_invalid"
        max_days = parsed

    gate, gate_err = validate_text_release_env(env)
    if gate_err is not None or gate is None:
        return False, None, gate_err or "text_release_env_invalid"
    return True, max_days, None


def direct_read_enabled_from_env(
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Return True only when direct-read and the 6-variable gate are all valid."""
    enabled, _max_days, err = validate_direct_read_env(environ)
    return enabled and err is None


def direct_read_max_days_from_env(
    environ: Mapping[str, str] | None = None,
) -> int | None:
    """Return validated max connection lifetime in days (1..90), or None."""
    enabled, max_days, err = validate_direct_read_env(environ)
    return max_days if enabled and err is None else None


def url_matches_sandbox_origin(url: str, sandbox_url: str) -> bool:
    """True only when ``url`` shares the exact HTTPS origin of ``sandbox_url``."""
    if not isinstance(url, str) or not isinstance(sandbox_url, str):
        return False
    expected = _parse_sandbox_origin(sandbox_url.strip())
    if expected is None:
        return False
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return False
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
    ):
        return False
    actual = (
        parts.scheme.lower(),
        parts.hostname.lower(),
        443 if port is None else port,
    )
    return actual == expected


def validate_text_release_env(
    environ: Mapping[str, str] | None = None,
) -> tuple[TextReleaseGate | None, str | None]:
    """Validate all 6 env vars fail-closed without echoing values.

    Returns:
        ``(None, None)`` when cleanly disabled (unset, empty or ``false``),
        ``(None, reason_code)`` on any missing or invalid setting, or
        ``(TextReleaseGate, None)`` when all 6 settings are valid and enabled.
    """
    env = os.environ if environ is None else environ
    raw_enabled = env.get(ENV_TEXT_RELEASE_ENABLED, "")
    if _has_placeholder(raw_enabled):
        return None, "text_release_env_invalid"
    enabled = raw_enabled.strip().lower()
    if enabled in ("", "false"):
        return None, None
    if enabled != "true":
        return None, "text_release_env_invalid"

    for key in _ALL_ENV_VARS:
        raw_val = env.get(key)
        if raw_val is None or _has_placeholder(raw_val):
            return None, "text_release_env_invalid"

    raw_sandbox = env[ENV_TEXT_RELEASE_SANDBOX_URL].strip()
    if _parse_sandbox_origin(raw_sandbox) is None:
        return None, "text_release_sandbox_url_invalid"
    sandbox_url = raw_sandbox.rstrip("/")

    company_id = _parse_positive_int(env[ENV_TEXT_RELEASE_COMPANY_ID].strip())
    if company_id is None:
        return None, "text_release_company_id_invalid"

    employee_id = _parse_positive_int(env[ENV_TEXT_RELEASE_EMPLOYEE_ID].strip())
    if employee_id is None:
        return None, "text_release_employee_id_invalid"

    token_id = _parse_positive_int(env[ENV_TEXT_RELEASE_TOKEN_ID].strip())
    if token_id is None:
        return None, "text_release_token_id_invalid"

    test_uid = env[ENV_TEXT_RELEASE_TEST_UID].strip()
    if not test_uid or _has_placeholder(test_uid) or _has_forbidden_unicode(test_uid):
        return None, "text_release_test_uid_invalid"

    return (
        TextReleaseGate(
            sandbox_url=sandbox_url,
            company_id=company_id,
            employee_id=employee_id,
            test_uid=test_uid,
            token_id=token_id,
        ),
        None,
    )


def text_release_gate_from_env(
    environ: Mapping[str, str] | None = None,
) -> TextReleaseGate | None:
    """Return the validated gate when cleanly enabled, otherwise ``None``."""
    gate, error = validate_text_release_env(environ)
    return gate if error is None else None


def is_sole_verified_nextcloud_binding(
    session: Session,
    *,
    employee_id: int | None,
    test_uid: str,
) -> EmployeeChannelBinding | None:
    """Return the employee's sole active verified Nextcloud binding if it matches.

    Refuses zero bindings, multiple active bindings, unverified bindings or a
    mismatched external account identifier.
    """
    if (
        employee_id is None
        or isinstance(employee_id, bool)
        or not isinstance(test_uid, str)
        or not test_uid
    ):
        return None
    rows = session.scalars(
        select(EmployeeChannelBinding)
        .where(
            EmployeeChannelBinding.employee_id == employee_id,
            EmployeeChannelBinding.channel_type == "nextcloud",
            EmployeeChannelBinding.status == "active",
        )
        .execution_options(populate_existing=True)
    ).all()
    if len(rows) != 1:
        return None
    binding = rows[0]
    if binding.verified_at is None or binding.external_user_id != test_uid:
        return None
    return binding


def is_dedicated_readonly_token(
    session: Session,
    *,
    gate: TextReleaseGate,
    token_id: int | None,
    source_channel_binding_id: int | None,
    now: datetime | None = None,
    locked_row: HubToken | None = None,
) -> bool:
    """Verify the request uses the exact dedicated read-only Hub token.

    Enforces exact ``token_id``, no channel-binding origin, active company and
    employee, unrevoked/unexpired token, ``audience == 'hub'``, and exact scope
    array ``["hub.read"]`` (rejects duplicates such as ``["hub.read", "hub.read"]``
    and any additional scope).
    """
    if source_channel_binding_id is not None:
        return False
    if isinstance(token_id, bool) or not isinstance(token_id, int):
        return False
    if token_id != gate.token_id:
        return False

    current = _aware(now) if now is not None else datetime.now(UTC)
    if locked_row is not None:
        if locked_row.token_id != gate.token_id:
            return False
        row = locked_row
    else:
        row = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == gate.token_id)
            .execution_options(populate_existing=True)
        )
    if row is None:
        return False
    if (
        row.company_id != gate.company_id
        or row.employee_id != gate.employee_id
        or row.audience != "hub"
        or row.revoked_at is not None
        or _aware(row.expires_at) <= current
    ):
        return False
    if not isinstance(row.scopes, list):
        return False
    if list(row.scopes) != _REQUIRED_SCOPES_LIST:
        return False
    if frozenset(row.scopes) != _REQUIRED_SCOPES_SET:
        return False

    company = session.scalar(
        select(Company)
        .where(Company.id == gate.company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        return False
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == gate.employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != gate.company_id
    ):
        return False
    return True
