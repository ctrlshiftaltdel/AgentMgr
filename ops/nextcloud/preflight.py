#!/usr/bin/env python3
"""Fail-closed startup preflight for the Nextcloud B2 gateway (Issue #116).

Intended to be run as ``ExecStartPre`` by the dedicated service account using
the service virtual environment.  It validates the same non-secret deployment
configuration loaders as the application, plus two deployment invariants the
runtime otherwise tolerates by defaulting (an explicit database DSN and an
explicit ``AJAIMGR_B2_ALLOWED_HOSTS`` list instead of the loopback fallback).

The recheck-cache salt ``AJAIMGR_NEXTCLOUD_RECHECK_SALT`` is deliberately NOT
required: when it is missing the cache is disabled and every request re-verifies
against the upstream instead (ADR-011 §3.10 item 2).  Startup still succeeds.

Output never includes environment values or secrets: only variable names and
stable codes.  Exit code 0 = configuration accepted; 1 = fail closed.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

__all__ = ["main"]


def _fail(variable: str, code: str) -> int:
    print(f"configuration_invalid: {variable} ({code})", file=sys.stderr)
    return 1


def _raw(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _has_placeholder(value: str | None) -> bool:
    """Treat an unreplaced ``<...>`` marker as invalid configuration.

    The example environment file and unit template use ``<placeholder>``
    markers.  Failing here catches a copied-but-unedited file before startup;
    deployment values should never need literal angle brackets.
    """
    return value is not None and ("<" in value or ">" in value)


def _allowed_hosts_error(raw: str) -> str | None:
    """Minimal shape check for ``AJAIMGR_B2_ALLOWED_HOSTS`` entries.

    Every entry is a ``host`` or ``host:port`` value exactly as forwarded in the
    HTTP ``Host`` header; ``host:*`` is the SDK's wildcard-port form.  Schemes,
    paths, whitespace and wildcards outside the trailing ``:*`` are rejected
    rather than silently never matching at runtime.
    """
    entries = [part.strip() for part in raw.split(",") if part.strip()]
    if not entries:
        return "empty"
    for entry in entries:
        if "://" in entry or "/" in entry or any(ch.isspace() for ch in entry):
            return "invalid_entry"
        if entry.endswith(":*"):
            base = entry[:-2]
            if not base or "*" in base:
                return "invalid_entry"
        elif "*" in entry:
            return "invalid_entry"
    return None


def main() -> int:
    for name in (
        "AJAIMGR_DB_URL",
        "AJAIMGR_B2_ALLOWED_HOSTS",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
    ):
        if _raw(name) is None:
            return _fail(name, "missing")

    # Reject copied-but-unedited template values before deeper validation.
    for name in (
        "AJAIMGR_DB_URL",
        "AJAIMGR_B2_ALLOWED_HOSTS",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
        "AJAIMGR_NEXTCLOUD_RECHECK_SALT",
        "AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI",
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET",
        "AJAIMGR_IDENTITY_HASH_SALT",
        "AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_COMPANY_ID",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_EMPLOYEE_ID",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TEST_UID",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TOKEN_ID",
        "AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED",
        "AJAIMGR_NEXTCLOUD_DIRECT_READ_MAX_DAYS",
        "AJAIMGR_UPSTREAM_TOKEN_KEK",
        "AJAIMGR_INTERNAL_DIRECT_READ_SECRET",
        "AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL",
    ):
        if _has_placeholder(os.environ.get(name)):
            return _fail(name, "placeholder_not_replaced")

    db_url = _raw("AJAIMGR_DB_URL") or ""
    if not db_url.startswith("postgresql+psycopg://"):
        return _fail("AJAIMGR_DB_URL", "invalid_dsn")

    hosts_error = _allowed_hosts_error(os.environ.get("AJAIMGR_B2_ALLOWED_HOSTS", ""))
    if hosts_error is not None:
        return _fail("AJAIMGR_B2_ALLOWED_HOSTS", hosts_error)

    from app.integrations.nextcloud.config import config_from_env
    from app.integrations.nextcloud.errors import NextcloudConfigError
    from app.integrations.nextcloud.recheck_cache import recheck_cache_from_env
    from app.security.approval.config import (
        TrustedPageConfigError,
        trusted_page_settings_from_env,
    )

    try:
        config_from_env()
    except NextcloudConfigError as exc:
        return _fail("AJAIMGR_NEXTCLOUD_*", exc.code)

    try:
        # Salt missing => cache disabled; must NOT fail startup.
        recheck_cache_from_env()
    except NextcloudConfigError as exc:
        return _fail("AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS", exc.code)

    try:
        trusted_settings = trusted_page_settings_from_env()
    except TrustedPageConfigError as exc:
        return _fail("AJAIMGR_TRUSTED_PAGE_*", exc.code)

    try:
        # Importing the gateway module pulls the application stack; do it last
        # so an earlier configuration failure never pays that import cost.
        from app.api.mcp.nextcloud_gateway import gateway_config_from_env
    except Exception as exc:  # noqa: BLE001 - fail closed, no values printed
        return _fail("preflight_import", type(exc).__name__)

    try:
        gateway_cfg = gateway_config_from_env()
    except NextcloudConfigError as exc:
        return _fail("AJAIMGR_NEXTCLOUD_B2_*", exc.code)

    from app.governance.nextcloud_text_release_gate import (
        url_matches_sandbox_origin,
        validate_text_release_env,
    )
    from app.integrations.nextcloud_b2.factory import (
        aweb_settings_from_env,
        is_aweb_enabled,
        is_aweb_read_enabled,
        is_b2_enabled,
    )

    if not is_b2_enabled():
        return _fail("AJAIMGR_ENABLE_NEXTCLOUD_B2", "disabled")

    if is_aweb_enabled():
        try:
            aweb_settings_from_env()
        except TrustedPageConfigError as exc:
            return _fail("AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI", exc.code)

    gate, gate_error = validate_text_release_env()
    if gate_error is not None:
        return _fail("AJAIMGR_NEXTCLOUD_TEXT_RELEASE_*", gate_error)
    if gate is not None:
        if not is_aweb_enabled():
            return _fail("AJAIMGR_ENABLE_NEXTCLOUD_AWEB", "disabled")
        if not is_aweb_read_enabled():
            return _fail("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "disabled")
        if not url_matches_sandbox_origin(
            trusted_settings.authorize_url, gate.sandbox_url
        ):
            return _fail(
                "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL", "sandbox_origin_mismatch"
            )
        if not url_matches_sandbox_origin(
            trusted_settings.token_url, gate.sandbox_url
        ):
            return _fail(
                "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL", "sandbox_origin_mismatch"
            )
        resource_metadata_url = getattr(gateway_cfg, "resource_metadata_url", None) or (
            os.environ.get("AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", "").strip()
        )
        if not url_matches_sandbox_origin(resource_metadata_url, gate.sandbox_url):
            return _fail(
                "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
                "sandbox_origin_mismatch",
            )

    from urllib.parse import urlsplit

    from app.api.entry_security import load_entry_security_config
    from app.governance.nextcloud_text_release_gate import validate_direct_read_env
    from app.integrations.nextcloud_b2.factory import (
        INTERNAL_DIRECT_READ_PATH,
        internal_direct_read_secret_from_env,
    )
    from app.integrations.nextcloud_b2.oauth_connection import (
        TokenKekConfigError,
        parse_token_kek,
    )

    direct_enabled, _max_days, direct_error = validate_direct_read_env()
    if direct_error is not None:
        return _fail("AJAIMGR_NEXTCLOUD_DIRECT_READ_*", direct_error)
    if direct_enabled:
        if gate is None:
            return _fail("AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED", "disabled")
        if not is_aweb_enabled():
            return _fail("AJAIMGR_ENABLE_NEXTCLOUD_AWEB", "disabled")
        if not is_aweb_read_enabled():
            return _fail("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "disabled")
        try:
            parse_token_kek(os.environ.get("AJAIMGR_UPSTREAM_TOKEN_KEK"))
        except TokenKekConfigError as exc:
            return _fail("AJAIMGR_UPSTREAM_TOKEN_KEK", str(exc))
        if internal_direct_read_secret_from_env() is None:
            return _fail("AJAIMGR_INTERNAL_DIRECT_READ_SECRET", "invalid_secret")
        loopback_url = _raw("AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL")
        if loopback_url is None:
            return _fail("AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL", "missing")
        try:
            parts = urlsplit(loopback_url)
            port = parts.port
        except ValueError:
            return _fail("AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL", "invalid_url")
        if (
            parts.scheme != "http"
            or parts.hostname not in ("127.0.0.1", "::1")
            or parts.path != INTERNAL_DIRECT_READ_PATH
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            return _fail("AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL", "invalid_loopback_url")
        host_fmt = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        derived_host = f"{host_fmt}:{port}" if port is not None else host_fmt
        b2_sec = load_entry_security_config("b2")
        if not b2_sec.host_allowed(derived_host):
            return _fail("AJAIMGR_B2_ALLOWED_HOSTS", "direct_read_host_not_allowed")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - never print values/tracebacks
        print(
            f"configuration_invalid: preflight ({type(exc).__name__})",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
