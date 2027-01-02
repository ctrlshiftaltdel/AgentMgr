"""Opt-in ASGI factory for the isolated B2 process, optionally with A-Web (#171).

Run as a single worker with access logging off (the OAuth callback query
carries an authorization code)::

    uvicorn app.integrations.nextcloud_b2.factory:relay_asgi_app --factory \
        --workers 1 --no-access-log

Closed by default.  ``AJAIMGR_ENABLE_NEXTCLOUD_B2=true`` serves the B2 MCP
endpoint and the trusted decision page.  The A-Web relay routes are added only
when ``AJAIMGR_ENABLE_NEXTCLOUD_AWEB`` is also ``true``; otherwise no relay
configuration is read and its paths answer 404.

The one-time read routes need ``AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ=true`` on
top of both.  While it is off they answer 404 and no read handoff can be
consumed.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
from collections.abc import Callable, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api import admin_governance
from app.api.entry_security import EntrySecurityConfig
from app.api.mcp.nextcloud_gateway import create_b2_app, is_b2_enabled
from app.db.session import SessionLocal
from app.governance.nextcloud_text_release_gate import (
    direct_read_enabled_from_env,
    url_matches_sandbox_origin,
    validate_text_release_env,
)
from app.integrations.nextcloud import NextcloudMcpAdapter
from app.integrations.nextcloud_b2.aweb import create_aweb_router
from app.integrations.nextcloud_b2.link_delivery import link_delivery_from_env
from app.integrations.nextcloud_b2.oauth_connection import (
    NextcloudConnectionService,
    token_kek_from_env,
)
from app.integrations.nextcloud_b2.read_relay import NextcloudReadRelayService
from app.integrations.nextcloud_b2.relay import NextcloudRelayService
from app.integrations.nextcloud_b2.text_delivery import (
    PENDING_CONSENT_PURGE_INTERVAL_SECONDS,
    PendingConsentStore,
)
from app.plans import read_handoffs
from app.security.approval.config import (
    TrustedPageConfigError,
    TrustedPageSettings,
    trusted_page_settings_from_env,
)
from app.tasks.connectors import nextcloud as connector

__all__ = [
    "AWEB_CALLBACK_PATH",
    "ENABLE_NEXTCLOUD_AWEB_ENV",
    "ENABLE_NEXTCLOUD_AWEB_READ_ENV",
    "ENV_AWEB_REDIRECT_URI",
    "ENV_INTERNAL_DIRECT_READ_SECRET",
    "INTERNAL_AUTH_HEADER",
    "INTERNAL_DIRECT_READ_PATH",
    "aweb_settings_from_env",
    "create_governed_b2_app",
    "create_relay_app",
    "internal_direct_read_secret_from_env",
    "is_aweb_enabled",
    "is_aweb_read_enabled",
    "relay_asgi_app",
]

logger = logging.getLogger(__name__)

ENABLE_NEXTCLOUD_AWEB_ENV = "AJAIMGR_ENABLE_NEXTCLOUD_AWEB"
ENABLE_NEXTCLOUD_AWEB_READ_ENV = "AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ"
ENV_AWEB_REDIRECT_URI = "AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI"
ENV_INTERNAL_DIRECT_READ_SECRET = "AJAIMGR_INTERNAL_DIRECT_READ_SECRET"
INTERNAL_DIRECT_READ_PATH = "/internal/nextcloud/direct-read"
INTERNAL_AUTH_HEADER = "X-AgentMgr-Internal-Auth"
AWEB_CALLBACK_PATH = "/aweb/nextcloud/oauth/callback"
_AUTHORIZE_SUFFIX = "/apps/mcp/oauth/authorize"
_READ_HANDOFF_ID_RE = re.compile(r"^rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_MAX_INTERNAL_BODY_BYTES = 1024
_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def internal_direct_read_secret_from_env(
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Validate internal loopback HMAC secret (>=32 printable ASCII, no placeholders)."""
    source = os.environ if environ is None else environ
    raw = source.get(ENV_INTERNAL_DIRECT_READ_SECRET)
    if raw is None or not raw.strip():
        return None
    secret = raw.strip()
    if "<" in secret or ">" in secret or len(secret) < 32:
        return None
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in secret):
        return None
    return secret


def is_aweb_enabled(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get(ENABLE_NEXTCLOUD_AWEB_ENV, "").strip().lower() == "true"


def is_aweb_read_enabled(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "").strip().lower() == "true"


def aweb_settings_from_env() -> TrustedPageSettings:
    """Trusted-page OAuth client settings with the relay's own redirect URI."""
    redirect_uri = os.environ.get(ENV_AWEB_REDIRECT_URI, "").strip()
    parts = urlsplit(redirect_uri)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or parts.path != AWEB_CALLBACK_PATH
    ):
        raise TrustedPageConfigError("invalid_config")
    settings = trusted_page_settings_from_env()
    if not settings.authorize_url.endswith(_AUTHORIZE_SUFFIX):
        raise TrustedPageConfigError("invalid_config")
    return replace(settings, redirect_uri=redirect_uri)


def create_governed_b2_app(
    *,
    adapter: NextcloudMcpAdapter | None = None,
    security_config: EntrySecurityConfig | None = None,
    session_factory: Callable[[], Session] | None = None,
) -> Any:
    """B2 MCP app plus the trusted decision page its write gates link to."""
    app = create_b2_app(
        adapter=adapter,
        security_config=security_config,
        session_factory=session_factory,
    )
    app.include_router(admin_governance.router, prefix="/admin")
    return app


def create_relay_app(
    *,
    settings: TrustedPageSettings | None = None,
    adapter: NextcloudMcpAdapter | None = None,
    security_config: EntrySecurityConfig | None = None,
    session_factory: Callable[[], Session] | None = None,
    token_transport: Any = None,
    consent_store: PendingConsentStore | None = None,
    consent_purge_interval_seconds: float = PENDING_CONSENT_PURGE_INTERVAL_SECONDS,
    connect_service: NextcloudConnectionService | None = None,
    internal_direct_read_secret: str | None = None,
    maintenance_interval_seconds: float = 60.0,
    keepalive_interval_seconds: float = 600.0,
    keepalive_initial_delay_seconds: float = 60.0,
    direct_read_enabled_loader: Callable[[], bool] = direct_read_enabled_from_env,
) -> Any:
    """The governed B2 app plus the A-Web relay and optional direct-read routes."""
    resolved = settings or aweb_settings_from_env()
    gate, gate_error = validate_text_release_env()
    if gate_error is not None:
        raise TrustedPageConfigError(gate_error)
    if gate is not None:
        resource_metadata_url = os.environ.get(
            "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", ""
        ).strip()
        if (
            not url_matches_sandbox_origin(resolved.authorize_url, gate.sandbox_url)
            or not url_matches_sandbox_origin(resolved.token_url, gate.sandbox_url)
            or (
                resource_metadata_url
                and not url_matches_sandbox_origin(
                    resource_metadata_url, gate.sandbox_url
                )
            )
        ):
            raise TrustedPageConfigError("sandbox_origin_mismatch")

    app = create_governed_b2_app(
        adapter=adapter,
        security_config=security_config,
        session_factory=session_factory,
    )
    store = consent_store if consent_store is not None else PendingConsentStore()
    app.state.nextcloud_consent_store = store
    effective_factory = session_factory or SessionLocal

    resolved_connect = connect_service
    if resolved_connect is None:
        kek = token_kek_from_env()
        if kek is not None:
            resolved_connect = NextcloudConnectionService(
                app.state.nextcloud_gateway,
                settings=resolved,
                kek=kek,
                session_factory=session_factory,
                token_transport=token_transport,
            )
    app.state.nextcloud_connect_service = resolved_connect
    app.state.connection_startup_sweep_completed = False

    resolved_secret = (
        internal_direct_read_secret
        if internal_direct_read_secret is not None
        else internal_direct_read_secret_from_env()
    )

    service = NextcloudRelayService(
        app.state.nextcloud_gateway,
        session_factory=session_factory,
        link_delivery=link_delivery_from_env(resolved.authorize_url),
    )
    read_service = (
        NextcloudReadRelayService(
            app.state.nextcloud_gateway,
            session_factory=session_factory,
            consent_store=store,
        )
        if is_aweb_read_enabled()
        else None
    )
    app.include_router(
        create_aweb_router(
            settings=resolved,
            service=service,
            read_service=read_service,
            connect_service=resolved_connect,
            consent_store=store,
            token_transport=token_transport,
        )
    )

    @app.post(INTERNAL_DIRECT_READ_PATH, include_in_schema=False)
    async def internal_direct_read(request: Request) -> JSONResponse:
        if (
            resolved_connect is None
            or read_service is None
            or not resolved_secret
            or not direct_read_enabled_loader()
        ):
            return JSONResponse(
                {"kind": "error", "reason_code": "direct_read_disabled"},
                status_code=404,
                headers=_NO_STORE_HEADERS,
            )
        client_host = request.client.host if request.client is not None else ""
        if client_host not in ("127.0.0.1", "::1"):
            return JSONResponse(
                {"kind": "error", "reason_code": "loopback_required"},
                status_code=403,
                headers=_NO_STORE_HEADERS,
            )
        if (
            request.headers.get("x-forwarded-for") is not None
            or request.headers.get("forwarded") is not None
        ):
            return JSONResponse(
                {"kind": "error", "reason_code": "forwarded_header_forbidden"},
                status_code=403,
                headers=_NO_STORE_HEADERS,
            )
        provided_auth = request.headers.get(INTERNAL_AUTH_HEADER, "")
        if not provided_auth or not hmac.compare_digest(
            provided_auth.encode("utf-8"), resolved_secret.encode("utf-8")
        ):
            return JSONResponse(
                {"kind": "error", "reason_code": "internal_auth_invalid"},
                status_code=401,
                headers=_NO_STORE_HEADERS,
            )
        raw_body = await request.body()
        if len(raw_body) > _MAX_INTERNAL_BODY_BYTES:
            return JSONResponse(
                {"kind": "error", "reason_code": "invalid_request"},
                status_code=400,
                headers=_NO_STORE_HEADERS,
            )
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return JSONResponse(
                {"kind": "error", "reason_code": "invalid_request"},
                status_code=400,
                headers=_NO_STORE_HEADERS,
            )
        if (
            not isinstance(body, dict)
            or set(body.keys()) != {"handoff_id"}
            or not isinstance(body.get("handoff_id"), str)
            or not _READ_HANDOFF_ID_RE.fullmatch(body["handoff_id"])
        ):
            return JSONResponse(
                {"kind": "error", "reason_code": "invalid_request"},
                status_code=400,
                headers=_NO_STORE_HEADERS,
            )
        result = await read_service.execute_direct_read(
            body["handoff_id"],
            connection_service=resolved_connect,
        )
        return JSONResponse(
            result.body,
            status_code=result.http_status,
            headers=_NO_STORE_HEADERS,
        )

    inner_lifespan = app.router.lifespan_context

    def _run_maintenance_cycle(cursors: dict[str, int]) -> None:
        if resolved_connect is not None:
            try:
                _c, cursors["conn"] = resolved_connect.sweep_maintenance_batch(
                    after_id=cursors["conn"], limit=50
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("b2 conn sweep failed: %s", type(exc).__name__)
            try:
                _e, cursors["ncc"] = resolved_connect.expire_stale_connect_handoffs(
                    after_id=cursors["ncc"], limit=50
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("b2 ncc expiry failed: %s", type(exc).__name__)
        try:
            _r, cursors["claimed"] = read_handoffs.recover_stale_claimed(
                effective_factory, after_request_id=cursors["claimed"], limit=50
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("b2 recover_stale_claimed failed: %s", type(exc).__name__)
        try:
            _l, cursors["lease"] = connector.recover_b2_expired_read_leases(
                effective_factory, after_lease_id=cursors["lease"], limit=50
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("b2 recover_b2_expired_read_leases failed: %s", type(exc).__name__)

    @asynccontextmanager
    async def consent_lifespan(target_app: Any):
        async with inner_lifespan(target_app):
            if resolved_connect is not None:
                await asyncio.to_thread(resolved_connect.run_startup_sweep_to_eof)
                ncc_cursor = 0
                while True:
                    _e, ncc_cursor = await asyncio.to_thread(
                        resolved_connect.expire_stale_connect_handoffs,
                        after_id=ncc_cursor,
                        limit=50,
                    )
                    if ncc_cursor == 0:
                        break
                target_app.state.connection_startup_sweep_completed = True
            else:
                target_app.state.connection_startup_sweep_completed = True

            claimed_cursor = 0
            while True:
                _r, claimed_cursor = await asyncio.to_thread(
                    read_handoffs.recover_stale_claimed,
                    effective_factory,
                    after_request_id=claimed_cursor,
                    limit=50,
                )
                if claimed_cursor == 0:
                    break
            await asyncio.to_thread(
                connector.recover_b2_expired_read_leases,
                effective_factory,
                after_lease_id=0,
                limit=50,
            )

            stop = asyncio.Event()
            cursors = {"conn": 0, "ncc": 0, "claimed": 0, "lease": 0}
            keepalive_cursor = 0

            async def _purge_loop() -> None:
                while not stop.is_set():
                    try:
                        await asyncio.wait_for(
                            stop.wait(), timeout=consent_purge_interval_seconds
                        )
                    except TimeoutError:
                        store.purge_expired()

            async def _maintenance_loop() -> None:
                while not stop.is_set():
                    try:
                        await asyncio.wait_for(
                            stop.wait(), timeout=maintenance_interval_seconds
                        )
                    except TimeoutError:
                        await asyncio.to_thread(_run_maintenance_cycle, cursors)

            async def _keepalive_loop() -> None:
                nonlocal keepalive_cursor
                try:
                    await asyncio.wait_for(
                        stop.wait(), timeout=keepalive_initial_delay_seconds
                    )
                except TimeoutError:
                    pass
                while not stop.is_set():
                    if resolved_connect is not None and direct_read_enabled_loader():
                        try:
                            _k, keepalive_cursor = (
                                await resolved_connect.run_keepalive_batch(
                                    after_id=keepalive_cursor, limit=20
                                )
                            )
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(
                                "b2 keepalive failed: %s", type(exc).__name__
                            )
                    try:
                        await asyncio.wait_for(
                            stop.wait(), timeout=keepalive_interval_seconds
                        )
                    except TimeoutError:
                        pass

            tasks = [
                asyncio.create_task(_purge_loop()),
                asyncio.create_task(_maintenance_loop()),
                asyncio.create_task(_keepalive_loop()),
            ]
            try:
                yield
            finally:
                stop.set()
                for t in tasks:
                    t.cancel()
                for t in tasks:
                    with suppress(asyncio.CancelledError):
                        await t
                store.clear()

    app.router.lifespan_context = consent_lifespan
    return app


def relay_asgi_app() -> Any:
    """Uvicorn ``--factory`` entry; B2 is required, A-Web is a second switch."""
    if not is_b2_enabled():
        raise RuntimeError("Nextcloud B2 gateway is disabled")
    if not is_aweb_enabled():
        return create_governed_b2_app()
    return create_relay_app()
