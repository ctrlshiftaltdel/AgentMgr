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

import os
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.api import admin_governance
from app.api.entry_security import EntrySecurityConfig
from app.api.mcp.nextcloud_gateway import create_b2_app, is_b2_enabled
from app.integrations.nextcloud import NextcloudMcpAdapter
from app.integrations.nextcloud_b2.aweb import create_aweb_router
from app.integrations.nextcloud_b2.link_delivery import link_delivery_from_env
from app.integrations.nextcloud_b2.read_relay import NextcloudReadRelayService
from app.integrations.nextcloud_b2.relay import NextcloudRelayService
from app.security.approval.config import (
    TrustedPageConfigError,
    TrustedPageSettings,
    trusted_page_settings_from_env,
)

__all__ = [
    "AWEB_CALLBACK_PATH",
    "ENABLE_NEXTCLOUD_AWEB_ENV",
    "ENABLE_NEXTCLOUD_AWEB_READ_ENV",
    "ENV_AWEB_REDIRECT_URI",
    "aweb_settings_from_env",
    "create_governed_b2_app",
    "create_relay_app",
    "is_aweb_enabled",
    "is_aweb_read_enabled",
    "relay_asgi_app",
]

ENABLE_NEXTCLOUD_AWEB_ENV = "AJAIMGR_ENABLE_NEXTCLOUD_AWEB"
ENABLE_NEXTCLOUD_AWEB_READ_ENV = "AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ"
ENV_AWEB_REDIRECT_URI = "AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI"
AWEB_CALLBACK_PATH = "/aweb/nextcloud/oauth/callback"
#: The relay router stays disabled for any other authorization endpoint.
_AUTHORIZE_SUFFIX = "/apps/mcp/oauth/authorize"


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
) -> Any:
    """The governed B2 app plus the A-Web relay routes."""
    resolved = settings or aweb_settings_from_env()
    app = create_governed_b2_app(
        adapter=adapter,
        security_config=security_config,
        session_factory=session_factory,
    )
    service = NextcloudRelayService(
        app.state.nextcloud_gateway,
        session_factory=session_factory,
        link_delivery=link_delivery_from_env(resolved.authorize_url),
    )
    read_service = (
        NextcloudReadRelayService(
            app.state.nextcloud_gateway, session_factory=session_factory
        )
        if is_aweb_read_enabled()
        else None
    )
    app.include_router(
        create_aweb_router(
            settings=resolved,
            service=service,
            read_service=read_service,
            token_transport=token_transport,
        )
    )
    return app


def relay_asgi_app() -> Any:
    """Uvicorn ``--factory`` entry; B2 is required, A-Web is a second switch."""
    if not is_b2_enabled():
        raise RuntimeError("Nextcloud B2 gateway is disabled")
    if not is_aweb_enabled():
        return create_governed_b2_app()
    return create_relay_app()
