"""Independent Hub ASGI application factory (Issue #166 / #174 / ADR-012).

Serves ONLY:
* ``/mcp`` and ``/mcp/`` -- Streamable HTTP MCP (discovery-only, zero 3xx redirect,
  authenticated strictly via :class:`app.api.hub_auth.HubAuthMiddleware`);
* ``/decisions/...`` -- independent trusted human decision surface (Scheme A
  OIDC/IdP + short-lived ``HttpOnly; Secure; SameSite=Lax`` session cookie,
  strictly isolated from Hub Tokens and legacy ``/admin/governance/...``);
* ``/health`` and ``/health/`` -- minimal liveness probe (no database details,
  zero 3xx redirect).

Never constructs or mounts B1 (``/mcp/`` internal-token, ``/governance/``,
``/claims/``, ``/admin/``) or B2 (``/apps/mcp/``).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.orm import Session
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.entry_security import (
    EntrySecurityConfig,
    EntrySecurityMiddleware,
    load_entry_security_config,
)
from app.api.hub_auth import HubAuthMiddleware
from app.api.hub_decisions import DECISION_SECURITY_HEADERS, build_hub_decisions_router
from app.api.hub_mcp import build_hub_mcp_server
from app.db.session import SessionLocal
from app.security.decisions.service import HubDecisionService

__all__ = ["create_hub_app"]

_HUB_MCP_PATHS: frozenset[str] = frozenset({"/mcp", "/mcp/"})


class _DecisionSecurityHeadersMiddleware:
    """Guarantee strict anti-framing/no-store headers on every ``/decisions`` response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or ""
        if path != "/decisions" and not path.startswith("/decisions/"):
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict) -> None:  # type: ignore[type-arg]
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or ())
                existing_keys = {k.lower() for k, _v in raw_headers}
                for key, value in DECISION_SECURITY_HEADERS.items():
                    key_bytes = key.lower().encode("latin-1")
                    if key_bytes not in existing_keys:
                        raw_headers.append((key_bytes, value.encode("latin-1")))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class _HubMCPDispatchMiddleware:
    """Route exact ``/mcp`` and ``/mcp/`` directly to the Hub MCP app (no 3xx)."""

    def __init__(self, app: ASGIApp, *, mcp_app: ASGIApp) -> None:
        self.app = app
        self._mcp_app = mcp_app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path") in _HUB_MCP_PATHS:
            rewritten = dict(scope)
            rewritten["path"] = "/"
            rewritten["raw_path"] = b"/"
            rewritten["root_path"] = ""
            await self._mcp_app(rewritten, receive, send)
            return
        await self.app(scope, receive, send)


def create_hub_app(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    security_config: EntrySecurityConfig | None = None,
    decision_service: HubDecisionService | None = None,
) -> FastAPI:
    """Build and return the independent Hub ASGI application."""

    config = security_config or load_entry_security_config("hub")
    mcp_server = build_hub_mcp_server(session_factory=session_factory)
    mcp_raw_app = mcp_server.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        json_response=True,
        transport_security=config.to_mcp_transport_security(),
    )
    protected_mcp = HubAuthMiddleware(mcp_raw_app, session_factory=session_factory)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(title="ajaimgr hub", version="0.1.0", lifespan=lifespan)

    @app.get("/health")
    @app.get("/health/")
    def health() -> dict[str, str]:
        """Minimal liveness probe: never touches the database or leaks internals."""
        return {"status": "ok"}

    app.include_router(
        build_hub_decisions_router(
            session_factory=session_factory,
            security_config=config,
            service=decision_service,
        )
    )

    # Starlette runs middleware in LIFO order: EntrySecurityMiddleware executes
    # FIRST (outermost), before _DecisionSecurityHeadersMiddleware,
    # _HubMCPDispatchMiddleware, and HubAuthMiddleware.
    app.add_middleware(_HubMCPDispatchMiddleware, mcp_app=protected_mcp)
    app.add_middleware(_DecisionSecurityHeadersMiddleware)
    app.add_middleware(EntrySecurityMiddleware, config=config)
    return app
