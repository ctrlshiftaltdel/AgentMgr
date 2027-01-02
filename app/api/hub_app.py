"""Independent Hub ASGI application factory (Issue #166 / #174 / #170 / ADR-012).

Serves ONLY:
* ``/mcp`` and ``/mcp/`` -- Streamable HTTP MCP (zero 3xx redirect,
  authenticated strictly via :class:`app.api.hub_auth.HubAuthMiddleware`);
* ``/api/v1/...`` -- Hub application REST surface (authenticated strictly via
  Hub Opaque Tokens; zero confirm/approve bypass endpoints);
* ``/decisions/...`` -- independent trusted human decision surface (Scheme A
  OIDC/IdP + short-lived ``HttpOnly; Secure; SameSite=Lax`` session cookie,
  strictly isolated from Hub Tokens and legacy ``/admin/governance/...``);
* ``/health`` and ``/health/`` -- minimal liveness probe (no database details,
  zero 3xx redirect).

Never constructs or mounts B1 (``/mcp/`` internal-token, ``/governance/``,
``/claims/``, ``/admin/``) or B2 (``/apps/mcp/``).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass

from typing import TYPE_CHECKING, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.entry_security import (
    EntrySecurityConfig,
    EntrySecurityMiddleware,
    load_entry_security_config,
)
from app.api.errors import ApiError, error_body
from app.api.hub_auth import HubAuthMiddleware
from app.api.hub_decisions import DECISION_SECURITY_HEADERS, build_hub_decisions_router
from app.api.hub_mcp import build_hub_mcp_server
from app.api.hub_v1 import build_hub_v1_router
from app.db.session import SessionLocal
from app.dispatch.registry import ConnectorRegistry
from app.plans import read_deliveries, read_handoffs
from app.plans import upstream_connections as uc
from app.security.decisions.service import HubDecisionService

if TYPE_CHECKING:
    from app.analyzer import Analyzer

__all__ = ["create_hub_app"]

_HUB_MCP_PATHS: frozenset[str] = frozenset({"/mcp", "/mcp/"})
_READ_SWEEP_SECONDS = 60.0
_MAX_STARTUP_DRAIN_BATCHES = 1000

logger = logging.getLogger(__name__)


@dataclass
class _MaintenanceState:
    claimed_cursor: int = 0
    connect_cursor: int = 0
    lease_cursor: int = 0


def _expire_overdue_reads(session_factory: Callable[[], Session]) -> None:
    with session_factory() as session:
        read_handoffs.expire_stale(session, company_id=None)
        read_deliveries.purge_expired(session)
        session.commit()


def _run_direct_read_maintenance(
    session_factory: Callable[[], Session],
    state: _MaintenanceState,
    *,
    drain_to_eof: bool = False,
) -> None:
    """Run Track 3 maintenance outside ``_expire_overdue_reads``'s session.

    Always runs regardless of whether direct read is enabled so in-flight
    claims, expired ``ncc_`` handoffs, and abandoned read leases converge.
    """
    from app.tasks.connectors.nextcloud import recover_b2_expired_read_leases

    max_iters = _MAX_STARTUP_DRAIN_BATCHES if drain_to_eof else 1
    try:
        for _ in range(max_iters):
            _n, next_c = read_handoffs.recover_stale_claimed(
                session_factory, after_request_id=state.claimed_cursor, limit=50
            )
            state.claimed_cursor = next_c
            if next_c == 0:
                break
    except Exception as exc:  # noqa: BLE001 - retry next cycle
        logger.warning("hub claimed read recovery failed: %s", type(exc).__name__)

    try:
        for _ in range(max_iters):
            _n, next_c = uc.expire_stale_connect_handoffs(
                session_factory, after_id=state.connect_cursor, limit=50
            )
            state.connect_cursor = next_c
            if next_c == 0:
                break
    except Exception as exc:  # noqa: BLE001 - retry next cycle
        logger.warning("hub connect handoff sweep failed: %s", type(exc).__name__)

    try:
        for _ in range(max_iters):
            _n, next_c = recover_b2_expired_read_leases(
                session_factory, after_lease_id=state.lease_cursor, limit=50
            )
            state.lease_cursor = next_c
            if next_c == 0:
                break
    except Exception as exc:  # noqa: BLE001 - retry next cycle
        logger.warning("hub expired read lease recovery failed: %s", type(exc).__name__)


def _startup_sweep(
    session_factory: Callable[[], Session],
    state: _MaintenanceState | None = None,
) -> bool:
    """Run startup delivery/handoff purge and direct-read recovery before traffic."""
    ok = True
    try:
        _expire_overdue_reads(session_factory)
    except Exception as exc:  # noqa: BLE001 - pure no-DB apps still boot
        logger.warning("hub startup read/delivery purge failed: %s", type(exc).__name__)
        ok = False
    _run_direct_read_maintenance(
        session_factory, state or _MaintenanceState(), drain_to_eof=True
    )
    return ok


async def _sweep_overdue_reads(
    session_factory: Callable[[], Session],
    stop: asyncio.Event,
    *,
    state: _MaintenanceState | None = None,
    initial_delay: bool = False,
) -> None:
    """Clear unclaimed read arguments, expired deliveries & direct-read state.

    Runs whether or not the read relay or text release is switched on, so
    switching them off does not strand arguments, deliveries, or claims.
    """
    maint_state = state if state is not None else _MaintenanceState()
    if initial_delay:
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), _READ_SWEEP_SECONDS)
    while not stop.is_set():
        try:
            await asyncio.to_thread(_expire_overdue_reads, session_factory)
        except Exception as exc:  # noqa: BLE001 - retry on the next pass
            # Exception text can carry connection details.
            logger.warning("hub read handoff sweep failed: %s", type(exc).__name__)
        try:
            await asyncio.to_thread(
                _run_direct_read_maintenance,
                session_factory,
                maint_state,
                drain_to_eof=False,
            )
        except Exception as exc:  # noqa: BLE001 - retry on the next pass
            logger.warning("hub direct read maintenance failed: %s", type(exc).__name__)
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), _READ_SWEEP_SECONDS)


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


class _HubV1AuthMiddleware:
    """Enforce Hub Opaque Token auth on ``/api/v1`` BEFORE FastAPI/Pydantic."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        session_factory: Callable[[], Session] = SessionLocal,
    ) -> None:
        self.app = app
        self._auth_gate = HubAuthMiddleware(
            app, session_factory=session_factory, required_scopes=()
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            path = scope.get("path") or ""
            if path == "/api/v1" or path.startswith("/api/v1/"):
                await self._auth_gate(scope, receive, send)
                return
        await self.app(scope, receive, send)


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

            async def send_no_store(message: dict) -> None:  # type: ignore[type-arg]
                if message.get("type") == "http.response.start":
                    raw_headers = [
                        (k, v)
                        for k, v in (message.get("headers") or ())
                        if k.lower() != b"cache-control"
                    ]
                    raw_headers.append((b"cache-control", b"no-store"))
                    if not any(k.lower() == b"pragma" for k, _v in raw_headers):
                        raw_headers.append((b"pragma", b"no-cache"))
                    message = {**message, "headers": raw_headers}
                await send(message)

            await self._mcp_app(rewritten, receive, send_no_store)
            return
        await self.app(scope, receive, send)


def create_hub_app(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    security_config: EntrySecurityConfig | None = None,
    decision_service: HubDecisionService | None = None,
    registry: ConnectorRegistry | None = None,
    analyzer: Analyzer | None = None,
) -> FastAPI:
    """Build and return the independent Hub ASGI application."""

    config = security_config or load_entry_security_config("hub")
    mcp_server = build_hub_mcp_server(
        session_factory=session_factory,
        registry=registry,
        analyzer=analyzer,
    )
    mcp_raw_app = mcp_server.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        json_response=True,
        transport_security=config.to_mcp_transport_security(),
    )
    protected_mcp = HubAuthMiddleware(mcp_raw_app, session_factory=session_factory)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        maint_state = _MaintenanceState()
        startup_ok = await asyncio.to_thread(
            _startup_sweep, session_factory, maint_state
        )
        _app.state.delivery_startup_purge_completed = startup_ok
        async with mcp_server.session_manager.run():
            stop = asyncio.Event()
            sweeper = asyncio.create_task(
                _sweep_overdue_reads(
                    session_factory,
                    stop,
                    state=maint_state,
                    initial_delay=startup_ok,
                )
            )
            try:
                yield
            finally:
                stop.set()
                await sweeper

    app = FastAPI(title="ajaimgr hub", version="0.1.0", lifespan=lifespan)

    _CONFLICT_SQLSTATES = frozenset({"23505", "40001"})
    _HTTP_CODES = {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
        422: "validation_error",
    }

    @app.exception_handler(ApiError)
    async def handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(exc.code, exc.message),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=error_body("validation_error", "invalid request payload"),
        )

    @app.exception_handler(IntegrityError)
    async def handle_integrity_error(
        _request: Request, exc: IntegrityError
    ) -> JSONResponse:
        sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
        if sqlstate in _CONFLICT_SQLSTATES:
            return JSONResponse(
                status_code=409,
                content=error_body("conflict", "resource conflict"),
            )
        return JSONResponse(
            status_code=422,
            content=error_body("validation_error", "request violates a data constraint"),
        )

    @app.exception_handler(DataError)
    async def handle_data_error(_request: Request, _exc: DataError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=error_body("validation_error", "request violates a data constraint"),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        http_error = cast(StarletteHTTPException, exc)
        code = _HTTP_CODES.get(http_error.status_code, "http_error")
        message = (
            "resource not found" if http_error.status_code == 404 else "request failed"
        )
        return JSONResponse(
            status_code=http_error.status_code,
            content=error_body(code, message),
        )

    @app.exception_handler(Exception)
    async def handle_unhandled_exception(
        _request: Request, _exc: Exception
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content=error_body("internal_error", "internal server error"),
        )

    @app.get("/health")
    @app.get("/health/")
    def health() -> dict[str, str]:
        """Minimal liveness probe: never touches the database or leaks internals."""
        return {"status": "ok"}

    app.include_router(
        build_hub_v1_router(
            session_factory=session_factory,
            registry=registry,
            analyzer=analyzer,
        )
    )
    app.include_router(
        build_hub_decisions_router(
            session_factory=session_factory,
            security_config=config,
            service=decision_service,
            registry=registry,
        )
    )

    # Starlette runs middleware in LIFO order: EntrySecurityMiddleware executes
    # FIRST (outermost), before _DecisionSecurityHeadersMiddleware,
    # _HubMCPDispatchMiddleware, and _HubV1AuthMiddleware.
    app.add_middleware(_HubV1AuthMiddleware, session_factory=session_factory)
    app.add_middleware(_HubMCPDispatchMiddleware, mcp_app=protected_mcp)
    app.add_middleware(_DecisionSecurityHeadersMiddleware)
    app.add_middleware(EntrySecurityMiddleware, config=config)
    return app
