"""Unified Hub Opaque Token authentication for MCP and REST (Issue #164, P1C-2).

This module provides the single Hub-entry authentication path shared by Hub
REST routes and Hub Streamable HTTP MCP apps.  It follows ADR-012 strictly:

* **No token-shape fallback**: Hub endpoints accept only PostgreSQL-backed Hub
  Opaque Tokens issued by :mod:`app.identity.hub_tokens` (``audience="hub"``).
  Shared internal B1 tokens (``AJAIMGR_INTERNAL_TOKEN``) and Nextcloud B2
  credentials are never accepted or inspected here.
* **No forged identity headers**: any caller-supplied identity/role/company
  header (e.g. ``X-Employee-Id``, ``X-Company-Id``, ``X-Principal-Id``,
  ``X-Roles``, ``X-Forwarded-User``) is rejected unconditionally with 401.
* **Uniform 401 rejections**: unknown, malformed, wrong-audience, expired,
  revoked, rotated, inactive-employee, inactive-company and forged-header
  requests all return the same 401 response body; concrete causes go only to
  independent short-transaction rejection audits (never plaintext tokens,
  token hashes, or raw header values).
* **Channel binding mapping**: :func:`authenticate_hub_channel` maps verified
  active ``employee_channel_bindings`` rows through
  :func:`app.identity.channel_routing.resolve_principal` and verifies the
  owning company is active.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
import uuid

from fastapi import Depends, Header, Request
from sqlalchemy import func, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.deps import _extract_bearer
from app.api.errors import AuthError, ForbiddenError, error_body
from app.audit.models import AuditEvent
from app.audit.service import record_event
from app.db.models.organization import Company
from app.db.session import SessionLocal, get_session
from app.governance.errors import GovernanceError
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.identity.authorization import Principal
from app.identity.channel_routing import (
    ChannelIdentityRejectedError,
    resolve_principal as resolve_channel_principal,
)
from app.identity.hub_tokens import (
    AUDIENCE_HUB,
    REJECTION_DEDUPE_WINDOW_SECONDS,
    normalize_scopes,
    verify_token,
)
from app.identity.models import EmployeeChannelBinding

__all__ = [
    "FORBIDDEN_IDENTITY_HEADERS",
    "HUB_AUTH_AUDIT_ACTION_REJECTED",
    "HUB_AUTH_AUDIT_RESOURCE_TYPE",
    "HubActor",
    "HubAuthMiddleware",
    "HubAuthorizationSource",
    "authenticate_hub_channel",
    "authenticate_hub_token",
    "find_forged_identity_headers",
    "get_hub_actor_from_mcp_context",
    "has_duplicate_authorization_headers",
    "has_required_scopes",
    "narrow_scopes",
    "require_hub_actor",
]

FORBIDDEN_IDENTITY_HEADERS: frozenset[str] = frozenset(
    {
        "x-employee-id",
        "x-company-id",
        "x-principal-id",
        "x-roles",
        "x-permissions",
        "x-forwarded-user",
        "x-remote-user",
        "x-auth-user",
        "x-hub-employee-id",
        "x-hub-company-id",
    }
)

HUB_AUTH_AUDIT_ACTION_REJECTED = "hub_auth.rejected"
HUB_AUTH_AUDIT_RESOURCE_TYPE = "hub_auth"


def _aware_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).isoformat()
    return value.astimezone(UTC).isoformat()


def find_forged_identity_headers(
    headers: Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]] | None,
) -> tuple[str, ...]:
    """Return sorted lowercase names of forbidden identity headers present."""

    if headers is None:
        return ()
    items: Iterable[tuple[str | bytes, str | bytes]]
    if isinstance(headers, Mapping):
        items = headers.items()
    else:
        items = headers
    found: set[str] = set()
    for raw_name, _raw_value in items:
        name = (
            raw_name.decode("latin-1") if isinstance(raw_name, bytes) else str(raw_name)
        ).lower()
        if name in FORBIDDEN_IDENTITY_HEADERS:
            found.add(name)
    return tuple(sorted(found))


def _server_request_id(scope: MutableMapping[str, Any] | None = None) -> str:
    """Return a server-minted correlation ID (never trusts external X-Request-Id)."""

    if scope is not None:
        state = scope.setdefault("state", {})
        existing = state.get("hub_request_id")
        if isinstance(existing, str) and existing:
            return existing
        minted = f"hubreq_{uuid.uuid4().hex[:24]}"
        state["hub_request_id"] = minted
        return minted
    return f"hubreq_{uuid.uuid4().hex[:24]}"


def _header_values(
    headers: Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]] | None,
    target_name: str,
) -> list[str]:
    if headers is None:
        return []
    target = target_name.lower()
    items = headers.items() if isinstance(headers, Mapping) else headers
    values: list[str] = []
    for raw_name, raw_value in items:
        name = (
            raw_name.decode("latin-1") if isinstance(raw_name, bytes) else str(raw_name)
        ).lower()
        if name == target:
            value = (
                raw_value.decode("latin-1")
                if isinstance(raw_value, bytes)
                else str(raw_value)
            )
            values.append(value)
    return values


def _header_value(
    headers: Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]] | None,
    target_name: str,
) -> str | None:
    values = _header_values(headers, target_name)
    return values[0] if values else None


def has_duplicate_authorization_headers(
    headers: Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]] | None,
) -> bool:
    """Return True when multiple ``Authorization`` headers are present."""

    return len(_header_values(headers, "authorization")) > 1


def _open_side_session(session: Session) -> Session:
    bind = session.get_bind()
    if isinstance(bind, Connection):
        bind = bind.engine
    return Session(bind=bind, expire_on_commit=False)


def _record_hub_auth_rejection(
    session: Session,
    *,
    reason: str,
    actor_id: int | None = None,
    token_id: int | None = None,
    request_id: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Persist a rejection audit in an independent short transaction.

    Never commits or rolls back the caller's session, and swallows audit
    failures so the authentication denial still fails closed cleanly.
    """

    try:
        audit_session = _open_side_session(session)
    except Exception:  # noqa: BLE001
        return
    try:
        if actor_id is None:
            stmt = (
                select(AuditEvent.id)
                .where(
                    AuditEvent.action == HUB_AUTH_AUDIT_ACTION_REJECTED,
                    AuditEvent.resource_type == HUB_AUTH_AUDIT_RESOURCE_TYPE,
                    AuditEvent.actor_id.is_(None),
                    AuditEvent.details["reason"].astext == reason,
                    AuditEvent.created_at
                    >= func.now()
                    - text(f"interval '{REJECTION_DEDUPE_WINDOW_SECONDS} seconds'"),
                )
                .limit(1)
            )
            if token_id is None:
                stmt = stmt.where(AuditEvent.resource_id.is_(None))
            else:
                stmt = stmt.where(AuditEvent.resource_id == str(token_id))
            if audit_session.scalar(stmt) is not None:
                return
        payload: dict[str, Any] = {"reason": reason}
        if details:
            payload.update(details)
        record_event(
            audit_session,
            actor_id=actor_id,
            action=HUB_AUTH_AUDIT_ACTION_REJECTED,
            resource_type=HUB_AUTH_AUDIT_RESOURCE_TYPE,
            resource_id=str(token_id) if token_id is not None else None,
            request_id=request_id,
            details=payload,
        )
        audit_session.commit()
    except Exception:  # noqa: BLE001
        try:
            audit_session.rollback()
        except Exception:  # noqa: BLE001
            pass
    finally:
        try:
            audit_session.close()
        except Exception:  # noqa: BLE001
            pass


def has_required_scopes(
    granted_scopes: Iterable[str],
    required_scopes: Iterable[str],
) -> bool:
    """Return True when ``required_scopes`` is a subset of ``granted_scopes``."""

    return set(required_scopes).issubset(set(granted_scopes))


def narrow_scopes(
    granted_scopes: Iterable[str],
    allowed_scopes: Iterable[str],
) -> tuple[str, ...]:
    """Return the sorted intersection of granted and allowed scopes."""

    return tuple(sorted(set(granted_scopes) & set(allowed_scopes)))


@dataclass(frozen=True)
class HubAuthorizationSource:
    """Sanitized authorization provenance stored on Hub actors and tasks."""

    source_kind: Literal["hub_token", "channel_binding"]
    company_id: int
    employee_id: int
    token_id: int | None = None
    audience: str | None = None
    scopes: tuple[str, ...] = ()
    expires_at: datetime | None = None
    channel_type: str | None = None
    channel_binding_id: int | None = None

    def to_task_binding(self) -> dict[str, Any]:
        """Return a JSON-serializable, secret-free binding dict for tasks."""

        if self.source_kind == "hub_token":
            return {
                "source_kind": "hub_token",
                "company_id": self.company_id,
                "employee_id": self.employee_id,
                "token_id": self.token_id,
                "audience": self.audience,
                "scopes": list(self.scopes),
                "expires_at": _aware_iso(self.expires_at),
            }
        return {
            "source_kind": "channel_binding",
            "company_id": self.company_id,
            "employee_id": self.employee_id,
            "channel_type": self.channel_type,
            "channel_binding_id": self.channel_binding_id,
            "scopes": list(self.scopes),
        }


@dataclass(frozen=True)
class HubActor:
    """Authenticated Hub principal with its immutable authorization ceiling."""

    identity: Principal
    governance: GovernancePrincipal
    auth_source: HubAuthorizationSource
    request_id: str | None = None

    @property
    def principal_id(self) -> str:
        return self.governance.principal_id

    @property
    def employee_id(self) -> int:
        return self.identity.employee_id

    @property
    def company_id(self) -> int:
        return self.identity.company_id

    @property
    def scopes(self) -> frozenset[str]:
        return frozenset(self.auth_source.scopes)


def authenticate_hub_token(
    session: Session,
    *,
    authorization: str | None,
    headers: Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]] | None = None,
    expected_audience: str = AUDIENCE_HUB,
    required_scopes: Sequence[str] = (),
    expected_company_id: int | None = None,
    request_id: str | None = None,
    now: datetime | None = None,
    used_audit: Literal["caller", "immediate"] = "immediate",
) -> HubActor:
    """Authenticate a Hub Opaque Token for MCP or REST requests."""

    request_id = request_id or _server_request_id(None)
    forged = find_forged_identity_headers(headers)
    if forged:
        _record_hub_auth_rejection(
            session,
            reason="forged_identity_header",
            request_id=request_id,
            details={"headers": list(forged)},
        )
        raise AuthError()

    if has_duplicate_authorization_headers(headers):
        _record_hub_auth_rejection(
            session,
            reason="duplicate_authorization_header",
            request_id=request_id,
        )
        raise AuthError()

    presented = _extract_bearer(authorization)
    if presented is None:
        _record_hub_auth_rejection(
            session,
            reason="missing_or_malformed_bearer",
            request_id=request_id,
        )
        raise AuthError()

    decision = verify_token(
        session,
        presented_token=presented,
        audience=expected_audience,
        now=now,
        request_id=request_id,
        used_audit=used_audit,
    )
    if not decision.allowed or decision.employee_id is None or decision.company_id is None:
        # Uniform 401; verify_token already wrote its independent rejection audit.
        raise AuthError()

    if expected_company_id is not None and decision.company_id != expected_company_id:
        _record_hub_auth_rejection(
            session,
            reason="company_mismatch",
            actor_id=decision.employee_id,
            token_id=decision.token_id,
            request_id=request_id,
            details={"company_id": decision.company_id},
        )
        raise ForbiddenError()

    granted_scopes = tuple(decision.scopes or ())
    if required_scopes and not has_required_scopes(granted_scopes, required_scopes):
        _record_hub_auth_rejection(
            session,
            reason="scope_denied",
            actor_id=decision.employee_id,
            token_id=decision.token_id,
            request_id=request_id,
            details={"required_scopes": sorted(set(required_scopes))},
        )
        raise ForbiddenError()

    try:
        governance = resolve_employee_principal(
            session,
            employee_id=decision.employee_id,
            identity_assurance="verified_signed_token",
            principal_type="person",
        )
        governance.require_active()
    except GovernanceError:
        _record_hub_auth_rejection(
            session,
            reason="principal_inactive_or_mismatch",
            actor_id=decision.employee_id,
            token_id=decision.token_id,
            request_id=request_id,
        )
        raise AuthError() from None

    if governance.company_id != decision.company_id:
        _record_hub_auth_rejection(
            session,
            reason="principal_inactive_or_mismatch",
            actor_id=decision.employee_id,
            token_id=decision.token_id,
            request_id=request_id,
        )
        raise AuthError()

    identity = Principal(employee_id=decision.employee_id, company_id=decision.company_id)
    auth_source = HubAuthorizationSource(
        source_kind="hub_token",
        company_id=decision.company_id,
        employee_id=decision.employee_id,
        token_id=decision.token_id,
        audience=expected_audience,
        scopes=granted_scopes,
        expires_at=decision.expires_at,
    )
    return HubActor(
        identity=identity,
        governance=governance,
        auth_source=auth_source,
        request_id=request_id,
    )


def authenticate_hub_channel(
    session: Session,
    *,
    channel_type: str,
    external_user_id: str,
    expected_company_id: int,
    scopes: Sequence[str] = (),
    required_scopes: Sequence[str] = (),
    request_id: str | None = None,
) -> HubActor:
    """Resolve a verified channel identity binding into a :class:`HubActor`."""

    try:
        identity = resolve_channel_principal(
            session,
            channel_type=channel_type,
            external_user_id=external_user_id,
            expected_company_id=expected_company_id,
        )
    except ChannelIdentityRejectedError:
        raise AuthError() from None

    company = session.scalar(
        select(Company)
        .where(Company.id == identity.company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        _record_hub_auth_rejection(
            session,
            reason="company_inactive",
            actor_id=identity.employee_id,
            request_id=request_id,
            details={"company_id": identity.company_id},
        )
        raise AuthError()

    rows = list(
        session.scalars(
            select(EmployeeChannelBinding)
            .where(
                EmployeeChannelBinding.channel_type == channel_type,
                EmployeeChannelBinding.external_user_id == external_user_id,
                EmployeeChannelBinding.employee_id == identity.employee_id,
                EmployeeChannelBinding.status == "active",
                EmployeeChannelBinding.verified_at.is_not(None),
            )
            .execution_options(populate_existing=True)
        )
    )
    if len(rows) != 1:
        _record_hub_auth_rejection(
            session,
            reason="channel_binding_invalid",
            actor_id=identity.employee_id,
            request_id=request_id,
            details={"channel_type": channel_type},
        )
        raise AuthError()

    if scopes:
        try:
            normalized_scopes = normalize_scopes(scopes)
        except ValueError:
            _record_hub_auth_rejection(
                session,
                reason="invalid_scopes",
                actor_id=identity.employee_id,
                request_id=request_id,
            )
            raise ForbiddenError() from None
    else:
        normalized_scopes = ()

    if required_scopes and not has_required_scopes(normalized_scopes, required_scopes):
        _record_hub_auth_rejection(
            session,
            reason="scope_denied",
            actor_id=identity.employee_id,
            request_id=request_id,
            details={"required_scopes": sorted(set(required_scopes))},
        )
        raise ForbiddenError()

    try:
        governance = resolve_employee_principal(
            session,
            employee_id=identity.employee_id,
            identity_assurance="verified_session",
            principal_type="person",
        )
        governance.require_active()
    except GovernanceError:
        _record_hub_auth_rejection(
            session,
            reason="principal_inactive_or_mismatch",
            actor_id=identity.employee_id,
            request_id=request_id,
        )
        raise AuthError() from None

    if governance.company_id != identity.company_id:
        _record_hub_auth_rejection(
            session,
            reason="principal_inactive_or_mismatch",
            actor_id=identity.employee_id,
            request_id=request_id,
        )
        raise AuthError()

    auth_source = HubAuthorizationSource(
        source_kind="channel_binding",
        company_id=identity.company_id,
        employee_id=identity.employee_id,
        channel_type=channel_type,
        channel_binding_id=rows[0].id,
        scopes=normalized_scopes,
    )
    return HubActor(
        identity=identity,
        governance=governance,
        auth_source=auth_source,
        request_id=request_id,
    )


class HubAuthMiddleware:
    """Transport-level Hub Opaque Token gate shared by MCP and REST apps."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        session_factory: Callable[[], Session] = SessionLocal,
        expected_audience: str = AUDIENCE_HUB,
        required_scopes: Sequence[str] = (),
        exempt_paths: frozenset[str] = frozenset(),
    ) -> None:
        self.app = app
        self._session_factory = session_factory
        self._expected_audience = expected_audience
        self._required_scopes = tuple(required_scopes)
        self._exempt_paths = frozenset(exempt_paths)

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http" or scope.get("path") in self._exempt_paths:
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or ()
        authorization = _header_value(raw_headers, "authorization")
        request_id = _server_request_id(scope)

        session = self._session_factory()
        try:
            actor = authenticate_hub_token(
                session,
                authorization=authorization,
                headers=raw_headers,
                expected_audience=self._expected_audience,
                required_scopes=self._required_scopes,
                request_id=request_id,
                used_audit="immediate",
            )
        except AuthError:
            response = JSONResponse(
                status_code=401,
                content=error_body("unauthorized", "authentication required"),
            )
            await response(scope, receive, send)
            return
        except ForbiddenError:
            response = JSONResponse(
                status_code=403,
                content=error_body("forbidden", "access denied"),
            )
            await response(scope, receive, send)
            return
        finally:
            session.close()

        state = scope.setdefault("state", {})
        state["hub_actor"] = actor
        state["hub_auth_source"] = actor.auth_source
        await self.app(scope, receive, send)


def require_hub_actor(
    *,
    required_scopes: Sequence[str] = (),
    expected_audience: str = AUDIENCE_HUB,
):
    """FastAPI dependency returning an authenticated :class:`HubActor`."""

    req_scopes = tuple(required_scopes)

    def _dependency(
        request: Request,
        session: Session = Depends(get_session),
        authorization: str | None = Header(default=None),
    ) -> HubActor:
        raw_headers = request.scope.get("headers") or ()
        request_id = _server_request_id(request.scope)
        forged = find_forged_identity_headers(raw_headers)
        if forged:
            _record_hub_auth_rejection(
                session,
                reason="forged_identity_header",
                request_id=request_id,
                details={"headers": list(forged)},
            )
            raise AuthError()

        if has_duplicate_authorization_headers(raw_headers):
            _record_hub_auth_rejection(
                session,
                reason="duplicate_authorization_header",
                request_id=request_id,
            )
            raise AuthError()

        existing = getattr(request.state, "hub_actor", None)
        if isinstance(existing, HubActor):
            if existing.auth_source.audience != expected_audience:
                _record_hub_auth_rejection(
                    session,
                    reason="audience_mismatch",
                    actor_id=existing.employee_id,
                    token_id=existing.auth_source.token_id,
                    request_id=request_id,
                )
                raise AuthError()
            if req_scopes and not has_required_scopes(existing.scopes, req_scopes):
                _record_hub_auth_rejection(
                    session,
                    reason="scope_denied",
                    actor_id=existing.employee_id,
                    token_id=existing.auth_source.token_id,
                    request_id=request_id,
                    details={"required_scopes": sorted(set(req_scopes))},
                )
                raise ForbiddenError()
            return existing

        return authenticate_hub_token(
            session,
            authorization=authorization,
            headers=raw_headers,
            expected_audience=expected_audience,
            required_scopes=req_scopes,
            request_id=request_id,
            used_audit="immediate",
        )

    return _dependency


def get_hub_actor_from_mcp_context(
    context: Any,
    session: Session,
    *,
    required_scopes: Sequence[str] = (),
    expected_audience: str = AUDIENCE_HUB,
) -> HubActor:
    """Re-verify the Hub Opaque Token from an MCP tool call's request context."""

    request = getattr(getattr(context, "request_context", None), "request", None)
    if request is None:
        _record_hub_auth_rejection(session, reason="missing_mcp_request_context")
        raise AuthError()
    raw_headers = request.scope.get("headers") or ()
    authorization = _header_value(raw_headers, "authorization")
    request_id = _server_request_id(request.scope)
    return authenticate_hub_token(
        session,
        authorization=authorization,
        headers=raw_headers,
        expected_audience=expected_audience,
        required_scopes=required_scopes,
        request_id=request_id,
        used_audit="immediate",
    )
