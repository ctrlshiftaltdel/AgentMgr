"""Core data layer for authorized Nextcloud read deliveries (#245).

Core module: never imports ``app.integrations.*``, ``app.tasks.connectors.*``,
``app.api.*``, ``app.governance.nextcloud_policy`` or
``app.governance.nextcloud_catalog``.  No function commits or rolls back;
callers own transaction boundaries.  All ``SQLAlchemyError`` exceptions are
scrubbed so raw payloads or SQL parameters never escape into logs or callers.

Lock order (8-level global partial order):
    Company (FOR KEY SHARE)
      -> Employee (FOR SHARE)
      -> HubRequest (FOR UPDATE)
      -> NextcloudReadHandoff (FOR UPDATE)
      -> HubToken (FOR SHARE)
      -> EmployeeChannelBinding (FOR SHARE)

``purge_expired`` locks ``nextcloud_read_deliveries`` rows only with
``FOR UPDATE SKIP LOCKED`` and never reverse-locks requests or handoffs.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.errors import GovernanceError
from app.governance.nextcloud_text_release_gate import (
    DELIVERY_UPSTREAM_TOOLS,
    TextReleaseGate,
    is_dedicated_readonly_token,
    is_sole_verified_nextcloud_binding,
)
from app.governance.principal import (
    PrincipalResolutionError,
    resolve_employee_principal,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans import read_handoffs
from app.plans.errors import PlanError
from app.plans.models import (
    DECLINED_REASON_CODE,
    DELIVERY_PAYLOAD_KINDS,
    DELIVERY_STATUSES,
    REFUSED_REASON_CODES,
    HubRequest,
    NextcloudReadDelivery,
    NextcloudReadHandoff,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = [
    "CONSENT_TTL_SECONDS",
    "DECLINED_REASON_CODE",
    "DELIVERY_PAYLOAD_KINDS",
    "DELIVERY_STATUSES",
    "DELIVERY_TOTAL_WINDOW_SECONDS",
    "MAX_CANONICAL_PAYLOAD_BYTES",
    "REFUSED_REASON_CODES",
    "DeliveryConsentError",
    "ReadDelivery",
    "consent_expires_at",
    "delivery_expires_at",
    "is_task_succeeded",
    "load_by_handoff",
    "purge_expired",
    "record_approved",
    "record_declined",
    "record_refused",
]

CONSENT_TTL_SECONDS = 120
DELIVERY_TOTAL_WINDOW_SECONDS = 300
MAX_CANONICAL_PAYLOAD_BYTES = 65_536

_REFUSED_SET: frozenset[str] = frozenset(REFUSED_REASON_CODES)
_REQUIRED_SCOPES_LIST = ["hub.read"]


class DeliveryConsentError(Exception):
    """Typed refusal for consent persistence (never carries raw payloads)."""

    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ReadDelivery:
    handoff_id: str
    payload_kind: str
    status: str
    payload: dict[str, Any] | None
    reason_code: str | None
    content_bytes: int
    created_at: datetime
    expires_at: datetime | None
    purged_at: datetime | None


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def consent_expires_at(settled_at: datetime) -> datetime:
    """Single absolute deadline shared by Hub derivation and B2 memory store."""
    return _aware(settled_at) + timedelta(seconds=CONSENT_TTL_SECONDS)


def delivery_expires_at(settled_at: datetime) -> datetime:
    """Total online delivery ceiling measured from ``handoff.settled_at``."""
    return _aware(settled_at) + timedelta(seconds=DELIVERY_TOTAL_WINDOW_SECONDS)


def _snapshot(row: NextcloudReadDelivery) -> ReadDelivery:
    return ReadDelivery(
        handoff_id=row.handoff_id,
        payload_kind=row.payload_kind,
        status=row.status,
        payload=None if row.payload is None else dict(row.payload),
        reason_code=row.reason_code,
        content_bytes=row.content_bytes,
        created_at=_aware(row.created_at),
        expires_at=None if row.expires_at is None else _aware(row.expires_at),
        purged_at=None if row.purged_at is None else _aware(row.purged_at),
    )


def _parse_permission_triple(raw: Any) -> tuple[str, str, str] | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    for sep in ("/", ":"):
        if sep in text:
            parts = text.split(sep)
            if len(parts) == 3 and all(p.strip() for p in parts):
                return (parts[0].strip(), parts[1].strip(), parts[2].strip())
            return None
    return None


def _rbac_allows(
    required_permissions: list[str] | None,
    effective_permissions: frozenset[tuple[str, str, str]],
) -> bool:
    if not required_permissions:
        return True
    for raw in required_permissions:
        triple = _parse_permission_triple(raw)
        if triple is None or triple not in effective_permissions:
            return False
    return True


def is_task_succeeded(
    session: Session,
    *,
    task_id: str | None,
    company_id: int,
    employee_id: int,
) -> bool:
    """Freshly verify that ``task_id`` belongs to the caller and succeeded."""
    if not task_id:
        return False
    try:
        task = session.scalar(
            select(Task)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        )
    except SQLAlchemyError:
        return False
    return (
        task is not None
        and task.company_id == company_id
        and task.requester_employee_id == employee_id
        and task.state == "succeeded"
    )


def load_by_handoff(session: Session, handoff_id: str) -> ReadDelivery | None:
    """Load the delivery record for ``handoff_id`` freshly, or ``None``."""
    if not isinstance(handoff_id, str) or not handoff_id:
        return None
    try:
        row = session.scalar(
            select(NextcloudReadDelivery)
            .where(NextcloudReadDelivery.handoff_id == handoff_id)
            .execution_options(populate_existing=True)
        )
    except SQLAlchemyError:
        raise TaskError("task_guard_rejected", "delivery lookup failed") from None
    return None if row is None else _snapshot(row)


def _lock_request_and_handoff(
    session: Session, handoff_id: str
) -> tuple[HubRequest, NextcloudReadHandoff]:
    if not isinstance(handoff_id, str) or not handoff_id:
        raise DeliveryConsentError(403, "consent_denied")
    try:
        meta = session.execute(
            select(
                NextcloudReadHandoff.request_id,
                NextcloudReadHandoff.company_id,
                NextcloudReadHandoff.employee_id,
            )
            .where(NextcloudReadHandoff.handoff_id == handoff_id)
            .execution_options(populate_existing=True)
        ).one_or_none()
        if meta is None:
            raise DeliveryConsentError(403, "consent_denied")
        request_row_id, company_id, employee_id = meta
        session.scalar(
            select(Company)
            .where(Company.id == company_id)
            .with_for_update(read=True, key_share=True)
            .execution_options(populate_existing=True)
        )
        session.scalar(
            select(Employee)
            .where(Employee.id == employee_id, Employee.company_id == company_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        request = session.scalar(
            select(HubRequest)
            .where(HubRequest.id == request_row_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        handoff = session.scalar(
            select(NextcloudReadHandoff)
            .where(NextcloudReadHandoff.handoff_id == handoff_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    except DeliveryConsentError:
        raise
    except SQLAlchemyError:
        raise DeliveryConsentError(403, "consent_denied") from None
    if request is None or handoff is None:
        raise DeliveryConsentError(403, "consent_denied")
    return request, handoff


def _lock_binding_and_token_share(
    session: Session,
    *,
    binding_id: int,
    token_id: int,
) -> tuple[EmployeeChannelBinding | None, HubToken | None]:
    # 8-level global order: HubToken (FOR SHARE) before EmployeeChannelBinding (FOR SHARE).
    try:
        token = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == token_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        binding = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == binding_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    except SQLAlchemyError:
        raise DeliveryConsentError(403, "consent_denied") from None
    return binding, token


def _catalog_allows_handoff(
    session: Session,
    *,
    handoff: NextcloudReadHandoff,
    effective_permissions: frozenset[tuple[str, str, str]],
) -> bool:
    try:
        cap_row = session.scalar(
            select(DispatchCapability)
            .join(
                DispatchService,
                DispatchService.id == DispatchCapability.service_id,
            )
            .join(
                DispatchServiceCompany,
                DispatchServiceCompany.service_id == DispatchService.id,
            )
            .join(
                DispatchCapabilityCompany,
                DispatchCapabilityCompany.capability_id == DispatchCapability.id,
            )
            .where(
                DispatchCapability.id == handoff.capability_row_id,
                DispatchCapability.lifecycle_status == "PUBLISHED",
                DispatchService.lifecycle_status == "PUBLISHED",
                DispatchServiceCompany.company_id == handoff.company_id,
                DispatchCapabilityCompany.company_id == handoff.company_id,
            )
            .execution_options(populate_existing=True)
        )
    except SQLAlchemyError:
        return False
    if cap_row is None:
        return False
    return _rbac_allows(cap_row.required_permissions, effective_permissions)


def _check_consent_common(
    session: Session,
    *,
    request: HubRequest,
    handoff: NextcloudReadHandoff,
    payload_kind: str,
    gate: TextReleaseGate | None,
    current: datetime,
) -> Any:
    """Enforce locked consent checks (a)(b)(c)(d)(e)(f)(g)(j) + task succeeded."""
    # (b) Handoff completion and recorded evidence shape.
    if (
        handoff.status != "COMPLETED"
        or handoff.settled_at is None
        or handoff.task_id is None
        or handoff.read_binding_id is None
        or handoff.read_binding_verified_at is None
        or handoff.read_binding_digest is None
        or handoff.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
        or handoff.upstream_tool_name != payload_kind
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # (c) Defensive check against cancelled request state.
    if request.status == "cancelled":
        raise DeliveryConsentError(409, "request_cancelled")

    # (a) Consent confirmation absolute deadline (settled_at + 120s).
    if current >= consent_expires_at(handoff.settled_at):
        raise DeliveryConsentError(410, "consent_expired")

    # (d) 6-variable sandbox gate must be enabled and match this request.
    if (
        gate is None
        or handoff.company_id != gate.company_id
        or handoff.employee_id != gate.employee_id
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # (e) Fresh active company & employee before resolving principal.
    if (
        request.source_channel_binding_id is not None
        or request.source_token_id is None
    ):
        raise DeliveryConsentError(403, "consent_denied")

    company = session.scalar(
        select(Company)
        .where(Company.id == handoff.company_id)
        .execution_options(populate_existing=True)
    )
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == handoff.employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        company is None
        or company.status != "active"
        or employee is None
        or employee.status != "active"
        or employee.company_id != handoff.company_id
    ):
        raise DeliveryConsentError(403, "consent_denied")

    try:
        actor = resolve_employee_principal(
            session,
            employee_id=handoff.employee_id,
            identity_assurance="verified_signed_token",
            principal_type="person",
        )
    except (PrincipalResolutionError, GovernanceError, SQLAlchemyError):
        raise DeliveryConsentError(403, "consent_denied") from None
    if actor.principal_id != handoff.requester_principal_id:
        raise DeliveryConsentError(403, "consent_denied")

    # Lock binding then token FOR SHARE (consistent global lock order).
    locked_binding, locked_token = _lock_binding_and_token_share(
        session,
        binding_id=handoff.read_binding_id,
        token_id=request.source_token_id,
    )

    # (f) Exact dedicated read-only Hub token.
    if not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=request.source_token_id,
        source_channel_binding_id=request.source_channel_binding_id,
        now=current,
        locked_row=locked_token,
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # (g) Sole active verified Nextcloud binding matching recorded read evidence.
    sole_binding = is_sole_verified_nextcloud_binding(
        session,
        employee_id=handoff.employee_id,
        test_uid=gate.test_uid,
    )
    if (
        sole_binding is None
        or locked_binding is None
        or sole_binding.id != locked_binding.id
        or not read_handoffs.binding_matches_row(locked_binding, row=handoff)
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # Explicit task.state == 'succeeded' check.
    if not is_task_succeeded(
        session,
        task_id=handoff.task_id,
        company_id=handoff.company_id,
        employee_id=handoff.employee_id,
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # (j) No existing delivery row for this handoff.
    existing = session.scalar(
        select(NextcloudReadDelivery.id)
        .where(NextcloudReadDelivery.handoff_id == handoff.handoff_id)
        .execution_options(populate_existing=True)
    )
    if existing is not None:
        raise DeliveryConsentError(403, "consent_denied")

    return actor


def record_refused(
    session: Session,
    *,
    handoff_id: str,
    payload_kind: str,
    reason_code: str,
    now: datetime | None = None,
) -> ReadDelivery:
    """Persist a ``REFUSED`` delivery record (no payload, ``content_bytes=0``)."""
    if payload_kind not in DELIVERY_PAYLOAD_KINDS:
        raise PlanError("invalid_request", "invalid delivery payload kind")
    if reason_code not in _REFUSED_SET:
        raise PlanError("invalid_request", "invalid delivery reason code")
    current = _aware(now) if now is not None else datetime.now(UTC)
    row = NextcloudReadDelivery(
        handoff_id=handoff_id,
        payload_kind=payload_kind,
        status="REFUSED",
        payload=None,
        reason_code=reason_code,
        content_bytes=0,
        created_at=current,
        expires_at=None,
        purged_at=None,
    )
    session.add(row)
    try:
        session.flush()
    except SQLAlchemyError:
        raise PlanError(
            "invalid_request", "refused delivery could not be recorded"
        ) from None
    return _snapshot(row)


def record_approved(
    session: Session,
    *,
    handoff_id: str,
    payload_kind: str,
    payload: Mapping[str, Any],
    content_bytes: int,
    gate: TextReleaseGate | None,
    now: datetime | None = None,
) -> ReadDelivery:
    """Lock, re-verify all 10 checks (a)-(j), and insert ``AVAILABLE``."""
    if (
        payload_kind not in DELIVERY_PAYLOAD_KINDS
        or not isinstance(payload, Mapping)
        or isinstance(content_bytes, bool)
        or not isinstance(content_bytes, int)
        or content_bytes < 1
        or content_bytes > MAX_CANONICAL_PAYLOAD_BYTES
    ):
        raise DeliveryConsentError(403, "consent_denied")

    current = _aware(now) if now is not None else datetime.now(UTC)
    request, handoff = _lock_request_and_handoff(session, handoff_id)
    actor = _check_consent_common(
        session,
        request=request,
        handoff=handoff,
        payload_kind=payload_kind,
        gate=gate,
        current=current,
    )

    # (h) Published capability in company and RBAC still allows requester.
    if not _catalog_allows_handoff(
        session,
        handoff=handoff,
        effective_permissions=actor.effective_permissions,
    ):
        raise DeliveryConsentError(403, "consent_denied")

    # (i) Live origin & active policy refusal check.
    try:
        read_handoffs.require_live_origin(
            session, handoff_id=handoff.handoff_id, actor=actor, now=current
        )
        refusal = read_handoffs.result_access_refusal(
            session,
            handoff_id=handoff.handoff_id,
            actor=actor,
            task_id=handoff.task_id,
        )
    except (TaskError, PlanError, GovernanceError, SQLAlchemyError):
        raise DeliveryConsentError(403, "consent_denied") from None
    if refusal is not None:
        raise DeliveryConsentError(403, "consent_denied")

    settled_at = _aware(handoff.settled_at)  # guaranteed non-None by check (b)
    created_at = current if current >= settled_at else settled_at
    expires_at = delivery_expires_at(settled_at)

    row = NextcloudReadDelivery(
        handoff_id=handoff.handoff_id,
        payload_kind=payload_kind,
        status="AVAILABLE",
        payload=dict(payload),
        reason_code=None,
        content_bytes=content_bytes,
        created_at=created_at,
        expires_at=expires_at,
        purged_at=None,
    )
    session.add(row)
    try:
        session.flush()
    except SQLAlchemyError:
        raise PlanError(
            "invalid_request", "delivery could not be recorded"
        ) from None
    return _snapshot(row)


def record_declined(
    session: Session,
    *,
    handoff_id: str,
    payload_kind: str,
    gate: TextReleaseGate | None,
    now: datetime | None = None,
) -> ReadDelivery:
    """Lock, re-verify subset (a)(b)(c)(d)(e)(f)(g)(j) + task, insert ``DECLINED``."""
    if payload_kind not in DELIVERY_PAYLOAD_KINDS:
        raise DeliveryConsentError(403, "consent_denied")

    current = _aware(now) if now is not None else datetime.now(UTC)
    request, handoff = _lock_request_and_handoff(session, handoff_id)
    _check_consent_common(
        session,
        request=request,
        handoff=handoff,
        payload_kind=payload_kind,
        gate=gate,
        current=current,
    )

    row = NextcloudReadDelivery(
        handoff_id=handoff.handoff_id,
        payload_kind=payload_kind,
        status="DECLINED",
        payload=None,
        reason_code=DECLINED_REASON_CODE,
        content_bytes=0,
        created_at=current,
        expires_at=None,
        purged_at=None,
    )
    session.add(row)
    try:
        session.flush()
    except SQLAlchemyError:
        raise PlanError(
            "invalid_request", "declined delivery could not be recorded"
        ) from None
    return _snapshot(row)


def _should_purge_available(
    session: Session,
    *,
    delivery: NextcloudReadDelivery,
    current: datetime,
) -> str | None:
    """Return ``'EXPIRED'``, ``'PURGED'`` or ``None`` (unlocked reference reads)."""
    if delivery.expires_at is not None and current >= _aware(delivery.expires_at):
        return "EXPIRED"

    handoff = session.scalar(
        select(NextcloudReadHandoff)
        .where(NextcloudReadHandoff.handoff_id == delivery.handoff_id)
        .execution_options(populate_existing=True)
    )
    if (
        handoff is None
        or handoff.status != "COMPLETED"
        or handoff.task_id is None
        or handoff.read_binding_id is None
    ):
        return "PURGED"

    request = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == handoff.request_id)
        .execution_options(populate_existing=True)
    )
    if (
        request is None
        or request.status == "cancelled"
        or request.source_channel_binding_id is not None
        or request.source_token_id is None
    ):
        return "PURGED"

    if not is_task_succeeded(
        session,
        task_id=handoff.task_id,
        company_id=handoff.company_id,
        employee_id=handoff.employee_id,
    ):
        return "PURGED"

    token = session.scalar(
        select(HubToken)
        .where(HubToken.token_id == request.source_token_id)
        .execution_options(populate_existing=True)
    )
    if (
        token is None
        or token.company_id != handoff.company_id
        or token.employee_id != handoff.employee_id
        or token.audience != "hub"
        or token.revoked_at is not None
        or _aware(token.expires_at) <= current
        or not isinstance(token.scopes, list)
        or list(token.scopes) != _REQUIRED_SCOPES_LIST
    ):
        return "PURGED"

    binding = session.scalar(
        select(EmployeeChannelBinding)
        .where(EmployeeChannelBinding.id == handoff.read_binding_id)
        .execution_options(populate_existing=True)
    )
    if not read_handoffs.binding_matches_row(binding, row=handoff):
        return "PURGED"

    company = session.scalar(
        select(Company)
        .where(Company.id == handoff.company_id)
        .execution_options(populate_existing=True)
    )
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == handoff.employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        company is None
        or company.status != "active"
        or employee is None
        or employee.status != "active"
        or employee.company_id != handoff.company_id
    ):
        return "PURGED"

    return None


def purge_expired(session: Session, *, now: datetime | None = None) -> int:
    """Clear payloads of expired or invalidated ``AVAILABLE`` deliveries.

    Uses ``FOR UPDATE SKIP LOCKED`` on ``nextcloud_read_deliveries`` only and
    performs unlocked reads of referenced tables so lock ordering never
    conflicts with ``POST /consent``.
    """
    current = _aware(now) if now is not None else datetime.now(UTC)
    try:
        rows = session.scalars(
            select(NextcloudReadDelivery)
            .where(NextcloudReadDelivery.status == "AVAILABLE")
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        ).all()
        purged = 0
        for row in rows:
            target = _should_purge_available(session, delivery=row, current=current)
            if target is None:
                continue
            created = _aware(row.created_at)
            row.status = target
            row.payload = None
            row.purged_at = current if current >= created else created
            purged += 1
        session.flush()
    except SQLAlchemyError:
        raise TaskError("task_guard_rejected", "delivery purge failed") from None
    return purged
