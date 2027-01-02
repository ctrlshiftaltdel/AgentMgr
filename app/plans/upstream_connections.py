"""Core data layer for encrypted upstream OAuth connections & direct-read outcomes (#245).

Core module: never imports ``app.integrations.*``, ``app.api.*`` or
``app.tasks.*``.  No function commits or rolls back; callers own transaction
boundaries.  Evaluators are strictly pure read-only (zero UPDATE side effects).

8-level global lock order (shared across the repository):
    Company (FOR UPDATE / FOR KEY SHARE)
      -> Employee (FOR UPDATE / FOR SHARE, ORDER BY id)
      -> HubRequest -> NextcloudReadHandoff -> UpstreamOAuthConnectHandoff
      -> HubToken (ORDER BY token_id)
      -> EmployeeChannelBinding (ORDER BY id)
      -> UpstreamOAuthConnection (ORDER BY id)
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy import select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.governance.nextcloud_text_release_gate import (
    TextReleaseGate,
    is_sole_verified_nextcloud_binding,
)
from app.identity.models import EmployeeChannelBinding
from app.plans.models import (
    DIRECT_READ_OUTCOME_STATUSES,
    DIRECT_READ_REFUSED_REASON_CODES,
    UPSTREAM_OAUTH_REVOKED_REASONS,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    UpstreamOAuthConnectHandoff,
    UpstreamOAuthConnection,
)

logger = logging.getLogger(__name__)

__all__ = [
    "NEXTCLOUD_SERVICE_KEY",
    "ConnectionEvaluation",
    "begin_refresh_fence",
    "client_id_hash",
    "complete_refresh_success",
    "evaluate_connection_pinned",
    "evaluate_connection_validity",
    "evaluate_final_delivery_authorization",
    "expire_stale_connect_handoffs",
    "external_user_digest",
    "load_live_connection",
    "new_connect_handoff_id",
    "new_connection_id",
    "record_direct_read_outcome",
    "restore_refresh_unsent",
    "revoke_live_connections_for_subject",
    "touch_last_used",
    "transition_to_terminal",
]

NEXTCLOUD_SERVICE_KEY = "nextcloud"
_REVOKED_REASON_SET = frozenset(UPSTREAM_OAUTH_REVOKED_REASONS)
_REFUSED_REASON_SET = frozenset(DIRECT_READ_REFUSED_REASON_CODES)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def new_connection_id() -> str:
    return "uoc_" + secrets.token_hex(16)


def new_connect_handoff_id() -> str:
    return "ncc_" + secrets.token_hex(16)


def external_user_digest(connection_id: str, external_user_id: str) -> str:
    """Domain-separated SHA-256 bound to ``connection_id``."""
    return hashlib.sha256(
        f"uoc\x00{connection_id}\x00{external_user_id}".encode()
    ).hexdigest()


def client_id_hash(client_id: str) -> str:
    """SHA-256 digest of the OAuth client_id so raw values never enter DB rows."""
    return hashlib.sha256(f"client_id\x00{client_id}".encode()).hexdigest()


@dataclass(frozen=True)
class ConnectionEvaluation:
    """Result of a pure read-only connection authorization evaluation."""

    ok: bool
    reason_code: str | None = None
    should_transition_to: Literal["EXPIRED", "REVOKED"] | None = None
    transition_reason: str | None = None


def _binding_matches_connection(
    binding: EmployeeChannelBinding | None,
    conn: UpstreamOAuthConnection,
) -> bool:
    return (
        binding is not None
        and binding.id == conn.binding_id
        and binding.employee_id == conn.employee_id
        and binding.channel_type == "nextcloud"
        and binding.status == "active"
        and binding.verified_at is not None
        and _aware(binding.verified_at) == _aware(conn.binding_verified_at)
        and external_user_digest(conn.connection_id, binding.external_user_id)
        == conn.external_user_digest
    )


def evaluate_connection_validity(
    session: Session,
    conn: UpstreamOAuthConnection | None,
    *,
    expected_origin: str,
    expected_client_id_hash: str,
    gate: TextReleaseGate | None,
    now: datetime,
) -> ConnectionEvaluation:
    """Evaluate lifecycle, config drift, subject status and binding validity.

    Deliberately ignores ``status``, ``connection_id`` and ``rotation_version``
    so both ``ACTIVE`` and ``REFRESH_UNCERTAIN`` rows share the exact same
    expiry/drift priority check.  Zero write side effects.
    """
    if conn is None:
        return ConnectionEvaluation(ok=False, reason_code="connection_required")
    current = _aware(now)
    if current >= _aware(conn.authorized_until):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_expired",
            should_transition_to="EXPIRED",
            transition_reason="connection_expired",
        )
    if current >= _aware(conn.refresh_expires_at):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_expired",
            should_transition_to="EXPIRED",
            transition_reason="refresh_token_expired",
        )
    if (
        conn.upstream_origin != expected_origin
        or conn.client_id_hash != expected_client_id_hash
    ):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_revoked",
            should_transition_to="REVOKED",
            transition_reason="config_or_identity_drift",
        )

    company = session.scalar(
        select(Company)
        .where(Company.id == conn.company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_revoked",
            should_transition_to="REVOKED",
            transition_reason="config_or_identity_drift",
        )

    employee = session.scalar(
        select(Employee)
        .where(Employee.id == conn.employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != conn.company_id
    ):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_revoked",
            should_transition_to="REVOKED",
            transition_reason="member_deactivated",
        )

    if gate is not None:
        if (
            conn.company_id != gate.company_id
            or conn.employee_id != gate.employee_id
        ):
            return ConnectionEvaluation(
                ok=False,
                reason_code="connection_revoked",
                should_transition_to="REVOKED",
                transition_reason="config_or_identity_drift",
            )
        sole = is_sole_verified_nextcloud_binding(
            session,
            employee_id=conn.employee_id,
            test_uid=gate.test_uid,
        )
        if not _binding_matches_connection(sole, conn):
            return ConnectionEvaluation(
                ok=False,
                reason_code="connection_revoked",
                should_transition_to="REVOKED",
                transition_reason="channel_binding_changed",
            )
        return ConnectionEvaluation(ok=True)

    # Gate is disabled: still detect drifted bindings so maintenance sweeps can
    # revoke stale connections, while refusing healthy rows without revoking.
    active_bindings = session.scalars(
        select(EmployeeChannelBinding)
        .where(
            EmployeeChannelBinding.employee_id == conn.employee_id,
            EmployeeChannelBinding.channel_type == "nextcloud",
            EmployeeChannelBinding.status == "active",
        )
        .execution_options(populate_existing=True)
    ).all()
    if len(active_bindings) != 1 or not _binding_matches_connection(
        active_bindings[0], conn
    ):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_revoked",
            should_transition_to="REVOKED",
            transition_reason="channel_binding_changed",
        )
    return ConnectionEvaluation(ok=False, reason_code="direct_read_not_eligible")


def evaluate_connection_pinned(
    session: Session,
    conn: UpstreamOAuthConnection | None,
    *,
    expected_status: str,
    expected_connection_id: str,
    expected_rotation_version: int,
    expected_origin: str,
    expected_client_id_hash: str,
    gate: TextReleaseGate | None,
    now: datetime,
) -> ConnectionEvaluation:
    """Exact version-pinned check for refresh Phase 2 and pre-send hooks."""
    if conn is None or conn.connection_id != expected_connection_id:
        return ConnectionEvaluation(ok=False, reason_code="connection_required")
    if conn.status != expected_status:
        if conn.status == "EXPIRED":
            return ConnectionEvaluation(ok=False, reason_code="connection_expired")
        return ConnectionEvaluation(ok=False, reason_code="connection_revoked")
    if conn.rotation_version != expected_rotation_version:
        return ConnectionEvaluation(ok=False, reason_code="connection_revoked")
    return evaluate_connection_validity(
        session,
        conn,
        expected_origin=expected_origin,
        expected_client_id_hash=expected_client_id_hash,
        gate=gate,
        now=now,
    )


def evaluate_final_delivery_authorization(
    session: Session,
    conn: UpstreamOAuthConnection | None,
    *,
    expected_connection_id: str,
    handoff_row: NextcloudReadHandoff,
    expected_origin: str,
    expected_client_id_hash: str,
    gate: TextReleaseGate | None,
    now: datetime,
) -> ConnectionEvaluation:
    """Final delivery check shared by B2 release txn and Hub Txn 2 item 7.

    Allows a completed legal refresh rotation on the SAME ``connection_id``
    whose binding snapshot and lifecycle remain valid.  Uses real
    ``NextcloudReadHandoff`` ORM fields (no ``.service_key`` attribute exists).
    """
    if conn is None or conn.connection_id != expected_connection_id:
        return ConnectionEvaluation(ok=False, reason_code="connection_revoked")
    if conn.status == "REVOKED":
        return ConnectionEvaluation(ok=False, reason_code="connection_revoked")
    if conn.status == "EXPIRED":
        return ConnectionEvaluation(ok=False, reason_code="connection_expired")
    if conn.status != "ACTIVE":
        return ConnectionEvaluation(
            ok=False, reason_code="authorization_revoked_before_delivery"
        )

    base = evaluate_connection_validity(
        session,
        conn,
        expected_origin=expected_origin,
        expected_client_id_hash=expected_client_id_hash,
        gate=gate,
        now=now,
    )
    if not base.ok:
        return base

    if (
        conn.service_key != NEXTCLOUD_SERVICE_KEY
        or conn.company_id != handoff_row.company_id
        or conn.employee_id != handoff_row.employee_id
        or handoff_row.read_binding_id is None
        or conn.binding_id != handoff_row.read_binding_id
        or handoff_row.read_binding_verified_at is None
        or _aware(conn.binding_verified_at)
        != _aware(handoff_row.read_binding_verified_at)
    ):
        return ConnectionEvaluation(
            ok=False,
            reason_code="connection_revoked",
            should_transition_to="REVOKED",
            transition_reason="config_or_identity_drift",
        )
    return ConnectionEvaluation(ok=True)


def load_live_connection(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    service_key: str = NEXTCLOUD_SERVICE_KEY,
    for_update: bool = False,
) -> UpstreamOAuthConnection | None:
    query = (
        select(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.company_id == company_id,
            UpstreamOAuthConnection.employee_id == employee_id,
            UpstreamOAuthConnection.service_key == service_key,
            UpstreamOAuthConnection.status.in_(("ACTIVE", "REFRESH_UNCERTAIN")),
        )
        .order_by(UpstreamOAuthConnection.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if for_update:
        query = query.with_for_update()
    return session.scalar(query)


def touch_last_used(
    session: Session,
    *,
    connection_id: str,
    expected_rotation_version: int,
    now: datetime,
) -> bool:
    current = _aware(now)
    result = session.execute(
        update(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.connection_id == connection_id,
            UpstreamOAuthConnection.status == "ACTIVE",
            UpstreamOAuthConnection.rotation_version == expected_rotation_version,
        )
        .values(last_used_at=current, updated_at=current)
    )
    session.flush()
    return result.rowcount == 1


def begin_refresh_fence(
    session: Session,
    *,
    connection_id: str,
    expected_rotation_version: int,
    now: datetime,
) -> bool:
    """Phase 1 write-ahead fence: ``ACTIVE -> REFRESH_UNCERTAIN``, null ciphertexts."""
    current = _aware(now)
    result = session.execute(
        update(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.connection_id == connection_id,
            UpstreamOAuthConnection.status == "ACTIVE",
            UpstreamOAuthConnection.rotation_version == expected_rotation_version,
        )
        .values(
            status="REFRESH_UNCERTAIN",
            access_token_enc=None,
            refresh_token_enc=None,
            rotation_version=expected_rotation_version + 1,
            refresh_started_at=current,
            updated_at=current,
        )
    )
    session.flush()
    return result.rowcount == 1


def complete_refresh_success(
    session: Session,
    *,
    connection_id: str,
    expected_rotation_version: int,
    expected_refresh_seq: int,
    access_token_enc: bytes,
    refresh_token_enc: bytes,
    access_expires_at: datetime,
    refresh_expires_at: datetime,
    granted_scope: str,
    key_version: int,
    now: datetime,
) -> bool:
    """Phase 2 (200 OK): ``REFRESH_UNCERTAIN -> ACTIVE``, ``refresh_seq + 1``."""
    current = _aware(now)
    result = session.execute(
        update(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.connection_id == connection_id,
            UpstreamOAuthConnection.status == "REFRESH_UNCERTAIN",
            UpstreamOAuthConnection.rotation_version == expected_rotation_version,
            UpstreamOAuthConnection.refresh_seq == expected_refresh_seq,
        )
        .values(
            status="ACTIVE",
            access_token_enc=access_token_enc,
            refresh_token_enc=refresh_token_enc,
            access_expires_at=_aware(access_expires_at),
            refresh_expires_at=_aware(refresh_expires_at),
            granted_scope=granted_scope,
            key_version=key_version,
            rotation_version=expected_rotation_version + 1,
            refresh_seq=expected_refresh_seq + 1,
            refresh_started_at=None,
            last_refreshed_at=current,
            updated_at=current,
        )
    )
    session.flush()
    return result.rowcount == 1


def restore_refresh_unsent(
    session: Session,
    *,
    connection_id: str,
    expected_rotation_version: int,
    expected_refresh_seq: int,
    access_token_enc: bytes,
    refresh_token_enc: bytes,
    key_version: int,
    now: datetime,
) -> bool:
    """Phase 2 (definitive unsent): restore old tokens, keep ``refresh_seq``."""
    current = _aware(now)
    result = session.execute(
        update(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.connection_id == connection_id,
            UpstreamOAuthConnection.status == "REFRESH_UNCERTAIN",
            UpstreamOAuthConnection.rotation_version == expected_rotation_version,
            UpstreamOAuthConnection.refresh_seq == expected_refresh_seq,
        )
        .values(
            status="ACTIVE",
            access_token_enc=access_token_enc,
            refresh_token_enc=refresh_token_enc,
            key_version=key_version,
            rotation_version=expected_rotation_version + 1,
            refresh_started_at=None,
            updated_at=current,
        )
    )
    session.flush()
    return result.rowcount == 1


def transition_to_terminal(
    session: Session,
    *,
    connection_id: str,
    expected_status: Literal["ACTIVE", "REFRESH_UNCERTAIN"],
    expected_rotation_version: int,
    target_status: Literal["REVOKED", "EXPIRED"],
    reason: str,
    now: datetime,
) -> bool:
    """Conditionally transition a live connection to ``REVOKED`` or ``EXPIRED``."""
    if expected_status not in ("ACTIVE", "REFRESH_UNCERTAIN"):
        raise ValueError(f"invalid expected status: {expected_status!r}")
    if target_status not in ("REVOKED", "EXPIRED"):
        raise ValueError(f"invalid target status: {target_status!r}")
    if reason not in _REVOKED_REASON_SET:
        raise ValueError(f"unknown revocation reason: {reason!r}")
    current = _aware(now)
    result = session.execute(
        update(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.connection_id == connection_id,
            UpstreamOAuthConnection.status == expected_status,
            UpstreamOAuthConnection.rotation_version == expected_rotation_version,
        )
        .values(
            status=target_status,
            access_token_enc=None,
            refresh_token_enc=None,
            rotation_version=expected_rotation_version + 1,
            refresh_started_at=None,
            revoked_at=current,
            revoked_reason=reason,
            updated_at=current,
        )
    )
    session.flush()
    return result.rowcount == 1


def revoke_live_connections_for_subject(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    reason: str,
    now: datetime,
    service_key: str = NEXTCLOUD_SERVICE_KEY,
    keep_binding: EmployeeChannelBinding | None = None,
) -> int:
    """Revoke live connections for a subject inside the caller's transaction.

    Caller must already hold ``Company`` and ``Employee (FOR UPDATE)`` locks in
    the repository-wide 8-level partial order.  Connections whose binding
    snapshot still matches ``keep_binding`` (when provided) are left untouched.
    """
    if reason not in _REVOKED_REASON_SET:
        raise ValueError(f"unknown revocation reason: {reason!r}")
    rows = session.scalars(
        select(UpstreamOAuthConnection)
        .where(
            UpstreamOAuthConnection.company_id == company_id,
            UpstreamOAuthConnection.employee_id == employee_id,
            UpstreamOAuthConnection.service_key == service_key,
            UpstreamOAuthConnection.status.in_(("ACTIVE", "REFRESH_UNCERTAIN")),
        )
        .order_by(UpstreamOAuthConnection.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    current = _aware(now)
    revoked = 0
    for row in rows:
        if keep_binding is not None and _binding_matches_connection(keep_binding, row):
            continue
        effective_now = (
            current if current >= _aware(row.updated_at) else _aware(row.updated_at)
        )
        if effective_now < _aware(row.authorized_at):
            effective_now = _aware(row.authorized_at)
        changed = transition_to_terminal(
            session,
            connection_id=row.connection_id,
            expected_status=row.status,  # type: ignore[arg-type]
            expected_rotation_version=row.rotation_version,
            target_status="REVOKED",
            reason=reason,
            now=effective_now,
        )
        if changed:
            revoked += 1
    return revoked


def record_direct_read_outcome(
    session: Session,
    *,
    handoff_id: str,
    company_id: int,
    employee_id: int,
    outcome_status: str,
    payload_kind: str,
    connection_id: str | None = None,
    reason_code: str | None = None,
    content_bytes: int | None = None,
    now: datetime | None = None,
) -> NextcloudDirectReadOutcome:
    """Append one zero-body row to ``nextcloud_direct_read_outcomes``."""
    if outcome_status not in DIRECT_READ_OUTCOME_STATUSES:
        raise ValueError(f"invalid outcome_status: {outcome_status!r}")
    if outcome_status == "REFUSED" and reason_code not in _REFUSED_REASON_SET:
        raise ValueError(f"invalid refused reason_code: {reason_code!r}")
    row = NextcloudDirectReadOutcome(
        handoff_id=handoff_id,
        company_id=company_id,
        employee_id=employee_id,
        service_key=NEXTCLOUD_SERVICE_KEY,
        connection_id=connection_id,
        outcome_status=outcome_status,
        payload_kind=payload_kind,
        reason_code=reason_code,
        content_bytes=content_bytes,
        created_at=_aware(now) if now is not None else datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    return row


def expire_stale_connect_handoffs(
    session_factory: Callable[[], Session],
    *,
    limit: int = 50,
    after_id: int = 0,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Expire overdue PENDING ``ncc_...`` connect handoffs via SKIP LOCKED.

    Returns ``(expired_count, next_cursor)``.  The cursor advances strictly from
    the scanned batch (wrapping to ``0`` on EOF) so a locked or failing row
    never stalls later rows.
    """
    current = _aware(now) if now is not None else datetime.now(UTC)
    with session_factory() as scan_session:
        ids = list(
            scan_session.scalars(
                select(UpstreamOAuthConnectHandoff.id)
                .where(
                    UpstreamOAuthConnectHandoff.status == "PENDING",
                    UpstreamOAuthConnectHandoff.expires_at <= current,
                    UpstreamOAuthConnectHandoff.id > after_id,
                )
                .order_by(UpstreamOAuthConnectHandoff.id.asc())
                .limit(limit)
            ).all()
        )
    next_cursor = max(ids) if len(ids) == limit else 0
    expired = 0
    for row_id in ids:
        try:
            with session_factory() as session:
                session.execute(text("SET LOCAL lock_timeout = '500ms'"))
                row = session.scalar(
                    select(UpstreamOAuthConnectHandoff)
                    .where(UpstreamOAuthConnectHandoff.id == row_id)
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if (
                    row is None
                    or row.status != "PENDING"
                    or _aware(row.expires_at) > current
                ):
                    session.rollback()
                    continue
                row.status = "EXPIRED"
                row.reason_code = "connect_handoff_expired"
                row.settled_at = max(current, _aware(row.created_at))
                session.commit()
                expired += 1
        except SQLAlchemyError as exc:
            logger.warning(
                "connect handoff expiry skipped: %s", type(exc).__name__
            )
    return expired, next_cursor
