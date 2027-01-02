"""Data layer of the one-time Nextcloud read handoff (#229).

A read is its own record, never a write ``OnlineHandoff``.  The B2 bridge
claims it, commits, performs one governed upstream read and settles it with a
redacted projection.  A claimed handoff is never reopened.  Call arguments are
kept only while PENDING: claim, cancel and expiry clear them.  No function here
commits; callers own the transaction.

Lock order: the HubRequest row, then the handoff row.  Claim and the expiry
sweep lock handoffs only and never wait for a request afterwards.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import DispatchCapability
from app.governance.errors import GovernanceError
from app.governance.principal import GovernancePrincipal
from app.governance.read_release import released_read_refusal
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.errors import PlanError, ReadHandoffPersistenceError
from app.plans.models import (
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
)
from app.tasks.auth_source import verify_locked_auth_source
from app.tasks.errors import TaskError
from app.tasks.models import Task

if TYPE_CHECKING:
    # Annotation only: channel_routing pulls in the API layer.
    from app.identity.channel_routing import VerifiedBinding

logger = logging.getLogger(__name__)

__all__ = [
    "REQUEST_MODE",
    "ReadHandoff",
    "ReadHandoffPersistenceError",
    "binding_matches_row",
    "cancel",
    "claim",
    "create",
    "expire_stale",
    "is_expired",
    "latest_for_request",
    "load",
    "recover_stale_claimed",
    "request_cancelled",
    "require_live_origin",
    "result_access_refusal",
    "settle",
]

#: Marks a HubRequest as a one-time read in ``normalized_input["mode"]``.
REQUEST_MODE = "nextcloud_read"
TTL_SECONDS = 300
MAX_RESULT_BYTES = 16 * 1024

_ID_RE = re.compile(r"rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}")
_REASON_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RESULT_KEYS = frozenset({"schema_version", "tool", "fields", "content_location"})


@dataclass(frozen=True)
class ReadHandoff:
    handoff_id: str
    company_id: int
    employee_id: int
    requester_principal_id: str
    tool_contract_id: str
    tool_contract_version: str
    hub_tool_name: str
    upstream_tool_name: str
    mapping_version: str
    capability: str
    arguments: dict[str, Any]
    status: str
    expires_at: datetime
    task_id: str | None
    result: dict[str, Any] | None
    reason_code: str | None
    capability_row_id: int
    settled_at: datetime | None = None
    #: Set by settle(): the Hub request was already cancelled at that point.
    request_cancelled: bool = False


def _snapshot(row: NextcloudReadHandoff) -> ReadHandoff:
    return ReadHandoff(
        handoff_id=row.handoff_id,
        company_id=row.company_id,
        employee_id=row.employee_id,
        requester_principal_id=row.requester_principal_id,
        tool_contract_id=row.tool_contract_id,
        tool_contract_version=row.tool_contract_version,
        hub_tool_name=row.hub_tool_name,
        upstream_tool_name=row.upstream_tool_name,
        mapping_version=row.mapping_version,
        capability=f"{row.tool_contract_id}@{row.tool_contract_version}",
        arguments=dict(row.arguments),
        status=row.status,
        expires_at=_aware(row.expires_at),
        task_id=row.task_id,
        result=None if row.result is None else dict(row.result),
        reason_code=row.reason_code,
        capability_row_id=row.capability_row_id,
        settled_at=None if row.settled_at is None else _aware(row.settled_at),
    )


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def is_expired(handoff: ReadHandoff | NextcloudReadHandoff, now: datetime) -> bool:
    """An unsettled handoff past its deadline can no longer be used."""
    return handoff.status in {"PENDING", "CLAIMED"} and _aware(now) >= _aware(
        handoff.expires_at
    )


def _row(
    session: Session, handoff_id: str, *, lock: bool = False
) -> NextcloudReadHandoff | None:
    if not isinstance(handoff_id, str) or not _ID_RE.fullmatch(handoff_id):
        return None
    query = (
        select(NextcloudReadHandoff)
        .where(NextcloudReadHandoff.handoff_id == handoff_id)
        .execution_options(populate_existing=True)
    )
    return session.scalar(query.with_for_update() if lock else query)


def _required_row(
    session: Session, handoff_id: str, *, lock: bool = False
) -> NextcloudReadHandoff:
    row = _row(session, handoff_id, lock=lock)
    if row is None:
        raise TaskError("task_not_found", "read handoff not found")
    return row


def load(session: Session, handoff_id: str) -> ReadHandoff | None:
    row = _row(session, handoff_id)
    return None if row is None else _snapshot(row)


def _lock_request_then_row(
    session: Session, handoff_id: str
) -> tuple[HubRequest, NextcloudReadHandoff]:
    request_row_id = _required_row(session, handoff_id).request_id
    request = session.get(
        HubRequest, request_row_id, with_for_update=True, populate_existing=True
    )
    return request, _required_row(session, handoff_id, lock=True)


def _binding(
    session: Session, binding_id: int, *, lock: bool = False
) -> EmployeeChannelBinding | None:
    query = (
        select(EmployeeChannelBinding)
        .where(EmployeeChannelBinding.id == binding_id)
        .execution_options(populate_existing=True)
    )
    try:
        return session.scalar(query.with_for_update(read=True) if lock else query)
    except SQLAlchemyError:
        # The driver error text carries the binding id; drop it, preserving DB class.
        raise ReadHandoffPersistenceError(
            "binding_lookup_failed", "channel binding check failed"
        ) from None


def _identity_digest(handoff_id: str, external_user_id: str) -> str:
    # Mixed with the handoff id so rows cannot be correlated by identity.
    return hashlib.sha256(
        f"{handoff_id}\x00{external_user_id}".encode()
    ).hexdigest()


def _binding_unchanged(
    binding: EmployeeChannelBinding | None,
    *,
    row: NextcloudReadHandoff,
    verified_at: datetime | None,
    digest: str | None,
) -> bool:
    return (
        binding is not None
        and binding.channel_type == "nextcloud"
        and binding.status == "active"
        and binding.employee_id == row.employee_id
        and binding.verified_at is not None
        and verified_at is not None
        and _aware(binding.verified_at) == _aware(verified_at)
        and _identity_digest(row.handoff_id, binding.external_user_id) == digest
    )


def binding_matches_row(
    binding: EmployeeChannelBinding | None,
    *,
    row: NextcloudReadHandoff,
) -> bool:
    """True when ``binding`` still matches the ORM row's recorded claim evidence."""
    return _binding_unchanged(
        binding,
        row=row,
        verified_at=row.read_binding_verified_at,
        digest=row.read_binding_digest,
    )


def result_access_refusal(
    session: Session,
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    task_id: str | None,
) -> str | None:
    """Why the content of a consumed read must be withheld now, or None.

    Covers what ``require_live_origin`` does not: the requester's Nextcloud
    binding and the active ``polset_nextcloud`` policy.
    """
    row = _row(session, handoff_id)
    if row is None or row.read_binding_id is None:
        return "identity_unverified"
    # Only the binding that performed the read counts.  A rebind renews
    # verified_at and therefore never restores an earlier result.
    if not _binding_unchanged(
        _binding(session, row.read_binding_id),
        row=row,
        verified_at=row.read_binding_verified_at,
        digest=row.read_binding_digest,
    ):
        return "identity_unverified"
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id, Task.company_id == row.company_id)
        .execution_options(populate_existing=True)
    )
    if task is None:
        return "resource_scope_denied"
    return released_read_refusal(
        session,
        actor=actor,
        capability=f"{row.tool_contract_id}@{row.tool_contract_version}",
        tool_name=row.upstream_tool_name,
        data_classifications=tuple(
            task.resource_scope.get("data_classifications") or ()
        ),
    )


def latest_for_request(session: Session, *, request_row_id: int) -> ReadHandoff | None:
    row = session.scalar(
        select(NextcloudReadHandoff)
        .where(NextcloudReadHandoff.request_id == request_row_id)
        .order_by(NextcloudReadHandoff.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    return None if row is None else _snapshot(row)


def create(
    session: Session,
    *,
    request: HubRequest,
    capability: DispatchCapability,
    arguments: Mapping[str, Any],
    now: datetime | None = None,
) -> ReadHandoff:
    """Open a PENDING handoff for a request the caller has already authorized."""
    current = now or datetime.now(UTC)
    if request.requester_employee_id is None:
        raise TaskError("identity_unverified", "request has no employee requester")
    row = NextcloudReadHandoff(
        # Hex: the ID must start alphanumeric (migration 0030 CHECK and _ID_RE).
        handoff_id="rdh_" + secrets.token_hex(24),
        status="PENDING",
        company_id=request.company_id,
        request_id=request.id,
        employee_id=request.requester_employee_id,
        requester_principal_id=request.requester_principal_id,
        capability_row_id=capability.id,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        hub_tool_name=capability.hub_tool_name,
        upstream_tool_name=capability.upstream_tool_name,
        mapping_version=capability.mapping_version,
        arguments=dict(arguments),
        created_at=current,
        expires_at=current + timedelta(seconds=TTL_SECONDS),
    )
    session.add(row)
    request.status = "in_progress"
    request.updated_at = current
    try:
        session.flush()
    except SQLAlchemyError:
        # Statement parameters and driver details carry the call arguments.
        raise TaskError(
            "task_guard_rejected", "read handoff could not be recorded"
        ) from None
    return _snapshot(row)


def require_live_origin(
    session: Session,
    *,
    handoff_id: str,
    actor: GovernancePrincipal | None = None,
    now: datetime | None = None,
) -> None:
    """Refuse unless the Hub authorization that created the request is live.

    With an ``actor``, also refuse anyone but the requester.  Tool publication,
    RBAC and PDP checks stay with the caller.
    """
    row = _required_row(session, handoff_id)
    if actor is not None:
        try:
            actor.require_active()
        except GovernanceError as exc:
            raise TaskError("identity_unverified", "actor is not active") from exc
        if (
            actor.principal_type != "person"
            or actor.company_id != row.company_id
            or actor.employee_id != row.employee_id
            or actor.principal_id != row.requester_principal_id
        ):
            raise PlanError("identity_mismatch", "handoff belongs to someone else")
    request = session.get(HubRequest, row.request_id, populate_existing=True)
    token_id = request.source_token_id
    binding_id = request.source_channel_binding_id
    if (token_id is None) == (binding_id is None):
        raise TaskError("identity_unverified", "request authorization is missing")
    origin: dict[str, Any] = {
        "company_id": row.company_id,
        "employee_id": row.employee_id,
        "required_scopes": ["hub.read"],
    }
    if token_id is not None:
        source = session.get(HubToken, token_id, populate_existing=True)
        origin.update(
            source_kind="hub_token",
            token_id=token_id,
            audience="hub",
            scopes=list(source.scopes) if source is not None else [],
        )
    else:
        source = session.get(
            EmployeeChannelBinding, binding_id, populate_existing=True
        )
        origin.update(
            source_kind="channel_binding",
            channel_binding_id=binding_id,
            channel_type=source.channel_type if source is not None else "unknown",
            scopes=["hub.read"],
        )
    verify_locked_auth_source(
        session,
        task_company_id=row.company_id,
        task_requester_employee_id=row.employee_id,
        auth_source=origin,
        locked_row=source,
        required_scopes=("hub.read",),
        now=now,
    )


def claim(
    session: Session,
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    binding: VerifiedBinding | None,
    now: datetime | None = None,
) -> ReadHandoff:
    """Consume the handoff.  Commit before calling upstream.

    ``binding`` is the one that authenticated ``actor``; it is recorded.
    """
    current = now or datetime.now(UTC)
    if actor is None:
        raise TaskError("identity_unverified", "claim requires a verified actor")
    # The row lock serializes concurrent claims.
    row = _required_row(session, handoff_id, lock=True)
    require_live_origin(session, handoff_id=handoff_id, actor=actor, now=current)
    if row.status != "PENDING":
        raise PlanError("handoff_closed", "read handoff was already used or closed")
    if current >= _aware(row.expires_at):
        raise PlanError("handoff_expired", "read handoff has expired")
    if binding is None:
        raise TaskError("identity_unverified", "claim requires a channel binding")
    digest = _identity_digest(row.handoff_id, binding.external_user_id)
    # Shared lock: an unbind or rebind cannot slip in before the claim commits.
    if not _binding_unchanged(
        _binding(session, binding.binding_id, lock=True),
        row=row,
        verified_at=binding.verified_at,
        digest=digest,
    ):
        raise TaskError("identity_unverified", "channel binding is no longer valid")
    claimed = replace(_snapshot(row), status="CLAIMED")
    row.status = "CLAIMED"
    row.claimed_at = current
    row.arguments = {}
    row.read_binding_id = binding.binding_id
    row.read_binding_verified_at = binding.verified_at
    row.read_binding_digest = digest
    try:
        session.flush()
    except SQLAlchemyError:
        # As above: never let the parameters reach a log; keep DB class distinct.
        raise ReadHandoffPersistenceError(
            "claim_persistence_failed", "claim could not be recorded"
        ) from None
    return claimed


def _checked_result(result: Any, *, tool: str) -> dict[str, Any]:
    if (
        not isinstance(result, Mapping)
        or set(result) != _RESULT_KEYS
        or result["schema_version"] != 1
        or result["tool"] != tool
        or result["content_location"] != "trusted_page_only"
        or not isinstance(result["fields"], Mapping)
    ):
        raise PlanError("invalid_request", "result is not a read projection")
    encoded = json.dumps(dict(result), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
        raise PlanError("invalid_request", "read projection is too large")
    return json.loads(encoded)


def settle(
    session: Session,
    *,
    handoff_id: str,
    status: str,
    task_id: str | None,
    result: Mapping[str, Any] | None,
    reason_code: str | None,
    now: datetime | None = None,
) -> ReadHandoff:
    """Record the end of a claimed read and close its Hub request.

    A late settlement is accepted.  If the request was cancelled meanwhile it
    stays cancelled and the projection is checked but not stored.
    """
    current = now or datetime.now(UTC)
    request, row = _lock_request_then_row(session, handoff_id)
    if row.status != "CLAIMED":
        raise PlanError("handoff_closed", "read handoff is not claimed")
    if status not in {"COMPLETED", "FAILED"}:
        raise PlanError("invalid_request", "unknown settlement status")
    if reason_code is not None and not _REASON_RE.fullmatch(reason_code):
        raise PlanError("invalid_request", "invalid reason code")
    if task_id is not None:
        task = session.scalar(
            select(Task)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        )
        if (
            task is None
            or task.company_id != row.company_id
            or task.requester_employee_id != row.employee_id
            or (status == "COMPLETED" and task.state != "succeeded")
        ):
            raise PlanError("invalid_request", "task does not prove this read")
    if status == "COMPLETED":
        if task_id is None or reason_code is not None:
            raise PlanError("invalid_request", "completion requires a task")
        projection = _checked_result(result, tool=row.upstream_tool_name)
        if request.status != "cancelled":
            row.result = projection
    elif result is not None or reason_code is None:
        raise PlanError("invalid_request", "a failure carries only a reason code")
    row.status = status
    row.task_id = task_id
    row.reason_code = reason_code
    row.settled_at = current
    if request.status == "in_progress":
        request.status = "completed" if status == "COMPLETED" else "failed"
        request.updated_at = current
    session.flush()
    return replace(_snapshot(row), request_cancelled=request.status == "cancelled")


def request_cancelled(session: Session, *, handoff_id: str) -> bool:
    """Whether the Hub request is cancelled, waiting for a cancel in progress."""
    request, _ = _lock_request_then_row(session, handoff_id)
    return request.status == "cancelled"


def cancel(
    session: Session, *, handoff_id: str, expired: bool = False, now: datetime | None = None
) -> bool:
    """Close a PENDING handoff.  Returns False if it was already consumed."""
    _, row = _lock_request_then_row(session, handoff_id)
    if row.status != "PENDING":
        return False
    row.status = "EXPIRED" if expired else "CANCELLED"
    row.arguments = {}
    row.settled_at = now or datetime.now(UTC)
    session.flush()
    return True


def expire_stale(
    session: Session, *, company_id: int | None, now: datetime | None = None
) -> int:
    """Expire unused handoffs past their deadline, which clears their arguments.

    ``company_id=None`` covers every company and is for the Hub's idle sweep.
    Rows another transaction holds are skipped.
    """
    current = now or datetime.now(UTC)
    query = (
        select(NextcloudReadHandoff)
        .where(
            NextcloudReadHandoff.status == "PENDING",
            NextcloudReadHandoff.expires_at <= current,
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if company_id is not None:
        query = query.where(NextcloudReadHandoff.company_id == company_id)
    rows = session.scalars(query).all()
    for row in rows:
        row.status = "EXPIRED"
        row.arguments = {}
        row.settled_at = current
    session.flush()
    return len(rows)


def _is_direct_read_request(request: HubRequest) -> bool:
    raw = request.normalized_input
    return isinstance(raw, Mapping) and raw.get("direct_read") is True


def recover_stale_claimed(
    session_factory: Callable[[], Session],
    *,
    company_id: int | None = None,
    claimed_timeout_seconds: int = 180,
    after_request_id: int = 0,
    limit: int = 50,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Converge stale CLAIMED direct-read handoffs via non-blocking SKIP LOCKED.

    Returns ``(recovered_count, next_cursor)``.  The cursor advances strictly
    from the scanned batch (wrapping to ``0`` on EOF) so a locked or failing
    row never stalls later rows.
    """
    current = _aware(now) if now is not None else datetime.now(UTC)
    cutoff = current - timedelta(seconds=claimed_timeout_seconds)
    with session_factory() as scan_session:
        scan_query = (
            select(
                HubRequest.id,
                NextcloudReadHandoff.handoff_id,
                NextcloudReadHandoff.company_id,
                NextcloudReadHandoff.employee_id,
            )
            .join(
                NextcloudReadHandoff,
                NextcloudReadHandoff.request_id == HubRequest.id,
            )
            .where(
                HubRequest.source == "hub_mcp",
                text(
                    "COALESCE("
                    "jsonb_typeof(requests.normalized_input -> 'direct_read') = 'boolean' "
                    "AND (requests.normalized_input -> 'direct_read') = 'true'::jsonb, "
                    "false) IS TRUE"
                ),
                NextcloudReadHandoff.status == "CLAIMED",
                NextcloudReadHandoff.claimed_at <= cutoff,
                HubRequest.id > after_request_id,
            )
            .order_by(HubRequest.id.asc())
            .limit(limit)
        )
        if company_id is not None:
            scan_query = scan_query.where(NextcloudReadHandoff.company_id == company_id)
        candidates = scan_session.execute(scan_query).all()
        scan_session.rollback()

    if not candidates:
        return 0, 0
    next_cursor = max(row[0] for row in candidates) if len(candidates) == limit else 0
    recovered = 0
    for req_row_id, handoff_id, cand_company_id, cand_employee_id in candidates:
        with session_factory() as session:
            try:
                session.execute(text("SET LOCAL lock_timeout = '500ms'"))
                company = session.scalar(
                    select(Company)
                    .where(Company.id == cand_company_id)
                    .with_for_update(read=True, key_share=True, skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if company is None:
                    session.rollback()
                    continue
                employee = session.scalar(
                    select(Employee)
                    .where(
                        Employee.id == cand_employee_id,
                        Employee.company_id == cand_company_id,
                    )
                    .with_for_update(read=True, skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if employee is None:
                    session.rollback()
                    continue
                request = session.scalar(
                    select(HubRequest)
                    .where(
                        HubRequest.id == req_row_id,
                        HubRequest.company_id == cand_company_id,
                    )
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if request is None:
                    session.rollback()
                    continue
                handoff = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(
                        NextcloudReadHandoff.handoff_id == handoff_id,
                        NextcloudReadHandoff.request_id == req_row_id,
                    )
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if (
                    handoff is None
                    or handoff.status != "CLAIMED"
                    or handoff.claimed_at is None
                    or _aware(handoff.claimed_at) > cutoff
                    or request.source != "hub_mcp"
                    or not _is_direct_read_request(request)
                    or handoff.upstream_tool_name
                    not in {"files_list", "files_search", "files_read"}
                ):
                    session.rollback()
                    continue
                if request.status == "in_progress":
                    reason = "read_interrupted_timeout"
                    request.status = "failed"
                    request.updated_at = current
                elif request.status == "cancelled":
                    reason = "read_interrupted_after_cancel"
                else:
                    session.rollback()
                    continue
                handoff.status = "FAILED"
                handoff.reason_code = reason
                handoff.settled_at = current
                session.flush()
                existing_outcome = session.scalar(
                    select(NextcloudDirectReadOutcome.id)
                    .where(NextcloudDirectReadOutcome.handoff_id == handoff.handoff_id)
                    .execution_options(populate_existing=True)
                )
                if existing_outcome is None:
                    session.add(
                        NextcloudDirectReadOutcome(
                            handoff_id=handoff.handoff_id,
                            company_id=handoff.company_id,
                            employee_id=handoff.employee_id,
                            service_key="nextcloud",
                            connection_id=None,
                            outcome_status="OUTCOME_UNKNOWN",
                            payload_kind=handoff.upstream_tool_name,
                            reason_code=reason,
                            content_bytes=None,
                            created_at=current,
                        )
                    )
                    session.flush()
                session.commit()
                recovered += 1
            except SQLAlchemyError as exc:
                session.rollback()
                logger.warning(
                    "recover_stale_claimed skipped row: %s", type(exc).__name__
                )
    return recovered, next_cursor
