"""Application services for three-layer deduplication (Issue #168 / P1D-1).

Enforces the cross-table lock ordering defined in ``docs/HUB_EVOLUTION_DESIGN.md``:

    Plan -> Step -> BusinessOperation -> AuthorizationSource -> Task -> TaskLease

Natural-key conflict and single-writer checks spanning multiple services or
revisions serialize on a transaction-scoped PostgreSQL advisory lock
(``pg_advisory_xact_lock`` with ``hashtextextended``) keyed by
``(company_id, natural_business_key)``, followed by ordered ``FOR UPDATE`` row
locks with ``populate_existing=True`` so callers with ``expire_on_commit=False``
always evaluate fresh state.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.dispatch.catalog.models import DispatchService, DispatchServiceCompany
from app.governance.principal import principal_ref
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.errors import PlanError
from app.plans.keys import (
    CALL_ROLES,
    canonical_operation_fingerprint,
    canonical_request_input_hash,
    derive_operation_key,
)
from app.plans.models import (
    BUSINESS_OPERATION_STATUSES,
    RELATION_KINDS,
    BusinessOperation,
    BusinessOperationTask,
    HubRequest,
)
from app.tasks.models import Task

__all__ = [
    "BusinessOperationResolution",
    "RequestRegistration",
    "SIDE_EFFECT_CALL_ROLES",
    "claim_operation_writer",
    "list_operation_tasks",
    "lock_business_operation_scope",
    "register_or_get_request",
    "register_or_resolve_business_operation",
    "release_operation_writer",
    "validate_request_company",
]

_SOURCE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CONFLICT_CHECK_STATUSES: frozenset[str] = frozenset(
    {"open", "in_flight", "unknown", "succeeded"}
)
SIDE_EFFECT_CALL_ROLES: frozenset[str] = frozenset({"primary_write", "compensation"})
_CLEAR_WRITER_STATUSES: frozenset[str] = frozenset(
    {"failed_no_side_effects", "superseded"}
)
_IN_FLIGHT_ALLOWED_OUTCOMES: frozenset[str] = frozenset(
    {"succeeded", "failed_no_side_effects", "unknown", "superseded"}
)
_RECONCILED_UNKNOWN_OUTCOMES: frozenset[str] = frozenset(
    {"succeeded", "failed_no_side_effects", "superseded"}
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]


def _lock_key_for_op(operation_key: str, natural_business_key: str | None) -> str:
    return natural_business_key or operation_key


def _acquire_sorted_advisory_locks(
    session: Session, *, company_id: int, keys: Iterable[str]
) -> None:
    """Acquire transaction-scoped advisory locks in deterministic sorted order.

    All multi-row operations (registration, replay, writer claim, submit) must
    acquire every involved key lock here *before* issuing any ``FOR UPDATE``
    query so concurrent cross-row transactions cannot deadlock (AB-BA).
    """
    for key in sorted({k for k in keys if k}):
        lock_key = f"bizop:{company_id}:{key}"
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
            {"lock_key": lock_key},
        )


def _sibling_clause(
    company_id: int, operation_key: str, natural_business_key: str | None
):
    if natural_business_key is not None:
        return (BusinessOperation.company_id == company_id) & or_(
            BusinessOperation.natural_business_key == natural_business_key,
            BusinessOperation.operation_key == operation_key,
        )
    return (BusinessOperation.company_id == company_id) & (
        BusinessOperation.operation_key == operation_key
    )


def _raise_sibling_conflict(row: BusinessOperation, *, subject: str) -> None:
    if row.status == "succeeded":
        raise PlanError(
            "business_operation_already_succeeded",
            f"{subject} already succeeded on another service",
            context={
                "operation_id": row.operation_id,
                "service_id": row.service_id,
                "existing_task_id": row.active_writer_task_id,
            },
        )
    if row.status == "in_flight":
        raise PlanError(
            "business_operation_in_flight",
            f"{subject} already has an in-flight write on another service",
            context={
                "operation_id": row.operation_id,
                "service_id": row.service_id,
                "existing_task_id": row.active_writer_task_id,
            },
        )
    if row.status == "unknown":
        raise PlanError(
            "business_operation_unknown",
            f"{subject} has unknown side effects on another service",
            context={
                "operation_id": row.operation_id,
                "service_id": row.service_id,
                "existing_task_id": row.active_writer_task_id,
            },
        )


def validate_request_company(
    session: Session, *, company_id: int, request_id: int
) -> HubRequest:
    """Verify ``request_id`` exists and belongs to ``company_id``."""

    if not _is_int(request_id) or request_id <= 0:
        raise PlanError(
            "invalid_request",
            "request_id must be a positive integer",
            context={"field": "request_id"},
        )
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == request_id)
        .execution_options(populate_existing=True)
    )
    if req is None:
        raise PlanError(
            "invalid_request",
            "request record not found",
            context={"field": "request_id"},
        )
    if req.company_id != company_id:
        raise PlanError(
            "business_operation_company_mismatch",
            "request record belongs to a different company",
            context={"request_id": req.request_id, "field": "request_id"},
        )
    return req


def _validate_request_attribution(
    session: Session,
    *,
    company_id: int,
    principal: str,
    requester_employee_id: int | None,
    source_channel_binding_id: int | None,
    source_token_id: int | None,
) -> None:
    resolved_employee_id: int | None = None

    if requester_employee_id is not None:
        if not _is_int(requester_employee_id) or requester_employee_id <= 0:
            raise PlanError(
                "invalid_request",
                "requester_employee_id must be a positive integer",
                context={"field": "requester_employee_id"},
            )
        employee = session.scalar(
            select(Employee)
            .where(Employee.id == requester_employee_id)
            .execution_options(populate_existing=True)
        )
        if employee is None:
            raise PlanError(
                "invalid_request",
                "requester employee not found",
                context={"field": "requester_employee_id"},
            )
        if employee.company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "requester employee belongs to a different company",
                context={"field": "requester_employee_id"},
            )
        if principal != principal_ref("prin", employee.id):
            raise PlanError(
                "invalid_request",
                "requester_principal_id does not match requester_employee_id",
                context={"field": "requester_employee_id"},
            )
        resolved_employee_id = employee.id

    if source_token_id is not None:
        if not _is_int(source_token_id) or source_token_id <= 0:
            raise PlanError(
                "invalid_request",
                "source_token_id must be a positive integer",
                context={"field": "source_token_id"},
            )
        token = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == source_token_id)
            .execution_options(populate_existing=True)
        )
        if token is None:
            raise PlanError(
                "invalid_request",
                "source token not found",
                context={"field": "source_token_id"},
            )
        if token.company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "source token belongs to a different company",
                context={"field": "source_token_id"},
            )
        if principal != principal_ref("prin", token.employee_id):
            raise PlanError(
                "invalid_request",
                "requester_principal_id does not match source token owner",
                context={"field": "source_token_id"},
            )
        if resolved_employee_id is not None and token.employee_id != resolved_employee_id:
            raise PlanError(
                "invalid_request",
                "source token owner does not match requester employee",
                context={"field": "source_token_id"},
            )
        resolved_employee_id = token.employee_id

    if source_channel_binding_id is not None:
        if not _is_int(source_channel_binding_id) or source_channel_binding_id <= 0:
            raise PlanError(
                "invalid_request",
                "source_channel_binding_id must be a positive integer",
                context={"field": "source_channel_binding_id"},
            )
        binding = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == source_channel_binding_id)
            .execution_options(populate_existing=True)
        )
        if binding is None:
            raise PlanError(
                "invalid_request",
                "source channel binding not found",
                context={"field": "source_channel_binding_id"},
            )
        binding_emp = session.scalar(
            select(Employee)
            .where(Employee.id == binding.employee_id)
            .execution_options(populate_existing=True)
        )
        if binding_emp is None:
            raise PlanError(
                "invalid_request",
                "source channel binding employee not found",
                context={"field": "source_channel_binding_id"},
            )
        if binding_emp.company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "source channel binding belongs to a different company",
                context={"field": "source_channel_binding_id"},
            )
        if principal != principal_ref("prin", binding.employee_id):
            raise PlanError(
                "invalid_request",
                "requester_principal_id does not match channel binding owner",
                context={"field": "source_channel_binding_id"},
            )
        if resolved_employee_id is not None and binding.employee_id != resolved_employee_id:
            raise PlanError(
                "invalid_request",
                "source channel binding owner does not match requester employee",
                context={"field": "source_channel_binding_id"},
            )


def lock_business_operation_scope(
    session: Session,
    *,
    company_id: int,
    operation_id: int,
    include_parent: bool = False,
) -> tuple[BusinessOperation, list[BusinessOperation], BusinessOperation | None]:
    """Lock target operation, same-key siblings, and optional parent.

    Reads immutable key metadata unlocked first, acquires sorted
    transaction-scoped advisory locks for *all* involved keys (target and
    optional parent), then issues one ``ORDER BY id ASC FOR UPDATE`` query with
    ``populate_existing=True``.
    """

    meta = session.execute(
        select(
            BusinessOperation.company_id,
            BusinessOperation.operation_key,
            BusinessOperation.natural_business_key,
            BusinessOperation.parent_operation_id,
        ).where(BusinessOperation.id == operation_id)
    ).one_or_none()
    if meta is None:
        raise PlanError(
            "business_operation_not_found",
            "business operation not found",
            context={"operation_id": operation_id},
        )
    op_company_id, op_key, natural_key, parent_op_id = meta
    if op_company_id != company_id:
        raise PlanError(
            "business_operation_company_mismatch",
            "business operation belongs to a different company",
            context={"operation_id": operation_id},
        )

    lock_keys = [_lock_key_for_op(op_key, natural_key)]
    lock_parent = include_parent and parent_op_id is not None
    if lock_parent:
        parent_meta = session.execute(
            select(
                BusinessOperation.company_id,
                BusinessOperation.operation_key,
                BusinessOperation.natural_business_key,
            ).where(BusinessOperation.id == parent_op_id)
        ).one_or_none()
        if parent_meta is None:
            raise PlanError(
                "business_operation_not_found",
                "parent business operation not found",
                context={"parent_operation_id": parent_op_id},
            )
        parent_company_id, parent_op_key, parent_nat_key = parent_meta
        if parent_company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "parent business operation belongs to a different company",
                context={"parent_operation_id": parent_op_id},
            )
        lock_keys.append(_lock_key_for_op(parent_op_key, parent_nat_key))

    _acquire_sorted_advisory_locks(session, company_id=company_id, keys=lock_keys)

    clauses = [
        BusinessOperation.id == operation_id,
        _sibling_clause(company_id, op_key, natural_key),
    ]
    if lock_parent:
        clauses.append(BusinessOperation.id == parent_op_id)

    locked_rows = list(
        session.scalars(
            select(BusinessOperation)
            .where(or_(*clauses))
            .order_by(BusinessOperation.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )

    by_id = {row.id: row for row in locked_rows}
    target = by_id.get(operation_id)
    if target is None:
        raise PlanError(
            "business_operation_not_found",
            "business operation not found",
            context={"operation_id": operation_id},
        )
    siblings = [
        row
        for row in locked_rows
        if row.id != target.id
        and row.company_id == company_id
        and (
            row.operation_key == target.operation_key
            or (
                target.natural_business_key is not None
                and row.natural_business_key == target.natural_business_key
            )
        )
    ]
    parent = by_id.get(parent_op_id) if lock_parent else None
    return target, siblings, parent


@dataclass(frozen=True)
class RequestRegistration:
    """Result of registering or replaying an idempotent client request."""

    request: HubRequest
    created: bool


@dataclass(frozen=True)
class BusinessOperationResolution:
    """Result of registering or resolving a durable business operation."""

    operation: BusinessOperation
    created: bool


def register_or_get_request(
    session: Session,
    *,
    company_id: int,
    requester_principal_id: str,
    source: str,
    idempotency_key: str,
    normalized_input: Mapping[str, Any],
    persisted_normalized_input: Mapping[str, Any] | None = None,
    requester_employee_id: int | None = None,
    source_channel_binding_id: int | None = None,
    source_token_id: int | None = None,
    now: datetime | None = None,
) -> RequestRegistration:
    """Register a request or replay an identical one (conflict on hash mismatch)."""

    if not _is_int(company_id) or company_id <= 0:
        raise PlanError(
            "invalid_request",
            "company_id must be a positive integer",
            context={"field": "company_id"},
        )
    principal = (
        requester_principal_id.strip()
        if isinstance(requester_principal_id, str)
        else ""
    )
    if not principal:
        raise PlanError(
            "invalid_request",
            "requester_principal_id is required",
            context={"field": "requester_principal_id"},
        )
    src = source.strip() if isinstance(source, str) else ""
    if not _SOURCE_PATTERN.fullmatch(src):
        raise PlanError(
            "invalid_request",
            "source format is invalid",
            context={"field": "source"},
        )
    idem = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    if not idem or len(idem) > 128:
        raise PlanError(
            "invalid_request",
            "idempotency_key must be 1..128 characters",
            context={"field": "idempotency_key"},
        )

    _validate_request_attribution(
        session,
        company_id=company_id,
        principal=principal,
        requester_employee_id=requester_employee_id,
        source_channel_binding_id=source_channel_binding_id,
        source_token_id=source_token_id,
    )

    input_hash = canonical_request_input_hash(normalized_input)
    timestamp = now or _utcnow()

    existing = session.scalar(
        select(HubRequest)
        .where(
            HubRequest.company_id == company_id,
            HubRequest.requester_principal_id == principal,
            HubRequest.source == src,
            HubRequest.idempotency_key == idem,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing is not None:
        if existing.input_hash != input_hash:
            raise PlanError(
                "request_idempotency_conflict",
                "idempotency key already bound to different request input",
                context={"request_id": existing.request_id, "source": src},
            )
        return RequestRegistration(request=existing, created=False)

    record = HubRequest(
        request_id=_new_id("req_"),
        company_id=company_id,
        requester_principal_id=principal,
        requester_employee_id=requester_employee_id,
        source=src,
        source_channel_binding_id=source_channel_binding_id,
        source_token_id=source_token_id,
        idempotency_key=idem,
        input_hash=input_hash,
        normalized_input=dict(
            persisted_normalized_input
            if persisted_normalized_input is not None
            else normalized_input
        ),
        status="accepted",
        created_at=timestamp,
        updated_at=timestamp,
    )
    try:
        with session.begin_nested():
            session.add(record)
            session.flush()
    except IntegrityError:
        existing = session.scalar(
            select(HubRequest)
            .where(
                HubRequest.company_id == company_id,
                HubRequest.requester_principal_id == principal,
                HubRequest.source == src,
                HubRequest.idempotency_key == idem,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if existing is None:
            raise
        if existing.input_hash != input_hash:
            raise PlanError(
                "request_idempotency_conflict",
                "idempotency key already bound to different request input",
                context={"request_id": existing.request_id, "source": src},
            ) from None
        return RequestRegistration(request=existing, created=False)
    return RequestRegistration(request=record, created=True)


def register_or_resolve_business_operation(
    session: Session,
    *,
    company_id: int,
    service_id: int,
    business_domain: str,
    action: str,
    business_content: Mapping[str, Any],
    natural_id: str | None = None,
    explicit_operation_key: str | None = None,
    first_request_id: int | None = None,
    parent_operation_id: int | None = None,
    relation_kind: str | None = None,
    now: datetime | None = None,
) -> BusinessOperationResolution:
    """Register or resolve a business operation with serialized conflict checks."""

    if not _is_int(company_id) or company_id <= 0:
        raise PlanError(
            "invalid_business_operation",
            "company_id must be a positive integer",
            context={"field": "company_id"},
        )
    if not _is_int(service_id) or service_id <= 0:
        raise PlanError(
            "invalid_business_operation",
            "service_id must be a positive integer",
            context={"field": "service_id"},
        )

    service_exists = session.scalar(
        select(DispatchService.id).where(DispatchService.id == service_id)
    )
    if service_exists is None:
        raise PlanError(
            "business_operation_company_mismatch",
            "dispatch service not found for company",
            context={"service_id": service_id},
        )
    company_link = session.scalar(
        select(DispatchServiceCompany.company_id).where(
            DispatchServiceCompany.service_id == service_id,
            DispatchServiceCompany.company_id == company_id,
        )
    )
    if company_link is None:
        raise PlanError(
            "business_operation_company_mismatch",
            "dispatch service is not applicable to this company",
            context={"service_id": service_id, "company_id": company_id},
        )

    if first_request_id is not None:
        validate_request_company(
            session, company_id=company_id, request_id=first_request_id
        )

    if (parent_operation_id is None) != (relation_kind is None):
        raise PlanError(
            "invalid_business_operation",
            "parent_operation_id and relation_kind must be supplied together",
            context={"field": "relation_kind"},
        )
    if parent_operation_id is not None and (
        not _is_int(parent_operation_id) or relation_kind not in RELATION_KINDS
    ):
        raise PlanError(
            "invalid_business_operation",
            "invalid parent operation relation",
            context={"field": "relation_kind"},
        )

    domain = business_domain.strip() if isinstance(business_domain, str) else ""
    act = action.strip() if isinstance(action, str) else ""
    cleaned_content, fingerprint = canonical_operation_fingerprint(business_content)
    operation_key, natural_business_key, key_origin = derive_operation_key(
        business_domain=business_domain,
        action=action,
        natural_id=natural_id,
        explicit_operation_key=explicit_operation_key,
    )
    timestamp = now or _utcnow()

    # Global lock ordering: derive keys and read immutable parent metadata
    # unlocked first, acquire sorted advisory locks for ALL involved keys, then
    # issue ONE ascending-id FOR UPDATE query covering parent & child rows.
    lock_keys = [_lock_key_for_op(operation_key, natural_business_key)]
    parent_op_key: str | None = None
    parent_nat_key: str | None = None
    if parent_operation_id is not None:
        parent_meta = session.execute(
            select(
                BusinessOperation.company_id,
                BusinessOperation.operation_key,
                BusinessOperation.natural_business_key,
            ).where(BusinessOperation.id == parent_operation_id)
        ).one_or_none()
        if parent_meta is None:
            raise PlanError(
                "business_operation_not_found",
                "parent business operation not found",
                context={"parent_operation_id": parent_operation_id},
            )
        parent_company_id, parent_op_key, parent_nat_key = parent_meta
        if parent_company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "parent business operation belongs to a different company",
                context={"parent_operation_id": parent_operation_id},
            )
        lock_keys.append(_lock_key_for_op(parent_op_key, parent_nat_key))

    _acquire_sorted_advisory_locks(session, company_id=company_id, keys=lock_keys)

    clauses = [_sibling_clause(company_id, operation_key, natural_business_key)]
    if parent_operation_id is not None and parent_op_key is not None:
        clauses.append(BusinessOperation.id == parent_operation_id)
        clauses.append(_sibling_clause(company_id, parent_op_key, parent_nat_key))

    locked_rows = list(
        session.scalars(
            select(BusinessOperation)
            .where(or_(*clauses))
            .order_by(BusinessOperation.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    by_id = {row.id: row for row in locked_rows}

    def _matches_key(row: BusinessOperation, op_key: str, nat_key: str | None) -> bool:
        if row.company_id != company_id:
            return False
        if row.operation_key == op_key:
            return True
        return nat_key is not None and row.natural_business_key == nat_key

    child_siblings = [
        row for row in locked_rows if _matches_key(row, operation_key, natural_business_key)
    ]
    existing = next(
        (
            row
            for row in child_siblings
            if row.service_id == service_id and row.operation_key == operation_key
        ),
        None,
    )
    if existing is not None:
        if (
            existing.business_domain != domain
            or existing.action != act
            or existing.operation_fingerprint != fingerprint
            or existing.parent_operation_id != parent_operation_id
            or existing.relation_kind != relation_kind
        ):
            raise PlanError(
                "business_operation_conflict",
                "operation key already bound to different business operation definition",
                context={"operation_id": existing.operation_id},
            )
        return BusinessOperationResolution(operation=existing, created=False)

    effective_natural_key = natural_business_key
    effective_key_origin = key_origin
    for row in child_siblings:
        if row.business_domain != domain or row.action != act:
            raise PlanError(
                "business_operation_conflict",
                "operation key already registered with a different domain or action",
                context={
                    "operation_id": row.operation_id,
                    "service_id": row.service_id,
                },
            )
        if row.natural_business_key is not None and effective_natural_key is None:
            effective_natural_key = row.natural_business_key
            effective_key_origin = "natural"
        elif row.key_origin == "natural" and effective_key_origin != "natural":
            effective_key_origin = "natural"

        if row.status in {"superseded", "compensated"}:
            raise PlanError(
                "business_operation_conflict",
                f"business operation key is already {row.status} on another service",
                context={
                    "operation_id": row.operation_id,
                    "service_id": row.service_id,
                    "status": row.status,
                },
            )
        if row.status not in _CONFLICT_CHECK_STATUSES:
            continue
        if row.operation_fingerprint != fingerprint:
            raise PlanError(
                "business_operation_conflict",
                "business operation key already registered with different content",
                context={
                    "operation_id": row.operation_id,
                    "service_id": row.service_id,
                    "status": row.status,
                },
            )
        if row.service_id != service_id:
            _raise_sibling_conflict(row, subject="business operation key")

    parent: BusinessOperation | None = None
    parent_siblings: list[BusinessOperation] = []
    if parent_operation_id is not None and parent_op_key is not None:
        parent = by_id.get(parent_operation_id)
        if parent is None:
            raise PlanError(
                "business_operation_not_found",
                "parent business operation not found",
                context={"parent_operation_id": parent_operation_id},
            )
        if parent.company_id != company_id:
            raise PlanError(
                "business_operation_company_mismatch",
                "parent business operation belongs to a different company",
                context={"parent_operation_id": parent_operation_id},
            )
        parent_siblings = [
            row
            for row in locked_rows
            if row.id != parent.id
            and _matches_key(row, parent_op_key, parent_nat_key)
        ]
        if relation_kind == "replacement":
            if (
                operation_key == parent.operation_key
                or (
                    effective_natural_key is not None
                    and parent.natural_business_key is not None
                    and effective_natural_key == parent.natural_business_key
                )
                or _lock_key_for_op(operation_key, effective_natural_key)
                == _lock_key_for_op(parent.operation_key, parent.natural_business_key)
            ):
                raise PlanError(
                    "invalid_business_operation",
                    "replacement operation must use a new business operation key distinct from its parent",
                    context={
                        "parent_operation_id": parent.operation_id,
                        "operation_key": operation_key,
                        "reason": "replacement_must_use_new_key",
                    },
                )
            if parent.status == "in_flight":
                raise PlanError(
                    "business_operation_in_flight",
                    "cannot replace an operation while a write is still in flight",
                    context={"parent_operation_id": parent.operation_id},
                )
            if parent.status == "unknown":
                raise PlanError(
                    "business_operation_unknown",
                    "cannot replace an operation with unknown side effects",
                    context={"parent_operation_id": parent.operation_id},
                )
            if parent.status == "succeeded":
                raise PlanError(
                    "business_operation_already_succeeded",
                    "cannot replace an operation that has already succeeded",
                    context={"parent_operation_id": parent.operation_id},
                )
            if parent.status in {"superseded", "compensated"}:
                raise PlanError(
                    "business_operation_conflict",
                    f"cannot replace an operation that is already {parent.status}",
                    context={"parent_operation_id": parent.operation_id},
                )
            for sib in parent_siblings:
                if sib.status == "in_flight":
                    raise PlanError(
                        "business_operation_in_flight",
                        "cannot replace an operation while a same-key write is in flight",
                        context={"parent_operation_id": sib.operation_id},
                    )
                if sib.status == "unknown":
                    raise PlanError(
                        "business_operation_unknown",
                        "cannot replace an operation while a same-key write is unknown",
                        context={"parent_operation_id": sib.operation_id},
                    )
                if sib.status == "succeeded":
                    raise PlanError(
                        "business_operation_already_succeeded",
                        "cannot replace an operation whose same-key write already succeeded",
                        context={"parent_operation_id": sib.operation_id},
                    )
                if sib.status in {"superseded", "compensated"}:
                    raise PlanError(
                        "business_operation_conflict",
                        f"cannot replace an operation whose same-key write is already {sib.status}",
                        context={"parent_operation_id": sib.operation_id},
                    )
            # Atomically close parent write eligibility in the same transaction
            # so the old operation cannot later claim a writer slot alongside
            # the replacement.
            for old_row in (parent, *parent_siblings):
                if old_row.status in {"open", "failed_no_side_effects"}:
                    old_row.status = "superseded"
                    old_row.active_writer_task_id = None
                    old_row.updated_at = timestamp
        elif relation_kind == "compensation":
            if parent.status == "in_flight":
                raise PlanError(
                    "business_operation_in_flight",
                    "cannot register compensation while parent write is in flight",
                    context={"parent_operation_id": parent.operation_id},
                )
            if parent.status == "unknown":
                raise PlanError(
                    "business_operation_unknown",
                    "cannot register compensation before reconciling unknown parent",
                    context={"parent_operation_id": parent.operation_id},
                )
            if parent.status != "succeeded":
                raise PlanError(
                    "business_operation_conflict",
                    "compensation requires a succeeded parent business operation",
                    context={
                        "parent_operation_id": parent.operation_id,
                        "parent_status": parent.status,
                    },
                )

    operation = BusinessOperation(
        operation_id=_new_id("op_"),
        company_id=company_id,
        service_id=service_id,
        operation_key=operation_key,
        natural_business_key=effective_natural_key,
        key_origin=effective_key_origin,
        business_domain=domain,
        action=act,
        operation_fingerprint=fingerprint,
        canonical_content=cleaned_content,
        parent_operation_id=parent_operation_id,
        relation_kind=relation_kind,
        first_request_id=first_request_id,
        active_writer_task_id=None,
        status="open",
        created_at=timestamp,
        updated_at=timestamp,
    )
    try:
        with session.begin_nested():
            session.add(operation)
            session.flush()
    except IntegrityError:
        existing = session.scalar(
            select(BusinessOperation)
            .where(
                BusinessOperation.company_id == company_id,
                BusinessOperation.service_id == service_id,
                BusinessOperation.operation_key == operation_key,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if existing is None:
            raise
        if existing.operation_fingerprint != fingerprint:
            raise PlanError(
                "business_operation_conflict",
                "operation key already bound to different business content",
                context={"operation_id": existing.operation_id},
            ) from None
        return BusinessOperationResolution(operation=existing, created=False)
    return BusinessOperationResolution(operation=operation, created=True)


def claim_operation_writer(
    session: Session,
    *,
    company_id: int,
    operation_id: int,
    task_id: str,
    call_role: str,
    request_id: int | None = None,
    target_object_version: str | None = None,
    verification_round: int | None = None,
    now: datetime | None = None,
) -> BusinessOperationTask:
    """Link a Task to a BusinessOperation enforcing ``BusinessOperation -> Task`` lock order."""

    if call_role not in CALL_ROLES:
        raise PlanError(
            "invalid_business_operation",
            "call_role is not allowed",
            context={"field": "call_role"},
        )
    if verification_round is not None and (
        not _is_int(verification_round) or verification_round < 1
    ):
        raise PlanError(
            "invalid_business_operation",
            "verification_round must be a positive integer",
            context={"field": "verification_round"},
        )

    if request_id is not None:
        validate_request_company(
            session, company_id=company_id, request_id=request_id
        )

    operation, siblings, parent_op = lock_business_operation_scope(
        session,
        company_id=company_id,
        operation_id=operation_id,
        include_parent=True,
    )

    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise PlanError(
            "invalid_business_operation",
            "task not found for business operation linkage",
            context={"task_id": task_id},
        )
    if task.company_id != company_id:
        raise PlanError(
            "business_operation_company_mismatch",
            "task belongs to a different company",
            context={"task_id": task_id},
        )

    existing_link = session.scalar(
        select(BusinessOperationTask)
        .where(
            BusinessOperationTask.operation_id == operation.id,
            BusinessOperationTask.task_id == task_id,
        )
        .execution_options(populate_existing=True)
    )
    if existing_link is not None:
        if existing_link.call_role != call_role:
            raise PlanError(
                "business_operation_writer_conflict",
                "task already linked to operation with a different call_role",
                context={"operation_id": operation.operation_id, "task_id": task_id},
            )
        return existing_link

    timestamp = now or _utcnow()
    if call_role in SIDE_EFFECT_CALL_ROLES:
        if call_role == "compensation":
            if operation.relation_kind != "compensation" or parent_op is None:
                raise PlanError(
                    "invalid_business_operation",
                    "compensation call_role requires a compensation operation linked to a parent",
                    context={"operation_id": operation.operation_id},
                )
            if parent_op.company_id != company_id:
                raise PlanError(
                    "business_operation_company_mismatch",
                    "parent business operation belongs to a different company",
                    context={"parent_operation_id": parent_op.operation_id},
                )
            if parent_op.status == "compensated":
                raise PlanError(
                    "business_operation_already_succeeded",
                    "parent business operation has already been compensated",
                    context={"parent_operation_id": parent_op.operation_id},
                )
            if parent_op.status != "succeeded":
                raise PlanError(
                    "business_operation_conflict",
                    "parent business operation must be succeeded before compensation",
                    context={
                        "parent_operation_id": parent_op.operation_id,
                        "parent_status": parent_op.status,
                    },
                )
        elif operation.relation_kind == "compensation":
            raise PlanError(
                "invalid_business_operation",
                "compensation operation must be submitted with call_role='compensation'",
                context={"operation_id": operation.operation_id},
            )
        elif call_role == "primary_write" and operation.relation_kind == "replacement":
            if parent_op is None or parent_op.status != "superseded":
                raise PlanError(
                    "business_operation_conflict",
                    "replacement operation requires its parent operation to be superseded",
                    context={
                        "operation_id": operation.operation_id,
                        "parent_status": parent_op.status if parent_op is not None else None,
                    },
                )

        if operation.status == "succeeded":
            raise PlanError(
                "business_operation_already_succeeded",
                "business operation has already succeeded",
                context={
                    "operation_id": operation.operation_id,
                    "existing_task_id": operation.active_writer_task_id,
                },
            )
        if operation.status == "unknown":
            raise PlanError(
                "business_operation_unknown",
                "business operation has unknown side effects and must be reconciled",
                context={
                    "operation_id": operation.operation_id,
                    "existing_task_id": operation.active_writer_task_id,
                },
            )
        if operation.status in {"superseded", "compensated"}:
            raise PlanError(
                "business_operation_conflict",
                f"business operation is {operation.status} and cannot accept new writes",
                context={
                    "operation_id": operation.operation_id,
                    "status": operation.status,
                },
            )
        if operation.status == "in_flight" and operation.active_writer_task_id != task_id:
            raise PlanError(
                "business_operation_in_flight",
                "another side-effecting task is currently in flight",
                context={
                    "operation_id": operation.operation_id,
                    "existing_task_id": operation.active_writer_task_id,
                },
            )
        if (
            operation.active_writer_task_id is not None
            and operation.active_writer_task_id != task_id
        ):
            raise PlanError(
                "business_operation_writer_conflict",
                "business operation already has an active writer task",
                context={
                    "operation_id": operation.operation_id,
                    "existing_task_id": operation.active_writer_task_id,
                },
            )

        # Cross-service natural-key single-writer enforcement.
        for sibling in siblings:
            if sibling.status in {"superseded", "compensated"}:
                raise PlanError(
                    "business_operation_conflict",
                    f"business operation key is already {sibling.status} on another service",
                    context={
                        "operation_id": sibling.operation_id,
                        "service_id": sibling.service_id,
                        "status": sibling.status,
                    },
                )
            if sibling.status not in _CONFLICT_CHECK_STATUSES:
                continue
            if sibling.operation_fingerprint != operation.operation_fingerprint:
                raise PlanError(
                    "business_operation_conflict",
                    "natural business key already registered with different content",
                    context={
                        "operation_id": sibling.operation_id,
                        "service_id": sibling.service_id,
                        "status": sibling.status,
                    },
                )
            if sibling.status == "succeeded":
                raise PlanError(
                    "business_operation_already_succeeded",
                    "natural business key already succeeded on another service",
                    context={
                        "operation_id": sibling.operation_id,
                        "service_id": sibling.service_id,
                        "existing_task_id": sibling.active_writer_task_id,
                    },
                )
            if sibling.status == "unknown":
                raise PlanError(
                    "business_operation_unknown",
                    "natural business key has unknown side effects on another service",
                    context={
                        "operation_id": sibling.operation_id,
                        "service_id": sibling.service_id,
                        "existing_task_id": sibling.active_writer_task_id,
                    },
                )
            if sibling.status == "in_flight" or (
                sibling.active_writer_task_id is not None
                and sibling.active_writer_task_id != task_id
            ):
                raise PlanError(
                    "business_operation_in_flight",
                    "natural business key already has an active writer on another service",
                    context={
                        "operation_id": sibling.operation_id,
                        "service_id": sibling.service_id,
                        "existing_task_id": sibling.active_writer_task_id,
                    },
                )

        operation.active_writer_task_id = task_id
        operation.status = "in_flight"
        operation.updated_at = timestamp

    link = BusinessOperationTask(
        company_id=company_id,
        operation_id=operation.id,
        request_id=request_id,
        task_id=task_id,
        call_role=call_role,
        target_object_version=target_object_version,
        verification_round=verification_round,
        created_at=timestamp,
    )
    session.add(link)
    session.flush()
    return link


def release_operation_writer(
    session: Session,
    *,
    company_id: int,
    operation_id: int,
    task_id: str,
    outcome_status: str,
    reconciled: bool = False,
    now: datetime | None = None,
) -> BusinessOperation:
    """Record the outcome of the active side-effecting task on a BusinessOperation.

    Enforces a strict monotonic state machine so late callbacks cannot reopen
    terminal/succeeded operations and ``unknown`` requires explicit reconciliation
    (``reconciled=True``).
    """

    if outcome_status not in BUSINESS_OPERATION_STATUSES or outcome_status == "in_flight":
        raise PlanError(
            "invalid_business_operation",
            "invalid writer outcome status",
            context={"outcome_status": outcome_status},
        )
    operation = session.scalar(
        select(BusinessOperation)
        .where(BusinessOperation.id == operation_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if operation is None:
        raise PlanError(
            "business_operation_not_found",
            "business operation not found",
            context={"operation_id": operation_id},
        )
    if operation.company_id != company_id:
        raise PlanError(
            "business_operation_company_mismatch",
            "business operation belongs to a different company",
            context={"operation_id": operation.operation_id},
        )
    if operation.active_writer_task_id != task_id:
        raise PlanError(
            "business_operation_writer_conflict",
            "caller task does not hold the active writer slot",
            context={"operation_id": operation.operation_id, "task_id": task_id},
        )

    current = operation.status
    # Idempotent replay of the exact current state never mutates or clears slot.
    if current == outcome_status:
        return operation

    if current == "in_flight":
        if outcome_status not in _IN_FLIGHT_ALLOWED_OUTCOMES:
            raise PlanError(
                "business_operation_writer_conflict",
                f"invalid transition from in_flight to {outcome_status}",
                context={
                    "operation_id": operation.operation_id,
                    "current_status": current,
                    "outcome_status": outcome_status,
                },
            )
    elif current == "unknown":
        if not reconciled:
            raise PlanError(
                "business_operation_unknown",
                "unknown business operation requires reconciled=True before resolving",
                context={
                    "operation_id": operation.operation_id,
                    "current_status": current,
                    "outcome_status": outcome_status,
                },
            )
        if outcome_status not in _RECONCILED_UNKNOWN_OUTCOMES:
            raise PlanError(
                "business_operation_writer_conflict",
                f"invalid reconciled transition from unknown to {outcome_status}",
                context={
                    "operation_id": operation.operation_id,
                    "current_status": current,
                    "outcome_status": outcome_status,
                },
            )
    elif current == "succeeded":
        if not (outcome_status == "compensated" and reconciled):
            raise PlanError(
                "business_operation_already_succeeded",
                "succeeded business operation cannot transition to another outcome",
                context={
                    "operation_id": operation.operation_id,
                    "current_status": current,
                    "outcome_status": outcome_status,
                },
            )
    else:
        raise PlanError(
            "business_operation_writer_conflict",
            f"cannot transition business operation from {current} to {outcome_status}",
            context={
                "operation_id": operation.operation_id,
                "current_status": current,
                "outcome_status": outcome_status,
            },
        )

    operation.status = outcome_status
    if outcome_status in _CLEAR_WRITER_STATUSES:
        operation.active_writer_task_id = None
    operation.updated_at = now or _utcnow()
    session.flush()
    return operation


def list_operation_tasks(
    session: Session,
    *,
    company_id: int,
    operation_id: int,
) -> list[BusinessOperationTask]:
    """Return all task links for an operation in chronological order."""

    operation = session.scalar(
        select(BusinessOperation)
        .where(BusinessOperation.id == operation_id)
        .execution_options(populate_existing=True)
    )
    if operation is None:
        raise PlanError(
            "business_operation_not_found",
            "business operation not found",
            context={"operation_id": operation_id},
        )
    if operation.company_id != company_id:
        raise PlanError(
            "business_operation_company_mismatch",
            "business operation belongs to a different company",
            context={"operation_id": operation.operation_id},
        )
    return list(
        session.scalars(
            select(BusinessOperationTask)
            .where(BusinessOperationTask.operation_id == operation.id)
            .order_by(BusinessOperationTask.id)
            .execution_options(populate_existing=True)
        )
    )
