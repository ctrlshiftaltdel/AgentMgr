"""Application services for three-layer deduplication (Issue #168 / P1D-1).

Enforces the cross-table lock ordering defined in ``docs/HUB_EVOLUTION_DESIGN.md``:

    Plan -> Step -> BusinessOperation -> AuthorizationSource -> Task -> TaskLease

Natural-key conflict checks spanning multiple services/revisions serialize on a
transaction-scoped PostgreSQL advisory lock (``pg_advisory_xact_lock`` with
``hashtextextended``) keyed by ``(company_id, natural_business_key)``.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import DispatchService, DispatchServiceCompany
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
    "claim_operation_writer",
    "list_operation_tasks",
    "register_or_get_request",
    "register_or_resolve_business_operation",
    "release_operation_writer",
]

_SOURCE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CONFLICT_CHECK_STATUSES: frozenset[str] = frozenset(
    {"open", "in_flight", "unknown", "succeeded"}
)
_RELEASE_CLEAR_WRITER_STATUSES: frozenset[str] = frozenset(
    {"failed_no_side_effects", "open", "superseded"}
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]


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
        normalized_input=dict(normalized_input),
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

    if (parent_operation_id is None) != (relation_kind is None):
        raise PlanError(
            "invalid_business_operation",
            "parent_operation_id and relation_kind must be supplied together",
            context={"field": "relation_kind"},
        )
    if parent_operation_id is not None:
        if not _is_int(parent_operation_id) or relation_kind not in RELATION_KINDS:
            raise PlanError(
                "invalid_business_operation",
                "invalid parent operation relation",
                context={"field": "relation_kind"},
            )
        parent = session.scalar(
            select(BusinessOperation)
            .where(BusinessOperation.id == parent_operation_id)
            .with_for_update()
        )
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
        if relation_kind == "replacement":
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

    cleaned_content, fingerprint = canonical_operation_fingerprint(business_content)
    operation_key, natural_business_key, key_origin = derive_operation_key(
        business_domain=business_domain,
        action=action,
        natural_id=natural_id,
        explicit_operation_key=explicit_operation_key,
    )
    timestamp = now or _utcnow()

    if natural_business_key is not None:
        lock_key = f"bizop:{company_id}:{natural_business_key}"
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
            {"lock_key": lock_key},
        )
        same_natural = list(
            session.scalars(
                select(BusinessOperation)
                .where(
                    BusinessOperation.company_id == company_id,
                    BusinessOperation.natural_business_key == natural_business_key,
                )
                .order_by(BusinessOperation.id)
                .with_for_update()
            )
        )
        for row in same_natural:
            if (
                row.status in _CONFLICT_CHECK_STATUSES
                and row.operation_fingerprint != fingerprint
            ):
                raise PlanError(
                    "business_operation_conflict",
                    "natural business key already registered with different content",
                    context={
                        "operation_id": row.operation_id,
                        "service_id": row.service_id,
                        "status": row.status,
                    },
                )

    existing = session.scalar(
        select(BusinessOperation)
        .where(
            BusinessOperation.company_id == company_id,
            BusinessOperation.service_id == service_id,
            BusinessOperation.operation_key == operation_key,
        )
        .with_for_update()
    )
    if existing is not None:
        if existing.operation_fingerprint != fingerprint:
            raise PlanError(
                "business_operation_conflict",
                "operation key already bound to different business content",
                context={"operation_id": existing.operation_id},
            )
        return BusinessOperationResolution(operation=existing, created=False)

    operation = BusinessOperation(
        operation_id=_new_id("op_"),
        company_id=company_id,
        service_id=service_id,
        operation_key=operation_key,
        natural_business_key=natural_business_key,
        key_origin=key_origin,
        business_domain=business_domain.strip(),
        action=action.strip(),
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

    operation = session.scalar(
        select(BusinessOperation)
        .where(BusinessOperation.id == operation_id)
        .with_for_update()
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

    task = session.scalar(
        select(Task).where(Task.task_id == task_id).with_for_update()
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
        select(BusinessOperationTask).where(
            BusinessOperationTask.operation_id == operation.id,
            BusinessOperationTask.task_id == task_id,
        )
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
    if call_role == "primary_write":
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
        if operation.status == "in_flight" and operation.active_writer_task_id != task_id:
            raise PlanError(
                "business_operation_in_flight",
                "another primary write task is currently in flight",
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
    now: datetime | None = None,
) -> BusinessOperation:
    """Record the outcome of the active primary write task on a BusinessOperation."""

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
    operation.status = outcome_status
    if outcome_status in _RELEASE_CLEAR_WRITER_STATUSES:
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
        select(BusinessOperation).where(BusinessOperation.id == operation_id)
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
        )
    )
