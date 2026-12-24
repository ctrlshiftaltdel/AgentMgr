"""Catalog registration, dispatch gate and reconciliation queries."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.dispatch.catalog.contract import (
    CANONICALIZATION_VERSION,
    CONTRACT_HASH_ALGORITHM,
    SEMVER_PATTERN,
    SERVICE_KEY_PATTERN,
    TOOL_CONTRACT_ID_PATTERN,
)
from app.dispatch.catalog.errors import GATE_REASON_CODES, CatalogError
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.contracts import validate_internal_identifier
from app.dispatch.registry import ConnectorRegistry, default_connector_registry

__all__ = [
    "DISALLOWED_REASON_CODES",
    "GateDecision",
    "ReconciliationRecord",
    "check_dispatch_gate",
    "get_capability",
    "get_service_by_key",
    "get_service",
    "reconcile_contract",
    "register_capability",
    "register_service",
    "service_contract_from_row",
    "update_capability_declaration",
    "update_service_declaration",
]

#: Gate decision reason codes are stable; see :data:`GATE_REASON_CODES`.
DISALLOWED_REASON_CODES = GATE_REASON_CODES


@dataclass(frozen=True)
class GateDecision:
    """Result of the catalog-level dispatch gate."""

    allowed: bool
    reason_code: str | None


@dataclass(frozen=True)
class ReconciliationRecord:
    """Read-only historical contract view for unsettled operation reconciliation.

    It is not an authorization to dispatch: callers must use
    :func:`check_dispatch_gate`, which always rejects ``REMOVED`` records.
    """

    service_key: str
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str | None
    service_contract_hash: str | None
    contract_hash_algorithm: str
    canonicalization_version: str
    service_contract: dict[str, Any]
    capability_declaration: dict[str, Any]


def _copy_declaration(raw: Any, *, field: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CatalogError("invalid_declaration", context={"field": field})
    try:
        serialized = json.dumps(raw, ensure_ascii=False, allow_nan=False)
        copied = json.loads(serialized)
    except (TypeError, ValueError) as exc:
        raise CatalogError("invalid_declaration", context={"field": field}) from exc
    if not isinstance(copied, dict):
        raise CatalogError("invalid_declaration", context={"field": field})
    return copied


def _validate_actor(
    session: Session,
    employee_id: Any,
    *,
    missing_code: str,
    invalid_code: str,
    field: str,
) -> int:
    if employee_id is None:
        raise CatalogError(missing_code, context={})
    if isinstance(employee_id, bool) or not isinstance(employee_id, int):
        raise CatalogError(invalid_code, context={field: employee_id})
    employee = session.get(Employee, employee_id)
    if employee is None or employee.status != "active":
        raise CatalogError(invalid_code, context={field: employee_id})
    return employee_id


def _validate_actor_required(session: Session, actor_id: Any) -> int:
    """Validate the explicit human actor for manual catalog operations."""

    return _validate_actor(
        session,
        actor_id,
        missing_code="actor_required",
        invalid_code="invalid_actor",
        field="actor_id",
    )


def _reject_retired_mcp_stdio(declaration: dict[str, Any]) -> None:
    """Reject the deferred subprocess MCP transport/driver at write time.

    ``mcp_stdio`` is not accepted in phase 1 (controlled network connections
    only); registration / declaration updates must return the same stable
    error codes as technical verification rather than surfacing a DB CHECK.
    """

    if declaration.get("transport_protocol") == "mcp_stdio":
        raise CatalogError(
            "unsupported_transport_protocol",
            context={"transport_protocol": "mcp_stdio"},
        )
    if declaration.get("driver_kind") == "mcp_stdio":
        raise CatalogError(
            "unsupported_driver_kind", context={"driver_kind": "mcp_stdio"}
        )


def get_service(session: Session, service_id: int) -> DispatchService | None:
    return session.get(DispatchService, service_id, populate_existing=True)


def get_service_by_key(session: Session, service_key: str) -> DispatchService | None:
    return session.scalar(
        select(DispatchService)
        .where(DispatchService.service_key == service_key)
        .execution_options(populate_existing=True)
    )


def get_capability(
    session: Session, capability_id: int
) -> DispatchCapability | None:
    return session.get(
        DispatchCapability, capability_id, populate_existing=True
    )


def _lock_service_row(
    session: Session, service_id: int, *, exclusive: bool = True
) -> DispatchService | None:
    """Lock the service row (FOR UPDATE or FOR SHARE) and re-read it.

    Capability-level writes take a shared lock on the parent service row so
    they are mutually exclusive with ``remove_service`` (which takes an
    exclusive lock before cascading retirement state).
    """

    stmt = (
        select(DispatchService)
        .where(DispatchService.id == service_id)
        .with_for_update(read=not exclusive)
        .execution_options(populate_existing=True)
    )
    return session.scalar(stmt)


def _lock_capability_row(
    session: Session, capability_id: int
) -> DispatchCapability | None:
    """Lock the capability row (FOR UPDATE) and re-read it."""

    stmt = (
        select(DispatchCapability)
        .where(DispatchCapability.id == capability_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return session.scalar(stmt)


def service_contract_from_row(service: DispatchService) -> dict[str, Any]:
    """Return the flat service-contract snapshot used in capability hashing."""

    snapshot: dict[str, Any] = {
        "service_key": service.service_key,
        "name": service.name,
        "transport_protocol": service.transport_protocol,
        "endpoint_url": service.endpoint_url,
        "oauth_discovery_url": service.oauth_discovery_url,
        "callback_url": service.callback_url,
        "webhook_url": service.webhook_url,
        "auth_mode": service.auth_mode,
        "driver_kind": service.driver_kind,
        "egress_policy": copy.deepcopy(service.egress_policy),
    }
    if service.driver_kind == "internal_in_process":
        snapshot["internal_adapter_id"] = service.internal_adapter_id
        snapshot["internal_adapter_version"] = service.internal_adapter_version
    return snapshot


def _audit(
    session: Session,
    *,
    actor_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any],
) -> None:
    record_event(
        session,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )


def _validate_internal_service_registration(
    declaration: dict[str, Any],
    *,
    registry: ConnectorRegistry | None,
) -> None:
    """Fail closed at write time for unregistered internal_in_process adapters."""
    if (
        declaration.get("driver_kind") != "internal_in_process"
        and declaration.get("transport_protocol") != "internal_in_process"
    ):
        return
    raw_adapter_id = declaration.get("internal_adapter_id")
    raw_adapter_version = declaration.get("internal_adapter_version")
    try:
        adapter_id = validate_internal_identifier(
            raw_adapter_id, field="service.internal_adapter_id"
        )
    except ValueError as exc:
        raise CatalogError(
            "invalid_declaration",
            context={"field": "service.internal_adapter_id"},
        ) from exc
    if not isinstance(raw_adapter_version, str) or not SEMVER_PATTERN.fullmatch(
        raw_adapter_version
    ):
        raise CatalogError(
            "invalid_declaration",
            context={"field": "service.internal_adapter_version"},
        )
    active_registry = (
        registry if registry is not None else default_connector_registry()
    )
    if not active_registry.has_adapter(adapter_id, raw_adapter_version):
        raise CatalogError(
            "internal_adapter_unregistered",
            context={
                "internal_adapter_id": adapter_id,
                "internal_adapter_version": raw_adapter_version,
            },
        )


def _validate_internal_capability_registration(
    service: DispatchService,
    declaration: dict[str, Any],
    *,
    registry: ConnectorRegistry | None,
) -> None:
    """Fail closed at write time for internal_in_process capability operations."""
    svc_driver = service.driver_kind or (service.declaration or {}).get("driver_kind")
    if svc_driver != "internal_in_process":
        return
    if declaration.get("request_template") is not None:
        raise CatalogError(
            "driver_field_conflict",
            context={
                "field": "request_template",
                "driver_kind": "internal_in_process",
            },
        )
    raw_op = declaration.get("internal_operation")
    try:
        operation = validate_internal_identifier(
            raw_op, field="internal_operation"
        )
    except ValueError as exc:
        raise CatalogError(
            "invalid_declaration", context={"field": "internal_operation"}
        ) from exc
    adapter_id = service.internal_adapter_id or (service.declaration or {}).get(
        "internal_adapter_id"
    )
    adapter_version = service.internal_adapter_version or (
        service.declaration or {}
    ).get("internal_adapter_version")
    if not isinstance(adapter_id, str) or not isinstance(adapter_version, str):
        raise CatalogError(
            "internal_adapter_unregistered",
            context={"reason": "adapter_identity_incomplete"},
        )
    active_registry = (
        registry if registry is not None else default_connector_registry()
    )
    if not active_registry.has_operation(adapter_id, adapter_version, operation):
        raise CatalogError(
            "internal_adapter_unregistered",
            context={
                "internal_adapter_id": adapter_id,
                "internal_adapter_version": adapter_version,
                "internal_operation": operation,
            },
        )


def register_service(
    session: Session,
    declaration: Any,
    *,
    actor_id: int,
    registry: ConnectorRegistry | None = None,
) -> DispatchService:
    """Register a new service module in ``REGISTERED`` state."""

    _validate_actor_required(session, actor_id)
    raw = _copy_declaration(declaration, field="service")
    _reject_retired_mcp_stdio(raw)
    _validate_internal_service_registration(raw, registry=registry)
    service_key = raw.get("service_key")
    if not isinstance(service_key, str) or not SERVICE_KEY_PATTERN.fullmatch(
        service_key
    ):
        raise CatalogError(
            "invalid_declaration", context={"field": "service.service_key"}
        )
    existing = get_service_by_key(session, service_key)
    if existing is not None:
        raise CatalogError(
            "duplicate_service", context={"service_key": service_key}
        )
    row = DispatchService(
        service_key=service_key,
        declaration=raw,
        lifecycle_status="REGISTERED",
        contract_hash_algorithm=CONTRACT_HASH_ALGORITHM,
        canonicalization_version=CANONICALIZATION_VERSION,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise CatalogError(
            "duplicate_service", context={"service_key": service_key}
        ) from exc
    _audit(
        session,
        actor_id=actor_id,
        action="dispatch.service.registered",
        resource_type="dispatch_service",
        resource_id=service_key,
        details={
            "service_key": service_key,
            "from_status": None,
            "to_status": "REGISTERED",
        },
    )
    return session.get(DispatchService, row.id, populate_existing=True)  # type: ignore[return-value]


def update_service_declaration(
    session: Session,
    service_id: int,
    declaration: Any,
    *,
    actor_id: int,
    registry: ConnectorRegistry | None = None,
) -> DispatchService:
    """Replace a ``REGISTERED`` service declaration (hash not locked yet)."""

    _validate_actor_required(session, actor_id)
    raw = _copy_declaration(declaration, field="service")
    _reject_retired_mcp_stdio(raw)
    _validate_internal_service_registration(raw, registry=registry)
    row = session.get(DispatchService, service_id, populate_existing=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status != "REGISTERED":
        raise CatalogError(
            "contract_immutable",
            context={
                "service_id": service_id,
                "lifecycle_status": row.lifecycle_status,
            },
        )
    service_key = raw.get("service_key")
    if not isinstance(service_key, str) or not SERVICE_KEY_PATTERN.fullmatch(
        service_key
    ):
        raise CatalogError(
            "invalid_declaration", context={"field": "service.service_key"}
        )
    if service_key != row.service_key:
        raise CatalogError(
            "service_key_immutable", context={"service_id": service_id}
        )
    result = session.execute(
        update(DispatchService)
        .where(
            DispatchService.id == service_id,
            DispatchService.lifecycle_status == "REGISTERED",
        )
        .values(declaration=raw)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise CatalogError(
            "contract_immutable", context={"service_id": service_id}
        )
    _audit(
        session,
        actor_id=actor_id,
        action="dispatch.service.declaration_updated",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        details={
            "service_key": row.service_key,
            "lifecycle_status": "REGISTERED",
        },
    )
    return session.get(DispatchService, service_id, populate_existing=True)  # type: ignore[return-value]


def register_capability(
    session: Session,
    *,
    service_id: int,
    tool_contract_id: str,
    tool_contract_version: str,
    declaration: Any,
    actor_id: int,
    registry: ConnectorRegistry | None = None,
) -> DispatchCapability:
    """Register a capability of a service module in ``REGISTERED`` state."""

    _validate_actor_required(session, actor_id)
    if not isinstance(tool_contract_id, str) or not TOOL_CONTRACT_ID_PATTERN.fullmatch(
        tool_contract_id
    ):
        raise CatalogError(
            "invalid_declaration", context={"field": "tool_contract_id"}
        )
    if not isinstance(tool_contract_version, str) or not SEMVER_PATTERN.fullmatch(
        tool_contract_version
    ):
        raise CatalogError(
            "invalid_declaration", context={"field": "tool_contract_version"}
        )
    raw = _copy_declaration(declaration, field="capability")
    service = _lock_service_row(session, service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if service.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={
                "service_id": service_id,
                "service_key": service.service_key,
            },
        )
    _validate_internal_capability_registration(service, raw, registry=registry)
    existing = session.scalar(
        select(DispatchCapability.id).where(
            DispatchCapability.service_id == service_id,
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
    )
    if existing is not None:
        raise CatalogError(
            "duplicate_capability",
            context={
                "service_id": service_id,
                "tool_contract_id": tool_contract_id,
                "tool_contract_version": tool_contract_version,
            },
        )
    row = DispatchCapability(
        service_id=service_id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=raw,
        lifecycle_status="REGISTERED",
        contract_hash_algorithm=CONTRACT_HASH_ALGORITHM,
        canonicalization_version=CANONICALIZATION_VERSION,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise CatalogError(
            "duplicate_capability",
            context={
                "service_id": service_id,
                "tool_contract_id": tool_contract_id,
                "tool_contract_version": tool_contract_version,
            },
        ) from exc
    _audit(
        session,
        actor_id=actor_id,
        action="dispatch.capability.registered",
        resource_type="dispatch_capability",
        resource_id=f"{service.service_key}/{tool_contract_id}@{tool_contract_version}",
        details={
            "service_key": service.service_key,
            "tool_contract_id": tool_contract_id,
            "tool_contract_version": tool_contract_version,
            "from_status": None,
            "to_status": "REGISTERED",
        },
    )
    return session.get(DispatchCapability, row.id, populate_existing=True)  # type: ignore[return-value]


def update_capability_declaration(
    session: Session,
    capability_id: int,
    declaration: Any,
    *,
    actor_id: int,
    registry: ConnectorRegistry | None = None,
) -> DispatchCapability:
    """Replace a ``REGISTERED`` capability declaration (hash not locked yet)."""

    _validate_actor_required(session, actor_id)
    raw = _copy_declaration(declaration, field="capability")
    row = session.get(DispatchCapability, capability_id, populate_existing=True)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    service = _lock_service_row(session, row.service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    if service.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={
                "service_id": service.id,
                "service_key": service.service_key,
            },
        )
    if row.lifecycle_status != "REGISTERED":
        raise CatalogError(
            "contract_immutable",
            context={
                "capability_id": capability_id,
                "lifecycle_status": row.lifecycle_status,
            },
        )
    _validate_internal_capability_registration(service, raw, registry=registry)
    result = session.execute(
        update(DispatchCapability)
        .where(
            DispatchCapability.id == capability_id,
            DispatchCapability.lifecycle_status == "REGISTERED",
        )
        .values(declaration=raw)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise CatalogError(
            "contract_immutable", context={"capability_id": capability_id}
        )
    _audit(
        session,
        actor_id=actor_id,
        action="dispatch.capability.declaration_updated",
        resource_type="dispatch_capability",
        resource_id=(
            f"{service.service_key}/{row.tool_contract_id}"
            f"@{row.tool_contract_version}"
        ),
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "lifecycle_status": "REGISTERED",
        },
    )
    return session.get(DispatchCapability, capability_id, populate_existing=True)  # type: ignore[return-value]


def _status_reason_code(prefix: str, row: DispatchService | DispatchCapability) -> str | None:
    if row.lifecycle_status == "PUBLISHED":
        return None
    if row.lifecycle_status == "SUSPENDED":
        if row.suspension_reason == "contract_drift":
            return f"{prefix}_suspended_contract_drift"
        return f"{prefix}_suspended"
    if row.lifecycle_status == "REMOVED":
        return f"{prefix}_removed"
    return f"{prefix}_not_published"


def check_dispatch_gate(
    session: Session,
    *,
    company_id: int,
    service_key: str,
    tool_contract_id: str,
    tool_contract_version: str,
    tool_contract_hash: str,
    registry: ConnectorRegistry | None = None,
) -> GateDecision:
    """Catalog-level dispatch gate; never suspends or mutates state."""

    service = get_service_by_key(session, service_key)
    if service is None:
        return GateDecision(False, "unknown_contract")
    capability = session.scalar(
        select(DispatchCapability)
        .where(
            DispatchCapability.service_id == service.id,
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .execution_options(populate_existing=True)
    )
    if capability is None:
        return GateDecision(False, "unknown_contract")

    service_reason = _status_reason_code("service", service)
    if service_reason is not None:
        return GateDecision(False, service_reason)
    if service.health_status == "unhealthy":
        return GateDecision(False, "service_unhealthy")
    capability_reason = _status_reason_code("capability", capability)
    if capability_reason is not None:
        return GateDecision(False, capability_reason)

    if service.driver_kind == "internal_in_process":
        active_registry = (
            registry if registry is not None else default_connector_registry()
        )
        if (
            not service.internal_adapter_id
            or not service.internal_adapter_version
            or not capability.internal_operation
            or not active_registry.has_operation(
                service.internal_adapter_id,
                service.internal_adapter_version,
                capability.internal_operation,
            )
        ):
            return GateDecision(False, "internal_adapter_unregistered")
    elif service.driver_kind == "mcp_streamable_http":
        if (
            not capability.hub_tool_name
            or not capability.upstream_tool_name
            or not capability.mapping_version
        ):
            return GateDecision(False, "tool_mapping_invalid")

    if capability.upstream_tool_name is not None and (
        not capability.hub_tool_name or not capability.mapping_version
    ):
        return GateDecision(False, "tool_mapping_invalid")

    service_companies = set(
        session.scalars(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service.id
            )
        ).all()
    )
    capability_companies = set(
        session.scalars(
            select(DispatchCapabilityCompany.company_id).where(
                DispatchCapabilityCompany.capability_id == capability.id
            )
        ).all()
    )
    if (
        company_id not in service_companies
        or company_id not in capability_companies
    ):
        return GateDecision(False, "company_not_applicable")

    if tool_contract_hash != capability.tool_contract_hash:
        return GateDecision(False, "contract_hash_mismatch")
    return GateDecision(True, None)


def reconcile_contract(
    session: Session,
    *,
    service_key: str,
    tool_contract_id: str,
    tool_contract_version: str,
) -> ReconciliationRecord | None:
    """Read-only historical contract/hash lookup for unsettled reconciliation."""

    service = get_service_by_key(session, service_key)
    if service is None:
        return None
    capability = session.scalar(
        select(DispatchCapability)
        .where(
            DispatchCapability.service_id == service.id,
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .execution_options(populate_existing=True)
    )
    if capability is None:
        return None
    return ReconciliationRecord(
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
        service_contract_hash=service.contract_hash,
        contract_hash_algorithm=capability.contract_hash_algorithm,
        canonicalization_version=capability.canonicalization_version,
        service_contract={
            "service_key": service.service_key,
            "name": service.name,
            "transport_protocol": service.transport_protocol,
            "endpoint_url": service.endpoint_url,
            "oauth_discovery_url": service.oauth_discovery_url,
            "callback_url": service.callback_url,
            "webhook_url": service.webhook_url,
            "auth_mode": service.auth_mode,
            "driver_kind": service.driver_kind,
            "egress_policy": copy.deepcopy(service.egress_policy),
        },
        capability_declaration=copy.deepcopy(capability.declaration),
    )
