"""Lifecycle state machine, verification, approval, drift and retirement.

Every transition is an atomic conditional ``UPDATE ... WHERE id = :id AND
lifecycle_status = :expected``; a zero row count is treated as an illegal (or
stale/concurrent) transition, rolls back and raises :class:`CatalogError`.
Audit events are written in the same transaction as the state change.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, null as sa_null, select, update
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Company
from app.dispatch.catalog.contract import (
    CANONICALIZATION_VERSION,
    CONTRACT_HASH_ALGORITHM,
    HEALTH_STATUSES,
    RESERVED_HUB_TOOL_PREFIXES,
    SHA256_HEX_PATTERN,
    contract_hash,
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.egress import EgressResolver
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import (
    _lock_capability_row,
    _lock_service_row,
    _validate_actor,
    _validate_actor_required,
    get_capability,
    get_service,
    service_contract_from_row,
)
from app.dispatch.registry import ConnectorRegistry

__all__ = [
    "LEGAL_TRANSITIONS",
    "SERVICE_STATES",
    "SUSPENSION_REASON_CONTRACT_DRIFT",
    "detect_capability_drift",
    "detect_service_drift",
    "is_legal_transition",
    "publish_capability",
    "publish_service",
    "remove_capability",
    "remove_service",
    "resume_capability",
    "resume_service",
    "set_capability_applicable_companies",
    "set_service_applicable_companies",
    "suspend_capability",
    "suspend_service",
    "update_service_health",
    "verify_capability",
    "verify_service",
]

SERVICE_STATES: tuple[str, ...] = (
    "REGISTERED",
    "VERIFIED",
    "PUBLISHED",
    "SUSPENDED",
    "REMOVED",
)

LEGAL_TRANSITIONS: dict[str, frozenset[str]] = {
    "REGISTERED": frozenset({"VERIFIED", "REMOVED"}),
    "VERIFIED": frozenset({"PUBLISHED", "REMOVED"}),
    "PUBLISHED": frozenset({"SUSPENDED", "REMOVED"}),
    "SUSPENDED": frozenset({"PUBLISHED", "REMOVED"}),
    "REMOVED": frozenset(),
}

SUSPENSION_REASON_CONTRACT_DRIFT = "contract_drift"


def _now() -> datetime:
    return datetime.now(UTC)


def is_legal_transition(from_status: str, to_status: str) -> bool:
    """Pure state-machine check shared by both catalog levels."""

    return to_status in LEGAL_TRANSITIONS.get(from_status, frozenset())


def _require_legal(from_status: str, to_status: str, *, entity: str) -> None:
    if not is_legal_transition(from_status, to_status):
        raise CatalogError(
            "invalid_transition",
            context={
                "entity": entity,
                "from_status": from_status,
                "to_status": to_status,
            },
        )


def _atomic_update(
    session: Session,
    model: type[DispatchService] | type[DispatchCapability],
    row_id: int,
    *,
    expected_status: str,
    new_status: str,
    values: dict[str, Any],
    entity: str,
) -> None:
    """Conditional status update; zero rows means illegal/stale -> rollback."""

    session.flush()
    result = session.execute(
        update(model)
        .where(model.id == row_id, model.lifecycle_status == expected_status)
        .values(lifecycle_status=new_status, **values)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise CatalogError(
            "invalid_transition",
            context={
                "entity": entity,
                "expected_status": expected_status,
                "to_status": new_status,
                "reason": "stale_or_concurrent_state",
            },
        )


def _audit_transition(
    session: Session,
    *,
    actor_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str,
    from_status: str | None,
    to_status: str,
    details: Mapping[str, Any] | None = None,
) -> None:
    payload: dict[str, Any] = {
        "from_status": from_status,
        "to_status": to_status,
    }
    if details:
        payload.update(details)
    record_event(
        session,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=payload,
    )


def _capability_resource_id(
    service: DispatchService, capability: DispatchCapability
) -> str:
    return (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )


def _validate_approver(session: Session, approver_employee_id: Any) -> int:
    return _validate_actor(
        session,
        approver_employee_id,
        missing_code="approver_required",
        invalid_code="invalid_approver",
        field="approver_employee_id",
    )


def _validate_companies(session: Session, company_ids: Any) -> list[int]:
    if company_ids is None:
        raise CatalogError("applicable_companies_required", context={})
    if not isinstance(company_ids, (list, tuple, set, frozenset)):
        raise CatalogError("applicable_companies_required", context={})
    if not company_ids:
        raise CatalogError("applicable_companies_required", context={})
    normalized: set[int] = set()
    for company_id in company_ids:
        if isinstance(company_id, bool) or not isinstance(company_id, int):
            raise CatalogError("invalid_company", context={"company_id": company_id})
        normalized.add(company_id)
    existing = set(
        session.scalars(
            select(Company.id).where(Company.id.in_(normalized))
        ).all()
    )
    missing = normalized - existing
    if missing:
        raise CatalogError(
            "unknown_company", context={"company_ids": sorted(missing)}
        )
    return sorted(normalized)


def _validate_scope_expected_hash(expected: Any, locked: str | None) -> None:
    if locked is None or not isinstance(expected, str) or expected != locked:
        raise CatalogError(
            "contract_mismatch",
            context={"locked_contract_hash": locked},
        )


def _validate_expected_hash(expected: Any, locked: str | None) -> None:
    if (
        locked is None
        or not isinstance(expected, str)
        or expected != locked
    ):
        raise CatalogError(
            "approval_hash_mismatch",
            context={"locked_contract_hash": locked},
        )


def _resolve_observed_hash(
    observed_contract_hash: Any,
    observed_contract: Any,
) -> str:
    if (observed_contract_hash is None) == (observed_contract is None):
        raise CatalogError(
            "invalid_observed_contract",
            context={"reason": "exactly_one_required"},
        )
    if observed_contract is not None:
        if not isinstance(observed_contract, Mapping):
            raise CatalogError(
                "invalid_observed_contract",
                context={"field": "observed_contract"},
            )
        try:
            return contract_hash(observed_contract)
        except CatalogError as exc:
            raise CatalogError(
                "invalid_observed_contract", context=dict(exc.context)
            ) from exc
    if not isinstance(observed_contract_hash, str) or not SHA256_HEX_PATTERN.fullmatch(
        observed_contract_hash
    ):
        raise CatalogError(
            "invalid_observed_contract",
            context={"field": "observed_contract_hash"},
        )
    return observed_contract_hash


def _validate_suspension_reason(reason: Any) -> str:
    if not isinstance(reason, str) or not reason.strip():
        raise CatalogError("suspension_reason_required", context={})
    return reason


# ---------------------------------------------------------------------------
# Technical verification (REGISTERED -> VERIFIED, locks contract hash)
# ---------------------------------------------------------------------------


def _effective_hub_tool_name(capability: DispatchCapability) -> str:
    return capability.hub_tool_name or capability.tool_contract_id


def _check_published_tool_name_conflicts(
    session: Session,
    *,
    company_capabilities: Mapping[int, list[DispatchCapability]],
) -> None:
    """Serialize per-company conflict checks and reject colliding capabilities.

    Callers pass ``{company_id: [candidate_cap, ...]}`` describing the exact
    capabilities that will be active for each company.  Locks target
    ``companies`` rows in ascending ``id`` order so concurrent publishes,
    resumes, and scope changes across different services cannot race past the
    conflict check.
    """
    filtered = {
        cid: list(caps)
        for cid, caps in company_capabilities.items()
        if caps
    }
    if not filtered:
        return

    sorted_company_ids = sorted(filtered.keys())
    # Serialize cross-service tool-name / contract-version claims per company.
    # Lock order across the catalog is always:
    #   dispatch_services -> dispatch_capabilities -> companies (ORDER BY id).
    session.scalars(
        select(Company.id)
        .where(Company.id.in_(sorted_company_ids))
        .order_by(Company.id)
        .with_for_update()
    ).all()

    seen_hub_by_company: dict[int, dict[str, int]] = {}
    seen_contract_by_company: dict[int, dict[tuple[str, str], int]] = {}
    all_candidate_ids: set[int] = set()

    for cid in sorted_company_ids:
        hub_map: dict[str, int] = {}
        contract_map: dict[tuple[str, str], int] = {}
        for cap in filtered[cid]:
            all_candidate_ids.add(cap.id)
            eff_name = _effective_hub_tool_name(cap)
            if eff_name.startswith(RESERVED_HUB_TOOL_PREFIXES):
                raise CatalogError(
                    "tool_mapping_invalid",
                    context={
                        "company_id": cid,
                        "hub_tool_name": eff_name,
                        "reason": "reserved_namespace",
                    },
                )
            if eff_name in hub_map:
                raise CatalogError(
                    "tool_name_conflict",
                    context={
                        "company_id": cid,
                        "hub_tool_name": eff_name,
                        "capability_id": cap.id,
                        "conflicting_capability_id": hub_map[eff_name],
                    },
                )
            hub_map[eff_name] = cap.id
            ckey = (cap.tool_contract_id, cap.tool_contract_version)
            if ckey in contract_map:
                raise CatalogError(
                    "tool_name_conflict",
                    context={
                        "company_id": cid,
                        "tool_contract_id": cap.tool_contract_id,
                        "tool_contract_version": cap.tool_contract_version,
                        "capability_id": cap.id,
                        "conflicting_capability_id": contract_map[ckey],
                    },
                )
            contract_map[ckey] = cap.id
        seen_hub_by_company[cid] = hub_map
        seen_contract_by_company[cid] = contract_map

    existing_rows = session.execute(
        select(
            DispatchCapability,
            DispatchService.service_key,
            DispatchCapabilityCompany.company_id,
        )
        .join(DispatchService, DispatchCapability.service_id == DispatchService.id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .join(
            DispatchCapabilityCompany,
            DispatchCapabilityCompany.capability_id == DispatchCapability.id,
        )
        .where(
            DispatchService.lifecycle_status == "PUBLISHED",
            DispatchCapability.lifecycle_status == "PUBLISHED",
            DispatchServiceCompany.company_id.in_(sorted_company_ids),
            DispatchCapabilityCompany.company_id == DispatchServiceCompany.company_id,
        )
        .execution_options(populate_existing=True)
    ).all()

    for other_cap, other_service_key, company_id in existing_rows:
        if other_cap.id in all_candidate_ids:
            continue
        other_name = _effective_hub_tool_name(other_cap)
        if other_name in seen_hub_by_company[company_id]:
            raise CatalogError(
                "tool_name_conflict",
                context={
                    "company_id": company_id,
                    "hub_tool_name": other_name,
                    "conflicting_service_key": other_service_key,
                    "conflicting_capability_id": other_cap.id,
                },
            )
        other_key = (other_cap.tool_contract_id, other_cap.tool_contract_version)
        if other_key in seen_contract_by_company[company_id]:
            raise CatalogError(
                "tool_name_conflict",
                context={
                    "company_id": company_id,
                    "tool_contract_id": other_cap.tool_contract_id,
                    "tool_contract_version": other_cap.tool_contract_version,
                    "conflicting_service_key": other_service_key,
                    "conflicting_capability_id": other_cap.id,
                },
            )


def _service_company_capability_map(
    session: Session,
    service_id: int,
    company_ids: list[int],
) -> dict[int, list[DispatchCapability]]:
    """Return ``{company_id: [PUBLISHED cap, ...]}`` for the service."""
    if not company_ids:
        return {}
    rows = session.execute(
        select(DispatchCapability, DispatchCapabilityCompany.company_id)
        .join(
            DispatchCapabilityCompany,
            DispatchCapabilityCompany.capability_id == DispatchCapability.id,
        )
        .where(
            DispatchCapability.service_id == service_id,
            DispatchCapability.lifecycle_status == "PUBLISHED",
            DispatchCapabilityCompany.company_id.in_(company_ids),
        )
        .execution_options(populate_existing=True)
    ).all()
    by_company: dict[int, list[DispatchCapability]] = {}
    for cap, company_id in rows:
        by_company.setdefault(company_id, []).append(cap)
    return by_company


def _capability_applicable_company_ids(
    session: Session, capability_id: int
) -> list[int]:
    return sorted(
        set(
            session.scalars(
                select(DispatchCapabilityCompany.company_id).where(
                    DispatchCapabilityCompany.capability_id == capability_id
                )
            ).all()
        )
    )


def _service_applicable_company_ids(
    session: Session, service_id: int
) -> list[int]:
    return sorted(
        set(
            session.scalars(
                select(DispatchServiceCompany.company_id).where(
                    DispatchServiceCompany.service_id == service_id
                )
            ).all()
        )
    )


def verify_service(
    session: Session,
    service_id: int,
    *,
    actor_id: int,
    resolver: EgressResolver | None = None,
    registry: ConnectorRegistry | None = None,
) -> DispatchService:
    row = get_service(session, service_id)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    _validate_actor_required(session, actor_id)
    _require_legal(row.lifecycle_status, "VERIFIED", entity="service")
    normalized = normalize_service_declaration(
        row.declaration, resolver=resolver, registry=registry
    )
    service_hash = hash_service_contract(normalized)
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status="REGISTERED",
        new_status="VERIFIED",
        values={
            "name": normalized["name"],
            "transport_protocol": normalized["transport_protocol"],
            "endpoint_url": normalized.get("endpoint_url"),
            "oauth_discovery_url": normalized.get("oauth_discovery_url"),
            "callback_url": normalized.get("callback_url"),
            "webhook_url": normalized.get("webhook_url"),
            "auth_mode": normalized["auth_mode"],
            "driver_kind": normalized["driver_kind"],
            "egress_policy": (
                sa_null()
                if normalized.get("egress_policy") is None
                else normalized["egress_policy"]
            ),
            "internal_adapter_id": normalized.get("internal_adapter_id"),
            "internal_adapter_version": normalized.get("internal_adapter_version"),
            "declaration": normalized,
            "contract_hash": service_hash,
            "contract_hash_algorithm": CONTRACT_HASH_ALGORITHM,
            "canonicalization_version": CANONICALIZATION_VERSION,
            "verified_at": now,
            "updated_at": now,
        },
        entity="service",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.service.verified",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status="REGISTERED",
        to_status="VERIFIED",
        details={
            "service_key": row.service_key,
            "reason": "technical_verification_passed",
            "contract_hash": service_hash,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def verify_capability(
    session: Session,
    capability_id: int,
    *,
    actor_id: int,
    resolver: EgressResolver | None = None,
    registry: ConnectorRegistry | None = None,
) -> DispatchCapability:
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    _validate_actor_required(session, actor_id)
    service = _lock_service_row(session, row.service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    row = _lock_capability_row(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    if service.lifecycle_status not in {"VERIFIED", "PUBLISHED"}:
        raise CatalogError(
            "service_not_verified",
            context={
                "service_key": service.service_key,
                "service_status": service.lifecycle_status,
            },
        )
    _require_legal(row.lifecycle_status, "VERIFIED", entity="capability")
    normalized = normalize_capability_declaration(
        row.declaration,
        driver_kind=service.driver_kind,
        internal_adapter_id=service.internal_adapter_id,
        internal_adapter_version=service.internal_adapter_version,
        tool_contract_id=row.tool_contract_id,
        registry=registry,
    )
    mapping = normalized.get("tool_mapping") or {}
    capability_hash = hash_capability_contract(
        service_contract=service_contract_from_row(service),
        tool_contract_id=row.tool_contract_id,
        tool_contract_version=row.tool_contract_version,
        declaration=normalized,
    )
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status="REGISTERED",
        new_status="VERIFIED",
        values={
            "declaration": normalized,
            "risk_level": normalized["risk"]["level"],
            "required_permissions": normalized["required_permissions"],
            "confirmation_policy": normalized["confirmation_policy"],
            "internal_operation": normalized.get("internal_operation"),
            "hub_tool_name": mapping.get("hub_tool_name"),
            "upstream_tool_name": mapping.get("upstream_tool_name"),
            "mapping_version": mapping.get("mapping_version"),
            "timeout_seconds": normalized["timeout"]["seconds"],
            "budget": normalized["budget"],
            "hooks": normalized["hooks"],
            "compensation": normalized["compensation"],
            "direct_bypass_risk": normalized["direct_bypass_risk"],
            "tool_contract_hash": capability_hash,
            "contract_hash_algorithm": CONTRACT_HASH_ALGORITHM,
            "canonicalization_version": CANONICALIZATION_VERSION,
            "verified_at": now,
            "updated_at": now,
        },
        entity="capability",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.capability.verified",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status="REGISTERED",
        to_status="VERIFIED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": "technical_verification_passed",
            "contract_hash": capability_hash,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Approval publication (VERIFIED -> PUBLISHED)
# ---------------------------------------------------------------------------


def publish_service(
    session: Session,
    service_id: int,
    *,
    approver_employee_id: int | None,
    company_ids: Any,
    expected_contract_hash: str | None,
) -> DispatchService:
    row = get_service(session, service_id)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    _require_legal(row.lifecycle_status, "PUBLISHED", entity="service")
    companies = _validate_companies(session, company_ids)
    approver_id = _validate_approver(session, approver_employee_id)
    _validate_expected_hash(expected_contract_hash, row.contract_hash)
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status="VERIFIED",
        new_status="PUBLISHED",
        values={
            "approver_employee_id": approver_id,
            "approved_at": now,
            "approved_contract_hash": row.contract_hash,
            "published_at": now,
            "updated_at": now,
        },
        entity="service",
    )
    # Replace any scope rows created via set_*_applicable_companies on a
    # VERIFIED row; the explicit publish company_ids remain authoritative.
    session.execute(
        delete(DispatchServiceCompany).where(
            DispatchServiceCompany.service_id == service_id
        )
    )
    session.add_all(
        [
            DispatchServiceCompany(service_id=service_id, company_id=company_id)
            for company_id in companies
        ]
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=approver_id,
        action="dispatch.service.published",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status="VERIFIED",
        to_status="PUBLISHED",
        details={
            "service_key": row.service_key,
            "reason": "approved",
            "approver_employee_id": approver_id,
            "approved_contract_hash": row.contract_hash,
            "contract_hash": row.contract_hash,
            "company_ids": companies,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def publish_capability(
    session: Session,
    capability_id: int,
    *,
    approver_employee_id: int | None,
    company_ids: Any,
    expected_contract_hash: str | None,
) -> DispatchCapability:
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    service = _lock_service_row(session, row.service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    row = _lock_capability_row(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    _require_legal(row.lifecycle_status, "PUBLISHED", entity="capability")
    if service.lifecycle_status != "PUBLISHED":
        raise CatalogError(
            "service_not_published",
            context={
                "service_key": service.service_key,
                "service_status": service.lifecycle_status,
            },
        )
    companies = _validate_companies(session, company_ids)
    approver_id = _validate_approver(session, approver_employee_id)
    _validate_expected_hash(expected_contract_hash, row.tool_contract_hash)
    eff_name = _effective_hub_tool_name(row)
    if eff_name.startswith(RESERVED_HUB_TOOL_PREFIXES):
        raise CatalogError(
            "tool_mapping_invalid",
            context={"hub_tool_name": eff_name, "reason": "reserved_namespace"},
        )
    _check_published_tool_name_conflicts(
        session,
        company_capabilities={cid: [row] for cid in companies},
    )
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status="VERIFIED",
        new_status="PUBLISHED",
        values={
            "approver_employee_id": approver_id,
            "approved_at": now,
            "approved_contract_hash": row.tool_contract_hash,
            "published_at": now,
            "updated_at": now,
        },
        entity="capability",
    )
    # Replace any scope rows created via set_*_applicable_companies on a
    # VERIFIED row; the explicit publish company_ids remain authoritative.
    session.execute(
        delete(DispatchCapabilityCompany).where(
            DispatchCapabilityCompany.capability_id == capability_id
        )
    )
    session.add_all(
        [
            DispatchCapabilityCompany(
                capability_id=capability_id, company_id=company_id
            )
            for company_id in companies
        ]
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=approver_id,
        action="dispatch.capability.published",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status="VERIFIED",
        to_status="PUBLISHED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": "approved",
            "approver_employee_id": approver_id,
            "approved_contract_hash": row.tool_contract_hash,
            "contract_hash": row.tool_contract_hash,
            "company_ids": companies,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Suspension (PUBLISHED -> SUSPENDED) and drift auto-suspension
# ---------------------------------------------------------------------------


def suspend_service(
    session: Session,
    service_id: int,
    *,
    actor_id: int,
    reason: str = "manual",
) -> DispatchService:
    row = get_service(session, service_id)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    _validate_actor_required(session, actor_id)
    _require_legal(row.lifecycle_status, "SUSPENDED", entity="service")
    checked_reason = _validate_suspension_reason(reason)
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status="PUBLISHED",
        new_status="SUSPENDED",
        values={
            "suspension_reason": checked_reason,
            "suspended_at": now,
            "updated_at": now,
        },
        entity="service",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.service.suspended",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status="PUBLISHED",
        to_status="SUSPENDED",
        details={
            "service_key": row.service_key,
            "reason": checked_reason,
            "contract_hash": row.contract_hash,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def suspend_capability(
    session: Session,
    capability_id: int,
    *,
    actor_id: int,
    reason: str = "manual",
) -> DispatchCapability:
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    _validate_actor_required(session, actor_id)
    service = get_service(session, row.service_id)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    _require_legal(row.lifecycle_status, "SUSPENDED", entity="capability")
    checked_reason = _validate_suspension_reason(reason)
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status="PUBLISHED",
        new_status="SUSPENDED",
        values={
            "suspension_reason": checked_reason,
            "suspended_at": now,
            "updated_at": now,
        },
        entity="capability",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.capability.suspended",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status="PUBLISHED",
        to_status="SUSPENDED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": checked_reason,
            "contract_hash": row.tool_contract_hash,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Service health tracking (mutable after REGISTERED; unhealthy fails closed)
# ---------------------------------------------------------------------------


def update_service_health(
    session: Session,
    service_id: int,
    *,
    health_status: str,
    actor_id: int | None = None,
    reason: str | None = None,
) -> DispatchService:
    """Update a service module's observed health status with audit logging."""
    if not isinstance(health_status, str) or health_status not in HEALTH_STATUSES:
        raise CatalogError(
            "invalid_health_status", context={"health_status": health_status}
        )
    validated_actor_id: int | None = None
    if actor_id is not None:
        validated_actor_id = _validate_actor_required(session, actor_id)
    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={"service_id": row.id, "service_key": row.service_key},
        )
    previous_health = row.health_status
    now = _now()
    session.execute(
        update(DispatchService)
        .where(DispatchService.id == service_id)
        .values(
            health_status=health_status,
            health_checked_at=now,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=validated_actor_id,
        action="dispatch.service.health_updated",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status=row.lifecycle_status,
        to_status=row.lifecycle_status,
        details={
            "service_key": row.service_key,
            "previous_health_status": previous_health,
            "health_status": health_status,
            "reason": reason or "health_check",
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def detect_service_drift(
    session: Session,
    service_id: int,
    *,
    observed_contract_hash: str | None = None,
    observed_contract: Mapping[str, Any] | None = None,
) -> DispatchService:
    """Auto-suspend a PUBLISHED service when trusted observation drifts."""

    row = get_service(session, service_id)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status != "PUBLISHED":
        return row
    observed = _resolve_observed_hash(observed_contract_hash, observed_contract)
    if observed == row.contract_hash:
        return row
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status="PUBLISHED",
        new_status="SUSPENDED",
        values={
            "suspension_reason": SUSPENSION_REASON_CONTRACT_DRIFT,
            "observed_contract_hash": observed,
            "suspended_at": now,
            "updated_at": now,
        },
        entity="service",
    )
    _audit_transition(
        session,
        actor_id=None,
        action="dispatch.service.drift_suspended",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status="PUBLISHED",
        to_status="SUSPENDED",
        details={
            "service_key": row.service_key,
            "reason": SUSPENSION_REASON_CONTRACT_DRIFT,
            "contract_hash": row.contract_hash,
            "observed_contract_hash": observed,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def detect_capability_drift(
    session: Session,
    capability_id: int,
    *,
    observed_contract_hash: str | None = None,
    observed_contract: Mapping[str, Any] | None = None,
) -> DispatchCapability:
    """Auto-suspend a PUBLISHED capability when trusted observation drifts."""

    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    if row.lifecycle_status != "PUBLISHED":
        return row
    service = get_service(session, row.service_id)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    observed = _resolve_observed_hash(observed_contract_hash, observed_contract)
    if observed == row.tool_contract_hash:
        return row
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status="PUBLISHED",
        new_status="SUSPENDED",
        values={
            "suspension_reason": SUSPENSION_REASON_CONTRACT_DRIFT,
            "observed_contract_hash": observed,
            "suspended_at": now,
            "updated_at": now,
        },
        entity="capability",
    )
    _audit_transition(
        session,
        actor_id=None,
        action="dispatch.capability.drift_suspended",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status="PUBLISHED",
        to_status="SUSPENDED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": SUSPENSION_REASON_CONTRACT_DRIFT,
            "contract_hash": row.tool_contract_hash,
            "observed_contract_hash": observed,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Recovery (SUSPENDED -> PUBLISHED, requires matching observation + recheck)
# ---------------------------------------------------------------------------


def resume_service(
    session: Session,
    service_id: int,
    *,
    actor_id: int,
    observed_contract_hash: str | None = None,
    observed_contract: Mapping[str, Any] | None = None,
    resolver: EgressResolver | None = None,
    registry: ConnectorRegistry | None = None,
) -> DispatchService:
    _validate_actor_required(session, actor_id)
    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    _require_legal(row.lifecycle_status, "PUBLISHED", entity="service")
    observed = _resolve_observed_hash(observed_contract_hash, observed_contract)
    if observed != row.contract_hash:
        raise CatalogError(
            "contract_mismatch",
            context={
                "locked_contract_hash": row.contract_hash,
                "observed_contract_hash": observed,
            },
        )
    normalized = normalize_service_declaration(
        row.declaration, resolver=resolver, registry=registry
    )
    recomputed = hash_service_contract(normalized)
    if recomputed != row.contract_hash:
        raise CatalogError(
            "contract_mismatch",
            context={
                "locked_contract_hash": row.contract_hash,
                "recomputed_contract_hash": recomputed,
            },
        )
    service_companies = _service_applicable_company_ids(session, service_id)
    company_caps = _service_company_capability_map(
        session, service_id, service_companies
    )
    _check_published_tool_name_conflicts(
        session,
        company_capabilities=company_caps,
    )
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status="SUSPENDED",
        new_status="PUBLISHED",
        values={
            "suspension_reason": None,
            "suspended_at": None,
            "observed_contract_hash": None,
            "updated_at": now,
        },
        entity="service",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.service.resumed",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status="SUSPENDED",
        to_status="PUBLISHED",
        details={
            "service_key": row.service_key,
            "reason": "contract_reverified",
            "contract_hash": row.contract_hash,
            "observed_contract_hash": observed,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def resume_capability(
    session: Session,
    capability_id: int,
    *,
    actor_id: int,
    observed_contract_hash: str | None = None,
    observed_contract: Mapping[str, Any] | None = None,
    registry: ConnectorRegistry | None = None,
) -> DispatchCapability:
    _validate_actor_required(session, actor_id)
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    service = _lock_service_row(session, row.service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    row = _lock_capability_row(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    _require_legal(row.lifecycle_status, "PUBLISHED", entity="capability")
    if service.lifecycle_status != "PUBLISHED":
        raise CatalogError(
            "service_not_published",
            context={
                "service_key": service.service_key,
                "service_status": service.lifecycle_status,
            },
        )
    observed = _resolve_observed_hash(observed_contract_hash, observed_contract)
    if observed != row.tool_contract_hash:
        raise CatalogError(
            "contract_mismatch",
            context={
                "locked_contract_hash": row.tool_contract_hash,
                "observed_contract_hash": observed,
            },
        )
    normalized = normalize_capability_declaration(
        row.declaration,
        driver_kind=service.driver_kind,
        internal_adapter_id=service.internal_adapter_id,
        internal_adapter_version=service.internal_adapter_version,
        tool_contract_id=row.tool_contract_id,
        registry=registry,
    )
    recomputed = hash_capability_contract(
        service_contract=service_contract_from_row(service),
        tool_contract_id=row.tool_contract_id,
        tool_contract_version=row.tool_contract_version,
        declaration=normalized,
    )
    if recomputed != row.tool_contract_hash:
        raise CatalogError(
            "contract_mismatch",
            context={
                "locked_contract_hash": row.tool_contract_hash,
                "recomputed_contract_hash": recomputed,
            },
        )
    cap_companies = _capability_applicable_company_ids(session, capability_id)
    service_companies = set(_service_applicable_company_ids(session, service.id))
    active_companies = [cid for cid in cap_companies if cid in service_companies]
    _check_published_tool_name_conflicts(
        session,
        company_capabilities={cid: [row] for cid in active_companies},
    )
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status="SUSPENDED",
        new_status="PUBLISHED",
        values={
            "suspension_reason": None,
            "suspended_at": None,
            "observed_contract_hash": None,
            "updated_at": now,
        },
        entity="capability",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.capability.resumed",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status="SUSPENDED",
        to_status="PUBLISHED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": "contract_reverified",
            "contract_hash": row.tool_contract_hash,
            "observed_contract_hash": observed,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Logical retirement (any non-removed state -> REMOVED)
# ---------------------------------------------------------------------------


def remove_service(
    session: Session,
    service_id: int,
    *,
    actor_id: int,
) -> DispatchService:
    _validate_actor_required(session, actor_id)
    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    _require_legal(row.lifecycle_status, "REMOVED", entity="service")
    service_status = row.lifecycle_status
    now = _now()
    _atomic_update(
        session,
        DispatchService,
        service_id,
        expected_status=service_status,
        new_status="REMOVED",
        values={
            "removed_at": now,
            "suspension_reason": None,
            "suspended_at": None,
            "updated_at": now,
        },
        entity="service",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.service.removed",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status=service_status,
        to_status="REMOVED",
        details={
            "service_key": row.service_key,
            "reason": "retired",
            "contract_hash": row.contract_hash,
        },
    )
    session.flush()
    # State cascade (not deletion): retiring a service retires every
    # non-REMOVED capability under it in the same transaction, with its own
    # audit event attributed to the same operator.
    capabilities = list(
        session.scalars(
            select(DispatchCapability)
            .where(
                DispatchCapability.service_id == service_id,
                DispatchCapability.lifecycle_status != "REMOVED",
            )
            .order_by(DispatchCapability.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    for capability in capabilities:
        previous_status = capability.lifecycle_status
        _atomic_update(
            session,
            DispatchCapability,
            capability.id,
            expected_status=previous_status,
            new_status="REMOVED",
            values={
                "removed_at": now,
                "suspension_reason": None,
                "suspended_at": None,
                "updated_at": now,
            },
            entity="capability",
        )
        _audit_transition(
            session,
            actor_id=actor_id,
            action="dispatch.capability.removed",
            resource_type="dispatch_capability",
            resource_id=_capability_resource_id(row, capability),
            from_status=previous_status,
            to_status="REMOVED",
            details={
                "service_key": row.service_key,
                "tool_contract_id": capability.tool_contract_id,
                "tool_contract_version": capability.tool_contract_version,
                "reason": "retired",
                "contract_hash": capability.tool_contract_hash,
                "cascade_from_service": row.service_key,
            },
        )
    return get_service(session, service_id)  # type: ignore[return-value]


def remove_capability(
    session: Session,
    capability_id: int,
    *,
    actor_id: int,
) -> DispatchCapability:
    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    _validate_actor_required(session, actor_id)
    service = get_service(session, row.service_id)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    _require_legal(row.lifecycle_status, "REMOVED", entity="capability")
    now = _now()
    _atomic_update(
        session,
        DispatchCapability,
        capability_id,
        expected_status=row.lifecycle_status,
        new_status="REMOVED",
        values={
            "removed_at": now,
            "suspension_reason": None,
            "suspended_at": None,
            "updated_at": now,
        },
        entity="capability",
    )
    _audit_transition(
        session,
        actor_id=actor_id,
        action="dispatch.capability.removed",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status=row.lifecycle_status,
        to_status="REMOVED",
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": "retired",
            "contract_hash": row.tool_contract_hash,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Service health tracking (mutable after REGISTERED; unhealthy fails closed)
# ---------------------------------------------------------------------------


def update_service_health(
    session: Session,
    service_id: int,
    *,
    health_status: str,
    actor_id: int | None = None,
    reason: str | None = None,
) -> DispatchService:
    """Update a service module's observed health status with audit logging."""
    if not isinstance(health_status, str) or health_status not in HEALTH_STATUSES:
        raise CatalogError(
            "invalid_health_status", context={"health_status": health_status}
        )
    validated_actor_id: int | None = None
    if actor_id is not None:
        validated_actor_id = _validate_actor_required(session, actor_id)
    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={"service_id": row.id, "service_key": row.service_key},
        )
    previous_health = row.health_status
    now = _now()
    session.execute(
        update(DispatchService)
        .where(DispatchService.id == service_id)
        .values(
            health_status=health_status,
            health_checked_at=now,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=validated_actor_id,
        action="dispatch.service.health_updated",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status=row.lifecycle_status,
        to_status=row.lifecycle_status,
        details={
            "service_key": row.service_key,
            "previous_health_status": previous_health,
            "health_status": health_status,
            "reason": reason or "health_check",
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Audited applicable-company scope changes (VERIFIED / PUBLISHED only)
# ---------------------------------------------------------------------------


def _require_scope_change_allowed(
    row: DispatchService | DispatchCapability, *, entity: str
) -> None:
    if row.lifecycle_status not in {"VERIFIED", "PUBLISHED"}:
        raise CatalogError(
            "invalid_transition",
            context={
                "entity": entity,
                "from_status": row.lifecycle_status,
                "allowed": ["VERIFIED", "PUBLISHED"],
                "reason": "state_not_allowed",
            },
        )


def set_service_applicable_companies(
    session: Session,
    service_id: int,
    *,
    approver_employee_id: int | None,
    company_ids: Any,
    expected_contract_hash: str | None,
) -> DispatchService:
    """Replace a VERIFIED/PUBLISHED service's applicable companies.

    Requires an active approver (also the audit actor) and an
    ``expected_contract_hash`` equal to the locked hash (binding the approval
    to the exact contract), makes no change to the locked contract hash or the
    original approval record, and records the before/after company identifier
    lists in the audit event.  The service row is locked (FOR UPDATE) before
    state checks so scope changes are serialized with lifecycle transitions.
    """

    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={"service_id": row.id, "service_key": row.service_key},
        )
    _require_scope_change_allowed(row, entity="service")
    _validate_scope_expected_hash(expected_contract_hash, row.contract_hash)
    companies = _validate_companies(session, company_ids)
    approver_id = _validate_approver(session, approver_employee_id)
    if row.lifecycle_status == "PUBLISHED":
        company_caps = _service_company_capability_map(
            session, service_id, companies
        )
        _check_published_tool_name_conflicts(
            session,
            company_capabilities=company_caps,
        )
    before = sorted(
        set(
            session.scalars(
                select(DispatchServiceCompany.company_id).where(
                    DispatchServiceCompany.service_id == service_id
                )
            ).all()
        )
    )
    session.execute(
        delete(DispatchServiceCompany).where(
            DispatchServiceCompany.service_id == service_id
        )
    )
    session.add_all(
        [
            DispatchServiceCompany(service_id=service_id, company_id=company_id)
            for company_id in companies
        ]
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=approver_id,
        action="dispatch.service.applicable_companies_changed",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status=row.lifecycle_status,
        to_status=row.lifecycle_status,
        details={
            "service_key": row.service_key,
            "reason": "applicable_companies_updated",
            "approver_employee_id": approver_id,
            "before_company_ids": before,
            "after_company_ids": companies,
            "contract_hash": row.contract_hash,
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]


def set_capability_applicable_companies(
    session: Session,
    capability_id: int,
    *,
    approver_employee_id: int | None,
    company_ids: Any,
    expected_contract_hash: str | None,
) -> DispatchCapability:
    """Replace a VERIFIED/PUBLISHED capability's applicable companies.

    The parent service must also be VERIFIED/PUBLISHED (a SUSPENDED parent is
    rejected).  Locks are taken in a fixed order (parent service FOR SHARE,
    then capability FOR UPDATE) to stay mutually exclusive with
    ``remove_service`` and with service-scope changes.
    """

    row = get_capability(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    service = _lock_service_row(session, row.service_id, exclusive=False)
    if service is None:
        raise CatalogError("not_found", context={"service_id": row.service_id})
    row = _lock_capability_row(session, capability_id)
    if row is None:
        raise CatalogError("not_found", context={"capability_id": capability_id})
    if service.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={"service_id": service.id, "service_key": service.service_key},
        )
    if service.lifecycle_status not in {"VERIFIED", "PUBLISHED"}:
        raise CatalogError(
            "invalid_transition",
            context={
                "entity": "service",
                "from_status": service.lifecycle_status,
                "allowed": ["VERIFIED", "PUBLISHED"],
                "reason": "state_not_allowed",
            },
        )
    _require_scope_change_allowed(row, entity="capability")
    _validate_scope_expected_hash(
        expected_contract_hash, row.tool_contract_hash
    )
    companies = _validate_companies(session, company_ids)
    approver_id = _validate_approver(session, approver_employee_id)
    if service.lifecycle_status == "PUBLISHED" and row.lifecycle_status == "PUBLISHED":
        service_companies = set(
            _service_applicable_company_ids(session, service.id)
        )
        active_companies = [cid for cid in companies if cid in service_companies]
        _check_published_tool_name_conflicts(
            session,
            company_capabilities={cid: [row] for cid in active_companies},
        )
    before = sorted(
        set(
            session.scalars(
                select(DispatchCapabilityCompany.company_id).where(
                    DispatchCapabilityCompany.capability_id == capability_id
                )
            ).all()
        )
    )
    session.execute(
        delete(DispatchCapabilityCompany).where(
            DispatchCapabilityCompany.capability_id == capability_id
        )
    )
    session.add_all(
        [
            DispatchCapabilityCompany(
                capability_id=capability_id, company_id=company_id
            )
            for company_id in companies
        ]
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=approver_id,
        action="dispatch.capability.applicable_companies_changed",
        resource_type="dispatch_capability",
        resource_id=_capability_resource_id(service, row),
        from_status=row.lifecycle_status,
        to_status=row.lifecycle_status,
        details={
            "service_key": service.service_key,
            "tool_contract_id": row.tool_contract_id,
            "tool_contract_version": row.tool_contract_version,
            "reason": "applicable_companies_updated",
            "approver_employee_id": approver_id,
            "before_company_ids": before,
            "after_company_ids": companies,
            "contract_hash": row.tool_contract_hash,
        },
    )
    return get_capability(session, capability_id)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Service health tracking (mutable after REGISTERED; unhealthy fails closed)
# ---------------------------------------------------------------------------


def update_service_health(
    session: Session,
    service_id: int,
    *,
    health_status: str,
    actor_id: int | None = None,
    reason: str | None = None,
) -> DispatchService:
    """Update a service module's observed health status with audit logging."""
    if not isinstance(health_status, str) or health_status not in HEALTH_STATUSES:
        raise CatalogError(
            "invalid_health_status", context={"health_status": health_status}
        )
    validated_actor_id: int | None = None
    if actor_id is not None:
        validated_actor_id = _validate_actor_required(session, actor_id)
    row = _lock_service_row(session, service_id, exclusive=True)
    if row is None:
        raise CatalogError("not_found", context={"service_id": service_id})
    if row.lifecycle_status == "REMOVED":
        raise CatalogError(
            "service_removed",
            context={"service_id": row.id, "service_key": row.service_key},
        )
    previous_health = row.health_status
    now = _now()
    session.execute(
        update(DispatchService)
        .where(DispatchService.id == service_id)
        .values(
            health_status=health_status,
            health_checked_at=now,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    session.flush()
    _audit_transition(
        session,
        actor_id=validated_actor_id,
        action="dispatch.service.health_updated",
        resource_type="dispatch_service",
        resource_id=row.service_key,
        from_status=row.lifecycle_status,
        to_status=row.lifecycle_status,
        details={
            "service_key": row.service_key,
            "previous_health_status": previous_health,
            "health_status": health_status,
            "reason": reason or "health_check",
        },
    )
    return get_service(session, service_id)  # type: ignore[return-value]
