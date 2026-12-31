"""Fixed-template ``catalog.read`` registration and catalog diagnostics (Issue #219).

Registration only creates ``REGISTERED`` rows through the catalog service.  It
never verifies, publishes or commits; the caller owns the transaction.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.dispatch import internal_query as template
from app.dispatch.catalog.contract import (
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import (
    check_dispatch_gate,
    get_service_by_key,
    register_capability,
    register_service,
)
from app.dispatch.registry import default_connector_registry

__all__ = [
    "OnboardingConflict",
    "OnboardingResult",
    "capability_diagnostics",
    "catalog_read_contract",
    "catalog_read_state",
    "register_catalog_read",
]


class OnboardingConflict(Exception):
    """The existing catalog rows do not allow onboarding for this company."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class OnboardingResult:
    service_id: int
    capability_id: int
    created: bool


def catalog_read_contract() -> dict[str, object]:
    """Display facts of the fixed template."""

    return {
        "tool_contract_id": template.CATALOG_READ_TOOL_CONTRACT_ID,
        "version": template.CATALOG_READ_TOOL_CONTRACT_VERSION,
        "hub_tool_name": template.CATALOG_READ_HUB_TOOL_NAME,
        "read_only": True,
        "input": "无参数",
        "returns": ["service_count", "capability_count"],
    }


def _owned_by(session: Session, service: DispatchService, company_id: int) -> bool:
    """Whether this company alone holds the globally keyed service.

    Service and capability bindings must name no other company.  An unbound
    service belongs to the company of the actor who registered it, taken from
    the append-only registration event; without one it belongs to nobody.
    """

    service_companies = set(
        session.scalars(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service.id
            )
        ).all()
    )
    capability_companies = set(
        session.scalars(
            select(DispatchCapabilityCompany.company_id)
            .join(
                DispatchCapability,
                DispatchCapability.id == DispatchCapabilityCompany.capability_id,
            )
            .where(DispatchCapability.service_id == service.id)
        ).all()
    )
    if not (service_companies | capability_companies) <= {company_id}:
        return False
    if service_companies:
        return True
    registrar_company = session.scalar(
        select(Employee.company_id)
        .join(AuditEvent, AuditEvent.actor_id == Employee.id)
        .where(
            AuditEvent.action == "dispatch.service.registered",
            AuditEvent.resource_type == "dispatch_service",
            AuditEvent.resource_id == service.service_key,
        )
        .order_by(AuditEvent.id.asc())
        .limit(1)
    )
    return registrar_company == company_id


def _find_capability(session: Session, service_id: int) -> DispatchCapability | None:
    return session.scalar(
        select(DispatchCapability)
        .where(
            DispatchCapability.service_id == service_id,
            DispatchCapability.tool_contract_id
            == template.CATALOG_READ_TOOL_CONTRACT_ID,
            DispatchCapability.tool_contract_version
            == template.CATALOG_READ_TOOL_CONTRACT_VERSION,
        )
        .execution_options(populate_existing=True)
    )


def _service_matches(service: DispatchService) -> bool:
    expected = template.build_catalog_read_service_declaration()
    try:
        return hash_service_contract(
            normalize_service_declaration(service.declaration)
        ) == hash_service_contract(normalize_service_declaration(expected))
    except CatalogError:
        return False


def _capability_matches(capability: DispatchCapability) -> bool:
    service_contract = normalize_service_declaration(
        template.build_catalog_read_service_declaration()
    )

    def _hash(declaration: object) -> str:
        return hash_capability_contract(
            service_contract=service_contract,
            tool_contract_id=template.CATALOG_READ_TOOL_CONTRACT_ID,
            tool_contract_version=template.CATALOG_READ_TOOL_CONTRACT_VERSION,
            declaration=normalize_capability_declaration(
                declaration,
                driver_kind=service_contract["driver_kind"],
                internal_adapter_id=template.INTERNAL_QUERY_ADAPTER_ID,
                internal_adapter_version=template.INTERNAL_QUERY_ADAPTER_VERSION,
                tool_contract_id=template.CATALOG_READ_TOOL_CONTRACT_ID,
            ),
        )

    try:
        return _hash(capability.declaration) == _hash(
            template.build_catalog_read_capability_declaration()
        )
    except CatalogError:
        return False


def _service_blocker(
    session: Session, service: DispatchService | None, company_id: int
) -> str | None:
    """Why onboarding must refuse this service row, if it must."""

    if service is None or not _owned_by(session, service, company_id):
        return "service_unavailable"
    if service.lifecycle_status == "REMOVED":
        return "service_removed"
    if service.lifecycle_status == "SUSPENDED":
        return "service_suspended"
    if not _service_matches(service):
        return "template_mismatch"
    return None


def _capability_blocker(capability: DispatchCapability) -> str | None:
    """Why onboarding must refuse this capability row, if it must."""

    if capability.lifecycle_status == "REMOVED":
        return "capability_removed"
    if capability.lifecycle_status == "SUSPENDED":
        return "capability_suspended"
    if not _capability_matches(capability):
        return "template_mismatch"
    return None


def catalog_read_blocker(session: Session, *, company_id: int) -> str | None:
    """The conflict onboarding would raise for the current rows (read-only)."""

    service = get_service_by_key(session, template.CATALOG_READ_SERVICE_KEY)
    if service is None:
        return None
    blocker = _service_blocker(session, service, company_id)
    if blocker is not None:
        return blocker
    capability = _find_capability(session, service.id)
    return None if capability is None else _capability_blocker(capability)


def register_catalog_read(
    session: Session, *, actor_id: int, company_id: int
) -> OnboardingResult:
    """Register the fixed service and capability, or reuse identical rows.

    A concurrent first registration loses on the unique service key, which
    rolls the session back; the second pass then reads the committed rows.
    Call this before any other write in the transaction.
    """

    created = False
    service = get_service_by_key(session, template.CATALOG_READ_SERVICE_KEY)
    if service is None:
        try:
            service = register_service(
                session,
                template.build_catalog_read_service_declaration(),
                actor_id=actor_id,
            )
            created = True
        except CatalogError as exc:
            if exc.code != "duplicate_service":
                raise

    service = session.scalar(
        select(DispatchService)
        .where(DispatchService.service_key == template.CATALOG_READ_SERVICE_KEY)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    blocker = _service_blocker(session, service, company_id)
    if blocker is not None:
        raise OnboardingConflict(blocker)

    capability = _find_capability(session, service.id)
    if capability is None:
        capability = register_capability(
            session,
            service_id=service.id,
            tool_contract_id=template.CATALOG_READ_TOOL_CONTRACT_ID,
            tool_contract_version=template.CATALOG_READ_TOOL_CONTRACT_VERSION,
            declaration=template.build_catalog_read_capability_declaration(),
            actor_id=actor_id,
        )
        created = True
    else:
        blocker = _capability_blocker(capability)
        if blocker is not None:
            raise OnboardingConflict(blocker)

    return OnboardingResult(service.id, capability.id, created)


def catalog_read_state(session: Session, *, company_id: int) -> tuple[str, int | None]:
    """Return ``(state, service_id)`` without revealing another company's rows."""

    service = get_service_by_key(session, template.CATALOG_READ_SERVICE_KEY)
    if service is None:
        return "available", None
    if not _owned_by(session, service, company_id):
        return "unavailable", None
    if (
        service.lifecycle_status not in {"REMOVED", "SUSPENDED"}
        and _find_capability(session, service.id) is None
    ):
        return "available", service.id
    return "registered", service.id


_DIAGNOSTIC_MESSAGES: dict[str, str] = {
    "service_not_published": "服务尚未发布。请完成服务校验与人工发布。",
    "service_suspended": "服务已停用。确认原因后通过恢复流程处理。",
    "service_suspended_contract_drift": "服务因契约漂移停用。请核对契约后处理。",
    "service_removed": "服务已退役移除。",
    "service_unhealthy": "服务健康状态异常。请排查后更新健康状态。",
    "capability_not_published": "能力尚未发布。请完成能力校验与人工发布。",
    "capability_suspended": "能力已停用。确认原因后通过恢复流程处理。",
    "capability_suspended_contract_drift": "能力因契约漂移停用。请核对契约后处理。",
    "capability_removed": "能力已退役移除。",
    "company_not_applicable": "服务或能力未对当前组织发布。",
    "internal_adapter_unregistered": "内部适配器未注册。请联系部署维护人员。",
    "tool_mapping_invalid": "工具映射无效。",
    "contract_hash_mismatch": "契约哈希不一致。",
}


def _draft_value(column: str | None, declaration: object, key: str) -> str:
    """The locked column, else the draft declaration's string, else empty.

    Columns stay NULL until verification.  Draft JSON is untrusted, so only
    strings are returned.
    """

    value: object = column
    if value is None and isinstance(declaration, dict):
        value = declaration.get(key)
    return value if isinstance(value, str) else ""


def _runtime_diagnostics(
    service: DispatchService, capability: DispatchCapability
) -> dict[str, str]:
    """Declared operation and handler presence in this process only."""

    declaration = service.declaration
    driver_kind = _draft_value(service.driver_kind, declaration, "driver_kind")
    # Same trigger as registration: either field marks a draft as in-process.
    transport = _draft_value(
        service.transport_protocol, declaration, "transport_protocol"
    )
    if "internal_in_process" not in (driver_kind, transport):
        return {
            "operation_status": "not_applicable",
            "handler_status": "not_applicable",
        }
    registry = default_connector_registry()
    adapter_id = _draft_value(
        service.internal_adapter_id, declaration, "internal_adapter_id"
    )
    version = _draft_value(
        service.internal_adapter_version, declaration, "internal_adapter_version"
    )
    operation = _draft_value(
        capability.internal_operation,
        capability.declaration,
        "internal_operation",
    )
    declared = registry.has_operation(adapter_id, version, operation)
    handler = registry.get_handler(adapter_id, version)
    return {
        "operation_status": "declared" if declared else "undeclared",
        "handler_status": "missing" if handler is None else "present",
    }


def capability_diagnostics(
    session: Session,
    *,
    company_id: int,
    service: DispatchService,
    capabilities: list[DispatchCapability],
) -> list[dict[str, object]]:
    """Catalog gate and runtime wiring per capability (read-only)."""

    items: list[dict[str, object]] = []
    for capability in capabilities:
        gate = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=service.service_key,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            tool_contract_hash=capability.tool_contract_hash or "",
        )
        code = gate.reason_code
        items.append(
            {
                "capability_id": capability.id,
                "tool_contract_id": capability.tool_contract_id,
                "version": capability.tool_contract_version,
                "hub_tool_name": capability.hub_tool_name,
                "visible": gate.allowed,
                "code": code,
                "message": "目录检查通过。"
                if code is None
                else _DIAGNOSTIC_MESSAGES.get(code, "目录检查未通过。"),
                **_runtime_diagnostics(service, capability),
            }
        )
    return items
