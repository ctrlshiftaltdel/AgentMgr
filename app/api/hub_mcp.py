"""Discovery-only MCP server for the independent Hub entry (Issue #166 / #167).

Exposes ONLY read-only service and capability discovery tools:
* ``hub.services.list``
* ``hub.capabilities.search``

No write/submit/cancel/Nextcloud tools are exposed yet.  Every call
re-verifies the Hub Opaque Token via :func:`get_hub_actor_from_mcp_context` and
intersects published catalog entries with live dispatch gate checks
(lifecycle, health, pre-registered internal adapter, explicit tool mapping),
company-wide tool-name and contract-version conflict detection, reserved
namespace filtering, RBAC permissions, and Hub token scopes.  Runtime callers
must re-verify through :func:`resolve_callable_hub_capability` instead of
trusting discovery output or stale actor snapshots.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import (
    HubActor,
    get_hub_actor_from_mcp_context,
    has_required_scopes,
)
from app.db.models.organization import Company, Employee
from app.db.session import SessionLocal
from app.dispatch.catalog.contract import RESERVED_HUB_TOOL_PREFIXES
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import check_dispatch_gate
from app.dispatch.registry import ConnectorRegistry
from app.governance.errors import PrincipalResolutionError
from app.governance.principal import resolve_employee_principal
from app.identity.hub_tokens import AUDIENCE_HUB
from app.identity.models import EmployeeChannelBinding, HubToken
from app.tasks.auth_source import (
    contract_declaration_is_read_only,
    derive_required_auth_scopes,
)

__all__ = [
    "HUB_DISCOVERY_TOOLS",
    "build_hub_mcp_server",
    "resolve_callable_hub_capability",
]

HUB_DISCOVERY_TOOLS: frozenset[str] = frozenset(
    {"hub.services.list", "hub.capabilities.search"}
)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _effective_hub_tool_name(cap_row: DispatchCapability) -> str:
    return cap_row.hub_tool_name or cap_row.tool_contract_id


def _is_reserved_hub_tool_name(name: str) -> bool:
    return name.startswith(RESERVED_HUB_TOOL_PREFIXES)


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
        if triple is None:
            # Unknown or non-triple permission format fails closed.
            return False
        if triple not in effective_permissions:
            return False
    return True


def _published_company_rows(
    session: Session,
    *,
    company_id: int,
) -> list[tuple[DispatchService, DispatchCapability]]:
    return list(
        session.execute(
            select(DispatchService, DispatchCapability)
            .join(
                DispatchServiceCompany,
                DispatchServiceCompany.service_id == DispatchService.id,
            )
            .join(
                DispatchCapability,
                DispatchCapability.service_id == DispatchService.id,
            )
            .join(
                DispatchCapabilityCompany,
                DispatchCapabilityCompany.capability_id == DispatchCapability.id,
            )
            .where(
                DispatchServiceCompany.company_id == company_id,
                DispatchCapabilityCompany.company_id == company_id,
                DispatchService.lifecycle_status == "PUBLISHED",
                DispatchCapability.lifecycle_status == "PUBLISHED",
            )
            .order_by(
                DispatchService.service_key,
                DispatchCapability.tool_contract_id,
                DispatchCapability.tool_contract_version,
            )
            .execution_options(populate_existing=True)
        ).all()
    )


def _conflicting_hub_tool_names(
    rows: list[tuple[DispatchService, DispatchCapability]],
) -> frozenset[str]:
    counts = Counter(_effective_hub_tool_name(cap_row) for _svc, cap_row in rows)
    return frozenset(name for name, count in counts.items() if count > 1)


def _conflicting_contract_pairs(
    rows: list[tuple[DispatchService, DispatchCapability]],
) -> frozenset[tuple[str, str]]:
    counts = Counter(
        (cap_row.tool_contract_id, cap_row.tool_contract_version)
        for _svc, cap_row in rows
    )
    return frozenset(pair for pair, count in counts.items() if count > 1)


def _reverify_hub_actor(
    session: Session,
    actor: HubActor,
    *,
    now: datetime | None = None,
) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
    """Re-read auth source, company, employee, and RBAC live from the database."""
    current_time = _aware(now) if now is not None else datetime.now(UTC)
    company_id = actor.company_id
    if company_id is None:
        raise ApiError(403, "forbidden", "company scope missing")

    company = session.get(Company, company_id, populate_existing=True)
    if company is None or company.status != "active":
        raise ApiError(403, "forbidden", "company inactive")

    employee = session.get(Employee, actor.employee_id, populate_existing=True)
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != company_id
    ):
        raise ApiError(403, "forbidden", "employee inactive or moved")

    source = actor.auth_source
    if source.expires_at is not None and _aware(source.expires_at) <= current_time:
        raise ApiError(401, "unauthorized", "authorization expired")

    if source.source_kind == "hub_token":
        if source.token_id is None:
            raise ApiError(401, "unauthorized", "authorization token missing")
        token_row = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == source.token_id)
            .execution_options(populate_existing=True)
        )
        if (
            token_row is None
            or token_row.revoked_at is not None
            or _aware(token_row.expires_at) <= current_time
            or token_row.audience != AUDIENCE_HUB
            or token_row.employee_id != actor.employee_id
            or token_row.company_id != company_id
        ):
            raise ApiError(401, "unauthorized", "authorization token invalid")
        live_scopes = frozenset(token_row.scopes) & actor.scopes
    elif source.source_kind == "channel_binding":
        if source.channel_binding_id is None or not source.channel_type:
            raise ApiError(401, "unauthorized", "channel binding missing")
        binding_row = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == source.channel_binding_id)
            .execution_options(populate_existing=True)
        )
        if (
            binding_row is None
            or binding_row.status != "active"
            or binding_row.verified_at is None
            or binding_row.employee_id != actor.employee_id
            or binding_row.channel_type != source.channel_type
        ):
            raise ApiError(401, "unauthorized", "channel binding invalid")
        live_scopes = actor.scopes
    else:
        raise ApiError(401, "unauthorized", "invalid authorization source")

    try:
        fresh_gov = resolve_employee_principal(session, employee_id=actor.employee_id)
    except PrincipalResolutionError as exc:
        raise ApiError(403, "forbidden", "principal unavailable") from exc
    live_permissions = (
        fresh_gov.effective_permissions & actor.governance.effective_permissions
    )
    return live_permissions, live_scopes


def _visible_entries(
    session: Session,
    *,
    company_id: int,
    effective_permissions: frozenset[tuple[str, str, str]],
    token_scopes: frozenset[str] | tuple[str, ...],
    registry: ConnectorRegistry | None = None,
) -> list[tuple[DispatchService, DispatchCapability, bool]]:
    rows = _published_company_rows(session, company_id=company_id)
    conflicting_names = _conflicting_hub_tool_names(rows)
    conflicting_pairs = _conflicting_contract_pairs(rows)

    visible: list[tuple[DispatchService, DispatchCapability, bool]] = []
    for svc_row, cap_row in rows:
        hub_name = _effective_hub_tool_name(cap_row)
        pair = (cap_row.tool_contract_id, cap_row.tool_contract_version)
        if (
            _is_reserved_hub_tool_name(hub_name)
            or hub_name in conflicting_names
            or pair in conflicting_pairs
        ):
            continue
        if cap_row.tool_contract_hash is None:
            continue
        gate = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=svc_row.service_key,
            tool_contract_id=cap_row.tool_contract_id,
            tool_contract_version=cap_row.tool_contract_version,
            tool_contract_hash=cap_row.tool_contract_hash,
            registry=registry,
        )
        if not gate.allowed:
            continue
        if not _rbac_allows(cap_row.required_permissions, effective_permissions):
            continue
        cap_name = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
        needed_scopes = derive_required_auth_scopes(
            [cap_name],
            contract_declarations={cap_name: cap_row.declaration},
            driver_kinds={cap_name: svc_row.driver_kind},
        )
        if not has_required_scopes(token_scopes, needed_scopes):
            continue
        is_ro = contract_declaration_is_read_only(
            cap_row.declaration, driver_kind=svc_row.driver_kind
        )
        visible.append((svc_row, cap_row, is_ro))
    return visible


def resolve_callable_hub_capability(
    session: Session,
    *,
    actor: HubActor,
    hub_tool_name: str | None = None,
    tool_contract_id: str | None = None,
    tool_contract_version: str | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> tuple[DispatchService, DispatchCapability]:
    """Runtime re-verification before invoking any Hub-discovered capability.

    Never trusts a previous discovery response or stale actor snapshot:
    re-reads auth source liveness/expiration, company/employee status, live
    RBAC permissions (intersected with original ceiling), catalog state,
    service health, internal adapter registration, tool-mapping integrity,
    locked contract hash, reserved namespaces, and company-wide uniqueness.
    """
    live_permissions, live_scopes = _reverify_hub_actor(session, actor, now=now)
    company_id = actor.company_id
    if not hub_tool_name and not (tool_contract_id and tool_contract_version):
        raise ApiError(
            400,
            "invalid_request",
            "hub_tool_name or (tool_contract_id, tool_contract_version) is required",
        )

    rows = _published_company_rows(session, company_id=company_id)
    conflicting_names = _conflicting_hub_tool_names(rows)
    conflicting_pairs = _conflicting_contract_pairs(rows)

    matches: list[tuple[DispatchService, DispatchCapability]] = []
    for svc_row, cap_row in rows:
        eff_name = _effective_hub_tool_name(cap_row)
        if hub_tool_name is not None and eff_name != hub_tool_name:
            continue
        if (
            tool_contract_id is not None
            and cap_row.tool_contract_id != tool_contract_id
        ):
            continue
        if (
            tool_contract_version is not None
            and cap_row.tool_contract_version != tool_contract_version
        ):
            continue
        matches.append((svc_row, cap_row))

    if not matches:
        raise ApiError(404, "not_found", "capability not available")
    if len(matches) > 1:
        raise ApiError(
            409,
            "tool_name_conflict",
            "ambiguous hub tool name mapping",
        )

    svc_row, cap_row = matches[0]
    eff_name = _effective_hub_tool_name(cap_row)
    pair = (cap_row.tool_contract_id, cap_row.tool_contract_version)
    if _is_reserved_hub_tool_name(eff_name):
        raise ApiError(
            403,
            "tool_mapping_invalid",
            "reserved hub tool namespace",
        )
    if eff_name in conflicting_names or pair in conflicting_pairs:
        raise ApiError(
            409,
            "tool_name_conflict",
            "conflicting hub tool name or contract version within company",
        )
    if cap_row.tool_contract_hash is None:
        raise ApiError(403, "forbidden", "capability contract hash missing")
    gate = check_dispatch_gate(
        session,
        company_id=company_id,
        service_key=svc_row.service_key,
        tool_contract_id=cap_row.tool_contract_id,
        tool_contract_version=cap_row.tool_contract_version,
        tool_contract_hash=cap_row.tool_contract_hash,
        registry=registry,
    )
    if not gate.allowed:
        raise ApiError(
            403,
            gate.reason_code or "forbidden",
            "capability unavailable under dispatch gate",
        )
    if not _rbac_allows(cap_row.required_permissions, live_permissions):
        raise ApiError(403, "forbidden", "insufficient permissions")
    cap_name = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    needed_scopes = derive_required_auth_scopes(
        [cap_name],
        contract_declarations={cap_name: cap_row.declaration},
        driver_kinds={cap_name: svc_row.driver_kind},
    )
    if not has_required_scopes(live_scopes, needed_scopes):
        raise ApiError(403, "forbidden", "insufficient token scopes")
    return svc_row, cap_row


def _register_strict(server: MCPServer, fn, *, name: str, description: str) -> None:
    server.add_tool(fn, name=name, description=description)
    tool = server._tool_manager.get_tool(name)
    if tool is None:  # pragma: no cover - registration just succeeded
        raise RuntimeError(f"hub tool {name!r} was not registered")
    tool.fn_metadata.arg_model.model_config["extra"] = "forbid"
    tool.fn_metadata.arg_model.model_rebuild(force=True)
    parameters = tool.parameters
    if isinstance(parameters, dict):
        parameters["additionalProperties"] = False


def build_hub_mcp_server(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    registry: ConnectorRegistry | None = None,
) -> MCPServer:
    """Build a fresh discovery-only Hub ``MCPServer`` instance."""

    server = MCPServer(
        name="agentmgr-hub",
        version="0.1.0",
        instructions=(
            "Independent AgentMgr Hub entry (discovery only). "
            "Authenticates strictly with Hub Opaque Tokens; B1/B2 credentials "
            "are rejected. No write actions are exposed yet."
        ),
    )

    def list_services(ctx: Context) -> dict[str, Any]:
        """List published service modules visible to the authenticated Hub actor."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            company_id = actor.company_id
            if company_id is None:
                raise ToolError("forbidden: company scope missing")
            entries = _visible_entries(
                session,
                company_id=company_id,
                effective_permissions=actor.governance.effective_permissions,
                token_scopes=actor.scopes,
                registry=registry,
            )
            by_service: dict[str, dict[str, Any]] = {}
            for svc_row, _cap_row, _is_ro in entries:
                bucket = by_service.get(svc_row.service_key)
                if bucket is None:
                    bucket = {
                        "service_key": svc_row.service_key,
                        "name": svc_row.name,
                        "transport_protocol": svc_row.transport_protocol,
                        "driver_kind": svc_row.driver_kind,
                        "lifecycle_status": svc_row.lifecycle_status,
                        "health_status": svc_row.health_status,
                        "visible_capability_count": 0,
                    }
                    by_service[svc_row.service_key] = bucket
                bucket["visible_capability_count"] += 1
            return {"services": list(by_service.values())}
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def search_capabilities(
        ctx: Context,
        query: Annotated[str | None, Field(default=None, max_length=128)] = None,
        service_key: Annotated[str | None, Field(default=None, max_length=128)] = None,
        limit: Annotated[int, Field(default=50, ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        """Search published capabilities visible to the authenticated Hub actor."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            company_id = actor.company_id
            if company_id is None:
                raise ToolError("forbidden: company scope missing")
            entries = _visible_entries(
                session,
                company_id=company_id,
                effective_permissions=actor.governance.effective_permissions,
                token_scopes=actor.scopes,
                registry=registry,
            )
            needle = query.strip().lower() if isinstance(query, str) and query.strip() else None
            svc_filter = (
                service_key.strip()
                if isinstance(service_key, str) and service_key.strip()
                else None
            )
            items: list[dict[str, Any]] = []
            for svc_row, cap_row, is_ro in entries:
                if svc_filter is not None and svc_row.service_key != svc_filter:
                    continue
                capability_id = (
                    f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
                )
                hub_tool_name = _effective_hub_tool_name(cap_row)
                if needle is not None and (
                    needle not in capability_id.lower()
                    and needle not in svc_row.service_key.lower()
                    and needle not in hub_tool_name.lower()
                ):
                    continue
                items.append(
                    {
                        "service_key": svc_row.service_key,
                        "tool_contract_id": cap_row.tool_contract_id,
                        "tool_contract_version": cap_row.tool_contract_version,
                        "capability": capability_id,
                        "hub_tool_name": hub_tool_name,
                        "mapping_version": cap_row.mapping_version,
                        "risk_level": cap_row.risk_level,
                        "confirmation_policy": cap_row.confirmation_policy,
                        "driver_kind": svc_row.driver_kind,
                        "health_status": svc_row.health_status,
                        "read_only": is_ro,
                    }
                )
                if len(items) >= limit:
                    break
            return {"capabilities": items}
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    _register_strict(
        server,
        list_services,
        name="hub.services.list",
        description=(
            "List published service modules visible to the authenticated Hub actor "
            "(read-only; zero endpoints or credentials returned)."
        ),
    )
    _register_strict(
        server,
        search_capabilities,
        name="hub.capabilities.search",
        description=(
            "Search published capabilities intersected with company applicability, "
            "live dispatch gates, RBAC permissions and Hub token scopes (read-only)."
        ),
    )
    return server
