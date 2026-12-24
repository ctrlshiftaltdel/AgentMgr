"""Discovery-only MCP server for the independent Hub entry (Issue #166 / #167).

Exposes ONLY read-only service and capability discovery tools:
* ``hub.services.list``
* ``hub.capabilities.search``

No write/submit/cancel/Nextcloud tools are exposed yet.  Every call
re-verifies the Hub Opaque Token via :func:`get_hub_actor_from_mcp_context` and
intersects published catalog entries with live dispatch gate checks
(lifecycle, health, pre-registered internal adapter, explicit tool mapping),
company-wide tool-name conflict detection, RBAC permissions, and Hub token
scopes.  Runtime callers must re-verify through
:func:`resolve_callable_hub_capability` instead of trusting discovery output.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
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
from app.db.session import SessionLocal
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import check_dispatch_gate
from app.dispatch.registry import ConnectorRegistry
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


def _effective_hub_tool_name(cap_row: DispatchCapability) -> str:
    return cap_row.hub_tool_name or cap_row.tool_contract_id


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


def _visible_entries(
    session: Session,
    *,
    company_id: int,
    effective_permissions: frozenset[tuple[str, str, str]],
    token_scopes: tuple[str, ...],
    registry: ConnectorRegistry | None = None,
) -> list[tuple[DispatchService, DispatchCapability, bool]]:
    rows = _published_company_rows(session, company_id=company_id)
    conflicting_names = _conflicting_hub_tool_names(rows)

    visible: list[tuple[DispatchService, DispatchCapability, bool]] = []
    for svc_row, cap_row in rows:
        hub_name = _effective_hub_tool_name(cap_row)
        if hub_name in conflicting_names:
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
) -> tuple[DispatchService, DispatchCapability]:
    """Runtime re-verification before invoking any Hub-discovered capability.

    Never trusts a previous discovery response: re-reads catalog state,
    company applicability, service health, internal adapter registration,
    tool-mapping integrity, locked contract hash, company-wide tool-name
    uniqueness, RBAC permissions, and Hub token scopes.
    """
    company_id = actor.company_id
    if company_id is None:
        raise ApiError(403, "forbidden", "company scope missing")
    if not hub_tool_name and not (tool_contract_id and tool_contract_version):
        raise ApiError(
            400,
            "invalid_request",
            "hub_tool_name or (tool_contract_id, tool_contract_version) is required",
        )

    rows = _published_company_rows(session, company_id=company_id)
    conflicting_names = _conflicting_hub_tool_names(rows)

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
    if _effective_hub_tool_name(cap_row) in conflicting_names:
        raise ApiError(
            409,
            "tool_name_conflict",
            "conflicting hub tool name within company",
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
    if not _rbac_allows(
        cap_row.required_permissions, actor.governance.effective_permissions
    ):
        raise ApiError(403, "forbidden", "insufficient permissions")
    cap_name = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    needed_scopes = derive_required_auth_scopes(
        [cap_name],
        contract_declarations={cap_name: cap_row.declaration},
        driver_kinds={cap_name: svc_row.driver_kind},
    )
    if not has_required_scopes(actor.scopes, needed_scopes):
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
