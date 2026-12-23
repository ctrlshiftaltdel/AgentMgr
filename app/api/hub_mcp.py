"""Discovery-only MCP server for the independent Hub entry (Issue #166 / P1H-1).

Exposes ONLY read-only service and capability discovery tools:
* ``hub.services.list``
* ``hub.capabilities.search``

No write/submit/cancel/Nextcloud tools are exposed in ``P1H-1``.  Every call
re-verifies the Hub Opaque Token via :func:`get_hub_actor_from_mcp_context` and
intersects published catalog entries with company applicability, RBAC
permissions and Hub token scopes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import get_hub_actor_from_mcp_context, has_required_scopes
from app.db.session import SessionLocal
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.tasks.auth_source import (
    contract_declaration_is_read_only,
    derive_required_auth_scopes,
)

__all__ = ["HUB_DISCOVERY_TOOLS", "build_hub_mcp_server"]

HUB_DISCOVERY_TOOLS: frozenset[str] = frozenset(
    {"hub.services.list", "hub.capabilities.search"}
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
        if triple is None:
            # Unknown or non-triple permission format fails closed.
            return False
        if triple not in effective_permissions:
            return False
    return True


def _visible_entries(
    session: Session,
    *,
    company_id: int,
    effective_permissions: frozenset[tuple[str, str, str]],
    token_scopes: tuple[str, ...],
) -> list[tuple[DispatchService, DispatchCapability, bool]]:
    rows = session.execute(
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

    visible: list[tuple[DispatchService, DispatchCapability, bool]] = []
    for svc_row, cap_row in rows:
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
) -> MCPServer:
    """Build a fresh discovery-only Hub ``MCPServer`` instance."""

    server = MCPServer(
        name="agentmgr-hub",
        version="0.1.0",
        instructions=(
            "Independent AgentMgr Hub entry (discovery only in P1H-1). "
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
                if needle is not None and (
                    needle not in capability_id.lower()
                    and needle not in svc_row.service_key.lower()
                ):
                    continue
                items.append(
                    {
                        "service_key": svc_row.service_key,
                        "tool_contract_id": cap_row.tool_contract_id,
                        "tool_contract_version": cap_row.tool_contract_version,
                        "capability": capability_id,
                        "risk_level": cap_row.risk_level,
                        "confirmation_policy": cap_row.confirmation_policy,
                        "driver_kind": svc_row.driver_kind,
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
            "RBAC permissions and Hub token scopes (read-only)."
        ),
    )
    return server
