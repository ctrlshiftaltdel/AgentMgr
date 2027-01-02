"""Independent Hub MCP server (Issue #166 / #167 / #170 / ADR-012).

Exposes Hub discovery tools (``hub.services.list``, ``hub.capabilities.search``)
and governed single-step application tools (``hub.requests.*``,
``hub.tasks.*``, ``hub.results.get``) backed by :mod:`app.api.hub_service`.

Hard invariants:
* Authenticates strictly with Hub Opaque Tokens (B1/B2 credentials rejected).
* NEVER exposes confirm/approve bypass tools (human decisions happen
  exclusively on ``/decisions/``) and NEVER exposes Nextcloud tools.
* Runtime callers re-verify through :func:`resolve_callable_hub_capability`
  instead of trusting discovery output or stale actor snapshots.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from app.analyzer import Analyzer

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
    "HUB_APPLICATION_TOOLS",
    "HUB_DISCOVERY_TOOLS",
    "HUB_MCP_TOOLS",
    "build_hub_mcp_server",
    "resolve_callable_hub_capability",
    "visible_catalog_summary",
]

HUB_DISCOVERY_TOOLS: frozenset[str] = frozenset(
    {"hub.services.list", "hub.capabilities.search"}
)
HUB_APPLICATION_TOOLS: frozenset[str] = frozenset(
    {
        "hub.requests.submit",
        "hub.requests.get",
        "hub.requests.provide_input",
        "hub.requests.cancel",
        "hub.tasks.list",
        "hub.tasks.get",
        "hub.tasks.cancel",
        "hub.tasks.execute",
        "hub.results.get",
    }
)
HUB_MCP_TOOLS: frozenset[str] = HUB_DISCOVERY_TOOLS | HUB_APPLICATION_TOOLS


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


def visible_catalog_summary(
    session: Session,
    *,
    actor: HubActor,
    required_permissions: Sequence[str] = (),
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Return counts from the same live projection used by Hub discovery.

    This never issues an unscoped aggregate query: visibility is computed only
    from the company-scoped rows after live actor, RBAC, scope, and dispatch
    gate re-verification.
    """

    from app.api.hub_service import _discoverable_entries

    live_permissions, live_scopes = _reverify_hub_actor(session, actor, now=now)
    company_id = actor.company_id
    if company_id is None:
        raise ApiError(403, "forbidden", "company scope missing")
    if required_permissions and not _rbac_allows(
        list(required_permissions), live_permissions
    ):
        raise ApiError(403, "forbidden", "insufficient permissions")
    if not has_required_scopes(live_scopes, ("hub.read",)):
        raise ApiError(403, "forbidden", "insufficient token scopes")
    entries = _discoverable_entries(
        session,
        company_id=company_id,
        effective_permissions=live_permissions,
        token_scopes=live_scopes,
        employee_id=actor.employee_id,
        registry=registry,
    )
    return {
        "service_count": len(
            {svc_row.service_key for svc_row, _cap_row, _is_ro in entries}
        ),
        "capability_count": len(entries),
    }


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
    analyzer: Analyzer | None = None,
) -> MCPServer:
    """Build a fresh independent Hub ``MCPServer`` instance."""

    server = MCPServer(
        name="agentmgr-hub",
        version="0.1.0",
        instructions=(
            "Independent AgentMgr Hub entry. Authenticates strictly with Hub "
            "Opaque Tokens; B1/B2 credentials are rejected. Human confirmation "
            "and approval occur exclusively on /decisions/. For authorized "
            "Nextcloud read tools, users connect once in the browser (up to 90 "
            "days) when hub.requests.submit returns connection_required with a "
            "connect_url; after connecting, resubmit to receive DELIVERED_ONCE "
            "results directly without per-request consent clicks. If "
            "duplicate_names is non-empty, ask the user to clarify which path "
            "to read before calling files_read. Follow the [retry_mode=...] "
            "suffix on any ToolError."
        ),
    )

    from app.api.hub_service import (
        cancel_request as core_cancel_request,
        get_request as core_get_request,
        provide_input as core_provide_input,
        submit_request as core_submit_request,
        cancel_hub_task,
        execute_hub_task,
        get_hub_task,
        get_hub_task_result,
        list_hub_services,
        list_hub_tasks,
        search_hub_capabilities,
    )

    def list_services(ctx: Context) -> dict[str, Any]:
        """List published service modules visible to the authenticated Hub actor."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return list_hub_services(session, actor=actor, registry=registry)
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def search_capabilities(
        ctx: Context,
        query: Annotated[str | None, Field(default=None, max_length=128)] = None,
        service_key: Annotated[str | None, Field(default=None, max_length=128)] = None,
        limit: Annotated[int, Field(default=50, ge=1, le=100)] = 50,
        cursor: Annotated[str | None, Field(default=None, max_length=1024)] = None,
    ) -> dict[str, Any]:
        """Search published capabilities visible to the authenticated Hub actor."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return search_hub_capabilities(
                session,
                actor=actor,
                query=query,
                service_key=service_key,
                limit=limit,
                cursor=cursor,
                registry=registry,
            )
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def submit_request(
        ctx: Context,
        idempotency_key: Annotated[str, Field(min_length=1, max_length=128)],
        payload: Annotated[dict[str, Any], Field(default_factory=dict)],
        hub_tool_name: Annotated[str | None, Field(default=None, max_length=128)] = None,
        tool_contract_id: Annotated[str | None, Field(default=None, max_length=128)] = None,
        tool_contract_version: Annotated[str | None, Field(default=None, max_length=64)] = None,
        summary: Annotated[str | None, Field(default=None, max_length=500)] = None,
        operation_key: Annotated[str | None, Field(default=None, max_length=255)] = None,
        natural_id: Annotated[str | None, Field(default=None, max_length=255)] = None,
        plan: Annotated[dict[str, Any] | None, Field(default=None)] = None,
        text: Annotated[str | None, Field(default=None, min_length=1, max_length=2000)] = None,
        fields: Annotated[dict[str, Any] | None, Field(default=None)] = None,
    ) -> dict[str, Any]:
        """Submit a structured single-step action or a static-DAG plan proposal."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(ctx, session, required_scopes=())
            body: dict[str, Any] = {
                "idempotency_key": idempotency_key,
            }
            if text is not None:
                structured_in_use: list[str] = []
                if payload:
                    structured_in_use.append("payload")
                for key, value in (
                    ("summary", summary),
                    ("hub_tool_name", hub_tool_name),
                    ("tool_contract_id", tool_contract_id),
                    ("tool_contract_version", tool_contract_version),
                    ("operation_key", operation_key),
                    ("natural_id", natural_id),
                    ("plan", plan),
                ):
                    if value is not None:
                        structured_in_use.append(key)
                if structured_in_use:
                    raise ToolError(
                        "validation_error: text is mutually exclusive with "
                        + ", ".join(structured_in_use)
                    )
                body["text"] = text
                if fields is not None:
                    body["fields"] = fields
            elif fields is not None:
                raise ToolError("validation_error: fields requires text")
            else:
                body["payload"] = payload
                for key, value in (
                    ("hub_tool_name", hub_tool_name),
                    ("tool_contract_id", tool_contract_id),
                    ("tool_contract_version", tool_contract_version),
                    ("summary", summary),
                    ("operation_key", operation_key),
                    ("natural_id", natural_id),
                ):
                    if value is not None:
                        body[key] = value
                if plan is not None:
                    body["plan"] = plan
            result = core_submit_request(
                session,
                actor=actor,
                body=body,
                source="hub_mcp",
                registry=registry,
                analyzer=analyzer,
            )
            session.commit()
            return result
        except ApiError as exc:
            session.rollback()
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_request(
        ctx: Context,
        request_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        """Get a company-scoped Hub request, linked tasks, and plan progress."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return core_get_request(
                session,
                actor=actor,
                request_id=request_id,
                include_authorized_delivery=True,
            )
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def provide_request_input(
        ctx: Context,
        request_id: Annotated[str, Field(min_length=1, max_length=128)],
        question_id: Annotated[str, Field(min_length=1, max_length=128)],
        plan_revision: Annotated[int, Field(ge=1)],
        answers: Annotated[dict[str, Any], Field(default_factory=dict)],
    ) -> dict[str, Any]:
        """Answer a pending ClarificationQuestion (task-level T11 and plan-level routing happen inside the request core; never bypasses approval or confirmation)."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.write",)
            )
            result = core_provide_input(
                session,
                actor=actor,
                request_id=request_id,
                body={
                    "question_id": question_id,
                    "plan_revision": plan_revision,
                    "answers": answers,
                },
                registry=registry,
            )
            session.commit()
            return result
        except ApiError as exc:
            session.rollback()
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def cancel_request(
        ctx: Context,
        request_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        """Cancel a Hub request; stops pending scheduling, revokes unused authorizations and todos, and reports side effects (archived steps are never redone)."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.write",)
            )
            result = core_cancel_request(session, actor=actor, request_id=request_id)
            session.commit()
            return result
        except ApiError as exc:
            session.rollback()
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_tasks(
        ctx: Context,
        state: Annotated[str | None, Field(default=None, max_length=64)] = None,
        limit: Annotated[int, Field(default=50, ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        """List Hub tasks visible to the authenticated actor."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return list_hub_tasks(session, actor=actor, state=state, limit=limit)
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def get_task(
        ctx: Context,
        task_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        """Get a company-scoped Hub task summary."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return get_hub_task(session, actor=actor, task_id=task_id)
        except ApiError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        finally:
            session.close()

    def cancel_task(
        ctx: Context,
        task_id: Annotated[str, Field(min_length=1, max_length=128)],
        expected_revision: Annotated[int | None, Field(default=None, ge=0)] = None,
    ) -> dict[str, Any]:
        """Cancel a Hub task."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.write",)
            )
            result = cancel_hub_task(
                session,
                actor=actor,
                task_id=task_id,
                expected_revision=expected_revision,
            )
            session.commit()
            return result
        except ApiError as exc:
            session.rollback()
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def execute_task(
        ctx: Context,
        task_id: Annotated[str, Field(min_length=1, max_length=128)],
        expected_revision: Annotated[int | None, Field(default=None, ge=0)] = None,
    ) -> dict[str, Any]:
        """Execute a queued Hub task via existing task governance and in-process adapter."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=()
            )
            result = execute_hub_task(
                session,
                actor=actor,
                task_id=task_id,
                expected_revision=expected_revision,
                registry=registry,
            )
            session.commit()
            return result
        except ApiError as exc:
            session.rollback()
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_result(
        ctx: Context,
        task_id: Annotated[str, Field(min_length=1, max_length=128)],
    ) -> dict[str, Any]:
        """Get a sanitized Hub task result and audit trail."""
        session = session_factory()
        try:
            actor = get_hub_actor_from_mcp_context(
                ctx, session, required_scopes=("hub.read",)
            )
            return get_hub_task_result(session, actor=actor, task_id=task_id)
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
    _register_strict(
        server,
        submit_request,
        name="hub.requests.submit",
        description=(
            "Submit a structured single-step action or a static-DAG plan "
            "proposal via 3-layer deduplication and governed lifecycle "
            "(free-form text is rejected; human decisions occur exclusively "
            "on /decisions/)."
        ),
    )
    _register_strict(
        server,
        get_request,
        name="hub.requests.get",
        description=(
            "Get a company-scoped Hub request with linked task states, plan "
            "progress, and pending clarification questions."
        ),
    )
    _register_strict(
        server,
        provide_request_input,
        name="hub.requests.provide_input",
        description=(
            "Answer a pending ClarificationQuestion for a request (plan-level "
            "supplemental input and task-level T11 advancement are routed by "
            "the request core; this never skips approval or confirmation)."
        ),
    )
    _register_strict(
        server,
        cancel_request,
        name="hub.requests.cancel",
        description=(
            "Cancel a Hub request: stop pending scheduling, revoke unused "
            "authorizations and todos, and report side effects (archived "
            "steps are never redone)."
        ),
    )
    _register_strict(
        server,
        list_tasks,
        name="hub.tasks.list",
        description="List company-scoped Hub tasks visible to the caller.",
    )
    _register_strict(
        server,
        get_task,
        name="hub.tasks.get",
        description="Get a company-scoped Hub task summary and decision_url if pending.",
    )
    _register_strict(
        server,
        cancel_task,
        name="hub.tasks.cancel",
        description="Cancel a Hub task before or during execution.",
    )
    _register_strict(
        server,
        execute_task,
        name="hub.tasks.execute",
        description=(
            "Execute a queued Hub task via the existing task path and pre-registered "
            "in-process adapter (requires completed /decisions/ gates)."
        ),
    )
    _register_strict(
        server,
        get_result,
        name="hub.results.get",
        description="Get sanitized Hub task execution results, attempts, and audit events.",
    )
    return server
