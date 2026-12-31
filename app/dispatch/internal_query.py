"""Built-in read-only internal query adapter (Issue #218).

The adapter is intentionally limited to ``catalog.read`` for its first slice.
It does not publish catalog rows, issue grants, or expose a separate endpoint:
production calls reach it only through the existing Hub governance execution
path.  The handler re-verifies the task-bound Hub authorization context before
reusing the live Hub catalog visibility projection.

Permission model note: ``catalog.read`` deliberately carries an **empty**
``required_permissions`` list.  Access is gated by the ``hub.read`` token
scope plus the existing per-entry RBAC inside the Hub visibility projection,
so the catalog never depends on expense/reimbursement domain permissions.
Introducing a dedicated catalog read permission would be a permission-model
change and requires explicit owner approval; it is intentionally not added
here.

``task.status_read`` is intentionally NOT implemented in this slice: the
built-in adapter spec does not declare it and the handler rejects every
operation other than ``catalog.read`` with ``unsupported_operation``.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dispatch.contracts import (
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessExecutionResult,
    SideEffectDisposition,
)
from app.dispatch.registry import default_connector_registry
from app.tasks.auth_source import extract_task_auth_source
from app.tasks.models import Task

if TYPE_CHECKING:
    from app.api.hub_auth import HubActor

__all__ = [
    "CATALOG_READ_CAPABILITY",
    "CATALOG_READ_HUB_TOOL_NAME",
    "CATALOG_READ_OPERATION",
    "CATALOG_READ_REQUIRED_PERMISSIONS",
    "CATALOG_READ_SERVICE_KEY",
    "CATALOG_READ_TOOL_CONTRACT_ID",
    "CATALOG_READ_TOOL_CONTRACT_VERSION",
    "INTERNAL_QUERY_ADAPTER_ID",
    "INTERNAL_QUERY_ADAPTER_VERSION",
    "InternalQueryAdapterError",
    "build_catalog_read_capability_declaration",
    "build_catalog_read_service_declaration",
    "execute_internal_query",
]

INTERNAL_QUERY_ADAPTER_ID = "core.internal_query"
INTERNAL_QUERY_ADAPTER_VERSION = "1.0.0"

CATALOG_READ_SERVICE_KEY = "core_internal_query"
CATALOG_READ_OPERATION = "catalog.read"
CATALOG_READ_TOOL_CONTRACT_ID = "core.catalog_read"
CATALOG_READ_TOOL_CONTRACT_VERSION = "1.0.0"
CATALOG_READ_CAPABILITY = (
    f"{CATALOG_READ_TOOL_CONTRACT_ID}@{CATALOG_READ_TOOL_CONTRACT_VERSION}"
)
CATALOG_READ_HUB_TOOL_NAME = "core.catalog.read"
CATALOG_READ_REQUIRED_PERMISSIONS: tuple[str, ...] = ()


class InternalQueryAdapterError(InProcessAdapterExecutionError):
    """Deterministic read-only adapter failure with no external side effect."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(
            code,
            message,
            outcome_category=ConnectorOutcomeCategory.FAILED,
            side_effect_disposition=SideEffectDisposition.NONE,
        )


def build_catalog_read_service_declaration() -> dict[str, Any]:
    """Return a fresh unpublished service declaration for explicit lifecycle tests."""

    return {
        "service_key": CATALOG_READ_SERVICE_KEY,
        "name": "Core Internal Query",
        "transport_protocol": "internal_in_process",
        "auth_mode": "none",
        "driver_kind": "internal_in_process",
        "internal_adapter_id": INTERNAL_QUERY_ADAPTER_ID,
        "internal_adapter_version": INTERNAL_QUERY_ADAPTER_VERSION,
    }


def build_catalog_read_capability_declaration() -> dict[str, Any]:
    """Return a fresh unpublished capability declaration for ``catalog.read``."""

    return {
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "service_count": {"type": "integer", "minimum": 0},
                "capability_count": {"type": "integer", "minimum": 0},
            },
            "required": ["service_count", "capability_count"],
            "additionalProperties": False,
        },
        "internal_operation": CATALOG_READ_OPERATION,
        "tool_mapping": {"hub_tool_name": CATALOG_READ_HUB_TOOL_NAME},
        "response_size_limit": {"max_bytes": 1024},
        "risk": {"level": "low", "side_effects": ["read_only"]},
        "required_permissions": list(CATALOG_READ_REQUIRED_PERMISSIONS),
        "confirmation_policy": "none",
        "timeout": {"seconds": 10},
        "budget": {"max_calls": 1, "max_runtime_seconds": 10},
        "hooks": {
            "idempotency": {"strategy": "none"},
            "reconciliation": {"strategy": "record_lookup"},
            "verification": {"strategy": "response_schema"},
        },
        "compensation": None,
        "direct_bypass_risk": {
            "declared": True,
            "description": (
                "Direct in-process invocation bypasses catalog publication and "
                "the Hub governance path."
            ),
            "mitigation": (
                "The handler is registered only in the production registry and "
                "re-verifies the task-bound Hub authorization context."
            ),
        },
    }


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _parse_expiry(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            raise InternalQueryAdapterError(
                "context_missing", "task authorization context is invalid"
            ) from None
    else:
        raise InternalQueryAdapterError(
            "context_missing", "task authorization context is invalid"
        )
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _task_hub_actor(
    session: Session, context: InProcessAdapterContext
) -> HubActor:
    """Rebuild the authenticated Hub actor from the task-bound authorization."""

    from app.api.hub_auth import HubActor, HubAuthorizationSource
    from app.governance.errors import PrincipalResolutionError
    from app.governance.principal import resolve_employee_principal
    from app.identity.authorization import Principal
    from app.identity.hub_tokens import AUDIENCE_HUB

    task = session.scalar(
        select(Task)
        .where(Task.task_id == context.task_id)
        .execution_options(populate_existing=True)
    )
    if (
        task is None
        or task.company_id != context.company_id
        or task.requester_employee_id != context.employee_id
        or task.requester_principal_id != context.principal_id
        or task.execution_mode != "governed_resource_access"
    ):
        raise InternalQueryAdapterError(
            "context_missing", "governed Hub task context is missing"
        )
    binding = task.tool_contract_binding or {}
    capabilities = tuple(task.requested_capabilities or ())
    if (
        binding.get("service_key") != CATALOG_READ_SERVICE_KEY
        or binding.get("tool_contract_id") != CATALOG_READ_TOOL_CONTRACT_ID
        or binding.get("tool_contract_version")
        != CATALOG_READ_TOOL_CONTRACT_VERSION
        or capabilities != (CATALOG_READ_CAPABILITY,)
    ):
        raise InternalQueryAdapterError(
            "forbidden",
            "task is not bound to the internal query catalog contract",
        )
    if (
        not isinstance(task.sla, Mapping)
        or task.sla.get("decision_auth_source") != "hub"
    ):
        raise InternalQueryAdapterError(
            "context_missing", "governed Hub task context is missing"
        )

    raw = extract_task_auth_source(task.result)
    if raw is None:
        raise InternalQueryAdapterError(
            "context_missing", "task authorization context is missing"
        )
    if (
        raw.get("company_id") != context.company_id
        or raw.get("employee_id") != context.employee_id
    ):
        raise InternalQueryAdapterError(
            "forbidden", "task authorization context does not match caller"
        )

    raw_scopes = raw.get("scopes") or ()
    if not isinstance(raw_scopes, (list, tuple)) or any(
        not _is_nonempty_str(scope) for scope in raw_scopes
    ):
        raise InternalQueryAdapterError(
            "forbidden", "task authorization context is invalid"
        )
    scopes = tuple(str(scope) for scope in raw_scopes)
    # Counts must not exceed what either the submitting or the executing
    # authorization can discover.
    if context.caller_scopes is None:
        raise InternalQueryAdapterError(
            "context_missing", "executing caller scopes are missing"
        )
    scopes = tuple(sorted(frozenset(scopes) & context.caller_scopes))

    kind = raw.get("source_kind")
    if kind == "hub_token":
        token_id = raw.get("token_id")
        if not _is_positive_int(token_id) or raw.get("audience") != AUDIENCE_HUB:
            raise InternalQueryAdapterError(
                "forbidden", "task authorization context is invalid"
            )
        source = HubAuthorizationSource(
            source_kind="hub_token",
            company_id=context.company_id,
            employee_id=context.employee_id,
            token_id=token_id,
            audience=AUDIENCE_HUB,
            scopes=scopes,
            expires_at=_parse_expiry(raw.get("expires_at")),
        )
    elif kind == "channel_binding":
        binding_id = raw.get("channel_binding_id")
        channel_type = raw.get("channel_type")
        if not _is_positive_int(binding_id) or not _is_nonempty_str(channel_type):
            raise InternalQueryAdapterError(
                "forbidden", "task authorization context is invalid"
            )
        source = HubAuthorizationSource(
            source_kind="channel_binding",
            company_id=context.company_id,
            employee_id=context.employee_id,
            scopes=scopes,
            channel_type=str(channel_type),
            channel_binding_id=binding_id,
        )
    else:
        raise InternalQueryAdapterError(
            "forbidden", "task authorization context is invalid"
        )

    try:
        governance = resolve_employee_principal(
            session, employee_id=context.employee_id
        )
    except PrincipalResolutionError:
        raise InternalQueryAdapterError(
            "forbidden", "caller identity is not authorized"
        ) from None
    if governance.company_id != context.company_id:
        raise InternalQueryAdapterError(
            "forbidden", "caller identity is not authorized"
        )

    return HubActor(
        identity=Principal(
            employee_id=context.employee_id,
            company_id=context.company_id,
        ),
        governance=governance,
        auth_source=source,
        request_id=context.request_id,
    )


def _validate_context(context: InProcessAdapterContext) -> None:
    if (
        not _is_positive_int(context.company_id)
        or not _is_positive_int(context.employee_id)
        or not _is_nonempty_str(context.principal_id)
        or not _is_nonempty_str(context.task_id)
        or not _is_nonempty_str(context.call_id)
    ):
        raise InternalQueryAdapterError(
            "context_missing", "governed adapter context is missing"
        )


def execute_internal_query(
    session: Session, context: InProcessAdapterContext
) -> InProcessExecutionResult:
    """Execute the first governed internal-query operation: ``catalog.read``."""

    if context.operation != CATALOG_READ_OPERATION:
        raise InternalQueryAdapterError(
            "unsupported_operation", "unsupported internal query operation"
        )
    if not isinstance(context.payload, Mapping) or len(context.payload) != 0:
        raise InternalQueryAdapterError(
            "invalid_input", "catalog.read requires an empty object payload"
        )
    _validate_context(context)
    actor = _task_hub_actor(session, context)

    from app.api.errors import ApiError
    from app.api.hub_mcp import visible_catalog_summary

    try:
        summary = visible_catalog_summary(
            session,
            actor=actor,
            required_permissions=CATALOG_READ_REQUIRED_PERMISSIONS,
            registry=default_connector_registry(),
        )
    except ApiError:
        raise InternalQueryAdapterError(
            "forbidden", "caller is not authorized to read the catalog"
        ) from None

    return InProcessExecutionResult(
        result_ref=f"result_internal_query_catalog_read_{context.call_id}",
        evidence_refs=(
            f"evidence:internal_query:catalog_read:{context.call_id}",
        ),
        business_state="catalog_summarized",
        output=summary,
        outcome_category=ConnectorOutcomeCategory.REPORTED_SUCCESS,
        reason_code="ok",
        side_effect_disposition=SideEffectDisposition.NONE,
        evidence_provenance=EvidenceProvenance.INTERNAL_PRODUCTION,
    )
