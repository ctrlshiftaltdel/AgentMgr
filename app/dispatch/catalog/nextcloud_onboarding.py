"""Batch onboarding of per-tool Nextcloud contracts (Issue #230).

Input is a reviewed, sanitized upstream ``tools/list`` document::

    {"upstream_version": "1.4.0",
     "tools": [{"name": ..., "inputSchema": {...}, "annotations": {...}}]}

``preview_nextcloud_batch`` is read-only and returns a plan with a digest.
``apply_nextcloud_batch`` rebuilds the plan and writes only when the digest still
matches.  It registers missing rows as ``REGISTERED`` and suspends published
capabilities that drifted.  It never verifies, publishes, resumes, edits an
existing declaration, sets applicable companies or commits.  The caller owns
the transaction and must roll back after any error.

Titles and descriptions are accepted and discarded.  Nothing here connects to
the upstream or reads credentials.  Validating the service declaration resolves
its host names through the egress policy.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.dispatch.catalog.contract import (
    contract_hash,
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.egress import EgressResolver
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.lifecycle import (
    detect_capability_drift,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
)
from app.dispatch.catalog.onboarding import _owned_by
from app.dispatch.catalog.service import (
    get_service_by_key,
    register_capability,
    register_service,
)
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.identity.authorization import Principal, has_permission

__all__ = [
    "NextcloudBatchError",
    "NextcloudBatchItem",
    "NextcloudBatchPlan",
    "apply_nextcloud_batch",
    "preview_nextcloud_batch",
    "sanitize_nextcloud_snapshot",
    "stored_nextcloud_service_declaration",
    "verify_nextcloud_batch",
]

_DRIVER = "mcp_streamable_http"
_MAX_TOOLS = 500
_DOCUMENT_KEYS = {"upstream_version", "tools"}
_TOOL_KEYS = {"name", "title", "description", "inputSchema", "annotations"}
#: MCP tool fields no contract uses; the sanitizer drops them.
_UNUSED_TOOL_KEYS = {"outputSchema", "icons", "execution", "_meta"}
_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
#: Keywords that never constrain a value; dropped before hashing.
_ANNOTATION_KEYWORDS = {"description", "title", "default", "examples", "$comment"}
#: Constraining keywords the catalog can store.  Any other keyword blocks the
#: tool, because dropping it would loosen the contract.
_VALUE_KEYWORDS = {
    "type",
    "required",
    "enum",
    "format",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "uniqueItems",
    "pattern",
    "minProperties",
}
#: Supplied by the governed relay, never by a caller.
_CONTROL_FIELDS = ("confirm", "plan_state")


class NextcloudBatchError(Exception):
    """A stable refusal code; never carries upstream content."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class NextcloudBatchItem:
    """The planned outcome for one contract.

    ``status`` is ``create``, ``unchanged``, ``drift``, ``blocked``,
    ``suspended`` or ``removed``.
    """

    contract_id: str
    version: str
    hub_tool_name: str
    status: str
    reason: str | None
    capability_id: int | None
    lifecycle_status: str | None
    #: Apply will suspend this published capability.
    suspend: bool
    expected_hash: str | None
    #: Another published capability of this company already uses the Hub name.
    hub_name_in_use: bool


@dataclass(frozen=True)
class NextcloudBatchPlan:
    plan_hash: str
    service_key: str
    service_id: int | None
    upstream_version: str
    #: Any entry here makes apply refuse the whole batch.
    blockers: tuple[str, ...]
    unknown_tools: tuple[str, ...]
    #: Mapped tools the snapshot does not list.  Reported only.
    missing_tools: tuple[str, ...]
    items: tuple[NextcloudBatchItem, ...]


def _require_admin(session: Session, principal: Principal) -> None:
    actor = session.scalar(
        select(Employee)
        .where(
            Employee.id == principal.employee_id,
            Employee.company_id == principal.company_id,
        )
        .execution_options(populate_existing=True)
    )
    if (
        actor is None
        or actor.status != "active"
        or not has_permission(session, principal, "identity", "manage", "company")
    ):
        raise NextcloudBatchError("permission_denied")


def _parse_document(document: Any) -> tuple[str, dict[str, Mapping[str, Any]]]:
    if not isinstance(document, Mapping) or set(document) != _DOCUMENT_KEYS:
        raise NextcloudBatchError("snapshot_invalid")
    version, tools = document["upstream_version"], document["tools"]
    if (
        not isinstance(version, str)
        or not isinstance(tools, list)
        or not 0 < len(tools) <= _MAX_TOOLS
    ):
        raise NextcloudBatchError("snapshot_invalid")
    by_name: dict[str, Mapping[str, Any]] = {}
    for tool in tools:
        if (
            not isinstance(tool, Mapping)
            or not set(tool) <= _TOOL_KEYS
            or not isinstance(tool.get("name"), str)
            or not tool["name"]
            or not isinstance(tool.get("inputSchema"), Mapping)
            or not isinstance(tool.get("annotations", {}), Mapping)
        ):
            raise NextcloudBatchError("snapshot_invalid")
        if tool["name"] in by_name:
            raise NextcloudBatchError("snapshot_duplicate_tool")
        by_name[tool["name"]] = tool
    return version, by_name


def _without_annotations(schema: Any, depth: int = 0) -> Any:
    """Drop annotation keywords and keep unknown ones so they still block."""

    if depth > 8 or not isinstance(schema, Mapping):
        return schema
    result: dict[str, Any] = {}
    for key, value in schema.items():
        if key in _ANNOTATION_KEYWORDS:
            continue
        if key == "properties" and isinstance(value, Mapping):
            value = {
                name: _without_annotations(child, depth + 1)
                for name, child in value.items()
            }
        elif key in {"items", "additionalProperties"}:
            value = _without_annotations(value, depth + 1)
        result[key] = value
    return result


def sanitize_nextcloud_snapshot(document: Any) -> dict[str, Any]:
    """Check the document shape and drop text that no contract uses.

    The result produces the same plan as the input.  This does not detect
    secrets.
    """

    if isinstance(document, Mapping) and isinstance(document.get("tools"), list):
        document = {
            **document,
            "tools": [
                {k: v for k, v in tool.items() if k not in _UNUSED_TOOL_KEYS}
                if isinstance(tool, Mapping)
                else tool
                for tool in document["tools"]
            ],
        }
    version, tools = _parse_document(document)
    return {
        "upstream_version": version,
        "tools": [
            {
                "name": name,
                "inputSchema": _without_annotations(tool["inputSchema"]),
                "annotations": {
                    key: value
                    for key, value in (tool.get("annotations") or {}).items()
                    if key in _HINTS and isinstance(value, bool)
                },
            }
            for name, tool in tools.items()
        ],
    }


def _constraints(schema: Any, depth: int = 0) -> dict[str, Any]:
    """Return the schema without annotation keywords; refuse unknown ones."""

    if depth > 8 or not isinstance(schema, Mapping):
        raise ValueError("schema")
    result: dict[str, Any] = {}
    for key, value in schema.items():
        if key in _ANNOTATION_KEYWORDS:
            continue
        if key == "properties" and isinstance(value, Mapping):
            result[key] = {
                name: _constraints(child, depth + 1) for name, child in value.items()
            }
        elif key == "items" or (
            key == "additionalProperties" and not isinstance(value, bool)
        ):
            result[key] = _constraints(value, depth + 1)
        elif key in _VALUE_KEYWORDS or key == "additionalProperties":
            result[key] = value
        else:
            raise ValueError("keyword")
    return result


def _input_schema(constraints: Mapping[str, Any]) -> dict[str, Any]:
    if constraints.get("type") != "object":
        raise ValueError("root")
    properties = {
        name: child
        for name, child in constraints.get("properties", {}).items()
        if name not in _CONTROL_FIELDS
    }
    return {
        **constraints,
        "properties": properties,
        "required": [
            name
            for name in constraints.get("required", [])
            if name not in _CONTROL_FIELDS
        ],
        "additionalProperties": False,
    }


def _declaration(spec: Any, schema: dict[str, Any], digest: str) -> dict[str, Any]:
    gate = "read" if spec.is_preview else spec.gate_class
    policy, risk = {
        "read": ("none", "low"),
        "confirm": ("confirm", "medium"),
        "approval": ("confirm_and_approve", "high"),
    }[gate]
    seconds = 60 if gate == "read" else 300
    return {
        "input_schema": schema,
        "output_schema": {"type": "object"},
        "request_template": {"method": "POST", "path": "/mcp"},
        "tool_mapping": {
            "hub_tool_name": spec.hub_tool_name,
            "upstream_tool_name": spec.upstream_tool_name,
            "mapping_version": spec.mapping_version,
        },
        "response_size_limit": {"max_bytes": 262144},
        "risk": {
            "level": risk,
            "side_effects": ["read_only" if gate == "read" else "write"],
        },
        # Upstream authorization stays the permission source (ADR-011).
        "required_permissions": [],
        "confirmation_policy": policy,
        "timeout": {"seconds": seconds},
        "budget": {"max_calls": 1, "max_runtime_seconds": seconds},
        "hooks": {
            "idempotency": {"strategy": "none"},
            "reconciliation": {"strategy": "record_lookup"},
            "verification": {
                "strategy": "response_schema",
                "upstream_contract_sha256": digest,
            },
        },
        "compensation": None,
        "direct_bypass_risk": {
            "declared": True,
            "description": "Nextcloud WebDAV and OCS access bypasses the Hub.",
            "mitigation": "Upstream authorization still applies to direct access.",
        },
    }


def _build_declaration(
    spec: Any, tool: Mapping[str, Any], service: Mapping[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(normalized declaration, None)`` or ``(None, block reason)``."""

    try:
        constraints = _constraints(tool["inputSchema"])
        schema = _input_schema(constraints)
        annotations = tool.get("annotations", {})
        has_confirm = "confirm" in constraints.get("properties", {})
        # A preview has no gate of its own but belongs to a write tool.
        is_read = spec.gate_class == "read" and not spec.is_preview
        if is_read and annotations.get("readOnlyHint") is not True:
            return None, "read_only_mismatch"
        if is_read and has_confirm:
            return None, "unexpected_confirm"
        if not is_read and not has_confirm:
            return None, "confirm_missing"
        digest = contract_hash(
            {
                "input_schema": constraints,
                "hints": {key: annotations.get(key) for key in _HINTS},
            }
        )
        return (
            normalize_capability_declaration(
                _declaration(spec, schema, digest),
                driver_kind=service["driver_kind"],
                tool_contract_id=spec.contract_id,
            ),
            None,
        )
    except (CatalogError, ValueError, TypeError, AttributeError):
        return None, "unsupported_schema"


def _stored_hash(
    row: DispatchCapability, service: Mapping[str, Any]
) -> str | None:
    if row.tool_contract_hash is not None:
        return row.tool_contract_hash
    try:
        return hash_capability_contract(
            service_contract=service,
            tool_contract_id=row.tool_contract_id,
            tool_contract_version=row.tool_contract_version,
            declaration=normalize_capability_declaration(
                row.declaration,
                driver_kind=service["driver_kind"],
                tool_contract_id=row.tool_contract_id,
            ),
        )
    except CatalogError:
        return None


def _service_blocker(
    session: Session,
    row: DispatchService,
    service: Mapping[str, Any],
    company_id: int,
    resolver: EgressResolver | None,
) -> str | None:
    if not _owned_by(session, row, company_id):
        return "service_unavailable"
    if row.lifecycle_status in {"SUSPENDED", "REMOVED"}:
        return "service_" + row.lifecycle_status.lower()
    try:
        stored = hash_service_contract(
            normalize_service_declaration(row.declaration, resolver=resolver)
        )
    except CatalogError:
        return "service_mismatch"
    return None if stored == hash_service_contract(service) else "service_mismatch"


def _plan(
    session: Session,
    document: Any,
    service: Mapping[str, Any],
    company_id: int,
    resolver: EgressResolver | None,
) -> tuple[NextcloudBatchPlan, dict[str, dict[str, Any]]]:
    version, tools = _parse_document(document)
    specs = sorted(per_tool_specs(), key=lambda spec: spec.contract_id)
    mapped = {spec.upstream_tool_name for spec in specs}
    unknown = tuple(sorted(set(tools) - mapped))
    blockers: list[str] = []
    if any(spec.version != version for spec in specs):
        blockers.append("upstream_version_mismatch")
    if unknown:
        blockers.append("unmapped_tools")

    row = get_service_by_key(session, service["service_key"])
    existing: dict[tuple[str, str], DispatchCapability] = {}
    if row is not None:
        blocker = _service_blocker(session, row, service, company_id, resolver)
        if blocker is not None:
            blockers.append(blocker)
        # Do not describe capability rows of a service this company cannot use.
        if blocker != "service_unavailable":
            existing = {
                (cap.tool_contract_id, cap.tool_contract_version): cap
                for cap in session.scalars(
                    select(DispatchCapability)
                    .where(DispatchCapability.service_id == row.id)
                    .execution_options(populate_existing=True)
                )
            }

    used_names: dict[str, set[int]] = {}
    for capability_id, hub_name in session.execute(
        select(DispatchCapability.id, DispatchCapability.hub_tool_name)
        .join(
            DispatchCapabilityCompany,
            DispatchCapabilityCompany.capability_id == DispatchCapability.id,
        )
        .where(
            DispatchCapabilityCompany.company_id == company_id,
            DispatchCapability.lifecycle_status == "PUBLISHED",
        )
    ):
        used_names.setdefault(hub_name, set()).add(capability_id)

    items: list[NextcloudBatchItem] = []
    declarations: dict[str, dict[str, Any]] = {}
    if "upstream_version_mismatch" not in blockers:
        for spec in specs:
            tool = tools.get(spec.upstream_tool_name)
            if tool is None:
                continue
            cap = existing.get((spec.contract_id, spec.version))
            properties = tool["inputSchema"].get("properties")
            if (
                spec.is_preview
                and cap is None
                and not (isinstance(properties, Mapping) and "confirm" in properties)
            ):
                continue
            declaration, reason = _build_declaration(spec, tool, service)
            expected = None
            if declaration is not None:
                declarations[spec.contract_id] = declaration
                expected = hash_capability_contract(
                    service_contract=service,
                    tool_contract_id=spec.contract_id,
                    tool_contract_version=spec.version,
                    declaration=declaration,
                )
            lifecycle = None if cap is None else cap.lifecycle_status
            if lifecycle == "REMOVED":
                status = "removed"
            elif declaration is None:
                status = "blocked"
            elif cap is None:
                status = "create"
            elif _stored_hash(cap, service) != expected:
                status = "drift"
            elif lifecycle == "SUSPENDED":
                status = "suspended"
            else:
                status = "unchanged"
            cap_id = None if cap is None else cap.id
            items.append(
                NextcloudBatchItem(
                    contract_id=spec.contract_id,
                    version=spec.version,
                    hub_tool_name=spec.hub_tool_name,
                    status=status,
                    reason=reason,
                    capability_id=cap_id,
                    lifecycle_status=lifecycle,
                    suspend=lifecycle == "PUBLISHED"
                    and status in {"drift", "blocked"},
                    expected_hash=expected,
                    hub_name_in_use=bool(
                        used_names.get(spec.hub_tool_name, set()) - {cap_id}
                    ),
                )
            )

    missing = tuple(sorted(mapped - set(tools)))
    service_id = None if row is None else row.id
    plan_hash = contract_hash(
        {
            "company_id": company_id,
            "upstream_version": version,
            "service_hash": hash_service_contract(service),
            "service_id": service_id,
            "service_status": None if row is None else row.lifecycle_status,
            "blockers": blockers,
            "unknown": list(unknown),
            "missing": list(missing),
            "items": [asdict(item) for item in items],
        }
    )
    plan = NextcloudBatchPlan(
        plan_hash=plan_hash,
        service_key=service["service_key"],
        service_id=service_id,
        upstream_version=version,
        blockers=tuple(blockers),
        unknown_tools=unknown,
        missing_tools=missing,
        items=tuple(items),
    )
    return plan, declarations


def _normalized_service(
    declaration: Any, resolver: EgressResolver | None
) -> dict[str, Any]:
    service = normalize_service_declaration(declaration, resolver=resolver)
    if service["driver_kind"] != _DRIVER:
        raise NextcloudBatchError("service_driver_unsupported")
    return service


def stored_nextcloud_service_declaration(
    session: Session, *, principal: Principal, service_key: str
) -> dict[str, Any] | None:
    """Return this company's registered declaration, to avoid retyping it."""

    _require_admin(session, principal)
    row = get_service_by_key(session, service_key)
    if row is None or not _owned_by(session, row, principal.company_id):
        return None
    return dict(row.declaration)


def preview_nextcloud_batch(
    session: Session,
    *,
    principal: Principal,
    snapshot: Any,
    service_declaration: Any,
    resolver: EgressResolver | None = None,
) -> NextcloudBatchPlan:
    """Validate the snapshot and report what apply would do.  Writes nothing."""

    _require_admin(session, principal)
    service = _normalized_service(service_declaration, resolver)
    return _plan(session, snapshot, service, principal.company_id, resolver)[0]


def _locked_plan(
    session: Session,
    principal: Principal,
    snapshot: Any,
    service_declaration: Any,
    expected_plan_hash: str,
    resolver: EgressResolver | None,
) -> tuple[dict[str, Any], NextcloudBatchPlan, dict[str, dict[str, Any]]]:
    """Rebuild the previewed plan under the service lock, or refuse."""

    _require_admin(session, principal)
    service = _normalized_service(service_declaration, resolver)
    # Same parent-row lock as publication and retirement.
    session.execute(
        select(DispatchService.id)
        .where(DispatchService.service_key == service["service_key"])
        .with_for_update()
    )
    plan, declarations = _plan(
        session, snapshot, service, principal.company_id, resolver
    )
    if plan.plan_hash != expected_plan_hash:
        raise NextcloudBatchError("plan_stale")
    if plan.blockers:
        raise NextcloudBatchError(plan.blockers[0])
    return service, plan, declarations


def apply_nextcloud_batch(
    session: Session,
    *,
    principal: Principal,
    snapshot: Any,
    service_declaration: Any,
    expected_plan_hash: str,
    resolver: EgressResolver | None = None,
    suspend_drift: bool = True,
) -> NextcloudBatchPlan:
    """Write the previewed plan and return it.  Does not commit.

    Pass ``suspend_drift=False`` when the snapshot is not a trusted upstream
    observation.  Nothing is then suspended and no observed hash is recorded.
    """

    service, plan, declarations = _locked_plan(
        session,
        principal,
        snapshot,
        service_declaration,
        expected_plan_hash,
        resolver,
    )

    service_id = plan.service_id
    if service_id is None:
        service_id = register_service(
            session, service, actor_id=principal.employee_id
        ).id
    for item in plan.items:
        if item.status == "create":
            register_capability(
                session,
                service_id=service_id,
                tool_contract_id=item.contract_id,
                tool_contract_version=item.version,
                declaration=declarations[item.contract_id],
                actor_id=principal.employee_id,
            )
        elif item.suspend and suspend_drift:
            # A blocked tool has no expected hash; record why it was blocked.
            observed = item.expected_hash or contract_hash(
                {"contract_id": item.contract_id, "blocked": item.reason}
            )
            detect_capability_drift(
                session, item.capability_id, observed_contract_hash=observed
            )
    record_event(
        session,
        actor_id=principal.employee_id,
        action="dispatch.nextcloud.batch_applied",
        resource_type="dispatch_service",
        resource_id=plan.service_key,
        details={
            "plan_hash": plan.plan_hash,
            "created": sum(item.status == "create" for item in plan.items),
            "suspended": sum(
                item.suspend and suspend_drift for item in plan.items
            ),
        },
    )
    return plan


def verify_nextcloud_batch(
    session: Session,
    *,
    principal: Principal,
    snapshot: Any,
    service_declaration: Any,
    expected_plan_hash: str,
    resolver: EgressResolver | None = None,
) -> int:
    """Technically verify the registered rows that match the previewed plan.

    Verifies the service first when needed.  Returns the number of capabilities
    verified.  Never publishes and does not commit.
    """

    _, plan, _ = _locked_plan(
        session,
        principal,
        snapshot,
        service_declaration,
        expected_plan_hash,
        resolver,
    )
    if plan.service_id is None:
        raise NextcloudBatchError("service_required")
    row = session.get(DispatchService, plan.service_id, populate_existing=True)
    if row.lifecycle_status == "REGISTERED":
        verify_service(
            session, row.id, actor_id=principal.employee_id, resolver=resolver
        )
    pending = [
        item.capability_id
        for item in plan.items
        if item.status == "unchanged" and item.lifecycle_status == "REGISTERED"
    ]
    for capability_id in pending:
        verify_capability(
            session,
            capability_id,
            actor_id=principal.employee_id,
            resolver=resolver,
        )
    record_event(
        session,
        actor_id=principal.employee_id,
        action="dispatch.nextcloud.batch_verified",
        resource_type="dispatch_service",
        resource_id=plan.service_key,
        details={"plan_hash": plan.plan_hash, "verified": len(pending)},
    )
    return len(pending)
