"""Independent Hub application service (Issue #170 / P1H-3 / ADR-012).

Shared by both ``/api/v1/...`` REST endpoints (:mod:`app.api.hub_v1`) and the
independent Hub ``/mcp`` server (:mod:`app.api.hub_mcp`).

Hard invariants:
* **Zero Nextcloud / external dependency**: drives pre-registered
  ``internal_in_process`` adapters through :class:`ConnectorRegistry` without
  importing any concrete connector or business adapter module (Q2 boundary).
* **Zero decision bypass**: NEVER exposes confirm or approve methods.  Human
  confirmation and independent approval MUST occur exclusively on PR #187's
  ``/decisions/...`` trusted page with an authenticated human OIDC session.
* **Server-side approver resolution**: approvers are ALWAYS resolved from
  directory facts via :func:`app.identity.approver_resolution.resolve_approver`;
  callers can never supply an approver ID.
* **Existing task execution path**: reuses :mod:`app.tasks.worker` and
  :mod:`app.tasks.service` (``submit_task``, ``claim_specific_task``,
  ``start_attempt``, ``recheck_execution``, ``mark_running``,
  ``record_attempt_result``, ``complete_task``, ``request_cancel``,
  ``confirm_stop``) without premature Phase 2 background dispatch or Phase 4
  multi-step plans.
* **Global lock ordering**: any path mutating both ``BusinessOperation`` and
  ``Task`` locks ``BusinessOperation`` via :func:`lock_business_operation_scope`
  BEFORE locking ``AuthorizationSource`` / ``Task`` / ``TaskLease``.
"""

from __future__ import annotations

import base64
import binascii
import json
import hashlib
import re
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import exists, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor
from app.api.hub_mcp import (
    _effective_hub_tool_name,
    _reverify_hub_actor,
    _visible_entries,
    resolve_callable_hub_capability,
)
from app.dispatch.contracts import (
    LIVE_ACCEPTANCE_OUTCOMES,
    AdapterLookupError,
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    SideEffectDisposition,
    normalize_evidence_ref,
)
from app.dispatch.registry import (
    ConnectorRegistry,
    default_connector_registry,
    scoped_connector_registry,
)
from app.governance.errors import GovernanceError
from app.governance.nextcloud_link_gate import link_delivery_refusal
from app.governance.nextcloud_arguments import (
    SAFE_PATTERNS,
    schema_types,
    scoped_argument_names,
)
from app.governance.nextcloud_discovery import (
    active_nextcloud_policy,
    nextcloud_policy_allows,
)
from app.governance.nextcloud_tool_ids import (
    is_per_tool_capability,
    per_tool_spec_for_tool,
)
from app.governance.policies import (
    PolicyDocument,
    payload_hash,
)
from app.governance.principal import CLIENT_ASSERTED_IDENTITY_FIELDS
from app.governance.tool_contract import per_tool_row_matches
from app.identity.approver_resolution import resolve_approver
from app.plans import nextcloud_requests
from app.plans.errors import PlanError
from app.plans.execution import (
    lock_plan_business_operation_context,
    lock_plan_execution,
    verify_plan_execution,
)
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import BusinessOperation, BusinessOperationTask, HubRequest
from app.plans.service import (
    SIDE_EFFECT_CALL_ROLES,
    lock_business_operation_scope,
    register_or_get_request,
    register_or_resolve_business_operation,
    release_operation_writer,
)
from app.security.decisions.service import hub_decision_task_path
from app.tasks import worker as task_worker
from app.tasks.auth_source import (
    HUB_AUTH_RESULT_KEY,
    contract_declaration_is_read_only,
    extract_task_auth_source,
    load_task_with_locked_auth_source,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.side_effects import SIDE_EFFECT_NONE
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.service import (
    complete_task,
    confirm_stop,
    mark_running,
    recheck_execution,
    record_attempt_result,
    request_cancel,
    start_attempt,
    submit_task,
)
from app.tasks.verification import EvidenceRecord

__all__ = [
    "HUB_IN_PROCESS_CRITERION_ID",
    "HUB_IN_PROCESS_EVIDENCE_REF",
    "HUB_IN_PROCESS_VERIFIER_ID",
    "HUB_IN_PROCESS_VERIFIER_VERSION",
    "HUB_TEST_DOUBLE_EVIDENCE_REF",
    "cancel_hub_request",
    "cancel_hub_task",
    "cancel_request",
    "execute_hub_task",
    "get_hub_request",
    "get_hub_task",
    "get_hub_task_result",
    "get_request",
    "list_hub_services",
    "list_hub_tasks",
    "provide_input",
    "submit_request",
    "search_hub_capabilities",
    "submit_hub_request",
]

HUB_IN_PROCESS_CRITERION_ID = "crit_hub_exec"
HUB_IN_PROCESS_VERIFIER_ID = "ver_hub_in_process"
HUB_IN_PROCESS_VERIFIER_VERSION = "1.0.0"
HUB_IN_PROCESS_EVIDENCE_REF = "evidence:hub:in_process:verified"
HUB_TEST_DOUBLE_EVIDENCE_REF = "evidence:test_double:hub:in_process:verified"

_ALLOWED_SOURCES: frozenset[str] = frozenset({"hub_api", "hub_mcp"})
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|passw|pwd|credential|auth|cookie|session|signature|"
    r"verifier|private|csrf|plan_state|bearer|apikey|"
    r"(?:^|[_-])(?:api|access|secret|private|signing|encryption|client|"
    r"session|auth|master|ssh|pem)[_-]?keys?(?:$|[_-])|"
    r"^keys?$)"
)
_RESERVED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "approver_employee_id",
        "approver_principal_id",
        "requester_employee_id",
        "requester_principal_id",
        "owner_employee_id",
        "owner_principal_id",
    }
)
_SUMMARY_CONTROL_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "tool",
        "tool_name",
        "upstream_tool",
        "name",
        "operation",
        "operation_category",
        "category",
        "arguments",
        "args",
        "params",
        "parameters",
        "parameter_summary",
        "parameters_summary",
        "upstream_call",
        "call",
        "mcp_call",
        "gate_preview",
        "preview",
    }
)
_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = (
    _RESERVED_PAYLOAD_KEYS | _SUMMARY_CONTROL_PAYLOAD_KEYS
)
_INTERNAL_OPERATION_ALLOWED_KEYS: Mapping[str, frozenset[str]] = {
    "claim.create_and_submit": frozenset({"currency", "lines"}),
    "claim.read": frozenset({"claim_id"}),
    "catalog.read": frozenset(),
}
_INTERNAL_OPERATION_LINE_ALLOWED_KEYS: Mapping[str, frozenset[str]] = {
    "claim.create_and_submit": frozenset(
        {
            "expense_date",
            "category_id",
            "cost_center_id",
            "description",
            "amount",
            "tax_amount",
        }
    ),
}
# Ordinary upstream fields that only a verified per-tool Nextcloud contract may
# take, although they are reserved for every other tool.
_NEXTCLOUD_BUSINESS_KEYS: frozenset[str] = frozenset({"name", "category"})
# Reserved names that submission can only judge once the contract is known.
# "tool" is the one scoped argument (#233) that the early payload filter holds.
_NEXTCLOUD_DEFERRED_KEYS: frozenset[str] = _NEXTCLOUD_BUSINESS_KEYS | {"tool"}
# Identity, authority and scope names the server owns.  Covers the B2 gateway
# lists, which the Hub must not import.
_NEXTCLOUD_SERVER_OWNED_KEYS: frozenset[str] = CLIENT_ASSERTED_IDENTITY_FIELDS | {
    "owner",
    "owner_employee_id",
    "owner_principal_id",
    "approver",
    "approver_employee_id",
    "approver_principal_id",
    "assignee",
    "assignee_employee_id",
    "assignee_principal_id",
    "requester",
    "requester_employee_id",
    "requester_principal_id",
    "executor",
    "executor_employee_id",
    "executor_principal_id",
    "execution_mode",
    "policy_set_id",
    "policy_version",
    "principal",
    "delegation_ref",
    "resource_scope",
    "scope_type",
    "connector_ids",
    "data_classifications",
    "resource_ids",
    "exclude_resource_ids",
}
# Control names the B2 one-time read refuses in addition to the ones above.
_NEXTCLOUD_READ_CONTROL_KEYS: frozenset[str] = frozenset(
    {"confirm", "confirm_shared", "plan_state"}
)
_DECISION_STATES: frozenset[str] = frozenset(
    {"awaiting_confirmation", "awaiting_approval"}
)
_PRE_EXEC_CANCEL_STATES: frozenset[str] = frozenset(
    {"draft", "awaiting_clarification", "awaiting_confirmation", "awaiting_approval"}
)


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _utcnow(value).isoformat()


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if _SENSITIVE_KEY_RE.search(str(k)):
                continue
            cleaned[str(k)] = _sanitize_value(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return value


def _translate_plan_error(exc: PlanError) -> ApiError:
    code = exc.reason_code
    if code in {
        "request_idempotency_conflict",
        "business_operation_conflict",
        "business_operation_in_flight",
        "business_operation_unknown",
        "business_operation_already_succeeded",
        "business_operation_writer_conflict",
        "business_operation_clarification_required",
    }:
        return ApiError(409, code, str(exc))
    if code == "business_operation_not_found":
        return ApiError(404, code, str(exc))
    if code == "business_operation_company_mismatch":
        return ApiError(403, code, str(exc))
    return ApiError(400, code, str(exc))


def _translate_task_error(exc: TaskError | GovernanceError) -> ApiError:
    code = getattr(exc, "reason_code", None) or "task_rejected"
    if code == "identity_unverified":
        return ApiError(401, code, str(exc))
    if code in {
        "task_not_found",
        "grant_missing",
    }:
        return ApiError(404, code, str(exc))
    if code in {
        "task_unauthorized_actor",
        "capability_not_granted",
        "policy_denied",
        "confirmation_missing",
        "approval_missing",
        "execution_mode_mismatch",
        "approver_unresolved",
        "task_approver_unresolved",
        "self_approval_forbidden",
        "separation_of_duties_violation",
        "cross_company_forbidden",
        "task_access_denied",
        "grant_revoked",
        "grant_expired",
        "authorization_denied",
        "managed_execution_downgrade_refused",
        "runtime_capability_unverified",
        "tool_contract_mismatch",
    }:
        return ApiError(403, code, str(exc))
    if code in {
        "task_invalid_transition",
        "task_revision_conflict",
        "task_state_revision_conflict",
        "revision_mismatch",
        "idempotency_conflict",
        "task_idempotency_conflict",
        "task_duplicate",
        "task_already_satisfied",
        "grant_consumed",
        "task_lease_active",
        "task_lease_conflict",
        "task_fencing_token_stale",
        "task_lease_expired",
        "task_terminal_state_immutable",
        "task_already_terminal",
        "task_confirmation_expired",
        "replay_detected",
        "payload_hash_mismatch",
    }:
        return ApiError(409, code, str(exc))
    return ApiError(400, code, str(exc))


def _request_status_for_task(task: Task) -> str:
    state = task.state
    if state in {"awaiting_confirmation", "awaiting_approval"}:
        return "awaiting_input"
    if state in {"queued", "dispatched", "running", "verifying", "cancel_requested"}:
        return "in_progress"
    if state in {"succeeded", "partial_success"}:
        return "completed"
    if state == "cancelled":
        return "cancelled"
    if state in {"denied", "failed", "expired", "unknown"}:
        return "failed"
    return "accepted"


def _sync_linked_requests(session: Session, task: Task) -> None:
    links = list(
        session.scalars(
            select(BusinessOperationTask)
            .where(
                BusinessOperationTask.company_id == task.company_id,
                BusinessOperationTask.task_id == task.task_id,
                BusinessOperationTask.request_id.is_not(None),
            )
            .execution_options(populate_existing=True)
        ).all()
    )
    if not links:
        return
    new_status = _request_status_for_task(task)
    now_dt = _utcnow()
    for link in links:
        if link.request_id is None:
            continue
        req = session.get(HubRequest, link.request_id, populate_existing=True)
        if req is not None and req.company_id == task.company_id:
            req.status = new_status
            req.updated_at = now_dt
    session.flush()


def _is_hub_origin_task_fields(task: Task) -> bool:
    if task.execution_mode != "governed_resource_access":
        return False
    sla_doc = task.sla if isinstance(task.sla, Mapping) else {}
    if sla_doc.get("decision_auth_source") != "hub":
        return False
    if extract_task_auth_source(task.result) is None:
        return False
    return True


def _require_hub_origin_task(
    session: Session, task: Task
) -> BusinessOperationTask:
    if task.execution_mode != "governed_resource_access":
        raise ApiError(
            403,
            "execution_mode_mismatch",
            "only governed_resource_access Hub tasks can be accessed here",
        )
    sla_doc = task.sla if isinstance(task.sla, Mapping) else {}
    if (
        sla_doc.get("decision_auth_source") != "hub"
        or extract_task_auth_source(task.result) is None
    ):
        raise ApiError(
            403,
            "hub_origin_required",
            "task was not created through the independent Hub boundary",
        )
    link = _find_task_operation_link(
        session, company_id=task.company_id, task_id=task.task_id
    )
    if link is None:
        raise ApiError(
            403,
            "hub_origin_required",
            "task has no linked Hub business operation",
        )
    return link


def _validate_no_forbidden_payload_keys(value: Any, *, path: str = "payload") -> None:
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key_str = str(raw_key)
            if key_str.lower() in _FORBIDDEN_PAYLOAD_KEYS:
                raise ApiError(
                    400,
                    "invalid_request",
                    f"{path} must not include reserved key {key_str!r}",
                )
            _validate_no_forbidden_payload_keys(child, path=f"{path}.{key_str}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _validate_no_forbidden_payload_keys(item, path=f"{path}[{idx}]")


def _reject_server_owned_keys(
    value: Any,
    *,
    also: frozenset[str] = frozenset(),
    allowed: frozenset[str] = frozenset(),
) -> None:
    """Refuse server-owned names at any depth.

    ``allowed`` exempts exact top-level names; their values are still screened.
    """
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key_str = str(raw_key)
            lowered = key_str.strip().lower()
            if key_str not in allowed and (
                lowered in _NEXTCLOUD_SERVER_OWNED_KEYS or lowered in also
            ):
                raise ApiError(
                    400,
                    "invalid_request",
                    f"payload must not include reserved key {key_str!r}",
                )
            _reject_server_owned_keys(child, also=also)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_server_owned_keys(item, also=also)


def _nextcloud_business_keys(svc_row: Any, cap_row: Any) -> frozenset[str]:
    """Top-level reserved names this verified contract declares as strings.

    Only a pinned per-tool Nextcloud row qualifies.  The caller must pass a row
    that already went through the publication and dispatch gates.
    """
    capability = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    if not (
        nextcloud_requests.is_online_nextcloud_capability(
            svc_row.driver_kind, cap_row.tool_contract_id
        )
        and is_per_tool_capability(capability)
        and per_tool_row_matches(capability, cap_row)
    ):
        return frozenset()
    schema = (cap_row.declaration or {}).get("input_schema") or {}
    properties = schema.get("properties") or {}
    return scoped_argument_names(capability, schema) | frozenset(
        key
        for key in _NEXTCLOUD_BUSINESS_KEYS
        if (properties.get(key) or {}).get("type") == "string"
    )


def _validate_operation_payload_keys(
    payload: Mapping[str, Any], *, internal_operation: str
) -> None:
    allowed_top = _INTERNAL_OPERATION_ALLOWED_KEYS.get(internal_operation)
    if allowed_top is not None:
        unknown = sorted(str(k) for k in payload if str(k) not in allowed_top)
        if unknown:
            raise ApiError(
                400,
                "invalid_request",
                f"payload contains unsupported keys for {internal_operation}: {', '.join(unknown)}",
            )
    allowed_line = _INTERNAL_OPERATION_LINE_ALLOWED_KEYS.get(internal_operation)
    if allowed_line is not None and "lines" in payload:
        raw_lines = payload.get("lines")
        if isinstance(raw_lines, list):
            for idx, item in enumerate(raw_lines):
                if isinstance(item, Mapping):
                    unknown_line = sorted(
                        str(k) for k in item if str(k) not in allowed_line
                    )
                    if unknown_line:
                        raise ApiError(
                            400,
                            "invalid_request",
                            f"payload.lines[{idx}] contains unsupported keys: {', '.join(unknown_line)}",
                        )


def _decision_url_for_task(session: Session, task: Task) -> str | None:
    if task.state not in _DECISION_STATES:
        return None
    if not _is_hub_origin_task_fields(task):
        return None
    confirmation_id: str | None = None
    if task.state == "awaiting_confirmation":
        conf = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id.desc())
            .execution_options(populate_existing=True)
        )
        if conf is not None:
            confirmation_id = conf.confirmation_id
    return hub_decision_task_path(task.task_id, confirmation_id=confirmation_id)


def _actor_can_access_task(actor: HubActor, task: Task) -> bool:
    if actor.company_id is None or task.company_id != actor.company_id:
        return False
    pid = actor.governance.principal_id
    if pid in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
        task.approver_principal_id,
        task.assignee_principal_id,
    }:
        return True
    if actor.employee_id in {
        task.requester_employee_id,
        task.owner_employee_id,
        task.executor_employee_id,
        task.approver_employee_id,
    }:
        return True
    return False


def _actor_can_mutate_task(actor: HubActor, task: Task) -> bool:
    if actor.company_id is None or task.company_id != actor.company_id:
        return False
    pid = actor.governance.principal_id
    if pid in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
    }:
        return True
    if actor.employee_id in {
        task.requester_employee_id,
        task.owner_employee_id,
        task.executor_employee_id,
    }:
        return True
    return False


def _load_company_task(
    session: Session, *, actor: HubActor, task_id: str, require_mutate: bool = False
) -> Task:
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    if task is None or task.company_id != actor.company_id:
        raise ApiError(404, "task_not_found", "task not found")
    allowed = (
        _actor_can_mutate_task(actor, task)
        if require_mutate
        else _actor_can_access_task(actor, task)
    )
    if not allowed:
        raise ApiError(403, "forbidden", "actor cannot access this task")
    _require_hub_origin_task(session, task)
    return task


def _task_link_info(
    session: Session, task: Task
) -> tuple[str | None, str | None, str | None, str | None]:
    link = session.scalar(
        select(BusinessOperationTask)
        .where(
            BusinessOperationTask.company_id == task.company_id,
            BusinessOperationTask.task_id == task.task_id,
        )
        .order_by(BusinessOperationTask.id.asc())
        .execution_options(populate_existing=True)
    )
    if link is None:
        return None, None, None, None
    op = session.get(BusinessOperation, link.operation_id, populate_existing=True)
    req = (
        session.get(HubRequest, link.request_id, populate_existing=True)
        if link.request_id is not None
        else None
    )
    return (
        req.request_id if req is not None else None,
        op.operation_id if op is not None else None,
        op.operation_key if op is not None else None,
        op.status if op is not None else None,
    )


def _serialize_task(session: Session, task: Task) -> dict[str, Any]:
    req_id, op_id, op_key, op_status = _task_link_info(session, task)
    return {
        "task_id": task.task_id,
        "request_id": req_id,
        "operation_id": op_id,
        "operation_key": op_key,
        "operation_status": op_status,
        "state": task.state,
        "state_revision": task.state_revision,
        "summary": task.summary,
        "execution_mode": task.execution_mode,
        "requested_capabilities": list(task.requested_capabilities or ()),
        "attempt": task.attempt,
        "stop_confirmed": task.stop_confirmed,
        "decision_url": _decision_url_for_task(session, task),
        "submitted_at": _iso(task.submitted_at),
        "queued_at": _iso(task.queued_at),
        "completed_at": _iso(task.completed_at),
    }


def _find_task_operation_link(
    session: Session, *, company_id: int, task_id: str
) -> BusinessOperationTask | None:
    return session.scalar(
        select(BusinessOperationTask)
        .where(
            BusinessOperationTask.company_id == company_id,
            BusinessOperationTask.task_id == task_id,
        )
        .order_by(BusinessOperationTask.id.asc())
        .execution_options(populate_existing=True)
    )


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

_PREVIEW_SUFFIX = ".preview"
_SCHEMA_SCALAR_KEYS = (
    "format",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
)
_MAX_SCHEMA_DEPTH = 8
_MAX_SCHEMA_PROPERTIES = 100
_MAX_ENUM_ITEMS = 50
_MAX_ENUM_TEXT = 64


def _hidden_argument(name: str, business_keys: frozenset[str]) -> bool:
    """Whether a Hub caller may not supply an argument of this name."""
    if name in business_keys:
        return False
    return (
        name.lower() in _FORBIDDEN_PAYLOAD_KEYS
        or name.lower() in _NEXTCLOUD_SERVER_OWNED_KEYS
        or _SENSITIVE_KEY_RE.search(name) is not None
        or nextcloud_requests.find_forbidden_relay_key({name: None}) is not None
    )


def _project_input_schema(
    schema: Any,
    *,
    business_keys: frozenset[str] = frozenset(),
    depth: int = 0,
) -> dict[str, Any] | None:
    """Copy only structural keywords of a catalog input schema.

    Descriptions, defaults and examples are never copied.  None means a caller
    could not build valid arguments from a safe projection.
    """
    if depth > _MAX_SCHEMA_DEPTH or not isinstance(schema, Mapping):
        return None
    types = schema_types(schema)
    if types is None:
        return None
    kind = types[0] if isinstance(schema["type"], str) else list(types)
    result: dict[str, Any] = {"type": kind}
    for key in _SCHEMA_SCALAR_KEYS:
        if key in schema:
            result[key] = schema[key]
    if "pattern" in schema:
        pattern = schema["pattern"]
        if not isinstance(pattern, str) or pattern not in SAFE_PATTERNS:
            return None
        result["pattern"] = pattern
    enum = schema.get("enum")
    if isinstance(enum, (list, tuple)) and len(enum) <= _MAX_ENUM_ITEMS:
        if all(
            item is None
            or isinstance(item, (bool, int, float))
            or (isinstance(item, str) and len(item) <= _MAX_ENUM_TEXT)
            for item in enum
        ):
            result["enum"] = list(enum)
    if kind == "array" and "items" in schema:
        items = _project_input_schema(schema["items"], depth=depth + 1)
        if items is None:
            return None
        result["items"] = items
    if kind == "object":
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if (
            not isinstance(properties, Mapping)
            or not isinstance(required, (list, tuple))
            or len(properties) > _MAX_SCHEMA_PROPERTIES
        ):
            return None
        projected: dict[str, Any] = {}
        for name, child in properties.items():
            # The exemption applies to top-level arguments only.
            if _hidden_argument(
                str(name), business_keys if depth == 0 else frozenset()
            ):
                continue
            value = _project_input_schema(child, depth=depth + 1)
            if value is not None:
                projected[str(name)] = value
        if any(name not in projected for name in required):
            return None
        result["properties"] = projected
        result["required"] = list(required)
        # Never advertise free-form keys.
        result["additionalProperties"] = False
    return result


def _nextcloud_input_schema(
    svc_row: Any, cap_row: Any, *, is_read: bool
) -> dict[str, Any] | None:
    """The projected arguments the relay for this row would accept."""
    schema = _project_input_schema(
        (cap_row.declaration or {}).get("input_schema"),
        business_keys=_nextcloud_business_keys(svc_row, cap_row),
    )
    if schema is None or schema["type"] != "object":
        return None
    if is_read:
        if _NEXTCLOUD_READ_CONTROL_KEYS.intersection(schema["required"]):
            return None
        schema["properties"] = {
            name: child
            for name, child in schema["properties"].items()
            if name.lower() not in _NEXTCLOUD_READ_CONTROL_KEYS
        }
    return schema


def _discoverable_entries(
    session: Session,
    *,
    company_id: int,
    effective_permissions: frozenset[tuple[str, str, str]],
    token_scopes: frozenset[str] | tuple[str, ...],
    employee_id: int | None,
    registry: ConnectorRegistry | None = None,
) -> list[tuple[Any, Any, bool]]:
    """Visible entries minus Nextcloud rows a Hub caller cannot use.

    With the relay switch off no Nextcloud row can be submitted.  With it on,
    writes need a matching preview and one-time reads (#229) also need the read
    switch.  Preview rows are internal.  Hidden rows stay resolvable.
    Transfer-link tools (#233) also need their switch and test account.
    """
    entries = _visible_entries(
        session,
        company_id=company_id,
        effective_permissions=effective_permissions,
        token_scopes=token_scopes,
        registry=registry,
    )
    previews = {
        (svc.service_key, cap.tool_contract_id, cap.tool_contract_version): cap
        for svc, cap, _is_ro in entries
        if cap.tool_contract_id.endswith(_PREVIEW_SUFFIX)
    }
    policy: PolicyDocument | None = None
    policy_loaded = False
    config = nextcloud_requests.get_nextcloud_relay_config()
    result: list[tuple[Any, Any, bool]] = []
    for svc_row, cap_row, is_ro in entries:
        if not nextcloud_requests.is_online_nextcloud_capability(
            svc_row.driver_kind, cap_row.tool_contract_id
        ):
            result.append((svc_row, cap_row, is_ro))
            continue
        if not config.enabled or cap_row.tool_contract_id.endswith(_PREVIEW_SUFFIX):
            continue
        if is_ro:
            spec = per_tool_spec_for_tool(cap_row.upstream_tool_name)
            if not config.read_enabled or spec is None or spec.gate_class != "read":
                continue
            rows = (cap_row,)
        else:
            preview = previews.get(
                (
                    svc_row.service_key,
                    cap_row.tool_contract_id + _PREVIEW_SUFFIX,
                    cap_row.tool_contract_version,
                )
            )
            if (
                preview is None
                or preview.upstream_tool_name != cap_row.upstream_tool_name
                or preview.mapping_version != cap_row.mapping_version
            ):
                continue
            rows = (cap_row, preview)
        if link_delivery_refusal(
            session,
            tool_contract_id=cap_row.tool_contract_id,
            employee_id=employee_id,
        ):
            continue
        if not policy_loaded:
            policy = active_nextcloud_policy(session, company_id=company_id)
            policy_loaded = True
        if policy is None:
            continue
        if all(
            nextcloud_policy_allows(
                policy, row, effective_permissions=effective_permissions
            )
            and _nextcloud_input_schema(svc_row, row, is_read=is_ro) is not None
            for row in rows
        ):
            result.append((svc_row, cap_row, is_ro))
    return result


def _capability_sort_key(entry: tuple[Any, Any, bool]) -> tuple[str, str, str]:
    svc_row, cap_row, _is_ro = entry
    return (
        svc_row.service_key,
        cap_row.tool_contract_id,
        cap_row.tool_contract_version,
    )


def _encode_cursor(key: tuple[str, str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(list(key)).encode()).decode()


def _decode_cursor(cursor: str) -> tuple[str, str, str]:
    try:
        parts = json.loads(base64.b64decode(cursor, altchars=b"-_", validate=True))
    except (binascii.Error, ValueError, RecursionError):
        parts = None
    if (
        not isinstance(parts, list)
        or len(parts) != 3
        or not all(isinstance(part, str) for part in parts)
    ):
        raise ApiError(400, "invalid_request", "cursor is invalid")
    return (parts[0], parts[1], parts[2])


def list_hub_services(
    session: Session,
    *,
    actor: HubActor,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    live_permissions, live_scopes = _reverify_hub_actor(session, actor, now=now)
    company_id = actor.company_id
    assert company_id is not None
    entries = _discoverable_entries(
        session,
        company_id=company_id,
        effective_permissions=live_permissions,
        token_scopes=live_scopes,
        employee_id=actor.employee_id,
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


def search_hub_capabilities(
    session: Session,
    *,
    actor: HubActor,
    query: str | None = None,
    service_key: str | None = None,
    limit: int = 50,
    cursor: str | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    live_permissions, live_scopes = _reverify_hub_actor(session, actor, now=now)
    company_id = actor.company_id
    assert company_id is not None
    bounded_limit = max(1, min(int(limit), 100))
    after = None if cursor is None else _decode_cursor(cursor)
    entries = _discoverable_entries(
        session,
        company_id=company_id,
        effective_permissions=live_permissions,
        token_scopes=live_scopes,
        employee_id=actor.employee_id,
        registry=registry,
    )
    needle = query.strip().lower() if isinstance(query, str) and query.strip() else None
    svc_filter = (
        service_key.strip()
        if isinstance(service_key, str) and service_key.strip()
        else None
    )
    items: list[dict[str, Any]] = []
    last_key: tuple[str, str, str] | None = None
    next_cursor: str | None = None
    # Keyset order is computed here so it matches the cursor comparison.
    for entry in sorted(entries, key=_capability_sort_key):
        svc_row, cap_row, is_ro = entry
        sort_key = _capability_sort_key(entry)
        if after is not None and sort_key <= after:
            continue
        if svc_filter is not None and svc_row.service_key != svc_filter:
            continue
        capability_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
        hub_tool_name = _effective_hub_tool_name(cap_row)
        if needle is not None and (
            needle not in capability_id.lower()
            and needle not in svc_row.service_key.lower()
            and needle not in hub_tool_name.lower()
        ):
            continue
        if len(items) >= bounded_limit:
            next_cursor = _encode_cursor(last_key)
            break
        item = {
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
        if nextcloud_requests.is_online_nextcloud_capability(
            svc_row.driver_kind, cap_row.tool_contract_id
        ):
            item["input_schema"] = _nextcloud_input_schema(
                svc_row, cap_row, is_read=is_ro
            )
        items.append(item)
        last_key = sort_key
    return {"capabilities": items, "next_cursor": next_cursor}


# ---------------------------------------------------------------------------
# Submit / Read / Cancel / Execute
# ---------------------------------------------------------------------------


def submit_hub_request(
    session: Session,
    *,
    actor: HubActor,
    idempotency_key: str,
    payload: Mapping[str, Any],
    hub_tool_name: str | None = None,
    tool_contract_id: str | None = None,
    tool_contract_version: str | None = None,
    summary: str | None = None,
    operation_key: str | None = None,
    natural_id: str | None = None,
    source: str = "hub_api",
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
    normalized_extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Submit a single-step request through 3-layer dedup and existing task governance."""

    if source not in _ALLOWED_SOURCES:
        raise ApiError(400, "invalid_request", "unsupported request source")
    if (
        not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key.strip()) > 128
    ):
        raise ApiError(
            400, "invalid_request", "idempotency_key must be 1..128 characters"
        )
    if not isinstance(payload, Mapping):
        raise ApiError(400, "invalid_request", "payload must be an object")

    # Business names are judged once the contract is known; their values and
    # every other key are screened now.
    deferred = _NEXTCLOUD_DEFERRED_KEYS.intersection(payload)
    _validate_no_forbidden_payload_keys(
        {key: value for key, value in payload.items() if key not in deferred}
    )
    for key in deferred:
        _validate_no_forbidden_payload_keys(payload[key], path=f"payload.{key}")

    clean_idem = idempotency_key.strip()
    clean_payload = dict(payload)
    svc_row, cap_row = resolve_callable_hub_capability(
        session,
        actor=actor,
        hub_tool_name=hub_tool_name,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        registry=registry,
        now=now,
    )
    business_keys = _nextcloud_business_keys(svc_row, cap_row)
    refused = deferred - business_keys
    if refused:
        raise ApiError(
            400,
            "invalid_request",
            f"payload must not include reserved key {min(refused)!r}",
        )
    if nextcloud_requests.is_online_nextcloud_capability(
        svc_row.driver_kind, cap_row.tool_contract_id
    ):
        is_read = contract_declaration_is_read_only(
            cap_row.declaration, driver_kind=svc_row.driver_kind
        )
        _reject_server_owned_keys(
            clean_payload,
            also=_NEXTCLOUD_READ_CONTROL_KEYS if is_read else frozenset(),
            allowed=business_keys,
        )
    # Online Nextcloud calls are never executed here: they become an online
    # handoff (#171 writes, #229 reads). Off by default.
    if (
        nextcloud_requests.is_online_nextcloud_capability(
            svc_row.driver_kind, cap_row.tool_contract_id
        )
        and nextcloud_requests.get_nextcloud_relay_config().enabled
    ):
        if operation_key is not None or natural_id is not None:
            raise ApiError(
                422,
                "invalid_request",
                "online relay derives the business key on the server",
            )
        refusal = link_delivery_refusal(
            session,
            tool_contract_id=cap_row.tool_contract_id,
            employee_id=actor.employee_id,
        )
        if refusal is not None:
            raise ApiError(403, refusal, "transfer link delivery is not available")
        from app.api.hub_requests import submit_nextcloud_relay_request

        return submit_nextcloud_relay_request(
            session,
            actor=actor,
            svc_row=svc_row,
            cap_row=cap_row,
            idempotency_key=clean_idem,
            payload=clean_payload,
            summary=summary,
            source=source,
            registry=registry,
            now=now,
            normalized_extra=normalized_extra,
        )
    if svc_row.driver_kind != "internal_in_process":
        raise ApiError(
            403,
            "driver_not_supported",
            "only pre-registered internal_in_process capabilities are enabled on this Hub",
        )
    if not cap_row.internal_operation:
        raise ApiError(
            403,
            "adapter_operation_missing",
            "internal capability operation is not configured",
        )
    _validate_operation_payload_keys(
        clean_payload, internal_operation=cap_row.internal_operation
    )

    company_id = actor.company_id
    assert company_id is not None
    capability_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    eff_hub_tool_name = _effective_hub_tool_name(cap_row)
    is_ro = contract_declaration_is_read_only(
        cap_row.declaration, driver_kind=svc_row.driver_kind
    )
    call_role = "preview" if is_ro else "primary_write"

    # Server-side directory approver resolution (ADR-011 §3.4 #6): clients
    # never supply approvers.  Fail closed when approval policy requires one.
    requires_approval_policy = cap_row.confirmation_policy in {
        "approve",
        "confirm_and_approve",
    }
    approver_principal = resolve_approver(
        session,
        employee_id=actor.employee_id,
        company_id=company_id,
        capability=capability_id,
    )
    if requires_approval_policy and approver_principal is None:
        raise ApiError(
            403,
            "approver_unresolved",
            "no eligible independent approver resolved from directory",
        )

    effective_summary = (
        summary.strip()
        if isinstance(summary, str) and summary.strip()
        else f"Hub {eff_hub_tool_name}"
    )[:500]
    normalized_input: dict[str, Any] = {
        "service_key": svc_row.service_key,
        "tool_contract_id": cap_row.tool_contract_id,
        "tool_contract_version": cap_row.tool_contract_version,
        "hub_tool_name": eff_hub_tool_name,
        "summary": effective_summary,
        "payload": clean_payload,
        "operation_key": operation_key,
        "natural_id": natural_id,
    }
    if normalized_extra:
        # Analyzer-originated provenance (P5-1).  Part of the hashed input by
        # design: same-key replays resolve without re-consulting the model.
        _validate_no_forbidden_payload_keys(
            normalized_extra, path="normalized_extra"
        )
        normalized_input.update(dict(normalized_extra))
    business_content: dict[str, Any] = dict(clean_payload)
    current_time = _utcnow(now)

    try:
        req_reg = register_or_get_request(
            session,
            company_id=company_id,
            requester_principal_id=actor.governance.principal_id,
            source=source,
            idempotency_key=clean_idem,
            normalized_input=normalized_input,
            requester_employee_id=actor.employee_id,
            source_channel_binding_id=actor.auth_source.channel_binding_id,
            source_token_id=actor.auth_source.token_id,
            now=current_time,
        )
    except PlanError as exc:
        raise _translate_plan_error(exc) from exc

    if not req_reg.created:
        existing_link = session.scalar(
            select(BusinessOperationTask)
            .where(
                BusinessOperationTask.company_id == company_id,
                BusinessOperationTask.request_id == req_reg.request.id,
            )
            .order_by(BusinessOperationTask.id.asc())
            .execution_options(populate_existing=True)
        )
        if existing_link is None:
            raise ApiError(
                409,
                "request_in_progress",
                "idempotent request exists without a linked task",
            )
        existing_task = session.scalar(
            select(Task)
            .where(
                Task.company_id == company_id,
                Task.task_id == existing_link.task_id,
            )
            .execution_options(populate_existing=True)
        )
        existing_op = session.get(
            BusinessOperation, existing_link.operation_id, populate_existing=True
        )
        if existing_task is None or existing_op is None:
            raise ApiError(404, "task_not_found", "linked task not found")
        return {
            "request_id": req_reg.request.request_id,
            "request_status": req_reg.request.status,
            "operation_id": existing_op.operation_id,
            "operation_key": existing_op.operation_key,
            "operation_status": existing_op.status,
            "task_id": existing_task.task_id,
            "service_key": svc_row.service_key,
            "capability": capability_id,
            "hub_tool_name": eff_hub_tool_name,
            "state": existing_task.state,
            "state_revision": existing_task.state_revision,
            "decision_url": _decision_url_for_task(session, existing_task),
            "replayed": True,
        }

    try:
        op_res = register_or_resolve_business_operation(
            session,
            company_id=company_id,
            service_id=svc_row.id,
            business_domain=svc_row.service_key,
            action=cap_row.internal_operation,
            business_content=business_content,
            natural_id=natural_id,
            explicit_operation_key=operation_key,
            first_request_id=req_reg.request.id,
            now=current_time,
        )
    except PlanError as exc:
        raise _translate_plan_error(exc) from exc

    effective_registry = (
        registry if registry is not None else default_connector_registry()
    )
    is_test_double_adapter = bool(
        svc_row.internal_adapter_id
        and svc_row.internal_adapter_version
        and effective_registry.is_test_double(
            svc_row.internal_adapter_id, svc_row.internal_adapter_version
        )
    )
    expected_evidence_ref = (
        HUB_TEST_DOUBLE_EVIDENCE_REF
        if is_test_double_adapter
        else HUB_IN_PROCESS_EVIDENCE_REF
    )
    goal = {
        "summary": effective_summary,
        "completion_criteria": [
            {
                "criterion_id": HUB_IN_PROCESS_CRITERION_ID,
                "type": "verifier_result",
                "verifier": {
                    "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
                    "version": HUB_IN_PROCESS_VERIFIER_VERSION,
                },
                "expected": "passed",
                "evidence_ref": expected_evidence_ref,
            }
        ],
    }
    connector_slug = svc_row.service_key.replace(".", "_").replace("-", "_")[:58]
    resource_scope = {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": [f"conn_{connector_slug}"],
        "data_classifications": ["internal"],
        "exclude_resource_ids": [],
    }
    task_idem_digest = hashlib.sha256(
        f"{req_reg.request.request_id}:{op_res.operation.operation_id}".encode("utf-8")
    ).hexdigest()[:32]
    task_idem_key = f"idem_{task_idem_digest}"

    try:
        with scoped_connector_registry(registry):
            task = submit_task(
                session,
                requester=actor.governance,
                idempotency_key=task_idem_key,
                goal=goal,
                owner=actor.governance,
                executor=actor.governance,
                approver=approver_principal,
                summary=effective_summary,
                sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
                execution_mode="governed_resource_access",
                dispatch_mode="online",
                resource_scope=resource_scope,
                requested_capabilities=(capability_id,),
                payload=clean_payload,
                max_calls=1,
                auth_source=actor.auth_source.to_task_binding(),
                request_record_id=req_reg.request.id,
                business_operation_id=op_res.operation.id,
                business_content=business_content,
                call_role=call_role,
                now=current_time,
            )
    except PlanError as exc:
        raise _translate_plan_error(exc) from exc
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc

    if (
        task.state == "denied"
        and task.attempt == 0
        and call_role in SIDE_EFFECT_CALL_ROLES
    ):
        release_operation_writer(
            session,
            company_id=company_id,
            operation_id=op_res.operation.id,
            task_id=task.task_id,
            outcome_status="failed_no_side_effects",
            now=current_time,
        )

    req_reg.request.status = _request_status_for_task(task)
    req_reg.request.updated_at = current_time
    session.flush()

    refreshed_op = session.get(
        BusinessOperation, op_res.operation.id, populate_existing=True
    )
    return {
        "request_id": req_reg.request.request_id,
        "request_status": req_reg.request.status,
        "operation_id": op_res.operation.operation_id,
        "operation_key": op_res.operation.operation_key,
        "operation_status": (
            refreshed_op.status if refreshed_op is not None else op_res.operation.status
        ),
        "task_id": task.task_id,
        "service_key": svc_row.service_key,
        "capability": capability_id,
        "hub_tool_name": eff_hub_tool_name,
        "state": task.state,
        "state_revision": task.state_revision,
        "decision_url": _decision_url_for_task(session, task),
        "replayed": False,
    }


def get_hub_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.request_id == request_id)
        .execution_options(populate_existing=True)
    )
    if req is None or req.company_id != actor.company_id:
        raise ApiError(404, "request_not_found", "request not found")
    if (
        req.requester_principal_id != actor.governance.principal_id
        and req.requester_employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot access this request")

    links = list(
        session.scalars(
            select(BusinessOperationTask)
            .where(
                BusinessOperationTask.company_id == req.company_id,
                BusinessOperationTask.request_id == req.id,
            )
            .order_by(BusinessOperationTask.id.asc())
            .execution_options(populate_existing=True)
        ).all()
    )
    tasks_out: list[dict[str, Any]] = []
    for link in links:
        task = session.scalar(
            select(Task)
            .where(
                Task.company_id == req.company_id,
                Task.task_id == link.task_id,
            )
            .execution_options(populate_existing=True)
        )
        if task is not None:
            tasks_out.append(_serialize_task(session, task))

    return {
        "request_id": req.request_id,
        "status": req.status,
        "source": req.source,
        "idempotency_key": req.idempotency_key,
        "created_at": _iso(req.created_at),
        "updated_at": _iso(req.updated_at),
        "tasks": tasks_out,
    }


def list_hub_tasks(
    session: Session,
    *,
    actor: HubActor,
    state: str | None = None,
    limit: int = 50,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    bounded_limit = max(1, min(int(limit), 100))
    pid = actor.governance.principal_id
    emp_id = actor.employee_id
    participant_filter = or_(
        Task.requester_principal_id == pid,
        Task.owner_principal_id == pid,
        Task.executor_principal_id == pid,
        Task.approver_principal_id == pid,
        Task.assignee_principal_id == pid,
        Task.requester_employee_id == emp_id,
        Task.owner_employee_id == emp_id,
        Task.executor_employee_id == emp_id,
        Task.approver_employee_id == emp_id,
    )
    stmt = (
        select(Task)
        .where(
            Task.company_id == actor.company_id,
            participant_filter,
            Task.execution_mode == "governed_resource_access",
            Task.sla["decision_auth_source"].astext == "hub",
            Task.result[HUB_AUTH_RESULT_KEY].is_not(None),
            exists(
                select(BusinessOperationTask.id).where(
                    BusinessOperationTask.company_id == Task.company_id,
                    BusinessOperationTask.task_id == Task.task_id,
                )
            ),
        )
        .order_by(Task.id.desc())
        .limit(bounded_limit)
        .execution_options(populate_existing=True)
    )
    if isinstance(state, str) and state.strip():
        stmt = stmt.where(Task.state == state.strip())

    items = [_serialize_task(session, task) for task in session.scalars(stmt).all()]
    return {"tasks": items}


def get_hub_task(
    session: Session,
    *,
    actor: HubActor,
    task_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    task = _load_company_task(session, actor=actor, task_id=task_id)
    return _serialize_task(session, task)


def get_hub_task_result(
    session: Session,
    *,
    actor: HubActor,
    task_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    task = _load_company_task(session, actor=actor, task_id=task_id)
    attempts = list(
        session.scalars(
            select(TaskAttempt)
            .where(TaskAttempt.task_id == task.task_id)
            .order_by(TaskAttempt.attempt_number.asc())
            .execution_options(populate_existing=True)
        ).all()
    )
    events = list(
        session.scalars(
            select(TaskEvent)
            .where(TaskEvent.task_id == task.task_id)
            .order_by(TaskEvent.sequence.asc())
            .execution_options(populate_existing=True)
        ).all()
    )
    base = _serialize_task(session, task)
    base["result"] = _sanitize_value(task.result or {})
    base["attempts"] = [
        {
            "attempt_number": att.attempt_number,
            "state": att.state,
            "result_ref": att.result_ref,
            "evidence_refs": list(att.evidence_refs or ()),
            "stop_confirmed": att.stop_confirmed,
            "error_code": att.error_code,
            "reason": att.reason,
            "started_at": _iso(att.started_at),
            "ended_at": _iso(att.ended_at),
        }
        for att in attempts
    ]
    base["audit_events"] = [
        {
            "event_id": ev.event_id,
            "sequence": ev.sequence,
            "event_type": ev.event_type,
            "from_state": ev.from_state,
            "to_state": ev.to_state,
            "actor_principal_id": ev.actor_principal_id,
            "payload": _sanitize_value(ev.payload or {}),
            "created_at": _iso(ev.created_at),
        }
        for ev in events
    ]
    return base


def cancel_hub_task(
    session: Session,
    *,
    actor: HubActor,
    task_id: str,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Cancel a Hub task, releasing any unexecuted BusinessOperation writer lock."""
    _reverify_hub_actor(session, actor, now=now)
    task_preview = _load_company_task(
        session, actor=actor, task_id=task_id, require_mutate=True
    )
    current_time = _utcnow(now)

    # Enforce global lock DAG: BusinessOperation -> AuthorizationSource -> Task
    link = _find_task_operation_link(
        session, company_id=task_preview.company_id, task_id=task_preview.task_id
    )
    locked_op: BusinessOperation | None = None
    if link is not None:
        try:
            locked_op, _siblings, _parent = lock_business_operation_scope(
                session,
                company_id=task_preview.company_id,
                operation_id=link.operation_id,
                include_parent=False,
            )
        except PlanError as exc:
            raise _translate_plan_error(exc) from exc

    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_preview.task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None or task.company_id != actor.company_id:
        raise ApiError(404, "task_not_found", "task not found")
    if not _actor_can_mutate_task(actor, task):
        raise ApiError(403, "forbidden", "actor cannot access this task")
    if expected_revision is not None and task.state_revision != expected_revision:
        raise ApiError(409, "revision_mismatch", "task state_revision mismatch")

    try:
        if task.state in _PRE_EXEC_CANCEL_STATES:
            task = request_cancel(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                expected_revision=expected_revision,
                now=current_time,
            )
        elif task.state == "queued" and task.attempt == 0:
            active_lease = session.scalar(
                select(TaskLease.id)
                .where(
                    TaskLease.task_id == task.task_id,
                    TaskLease.released_at.is_(None),
                )
                .limit(1)
            )
            existing_attempt = session.scalar(
                select(TaskAttempt.id)
                .where(TaskAttempt.task_id == task.task_id)
                .limit(1)
            )
            task = request_cancel(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                expected_revision=expected_revision,
                now=current_time,
            )
            if (
                active_lease is None
                and existing_attempt is None
                and task.state == "cancel_requested"
                and task.attempt == 0
            ):
                task = confirm_stop(
                    session,
                    task_id=task.task_id,
                    actor=actor.governance,
                    evidence_refs=("evidence:hub_cancel_before_exec",),
                    stop_confirmed=True,
                    side_effects_reconciled=True,
                    now=current_time,
                )
        else:
            task = request_cancel(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                expected_revision=expected_revision,
                now=current_time,
            )
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc

    if (
        locked_op is not None
        and locked_op.active_writer_task_id == task.task_id
        and task.state == "cancelled"
        and task.attempt == 0
    ):
        release_operation_writer(
            session,
            company_id=task.company_id,
            operation_id=locked_op.id,
            task_id=task.task_id,
            outcome_status="failed_no_side_effects",
            now=current_time,
        )

    _sync_linked_requests(session, task)
    return _serialize_task(session, task)


def cancel_hub_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.request_id == request_id)
        .execution_options(populate_existing=True)
    )
    if req is None or req.company_id != actor.company_id:
        raise ApiError(404, "request_not_found", "request not found")
    if (
        req.requester_principal_id != actor.governance.principal_id
        and req.requester_employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot cancel this request")

    link = session.scalar(
        select(BusinessOperationTask)
        .where(
            BusinessOperationTask.company_id == req.company_id,
            BusinessOperationTask.request_id == req.id,
        )
        .order_by(BusinessOperationTask.id.desc())
        .execution_options(populate_existing=True)
    )
    if link is None:
        raise ApiError(404, "task_not_found", "no task linked to this request")
    return cancel_hub_task(session, actor=actor, task_id=link.task_id, now=now)


def execute_hub_task(
    session: Session,
    *,
    actor: HubActor,
    task_id: str,
    expected_revision: int | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Execute a ``queued`` Hub task via existing task path and in-process adapter.

    Strictly refuses:
    * non-Hub or non-``governed_resource_access`` tasks (e.g. B1 ``advisory``),
    * tasks that have not completed required human confirmation and approval
      on ``/decisions/``, or have been cancelled/denied/completed,
    * tasks whose ``BusinessOperation`` writer slot or payload fingerprint no
      longer matches.
    """
    _permissions, caller_scopes = _reverify_hub_actor(session, actor, now=now)
    task_preview = _load_company_task(
        session, actor=actor, task_id=task_id, require_mutate=True
    )

    link = _require_hub_origin_task(session, task_preview)

    caps = list(task_preview.requested_capabilities or ())
    if len(caps) != 1 or "@" not in caps[0]:
        raise ApiError(
            400, "invalid_task_capability", "task must declare one versioned capability"
        )
    cap_id, cap_version = caps[0].rsplit("@", 1)

    effective_registry = (
        registry if registry is not None else default_connector_registry()
    )
    svc_row, cap_row = resolve_callable_hub_capability(
        session,
        actor=actor,
        tool_contract_id=cap_id,
        tool_contract_version=cap_version,
        registry=effective_registry,
        now=now,
    )
    if svc_row.driver_kind != "internal_in_process":
        raise ApiError(
            403,
            "driver_not_supported",
            "only internal_in_process capabilities can execute on this Hub",
        )
    if not svc_row.internal_adapter_id or not svc_row.internal_adapter_version:
        raise ApiError(403, "adapter_not_configured", "adapter metadata missing")
    if not cap_row.internal_operation:
        raise ApiError(
            403, "adapter_operation_missing", "internal operation metadata missing"
        )

    # Global lock DAG:
    # Plan -> Steps -> PlanStepTask -> BusinessOperation -> AuthorizationSource -> Task -> TaskLease
    try:
        plan_lock = lock_plan_execution(
            session, task_id=task_preview.task_id, now=now
        )
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc
    if (
        plan_lock is not None
        and plan_lock.step.operation_id is not None
        and link.operation_id != plan_lock.step.operation_id
    ):
        raise ApiError(
            409,
            "business_operation_conflict",
            "task business operation does not match bound plan step",
        )

    plan_op_lock = None
    if plan_lock is not None:
        try:
            plan_op_lock = lock_plan_business_operation_context(
                session, plan_lock=plan_lock
            )
        except (TaskError, GovernanceError) as exc:
            raise _translate_task_error(exc) from exc
        if plan_op_lock.operation is None or plan_op_lock.link is None:
            raise ApiError(
                409,
                "business_operation_conflict",
                "task is missing a locked business operation binding",
            )
        locked_op = plan_op_lock.operation
        if locked_op.id != link.operation_id:
            raise ApiError(
                409,
                "business_operation_conflict",
                "task business operation does not match bound plan step",
            )
    else:
        try:
            locked_op, _siblings, _parent = lock_business_operation_scope(
                session,
                company_id=task_preview.company_id,
                operation_id=link.operation_id,
                include_parent=False,
            )
        except PlanError as exc:
            raise _translate_plan_error(exc) from exc

    try:
        task = load_task_with_locked_auth_source(
            session,
            task_id=task_preview.task_id,
            now=now,
        )
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc
    if task.company_id != actor.company_id:
        raise ApiError(404, "task_not_found", "task not found")
    if not _actor_can_mutate_task(actor, task):
        raise ApiError(403, "forbidden", "actor cannot access this task")
    link = _require_hub_origin_task(session, task)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise ApiError(409, "revision_mismatch", "task state_revision mismatch")
    if task.state != "queued":
        raise ApiError(
            409,
            "task_not_executable",
            f"task in state {task.state!r} cannot be executed; must be 'queued'",
        )

    actual_payload = dict(task.payload or {})
    if plan_lock is not None:
        try:
            plan_exec = verify_plan_execution(
                session,
                plan_lock=plan_lock,
                task=task,
                actor=actor.governance,
                business_operation=locked_op,
                business_operation_link=link,
                now=now,
            )
        except (TaskError, GovernanceError) as exc:
            raise _translate_task_error(exc) from exc
        adapter_payload = dict(plan_exec.business_content)
        computed_payload_hash = plan_exec.payload_hash
    else:
        adapter_payload = actual_payload
        computed_payload_hash = payload_hash(actual_payload)

    if link.call_role in SIDE_EFFECT_CALL_ROLES:
        if (
            locked_op.status != "in_flight"
            or locked_op.active_writer_task_id != task.task_id
        ):
            raise ApiError(
                409,
                "business_operation_writer_conflict",
                "task does not hold the active in-flight business operation writer slot",
            )
        _cleaned, live_fingerprint = canonical_operation_fingerprint(adapter_payload)
        if live_fingerprint != locked_op.operation_fingerprint:
            raise ApiError(
                409,
                "business_operation_conflict",
                "task payload fingerprint does not match locked business operation",
            )

    adapter_spec = effective_registry.get(
        svc_row.internal_adapter_id, svc_row.internal_adapter_version
    )
    if adapter_spec is None:
        raise ApiError(
            403,
            "internal_adapter_unregistered",
            "internal adapter is not registered",
        )
    registered_provenance = adapter_spec.evidence_provenance
    is_test_double = bool(adapter_spec.is_test_double)
    evidence_provenance = registered_provenance.value
    live_acceptance_eligible_on_success = not is_test_double
    running_evidence_ref = (
        "evidence:test_double:hub:in_process:running"
        if is_test_double
        else "evidence:hub:in_process:running"
    )
    verified_evidence_ref = (
        HUB_TEST_DOUBLE_EVIDENCE_REF if is_test_double else HUB_IN_PROCESS_EVIDENCE_REF
    )
    failed_evidence_ref = (
        "evidence:test_double:hub_adapter_failed"
        if is_test_double
        else "evidence:hub_adapter_failed"
    )

    worker_id = f"hub_inproc_{actor.employee_id}"
    execution_ref = f"exec_hub_{uuid4().hex[:16]}"
    call_id = f"call_hub_{uuid4().hex[:16]}"
    capability_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    is_writer = link.call_role in SIDE_EFFECT_CALL_ROLES
    current_revision = task.state_revision

    try:
        claim = task_worker.claim_specific_task(
            session,
            task_id=task.task_id,
            worker_id=worker_id,
            execution_mode="governed_resource_access",
            now=now,
        )
        lease_worker_id = claim.lease.worker_id
        lease_fencing_token = claim.lease.fencing_token
        if plan_lock is not None:
            task = _start_attempt_impl(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                worker_id=lease_worker_id,
                fencing_token=lease_fencing_token,
                execution_ref=execution_ref,
                expected_revision=current_revision,
                now=now,
                _plan_lock=plan_lock,
                _plan_op_lock=plan_op_lock,
            )
            current_revision = task.state_revision
            with scoped_connector_registry(registry):
                _recheck_execution_impl(
                    session,
                    task_id=task.task_id,
                    actor=actor.governance,
                    capability=capability_id,
                    call_id=call_id,
                    payload_hash_value=computed_payload_hash,
                    resource_scope=task.resource_scope,
                    tool_contract_id=cap_row.tool_contract_id,
                    tool_contract_version=cap_row.tool_contract_version,
                    tool_contract_hash=cap_row.tool_contract_hash,
                    channel="web" if task.confirmation_ref else None,
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    expected_revision=current_revision,
                    now=now,
                    _plan_lock=plan_lock,
                    _plan_op_lock=plan_op_lock,
                )
        else:
            task = start_attempt(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                worker_id=lease_worker_id,
                fencing_token=lease_fencing_token,
                execution_ref=execution_ref,
                expected_revision=current_revision,
                now=now,
            )
            current_revision = task.state_revision
            with scoped_connector_registry(registry):
                recheck_execution(
                    session,
                    task_id=task.task_id,
                    actor=actor.governance,
                    capability=capability_id,
                    call_id=call_id,
                    payload_hash_value=computed_payload_hash,
                    resource_scope=task.resource_scope,
                    tool_contract_id=cap_row.tool_contract_id,
                    tool_contract_version=cap_row.tool_contract_version,
                    tool_contract_hash=cap_row.tool_contract_hash,
                    channel="web" if task.confirmation_ref else None,
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    expected_revision=current_revision,
                    now=now,
                )
        task = mark_running(
            session,
            task_id=task.task_id,
            actor=actor.governance,
            worker_id=lease_worker_id,
            fencing_token=lease_fencing_token,
            evidence_ref=running_evidence_ref,
            expected_revision=current_revision,
            now=now,
        )
        current_revision = task.state_revision
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc

    # Stamp non-spoofable provenance metadata while task is running so every
    # downstream outcome (succeeded / failed / unknown) preserves it.
    task.result = {
        **dict(task.result or {}),
        "evidence_provenance": evidence_provenance,
        "is_test_double": is_test_double,
        "live_acceptance_eligible": False,
    }
    session.flush()

    req_id, _op_id, _op_key, _op_status = _task_link_info(session, task)
    adapter_ctx = InProcessAdapterContext(
        company_id=task.company_id,
        employee_id=actor.employee_id,
        principal_id=actor.governance.principal_id,
        task_id=task.task_id,
        operation=cap_row.internal_operation,
        payload=adapter_payload,
        call_id=call_id,
        request_id=req_id,
        operation_key=locked_op.operation_key,
        caller_scopes=caller_scopes,
    )

    def _normalize_ref(raw_ref: str) -> str:
        return normalize_evidence_ref(raw_ref, provenance=registered_provenance)

    def _non_ok_reason(raw: str | None, fallback: str) -> str:
        code = (raw or "").strip() if isinstance(raw, str) else ""
        return fallback if (not code or code == "ok") else code

    def _record_failed_or_unknown(
        *,
        err_code: str,
        err_msg: str,
        err_outcome: ConnectorOutcomeCategory,
        err_disposition: SideEffectDisposition,
        err_evidence_refs: tuple[str, ...],
    ) -> dict[str, Any]:
        # Never mark side_effects_reconciled=True or release the writer lock as
        # failed_no_side_effects unless we have an explicit FAILED + NONE proof.
        must_hold_writer = (
            err_outcome is not ConnectorOutcomeCategory.FAILED
            or err_disposition is not SideEffectDisposition.NONE
        )
        task.result = {
            **dict(task.result or {}),
            "outcome_category": err_outcome.value,
            "side_effect_disposition": err_disposition.value,
            "evidence_provenance": evidence_provenance,
            "is_test_double": is_test_double,
            "live_acceptance_eligible": False,
        }
        session.flush()
        try:
            if must_hold_writer:
                updated_task = record_attempt_result(
                    session,
                    task_id=task.task_id,
                    actor=actor.governance,
                    outcome="lost",
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    evidence_refs=err_evidence_refs,
                    stop_confirmed=False,
                    side_effects_reconciled=False,
                    call_id=call_id,
                    error_code=err_code,
                    reason=err_msg,
                    expected_revision=current_revision,
                    now=now,
                )
                task_worker.release_lease(
                    session,
                    task_id=updated_task.task_id,
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    expected_revision=updated_task.state_revision,
                    now=now,
                )
                if is_writer:
                    release_operation_writer(
                        session,
                        company_id=updated_task.company_id,
                        operation_id=locked_op.id,
                        task_id=updated_task.task_id,
                        outcome_status="unknown",
                        now=_utcnow(now),
                    )
            else:
                updated_task = record_attempt_result(
                    session,
                    task_id=task.task_id,
                    actor=actor.governance,
                    outcome="failed",
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    evidence_refs=err_evidence_refs,
                    stop_confirmed=True,
                    side_effects_reconciled=True,
                    side_effect_conclusion=SIDE_EFFECT_NONE,
                    call_id=call_id,
                    error_code=err_code,
                    reason=err_msg,
                    expected_revision=current_revision,
                    now=now,
                )
                task_worker.release_lease(
                    session,
                    task_id=updated_task.task_id,
                    worker_id=lease_worker_id,
                    fencing_token=lease_fencing_token,
                    expected_revision=updated_task.state_revision,
                    now=now,
                )
                if is_writer:
                    release_operation_writer(
                        session,
                        company_id=updated_task.company_id,
                        operation_id=locked_op.id,
                        task_id=updated_task.task_id,
                        outcome_status="failed_no_side_effects",
                        now=_utcnow(now),
                    )
        except (TaskError, GovernanceError) as exc:
            raise _translate_task_error(exc) from exc
        _sync_linked_requests(session, updated_task)
        return get_hub_task_result(
            session, actor=actor, task_id=updated_task.task_id, now=now
        )

    normalized_exec_evidence: list[str] = []
    try:
        with scoped_connector_registry(effective_registry), session.begin_nested():
            executed_spec, exec_result = effective_registry.invoke_with_spec(
                session,
                adapter_id=svc_row.internal_adapter_id,
                version=svc_row.internal_adapter_version,
                context=adapter_ctx,
                expected_provenance=registered_provenance,
            )
            if (
                exec_result.evidence_provenance is not None
                and exec_result.evidence_provenance
                is not executed_spec.evidence_provenance
            ):
                raise InProcessAdapterExecutionError(
                    "evidence_provenance_spoofing_blocked",
                    "adapter attempted to override registered evidence provenance",
                    outcome_category=ConnectorOutcomeCategory.FAILED,
                    side_effect_disposition=SideEffectDisposition.NONE,
                )
            if exec_result.outcome_category is ConnectorOutcomeCategory.FAILED:
                raise InProcessAdapterExecutionError(
                    _non_ok_reason(exec_result.reason_code, "adapter_returned_failed"),
                    "adapter returned a failed execution outcome",
                    outcome_category=ConnectorOutcomeCategory.FAILED,
                    side_effect_disposition=exec_result.side_effect_disposition,
                    evidence_refs=tuple(exec_result.evidence_refs),
                )
            if exec_result.outcome_category is ConnectorOutcomeCategory.ACCEPTED:
                accepted_disposition = (
                    exec_result.side_effect_disposition
                    if exec_result.side_effect_disposition
                    is not SideEffectDisposition.NONE
                    else SideEffectDisposition.UNKNOWN
                )
                raise InProcessAdapterExecutionError(
                    _non_ok_reason(
                        exec_result.reason_code, "adapter_accepted_unverified"
                    ),
                    "adapter returned ACCEPTED without synchronous completion verification",
                    outcome_category=ConnectorOutcomeCategory.ACCEPTED,
                    side_effect_disposition=accepted_disposition,
                    evidence_refs=tuple(exec_result.evidence_refs),
                )
            if exec_result.outcome_category not in LIVE_ACCEPTANCE_OUTCOMES:
                raise InProcessAdapterExecutionError(
                    _non_ok_reason(
                        exec_result.reason_code, "adapter_outcome_unknown"
                    ),
                    "adapter reported an unknown execution outcome",
                    outcome_category=ConnectorOutcomeCategory.UNKNOWN,
                    side_effect_disposition=exec_result.side_effect_disposition,
                    evidence_refs=tuple(exec_result.evidence_refs),
                )
            try:
                normalized_exec_evidence = [
                    _normalize_ref(r) for r in exec_result.evidence_refs
                ]
            except ValueError as exc:
                raise InProcessAdapterExecutionError(
                    "evidence_provenance_spoofing_blocked",
                    f"adapter returned invalid evidence_ref: {exc}",
                    outcome_category=ConnectorOutcomeCategory.FAILED,
                    side_effect_disposition=SideEffectDisposition.NONE,
                ) from exc
    except (InProcessAdapterExecutionError, AdapterLookupError) as exc:
        err_code = (
            _non_ok_reason(exc.code, "adapter_execution_error")
            if isinstance(exc, InProcessAdapterExecutionError)
            else "adapter_unavailable"
        )
        err_msg = (
            exc.message
            if isinstance(exc, InProcessAdapterExecutionError)
            else "internal adapter unavailable"
        )
        err_outcome = (
            exc.outcome_category
            if isinstance(exc, InProcessAdapterExecutionError)
            and isinstance(exc.outcome_category, ConnectorOutcomeCategory)
            else (
                ConnectorOutcomeCategory.FAILED
                if isinstance(exc, AdapterLookupError)
                else ConnectorOutcomeCategory.UNKNOWN
            )
        )
        err_disposition = (
            exc.side_effect_disposition
            if isinstance(exc, InProcessAdapterExecutionError)
            and isinstance(exc.side_effect_disposition, SideEffectDisposition)
            else (
                SideEffectDisposition.NONE
                if isinstance(exc, AdapterLookupError)
                else SideEffectDisposition.UNKNOWN
            )
        )
        raw_err_refs = (
            tuple(exc.evidence_refs)
            if isinstance(exc, InProcessAdapterExecutionError) and exc.evidence_refs
            else (failed_evidence_ref,)
        )
        try:
            err_evidence_refs = tuple(
                dict.fromkeys(_normalize_ref(r) for r in raw_err_refs)
            )[:100]
        except ValueError:
            err_evidence_refs = (failed_evidence_ref,)
        if not err_evidence_refs:
            err_evidence_refs = (failed_evidence_ref,)
        return _record_failed_or_unknown(
            err_code=err_code,
            err_msg=err_msg,
            err_outcome=err_outcome,
            err_disposition=err_disposition,
            err_evidence_refs=err_evidence_refs,
        )
    except SQLAlchemyError:
        raise
    except Exception:  # noqa: BLE001 - fail closed into unknown holding writer lock
        return _record_failed_or_unknown(
            err_code="adapter_unexpected_error",
            err_msg="adapter encountered an unexpected error",
            err_outcome=ConnectorOutcomeCategory.UNKNOWN,
            err_disposition=SideEffectDisposition.UNKNOWN,
            err_evidence_refs=(failed_evidence_ref,),
        )

    all_evidence = tuple(
        dict.fromkeys(normalized_exec_evidence[:99] + [verified_evidence_ref])
    )
    try:
        task = record_attempt_result(
            session,
            task_id=task.task_id,
            actor=actor.governance,
            outcome="completed",
            worker_id=lease_worker_id,
            fencing_token=lease_fencing_token,
            result_ref=exec_result.result_ref,
            evidence_refs=all_evidence,
            stop_confirmed=True,
            side_effects_reconciled=True,
            expected_revision=current_revision,
            now=now,
        )
        current_revision = task.state_revision
        # L-4: Persist sanitized adapter output while task is still in
        # ``verifying`` (before terminal ``succeeded`` transition).
        merged_result = dict(task.result or {})
        merged_result["adapter_output"] = _sanitize_value(dict(exec_result.output))
        merged_result["business_state"] = exec_result.business_state
        merged_result["outcome_category"] = exec_result.outcome_category.value
        merged_result["side_effect_disposition"] = (
            exec_result.side_effect_disposition.value
        )
        merged_result["evidence_provenance"] = evidence_provenance
        merged_result["is_test_double"] = is_test_double
        merged_result["live_acceptance_eligible"] = live_acceptance_eligible_on_success
        if exec_result.business_resource_ref is not None:
            merged_result["business_resource_ref"] = exec_result.business_resource_ref
        task.result = merged_result
        session.flush()

        tx_ctx = session.begin_nested() if plan_lock is not None else nullcontext()
        with tx_ctx:
            task = complete_task(
                session,
                task_id=task.task_id,
                actor=actor.governance,
                result_ref=exec_result.result_ref,
                evidence_refs=all_evidence,
                worker_id=lease_worker_id,
                fencing_token=lease_fencing_token,
                expected_revision=current_revision,
                evidence=(
                    EvidenceRecord(
                        criterion_id=HUB_IN_PROCESS_CRITERION_ID,
                        verifier_id=HUB_IN_PROCESS_VERIFIER_ID,
                        verifier_version=HUB_IN_PROCESS_VERIFIER_VERSION,
                        evidence_ref=verified_evidence_ref,
                        observed="passed",
                        source="verifier",
                    ),
                ),
                now=now,
            )
            if plan_lock is not None and task.state == "succeeded":
                from app.plans.outputs import issue_step_output

                issue_step_output(
                    session,
                    plan=plan_lock.plan,
                    step=plan_lock.step,
                    task=task,
                    call_id=call_id,
                    now=now,
                )
            current_revision = task.state_revision
            task_worker.release_lease(
                session,
                task_id=task.task_id,
                worker_id=lease_worker_id,
                fencing_token=lease_fencing_token,
                expected_revision=current_revision,
                now=now,
            )
    except (TaskError, GovernanceError) as exc:
        raise _translate_task_error(exc) from exc

    if is_writer:
        release_operation_writer(
            session,
            company_id=task.company_id,
            operation_id=locked_op.id,
            task_id=task.task_id,
            outcome_status="succeeded",
            now=_utcnow(now),
        )
    _sync_linked_requests(session, task)
    return get_hub_task_result(
        session, actor=actor, task_id=task.task_id, now=now
    )


# ---------------------------------------------------------------------------
# P4-4 unified request entrypoints (Issue #204)
#
# Both Hub transports (REST "/api/v1" and MCP) access the shared P4-4
# request core exclusively through these wrappers.  They delegate to
# :mod:`app.api.hub_requests` (imported lazily so the core's own single-step
# delegation back into this module never forms an import cycle) and keep the
# transport-facing contract stable:
# * `provide_input` takes the request body
#   `{question_id, plan_revision, answers}`; the plan revision doubles as the
#   optimistic `expected_revision` guard, and channel/identity are always
#   resolved server-side (never accepted from the client).
# * `submit_request` forwards the preserved legacy single-step body fields or
#   the structured `plan` proposal; free-form text is rejected by the core.
# ---------------------------------------------------------------------------



def submit_request(
    session: Session,
    *,
    actor: HubActor,
    body: Mapping[str, Any],
    source: str,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
    analyzer: Any | None = None,
) -> dict[str, Any]:
    """Unified P4-4 submit (single-step, plan proposal, or optional NL text).

    With ``analyzer`` injected, a body carrying ``text``/``fields`` routes
    through the P5-1 analyzer path (model proposes only the action id; the
    request is always executed by the deterministic structured channel).
    Without it, the body format and behavior are unchanged from P4-4.
    """
    analyzer_body_keys = {"text", "fields"}
    has_analyzer_input = isinstance(body, Mapping) and analyzer_body_keys.intersection(
        body.keys()
    )
    if (
        analyzer is None
        and isinstance(body, Mapping)
        and "text" in body
    ):
        # Analyzer not configured: keep the P4-4 hard boundary but give an
        # explicit structured-submission instruction instead of a bare error.
        raise ApiError(
            422,
            "free_text_rejected",
            "natural-language input is disabled on this deployment; submit a "
            "structured request with hub_tool_name and payload instead",
        )
    if analyzer is not None and has_analyzer_input:
        from app.api.hub_analyzer import submit_with_analyzer

        return submit_with_analyzer(
            session,
            actor=actor,
            body=body,
            source=source,
            registry=registry,
            analyzer=analyzer,
            now=now,
        )
    from app.api.hub_requests import submit_request as _core_submit_request

    return _core_submit_request(
        session,
        actor=actor,
        body=dict(body),
        source=source,
        registry=registry,
        now=now,
    )
def get_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
    include_authorized_delivery: bool = False,
) -> dict[str, Any]:
    """Unified plan-aware Hub request view (single-step shape preserved)."""
    from app.api.hub_requests import get_request as _core_get_request

    return _core_get_request(
        session,
        actor=actor,
        request_id=request_id,
        now=now,
        include_authorized_delivery=include_authorized_delivery,
    )


def provide_input(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    body: Mapping[str, Any],
    now: datetime | None = None,
    registry: ConnectorRegistry | None = None,
) -> dict[str, Any]:
    """Unified clarification answer (plan-level routing or task-level T11)."""
    from app.api.hub_requests import provide_input as _core_provide_input

    return _core_provide_input(
        session,
        actor=actor,
        request_id=request_id,
        answers=body.get("answers", {}),
        question_id=body.get("question_id"),
        expected_revision=body.get("plan_revision"),
        expected_task_revision=None,
        expected_task_payload_hash=None,
        coerce_strings=False,
        now=now,
        registry=registry,
    )


def cancel_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Unified request cancel (plan revoke or legacy single-step cancel)."""
    from app.api.hub_requests import cancel_request as _core_cancel_request

    return _core_cancel_request(
        session, actor=actor, request_id=request_id, now=now
    )
