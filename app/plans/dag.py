"""Pure static DAG validation, canonicalization and plan digest (P4-1 / #198).

Implements the §3.1 / §3.2 contract without touching the database or network:

* strictly typed schemas (``bool`` rejected as ``int``, ``float``/``bool``
  rejected for cost units, unknown keys rejected everywhere);
* explicit expansion of independently authorized calls (``preview``,
  ``primary_write``, ``verify_readback``, ``compensation``) enforced against the
  hard ceiling of ``MAX_EXPANDED_STEPS = 10``;
* cycle, self-dependency, duplicate-step, unknown-dependency and total-budget
  rejection;
* strict top-level-only cross-step output references (exact
  ``{"source_step": "<direct_dep>", "output_field": "<field>"}`` shape,
  sender/receiver whitelists required, nested/template/control/unauthorized
  references rejected);
* credential and temporary-URL rejection;
* deterministic topological ordering (Kahn + min-heap on ``step_id``) and
  RFC 8785 JCS SHA-256 ``plan_hash`` reusing
  :func:`app.governance.policies.payload_hash`.
"""

from __future__ import annotations

import heapq
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation, localcontext
from typing import Any

from app.governance.errors import PolicyError
from app.governance.policies import (
    MAX_SAFE_INTEGER,
    payload_hash,
    validate_resource_scope,
)

__all__ = [
    "DAG_REASON_CODES",
    "DAG_SCHEMA_VERSION",
    "EXPANDED_CALL_ROLES",
    "MAX_CALL_BUDGET",
    "MAX_COST_UNITS",
    "MAX_EXPANDED_STEPS",
    "MAX_RUNTIME_SECONDS",
    "CanonicalPlanDag",
    "DagValidationError",
    "PlanBudgetSpec",
    "PlanDagSpec",
    "PlanStepSpec",
    "compute_plan_hash",
    "expand_action_calls",
    "extract_step_input_refs",
    "is_step_output_ref",
    "normalize_plan_dag",
    "validate_and_normalize_plan_dag",
]

DAG_SCHEMA_VERSION = "plan-dag-v1"
MAX_EXPANDED_STEPS = 10
MAX_CALL_BUDGET = 1000
MAX_RUNTIME_SECONDS = 86400
MAX_COST_UNITS = Decimal("100000000")
_MAX_COST_SCALE = 6

EXPANDED_CALL_ROLES: frozenset[str] = frozenset(
    {"preview", "primary_write", "verify_readback", "compensation"}
)
_CALL_ROLE_EXPANSION_ORDER: tuple[str, ...] = (
    "preview",
    "primary_write",
    "verify_readback",
    "compensation",
)

DAG_REASON_CODES: frozenset[str] = frozenset(
    {
        "invalid_plan_dag",
        "plan_step_limit_exceeded",
        "plan_duplicate_step",
        "plan_unknown_dependency",
        "plan_self_dependency",
        "plan_cycle_detected",
        "plan_budget_exceeded",
        "plan_cross_step_ref_rejected",
        "plan_forbidden_field",
    }
)

_EXACT_STEP_REF_KEYS: frozenset[str] = frozenset({"source_step", "output_field"})
_CROSS_STEP_REF_KEYS: frozenset[str] = frozenset(
    {
        "source_step",
        "output_field",
        "$ref",
        "step_output",
        "from_step",
        "output_ref",
    }
)
_CONTROL_TARGET_KEYS: frozenset[str] = frozenset(
    {
        "company_id",
        "plan_id",
        "revision",
        "input_revision",
        "plan_hash",
        "step_id",
        "step_order",
        "action_id",
        "call_role",
        "call_id",
        "service_id",
        "service_key",
        "capability",
        "capability_id",
        "tool_contract_id",
        "tool_contract_version",
        "tool_contract_hash",
        "hub_tool_name",
        "internal_adapter_id",
        "internal_adapter_version",
        "internal_operation",
        "endpoint",
        "url",
        "base_url",
        "method",
        "headers",
        "resource_scope",
        "operation_id",
        "operation_key",
        "operation_fingerprint",
        "requester_principal_id",
        "requester_employee_id",
        "owner_principal_id",
        "owner_employee_id",
        "executor_principal_id",
        "executor_employee_id",
        "assignee_principal_id",
        "approver_principal_id",
        "approver_employee_id",
        "principal_id",
        "employee_id",
        "auth_source",
        "plan_context",
        "business_content",
        "step_outputs",
        "completion_condition",
        "policy_set_id",
        "policy_version",
        "execution_mode",
        "dispatch_mode",
        "payload_hash",
        "request_id",
        "task_id",
        "grant_id",
        "confirmation_id",
        "confirm",
        "approve",
        "approval",
        "confirmation",
    }
)
_FORBIDDEN_KEY_FRAGMENTS: tuple[str, ...] = (
    "plaintext",
    "token_hash",
    "secret",
    "password",
    "bearer",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "handoff_url",
    "approval_url",
    "confirmation_url",
    "presigned_url",
    "signed_url",
    "upload_url",
    "download_url",
    "checkout_url",
)

_PLAN_ID_RE = re.compile(r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_ACTION_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")
_SERVICE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_REQUESTER_RE = re.compile(r"^(prin|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_OWNER_RE = re.compile(r"^(prin|role)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_FIELD_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,127}$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
_DECIMAL_STR_RE = re.compile(r"^[0-9]+(\.[0-9]{1,6})?$")
_CROSS_STEP_TEMPLATE_RE = re.compile(
    r"(\{\{|\$\{)\s*(steps?|outputs?|step_outputs?)\s*[.\[]", re.IGNORECASE
)
_KEY_SEP_RE = re.compile(r"[-_.\s]+")
_CROSS_STEP_REF_KEYS_NORM: frozenset[str] = frozenset(
    _KEY_SEP_RE.sub("", key.lower()) for key in _CROSS_STEP_REF_KEYS
)
_CONTROL_TARGET_KEYS_NORM: frozenset[str] = frozenset(
    _KEY_SEP_RE.sub("", key.lower()) for key in _CONTROL_TARGET_KEYS
)
_FORBIDDEN_KEY_FRAGMENTS_NORM: tuple[str, ...] = tuple(
    _KEY_SEP_RE.sub("", fragment.lower()) for fragment in _FORBIDDEN_KEY_FRAGMENTS
)
_MAX_JSON_DEPTH = 32

_PLAN_KEYS: frozenset[str] = frozenset(
    {
        "company_id",
        "plan_id",
        "revision",
        "input_revision",
        "requester_principal_id",
        "owner_principal_id",
        "deadline_at",
        "budget",
        "steps",
    }
)
_BUDGET_KEYS: frozenset[str] = frozenset(
    {"max_steps", "max_calls", "max_cost_units", "max_runtime_seconds"}
)
_STEP_KEYS: frozenset[str] = frozenset(
    {
        "step_id",
        "action_id",
        "call_role",
        "service_key",
        "tool_contract_id",
        "tool_contract_version",
        "tool_contract_hash",
        "depends_on",
        "resource_scope",
        "argument_template",
        "allowed_input_fields",
        "allowed_output_fields",
        "completion_condition",
        "operation_key",
        "operation_fingerprint",
        "estimated_calls",
        "estimated_cost_units",
        "timeout_seconds",
    }
)
_ACTION_KEYS: frozenset[str] = frozenset({"action_id", "depends_on", "calls"})


class DagValidationError(ValueError):
    """Deterministic static-DAG rejection."""

    def __init__(
        self,
        reason_code: str,
        message: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        if reason_code not in DAG_REASON_CODES:
            raise ValueError(f"unknown DAG reason code: {reason_code!r}")
        self.reason_code = reason_code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(message or f"plan DAG rejected: {reason_code}")

    def to_dict(self) -> dict[str, Any]:
        return {"reason_code": self.reason_code, **self.context}


def _require_mapping(value: Any, *, field: str, allowed_keys: frozenset[str] | None = None) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be a mapping",
            context={"field": field},
        )
    if any(not isinstance(key, str) for key in value):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} keys must be strings",
            context={"field": field},
        )
    if allowed_keys is not None:
        unknown = sorted(set(value) - allowed_keys)
        if unknown:
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} contains unknown keys: {unknown}",
                context={"field": field, "unknown_keys": unknown},
            )
    return value


def _require_int(value: Any, *, field: str, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be an integer",
            context={"field": field},
        )
    if value < minimum or (maximum is not None and value > maximum):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} is out of bounds",
            context={"field": field},
        )
    return value


def _require_str(
    value: Any,
    *,
    field: str,
    pattern: re.Pattern[str] | None = None,
    min_len: int = 1,
    max_len: int = 255,
) -> str:
    if not isinstance(value, str):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be a string",
            context={"field": field},
        )
    if value != value.strip() or len(value) < min_len or len(value) > max_len:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} format or length is invalid",
            context={"field": field},
        )
    if pattern is not None and not pattern.fullmatch(value):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} format is invalid",
            context={"field": field},
        )
    return value


def _require_cost(value: Any, *, field: str) -> Decimal:
    if isinstance(value, bool) or isinstance(value, float):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be an int, Decimal, or decimal string",
            context={"field": field},
        )
    if isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} must be finite",
                context={"field": field},
            )
        dec = value
    elif isinstance(value, str):
        if not _DECIMAL_STR_RE.fullmatch(value):
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} must be a non-negative decimal string with up to 6 fractional digits",
                context={"field": field},
            )
        try:
            dec = Decimal(value)
        except InvalidOperation:
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} is not a valid decimal",
                context={"field": field},
            ) from None
    else:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be an int, Decimal, or decimal string",
            context={"field": field},
        )

    if dec < 0 or dec > MAX_COST_UNITS:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be between 0 and {MAX_COST_UNITS}",
            context={"field": field},
        )
    exponent = dec.as_tuple().exponent
    if isinstance(exponent, int) and -exponent > _MAX_COST_SCALE:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} supports at most {_MAX_COST_SCALE} decimal places",
            context={"field": field},
        )
    return _normalize_decimal(dec)


def _normalize_decimal(value: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 28
        normalized = value.normalize()
    if normalized == 0:
        return Decimal("0")
    return normalized


def _format_decimal(value: Decimal) -> str:
    normalized = _normalize_decimal(value)
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _require_rfc3339_utc(value: Any, *, field: str) -> str:
    raw = _require_str(value, field=field, pattern=_RFC3339_UTC_RE, max_len=32)
    try:
        datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} is not a valid UTC timestamp",
            context={"field": field},
        ) from None
    return raw


def _require_field_list(value: Any, *, field: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} must be a list of field names",
            context={"field": field},
        )
    seen: set[str] = set()
    items: list[str] = []
    for elem in value:
        name = _require_str(elem, field=field, pattern=_FIELD_NAME_RE, max_len=128)
        if name in seen:
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} contains duplicate entry: {name}",
                context={"field": field, "entry": name},
            )
        seen.add(name)
        items.append(name)
    return tuple(sorted(items))


def is_step_output_ref(value: Any) -> bool:
    """Return True only for an exact top-level step output reference object."""
    return (
        isinstance(value, Mapping)
        and all(isinstance(k, str) for k in value)
        and set(value.keys()) == _EXACT_STEP_REF_KEYS
        and isinstance(value["source_step"], str)
        and isinstance(value["output_field"], str)
    )


def extract_step_input_refs(
    argument_template: Mapping[str, Any],
) -> tuple[tuple[str, str, str], ...]:
    """Return sorted ``(target_field, source_step, output_field)`` tuples."""
    if not isinstance(argument_template, Mapping):
        return ()
    refs: list[tuple[str, str, str]] = []
    for target_field in sorted(argument_template):
        value = argument_template[target_field]
        if is_step_output_ref(value):
            refs.append(
                (target_field, value["source_step"], value["output_field"])
            )
    return tuple(refs)


def _validate_step_output_ref(
    *,
    target_field: str,
    raw_ref: Mapping[str, Any],
    step_id: str,
) -> dict[str, str]:
    ctx = {"field": "step.argument_template", "step_id": step_id, "target_field": target_field}
    if any(not isinstance(k, str) for k in raw_ref) or set(raw_ref.keys()) != _EXACT_STEP_REF_KEYS:
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference must be exact {'source_step', 'output_field'} object at top level",
            context={**ctx, "reason": "invalid_ref_shape"},
        )
    if not _FIELD_NAME_RE.fullmatch(target_field):
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference target field name is invalid",
            context={**ctx, "reason": "invalid_target_field"},
        )
    if _KEY_SEP_RE.sub("", target_field.lower()) in _CONTROL_TARGET_KEYS_NORM:
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference cannot target control, endpoint, or identity fields",
            context={**ctx, "reason": "control_target_field"},
        )
    source_step = raw_ref["source_step"]
    output_field = raw_ref["output_field"]
    if (
        not isinstance(source_step, str)
        or source_step != source_step.strip()
        or not _STEP_ID_RE.fullmatch(source_step)
    ):
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference source_step format is invalid",
            context={**ctx, "reason": "invalid_source_step"},
        )
    if source_step == step_id:
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "step cannot reference its own output",
            context={**ctx, "source_step": source_step, "reason": "self_reference"},
        )
    if (
        not isinstance(output_field, str)
        or output_field != output_field.strip()
        or not _FIELD_NAME_RE.fullmatch(output_field)
    ):
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference output_field format is invalid",
            context={**ctx, "reason": "invalid_output_field"},
        )
    normalized_output = _KEY_SEP_RE.sub("", output_field.lower())
    if any(fragment in normalized_output for fragment in _FORBIDDEN_KEY_FRAGMENTS_NORM):
        raise DagValidationError(
            "plan_forbidden_field",
            "credential material or temporary authorization URL is forbidden in plan DAG",
            context={**ctx, "reason": "forbidden_output_field"},
        )
    return {"source_step": source_step, "output_field": output_field}


def _sanitize_argument_template(
    value: Mapping[str, Any], *, step_id: str
) -> dict[str, Any]:
    if any(not isinstance(k, str) for k in value):
        raise DagValidationError(
            "invalid_plan_dag",
            "step.argument_template object keys must be strings",
            context={"field": "step.argument_template", "step_id": step_id},
        )
    ref_hits = sorted(
        k for k in value if _KEY_SEP_RE.sub("", k.lower()) in _CROSS_STEP_REF_KEYS_NORM
    )
    if ref_hits:
        raise DagValidationError(
            "plan_cross_step_ref_rejected",
            "cross-step reference keys are not allowed at argument_template root",
            context={
                "field": "step.argument_template",
                "step_id": step_id,
                "ref_keys": ref_hits,
            },
        )
    out: dict[str, Any] = {}
    for key, item in value.items():
        normalized_key = _KEY_SEP_RE.sub("", key.lower())
        if any(
            fragment in normalized_key for fragment in _FORBIDDEN_KEY_FRAGMENTS_NORM
        ):
            raise DagValidationError(
                "plan_forbidden_field",
                "credential material or temporary authorization URL is forbidden in plan DAG",
                context={
                    "field": "step.argument_template",
                    "step_id": step_id,
                    "reason": "forbidden_field",
                },
            )
        if isinstance(item, Mapping) and any(
            isinstance(k, str)
            and _KEY_SEP_RE.sub("", k.lower()) in _CROSS_STEP_REF_KEYS_NORM
            for k in item
        ):
            out[key] = _validate_step_output_ref(
                target_field=key,
                raw_ref=item,
                step_id=step_id,
            )
        else:
            out[key] = _sanitize_json_value(
                item,
                field="step.argument_template",
                step_id=step_id,
                _depth=1,
            )
    return out


def _validate_step_input_refs(
    ordered_steps: Sequence[PlanStepSpec],
    steps_by_id: Mapping[str, PlanStepSpec],
) -> None:
    """Enforce direct-dependency and dual-sided whitelist rules for output refs."""
    for step in ordered_steps:
        refs = extract_step_input_refs(step.argument_template)
        if not refs:
            continue
        direct_deps = set(step.depends_on)
        allowed_in = set(step.allowed_input_fields)
        for target_field, source_step_id, output_field in refs:
            if source_step_id not in direct_deps:
                raise DagValidationError(
                    "plan_cross_step_ref_rejected",
                    f"step '{step.step_id}' field '{target_field}' references non-direct dependency '{source_step_id}'",
                    context={
                        "step_id": step.step_id,
                        "target_field": target_field,
                        "source_step": source_step_id,
                        "output_field": output_field,
                        "reason": "not_direct_dependency",
                    },
                )
            if target_field not in allowed_in:
                raise DagValidationError(
                    "plan_cross_step_ref_rejected",
                    f"step '{step.step_id}' field '{target_field}' is not in allowed_input_fields",
                    context={
                        "step_id": step.step_id,
                        "target_field": target_field,
                        "source_step": source_step_id,
                        "output_field": output_field,
                        "reason": "input_field_not_allowed",
                    },
                )
            source_step = steps_by_id[source_step_id]
            if output_field not in set(source_step.allowed_output_fields):
                raise DagValidationError(
                    "plan_cross_step_ref_rejected",
                    f"step '{source_step_id}' output field '{output_field}' is not in allowed_output_fields",
                    context={
                        "step_id": step.step_id,
                        "target_field": target_field,
                        "source_step": source_step_id,
                        "output_field": output_field,
                        "reason": "output_field_not_allowed",
                    },
                )


def _sanitize_json_value(
    value: Any, *, field: str, step_id: str | None = None, _depth: int = 0
) -> Any:
    """Strictly validate JSON values, reject credentials and cross-step refs."""
    if _depth > _MAX_JSON_DEPTH:
        raise DagValidationError(
            "invalid_plan_dag",
            f"{field} exceeds maximum nesting depth ({_MAX_JSON_DEPTH})",
            context={"field": field, **({"step_id": step_id} if step_id else {})},
        )
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if _CROSS_STEP_TEMPLATE_RE.search(value):
            raise DagValidationError(
                "plan_cross_step_ref_rejected",
                "cross-step data references are not supported until P4-2",
                context={
                    "field": field,
                    **({"step_id": step_id} if step_id else {}),
                    "reason": "template_expression",
                },
            )
        return value
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} integer exceeds safe JSON range",
                context={"field": field, **({"step_id": step_id} if step_id else {})},
            )
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} must not contain NaN or Infinity",
                context={"field": field, **({"step_id": step_id} if step_id else {})},
            )
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(k, str) for k in value):
            raise DagValidationError(
                "invalid_plan_dag",
                f"{field} object keys must be strings",
                context={"field": field, **({"step_id": step_id} if step_id else {})},
            )
        ctx = {"field": field, **({"step_id": step_id} if step_id else {})}
        ref_hits = sorted(
            k for k in value if _KEY_SEP_RE.sub("", k.lower()) in _CROSS_STEP_REF_KEYS_NORM
        )
        if ref_hits:
            raise DagValidationError(
                "plan_cross_step_ref_rejected",
                "cross-step data references are not supported until P4-2",
                context={**ctx, "ref_keys": ref_hits},
            )
        out: dict[str, Any] = {}
        for key, item in value.items():
            normalized_key = _KEY_SEP_RE.sub("", key.lower())
            if any(
                fragment in normalized_key for fragment in _FORBIDDEN_KEY_FRAGMENTS_NORM
            ):
                raise DagValidationError(
                    "plan_forbidden_field",
                    "credential material or temporary authorization URL is forbidden in plan DAG",
                    context={**ctx, "reason": "forbidden_field"},
                )
            out[key] = _sanitize_json_value(
                item, field=field, step_id=step_id, _depth=_depth + 1
            )
        return out
    if isinstance(value, list):
        return [
            _sanitize_json_value(item, field=field, step_id=step_id, _depth=_depth + 1)
            for item in value
        ]
    raise DagValidationError(
        "invalid_plan_dag",
        f"{field} contains non-JSON value type: {type(value).__name__}",
        context={"field": field, **({"step_id": step_id} if step_id else {})},
    )


def _normalize_resource_scope(value: Any, *, step_id: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise DagValidationError(
            "invalid_plan_dag",
            "resource_scope must be a mapping",
            context={"field": "resource_scope", "step_id": step_id},
        )
    _sanitize_json_value(value, field="resource_scope", step_id=step_id)
    try:
        normalized = validate_resource_scope(value, require_concrete=True)
    except PolicyError as exc:
        raise DagValidationError(
            "invalid_plan_dag",
            f"resource_scope is invalid: {exc.reason_code}",
            context={"field": "resource_scope", "step_id": step_id, "reason": exc.reason_code},
        ) from exc
    if normalized.get("scope_type") in {"none", "undetermined"}:
        raise DagValidationError(
            "invalid_plan_dag",
            "resource_scope must be concrete",
            context={"field": "resource_scope", "step_id": step_id},
        )
    return {
        "scope_type": normalized["scope_type"],
        "resource_ids": sorted(normalized.get("resource_ids", [])),
        "connector_ids": sorted(normalized.get("connector_ids", [])),
        "exclude_resource_ids": sorted(normalized.get("exclude_resource_ids", [])),
        "data_classifications": sorted(normalized.get("data_classifications", [])),
    }


@dataclass(frozen=True)
class PlanBudgetSpec:
    """Total budget envelope for a static plan revision."""

    max_calls: int
    max_steps: int = MAX_EXPANDED_STEPS
    max_cost_units: Decimal | None = None
    max_runtime_seconds: int = 300

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_calls": self.max_calls,
            "max_cost_units": (
                _format_decimal(self.max_cost_units)
                if self.max_cost_units is not None
                else None
            ),
            "max_runtime_seconds": self.max_runtime_seconds,
        }


@dataclass(frozen=True)
class PlanStepSpec:
    """One explicitly expanded, independently authorized call step."""

    step_id: str
    action_id: str
    call_role: str
    service_key: str
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str
    resource_scope: Mapping[str, Any]
    argument_template: Mapping[str, Any]
    completion_condition: Mapping[str, Any]
    depends_on: tuple[str, ...] = ()
    allowed_input_fields: tuple[str, ...] = ()
    allowed_output_fields: tuple[str, ...] = ()
    operation_key: str | None = None
    operation_fingerprint: str | None = None
    estimated_calls: int = 1
    estimated_cost_units: Decimal = Decimal("0")
    timeout_seconds: int = 300

    def to_canonical_dict(self, *, step_order: int) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "step_order": step_order,
            "action_id": self.action_id,
            "call_role": self.call_role,
            "service_key": self.service_key,
            "tool_contract_id": self.tool_contract_id,
            "tool_contract_version": self.tool_contract_version,
            "tool_contract_hash": self.tool_contract_hash,
            "operation_key": self.operation_key,
            "operation_fingerprint": self.operation_fingerprint,
            "depends_on": list(self.depends_on),
            "resource_scope": dict(self.resource_scope),
            "argument_template": dict(self.argument_template),
            "allowed_input_fields": list(self.allowed_input_fields),
            "allowed_output_fields": list(self.allowed_output_fields),
            "completion_condition": dict(self.completion_condition),
            "estimated_calls": self.estimated_calls,
            "estimated_cost_units": _format_decimal(self.estimated_cost_units),
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(frozen=True)
class PlanDagSpec:
    """Validated input envelope for a static DAG plan revision."""

    company_id: int
    plan_id: str
    revision: int
    input_revision: int
    requester_principal_id: str
    owner_principal_id: str
    budget: PlanBudgetSpec
    steps: tuple[PlanStepSpec, ...]
    deadline_at: str | None = None


@dataclass(frozen=True)
class CanonicalPlanDag:
    """Normalized, topologically ordered static DAG and its §3.2 digest."""

    plan_hash: str
    canonical_document: dict[str, Any]
    ordered_steps: tuple[PlanStepSpec, ...]
    step_order_map: dict[str, int]
    total_estimated_calls: int
    total_estimated_cost_units: Decimal
    total_estimated_runtime_seconds: int
    critical_path_seconds: int


def _normalize_budget(raw: PlanBudgetSpec | Mapping[str, Any]) -> PlanBudgetSpec:
    if isinstance(raw, PlanBudgetSpec):
        max_steps = raw.max_steps
        max_calls = raw.max_calls
        max_cost = raw.max_cost_units
        max_runtime = raw.max_runtime_seconds
    else:
        data = _require_mapping(raw, field="budget", allowed_keys=_BUDGET_KEYS)
        if "max_calls" not in data:
            raise DagValidationError(
                "invalid_plan_dag",
                "budget.max_calls is required",
                context={"field": "budget.max_calls"},
            )
        max_steps = data.get("max_steps", MAX_EXPANDED_STEPS)
        max_calls = data["max_calls"]
        max_cost = data.get("max_cost_units")
        max_runtime = data.get("max_runtime_seconds", 300)

    checked_steps = _require_int(max_steps, field="budget.max_steps", minimum=1)
    if checked_steps > MAX_EXPANDED_STEPS:
        raise DagValidationError(
            "plan_step_limit_exceeded",
            f"展开后的受控调用步数上限为 {MAX_EXPANDED_STEPS}（含需独立授权的预览、写入与读回）",
            context={"max_steps": checked_steps, "limit": MAX_EXPANDED_STEPS},
        )
    checked_calls = _require_int(
        max_calls, field="budget.max_calls", minimum=1, maximum=MAX_CALL_BUDGET
    )
    checked_runtime = _require_int(
        max_runtime,
        field="budget.max_runtime_seconds",
        minimum=1,
        maximum=MAX_RUNTIME_SECONDS,
    )
    checked_cost = (
        _require_cost(max_cost, field="budget.max_cost_units")
        if max_cost is not None
        else None
    )
    return PlanBudgetSpec(
        max_steps=checked_steps,
        max_calls=checked_calls,
        max_cost_units=checked_cost,
        max_runtime_seconds=checked_runtime,
    )


def _normalize_step(raw: PlanStepSpec | Mapping[str, Any]) -> PlanStepSpec:
    if isinstance(raw, PlanStepSpec):
        step_id = raw.step_id
        action_id = raw.action_id
        call_role = raw.call_role
        service_key = raw.service_key
        tool_contract_id = raw.tool_contract_id
        tool_contract_version = raw.tool_contract_version
        tool_contract_hash = raw.tool_contract_hash
        depends_on_raw: Any = raw.depends_on
        resource_scope_raw: Any = raw.resource_scope
        argument_template_raw: Any = raw.argument_template
        allowed_in_raw: Any = raw.allowed_input_fields
        allowed_out_raw: Any = raw.allowed_output_fields
        completion_raw: Any = raw.completion_condition
        operation_key_raw: Any = raw.operation_key
        operation_fp_raw: Any = raw.operation_fingerprint
        estimated_calls_raw: Any = raw.estimated_calls
        estimated_cost_raw: Any = raw.estimated_cost_units
        timeout_raw: Any = raw.timeout_seconds
    else:
        data = _require_mapping(raw, field="step", allowed_keys=_STEP_KEYS)
        required = {
            "step_id",
            "action_id",
            "call_role",
            "service_key",
            "tool_contract_id",
            "tool_contract_version",
            "tool_contract_hash",
            "resource_scope",
            "argument_template",
            "completion_condition",
        }
        missing = sorted(required - set(data))
        if missing:
            raise DagValidationError(
                "invalid_plan_dag",
                f"step is missing required keys: {missing}",
                context={"field": "step", "missing_keys": missing},
            )
        step_id = data["step_id"]
        action_id = data["action_id"]
        call_role = data["call_role"]
        service_key = data["service_key"]
        tool_contract_id = data["tool_contract_id"]
        tool_contract_version = data["tool_contract_version"]
        tool_contract_hash = data["tool_contract_hash"]
        depends_on_raw = data.get("depends_on", [])
        resource_scope_raw = data["resource_scope"]
        argument_template_raw = data["argument_template"]
        allowed_in_raw = data.get("allowed_input_fields", [])
        allowed_out_raw = data.get("allowed_output_fields", [])
        completion_raw = data["completion_condition"]
        operation_key_raw = data.get("operation_key")
        operation_fp_raw = data.get("operation_fingerprint")
        estimated_calls_raw = data.get("estimated_calls", 1)
        estimated_cost_raw = data.get("estimated_cost_units", Decimal("0"))
        timeout_raw = data.get("timeout_seconds", 300)

    checked_step_id = _require_str(
        step_id, field="step.step_id", pattern=_STEP_ID_RE, max_len=64
    )
    checked_action_id = _require_str(
        action_id, field="step.action_id", pattern=_ACTION_ID_RE, max_len=128
    )
    checked_call_role = _require_str(call_role, field="step.call_role", max_len=32)
    if checked_call_role not in EXPANDED_CALL_ROLES:
        raise DagValidationError(
            "invalid_plan_dag",
            "step.call_role is not allowed",
            context={"step_id": checked_step_id, "field": "step.call_role"},
        )
    checked_service_key = _require_str(
        service_key, field="step.service_key", pattern=_SERVICE_KEY_RE, max_len=128
    )
    checked_contract_id = _require_str(
        tool_contract_id,
        field="step.tool_contract_id",
        pattern=_SERVICE_KEY_RE,
        max_len=128,
    )
    checked_contract_version = _require_str(
        tool_contract_version,
        field="step.tool_contract_version",
        pattern=_SEMVER_RE,
        max_len=32,
    )
    checked_contract_hash = _require_str(
        tool_contract_hash,
        field="step.tool_contract_hash",
        pattern=_SHA256_HEX_RE,
        min_len=64,
        max_len=64,
    )

    if not isinstance(depends_on_raw, (list, tuple)):
        raise DagValidationError(
            "invalid_plan_dag",
            "step.depends_on must be a list of step IDs",
            context={"step_id": checked_step_id, "field": "step.depends_on"},
        )
    deps_seen: set[str] = set()
    deps_list: list[str] = []
    for dep in depends_on_raw:
        dep_id = _require_str(dep, field="step.depends_on", pattern=_STEP_ID_RE, max_len=64)
        if dep_id == checked_step_id:
            raise DagValidationError(
                "plan_self_dependency",
                f"step '{checked_step_id}' cannot depend on itself",
                context={"step_id": checked_step_id},
            )
        if dep_id in deps_seen:
            raise DagValidationError(
                "invalid_plan_dag",
                f"step '{checked_step_id}' has duplicate dependency '{dep_id}'",
                context={"step_id": checked_step_id, "dependency": dep_id},
            )
        deps_seen.add(dep_id)
        deps_list.append(dep_id)

    if (operation_key_raw is None) != (operation_fp_raw is None):
        raise DagValidationError(
            "invalid_plan_dag",
            "operation_key and operation_fingerprint must be supplied together",
            context={"step_id": checked_step_id, "field": "operation_key"},
        )
    checked_op_key: str | None = None
    checked_op_fp: str | None = None
    if operation_key_raw is not None:
        checked_op_key = _require_str(
            operation_key_raw, field="step.operation_key", min_len=1, max_len=255
        )
        checked_op_fp = _require_str(
            operation_fp_raw,
            field="step.operation_fingerprint",
            pattern=_SHA256_HEX_RE,
            min_len=64,
            max_len=64,
        )

    normalized_scope = _normalize_resource_scope(
        resource_scope_raw, step_id=checked_step_id
    )
    if not isinstance(argument_template_raw, Mapping):
        raise DagValidationError(
            "invalid_plan_dag",
            "step.argument_template must be a mapping",
            context={"step_id": checked_step_id, "field": "step.argument_template"},
        )
    normalized_args = _sanitize_argument_template(
        argument_template_raw,
        step_id=checked_step_id,
    )
    if not isinstance(completion_raw, Mapping) or not completion_raw:
        raise DagValidationError(
            "invalid_plan_dag",
            "step.completion_condition must be a non-empty mapping",
            context={"step_id": checked_step_id, "field": "step.completion_condition"},
        )
    normalized_completion = _sanitize_json_value(
        completion_raw,
        field="step.completion_condition",
        step_id=checked_step_id,
    )
    allowed_in = _require_field_list(
        allowed_in_raw, field="step.allowed_input_fields"
    )
    allowed_out = _require_field_list(
        allowed_out_raw, field="step.allowed_output_fields"
    )
    estimated_calls = _require_int(
        estimated_calls_raw, field="step.estimated_calls", minimum=1, maximum=100
    )
    estimated_cost = _require_cost(
        estimated_cost_raw, field="step.estimated_cost_units"
    )
    timeout_seconds = _require_int(
        timeout_raw,
        field="step.timeout_seconds",
        minimum=1,
        maximum=MAX_RUNTIME_SECONDS,
    )

    return PlanStepSpec(
        step_id=checked_step_id,
        action_id=checked_action_id,
        call_role=checked_call_role,
        service_key=checked_service_key,
        tool_contract_id=checked_contract_id,
        tool_contract_version=checked_contract_version,
        tool_contract_hash=checked_contract_hash,
        depends_on=tuple(sorted(deps_list)),
        resource_scope=normalized_scope,
        argument_template=normalized_args,
        allowed_input_fields=allowed_in,
        allowed_output_fields=allowed_out,
        completion_condition=normalized_completion,
        operation_key=checked_op_key,
        operation_fingerprint=checked_op_fp,
        estimated_calls=estimated_calls,
        estimated_cost_units=estimated_cost,
        timeout_seconds=timeout_seconds,
    )


def expand_action_calls(
    actions: Sequence[Mapping[str, Any]],
) -> tuple[PlanStepSpec, ...]:
    """Expand business actions into explicit independently authorized call steps.

    Each action supplies ``action_id``, optional ``depends_on`` (referencing
    other ``action_id`` entries), and ``calls`` keyed by call role
    (``preview``, ``primary_write``, ``verify_readback``, ``compensation``).
    Sub-calls chain sequentially in role order, and downstream actions attach
    to the final call of each upstream action.  The caller must pass the
    expanded steps to :func:`validate_and_normalize_plan_dag` to enforce the
    10-call hard cap, acyclicity, and total budget.
    """
    if not isinstance(actions, (list, tuple)) or not actions:
        raise DagValidationError(
            "invalid_plan_dag",
            "actions must be a non-empty sequence",
            context={"field": "actions"},
        )

    action_defs: list[tuple[str, tuple[str, ...], list[tuple[str, Mapping[str, Any]]]]] = []
    action_ids: set[str] = set()
    final_step_by_action: dict[str, str] = {}

    for raw_action in actions:
        data = _require_mapping(raw_action, field="action", allowed_keys=_ACTION_KEYS)
        if "action_id" not in data or "calls" not in data:
            raise DagValidationError(
                "invalid_plan_dag",
                "action requires action_id and calls",
                context={"field": "action"},
            )
        action_id = _require_str(
            data["action_id"], field="action.action_id", pattern=_STEP_ID_RE, max_len=40
        )
        if action_id in action_ids:
            raise DagValidationError(
                "plan_duplicate_step",
                f"duplicate action_id '{action_id}'",
                context={"action_id": action_id},
            )
        action_ids.add(action_id)

        deps_raw = data.get("depends_on", [])
        if not isinstance(deps_raw, (list, tuple)):
            raise DagValidationError(
                "invalid_plan_dag",
                "action.depends_on must be a list",
                context={"action_id": action_id, "field": "action.depends_on"},
            )
        action_deps: list[str] = []
        seen_deps: set[str] = set()
        for dep in deps_raw:
            dep_id = _require_str(
                dep, field="action.depends_on", pattern=_STEP_ID_RE, max_len=40
            )
            if dep_id == action_id:
                raise DagValidationError(
                    "plan_self_dependency",
                    f"action '{action_id}' cannot depend on itself",
                    context={"action_id": action_id},
                )
            if dep_id in seen_deps:
                raise DagValidationError(
                    "invalid_plan_dag",
                    f"action '{action_id}' has duplicate dependency '{dep_id}'",
                    context={"action_id": action_id, "dependency": dep_id},
                )
            seen_deps.add(dep_id)
            action_deps.append(dep_id)

        calls_map = _require_mapping(
            data["calls"], field="action.calls", allowed_keys=EXPANDED_CALL_ROLES
        )
        if not calls_map:
            raise DagValidationError(
                "invalid_plan_dag",
                f"action '{action_id}' must declare at least one call",
                context={"action_id": action_id},
            )
        ordered_calls: list[tuple[str, Mapping[str, Any]]] = []
        for role in _CALL_ROLE_EXPANSION_ORDER:
            if role not in calls_map:
                continue
            call_data = _require_mapping(calls_map[role], field=f"action.calls.{role}")
            ordered_calls.append((role, call_data))
        final_step_by_action[action_id] = f"{action_id}__{ordered_calls[-1][0]}"
        action_defs.append((action_id, tuple(sorted(action_deps)), ordered_calls))

    expanded: list[PlanStepSpec] = []
    for action_id, action_deps, ordered_calls in action_defs:
        for dep_id in action_deps:
            if dep_id not in final_step_by_action:
                raise DagValidationError(
                    "plan_unknown_dependency",
                    f"action '{action_id}' depends on unknown action '{dep_id}'",
                    context={"action_id": action_id, "dependency": dep_id},
                )
        upstream_step_ids = [final_step_by_action[dep] for dep in action_deps]
        prev_step_id: str | None = None
        for role, call_data in ordered_calls:
            if "step_id" in call_data or "call_role" in call_data or "action_id" in call_data:
                raise DagValidationError(
                    "invalid_plan_dag",
                    "action call definition must not override step_id, action_id, or call_role",
                    context={"action_id": action_id, "call_role": role},
                )
            if "depends_on" in call_data:
                raise DagValidationError(
                    "invalid_plan_dag",
                    "action call definition must not override depends_on",
                    context={"action_id": action_id, "call_role": role},
                )
            step_id = f"{action_id}__{role}"
            step_deps = upstream_step_ids if prev_step_id is None else [prev_step_id]
            step_payload = dict(call_data)
            step_payload["step_id"] = step_id
            step_payload["action_id"] = action_id
            step_payload["call_role"] = role
            step_payload["depends_on"] = step_deps
            expanded.append(_normalize_step(step_payload))
            prev_step_id = step_id

    return tuple(expanded)


def _topological_sort(steps_by_id: Mapping[str, PlanStepSpec]) -> list[PlanStepSpec]:
    in_degree: dict[str, int] = {sid: 0 for sid in steps_by_id}
    dependents: dict[str, list[str]] = {sid: [] for sid in steps_by_id}

    for sid, step in steps_by_id.items():
        for dep_id in step.depends_on:
            if dep_id not in steps_by_id:
                raise DagValidationError(
                    "plan_unknown_dependency",
                    f"step '{sid}' depends on unknown step '{dep_id}'",
                    context={"step_id": sid, "dependency": dep_id},
                )
            dependents[dep_id].append(sid)
            in_degree[sid] += 1

    heap = [sid for sid, deg in in_degree.items() if deg == 0]
    heapq.heapify(heap)
    ordered: list[PlanStepSpec] = []

    while heap:
        current = heapq.heappop(heap)
        ordered.append(steps_by_id[current])
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(heap, nxt)

    if len(ordered) != len(steps_by_id):
        remaining = sorted(sid for sid, deg in in_degree.items() if deg > 0)
        raise DagValidationError(
            "plan_cycle_detected",
            "static plan DAG contains a dependency cycle",
            context={"cycle_steps": remaining},
        )
    return ordered


def compute_plan_hash(canonical_document: Mapping[str, Any]) -> str:
    """Compute the RFC 8785 JCS SHA-256 ``plan_hash`` for a canonical DAG doc."""
    return payload_hash(dict(canonical_document))


def validate_and_normalize_plan_dag(
    spec: PlanDagSpec | Mapping[str, Any],
) -> CanonicalPlanDag:
    """Validate, topologically normalize, budget-check, and hash a static DAG."""
    if isinstance(spec, PlanDagSpec):
        company_id = spec.company_id
        plan_id = spec.plan_id
        revision = spec.revision
        input_revision = spec.input_revision
        requester_principal_id = spec.requester_principal_id
        owner_principal_id = spec.owner_principal_id
        deadline_at = spec.deadline_at
        budget_raw: PlanBudgetSpec | Mapping[str, Any] = spec.budget
        steps_raw: Any = spec.steps
    else:
        data = _require_mapping(spec, field="plan", allowed_keys=_PLAN_KEYS)
        required = {
            "company_id",
            "plan_id",
            "revision",
            "input_revision",
            "requester_principal_id",
            "owner_principal_id",
            "budget",
            "steps",
        }
        missing = sorted(required - set(data))
        if missing:
            raise DagValidationError(
                "invalid_plan_dag",
                f"plan is missing required keys: {missing}",
                context={"field": "plan", "missing_keys": missing},
            )
        company_id = data["company_id"]
        plan_id = data["plan_id"]
        revision = data["revision"]
        input_revision = data["input_revision"]
        requester_principal_id = data["requester_principal_id"]
        owner_principal_id = data["owner_principal_id"]
        deadline_at = data.get("deadline_at")
        budget_raw = data["budget"]
        steps_raw = data["steps"]

    checked_company_id = _require_int(company_id, field="company_id", minimum=1)
    checked_plan_id = _require_str(
        plan_id, field="plan_id", pattern=_PLAN_ID_RE, max_len=69
    )
    checked_revision = _require_int(revision, field="revision", minimum=1)
    checked_input_revision = _require_int(
        input_revision, field="input_revision", minimum=1
    )
    checked_requester = _require_str(
        requester_principal_id,
        field="requester_principal_id",
        pattern=_REQUESTER_RE,
        max_len=69,
    )
    checked_owner = _require_str(
        owner_principal_id,
        field="owner_principal_id",
        pattern=_OWNER_RE,
        max_len=69,
    )
    checked_deadline = (
        _require_rfc3339_utc(deadline_at, field="deadline_at")
        if deadline_at is not None
        else None
    )
    budget = _normalize_budget(budget_raw)

    if not isinstance(steps_raw, (list, tuple)) or not steps_raw:
        raise DagValidationError(
            "invalid_plan_dag",
            "steps must be a non-empty sequence",
            context={"field": "steps"},
        )
    if len(steps_raw) > MAX_EXPANDED_STEPS:
        raise DagValidationError(
            "plan_step_limit_exceeded",
            f"展开后的受控调用步数上限为 {MAX_EXPANDED_STEPS}（当前 {len(steps_raw)} 步，含需独立授权的预览、写入与读回）",
            context={"step_count": len(steps_raw), "limit": MAX_EXPANDED_STEPS},
        )
    if len(steps_raw) > budget.max_steps:
        raise DagValidationError(
            "plan_step_limit_exceeded",
            f"展开后的受控调用步数（{len(steps_raw)}）超出计划步数预算（{budget.max_steps}，硬上限 {MAX_EXPANDED_STEPS}）",
            context={
                "step_count": len(steps_raw),
                "budget_max_steps": budget.max_steps,
                "limit": MAX_EXPANDED_STEPS,
            },
        )

    steps_by_id: dict[str, PlanStepSpec] = {}
    for raw_step in steps_raw:
        step = _normalize_step(raw_step)
        if step.step_id in steps_by_id:
            raise DagValidationError(
                "plan_duplicate_step",
                f"duplicate step_id '{step.step_id}'",
                context={"step_id": step.step_id},
            )
        steps_by_id[step.step_id] = step

    ordered_steps = tuple(_topological_sort(steps_by_id))
    _validate_step_input_refs(ordered_steps, steps_by_id)
    step_order_map = {step.step_id: idx for idx, step in enumerate(ordered_steps)}

    total_calls = sum(step.estimated_calls for step in ordered_steps)
    with localcontext() as ctx:
        ctx.prec = 28
        total_cost = _normalize_decimal(
            sum((step.estimated_cost_units for step in ordered_steps), Decimal("0"))
        )
    total_runtime = sum(step.timeout_seconds for step in ordered_steps)

    finish_by_step: dict[str, int] = {}
    for step in ordered_steps:
        start = max((finish_by_step[dep] for dep in step.depends_on), default=0)
        finish_by_step[step.step_id] = start + step.timeout_seconds
    critical_path = max(finish_by_step.values(), default=0)

    if total_calls > budget.max_calls:
        raise DagValidationError(
            "plan_budget_exceeded",
            f"estimated calls ({total_calls}) exceed budget.max_calls ({budget.max_calls})",
            context={
                "budget_field": "max_calls",
                "estimated": total_calls,
                "limit": budget.max_calls,
            },
        )
    if budget.max_cost_units is not None and total_cost > budget.max_cost_units:
        raise DagValidationError(
            "plan_budget_exceeded",
            f"estimated cost ({_format_decimal(total_cost)}) exceeds "
            f"budget.max_cost_units ({_format_decimal(budget.max_cost_units)})",
            context={
                "budget_field": "max_cost_units",
                "estimated": _format_decimal(total_cost),
                "limit": _format_decimal(budget.max_cost_units),
            },
        )
    if total_runtime > budget.max_runtime_seconds:
        raise DagValidationError(
            "plan_budget_exceeded",
            f"estimated total runtime ({total_runtime}s) exceeds "
            f"budget.max_runtime_seconds ({budget.max_runtime_seconds}s)",
            context={
                "budget_field": "max_runtime_seconds",
                "estimated": total_runtime,
                "limit": budget.max_runtime_seconds,
            },
        )

    canonical_document: dict[str, Any] = {
        "schema_version": DAG_SCHEMA_VERSION,
        "company_id": checked_company_id,
        "plan_id": checked_plan_id,
        "revision": checked_revision,
        "input_revision": checked_input_revision,
        "requester_principal_id": checked_requester,
        "owner_principal_id": checked_owner,
        "deadline_at": checked_deadline,
        "budget": budget.to_canonical_dict(),
        "steps": [
            step.to_canonical_dict(step_order=step_order_map[step.step_id])
            for step in ordered_steps
        ],
    }
    digest = compute_plan_hash(canonical_document)

    return CanonicalPlanDag(
        plan_hash=digest,
        canonical_document=canonical_document,
        ordered_steps=ordered_steps,
        step_order_map=step_order_map,
        total_estimated_calls=total_calls,
        total_estimated_cost_units=total_cost,
        total_estimated_runtime_seconds=total_runtime,
        critical_path_seconds=critical_path,
    )


normalize_plan_dag = validate_and_normalize_plan_dag
