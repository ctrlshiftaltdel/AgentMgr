"""Server-side trusted policy registry for immutable ``StepOutput`` snapshots (P4-2 / #200).

Defines the explicit allowlist of:

* output sources (by adapter id/version, internal operation, tool contract
  id/version, verifier identity, allowed evidence refs, field schemas, data
  classifications, and an independent DB fact verifier -- NEVER reading
  ``task.result["adapter_output"]``);
* cross-step transfer rules (source contract + output field -> target contract
  + input field, locked classification and schema);
* strict reference-template extraction (top-level exact
  ``{"source_step": "<step_id>", "output_field": "<field>"}`` only);
* sensitive/control field rejection and strict JSON-type schema checks.
"""

from __future__ import annotations

import copy
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.dispatch.contracts import TEST_DOUBLE_EVIDENCE_PREFIX
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.expense.money import quantize, sum_amounts, to_decimal
from app.governance.policies import (
    DATA_CLASSIFICATIONS,
    MAX_SAFE_INTEGER,
    payload_hash,
)
from app.governance.principal import principal_ref
from app.tasks.errors import TaskError

__all__ = [
    "STEP_OUTPUT_SCHEMA_VERSION",
    "ContractIdentity",
    "OutputFieldPolicy",
    "OutputReference",
    "OutputSourcePolicy",
    "OutputTransferRule",
    "assert_safe_output_field_name",
    "check_schema_compatibility",
    "compute_step_output_hash",
    "extract_output_references",
    "get_output_source_policy",
    "get_output_transfer_rule",
    "is_output_ref_object",
    "validate_classification_allowed",
    "validate_value_against_schema",
]

STEP_OUTPUT_SCHEMA_VERSION = "step-output-v1"

_STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_FIELD_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,127}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_REIMB_RESULT_REF_RE = re.compile(r"^result_claim_([1-9][0-9]*)$")
_TEMPLATE_EXPR_RE = re.compile(
    r"(\{\{|\$\{)\s*(steps?|outputs?|step_outputs?)\s*[.\[]", re.IGNORECASE
)
_KEY_SEP_RE = re.compile(r"[-_.\s]+")
_MAX_SCAN_DEPTH = 32

_CROSS_STEP_REF_KEYS: frozenset[str] = frozenset(
    {"source_step", "output_field", "$ref", "step_output", "from_step", "output_ref"}
)
_CROSS_STEP_REF_KEYS_NORM: frozenset[str] = frozenset(
    _KEY_SEP_RE.sub("", k.lower()) for k in _CROSS_STEP_REF_KEYS
)

_FORBIDDEN_FIELD_FRAGMENTS_NORM: tuple[str, ...] = tuple(
    _KEY_SEP_RE.sub("", frag.lower())
    for frag in (
        "token",
        "secret",
        "passw",
        "pwd",
        "credential",
        "auth",
        "cookie",
        "session",
        "signature",
        "verifier",
        "private",
        "csrf",
        "plan_state",
        "bearer",
        "apikey",
        "plaintext",
        "handoff_url",
        "approval_url",
        "confirmation_url",
        "presigned_url",
        "signed_url",
        "upload_url",
        "download_url",
        "checkout_url",
        "header",
        "endpoint",
    )
)

_FORBIDDEN_EXACT_FIELDS_NORM: frozenset[str] = frozenset(
    _KEY_SEP_RE.sub("", name.lower())
    for name in (
        "key",
        "keys",
        "url",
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
        "capability",
        "service_key",
        "internal_operation",
        "internal_adapter_id",
        "internal_adapter_version",
        "tool_contract_id",
        "tool_contract_version",
        "tool_contract_hash",
        "plan_id",
        "plan_hash",
        "revision",
        "step_id",
        "task_id",
        "call_id",
        "result_ref",
        "evidence_refs",
        "output_hash",
        "policy_version",
        "grant_id",
        "decision_id",
        "confirmation_id",
        "risk",
        "risk_level",
        "confirmation_policy",
        "permissions",
        "required_permissions",
        "resource_scope",
        "data_classifications",
        "company_id",
        "tenant_id",
        "approver_employee_id",
        "approver_principal_id",
        "requester_employee_id",
        "requester_principal_id",
        "owner_employee_id",
        "owner_principal_id",
        "executor_employee_id",
        "executor_principal_id",
        "adapter_output",
        "raw_response",
        "business_content",
        "plan_context",
        *_CROSS_STEP_REF_KEYS,
    )
)

_PLAN_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "plan_id",
        "revision",
        "plan_hash",
        "step_id",
        "input_revision",
        "service_key",
        "tool_contract_hash",
        "resource_scope",
    }
)


def _freeze_schema(schema: Mapping[str, Any]) -> Mapping[str, Any]:
    copied: dict[str, Any] = {}
    for k, v in schema.items():
        if isinstance(v, Mapping):
            copied[k] = _freeze_schema(v)
        elif isinstance(v, (list, tuple)):
            copied[k] = tuple(
                _freeze_schema(item) if isinstance(item, Mapping) else item
                for item in v
            )
        else:
            copied[k] = v
    return MappingProxyType(copied)


def _thaw_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if isinstance(v, Mapping):
            out[k] = _thaw_schema(v)
        elif isinstance(v, tuple):
            out[k] = [
                _thaw_schema(item) if isinstance(item, Mapping) else item
                for item in v
            ]
        else:
            out[k] = v
    return out


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _norm_key(value: str) -> str:
    return _KEY_SEP_RE.sub("", value.lower())


def assert_safe_output_field_name(field_name: str, *, role: str = "field") -> str:
    """Reject malformed, sensitive, or control/governance field names."""
    if not isinstance(field_name, str) or not _FIELD_NAME_RE.fullmatch(field_name):
        raise TaskError(
            "policy_denied",
            f"invalid output {role} name",
            context={"reason": "output_field_invalid", "role": role},
        )
    norm = _norm_key(field_name)
    if norm in _FORBIDDEN_EXACT_FIELDS_NORM or any(
        frag in norm for frag in _FORBIDDEN_FIELD_FRAGMENTS_NORM
    ):
        raise TaskError(
            "policy_denied",
            f"sensitive or control {role} is forbidden in StepOutput",
            context={
                "reason": "output_field_forbidden",
                "role": role,
                "field": field_name,
            },
        )
    return field_name


@dataclass(frozen=True)
class ContractIdentity:
    """Canonical server-side identity of a published internal capability."""

    adapter_id: str
    adapter_version: str
    internal_operation: str
    tool_contract_id: str
    tool_contract_version: str
    driver_kind: str = "internal_in_process"


@dataclass(frozen=True)
class OutputFieldPolicy:
    """Server-side locked classification and schema for one output field."""

    field_name: str
    classification: str
    schema: Mapping[str, Any]

    def __post_init__(self) -> None:
        assert_safe_output_field_name(self.field_name, role="output_field")
        if self.classification not in DATA_CLASSIFICATIONS:
            raise ValueError(f"invalid classification: {self.classification!r}")
        if not isinstance(self.schema, Mapping) or "type" not in self.schema:
            raise ValueError("output field schema must declare a type")
        object.__setattr__(self, "schema", _freeze_schema(self.schema))

    def schema_dict(self) -> dict[str, Any]:
        return _thaw_schema(self.schema)


FactExtractor = Callable[
    [Session, Any, Any, Any, str, tuple[str, ...]],
    dict[str, Any],
]


@dataclass(frozen=True)
class OutputSourcePolicy:
    """Authoritative server policy authorizing a capability to issue ``StepOutput``."""

    identity: ContractIdentity
    verifier_id: str
    verifier_version: str
    allowed_evidence_refs: frozenset[str]
    fields: Mapping[str, OutputFieldPolicy]
    extract_facts: FactExtractor
    allowed_call_roles: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {"primary_write", "verify_readback", "compensation"}
        )
    )

    def __post_init__(self) -> None:
        if any(
            ref.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
            for ref in self.allowed_evidence_refs
        ):
            raise ValueError("test_double evidence refs cannot authorize StepOutput")
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


@dataclass(frozen=True)
class OutputTransferRule:
    """Explicitly allowed edge ``(source, source_field) -> (target, target_field)``."""

    source: ContractIdentity
    source_field: str
    target: ContractIdentity
    target_field: str
    classification: str
    schema: Mapping[str, Any]

    def __post_init__(self) -> None:
        assert_safe_output_field_name(self.source_field, role="output_field")
        assert_safe_output_field_name(self.target_field, role="input_field")
        if self.classification not in DATA_CLASSIFICATIONS:
            raise ValueError(f"invalid classification: {self.classification!r}")
        if not isinstance(self.schema, Mapping) or "type" not in self.schema:
            raise ValueError("transfer rule schema must declare a type")
        object.__setattr__(self, "schema", _freeze_schema(self.schema))

    def schema_dict(self) -> dict[str, Any]:
        return _thaw_schema(self.schema)


@dataclass(frozen=True)
class OutputReference:
    """One validated top-level ``{"source_step": ..., "output_field": ...}`` ref."""

    input_field: str
    source_step: str
    output_field: str


def is_output_ref_object(value: Any) -> bool:
    """Return ``True`` when a mapping contains any cross-step reference key."""
    if not isinstance(value, Mapping):
        return False
    return any(
        isinstance(k, str) and _norm_key(k) in _CROSS_STEP_REF_KEYS_NORM
        for k in value
    )


def _scan_no_nested_refs(
    value: Any,
    *,
    path: str,
    depth: int,
) -> None:
    if depth > _MAX_SCAN_DEPTH:
        raise TaskError(
            "task_guard_rejected",
            "argument_template exceeds maximum nesting depth",
            context={"reason": "output_ref_depth_exceeded", "path": path},
        )
    if isinstance(value, str):
        if _TEMPLATE_EXPR_RE.search(value):
            raise TaskError(
                "task_guard_rejected",
                "template-string cross-step references are forbidden",
                context={"reason": "output_ref_template_forbidden", "path": path},
            )
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TaskError(
                    "task_guard_rejected",
                    "argument_template keys must be strings",
                    context={"reason": "output_ref_invalid_key", "path": path},
                )
            if _norm_key(key) in _CROSS_STEP_REF_KEYS_NORM:
                raise TaskError(
                    "task_guard_rejected",
                    "nested cross-step references are forbidden",
                    context={"reason": "output_ref_nested_forbidden", "path": path},
                )
            _scan_no_nested_refs(item, path=f"{path}.{key}", depth=depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_no_nested_refs(item, path=f"{path}[{idx}]", depth=depth + 1)


def extract_output_references(
    argument_template: Mapping[str, Any],
) -> tuple[OutputReference, ...]:
    """Extract and strictly validate top-level cross-step output references.

    Only top-level fields holding the exact object
    ``{"source_step": "<step_id>", "output_field": "<field>"}`` are allowed.
    Any nested ref object, template expression, extra/missing key, or
    sensitive/control field raises :class:`TaskError`.
    """
    if not isinstance(argument_template, Mapping):
        raise TaskError(
            "task_guard_rejected",
            "argument_template must be a mapping",
            context={"reason": "invalid_argument_template"},
        )
    refs: list[OutputReference] = []
    for target_field, value in argument_template.items():
        if not isinstance(target_field, str) or not target_field:
            raise TaskError(
                "task_guard_rejected",
                "argument_template keys must be non-empty strings",
                context={"reason": "invalid_argument_template"},
            )
        if isinstance(value, Mapping) and is_output_ref_object(value):
            if set(value.keys()) != {"source_step", "output_field"}:
                raise TaskError(
                    "task_guard_rejected",
                    "cross-step reference must contain exactly source_step and output_field",
                    context={
                        "reason": "output_ref_malformed",
                        "input_field": target_field,
                    },
                )
            source_step = value["source_step"]
            output_field = value["output_field"]
            if (
                not isinstance(source_step, str)
                or not _STEP_ID_RE.fullmatch(source_step)
            ):
                raise TaskError(
                    "task_guard_rejected",
                    "cross-step reference source_step is invalid",
                    context={
                        "reason": "output_ref_invalid_source_step",
                        "input_field": target_field,
                    },
                )
            assert_safe_output_field_name(target_field, role="input_field")
            assert_safe_output_field_name(output_field, role="output_field")
            refs.append(
                OutputReference(
                    input_field=target_field,
                    source_step=source_step,
                    output_field=output_field,
                )
            )
        else:
            _scan_no_nested_refs(value, path=target_field, depth=1)

    refs.sort(key=lambda r: r.input_field)
    return tuple(refs)


def validate_classification_allowed(
    classification: str,
    *,
    resource_scope: Mapping[str, Any] | None,
    declaration: Mapping[str, Any] | None = None,
    side: str,
    step_id: str,
) -> None:
    """Verify ``classification`` is allowed by resource_scope (and optional declaration)."""
    if classification not in DATA_CLASSIFICATIONS:
        raise TaskError(
            "data_classification_denied",
            "field data classification is invalid",
            context={"reason": "classification_invalid", "side": side, "step_id": step_id},
        )
    if not isinstance(resource_scope, Mapping):
        raise TaskError(
            "resource_scope_denied",
            "step resource_scope must be a mapping",
            context={"reason": "resource_scope_missing", "side": side, "step_id": step_id},
        )
    raw_classes = resource_scope.get("data_classifications")
    if (
        not isinstance(raw_classes, (list, tuple))
        or not raw_classes
        or not all(isinstance(c, str) and c in DATA_CLASSIFICATIONS for c in raw_classes)
    ):
        raise TaskError(
            "data_classification_denied",
            "step resource_scope.data_classifications is missing or invalid",
            context={
                "reason": "resource_classifications_missing",
                "side": side,
                "step_id": step_id,
            },
        )
    if classification not in raw_classes:
        raise TaskError(
            "data_classification_denied",
            "field data classification is not allowed by step resource_scope",
            context={
                "reason": "classification_not_allowed_by_scope",
                "side": side,
                "step_id": step_id,
                "classification": classification,
            },
        )
    if isinstance(declaration, Mapping) and "data_classifications" in declaration:
        decl_classes = declaration.get("data_classifications")
        if (
            not isinstance(decl_classes, (list, tuple))
            or not decl_classes
            or not all(isinstance(c, str) and c in DATA_CLASSIFICATIONS for c in decl_classes)
            or classification not in decl_classes
        ):
            raise TaskError(
                "data_classification_denied",
                "field data classification is not allowed by capability declaration",
                context={
                    "reason": "classification_not_allowed_by_declaration",
                    "side": side,
                    "step_id": step_id,
                    "classification": classification,
                },
            )


def check_schema_compatibility(
    declared_root_schema: Any,
    *,
    field_name: str,
    expected_schema: Mapping[str, Any],
    schema_label: str,
    step_id: str,
) -> dict[str, Any]:
    """Verify a published capability's input/output schema declares ``field_name`` compatibly."""
    if not isinstance(declared_root_schema, Mapping):
        raise TaskError(
            "tool_contract_mismatch",
            f"published {schema_label} is missing",
            context={"reason": "schema_missing", "schema": schema_label, "step_id": step_id},
        )
    if declared_root_schema.get("type") != "object":
        raise TaskError(
            "tool_contract_mismatch",
            f"published {schema_label} must be an object schema",
            context={"reason": "schema_not_object", "schema": schema_label, "step_id": step_id},
        )
    props = declared_root_schema.get("properties")
    if not isinstance(props, Mapping) or field_name not in props:
        raise TaskError(
            "tool_contract_mismatch",
            f"published {schema_label} does not declare field '{field_name}'",
            context={
                "reason": "schema_field_missing",
                "schema": schema_label,
                "field": field_name,
                "step_id": step_id,
            },
        )
    prop_schema = props[field_name]
    if not isinstance(prop_schema, Mapping):
        raise TaskError(
            "tool_contract_mismatch",
            f"published {schema_label} property '{field_name}' must be an object schema",
            context={
                "reason": "schema_field_invalid",
                "schema": schema_label,
                "field": field_name,
                "step_id": step_id,
            },
        )
    expected_type = expected_schema.get("type")
    if prop_schema.get("type") != expected_type:
        raise TaskError(
            "tool_contract_mismatch",
            f"published {schema_label} field '{field_name}' type does not match policy",
            context={
                "reason": "schema_type_mismatch",
                "schema": schema_label,
                "field": field_name,
                "step_id": step_id,
                "expected_type": expected_type,
            },
        )
    if expected_type == "integer":
        if "minimum" in expected_schema:
            exp_min = expected_schema["minimum"]
            act_min = prop_schema.get("minimum")
            if not _is_strict_int(act_min) or act_min < exp_min:
                raise TaskError(
                    "tool_contract_mismatch",
                    f"published {schema_label} field '{field_name}' minimum is weaker than policy",
                    context={
                        "reason": "schema_minimum_mismatch",
                        "schema": schema_label,
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
        if "maximum" in expected_schema:
            exp_max = expected_schema["maximum"]
            act_max = prop_schema.get("maximum")
            if act_max is not None and (not _is_strict_int(act_max) or act_max > exp_max):
                raise TaskError(
                    "tool_contract_mismatch",
                    f"published {schema_label} field '{field_name}' maximum exceeds policy",
                    context={
                        "reason": "schema_maximum_mismatch",
                        "schema": schema_label,
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
    if "enum" in prop_schema:
        enum_vals = prop_schema["enum"]
        if not isinstance(enum_vals, (list, tuple)) or not enum_vals:
            raise TaskError(
                "tool_contract_mismatch",
                f"published {schema_label} field '{field_name}' has invalid enum",
                context={
                    "reason": "schema_enum_invalid",
                    "schema": schema_label,
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        for item in enum_vals:
            validate_value_against_schema(
                item, expected_schema, field_name=field_name, step_id=step_id
            )
    return copy.deepcopy(dict(prop_schema))


def validate_value_against_schema(
    value: Any,
    schema: Mapping[str, Any],
    *,
    field_name: str,
    step_id: str,
) -> None:
    """Strictly validate a runtime value against a field schema (no coercion)."""
    schema_type = schema.get("type")
    if schema_type == "integer":
        if not _is_strict_int(value) or abs(value) > MAX_SAFE_INTEGER:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' is not a valid safe integer",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "minimum" in schema and value < schema["minimum"]:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' violates schema minimum",
                context={
                    "reason": "output_value_bound_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "maximum" in schema and value > schema["maximum"]:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' violates schema maximum",
                context={
                    "reason": "output_value_bound_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    elif schema_type == "string":
        if not isinstance(value, str):
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' is not a string",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' violates schema minLength",
                context={
                    "reason": "output_value_bound_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' violates schema maxLength",
                context={
                    "reason": "output_value_bound_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    elif schema_type == "boolean":
        if not isinstance(value, bool):
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' is not a boolean",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    elif schema_type == "null":
        if value is not None:
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' must be null",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    elif schema_type == "array":
        if not isinstance(value, list):
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' is not an array",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    elif schema_type == "object":
        if not isinstance(value, Mapping):
            raise TaskError(
                "payload_hash_mismatch",
                f"output field '{field_name}' is not an object",
                context={
                    "reason": "output_value_type_mismatch",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
    else:
        raise TaskError(
            "tool_contract_mismatch",
            f"unsupported output field schema type for '{field_name}'",
            context={
                "reason": "schema_type_unsupported",
                "field": field_name,
                "step_id": step_id,
            },
        )
    if "enum" in schema and not any(
        type(value) is type(cand) and value == cand for cand in schema["enum"]
    ):
        raise TaskError(
            "payload_hash_mismatch",
            f"output field '{field_name}' is not in schema enum",
            context={
                "reason": "output_value_enum_mismatch",
                "field": field_name,
                "step_id": step_id,
            },
        )


def compute_step_output_hash(
    *,
    company_id: int,
    request_id: int,
    plan_row_id: int,
    step_row_id: int,
    plan_id: str,
    revision: int,
    step_id: str,
    task_id: str,
    call_id: str,
    requester_principal_id: str,
    plan_hash: str,
    tool_contract_hash: str,
    verifier_id: str,
    verifier_version: str,
    result_ref: str,
    evidence_refs: Sequence[str],
    output_schema: Mapping[str, Any],
    classifications: Mapping[str, str],
    values_json: Mapping[str, Any],
) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 ``output_hash`` (``sha256:`` prefix)."""
    return payload_hash(
        {
            "schema_version": STEP_OUTPUT_SCHEMA_VERSION,
            "company_id": company_id,
            "request_id": request_id,
            "plan_row_id": plan_row_id,
            "step_row_id": step_row_id,
            "plan_id": plan_id,
            "revision": revision,
            "step_id": step_id,
            "task_id": task_id,
            "call_id": call_id,
            "requester_principal_id": requester_principal_id,
            "plan_hash": plan_hash,
            "tool_contract_hash": tool_contract_hash,
            "verifier_id": verifier_id,
            "verifier_version": verifier_version,
            "result_ref": result_ref,
            "evidence_refs": list(evidence_refs),
            "output_schema": dict(output_schema),
            "classifications": dict(classifications),
            "values_json": dict(values_json),
        }
    )


# ---------------------------------------------------------------------------
# Independent fact verifier: internal.reimbursement@1.0.0 claim submission
# ---------------------------------------------------------------------------


def _parse_money_strict(value: Any, *, field_label: str) -> Decimal:
    if isinstance(value, (bool, float)) or value is None:
        raise TaskError(
            "required_input_missing",
            f"invalid money value for {field_label}",
            context={"reason": "claim_input_invalid", "field": field_label},
        )
    try:
        return quantize(to_decimal(value))
    except (TypeError, ValueError, InvalidOperation) as exc:
        raise TaskError(
            "required_input_missing",
            f"invalid money value for {field_label}",
            context={"reason": "claim_input_invalid", "field": field_label},
        ) from exc


def _parse_iso_date_strict(value: Any, *, field_label: str) -> date:
    if not isinstance(value, str) or not value.strip():
        raise TaskError(
            "required_input_missing",
            f"invalid date value for {field_label}",
            context={"reason": "claim_input_invalid", "field": field_label},
        )
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise TaskError(
            "required_input_missing",
            f"invalid date value for {field_label}",
            context={"reason": "claim_input_invalid", "field": field_label},
        ) from exc


def _extract_reimbursement_claim_facts(
    session: Session,
    plan: Any,
    step: Any,
    task: Any,
    result_ref: str,
    requested_fields: tuple[str, ...],
) -> dict[str, Any]:
    """Independently verify ``ExpenseClaim`` DB facts against real ``Task`` input.

    Never reads ``task.result["adapter_output"]`` or performs network I/O.
    """
    match = _REIMB_RESULT_REF_RE.fullmatch(result_ref)
    if match is None:
        raise TaskError(
            "evidence_missing",
            "reimbursement result_ref does not identify a positive integer claim_id",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )
    claim_id = int(match.group(1))
    if claim_id > MAX_SAFE_INTEGER:
        raise TaskError(
            "evidence_missing",
            "claim_id exceeds safe integer range",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )

    raw_payload = task.payload
    if (
        not isinstance(raw_payload, Mapping)
        or set(raw_payload.keys()) != {"business_content", "plan_context"}
        or not isinstance(raw_payload.get("business_content"), Mapping)
        or not isinstance(raw_payload.get("plan_context"), Mapping)
        or set(raw_payload["plan_context"].keys()) != _PLAN_CONTEXT_KEYS
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the plan envelope schema",
            context={"reason": "task_payload_invalid", "step_id": step.step_id},
        )
    if task.payload_hash != payload_hash(dict(raw_payload)):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload_hash does not match task payload",
            context={"reason": "task_payload_hash_mismatch", "step_id": step.step_id},
        )
    expected_plan_ctx = {
        "plan_id": plan.plan_id,
        "revision": plan.revision,
        "plan_hash": plan.plan_hash,
        "step_id": step.step_id,
        "input_revision": plan.input_revision,
        "service_key": step.service_key,
        "tool_contract_hash": step.tool_contract_hash,
        "resource_scope": step.resource_scope,
    }
    if payload_hash(dict(raw_payload["plan_context"])) != payload_hash(
        expected_plan_ctx
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task plan_context does not match plan step",
            context={"reason": "task_plan_context_mismatch", "step_id": step.step_id},
        )
    biz = raw_payload["business_content"]
    raw_currency = biz.get("currency", "CNY")
    if not isinstance(raw_currency, str) or not _CURRENCY_RE.fullmatch(
        raw_currency.strip()
    ):
        raise TaskError(
            "required_input_missing",
            "task currency input is invalid",
            context={"reason": "claim_input_invalid", "field": "currency"},
        )
    expected_currency = raw_currency.strip()

    raw_lines = biz.get("lines")
    if (
        not isinstance(raw_lines, list)
        or len(raw_lines) < 1
        or len(raw_lines) > 50
    ):
        raise TaskError(
            "required_input_missing",
            "task lines input is invalid",
            context={"reason": "claim_input_invalid", "field": "lines"},
        )

    expected_lines: list[tuple[date, int, int | None, str, Decimal, Decimal]] = []
    for idx, item in enumerate(raw_lines):
        if not isinstance(item, Mapping):
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}] must be a mapping",
                context={"reason": "claim_input_invalid", "field": f"lines[{idx}]"},
            )
        exp_date = _parse_iso_date_strict(
            item.get("expense_date"), field_label=f"lines[{idx}].expense_date"
        )
        cat_id = item.get("category_id")
        if not _is_strict_int(cat_id) or cat_id <= 0:
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}].category_id must be a positive integer",
                context={"reason": "claim_input_invalid", "field": f"lines[{idx}].category_id"},
            )
        cc_id = item.get("cost_center_id")
        if cc_id is not None and (not _is_strict_int(cc_id) or cc_id <= 0):
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}].cost_center_id must be a positive integer",
                context={
                    "reason": "claim_input_invalid",
                    "field": f"lines[{idx}].cost_center_id",
                },
            )
        desc = item.get("description")
        if not isinstance(desc, str) or not desc.strip():
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}].description is required",
                context={
                    "reason": "claim_input_invalid",
                    "field": f"lines[{idx}].description",
                },
            )
        amt = _parse_money_strict(
            item.get("amount"), field_label=f"lines[{idx}].amount"
        )
        tax_amt = (
            _parse_money_strict(
                item["tax_amount"], field_label=f"lines[{idx}].tax_amount"
            )
            if "tax_amount" in item and item["tax_amount"] is not None
            else Decimal("0.00")
        )
        expected_lines.append((exp_date, cat_id, cc_id, desc.strip(), amt, tax_amt))

    # Unlocked independent DB re-read (never locks upper tables).
    claim = session.get(ExpenseClaim, claim_id, populate_existing=True)
    if claim is None:
        raise TaskError(
            "evidence_missing",
            "referenced ExpenseClaim does not exist",
            context={"reason": "claim_not_found", "step_id": step.step_id},
        )
    owner = session.get(Employee, claim.employee_id, populate_existing=True)
    if (
        owner is None
        or owner.status != "active"
        or owner.company_id != plan.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "ExpenseClaim owner is missing, inactive, or cross-company",
            context={"reason": "claim_owner_mismatch", "step_id": step.step_id},
        )
    if (
        task.requester_employee_id is not None
        and claim.employee_id != task.requester_employee_id
    ) or principal_ref("prin", claim.employee_id) != task.requester_principal_id:
        raise TaskError(
            "grant_scope_mismatch",
            "ExpenseClaim owner does not match task requester",
            context={"reason": "claim_owner_mismatch", "step_id": step.step_id},
        )
    if claim.status != "submitted" or claim.submitted_at is None:
        raise TaskError(
            "evidence_missing",
            "ExpenseClaim is not in submitted state",
            context={"reason": "claim_status_mismatch", "step_id": step.step_id},
        )
    if claim.currency != expected_currency:
        raise TaskError(
            "evidence_missing",
            "ExpenseClaim currency does not match task input",
            context={"reason": "claim_currency_mismatch", "step_id": step.step_id},
        )

    lines = list(
        session.scalars(
            select(ExpenseLine)
            .where(ExpenseLine.claim_id == claim.id)
            .order_by(ExpenseLine.id.asc())
            .execution_options(populate_existing=True)
        ).all()
    )
    if len(lines) != len(expected_lines):
        raise TaskError(
            "evidence_missing",
            "ExpenseClaim line count does not match task input",
            context={"reason": "claim_lines_mismatch", "step_id": step.step_id},
        )

    actual_lines: list[tuple[date, int, int | None, str, Decimal, Decimal]] = []
    for line in lines:
        cat = session.get(ExpenseCategory, line.category_id, populate_existing=True)
        if cat is None or cat.company_id != plan.company_id or cat.status != "active":
            raise TaskError(
                "grant_scope_mismatch",
                "ExpenseLine category is missing, inactive, or cross-company",
                context={"reason": "claim_category_mismatch", "step_id": step.step_id},
            )
        if line.cost_center_id is not None:
            cc = session.get(CostCenter, line.cost_center_id, populate_existing=True)
            if cc is None or cc.company_id != plan.company_id or cc.status != "active":
                raise TaskError(
                    "grant_scope_mismatch",
                    "ExpenseLine cost center is missing, inactive, or cross-company",
                    context={"reason": "claim_cost_center_mismatch", "step_id": step.step_id},
                )
        actual_lines.append(
            (
                line.expense_date,
                int(line.category_id),
                int(line.cost_center_id) if line.cost_center_id is not None else None,
                line.description.strip(),
                quantize(line.amount),
                quantize(line.tax_amount),
            )
        )

    if Counter(actual_lines) != Counter(expected_lines):
        raise TaskError(
            "evidence_missing",
            "ExpenseClaim lines do not match task input",
            context={"reason": "claim_lines_mismatch", "step_id": step.step_id},
        )
    expected_total = sum_amounts(line.amount for line in lines)
    if quantize(claim.total_amount) != expected_total:
        raise TaskError(
            "evidence_missing",
            "ExpenseClaim total_amount does not match line sum",
            context={"reason": "claim_total_mismatch", "step_id": step.step_id},
        )

    verified: dict[str, Any] = {"claim_id": int(claim.id)}
    return {name: verified[name] for name in requested_fields}


# ---------------------------------------------------------------------------
# Explicit trusted policy tables (first real path: internal.reimbursement@1.0.0)
# ---------------------------------------------------------------------------

_REIMB_CREATE_AND_SUBMIT = ContractIdentity(
    adapter_id="internal.reimbursement",
    adapter_version="1.0.0",
    internal_operation="claim.create_and_submit",
    tool_contract_id="reimbursement.claim.create_and_submit",
    tool_contract_version="1.0.0",
)
_REIMB_READ = ContractIdentity(
    adapter_id="internal.reimbursement",
    adapter_version="1.0.0",
    internal_operation="claim.read",
    tool_contract_id="reimbursement.claim.read",
    tool_contract_version="1.0.0",
)
_POSITIVE_INT_SCHEMA: dict[str, Any] = {"type": "integer", "minimum": 1}

_OUTPUT_SOURCE_POLICIES: Mapping[ContractIdentity, OutputSourcePolicy] = (
    MappingProxyType(
        {
            _REIMB_CREATE_AND_SUBMIT: OutputSourcePolicy(
                identity=_REIMB_CREATE_AND_SUBMIT,
                verifier_id="ver_hub_in_process",
                verifier_version="1.0.0",
                allowed_evidence_refs=frozenset(
                    {"evidence:hub:in_process:verified"}
                ),
                fields={
                    "claim_id": OutputFieldPolicy(
                        field_name="claim_id",
                        classification="internal",
                        schema=_POSITIVE_INT_SCHEMA,
                    )
                },
                extract_facts=_extract_reimbursement_claim_facts,
            )
        }
    )
)

_OUTPUT_TRANSFER_RULES: Mapping[
    tuple[ContractIdentity, str, ContractIdentity, str], OutputTransferRule
] = MappingProxyType(
    {
        (_REIMB_CREATE_AND_SUBMIT, "claim_id", _REIMB_READ, "claim_id"): (
            OutputTransferRule(
                source=_REIMB_CREATE_AND_SUBMIT,
                source_field="claim_id",
                target=_REIMB_READ,
                target_field="claim_id",
                classification="internal",
                schema=_POSITIVE_INT_SCHEMA,
            )
        )
    }
)


def get_output_source_policy(
    identity: ContractIdentity,
) -> OutputSourcePolicy | None:
    """Return the trusted output source policy for ``identity``, or ``None``."""
    return _OUTPUT_SOURCE_POLICIES.get(identity)


def get_output_transfer_rule(
    *,
    source: ContractIdentity,
    source_field: str,
    target: ContractIdentity,
    target_field: str,
) -> OutputTransferRule | None:
    """Return the trusted cross-step transfer rule, or ``None``."""
    return _OUTPUT_TRANSFER_RULES.get((source, source_field, target, target_field))
