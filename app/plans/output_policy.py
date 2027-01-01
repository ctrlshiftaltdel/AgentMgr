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
from app.dispatch.contracts import (
    EVIDENCE_REF_PATTERN,
    TEST_DOUBLE_EVIDENCE_PREFIX,
    EvidenceProvenance,
)
from app.dispatch.fakes.finance import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
)
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.expense.money import quantize, sum_amounts, to_decimal
from app.governance.policies import (
    DATA_CLASSIFICATIONS,
    MAX_SAFE_INTEGER,
    payload_hash,
)
from app.governance.principal import principal_ref
from app.plans.handoffs import (
    ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
    ARCHIVE_VERIFICATION_CONTRACT_V1,
    validate_archive_handoff_proof,
)
from app.plans.models import OnlineHandoff
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt
from app.tasks.sealed_payload import payload_intact

__all__ = [
    "STEP_OUTPUT_SCHEMA_VERSION",
    "NEXTCLOUD_ARCHIVE_ADAPTER_ID",
    "NEXTCLOUD_ARCHIVE_ADAPTER_VERSION",
    "NEXTCLOUD_ARCHIVE_VERIFIER_ID",
    "NEXTCLOUD_ARCHIVE_VERIFIER_VERSION",
    "NEXTCLOUD_ARCHIVE_WRITE_IDENTITY",
    "NEXTCLOUD_ARCHIVE_WRITE_OPERATION",
    "ContractIdentity",
    "OutputFieldPolicy",
    "OutputReference",
    "OutputSourcePolicy",
    "OutputTransferRule",
    "assert_safe_output_field_name",
    "check_schema_compatibility",
    "compute_step_output_hash",
    "derive_producer_output_fields",
    "extract_output_references",
    "get_output_source_policy",
    "get_output_transfer_rule",
    "is_output_ref_object",
    "nextcloud_archive_service_declaration",
    "nextcloud_archive_write_capability_declaration",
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
_ALLOWED_INTEGER_SCHEMA_KEYS: frozenset[str] = frozenset(
    {"type", "minimum", "maximum", "enum"}
)
_REIMB_ALLOWED_BUSINESS_KEYS: frozenset[str] = frozenset({"currency", "lines"})
_REIMB_ALLOWED_LINE_KEYS: frozenset[str] = frozenset(
    {
        "expense_date",
        "category_id",
        "cost_center_id",
        "description",
        "amount",
        "tax_amount",
    }
)

# --- P4-4 Nextcloud archive output source (Issue #204) ------------------------

NEXTCLOUD_ARCHIVE_ADAPTER_ID = "internal.nextcloud_archive"
NEXTCLOUD_ARCHIVE_ADAPTER_VERSION = "1.0.0"
NEXTCLOUD_ARCHIVE_WRITE_OPERATION = "archive.files_create"
NEXTCLOUD_ARCHIVE_VERIFIER_ID = "ver_nextcloud_b2"
NEXTCLOUD_ARCHIVE_VERIFIER_VERSION = "1.0.0"
_NEXTCLOUD_ARCHIVE_TOOL_CONTRACT_ID = "nextcloud.files.create"
_NEXTCLOUD_ARCHIVE_TOOL_CONTRACT_VERSION = "1.4.0"
_NEXTCLOUD_WRITE_RESULT_REF_PATTERN = re.compile(
    r"^result_(?P<digest>[0-9a-f]{32})-(?P<attempt>[1-9][0-9]*)$"
)
_NEXTCLOUD_WRITE_EVIDENCE_REF_PATTERN = re.compile(
    r"^evidence:nextcloud:write:(?P<digest>[0-9a-f]{32})-(?P<attempt>[1-9][0-9]*)$"
)
_NEXTCLOUD_FILE_ID_SCHEMA: dict[str, Any] = {"type": "string"}
_ARCHIVE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")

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

# Mirror of the online-handoff B2 write payload contract (handoffs
# _WRITE_PAYLOAD_KEYS): production archive write tasks are dispatched with
# this envelope, verified end to end by the handoff chain before output
# issuance re-reads them.
_B2_WRITE_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "tool_name",
        "capability",
        "confirm",
        "plan_state",
        "arguments",
        "goal",
        "resource_scope",
        "requested_capabilities",
        "execution_mode",
        "attempt",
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
    return type(value) is int


def _safe_payload_hash(value: Any, *, step_id: str, reason: str) -> str:
    if not isinstance(value, Mapping) or not all(isinstance(k, str) for k in value):
        raise TaskError(
            "payload_hash_mismatch",
            "payload mapping is malformed",
            context={"reason": reason, "step_id": step_id},
        )
    try:
        return payload_hash(dict(value))
    except (TypeError, ValueError) as exc:
        raise TaskError(
            "payload_hash_mismatch",
            "payload mapping is not canonically serializable",
            context={"reason": reason, "step_id": step_id},
        ) from exc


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
        if (
            not isinstance(self.classification, str)
            or self.classification not in DATA_CLASSIFICATIONS
        ):
            raise ValueError(f"invalid classification: {self.classification!r}")
        if (
            not isinstance(self.schema, Mapping)
            or not all(isinstance(k, str) for k in self.schema)
            or "type" not in self.schema
        ):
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
    allowed_provenances: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                EvidenceProvenance.INTERNAL_PRODUCTION.value,
                EvidenceProvenance.REAL_UPSTREAM.value,
            }
        )
    )
    verify_result_ref: Callable[[str, Mapping[str, Any], str], None] | None = None
    evidence_ref_matcher: Callable[[str], bool] | None = None

    def __post_init__(self) -> None:
        if self.evidence_ref_matcher is not None and not callable(
            self.evidence_ref_matcher
        ):
            raise ValueError("evidence_ref_matcher must be callable")
        invalid_static_refs = any(
            not isinstance(ref, str)
            or not EVIDENCE_REF_PATTERN.fullmatch(ref)
            or ref.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
            for ref in self.allowed_evidence_refs
        )
        if (
            not self.allowed_evidence_refs and self.evidence_ref_matcher is None
        ) or invalid_static_refs:
            raise ValueError(
                "allowed_evidence_refs must contain valid non-test_double refs "
                "unless a callable evidence_ref_matcher is configured"
            )
        if (
            not self.allowed_provenances
            or EvidenceProvenance.TEST_DOUBLE.value in self.allowed_provenances
        ):
            raise ValueError(
                "allowed_provenances must be non-empty and exclude test_double"
            )
        if not self.fields:
            raise ValueError("output source policy must declare at least one field")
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
        if (
            not isinstance(self.classification, str)
            or self.classification not in DATA_CLASSIFICATIONS
        ):
            raise ValueError(f"invalid classification: {self.classification!r}")
        if (
            not isinstance(self.schema, Mapping)
            or not all(isinstance(k, str) for k in self.schema)
            or "type" not in self.schema
        ):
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
    if not isinstance(classification, str) or classification not in DATA_CLASSIFICATIONS:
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
    if not isinstance(declared_root_schema, Mapping) or not all(
        isinstance(k, str) for k in declared_root_schema
    ):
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
    if (
        not isinstance(props, Mapping)
        or not all(isinstance(k, str) for k in props)
        or field_name not in props
    ):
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
    if not isinstance(prop_schema, Mapping) or not all(
        isinstance(k, str) for k in prop_schema
    ):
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
    _scan_no_nested_refs(prop_schema, path=f"{schema_label}.{field_name}", depth=1)
    if not isinstance(expected_schema, Mapping) or not all(
        isinstance(k, str) for k in expected_schema
    ):
        raise TaskError(
            "tool_contract_mismatch",
            f"expected {schema_label} policy for '{field_name}' is invalid",
            context={
                "reason": "schema_policy_invalid",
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
        extra_keys = set(prop_schema.keys()) - _ALLOWED_INTEGER_SCHEMA_KEYS
        if extra_keys:
            raise TaskError(
                "tool_contract_mismatch",
                f"published {schema_label} field '{field_name}' contains illegal schema keys",
                context={
                    "reason": "schema_field_illegal",
                    "schema": schema_label,
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        act_min = prop_schema.get("minimum")
        if "minimum" in prop_schema and (
            not _is_strict_int(act_min) or abs(act_min) > MAX_SAFE_INTEGER
        ):
            raise TaskError(
                "tool_contract_mismatch",
                f"published {schema_label} field '{field_name}' minimum is invalid",
                context={
                    "reason": "schema_minimum_invalid",
                    "schema": schema_label,
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "minimum" in expected_schema:
            exp_min = expected_schema["minimum"]
            if (
                not _is_strict_int(exp_min)
                or not _is_strict_int(act_min)
                or act_min < exp_min
            ):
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
        act_max = prop_schema.get("maximum")
        if "maximum" in prop_schema and (
            not _is_strict_int(act_max) or abs(act_max) > MAX_SAFE_INTEGER
        ):
            raise TaskError(
                "tool_contract_mismatch",
                f"published {schema_label} field '{field_name}' maximum is invalid",
                context={
                    "reason": "schema_maximum_invalid",
                    "schema": schema_label,
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if (
            _is_strict_int(act_min)
            and _is_strict_int(act_max)
            and act_max < act_min
        ):
            raise TaskError(
                "tool_contract_mismatch",
                f"published {schema_label} field '{field_name}' maximum is below minimum",
                context={
                    "reason": "schema_bounds_invalid",
                    "schema": schema_label,
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if "maximum" in expected_schema:
            exp_max = expected_schema["maximum"]
            if act_max is not None and (
                not _is_strict_int(exp_max)
                or not _is_strict_int(act_max)
                or act_max > exp_max
            ):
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
    if not isinstance(schema, Mapping) or not all(
        isinstance(k, str) for k in schema
    ):
        raise TaskError(
            "tool_contract_mismatch",
            f"invalid output field schema for '{field_name}'",
            context={
                "reason": "schema_field_invalid",
                "field": field_name,
                "step_id": step_id,
            },
        )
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
        if "minimum" in schema:
            min_bound = schema["minimum"]
            if not _is_strict_int(min_bound):
                raise TaskError(
                    "tool_contract_mismatch",
                    f"schema minimum for '{field_name}' is invalid",
                    context={
                        "reason": "schema_minimum_invalid",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
            if value < min_bound:
                raise TaskError(
                    "payload_hash_mismatch",
                    f"output field '{field_name}' violates schema minimum",
                    context={
                        "reason": "output_value_bound_mismatch",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
        if "maximum" in schema:
            max_bound = schema["maximum"]
            if not _is_strict_int(max_bound):
                raise TaskError(
                    "tool_contract_mismatch",
                    f"schema maximum for '{field_name}' is invalid",
                    context={
                        "reason": "schema_maximum_invalid",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
            if value > max_bound:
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
        if "minLength" in schema:
            min_len = schema["minLength"]
            if not _is_strict_int(min_len) or min_len < 0:
                raise TaskError(
                    "tool_contract_mismatch",
                    f"schema minLength for '{field_name}' is invalid",
                    context={
                        "reason": "schema_field_invalid",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
            if len(value) < min_len:
                raise TaskError(
                    "payload_hash_mismatch",
                    f"output field '{field_name}' violates schema minLength",
                    context={
                        "reason": "output_value_bound_mismatch",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
        if "maxLength" in schema:
            max_len = schema["maxLength"]
            if not _is_strict_int(max_len) or max_len < 0:
                raise TaskError(
                    "tool_contract_mismatch",
                    f"schema maxLength for '{field_name}' is invalid",
                    context={
                        "reason": "schema_field_invalid",
                        "field": field_name,
                        "step_id": step_id,
                    },
                )
            if len(value) > max_len:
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
        if not isinstance(value, Mapping) or not all(
            isinstance(k, str) for k in value
        ):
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
    if "enum" in schema:
        enum_vals = schema["enum"]
        if not isinstance(enum_vals, (list, tuple)) or not enum_vals:
            raise TaskError(
                "tool_contract_mismatch",
                f"schema enum for '{field_name}' is invalid",
                context={
                    "reason": "schema_enum_invalid",
                    "field": field_name,
                    "step_id": step_id,
                },
            )
        if not any(
            type(value) is type(cand) and value == cand for cand in enum_vals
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
    if (
        not isinstance(evidence_refs, (list, tuple))
        or not all(isinstance(item, str) for item in evidence_refs)
        or not isinstance(output_schema, Mapping)
        or not all(isinstance(k, str) for k in output_schema)
        or not isinstance(classifications, Mapping)
        or not all(isinstance(k, str) for k in classifications)
        or not isinstance(values_json, Mapping)
        or not all(isinstance(k, str) for k in values_json)
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "StepOutput hash inputs are malformed",
            context={"reason": "step_output_malformed", "step_id": step_id},
        )
    return _safe_payload_hash(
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
        },
        step_id=step_id,
        reason="step_output_malformed",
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


def _verify_reimbursement_result_ref_binding(
    result_ref: str,
    values_json: Mapping[str, Any],
    step_id: str,
) -> None:
    """Ensure ``result_ref`` strictly matches the snapshot's positive integer ``claim_id``."""
    if not isinstance(result_ref, str):
        raise TaskError(
            "evidence_missing",
            "reimbursement result_ref must be a string",
            context={"reason": "result_ref_invalid", "step_id": step_id},
        )
    match = _REIMB_RESULT_REF_RE.fullmatch(result_ref)
    if match is None:
        raise TaskError(
            "evidence_missing",
            "reimbursement result_ref does not identify a positive integer claim_id",
            context={"reason": "result_ref_invalid", "step_id": step_id},
        )
    bound_claim_id = int(match.group(1))
    if bound_claim_id > MAX_SAFE_INTEGER:
        raise TaskError(
            "evidence_missing",
            "reimbursement result_ref claim_id exceeds safe integer range",
            context={"reason": "result_ref_invalid", "step_id": step_id},
        )
    if not isinstance(values_json, Mapping) or set(values_json.keys()) != {"claim_id"}:
        raise TaskError(
            "policy_denied",
            "reimbursement StepOutput values must contain only claim_id",
            context={"reason": "step_output_keys_mismatch", "step_id": step_id},
        )
    claim_id = values_json.get("claim_id")
    if not _is_strict_int(claim_id) or claim_id != bound_claim_id:
        raise TaskError(
            "payload_hash_mismatch",
            "StepOutput claim_id does not match bound result_ref",
            context={
                "reason": "step_output_result_ref_mismatch",
                "step_id": step_id,
            },
        )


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
    if set(requested_fields) != {"claim_id"}:
        raise TaskError(
            "policy_denied",
            "only claim_id may be verified for internal.reimbursement",
            context={"reason": "output_field_not_authorized", "step_id": step.step_id},
        )
    if not isinstance(result_ref, str):
        raise TaskError(
            "evidence_missing",
            "reimbursement result_ref must be a string",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )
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
        or not all(isinstance(k, str) for k in raw_payload["business_content"])
        or set(raw_payload["plan_context"].keys()) != _PLAN_CONTEXT_KEYS
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the plan envelope schema",
            context={"reason": "task_payload_invalid", "step_id": step.step_id},
        )
    if task.payload_hash != _safe_payload_hash(
        raw_payload, step_id=step.step_id, reason="task_payload_invalid"
    ):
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
    if _safe_payload_hash(
        raw_payload["plan_context"],
        step_id=step.step_id,
        reason="task_plan_context_mismatch",
    ) != _safe_payload_hash(
        expected_plan_ctx,
        step_id=step.step_id,
        reason="task_plan_context_mismatch",
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task plan_context does not match plan step",
            context={"reason": "task_plan_context_mismatch", "step_id": step.step_id},
        )
    biz = raw_payload["business_content"]
    unknown_biz = set(biz.keys()) - _REIMB_ALLOWED_BUSINESS_KEYS
    if unknown_biz:
        raise TaskError(
            "required_input_missing",
            "task business_content contains unsupported keys",
            context={"reason": "claim_input_invalid", "field": "business_content"},
        )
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
        if not isinstance(item, Mapping) or not all(isinstance(k, str) for k in item):
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}] must be a mapping",
                context={"reason": "claim_input_invalid", "field": f"lines[{idx}]"},
            )
        if set(item.keys()) - _REIMB_ALLOWED_LINE_KEYS:
            raise TaskError(
                "required_input_missing",
                f"lines[{idx}] contains unsupported keys",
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
    _verify_reimbursement_result_ref_binding(result_ref, verified, step.step_id)
    return {name: verified[name] for name in requested_fields}


def _is_nextcloud_write_evidence_ref(ref: str) -> bool:
    """Accept only governed B2 write evidence refs for the archive source.

    Matches the dynamic evidence:nextcloud:write:digest32-attempt refs minted
    by the B2 write call plan; start/stop, read-back, and test-double evidence
    refs never match.
    """
    return isinstance(ref, str) and (
        _NEXTCLOUD_WRITE_EVIDENCE_REF_PATTERN.fullmatch(ref) is not None
    )


def _verify_nextcloud_file_id_binding(
    result_ref: str,
    values_json: Mapping[str, Any],
    step_id: str,
) -> None:
    '''Validate the immutable file_id snapshot against the write binding.'''
    if not isinstance(result_ref, str):
        raise TaskError(
            "evidence_missing",
            "archive result_ref must be a string",
            context={"reason": "result_ref_invalid", "step_id": step_id},
        )
    if _NEXTCLOUD_WRITE_RESULT_REF_PATTERN.fullmatch(result_ref) is None:
        raise TaskError(
            "evidence_missing",
            "archive result_ref does not identify a verified write digest",
            context={"reason": "result_ref_invalid", "step_id": step_id},
        )
    if not isinstance(values_json, Mapping) or set(values_json.keys()) != {
        "file_id"
    }:
        raise TaskError(
            "policy_denied",
            "Nextcloud archive StepOutput values must contain only file_id",
            context={"reason": "step_output_keys_mismatch", "step_id": step_id},
        )
    file_id = values_json.get("file_id")
    if not isinstance(file_id, str) or _ARCHIVE_FILE_ID_RE.fullmatch(file_id) is None:
        raise TaskError(
            "payload_hash_mismatch",
            "StepOutput file_id is not a verified archive identity",
            context={
                "reason": "step_output_file_id_invalid",
                "step_id": step_id,
            },
        )


def _extract_nextcloud_archive_file_facts(
    session: Session,
    plan: Any,
    step: Any,
    task: Any,
    result_ref: str,
    requested_fields: tuple[str, ...],
) -> dict[str, Any]:
    '''Verify archive read-back facts from DB rows only (P4-4 / Issue #204).

    The file_id comes from the explicit versioned synthetic-verifier proof of
    the handoff read-back task, compared against the server-locked write
    intent and pre-write upload evidence.  It is never derived from the write
    digest, and the read-back fact is never accepted as self-authoritative.
    The write digest only binds this task to its governed write call.  The
    verifier never reads raw adapter output and performs no I/O.
    '''
    if tuple(requested_fields) != ("file_id",):
        raise TaskError(
            "policy_denied",
            "only file_id may be verified for the Nextcloud archive source",
            context={
                "reason": "output_field_not_authorized",
                "step_id": step.step_id,
            },
        )
    if not isinstance(result_ref, str):
        raise TaskError(
            "evidence_missing",
            "archive result_ref must be a string",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )
    match = _NEXTCLOUD_WRITE_RESULT_REF_PATTERN.fullmatch(result_ref)
    if match is None:
        raise TaskError(
            "evidence_missing",
            "archive result_ref does not identify a verified write digest",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )
    digest = match.group("digest")
    attempt = int(match.group("attempt"))
    if task.attempt != attempt:
        raise TaskError(
            "payload_hash_mismatch",
            "result_ref attempt does not match the succeeded attempt",
            context={
                "reason": "result_ref_attempt_mismatch",
                "step_id": step.step_id,
            },
        )

    raw_payload = task.payload
    if (
        not isinstance(raw_payload, Mapping)
        or set(raw_payload.keys()) != _B2_WRITE_PAYLOAD_KEYS
        or raw_payload.get("confirm") is not True
        or raw_payload.get("attempt") != task.attempt
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the handoff write envelope",
            context={"reason": "task_payload_invalid", "step_id": step.step_id},
        )
    expected_cap = f"{step.tool_contract_id}@{step.tool_contract_version}"
    raw_args = raw_payload.get("arguments")
    business_args = (
        {
            key: value
            for key, value in raw_args.items()
            if key not in {"confirm", "plan_state"}
        }
        if isinstance(raw_args, Mapping) and all(isinstance(k, str) for k in raw_args)
        else None
    )
    if (
        raw_payload.get("tool_name") != step.action_id
        or raw_payload.get("capability") != expected_cap
        or business_args is None
        or payload_hash(dict(business_args))
        != payload_hash(dict(step.argument_template))
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "write task business arguments do not match the plan step",
            context={"reason": "task_payload_invalid", "step_id": step.step_id},
        )
    if not payload_intact(task):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload_hash does not match task payload",
            context={
                "reason": "task_payload_hash_mismatch",
                "step_id": step.step_id,
            },
        )

    raw_result = task.result if isinstance(task.result, Mapping) else {}
    evidence_match = None
    raw_refs = raw_result.get("evidence_refs")
    if isinstance(raw_refs, list):
        for raw_ref in raw_refs:
            if not isinstance(raw_ref, str):
                continue
            candidate = _NEXTCLOUD_WRITE_EVIDENCE_REF_PATTERN.fullmatch(raw_ref)
            if candidate is not None:
                evidence_match = candidate
                break
    if (
        evidence_match is None
        or evidence_match.group("digest") != digest
        or int(evidence_match.group("attempt")) != attempt
    ):
        raise TaskError(
            "evidence_missing",
            "write evidence_ref does not bind the verified result_ref digest",
            context={"reason": "result_ref_invalid", "step_id": step.step_id},
        )

    handoff = session.scalars(
        select(OnlineHandoff)
        .where(
            OnlineHandoff.company_id == plan.company_id,
            OnlineHandoff.plan_id == plan.plan_id,
            OnlineHandoff.revision == plan.revision,
            OnlineHandoff.step_row_id == step.id,
            OnlineHandoff.status == "COMPLETED",
            OnlineHandoff.task_id == task.task_id,
            OnlineHandoff.readback_task_id.is_not(None),
            OnlineHandoff.readback_call_id.is_not(None),
            OnlineHandoff.readback_step_row_id.is_not(None),
        )
        .limit(1)
    ).first()
    if handoff is None:
        raise TaskError(
            "evidence_missing",
            "archive read-back handoff is not attached, verified, and settled",
            context={"reason": "readback_not_verified", "step_id": step.step_id},
        )

    if (
        handoff.company_id != plan.company_id
        or handoff.requester_principal_id != plan.requester_principal_id
    ):
        raise TaskError(
            "evidence_missing",
            "archive handoff is outside the plan organization or requester",
            context={"reason": "readback_not_verified", "step_id": step.step_id},
        )
    readback_task = session.scalar(
        select(Task).where(Task.task_id == handoff.readback_task_id)
    )
    if (
        readback_task is None
        or readback_task.company_id != plan.company_id
        or readback_task.requester_principal_id != plan.requester_principal_id
        or readback_task.state != "succeeded"
        or readback_task.attempt < 1
        or not isinstance(readback_task.result, Mapping)
    ):
        raise TaskError(
            "evidence_missing",
            "verified read-back task is missing or not succeeded",
            context={"reason": "readback_not_verified", "step_id": step.step_id},
        )
    readback_result = readback_task.result
    readback_verification = readback_result.get("verification")
    if (
        readback_result.get("outcome") != "passed"
        or readback_result.get("all_criteria_passed") is not True
        or readback_result.get("is_test_double") is not False
        or not isinstance(readback_verification, Mapping)
        or readback_verification.get("result") != "passed"
        or readback_verification.get("verifier_id")
        != NEXTCLOUD_ARCHIVE_VERIFIER_ID
        or readback_verification.get("verifier_version")
        != NEXTCLOUD_ARCHIVE_VERIFIER_VERSION
    ):
        raise TaskError(
            "evidence_missing",
            "read-back task lacks verified B2 read-back evidence",
            context={"reason": "readback_not_verified", "step_id": step.step_id},
        )
    readback_attempt = session.scalar(
        select(TaskAttempt)
        .where(
            TaskAttempt.task_id == readback_task.task_id,
            TaskAttempt.attempt_number == readback_task.attempt,
        )
        .execution_options(populate_existing=True)
    )
    if (
        readback_attempt is None
        or readback_attempt.state != "succeeded"
        or readback_attempt.ended_at is None
        or not readback_attempt.stop_confirmed
        or (
            readback_attempt.call_id is not None
            and readback_attempt.call_id != handoff.readback_call_id
        )
        or readback_attempt.result_ref != readback_result.get("result_ref")
    ):
        raise TaskError(
            "evidence_missing",
            "verified read-back attempt does not bind the handoff read-back call",
            context={"reason": "readback_not_verified", "step_id": step.step_id},
        )
    file_id = validate_archive_handoff_proof(session, handoff=handoff)
    if _ARCHIVE_FILE_ID_RE.fullmatch(file_id) is None:
        raise TaskError(
            "evidence_missing",
            "read-back file identity is not a valid upstream identifier",
            context={"reason": "readback_file_id_invalid", "step_id": step.step_id},
        )

    return {"file_id": file_id}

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

_NEXTCLOUD_ARCHIVE_WRITE = ContractIdentity(
    adapter_id=NEXTCLOUD_ARCHIVE_ADAPTER_ID,
    adapter_version=NEXTCLOUD_ARCHIVE_ADAPTER_VERSION,
    internal_operation=NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
    tool_contract_id=_NEXTCLOUD_ARCHIVE_TOOL_CONTRACT_ID,
    tool_contract_version=_NEXTCLOUD_ARCHIVE_TOOL_CONTRACT_VERSION,
)
NEXTCLOUD_ARCHIVE_WRITE_IDENTITY = _NEXTCLOUD_ARCHIVE_WRITE

# Deliberately absent from the registry: the finance voucher-draft test double
# emits TEST_DOUBLE provenance evidence, which can never anchor a StepOutput
# snapshot or a transfer edge; its draft read-back must use business keys.
_FINANCE_VOUCHER_DRAFT_CREATE = ContractIdentity(
    adapter_id=FAKE_FINANCE_ADAPTER_ID,
    adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
    internal_operation="voucher_draft.create",
    tool_contract_id="finance.voucher_draft.create",
    tool_contract_version="1.0.0",
)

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
                allowed_provenances=frozenset(
                    {EvidenceProvenance.INTERNAL_PRODUCTION.value}
                ),
                verify_result_ref=_verify_reimbursement_result_ref_binding,
            ),
            _NEXTCLOUD_ARCHIVE_WRITE: OutputSourcePolicy(
                identity=_NEXTCLOUD_ARCHIVE_WRITE,
                verifier_id=NEXTCLOUD_ARCHIVE_VERIFIER_ID,
                verifier_version=NEXTCLOUD_ARCHIVE_VERIFIER_VERSION,
                allowed_evidence_refs=frozenset(),
                evidence_ref_matcher=_is_nextcloud_write_evidence_ref,
                fields={
                    "file_id": OutputFieldPolicy(
                        field_name="file_id",
                        classification="internal",
                        schema=dict(_NEXTCLOUD_FILE_ID_SCHEMA),
                    )
                },
                extract_facts=_extract_nextcloud_archive_file_facts,
                allowed_call_roles=frozenset({"primary_write"}),
                allowed_provenances=frozenset(
                    {EvidenceProvenance.REAL_UPSTREAM.value}
                ),
                verify_result_ref=_verify_nextcloud_file_id_binding,
            ),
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
        ),
        (
            _NEXTCLOUD_ARCHIVE_WRITE,
            "file_id",
            _FINANCE_VOUCHER_DRAFT_CREATE,
            "invoice_file_id",
        ): OutputTransferRule(
            source=_NEXTCLOUD_ARCHIVE_WRITE,
            source_field="file_id",
            target=_FINANCE_VOUCHER_DRAFT_CREATE,
            target_field="invoice_file_id",
            classification="internal",
            schema=dict(_NEXTCLOUD_FILE_ID_SCHEMA),
        ),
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


def nextcloud_archive_service_declaration(service_key: str) -> dict[str, Any]:
    """Service declaration overrides for the in-process archive output source.

    Seed the dispatch service with exactly this identity so the published
    contract resolves to the registered Nextcloud archive write policy.
    """
    if not isinstance(service_key, str) or not service_key.strip():
        raise TaskError(
            "required_input_missing",
            "service_key must be a non-empty string",
            context={"field": "service_key"},
        )
    return {
        "service_key": service_key,
        "name": "Nextcloud Archive Source",
        "transport_protocol": "internal_in_process",
        "driver_kind": "internal_in_process",
        "internal_adapter_id": NEXTCLOUD_ARCHIVE_ADAPTER_ID,
        "internal_adapter_version": NEXTCLOUD_ARCHIVE_ADAPTER_VERSION,
        "auth_mode": "none",
    }


def nextcloud_archive_write_capability_declaration() -> dict[str, Any]:
    """Capability declaration overrides for the archive write (file_id producer).

    Merge into the catalog capability declaration so the published contract
    declares exactly the file_id output the server policy authorizes.  The
    connector registry used at publish and gate time must also declare the
    archive operations for the adapter identity above.
    """
    return {
        "internal_operation": NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "invoice_file": {"type": "string"},
                "confirm": {"type": "boolean"},
                "plan_state": {"type": "string"},
            },
            "required": ["path", "invoice_file"],
            "additionalProperties": False,
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "file_id": dict(_NEXTCLOUD_FILE_ID_SCHEMA),
            },
            "required": ["file_id"],
        },
        "hooks": {
            "idempotency": {
                "strategy": "key_fields",
                "fields": ["path", "invoice_file"],
            },
            "reconciliation": {"strategy": "record_lookup"},
            "verification": {
                "strategy": "synthetic_independent_verifier",
                "contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
                "source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
            },
        },
        "risk": {"level": "medium", "side_effects": ["write"]},
    }


def derive_producer_output_fields(
    argument_templates: Mapping[str, Any],
) -> dict[str, tuple[str, ...]]:
    """Derive producer allowed_output_fields from downstream references.

    Scans every step argument template for strict source_step/output_field
    references and maps each referenced source step to the sorted tuple of
    consumed output fields.  Pure server-side helper for plan expansion;
    clients never declare outputs themselves.
    """
    if not isinstance(argument_templates, Mapping):
        raise TaskError(
            "required_input_missing",
            "argument_templates must be a mapping",
            context={"field": "argument_templates"},
        )
    produced: dict[str, set[str]] = {}
    for step_id, template in argument_templates.items():
        if not isinstance(template, Mapping):
            continue
        for ref in extract_output_references(dict(template)):
            if ref.source_step != step_id and ref.source_step in argument_templates:
                produced.setdefault(ref.source_step, set()).add(ref.output_field)
    return {
        step_id: tuple(sorted(fields))
        for step_id, fields in sorted(produced.items())
    }
