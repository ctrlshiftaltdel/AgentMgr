"""Connector execution contracts for the dispatch registry (P1H-2 / P1H-3 / P2-1).

Only static, pre-registered internal adapters may be referenced by
``internal_in_process`` catalog entries.  Identifiers are strictly restricted
to lowercase dotted segments (and SemVer for versions) so arbitrary Python
module import paths, file paths, or dynamic expressions can never pass
validation.

Phase 2 (P2-1) extends this module with the unified single-step connector
execution contract:
* normalized invocation input (:class:`ConnectorInvocationInput`) with contract
  version/hash validation;
* uniform outcome classification (:class:`ConnectorOutcomeCategory`) aligned
  with ``docs/HUB_EVOLUTION_DESIGN.md`` §5.1;
* side-effect disposition (:class:`SideEffectDisposition`) reserving a clean
  boundary for P2-2 / P2-3 without implementing lease or T55->T65 logic here;
* sanitized evidence (:class:`SanitizedEvidence`) and execution results
  (:class:`ConnectorExecutionResult`) with strict separation between
  ``test_double`` evidence and real-environment evidence
  (:func:`assert_real_environment_evidence`).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol

from sqlalchemy.orm import Session

__all__ = [
    "ADAPTER_ID_PATTERN",
    "ADAPTER_VERSION_PATTERN",
    "ALLOWED_EXECUTION_DRIVERS",
    "EVIDENCE_REF_MAX_LEN",
    "EVIDENCE_REF_PATTERN",
    "LIVE_ACCEPTANCE_OUTCOMES",
    "OPERATION_NAME_PATTERN",
    "SHA256_HEX_PATTERN",
    "TEST_DOUBLE_EVIDENCE_PREFIX",
    "AdapterLookupError",
    "ConnectorExecutionResult",
    "ConnectorInvocationInput",
    "ConnectorOutcomeCategory",
    "EvidenceProvenance",
    "InProcessAdapterContext",
    "InProcessAdapterExecutionError",
    "InProcessAdapterHandler",
    "InProcessAdapterSpec",
    "InProcessExecutionResult",
    "SanitizedEvidence",
    "SideEffectDisposition",
    "TestDoubleEvidenceError",
    "assert_real_environment_evidence",
    "is_live_acceptance_evidence",
    "normalize_evidence_ref",
    "sanitize_evidence_payload",
    "validate_internal_identifier",
    "validate_internal_version",
]

ADAPTER_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
ADAPTER_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
OPERATION_NAME_PATTERN = ADAPTER_ID_PATTERN
SHA256_HEX_PATTERN = re.compile(r"^[a-f0-9]{64}$")
EVIDENCE_REF_MAX_LEN = 137
EVIDENCE_REF_PATTERN = re.compile(r"^evidence:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
TEST_DOUBLE_EVIDENCE_PREFIX = "evidence:test_double:"
_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_EVIDENCE_BODY_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")

ALLOWED_EXECUTION_DRIVERS: frozenset[str] = frozenset(
    {"internal_in_process", "http_template", "mcp_streamable_http"}
)

_FORBIDDEN_FRAGMENTS: tuple[str, ...] = ("/", "\\", ":", "..")

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|passw|pwd|credential|auth|cookie|session|signature|"
    r"verifier|private|csrf|plan_state|bearer|apikey|"
    r"(?:^|[_-])(?:api|access|secret|private|signing|encryption|client|"
    r"session|auth|master|ssh|pem)[_-]?keys?(?:$|[_-])|"
    r"^keys?$)"
)


class ConnectorOutcomeCategory(str, Enum):
    """Uniform connector outcome vocabulary (docs/HUB_EVOLUTION_DESIGN.md §5.1)."""

    ACCEPTED = "ACCEPTED"
    REPORTED_SUCCESS = "REPORTED_SUCCESS"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


LIVE_ACCEPTANCE_OUTCOMES: frozenset[ConnectorOutcomeCategory] = frozenset(
    {
        ConnectorOutcomeCategory.VERIFIED,
        ConnectorOutcomeCategory.REPORTED_SUCCESS,
    }
)


class EvidenceProvenance(str, Enum):
    """Explicit origin class of execution evidence.

    ``TEST_DOUBLE`` evidence is strictly segregated from ``REAL_UPSTREAM`` and
    ``INTERNAL_PRODUCTION`` evidence and can never satisfy live acceptance.
    """

    REAL_UPSTREAM = "real_upstream"
    INTERNAL_PRODUCTION = "internal_production"
    TEST_DOUBLE = "test_double"


class SideEffectDisposition(str, Enum):
    """Side-effect disposition boundary reserved for P2-2 / P2-3 reconciliation."""

    NONE = "NONE"
    PRESENT = "PRESENT"
    UNKNOWN = "UNKNOWN"


class TestDoubleEvidenceError(ValueError):
    """Raised when test-double evidence is presented where real evidence is required."""

    __test__ = False


def validate_internal_identifier(value: Any, *, field: str) -> str:
    """Validate a strict dotted lowercase identifier (no import/path syntax)."""

    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError(f"invalid {field}")
    if any(fragment in value for fragment in _FORBIDDEN_FRAGMENTS):
        raise ValueError(f"invalid {field}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"invalid {field}")
    if not ADAPTER_ID_PATTERN.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def validate_internal_version(value: Any, *, field: str = "version") -> str:
    """Validate a strict SemVer ``MAJOR.MINOR.PATCH`` string."""

    if not isinstance(value, str) or not ADAPTER_VERSION_PATTERN.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def _validate_positive_int(value: Any, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"invalid {field}")
    return value


def _validate_non_empty_str(value: Any, *, field: str, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise ValueError(f"invalid {field}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"invalid {field}")
    return value


def sanitize_evidence_payload(value: Any) -> Any:
    """Recursively strip credential/secret-named keys from evidence metadata."""

    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_RE.search(key_str):
                continue
            cleaned[key_str] = sanitize_evidence_payload(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_evidence_payload(item) for item in value]
    return value


def _freeze_value(value: Any) -> Any:
    """Recursively wrap mappings/lists into immutable views."""

    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return value


def _thaw_value(value: Any) -> Any:
    """Convert frozen MappingProxyType/tuple structures back to plain JSON-safe types."""

    if isinstance(value, Mapping):
        return {str(k): _thaw_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_value(item) for item in value]
    return value


def normalize_evidence_ref(
    raw_ref: str, *, provenance: EvidenceProvenance
) -> str:
    """Normalize and bound an evidence reference according to provenance rules.

    * ``TEST_DOUBLE`` refs are unconditionally prefixed with
      ``evidence:test_double:`` and must carry a non-empty identifier suffix.
    * Non-``TEST_DOUBLE`` refs reject ``evidence:test_double:`` (case-insensitive).
    * Overlong refs (>137 chars) are deterministically truncated with a SHA-256
      digest suffix so they always satisfy :data:`EVIDENCE_REF_PATTERN`.
    """
    if not isinstance(raw_ref, str) or not raw_ref.strip():
        raise ValueError("invalid evidence_ref")
    lowered = raw_ref.lower()
    if provenance is EvidenceProvenance.TEST_DOUBLE:
        if lowered.startswith(TEST_DOUBLE_EVIDENCE_PREFIX):
            suffix = raw_ref[len(TEST_DOUBLE_EVIDENCE_PREFIX) :]
        elif lowered.startswith("evidence:"):
            suffix = raw_ref[len("evidence:") :]
        else:
            suffix = raw_ref
        if not suffix or not _ALNUM_RE.search(suffix):
            raise ValueError(
                "test_double evidence_ref must contain a non-empty identifier"
            )
        if not _EVIDENCE_BODY_RE.fullmatch(suffix):
            raise ValueError("invalid evidence_ref")
        candidate = f"{TEST_DOUBLE_EVIDENCE_PREFIX}{suffix}"
        if len(candidate) > EVIDENCE_REF_MAX_LEN:
            digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:12]
            keep = (
                EVIDENCE_REF_MAX_LEN
                - len(TEST_DOUBLE_EVIDENCE_PREFIX)
                - 1
                - len(digest)
            )
            candidate = f"{TEST_DOUBLE_EVIDENCE_PREFIX}{suffix[:keep]}:{digest}"
    else:
        if lowered.startswith(TEST_DOUBLE_EVIDENCE_PREFIX):
            raise ValueError(
                "non-test_double evidence_ref must not use 'evidence:test_double:' prefix"
            )
        candidate = raw_ref
        if candidate.startswith("evidence:"):
            body = candidate[len("evidence:") :]
            if not body or not _EVIDENCE_BODY_RE.fullmatch(body):
                raise ValueError("invalid evidence_ref")
            if len(candidate) > EVIDENCE_REF_MAX_LEN:
                digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:12]
                keep = EVIDENCE_REF_MAX_LEN - len("evidence:") - 1 - len(digest)
                candidate = f"evidence:{body[:keep]}:{digest}"

    if not EVIDENCE_REF_PATTERN.fullmatch(candidate):
        raise ValueError("invalid evidence_ref")
    return candidate


@dataclass(frozen=True)
class SanitizedEvidence:
    """Sanitized, provenance-tagged execution evidence entry."""

    evidence_ref: str
    provenance: EvidenceProvenance
    is_test_double: bool
    live_acceptance_eligible: bool
    source_adapter_id: str
    source_adapter_version: str
    summary: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_ref, str) or not EVIDENCE_REF_PATTERN.fullmatch(
            self.evidence_ref
        ):
            raise ValueError("invalid evidence_ref")
        if not isinstance(self.provenance, EvidenceProvenance):
            raise ValueError("invalid provenance")
        if not isinstance(self.is_test_double, bool):
            raise ValueError("is_test_double must be a bool")
        if not isinstance(self.live_acceptance_eligible, bool):
            raise ValueError("live_acceptance_eligible must be a bool")
        validate_internal_identifier(
            self.source_adapter_id, field="source_adapter_id"
        )
        validate_internal_version(
            self.source_adapter_version, field="source_adapter_version"
        )

        if self.provenance is EvidenceProvenance.TEST_DOUBLE:
            if not self.is_test_double:
                raise ValueError(
                    "test_double provenance must set is_test_double=True"
                )
            if self.live_acceptance_eligible:
                raise ValueError(
                    "test_double evidence cannot be live_acceptance_eligible"
                )
            if not self.evidence_ref.startswith(TEST_DOUBLE_EVIDENCE_PREFIX):
                raise ValueError(
                    "test_double evidence_ref must start with 'evidence:test_double:'"
                )
            suffix = self.evidence_ref[len(TEST_DOUBLE_EVIDENCE_PREFIX) :]
            if not suffix or not _ALNUM_RE.search(suffix):
                raise ValueError(
                    "test_double evidence_ref must contain a non-empty identifier"
                )
        else:
            if self.is_test_double:
                raise ValueError(
                    "non-test_double provenance must set is_test_double=False"
                )
            if self.evidence_ref.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX):
                raise ValueError(
                    "non-test_double evidence_ref must not use 'evidence:test_double:' prefix"
                )

        if not isinstance(self.summary, Mapping):
            raise ValueError("summary must be a mapping")
        object.__setattr__(
            self,
            "summary",
            _freeze_value(sanitize_evidence_payload(dict(self.summary))),
        )

    def to_audit_dict(self) -> dict[str, Any]:
        """Return strictly non-sensitive audit metadata for this evidence."""
        return {
            "evidence_ref": self.evidence_ref,
            "provenance": self.provenance.value,
            "is_test_double": self.is_test_double,
            "live_acceptance_eligible": self.live_acceptance_eligible,
            "source_adapter_id": self.source_adapter_id,
            "source_adapter_version": self.source_adapter_version,
            "summary": _thaw_value(self.summary),
        }


@dataclass(frozen=True)
class ConnectorInvocationInput:
    """Normalized single-step invocation input verified against catalog contracts."""

    company_id: int
    employee_id: int
    principal_id: str
    task_id: str
    call_id: str
    service_key: str
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str
    driver_kind: str
    operation: str
    payload: Mapping[str, Any]
    operation_key: str | None = None
    request_id: str | None = None

    def __post_init__(self) -> None:
        _validate_positive_int(self.company_id, field="company_id")
        _validate_positive_int(self.employee_id, field="employee_id")
        _validate_non_empty_str(self.principal_id, field="principal_id")
        _validate_non_empty_str(self.task_id, field="task_id")
        _validate_non_empty_str(self.call_id, field="call_id")
        validate_internal_identifier(self.service_key, field="service_key")
        validate_internal_identifier(
            self.tool_contract_id, field="tool_contract_id"
        )
        validate_internal_version(
            self.tool_contract_version, field="tool_contract_version"
        )
        if not isinstance(
            self.tool_contract_hash, str
        ) or not SHA256_HEX_PATTERN.fullmatch(self.tool_contract_hash):
            raise ValueError("invalid tool_contract_hash")
        if (
            not isinstance(self.driver_kind, str)
            or self.driver_kind not in ALLOWED_EXECUTION_DRIVERS
        ):
            raise ValueError("unsupported driver_kind")
        if self.driver_kind == "internal_in_process":
            validate_internal_identifier(self.operation, field="operation")
        else:
            _validate_non_empty_str(self.operation, field="operation")
        if not isinstance(self.payload, Mapping):
            raise ValueError("payload must be a mapping")
        if self.operation_key is not None:
            _validate_non_empty_str(
                self.operation_key, field="operation_key", max_len=255
            )
        if self.request_id is not None:
            _validate_non_empty_str(self.request_id, field="request_id")


@dataclass(frozen=True)
class ConnectorExecutionResult:
    """Unified, sanitized single-step connector execution result."""

    call_id: str
    outcome_category: ConnectorOutcomeCategory
    reason_code: str
    side_effect_disposition: SideEffectDisposition
    evidence_provenance: EvidenceProvenance
    is_test_double: bool
    live_acceptance_eligible: bool
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str
    driver_kind: str
    operation_key: str | None = None
    result_ref: str | None = None
    evidence: tuple[SanitizedEvidence, ...] = ()
    business_state: str | None = None
    business_resource_ref: str | None = None
    output: Mapping[str, Any] = field(default_factory=dict)
    governed_bypass_possible: bool = False

    def __post_init__(self) -> None:
        _validate_non_empty_str(self.call_id, field="call_id")
        if not isinstance(self.outcome_category, ConnectorOutcomeCategory):
            raise ValueError("invalid outcome_category")
        _validate_non_empty_str(self.reason_code, field="reason_code")
        if not isinstance(self.side_effect_disposition, SideEffectDisposition):
            raise ValueError("invalid side_effect_disposition")
        if not isinstance(self.evidence_provenance, EvidenceProvenance):
            raise ValueError("invalid evidence_provenance")
        if not isinstance(self.is_test_double, bool):
            raise ValueError("is_test_double must be a bool")
        if not isinstance(self.live_acceptance_eligible, bool):
            raise ValueError("live_acceptance_eligible must be a bool")
        validate_internal_identifier(
            self.tool_contract_id, field="tool_contract_id"
        )
        validate_internal_version(
            self.tool_contract_version, field="tool_contract_version"
        )
        if not isinstance(
            self.tool_contract_hash, str
        ) or not SHA256_HEX_PATTERN.fullmatch(self.tool_contract_hash):
            raise ValueError("invalid tool_contract_hash")
        if (
            not isinstance(self.driver_kind, str)
            or self.driver_kind not in ALLOWED_EXECUTION_DRIVERS
        ):
            raise ValueError("unsupported driver_kind")

        expected_test_double = (
            self.evidence_provenance is EvidenceProvenance.TEST_DOUBLE
        )
        if self.is_test_double != expected_test_double:
            raise ValueError(
                "is_test_double must match evidence_provenance == TEST_DOUBLE"
            )
        if self.is_test_double and self.live_acceptance_eligible:
            raise ValueError(
                "test_double execution result cannot be live_acceptance_eligible"
            )

        evidence_tuple = tuple(self.evidence)
        for item in evidence_tuple:
            if not isinstance(item, SanitizedEvidence):
                raise ValueError("evidence entries must be SanitizedEvidence")
            if (
                item.provenance is not self.evidence_provenance
                or item.is_test_double != self.is_test_double
            ):
                raise ValueError(
                    "evidence entry provenance must match execution result provenance"
                )
        if self.live_acceptance_eligible:
            if self.outcome_category not in LIVE_ACCEPTANCE_OUTCOMES:
                raise ValueError(
                    "only VERIFIED or REPORTED_SUCCESS results can be live_acceptance_eligible"
                )
            if not evidence_tuple:
                raise ValueError(
                    "live_acceptance_eligible result must include at least one evidence entry"
                )
            if any(not item.live_acceptance_eligible for item in evidence_tuple):
                raise ValueError(
                    "live_acceptance_eligible result requires live-eligible evidence entries"
                )
        object.__setattr__(self, "evidence", evidence_tuple)

        if not isinstance(self.output, Mapping):
            raise ValueError("output must be a mapping")
        object.__setattr__(
            self,
            "output",
            _freeze_value(sanitize_evidence_payload(dict(self.output))),
        )

    @property
    def evidence_refs(self) -> tuple[str, ...]:
        return tuple(item.evidence_ref for item in self.evidence)

    def to_audit_metadata(self) -> dict[str, Any]:
        """Return strictly whitelisted, non-sensitive audit metadata."""
        meta: dict[str, Any] = {
            "call_id": self.call_id,
            "outcome_category": self.outcome_category.value,
            "reason_code": self.reason_code,
            "side_effect_disposition": self.side_effect_disposition.value,
            "evidence_provenance": self.evidence_provenance.value,
            "is_test_double": self.is_test_double,
            "live_acceptance_eligible": self.live_acceptance_eligible,
            "tool_contract_id": self.tool_contract_id,
            "tool_contract_version": self.tool_contract_version,
            "tool_contract_hash": self.tool_contract_hash,
            "driver_kind": self.driver_kind,
            "governed_bypass_possible": bool(self.governed_bypass_possible),
            "evidence_refs": list(self.evidence_refs),
        }
        if self.operation_key is not None:
            meta["operation_key"] = self.operation_key
        if self.result_ref is not None:
            meta["result_ref"] = self.result_ref
        if self.business_state is not None:
            meta["business_state"] = self.business_state
        if self.business_resource_ref is not None:
            meta["business_resource_ref"] = self.business_resource_ref
        return meta


def is_live_acceptance_evidence(
    item: SanitizedEvidence | ConnectorExecutionResult,
) -> bool:
    """Return True only when verified/reported-success evidence originates from a real boundary."""
    if isinstance(item, SanitizedEvidence):
        return (
            not item.is_test_double
            and item.live_acceptance_eligible
            and item.provenance is not EvidenceProvenance.TEST_DOUBLE
            and not item.evidence_ref.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
        )
    if isinstance(item, ConnectorExecutionResult):
        return (
            not item.is_test_double
            and item.live_acceptance_eligible
            and item.evidence_provenance is not EvidenceProvenance.TEST_DOUBLE
            and item.outcome_category in LIVE_ACCEPTANCE_OUTCOMES
            and bool(item.evidence)
            and all(is_live_acceptance_evidence(ev) for ev in item.evidence)
        )
    return False


def assert_real_environment_evidence(
    item: SanitizedEvidence | ConnectorExecutionResult,
) -> None:
    """Fail closed if test-double or non-live-eligible evidence reaches a real-environment gate."""
    if not is_live_acceptance_evidence(item):
        raise TestDoubleEvidenceError(
            "test_double_evidence_not_eligible_for_live_acceptance"
        )


@dataclass(frozen=True)
class InProcessAdapterSpec:
    """Immutable metadata contract for a pre-registered in-process adapter."""

    adapter_id: str
    version: str
    operations: frozenset[str]
    description: str = ""
    evidence_provenance: EvidenceProvenance = EvidenceProvenance.INTERNAL_PRODUCTION

    def __post_init__(self) -> None:
        validate_internal_identifier(self.adapter_id, field="adapter_id")
        validate_internal_version(self.version, field="version")
        if not isinstance(self.operations, (frozenset, set, tuple, list)):
            raise ValueError("operations must be a non-empty collection of strings")
        normalized_ops = frozenset(
            validate_internal_identifier(op, field="operation")
            for op in self.operations
        )
        if not normalized_ops:
            raise ValueError("operations must be non-empty")
        object.__setattr__(self, "operations", normalized_ops)
        if not isinstance(self.description, str):
            raise ValueError("description must be a string")
        if not isinstance(self.evidence_provenance, EvidenceProvenance):
            raise ValueError("evidence_provenance must be an EvidenceProvenance")

    @property
    def is_test_double(self) -> bool:
        return self.evidence_provenance is EvidenceProvenance.TEST_DOUBLE


@dataclass(frozen=True)
class InProcessAdapterContext:
    """Verified invocation context passed to an in-process adapter handler."""

    company_id: int
    employee_id: int
    principal_id: str
    task_id: str
    operation: str
    payload: Mapping[str, Any]
    call_id: str
    request_id: str | None = None
    operation_key: str | None = None
    #: Live scopes of the caller executing now; it may differ from the submitter's token.
    caller_scopes: frozenset[str] | None = None


@dataclass(frozen=True)
class InProcessExecutionResult:
    """Deterministic, structured outcome returned by an in-process adapter."""

    result_ref: str
    evidence_refs: tuple[str, ...]
    business_state: str
    output: Mapping[str, Any]
    business_resource_ref: str | None = None
    outcome_category: ConnectorOutcomeCategory = (
        ConnectorOutcomeCategory.REPORTED_SUCCESS
    )
    reason_code: str = "ok"
    side_effect_disposition: SideEffectDisposition = SideEffectDisposition.PRESENT
    evidence_provenance: EvidenceProvenance | None = None


class AdapterLookupError(LookupError):
    """Raised when adapter/operation lookup or provenance check fails before invocation."""


class InProcessAdapterExecutionError(Exception):
    """Deterministic business, timeout, or unknown error raised by an adapter."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        outcome_category: ConnectorOutcomeCategory = ConnectorOutcomeCategory.FAILED,
        side_effect_disposition: SideEffectDisposition = SideEffectDisposition.NONE,
        evidence_refs: tuple[str, ...] = (),
    ) -> None:
        self.code = code
        self.message = message
        self.outcome_category = outcome_category
        self.side_effect_disposition = side_effect_disposition
        self.evidence_refs = tuple(evidence_refs)
        super().__init__(f"{code}: {message}")


class InProcessAdapterHandler(Protocol):
    """Callable contract for a pre-registered in-process adapter handler."""

    def __call__(
        self, session: Session, context: InProcessAdapterContext
    ) -> InProcessExecutionResult: ...
