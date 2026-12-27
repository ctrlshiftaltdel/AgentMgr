"""Per-attempt side-effect evidence contract (Phase 2 · P2-3).

Implements the tri-state side-effect conclusion vocabulary (``NONE``,
``PRESENT``, ``UNKNOWN``) shared between reconciliation (T55) and retry
authorization (T65):

* ``NONE``    -- proven that the attempt produced no external side effects;
                 requires a closed, stop-confirmed current attempt, a trusted
                 evidence source, non-empty validated evidence references, and
                 no conflicting reconciliation facts;
* ``PRESENT`` -- proven that external side effects occurred; never treated as
                 retry-safe even though ``side_effects_reconciled`` is ``True``;
* ``UNKNOWN`` -- side effects were not proven absent (including stop-only
                 evidence, missing/untrusted source, invalid/conflicting refs,
                 or evidence belonging only to a historical attempt).

Legacy boolean columns/keys (``no_side_effects`` and
``side_effects_reconciled``) are derived strictly as compatibility projections
from the persisted conclusion and never override it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.governance.principal import GovernancePrincipal
from app.tasks import verification
from app.tasks.errors import TaskError

__all__ = [
    "SIDE_EFFECT_CONCLUSIONS",
    "SIDE_EFFECT_NONE",
    "SIDE_EFFECT_PRESENT",
    "SIDE_EFFECT_UNKNOWN",
    "TRUSTED_EVIDENCE_SOURCE_PREFIXES",
    "derive_trusted_evidence_source",
    "evaluate_current_attempt_no_side_effects",
    "is_trusted_evidence_source",
    "normalize_side_effect_conclusion",
    "project_side_effect_booleans",
    "resolve_attempt_side_effect_conclusion",
    "validate_side_effect_evidence_refs",
]

SIDE_EFFECT_NONE = "NONE"
SIDE_EFFECT_PRESENT = "PRESENT"
SIDE_EFFECT_UNKNOWN = "UNKNOWN"

SIDE_EFFECT_CONCLUSIONS: tuple[str, ...] = (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
)

TRUSTED_EVIDENCE_SOURCE_PREFIXES: tuple[str, ...] = (
    "reconciler:",
    "execution_boundary:",
    "verifier:",
    "human_reconciler:",
    "system_recovery:",
    "provider_audit:",
)


def normalize_side_effect_conclusion(value: str | None) -> str:
    """Normalize and validate a side-effect conclusion value."""
    if value is None:
        return SIDE_EFFECT_UNKNOWN
    if not isinstance(value, str):
        raise TaskError(
            "required_input_missing",
            "side_effect_conclusion must be one of NONE, PRESENT, UNKNOWN",
            context={"field": "side_effect_conclusion"},
        )
    normalized = value.strip().upper()
    if normalized not in SIDE_EFFECT_CONCLUSIONS:
        raise TaskError(
            "required_input_missing",
            f"unsupported side_effect_conclusion {value!r}; expected NONE, PRESENT, or UNKNOWN",
            context={"field": "side_effect_conclusion", "value": value},
        )
    return normalized


def is_trusted_evidence_source(source: str | None) -> bool:
    """Return True only when ``source`` names a trusted evidence producer."""
    if not isinstance(source, str):
        return False
    stripped = source.strip()
    if not stripped or len(stripped) > 256:
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in stripped):
        return False
    for prefix in TRUSTED_EVIDENCE_SOURCE_PREFIXES:
        if stripped.startswith(prefix) and len(stripped) > len(prefix):
            return True
    return False


def derive_trusted_evidence_source(
    actor: GovernancePrincipal,
    *,
    prefix: str = "reconciler",
    explicit_source: str | None = None,
) -> str:
    """Validate an explicit trusted source or derive one from the verified actor."""
    if explicit_source is not None:
        if not is_trusted_evidence_source(explicit_source):
            raise TaskError(
                "task_reconcile_evidence_missing",
                "side_effect_evidence_source must identify a trusted evidence producer",
                context={"field": "evidence_source"},
            )
        cleaned = explicit_source.strip()
        if actor.principal_type not in {"service", "runtime"}:
            allowed = {
                f"{prefix}:{actor.principal_id}",
                f"human_reconciler:{actor.principal_id}",
            }
            if cleaned not in allowed:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "non-service actor cannot supply an arbitrary evidence_source",
                    context={"field": "evidence_source"},
                )
        return cleaned
    candidate = f"{prefix}:{actor.principal_id}"
    if not is_trusted_evidence_source(candidate):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "unable to derive a trusted evidence source for actor",
            context={"field": "evidence_source"},
        )
    return candidate


def validate_side_effect_evidence_refs(
    refs: Sequence[str], *, require_non_empty: bool
) -> tuple[str, ...]:
    """Validate side-effect evidence references using the task verification rules."""
    if isinstance(refs, (str, bytes)):
        raise TaskError(
            "evidence_missing",
            "side_effect_evidence_refs must be a sequence of evidence references",
            context={"field": "side_effect_evidence_refs"},
        )
    values = tuple(refs)
    if not values:
        if require_non_empty:
            raise TaskError(
                "evidence_missing",
                "side-effect conclusion requires at least one valid evidence reference",
                context={"field": "side_effect_evidence_refs"},
            )
        return ()
    verification.validate_result_refs(None, values, require_result=False)
    return tuple(dict.fromkeys(values))


def resolve_attempt_side_effect_conclusion(
    *,
    explicit_conclusion: str | None,
    stop_confirmed: bool = False,
    has_valid_evidence: bool = False,
) -> str:
    """Resolve the persisted tri-state conclusion with fail-closed validation.

    ``PRESENT`` and ``NONE`` both require an explicit conclusion and valid
    evidence references; ``NONE`` additionally requires confirmed stop.
    Legacy booleans never promote an omitted conclusion to ``NONE``.
    """
    if explicit_conclusion is None:
        return SIDE_EFFECT_UNKNOWN
    normalized = normalize_side_effect_conclusion(explicit_conclusion)
    if normalized == SIDE_EFFECT_NONE:
        if not stop_confirmed:
            raise TaskError(
                "stop_not_confirmed",
                "NONE side-effect conclusion requires confirmed stop",
                context={"side_effect_conclusion": SIDE_EFFECT_NONE},
            )
        if not has_valid_evidence:
            raise TaskError(
                "evidence_missing",
                "NONE side-effect conclusion requires valid evidence references",
                context={"side_effect_conclusion": SIDE_EFFECT_NONE},
            )
        return SIDE_EFFECT_NONE
    if normalized == SIDE_EFFECT_PRESENT:
        if not has_valid_evidence:
            raise TaskError(
                "evidence_missing",
                "PRESENT side-effect conclusion requires valid evidence references",
                context={"side_effect_conclusion": SIDE_EFFECT_PRESENT},
            )
        return SIDE_EFFECT_PRESENT
    return SIDE_EFFECT_UNKNOWN


def project_side_effect_booleans(conclusion: str) -> tuple[bool, bool]:
    """Return ``(no_side_effects, side_effects_reconciled)`` compatibility booleans.

    ``PRESENT`` projects ``no_side_effects=False, side_effects_reconciled=True``
    so reconciled side-effect presence can never be mistaken for absence.
    """
    normalized = normalize_side_effect_conclusion(conclusion)
    if normalized == SIDE_EFFECT_NONE:
        return True, True
    if normalized == SIDE_EFFECT_PRESENT:
        return False, True
    return False, False


def evaluate_current_attempt_no_side_effects(
    *,
    task_attempt_number: int,
    attempt_row: Any | None,
    result_doc: Mapping[str, Any] | None = None,
    expected_operation_key: str | None = None,
    expected_operation_fingerprint: str | None = None,
    expected_call_id: str | None = None,
    recorded_call_ids: Sequence[str] | None = None,
) -> tuple[bool, str, str | None]:
    """Derive ``(no_side_effects_proven, effective_conclusion, failure_reason)``.

    For ``attempt >= 1``, returns ``(True, "NONE", None)`` **only** when:
    1. ``attempt_row`` exists and ``attempt_row.attempt_number == task_attempt_number``;
    2. ``attempt_row`` is closed (``ended_at is not None``) and ``stop_confirmed``;
    3. ``attempt_row.side_effect_conclusion == "NONE"``;
    4. ``attempt_row.side_effect_evidence_source`` is a trusted source;
    5. ``attempt_row.side_effect_evidence_refs`` is non-empty and valid;
    6. ``result_doc`` does not conflict with ``NONE``;
    7. If bound to a call or business operation, ``call_id``,
       ``side_effect_operation_key``, and ``side_effect_operation_fingerprint``
       strictly match (missing recorded bindings fail closed).

    All missing, stale, untrusted, invalid, or conflicting cases fail closed to
    ``UNKNOWN`` (or ``PRESENT`` when explicitly recorded as ``PRESENT``).
    """
    if task_attempt_number <= 0:
        return True, SIDE_EFFECT_NONE, None

    if attempt_row is None:
        return False, SIDE_EFFECT_UNKNOWN, "attempt_missing"

    if getattr(attempt_row, "attempt_number", None) != task_attempt_number:
        return False, SIDE_EFFECT_UNKNOWN, "attempt_mismatch"

    if (
        getattr(attempt_row, "ended_at", None) is None
        or not bool(getattr(attempt_row, "stop_confirmed", False))
    ):
        return False, SIDE_EFFECT_UNKNOWN, "attempt_not_stopped"

    raw_conclusion = getattr(attempt_row, "side_effect_conclusion", None)
    if not isinstance(raw_conclusion, str):
        return False, SIDE_EFFECT_UNKNOWN, "conclusion_missing"
    conclusion = raw_conclusion.strip().upper()
    if conclusion == SIDE_EFFECT_PRESENT:
        return False, SIDE_EFFECT_PRESENT, "side_effects_present"
    if conclusion != SIDE_EFFECT_NONE:
        return False, SIDE_EFFECT_UNKNOWN, "conclusion_not_none"

    source = getattr(attempt_row, "side_effect_evidence_source", None)
    if not is_trusted_evidence_source(source):
        return False, SIDE_EFFECT_UNKNOWN, "untrusted_evidence_source"

    raw_refs = getattr(attempt_row, "side_effect_evidence_refs", None)
    if not isinstance(raw_refs, Sequence) or isinstance(raw_refs, (str, bytes)):
        return False, SIDE_EFFECT_UNKNOWN, "invalid_evidence_refs"
    try:
        validated_refs = validate_side_effect_evidence_refs(
            raw_refs, require_non_empty=True
        )
    except TaskError:
        return False, SIDE_EFFECT_UNKNOWN, "invalid_evidence_refs"
    if not validated_refs:
        return False, SIDE_EFFECT_UNKNOWN, "invalid_evidence_refs"

    if isinstance(result_doc, Mapping):
        doc_conclusion = result_doc.get("side_effect_conclusion")
        if isinstance(doc_conclusion, str):
            norm_doc = doc_conclusion.strip().upper()
            if norm_doc != SIDE_EFFECT_NONE:
                return False, SIDE_EFFECT_UNKNOWN, "conflicting_result_conclusion"
        if result_doc.get("reconcile_outcome") == "completed":
            return False, SIDE_EFFECT_UNKNOWN, "conflicting_reconcile_outcome"

    recorded_call_id = getattr(attempt_row, "call_id", None)
    if expected_call_id is not None and recorded_call_id != expected_call_id:
        return False, SIDE_EFFECT_UNKNOWN, "call_id_mismatch"
    if recorded_call_ids is not None:
        distinct_calls = {
            cid.strip()
            for cid in recorded_call_ids
            if isinstance(cid, str) and cid.strip()
        }
        if len(distinct_calls) > 1:
            return False, SIDE_EFFECT_UNKNOWN, "multi_call_unreconciled"
        if len(distinct_calls) == 1:
            only_call_id = next(iter(distinct_calls))
            if recorded_call_id != only_call_id:
                return False, SIDE_EFFECT_UNKNOWN, "call_id_mismatch"

    recorded_op_key = getattr(attempt_row, "side_effect_operation_key", None)
    recorded_op_fp = getattr(attempt_row, "side_effect_operation_fingerprint", None)
    if expected_operation_key is not None and recorded_op_key != expected_operation_key:
        return False, SIDE_EFFECT_UNKNOWN, "operation_key_mismatch"
    if (
        expected_operation_fingerprint is not None
        and recorded_op_fp != expected_operation_fingerprint
    ):
        return False, SIDE_EFFECT_UNKNOWN, "operation_fingerprint_mismatch"

    return True, SIDE_EFFECT_NONE, None
