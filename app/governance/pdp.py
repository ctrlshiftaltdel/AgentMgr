"""Deterministic Policy Decision Point (PDP).

Evaluation order is fixed and fail-closed:

1. trusted principal status/assurance;
2. active policy version (missing policy -> deny);
3. hard deny (never overridden by priority, scope or gates);
4. policy rule match and its declared effect;
5. existing RBAC required-permission triples;
6. resource-scope validation and containment;
7. delegation validity/containment;
8. confirmation and approval gates;
9. task binding for authorizing decisions.

Priority is scheduling-only.  It is recorded for audit and can add the stable
``priority_cannot_override_deny`` reason code when a hard denial is attempted,
but it never changes the outcome.

Every decision is persisted to ``governance_decisions`` and emits an audit event
with the actor, policy version and reason codes.  Callers own the transaction
boundary; this module only flushes.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.governance.errors import (
    DECISION_REASON_CODES,
    REASON_CODES,
    GovernanceError,
    PolicyError,
)
from app.governance.models import (
    GovernanceDecisionRecord,
    GovernanceDelegation,
    GovernancePolicyVersion,
)
from app.governance.policies import (
    CAPABILITY_PATTERN,
    DEFAULT_POLICY_SET_ID,
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    EXECUTION_MODES,
    MAX_SAFE_INTEGER,
    RISK_LEVELS,
    PolicyRule,
    canonical_json,
    capability_matches,
    content_hash,
    get_active,
    parse_policy_document,
    rule_satisfies_confirmation_policy,
    scope_is_subset,
    sha256_digest,
    validate_resource_scope,
)
from app.governance.principal import (
    VERIFIED_ASSURANCES,
    GovernancePrincipal,
    audit_actor_id,
    principal_ref,
)
from app.governance.tool_contract import (
    normalize_tool_contract_hash,
    resolve_catalog_confirmation_policy,
    tool_contract_id_is_valid,
    tool_contract_version_is_valid,
)
from app.identity.authorization import effective_permissions

__all__ = [
    "PRIORITY_LEVELS",
    "ApprovalEvidenceVerifier",
    "DenyAllApprovalEvidenceVerifier",
    "EvaluationRequest",
    "GovernanceDecision",
    "decision_document_hash",
    "evaluate",
    "validate_approval_ref",
    "validate_confirmation_ref",
    "verify_decision_document",
]

PRIORITY_LEVELS = frozenset({"low", "normal", "high", "urgent"})
_ESCALATING_PRIORITIES = frozenset({"high", "urgent"})
_ZERO_HASH = "sha256:" + "0" * 64
_POLICY_SET_ID = re.compile(r"^polset_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_NON_AUTHORIZING_TTL_SECONDS = 300
_TASK_ID = re.compile(r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_IDEM_KEY = re.compile(r"^idem_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_CORRELATION_ID = re.compile(r"^corr_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SHA256 = re.compile(r"^sha256:[a-f0-9]{64}$")
_APPROVER_ID = re.compile(r"^(prin|role)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_RESOLVED_PERSON = re.compile(r"^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_DECISION_ID = re.compile(r"^gdec_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_DELEGATION_REF = re.compile(r"^dlg_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_CONFIRMATION_PURPOSES = frozenset(
    {
        "high_impact_action",
        "data_release",
        "irreversible_action",
        "payload_change",
        "manual_override",
    }
)


class ApprovalEvidenceVerifier(Protocol):
    """Trusted resolver for confirmation/approval evidence.

    Issue #78 has no approval store, so the only safe default is
    :class:`DenyAllApprovalEvidenceVerifier`.  A deployment that owns a
    trustworthy store injects a verifier that re-reads the evidence and, for a
    ``role_`` approver, returns the actual person.  A caller-asserted reference
    is never sufficient by itself.
    """

    def verify_confirmation(
        self,
        ref: Mapping[str, Any],
        *,
        principal_id: str,
        payload_hash: str | None,
        now: datetime,
    ) -> bool:
        """Return True only if the confirmation is authentic and unconsumed."""

    def verify_approval(
        self,
        ref: Mapping[str, Any],
        *,
        requester_principal_id: str,
        owner_principal_ids: frozenset[str],
        payload_hash: str | None,
        now: datetime,
    ) -> str | None:
        """Return the resolved person (``prin_*``) or ``None`` if untrusted."""


class DenyAllApprovalEvidenceVerifier:
    """Default verifier: no evidence store exists, so nothing is satisfied."""

    def verify_confirmation(
        self,
        ref: Mapping[str, Any],
        *,
        principal_id: str,
        payload_hash: str | None,
        now: datetime,
    ) -> bool:
        return False

    def verify_approval(
        self,
        ref: Mapping[str, Any],
        *,
        requester_principal_id: str,
        owner_principal_ids: frozenset[str],
        payload_hash: str | None,
        now: datetime,
    ) -> str | None:
        return None


DENY_ALL_EVIDENCE = DenyAllApprovalEvidenceVerifier()


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _rfc3339(value: datetime) -> str:
    utc_value = value.astimezone(UTC)
    spec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=spec).replace("+00:00", "Z")


def _parse_rfc3339(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _normalize_timestamp(value: Any) -> str | None:
    """Return the contract form of a timestamp, or ``None`` when unusable.

    ``$defs/dateTime`` requires a trailing ``Z``.  An offset-aware value
    (``+00:00`` or a real offset) is converted to the same instant in UTC so
    the persisted document stays schema-valid; a naive value has no offset and
    is rejected instead of silently being interpreted as UTC.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return _rfc3339(parsed)


def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]


@dataclass(frozen=True)
class EvaluationRequest:
    """Input to :func:`evaluate`.

    ``principal`` is always the result of trusted resolution.  The remaining
    fields describe the requested action; none of them is an authority claim.
    """

    principal: GovernancePrincipal
    capability: str
    task_id: str | None = None
    task_revision: int | None = None
    task_idempotency_key: str | None = None
    resource_scope: Mapping[str, Any] | None = None
    priority: str = "normal"
    execution_mode: str = "advisory"
    risk: str = "low"
    tool_contract_id: str | None = None
    tool_contract_version: str | None = None
    tool_contract_hash: str | None = None
    delegation_ref: str | None = None
    confirmation_ref: Mapping[str, Any] | None = None
    approval_ref: Mapping[str, Any] | None = None
    payload_hash: str | None = None
    policy_set_id: str = DEFAULT_POLICY_SET_ID
    policy_version: str | None = None
    correlation_id: str | None = None
    decision_purpose: str = "initial_execution"
    supersedes_decision_id: str | None = None
    pre_evaluation: bool = False


@dataclass(frozen=True)
class GovernanceDecision:
    """A contract-shaped governance decision."""

    schema_version: str
    decision_id: str
    decision_revision: int
    decision_hash: str
    canonicalization: str
    decision_type: str
    decision_purpose: str
    reason_codes: tuple[str, ...]
    policy_version: dict[str, Any]
    subject: dict[str, Any]
    task_ref: dict[str, Any]
    evaluated_at: str
    expires_at: str
    fail_closed: bool
    constraints: dict[str, Any]
    obligations: tuple[str, ...]
    supersedes_decision_id: str | None
    correlation_id: str
    explanation: str | None = None

    @property
    def is_authorizing(self) -> bool:
        return self.decision_type in {"allow", "managed_execution_required"}

    def to_document(self) -> dict[str, Any]:
        """Return the full decision document (including ``decision_hash``)."""
        return {
            "schema_version": self.schema_version,
            "decision_id": self.decision_id,
            "decision_revision": self.decision_revision,
            "decision_hash": self.decision_hash,
            "canonicalization": self.canonicalization,
            "decision_type": self.decision_type,
            "decision_purpose": self.decision_purpose,
            "reason_codes": list(self.reason_codes),
            "policy_version": self.policy_version,
            "subject": self.subject,
            "task_ref": self.task_ref,
            "evaluated_at": self.evaluated_at,
            "expires_at": self.expires_at,
            "fail_closed": self.fail_closed,
            "constraints": self.constraints,
            "obligations": list(self.obligations),
            "supersedes_decision_id": self.supersedes_decision_id,
            "correlation_id": self.correlation_id,
            "explanation": self.explanation,
        }


# ---------------------------------------------------------------------------
# Gate validators (also used by grants/PEP)
# ---------------------------------------------------------------------------


def validate_confirmation_ref(
    ref: Mapping[str, Any],
    *,
    payload_hash: str | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Structurally validate a satisfied, unconsumed, single-use confirmation.

    This only proves the reference is well formed.  Whether it is *authentic*
    is decided by :class:`ApprovalEvidenceVerifier`; shape validation alone
    never satisfies a gate.

    The shape is the frozen ``confirmationRef`` definition: every required
    field (including ``purpose`` and ``canonicalization``), RFC 3339 UTC
    date-times and no unknown keys.  Offset-aware timestamps are normalized to
    the contract's UTC ``...Z`` form (a naive timestamp is rejected), so a
    reference that would serialize to a schema-invalid decision is rejected
    here instead of being persisted.
    """
    timestamp = now or _utcnow()
    if not isinstance(ref, Mapping):
        raise GovernanceError("confirmation_missing")
    required = (
        "confirmation_id",
        "payload_hash",
        "canonicalization",
        "purpose",
        "confirmed_by_principal_id",
        "status",
        "satisfied_at",
        "expires_at",
        "consumed_at",
        "consumed_by_call_id",
        "single_use",
    )
    unknown = set(ref) - {*required, "channel_binding"}
    if unknown:
        raise GovernanceError(
            "confirmation_missing",
            context={"field": "confirmation_ref", "unknown": sorted(unknown)},
        )
    missing = [key for key in required if key not in ref]
    if missing:
        raise GovernanceError("confirmation_missing", context={"missing": missing})

    if not isinstance(ref.get("confirmation_id"), str) or not re.fullmatch(
        r"conf_[A-Za-z0-9][A-Za-z0-9_-]{3,63}", ref["confirmation_id"]
    ):
        raise GovernanceError("confirmation_missing", context={"field": "confirmation_id"})
    if ref.get("canonicalization") != "rfc8785_jcs":
        raise GovernanceError("confirmation_missing", context={"field": "canonicalization"})
    if ref.get("purpose") not in _CONFIRMATION_PURPOSES:
        raise GovernanceError("confirmation_missing", context={"field": "purpose"})
    if ref.get("status") != "satisfied":
        if ref.get("status") == "consumed":
            raise GovernanceError("replay_detected")
        raise GovernanceError(
            "confirmation_missing", context={"status": ref.get("status")}
        )
    if ref.get("consumed_at") is not None:
        raise GovernanceError("replay_detected")
    if ref.get("consumed_by_call_id") is not None:
        raise GovernanceError("replay_detected")
    if ref.get("single_use") is not True:
        raise GovernanceError("confirmation_missing", context={"field": "single_use"})
    confirmer = ref.get("confirmed_by_principal_id")
    if not isinstance(confirmer, str) or not re.fullmatch(
        r"^(prin|rt|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$", confirmer
    ):
        raise GovernanceError(
            "confirmation_missing", context={"field": "confirmed_by_principal_id"}
        )
    satisfied_at = _parse_rfc3339(ref.get("satisfied_at"))
    normalized_satisfied_at = _normalize_timestamp(ref.get("satisfied_at"))
    if (
        satisfied_at is None
        or normalized_satisfied_at is None
        or satisfied_at > timestamp
    ):
        raise GovernanceError("confirmation_missing", context={"field": "satisfied_at"})
    expires_at = _parse_rfc3339(ref.get("expires_at"))
    normalized_expires_at = _normalize_timestamp(ref.get("expires_at"))
    if (
        expires_at is None
        or normalized_expires_at is None
        or expires_at <= timestamp
    ):
        raise GovernanceError("confirmation_missing", context={"field": "expires_at"})
    _validate_channel_binding(ref.get("channel_binding"))
    ref_hash = ref.get("payload_hash")
    if not isinstance(ref_hash, str) or not _SHA256.fullmatch(ref_hash):
        raise GovernanceError("payload_hash_mismatch")
    # The payload hash is mandatory: omitting it must not skip binding.
    if not isinstance(payload_hash, str) or not _SHA256.fullmatch(payload_hash):
        raise GovernanceError(
            "payload_hash_mismatch", context={"field": "payload_hash", "missing": True}
        )
    if ref_hash != payload_hash:
        raise GovernanceError("payload_hash_mismatch")
    document = dict(ref)
    # Only the canonical UTC ``...Z`` form may reach a stored decision.
    document["satisfied_at"] = normalized_satisfied_at
    document["expires_at"] = normalized_expires_at
    return document


def _validate_channel_binding(binding: Any) -> None:
    """Validate the optional ``channel_binding`` block, rejecting junk."""
    if binding is None:
        return
    if not isinstance(binding, Mapping):
        raise GovernanceError(
            "confirmation_missing", context={"field": "channel_binding"}
        )
    unknown = set(binding) - {"channel", "channel_identity_ref"}
    missing = {"channel", "channel_identity_ref"} - set(binding)
    if unknown or missing:
        raise GovernanceError(
            "confirmation_missing",
            context={
                "field": "channel_binding",
                "unknown": sorted(unknown),
                "missing": sorted(missing),
            },
        )
    if binding.get("channel") not in {"mcp", "rest", "web", "wechat", "other"}:
        raise GovernanceError(
            "confirmation_missing", context={"field": "channel_binding.channel"}
        )
    ref = binding.get("channel_identity_ref")
    if ref is not None and (
        not isinstance(ref, str)
        or not re.fullmatch(r"chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}", ref)
    ):
        raise GovernanceError(
            "confirmation_missing",
            context={"field": "channel_binding.channel_identity_ref"},
        )


def validate_approval_ref(
    ref: Mapping[str, Any],
    *,
    principal_id: str,
    owner_principal_ids: frozenset[str] | set[str] | None = None,
    payload_hash: str | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Structurally validate an approved, separation-checked, unexpired approval.

    ``role_`` approvers pass shape validation but must still be resolved to a
    person by the trusted verifier.  Self-approval is rejected here when the
    approver is already a concrete ``prin_`` id; the verified person is checked
    again after resolution.

    Every frozen field (including ``canonicalization``) is required, both
    date-times must be valid RFC 3339 values, and unknown keys are refused.
    Offset-aware timestamps are normalized to the contract's UTC ``...Z`` form;
    a naive timestamp is rejected.
    """
    timestamp = now or _utcnow()
    if not isinstance(ref, Mapping):
        raise GovernanceError("approval_missing")
    required = (
        "approval_id",
        "approver_principal_id",
        "payload_hash",
        "canonicalization",
        "decision",
        "separation_check",
        "decided_at",
        "expires_at",
    )
    unknown = set(ref) - set(required)
    if unknown:
        raise GovernanceError(
            "approval_missing",
            context={"field": "approval_ref", "unknown": sorted(unknown)},
        )
    missing = [key for key in required if key not in ref]
    if missing:
        raise GovernanceError("approval_missing", context={"missing": missing})

    if not isinstance(ref.get("approval_id"), str) or not re.fullmatch(
        r"appr_[A-Za-z0-9][A-Za-z0-9_-]{3,63}", ref["approval_id"]
    ):
        raise GovernanceError("approval_missing", context={"field": "approval_id"})
    if ref.get("canonicalization") != "rfc8785_jcs":
        raise GovernanceError("approval_missing", context={"field": "canonicalization"})
    if ref.get("decision") != "approved":
        raise GovernanceError(
            "approval_missing", context={"decision": ref.get("decision")}
        )
    separation = ref.get("separation_check")
    if separation == "failed":
        raise GovernanceError("separation_of_duties_violation")
    if separation != "passed":
        raise GovernanceError("approval_missing", context={"field": "separation_check"})

    approver = ref.get("approver_principal_id")
    if not isinstance(approver, str) or not _APPROVER_ID.fullmatch(approver):
        raise GovernanceError("approval_missing", context={"field": "approver_principal_id"})
    owners = set(owner_principal_ids or ())
    owners.add(principal_id)
    if approver.startswith("prin_") and approver in owners:
        raise GovernanceError("self_approval_forbidden")

    decided_at = _parse_rfc3339(ref.get("decided_at"))
    normalized_decided_at = _normalize_timestamp(ref.get("decided_at"))
    expires_at = _parse_rfc3339(ref.get("expires_at"))
    normalized_expires_at = _normalize_timestamp(ref.get("expires_at"))
    if decided_at is None or normalized_decided_at is None or decided_at > timestamp:
        raise GovernanceError("approval_missing", context={"field": "decided_at"})
    if expires_at is None or normalized_expires_at is None or expires_at <= timestamp:
        raise GovernanceError("approval_missing", context={"field": "expires_at"})

    ref_hash = ref.get("payload_hash")
    if not isinstance(ref_hash, str) or not _SHA256.fullmatch(ref_hash):
        raise GovernanceError("payload_hash_mismatch")
    if not isinstance(payload_hash, str) or not _SHA256.fullmatch(payload_hash):
        raise GovernanceError(
            "payload_hash_mismatch", context={"field": "payload_hash", "missing": True}
        )
    if ref_hash != payload_hash:
        raise GovernanceError("payload_hash_mismatch")
    document = dict(ref)
    # Only the canonical UTC ``...Z`` form may reach a stored decision.
    document["decided_at"] = normalized_decided_at
    document["expires_at"] = normalized_expires_at
    return document


def _owner_principal_ids(principal: GovernancePrincipal) -> frozenset[str]:
    owners = {principal.principal_id}
    if principal.employee_id is not None:
        owners.add(principal_ref("prin", principal.employee_id))
    if principal.owner_employee_id is not None:
        owners.add(principal_ref("prin", principal.owner_employee_id))
    return frozenset(owners)


def _verify_approval_evidence(
    verifier: ApprovalEvidenceVerifier,
    ref: Mapping[str, Any],
    *,
    principal: GovernancePrincipal,
    payload_hash: str | None,
    now: datetime,
) -> str | None:
    """Return the resolved approver, or ``None`` when evidence is untrusted.

    A verifier may not resolve a ``role_`` to another role: only an actual
    person (``prin_*``) satisfies an approval.
    """
    resolved = verifier.verify_approval(
        ref,
        requester_principal_id=principal.principal_id,
        owner_principal_ids=_owner_principal_ids(principal),
        payload_hash=payload_hash,
        now=now,
    )
    if resolved is None:
        return None
    if not isinstance(resolved, str) or not _RESOLVED_PERSON.fullmatch(resolved):
        return None
    if resolved in _owner_principal_ids(principal):
        raise GovernanceError(
            "self_approval_forbidden", context={"approver": resolved}
        )
    return resolved


# ---------------------------------------------------------------------------
# Internal builders
# ---------------------------------------------------------------------------


#: Shape used whenever a caller-supplied scope is not a complete, concrete one.
#: ``undetermined`` is the only schema-valid projection of "unknown scope":
#: concrete scope types require data classifications and, except ``self``, at
#: least one resource or connector member.
def _undetermined_scope() -> dict[str, Any]:
    return {
        "scope_type": "undetermined",
        "resource_ids": [],
        "connector_ids": [],
        "data_classifications": [],
        "exclude_resource_ids": [],
    }


def _safe_scope(scope: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project caller input onto a schema-valid ``resourceScope``.

    Only a scope that also passes the *authorizing* bar (``require_concrete``)
    is copied into a decision.  A partial scope such as ``self`` without
    classifications, or ``department`` without members, is schema-invalid in
    the frozen contract, so it is recorded as ``undetermined`` rather than
    persisted as an incomplete authorization range.
    """
    try:
        return validate_resource_scope(scope, require_concrete=True)
    except GovernanceError:
        return _undetermined_scope()


def _constraints(
    *,
    execution_mode: str,
    allowed_capabilities: Sequence[str],
    denied_capabilities: Sequence[str],
    resource_scope: Mapping[str, Any],
    ttl_seconds: int,
    max_calls: int,
    max_cost_units: float | None,
    max_runtime_seconds: int | None,
    required_confirmation: bool,
    required_approval: bool,
    confirmation_ref: Mapping[str, Any] | None,
    approval_ref: Mapping[str, Any] | None,
    risk: str | None = None,
    tool_contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    document: dict[str, Any] = {
        "execution_mode": execution_mode,
        "allowed_capabilities": list(allowed_capabilities),
        "denied_capabilities": list(denied_capabilities),
        "resource_scope": dict(resource_scope),
        "ttl_seconds": ttl_seconds,
        "max_calls": max_calls,
        "max_cost_units": max_cost_units,
        "max_runtime_seconds": max_runtime_seconds,
        "required_confirmation": required_confirmation,
        "required_approval": required_approval,
        "confirmation_ref": dict(confirmation_ref) if confirmation_ref else None,
        "approval_ref": dict(approval_ref) if approval_ref else None,
    }
    if risk is not None:
        document["risk"] = risk
    if tool_contract is not None:
        document["tool_contract"] = dict(tool_contract)
    return document


def _request_tool_contract(request: EvaluationRequest) -> dict[str, Any] | None:
    """Return the validated tool-contract binding carried by a request.

    A task-bound catalog request must provide all three fields together; direct
    legacy governance requests that omit every field keep their historical
    contract-free shape.  Partial or malformed values are rejected by
    ``_validate_request_shape`` before the decision is built.
    """

    values = (
        request.tool_contract_id,
        request.tool_contract_version,
        request.tool_contract_hash,
    )
    if all(value is None for value in values):
        return None
    if (
        not tool_contract_id_is_valid(request.tool_contract_id)
        or not tool_contract_version_is_valid(request.tool_contract_version)
        or normalize_tool_contract_hash(request.tool_contract_hash) is None
    ):
        return None
    return {
        "catalog_id": request.tool_contract_id,
        "version": request.tool_contract_version,
        "content_hash": request.tool_contract_hash,
    }


def _request_risk(request: EvaluationRequest) -> str | None:
    """Project malformed caller risk values onto ``None`` for the schema."""

    if isinstance(request.risk, str) and request.risk in RISK_LEVELS:
        return request.risk
    return None


def _policy_version_document(
    row: GovernancePolicyVersion | None,
    *,
    policy_set_id: str,
    version: str | None,
) -> dict[str, Any]:
    if row is None:
        if not isinstance(policy_set_id, str) or not _POLICY_SET_ID.fullmatch(
            policy_set_id
        ):
            policy_set_id = DEFAULT_POLICY_SET_ID
        if not isinstance(version, str) or not _SEMVER.fullmatch(version):
            version = "0.0.0"
        return {
            "policy_set_id": policy_set_id,
            "version": version,
            "content_hash": _ZERO_HASH,
        }
    document: dict[str, Any] = {
        "policy_set_id": row.policy_set_id,
        "version": row.version,
        "content_hash": row.content_hash,
    }
    if row.published_at is not None:
        document["effective_at"] = _rfc3339(row.published_at)
    return document


def _request_hash(request: EvaluationRequest) -> str:
    """Canonical hash of the request, total over malformed input.

    Field validation (:func:`_validate_request_shape`) runs *before* this
    function, so a malformed request is already a fail-closed decision by the
    time we get here.  The sanitizer exists so that recording that decision can
    never fail with ``ValueError``/``TypeError`` from JCS canonicalization.
    """
    payload = {
        "principal_id": request.principal.principal_id,
        "principal_type": request.principal.principal_type,
        "service_identity_id": request.principal.service_identity_id,
        "employee_id": request.principal.employee_id,
        "capability": request.capability,
        "task_id": request.task_id,
        "task_revision": request.task_revision,
        "task_idempotency_key": request.task_idempotency_key,
        "resource_scope": _safe_scope(request.resource_scope),
        "priority": request.priority,
        "execution_mode": request.execution_mode,
        "risk": request.risk,
        "tool_contract_id": request.tool_contract_id,
        "tool_contract_version": request.tool_contract_version,
        "tool_contract_hash": request.tool_contract_hash,
        "delegation_ref": request.delegation_ref or request.principal.delegation_ref,
        "confirmation_ref": request.confirmation_ref,
        "approval_ref": request.approval_ref,
        "policy_set_id": request.policy_set_id,
        "policy_version": request.policy_version,
        "decision_purpose": request.decision_purpose,
        "pre_evaluation": request.pre_evaluation,
    }
    return sha256_digest(canonical_json(_hash_value(payload)).encode("utf-8"))


def _hash_value(value: Any) -> Any:
    """Project arbitrary input onto the JSON data model deterministically."""
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value if abs(value) <= MAX_SAFE_INTEGER else f"int:{value}"
    if isinstance(value, float):
        return value if math.isfinite(value) else f"float:{value!r}"
    if isinstance(value, Mapping):
        return {str(key): _hash_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_hash_value(item) for item in value]
    return f"{type(value).__name__}:{value!r}"


def _task_company_mismatch(
    session: Session, task_id: str | None, company_id: int | None
) -> bool:
    """Whether an existing task row is isolated or owned by another company.

    A non-existent task id (for example a pure governance pre-evaluation in
    tests) is not a mismatch; if the task row exists its company must be
    non-null and identical to ``company_id``.
    """
    if not task_id:
        return False
    from app.tasks.models import Task

    task = session.scalar(select(Task).where(Task.task_id == task_id))
    if task is None:
        return False
    if task.company_id is None or company_id is None:
        return True
    return task.company_id != company_id


def _next_revision(
    session: Session,
    *,
    task_id: str | None,
    principal_id: str,
    company_id: int | None = None,
) -> int:
    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        return 1
    stmt = select(func.max(GovernanceDecisionRecord.decision_revision)).where(
        GovernanceDecisionRecord.task_id == task_id,
        GovernanceDecisionRecord.principal_id == principal_id,
    )
    if company_id is not None:
        stmt = stmt.where(GovernanceDecisionRecord.company_id == company_id)
    else:
        stmt = stmt.where(GovernanceDecisionRecord.company_id.is_not(None))
    current = session.scalar(stmt)
    return int(current or 0) + 1


def _build_decision(
    *,
    session: Session,
    request: EvaluationRequest,
    decision_type: str,
    reason_codes: Sequence[str],
    policy_row: GovernancePolicyVersion | None,
    constraints: dict[str, Any],
    evaluated_at: datetime,
    expires_at: datetime,
    decision_purpose: str,
    supersedes_decision_id: str | None,
    explanation: str | None = None,
) -> GovernanceDecision:
    unique_reasons = tuple(dict.fromkeys(reason_codes))
    if not unique_reasons:
        unique_reasons = ("policy_denied",)
    if len(unique_reasons) > 8:
        unique_reasons = unique_reasons[:8]
    unknown = set(unique_reasons) - REASON_CODES
    if unknown:
        raise ValueError(f"unknown reason codes: {sorted(unknown)}")
    allowed_reasons = DECISION_REASON_CODES.get(decision_type)
    if allowed_reasons is None:
        raise ValueError(f"unknown decision type: {decision_type!r}")
    invalid = set(unique_reasons) - allowed_reasons
    if invalid:
        # This is an internal programming error: emitting a decision whose
        # reason code is not in the frozen per-type enum would persist a
        # schema-invalid authorization record.
        raise ValueError(
            f"reason codes not valid for {decision_type}: {sorted(invalid)}"
        )

    decision_id = _new_id("gdec_")
    correlation_id = (
        request.correlation_id
        if isinstance(request.correlation_id, str)
        and _CORRELATION_ID.fullmatch(request.correlation_id)
        else _new_id("corr_")
    )
    revision = _next_revision(
        session,
        task_id=request.task_id,
        principal_id=request.principal.principal_id,
        company_id=request.principal.company_id,
    )

    policy_version = _policy_version_document(
        policy_row,
        policy_set_id=request.policy_set_id,
        version=request.policy_version,
    )
    safe_task_id = (
        request.task_id
        if isinstance(request.task_id, str) and _TASK_ID.fullmatch(request.task_id)
        else None
    )
    safe_idempotency = (
        request.task_idempotency_key
        if isinstance(request.task_idempotency_key, str)
        and _IDEM_KEY.fullmatch(request.task_idempotency_key)
        else None
    )
    if safe_idempotency is None and safe_task_id is not None:
        # Reuse the task submission key from the previous decision so a retry
        # stays bound to the same task identity instead of inventing a new one.
        previous_key = session.scalar(
            select(GovernanceDecisionRecord)
            .where(
                GovernanceDecisionRecord.task_id == safe_task_id,
                GovernanceDecisionRecord.principal_id
                == request.principal.principal_id,
                GovernanceDecisionRecord.company_id
                == request.principal.company_id,
            )
            .order_by(GovernanceDecisionRecord.decision_revision.desc())
            .limit(1)
            .with_only_columns(GovernanceDecisionRecord.document)
        )
        if isinstance(previous_key, Mapping):
            candidate = (previous_key.get("task_ref") or {}).get("idempotency_key")
            if isinstance(candidate, str) and _IDEM_KEY.fullmatch(candidate):
                safe_idempotency = candidate
    if safe_idempotency is None:
        safe_idempotency = _new_id("idem_")
    safe_task_revision = (
        request.task_revision
        if isinstance(request.task_revision, int)
        and not isinstance(request.task_revision, bool)
        and 0 <= request.task_revision <= MAX_SAFE_INTEGER
        else None
    )
    task_ref = {
        "task_id": None if decision_type == "pre_evaluation" else safe_task_id,
        "idempotency_key": safe_idempotency,
        "task_revision": (
            None if decision_type == "pre_evaluation" else safe_task_revision
        ),
    }
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "decision_id": decision_id,
        "decision_revision": revision,
        "canonicalization": "rfc8785_jcs",
        "decision_type": decision_type,
        "decision_purpose": decision_purpose,
        "reason_codes": list(unique_reasons),
        "policy_version": policy_version,
        "subject": request.principal.subject_document(),
        "task_ref": task_ref,
        "evaluated_at": _rfc3339(evaluated_at),
        "expires_at": _rfc3339(expires_at),
        "fail_closed": True,
        "constraints": constraints,
        "obligations": _obligations(decision_type, request, constraints),
        "supersedes_decision_id": supersedes_decision_id,
        "correlation_id": correlation_id,
        "explanation": explanation,
    }
    decision_hash = sha256_digest(canonical_json(body).encode("utf-8"))

    return GovernanceDecision(
        schema_version="1.0.0",
        decision_id=decision_id,
        decision_revision=revision,
        decision_hash=decision_hash,
        canonicalization="rfc8785_jcs",
        decision_type=decision_type,
        decision_purpose=decision_purpose,
        reason_codes=unique_reasons,
        policy_version=policy_version,
        subject=request.principal.subject_document(),
        task_ref=task_ref,
        evaluated_at=body["evaluated_at"],
        expires_at=body["expires_at"],
        fail_closed=True,
        constraints=constraints,
        obligations=body["obligations"],
        supersedes_decision_id=supersedes_decision_id,
        correlation_id=correlation_id,
        explanation=explanation,
    )


def _obligations(
    decision_type: str,
    request: EvaluationRequest,
    constraints: Mapping[str, Any],
) -> tuple[str, ...]:
    obligations: list[str] = ["audit_decision"]
    if decision_type in {"allow", "managed_execution_required"}:
        obligations.append("revalidate_each_call")
    if decision_type == "managed_execution_required":
        obligations.append("require_managed_execution")
    if constraints.get("required_confirmation") or constraints.get(
        "required_approval"
    ):
        obligations.append("record_evidence")
    if request.principal.is_service:
        obligations.append("notify_owner")
    # Preserve first-seen order and remove duplicates.
    return tuple(dict.fromkeys(obligations))


def decision_document_hash(document: Mapping[str, Any]) -> str:
    """Return the contract hash: JCS of the document without ``decision_hash``."""
    body = dict(document)
    body.pop("decision_hash", None)
    return sha256_digest(canonical_json(body).encode("utf-8"))


def verify_decision_document(record: GovernanceDecisionRecord) -> dict[str, Any]:
    """Verify a persisted decision document and return it, else fail closed.

    Grants and the PEP derive every field from this document, so a mismatch
    between the stored hash, the stored document and the row must never be
    tolerated.
    """
    document = record.document
    if not isinstance(document, Mapping):
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "decision_document_missing"}
        )
    if document.get("decision_id") != record.decision_id:
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "decision_id_mismatch"}
        )
    if document.get("decision_type") != record.decision_type:
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "decision_type_mismatch"}
        )
    if document.get("decision_revision") != record.decision_revision:
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "decision_revision_mismatch"}
        )
    computed = decision_document_hash(document)
    stored_document_hash = document.get("decision_hash")
    if (
        computed != record.decision_hash
        or stored_document_hash != record.decision_hash
    ):
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "decision_hash_mismatch"}
        )
    if document.get("constraints") != record.constraints:
        raise GovernanceError(
            "policy_version_invalid", context={"reason": "constraints_mismatch"}
        )
    return dict(document)


def _persist(
    session: Session,
    *,
    request: EvaluationRequest,
    decision: GovernanceDecision,
    evaluated_at: datetime,
    request_hash: str,
    policy_row: GovernancePolicyVersion | None,
) -> GovernanceDecision:
    task_ref = decision.task_ref
    if request.principal.company_id is None:
        raise GovernanceError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    record = GovernanceDecisionRecord(
        company_id=request.principal.company_id,
        decision_id=decision.decision_id,
        decision_revision=decision.decision_revision,
        decision_hash=decision.decision_hash,
        decision_purpose=decision.decision_purpose,
        supersedes_decision_id=decision.supersedes_decision_id,
        correlation_id=decision.correlation_id,
        task_id=task_ref.get("task_id"),
        task_revision=task_ref.get("task_revision"),
        principal_type=request.principal.principal_type,
        principal_id=request.principal.principal_id,
        decision_type=decision.decision_type,
        reason_codes=list(decision.reason_codes),
        policy_set_id=decision.policy_version["policy_set_id"],
        policy_version=decision.policy_version["version"],
        policy_content_hash=(
            policy_row.content_hash if policy_row is not None else None
        ),
        constraints=decision.constraints,
        document=decision.to_document(),
        request_hash=request_hash,
        evaluated_at=evaluated_at,
        expires_at=_parse_rfc3339(decision.expires_at) or evaluated_at,
    )
    # The unique (task_id, principal_id, decision_revision) constraint is the
    # concurrency guard: two evaluators racing for the same revision produce
    # one row, and the loser gets a contract-shaped stale-revision error
    # instead of a raw IntegrityError.  A savepoint keeps the outer
    # transaction usable after the conflict.
    try:
        with session.begin_nested():
            session.add(record)
            session.flush()
    except IntegrityError as exc:
        raise GovernanceError(
            "decision_revision_stale",
            context={
                "task_id": request.task_id,
                "principal_id": request.principal.principal_id,
                "decision_revision": decision.decision_revision,
            },
        ) from exc

    actor_id = audit_actor_id(request.principal)
    if decision.decision_type in {"allow", "managed_execution_required"}:
        action = "governance.allowed"
    elif decision.decision_type == "deny":
        action = "governance.denied"
    else:
        action = "governance.evaluated"
    record_event(
        session,
        actor_id=actor_id,
        action=action,
        resource_type="governance_decision",
        resource_id=decision.decision_id,
        request_id=decision.correlation_id,
        details={
            "decision_id": decision.decision_id,
            "decision_type": decision.decision_type,
            "decision_revision": decision.decision_revision,
            "reason_codes": list(decision.reason_codes),
            "policy_set_id": decision.policy_version["policy_set_id"],
            "policy_version": decision.policy_version["version"],
            "policy_content_hash": decision.policy_version["content_hash"],
            "capability": _hash_value(request.capability),
            "task_id": _hash_value(request.task_id),
            "task_revision": _hash_value(request.task_revision),
            "execution_mode": _hash_value(request.execution_mode),
            "priority": _hash_value(request.priority),
            "risk": _hash_value(request.risk),
            "tool_contract_id": _hash_value(request.tool_contract_id),
            "tool_contract_version": _hash_value(request.tool_contract_version),
            "tool_contract_hash": _hash_value(request.tool_contract_hash),
            "principal_id": request.principal.principal_id,
            "service_identity_id": request.principal.service_identity_id,
        },
    )
    return decision


def _deny(
    session: Session,
    *,
    request: EvaluationRequest,
    reason_codes: Sequence[str],
    policy_row: GovernancePolicyVersion | None,
    evaluated_at: datetime,
    request_hash: str,
    decision_purpose: str,
    supersedes_decision_id: str | None,
    scope: Mapping[str, Any] | None = None,
) -> GovernanceDecision:
    constraints = _constraints(
        execution_mode="none",
        allowed_capabilities=[],
        denied_capabilities=(
            [request.capability]
            if isinstance(request.capability, str)
            and CAPABILITY_PATTERN.fullmatch(request.capability)
            else []
        ),
        resource_scope=_safe_scope(scope if scope is not None else request.resource_scope),
        ttl_seconds=0,
        max_calls=0,
        max_cost_units=None,
        max_runtime_seconds=None,
        required_confirmation=False,
        required_approval=False,
        confirmation_ref=None,
        approval_ref=None,
        risk=_request_risk(request),
        tool_contract=_request_tool_contract(request),
    )
    decision = _build_decision(
        session=session,
        request=request,
        decision_type="deny",
        reason_codes=reason_codes,
        policy_row=policy_row,
        constraints=constraints,
        evaluated_at=evaluated_at,
        expires_at=evaluated_at + timedelta(seconds=_NON_AUTHORIZING_TTL_SECONDS),
        decision_purpose=decision_purpose,
        supersedes_decision_id=supersedes_decision_id,
    )
    return _persist(
        session,
        request=request,
        decision=decision,
        evaluated_at=evaluated_at,
        request_hash=request_hash,
        policy_row=policy_row,
    )


def _non_authorizing(
    session: Session,
    *,
    request: EvaluationRequest,
    decision_type: str,
    reason_codes: Sequence[str],
    policy_row: GovernancePolicyVersion | None,
    evaluated_at: datetime,
    request_hash: str,
    decision_purpose: str,
    supersedes_decision_id: str | None,
    scope: Mapping[str, Any] | None = None,
    execution_mode: str = "none",
    required_confirmation: bool = False,
    required_approval: bool = False,
) -> GovernanceDecision:
    constraints = _constraints(
        execution_mode=execution_mode,
        allowed_capabilities=[],
        denied_capabilities=[],
        resource_scope=_safe_scope(scope if scope is not None else request.resource_scope),
        ttl_seconds=0,
        max_calls=0,
        max_cost_units=None,
        max_runtime_seconds=None,
        required_confirmation=required_confirmation,
        required_approval=required_approval,
        confirmation_ref=None,
        approval_ref=None,
        risk=_request_risk(request),
        tool_contract=_request_tool_contract(request),
    )
    decision = _build_decision(
        session=session,
        request=request,
        decision_type=decision_type,
        reason_codes=reason_codes,
        policy_row=policy_row,
        constraints=constraints,
        evaluated_at=evaluated_at,
        expires_at=evaluated_at + timedelta(seconds=_NON_AUTHORIZING_TTL_SECONDS),
        decision_purpose=decision_purpose,
        supersedes_decision_id=supersedes_decision_id,
    )
    return _persist(
        session,
        request=request,
        decision=decision,
        evaluated_at=evaluated_at,
        request_hash=request_hash,
        policy_row=policy_row,
    )


def _find_delegation(session: Session, reference: str) -> GovernanceDelegation | None:
    """Resolve a delegation reference.

    Accepts the explicit public ``delegation_id`` and, for compatibility with
    rows created from the minimal model shape, ``dlg_<numeric row id>``.
    """
    row = session.scalar(
        select(GovernanceDelegation).where(
            GovernanceDelegation.delegation_id == reference
        )
    )
    if row is not None:
        return row
    if reference.startswith("dlg_"):
        try:
            row_id = int(reference[len("dlg_") :])
        except ValueError:
            return None
        return session.get(GovernanceDelegation, row_id)
    return None


def _validate_delegation(
    session: Session,
    *,
    reference: str,
    principal: GovernancePrincipal,
    rule: PolicyRule,
    policy_row: GovernancePolicyVersion,
    capability: str,
    scope: Mapping[str, Any],
    now: datetime,
) -> GovernanceDelegation:
    if not rule.delegation_allowed:
        raise GovernanceError("capability_not_granted", context={"delegation": "not_allowed"})
    row = _find_delegation(session, reference)
    if row is None:
        raise GovernanceError("delegation_expired", context={"delegation_ref": reference})
    if row.company_id is None or row.company_id != principal.company_id:
        raise GovernanceError(
            "delegation_expired",
            context={"delegation_ref": reference, "reason": "company_scope_mismatch"},
        )
    if row.status != "active":
        raise GovernanceError("delegation_expired", context={"status": row.status})
    if not (row.starts_at <= now < row.expires_at):
        raise GovernanceError("delegation_expired", context={"delegation_ref": reference})
    delegator = session.get(Employee, row.delegator_employee_id)
    if delegator is None or delegator.status != "active":
        raise GovernanceError(
            "delegation_expired",
            context={
                "delegation_ref": reference,
                "reason": "delegator_inactive",
            },
        )
    if (
        principal.company_id is None
        or delegator.company_id is None
        or delegator.company_id != principal.company_id
    ):
        raise GovernanceError(
            "delegation_expired",
            context={
                "delegation_ref": reference,
                "reason": "company_scope_mismatch",
            },
        )
    if row.policy_set_id is not None and row.policy_set_id != policy_row.policy_set_id:
        raise GovernanceError("policy_version_invalid", context={"delegation_ref": reference})
    if row.policy_version != policy_row.version:
        raise GovernanceError("policy_version_invalid", context={"delegation_ref": reference})

    if principal.service_identity_pk is not None:
        if row.delegatee_service_identity_id != principal.service_identity_pk:
            raise GovernanceError("delegation_expired", context={"reason": "wrong_delegatee"})
    elif row.delegatee_employee_id != principal.employee_id:
        raise GovernanceError("delegation_expired", context={"reason": "wrong_delegatee"})

    if not any(
        capability_matches(pattern, capability) for pattern in row.capabilities
    ):
        raise GovernanceError("capability_not_granted", context={"delegation_ref": reference})

    if not scope_is_subset(scope, row.resource_scope):
        raise GovernanceError("resource_scope_denied", context={"delegation_ref": reference})

    # A delegation can never exceed the delegator's own permissions.
    delegator_permissions = effective_permissions(session, row.delegator_employee_id)
    missing = [
        triple for triple in rule.required_permissions if triple not in delegator_permissions
    ]
    if missing:
        raise GovernanceError(
            "capability_not_granted", context={"delegation_ref": reference}
        )
    return row


def _validate_request_shape(request: EvaluationRequest) -> tuple[str, str] | None:
    """Validate every caller-supplied request field before hashing/persisting.

    Returns ``(decision_type, reason_code)`` for a fail-closed rejection, or
    ``None`` when the request is well formed.  The caller-supplied fields are
    never authority, but malformed values must not reach a database cast, a
    JCS canonicalizer or a frozen-schema serializer either.
    """
    if not isinstance(request.capability, str) or not CAPABILITY_PATTERN.fullmatch(
        request.capability
    ):
        return ("needs_clarification", "capability_ambiguous")
    if request.task_id is not None and (
        not isinstance(request.task_id, str)
        or not _TASK_ID.fullmatch(request.task_id)
    ):
        return ("needs_clarification", "required_input_missing")
    if request.task_revision is not None and (
        not isinstance(request.task_revision, int)
        or isinstance(request.task_revision, bool)
        or request.task_revision < 0
        or request.task_revision > MAX_SAFE_INTEGER
    ):
        return ("needs_clarification", "required_input_missing")
    if request.task_idempotency_key is not None and (
        not isinstance(request.task_idempotency_key, str)
        or not _IDEM_KEY.fullmatch(request.task_idempotency_key)
    ):
        return ("needs_clarification", "required_input_missing")
    if not isinstance(request.decision_purpose, str) or request.decision_purpose not in {
        "initial_execution",
        "retry",
    }:
        return ("needs_clarification", "required_input_missing")
    if request.supersedes_decision_id is not None and (
        not isinstance(request.supersedes_decision_id, str)
        or not _DECISION_ID.fullmatch(request.supersedes_decision_id)
    ):
        return ("needs_clarification", "required_input_missing")
    if not isinstance(request.policy_set_id, str) or not _POLICY_SET_ID.fullmatch(
        request.policy_set_id
    ):
        return ("deny", "policy_version_invalid")
    if request.policy_version is not None and (
        not isinstance(request.policy_version, str)
        or not _SEMVER.fullmatch(request.policy_version)
    ):
        return ("deny", "policy_version_invalid")
    if not isinstance(request.execution_mode, str) or (
        request.execution_mode not in EXECUTION_MODES
    ):
        return ("deny", "unsupported_execution_mode")
    if not isinstance(request.risk, str) or request.risk not in RISK_LEVELS:
        return ("deny", "risk_above_ceiling")
    contract_fields = (
        request.tool_contract_id,
        request.tool_contract_version,
        request.tool_contract_hash,
    )
    if any(value is not None for value in contract_fields):
        if not all(value is not None for value in contract_fields):
            return ("deny", "tool_contract_mismatch")
        if not tool_contract_id_is_valid(request.tool_contract_id):
            return ("deny", "tool_contract_mismatch")
        if not tool_contract_version_is_valid(request.tool_contract_version):
            return ("deny", "tool_contract_mismatch")
        if normalize_tool_contract_hash(request.tool_contract_hash) is None:
            return ("deny", "tool_contract_mismatch")
    if not isinstance(request.priority, str) or request.priority not in PRIORITY_LEVELS:
        return ("needs_clarification", "required_input_missing")
    if request.resource_scope is not None and not isinstance(
        request.resource_scope, Mapping
    ):
        return ("needs_clarification", "resource_scope_ambiguous")
    for ref in (request.confirmation_ref, request.approval_ref):
        if ref is not None and not isinstance(ref, Mapping):
            return ("needs_clarification", "required_input_missing")
    if request.payload_hash is not None and (
        not isinstance(request.payload_hash, str)
        or not _SHA256.fullmatch(request.payload_hash)
    ):
        return ("deny", "payload_hash_mismatch")
    if request.delegation_ref is not None and (
        not isinstance(request.delegation_ref, str)
        or not _DELEGATION_REF.fullmatch(request.delegation_ref)
    ):
        return ("needs_clarification", "required_input_missing")
    if request.correlation_id is not None and (
        not isinstance(request.correlation_id, str)
        or not _CORRELATION_ID.fullmatch(request.correlation_id)
    ):
        return ("needs_clarification", "required_input_missing")
    if not isinstance(request.pre_evaluation, bool):
        return ("needs_clarification", "required_input_missing")
    return None


def evaluate(
    session: Session,
    request: EvaluationRequest | GovernancePrincipal | None = None,
    *,
    principal: GovernancePrincipal | None = None,
    now: datetime | None = None,
    evidence_verifier: ApprovalEvidenceVerifier | None = None,
    **request_fields: Any,
) -> GovernanceDecision:
    """Evaluate one governance request deterministically and persist the decision.

    The canonical form is ``evaluate(session, EvaluationRequest(...))``.  For
    caller convenience the same function accepts ``evaluate(session, principal,
    capability=..., task_id=..., ...)``; the principal must still have been
    resolved from a trusted context.
    """
    if isinstance(request, GovernancePrincipal):
        if principal is None:
            principal = request
        request = None
    if request is None:
        if principal is None:
            raise TypeError("evaluate requires an EvaluationRequest or principal=")
        if "capability" not in request_fields:
            raise TypeError("evaluate requires capability=")
        request = EvaluationRequest(principal=principal, **request_fields)
    elif request_fields:
        raise TypeError(
            "do not combine an EvaluationRequest with keyword request fields"
        )

    if request.principal.company_id is None:
        raise GovernanceError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )

    evaluated_at = now or _utcnow()
    verifier = evidence_verifier or DENY_ALL_EVIDENCE
    decision_purpose = request.decision_purpose
    if not isinstance(decision_purpose, str) or decision_purpose not in {
        "initial_execution",
        "retry",
    }:
        # Malformed purposes are rejected below; the persisted decision must
        # still carry a schema/DB-valid purpose.
        decision_purpose = "initial_execution"
    # A supersedes reference is only meaningful on a retry; an initial
    # evaluation must never persist caller-supplied junk into the document.
    supersedes = request.supersedes_decision_id if decision_purpose == "retry" else None

    # Every caller-supplied field is validated *before* the request hash and
    # before any database cast / JCS canonicalization can raise.
    shape_error = _validate_request_shape(request)
    request_hash = _request_hash(request)

    def deny(reason_codes: Sequence[str], *, policy_row=None, scope=None):
        return _deny(
            session,
            request=request,
            reason_codes=reason_codes,
            policy_row=policy_row,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=supersedes,
            scope=scope,
        )

    def malformed(decision_type: str, reason_code: str, *, scope=None):
        if decision_type == "deny":
            return deny([reason_code], scope=scope)
        return _non_authorizing(
            session,
            request=request,
            decision_type=decision_type,
            reason_codes=[reason_code],
            policy_row=None,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=None,
            scope=scope,
        )

    # 0. Trusted principal first: an unverified/disabled principal is denied
    # regardless of how malformed the rest of the request is.
    if request.principal.identity_assurance not in VERIFIED_ASSURANCES:
        return deny(["identity_unverified"])
    if not request.principal.is_active:
        return deny(["principal_disabled"])
    if _task_company_mismatch(
        session, request.task_id, request.principal.company_id
    ):
        return deny(["grant_scope_mismatch"], scope=request.resource_scope)

    # 1. Malformed request shape fails closed with a schema-valid decision.
    if shape_error is not None:
        decision_type, reason_code = shape_error
        # A malformed request can never be a link in a retry chain: the frozen
        # schema requires revision>=2 and a supersedes reference for
        # ``decision_purpose=retry``, and a rejected request has neither a
        # valid task nor a proven predecessor.  Record it as the initial
        # evaluation instead of persisting an invalid retry document.
        decision_purpose = "initial_execution"
        supersedes = None
        scope = (
            request.resource_scope
            if isinstance(request.resource_scope, Mapping)
            else None
        )
        return malformed(decision_type, reason_code, scope=scope)

    # 1c. A retry must supersede the current decision of the same task and
    # principal.  There is no synthetic revision 2 without history.
    if decision_purpose == "retry":
        if not request.task_id:
            # ``task_not_created`` is only valid on a pre_evaluation decision;
            # a retry without a task is a clarification request, not a denial.
            # Without a task there is no retry chain, so the recorded purpose
            # must also be the initial one (the frozen schema requires a
            # revision >= 2 and a supersedes reference for ``retry``).
            decision_purpose = "initial_execution"
            supersedes = None
            return malformed(
                "needs_clarification", "required_input_missing", scope=None
            )
        latest = session.scalar(
            select(GovernanceDecisionRecord)
            .where(
                GovernanceDecisionRecord.task_id == request.task_id,
                GovernanceDecisionRecord.principal_id
                == request.principal.principal_id,
                GovernanceDecisionRecord.company_id
                == request.principal.company_id,
            )
            .order_by(GovernanceDecisionRecord.decision_revision.desc())
            .limit(1)
        )
        if latest is None:
            # There is no retry chain to join; record a plain denial instead of
            # fabricating revision 2 or a supersedes reference.
            decision_purpose = "initial_execution"
            supersedes = None
            return deny(["decision_revision_stale"], scope=request.resource_scope)
        if supersedes is not None:
            superseded = session.scalar(
                select(GovernanceDecisionRecord).where(
                    GovernanceDecisionRecord.decision_id == supersedes,
                    GovernanceDecisionRecord.company_id
                    == request.principal.company_id,
                )
            )
            if (
                superseded is None
                or superseded.task_id != request.task_id
                or superseded.principal_id != request.principal.principal_id
                or superseded.decision_revision != latest.decision_revision
            ):
                # Keep the deny on the real chain rather than referencing a
                # decision that does not exist or belongs elsewhere.
                supersedes = latest.decision_id
                return deny(
                    ["decision_revision_stale"], scope=request.resource_scope
                )
        else:
            supersedes = latest.decision_id

    # 2. Policy must exist and be the published version (fail closed).
    try:
        policy_row = get_active(
            session,
            request.policy_set_id,
            request.policy_version,
            company_id=request.principal.company_id,
        )
    except PolicyError as exc:
        return deny([exc.reason_code])
    if policy_row is None:
        reason = "policy_version_invalid" if request.policy_version else "policy_unavailable"
        return deny([reason])
    try:
        policy = parse_policy_document(
            policy_row.document,
            allow_order_override=(
                getattr(policy_row, "supersedes_id", None) is not None
            ),
        )
    except GovernanceError as exc:
        return deny([exc.reason_code], policy_row=policy_row)
    if content_hash(policy_row.document) != policy_row.content_hash:
        return deny(["policy_version_invalid"], policy_row=policy_row)

    # 3. A well-formed but unknown capability falls through to the rule match
    # below; malformed capabilities were rejected by the shape validation.
    # 4. Hard deny wins over everything except identity/policy availability.
    hard_deny = policy.hard_deny_for(request.capability)
    if hard_deny is not None:
        reasons = [hard_deny.reason_code or "policy_denied"]
        if request.priority in _ESCALATING_PRIORITIES:
            reasons.append("priority_cannot_override_deny")
        return deny(reasons, policy_row=policy_row)

    # 5. Rule match.
    rule = policy.rule_for(request.capability)
    if rule is None:
        return deny(["capability_not_granted"], policy_row=policy_row)
    if rule.effect == "deny":
        reasons = [rule.reason_code or "policy_denied"]
        if request.priority in _ESCALATING_PRIORITIES:
            reasons.append("priority_cannot_override_deny")
        return deny(reasons, policy_row=policy_row)

    # 6. Risk and execution mode.
    if request.risk not in RISK_LEVELS or request.risk not in rule.risk_levels:
        return deny(["risk_above_ceiling"], policy_row=policy_row)
    if request.execution_mode not in EXECUTION_MODES:
        return deny(["unsupported_execution_mode"], policy_row=policy_row)
    if request.execution_mode not in rule.allowed_execution_modes:
        return deny(["unsupported_execution_mode"], policy_row=policy_row)

    # 6b. Catalog confirmation-policy alignment (fail closed when a catalog
    # contract digest mismatches, service is unhealthy/unavailable, contract
    # fields are omitted or withdrawn for a task-bound capability, or an older
    # policy cannot express the mandated gate).
    task_has_binding = False
    if request.task_id:
        from app.tasks.models import Task

        task_result = session.scalar(
            select(Task.result)
            .where(
                Task.task_id == request.task_id,
                Task.company_id == request.principal.company_id,
            )
            .execution_options(populate_existing=True)
        )
        if isinstance(task_result, Mapping) and isinstance(
            task_result.get("tool_contract"), Mapping
        ):
            task_has_binding = True

    if (
        request.tool_contract_id is not None
        and request.tool_contract_version is not None
        and request.tool_contract_hash is not None
    ):
        cat_status, catalog_conf_policy = resolve_catalog_confirmation_policy(
            session,
            company_id=request.principal.company_id,
            capability=request.capability,
            tool_contract_id=request.tool_contract_id,
            tool_contract_version=request.tool_contract_version,
            tool_contract_hash=request.tool_contract_hash,
        )
        if cat_status == "mismatch" or (
            task_has_binding and cat_status != "matched"
        ):
            return deny(["tool_contract_mismatch"], policy_row=policy_row)
        if cat_status == "matched" and not rule_satisfies_confirmation_policy(
            rule, catalog_conf_policy
        ):
            return deny(["policy_version_invalid"], policy_row=policy_row)
    elif "@" in request.capability:
        cap_id, cap_ver = request.capability.rsplit("@", 1)
        from app.governance.tool_contract import _company_has_catalog_entry

        if task_has_binding or _company_has_catalog_entry(
            session,
            company_id=request.principal.company_id,
            tool_contract_id=cap_id,
            tool_contract_version=cap_ver,
        ):
            return deny(["tool_contract_mismatch"], policy_row=policy_row)

    # 7. Existing RBAC authority (no second permission model).
    missing_permissions = [
        triple
        for triple in rule.required_permissions
        if triple not in request.principal.effective_permissions
    ]
    if missing_permissions:
        return deny(
            ["capability_not_granted"],
            policy_row=policy_row,
            scope=request.resource_scope,
        )

    # 8. Resource scope: missing/undetermined is ambiguous, not "all".
    raw_scope = request.resource_scope
    if raw_scope is None or (
        isinstance(raw_scope, Mapping)
        and raw_scope.get("scope_type") in {None, "undetermined"}
    ):
        return _non_authorizing(
            session,
            request=request,
            decision_type="needs_clarification",
            reason_codes=["resource_scope_ambiguous"],
            policy_row=policy_row,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=supersedes,
            scope=raw_scope,
        )
    try:
        scope = validate_resource_scope(raw_scope, require_concrete=True)
    except GovernanceError as exc:
        if exc.reason_code == "resource_scope_ambiguous":
            return _non_authorizing(
                session,
                request=request,
                decision_type="needs_clarification",
                reason_codes=["resource_scope_ambiguous"],
                policy_row=policy_row,
                evaluated_at=evaluated_at,
                request_hash=request_hash,
                decision_purpose=decision_purpose,
                supersedes_decision_id=supersedes,
                scope=raw_scope,
            )
        return deny([exc.reason_code], policy_row=policy_row, scope=raw_scope)

    if scope["scope_type"] not in rule.allowed_scope_types:
        return deny(["resource_scope_denied"], policy_row=policy_row, scope=scope)
    if rule.allowed_resource_ids is not None and not set(
        scope["resource_ids"]
    ).issubset(rule.allowed_resource_ids):
        return deny(["resource_scope_denied"], policy_row=policy_row, scope=scope)
    if rule.allowed_connector_ids is not None and not set(
        scope["connector_ids"]
    ).issubset(rule.allowed_connector_ids):
        return deny(["resource_scope_denied"], policy_row=policy_row, scope=scope)
    if not set(scope["data_classifications"]).issubset(
        rule.allowed_data_classifications
    ):
        return deny(["data_classification_denied"], policy_row=policy_row, scope=scope)

    # 9. Delegation, if the caller relies on one.
    delegation_reference = request.delegation_ref or request.principal.delegation_ref
    if delegation_reference is not None:
        try:
            _validate_delegation(
                session,
                reference=delegation_reference,
                principal=request.principal,
                rule=rule,
                policy_row=policy_row,
                capability=request.capability,
                scope=scope,
                now=evaluated_at,
            )
        except GovernanceError as exc:
            return deny([exc.reason_code], policy_row=policy_row, scope=scope)
        # Persist the delegation that actually authorized this decision on the
        # decision subject, so the grant can bind and revalidate it.
        if request.principal.delegation_ref != delegation_reference:
            request = replace(
                request,
                principal=replace(
                    request.principal, delegation_ref=delegation_reference
                ),
            )

    # 10. Confirmation and approval gates (ordered by policy dual_gate_order).
    owed_reasons: list[str] = []
    confirmation_ref: dict[str, Any] | None = None
    approval_ref: dict[str, Any] | None = None

    def _eval_confirmation_gate() -> GovernanceDecision | None:
        nonlocal confirmation_ref
        if not rule.required_confirmation:
            return None
        if request.confirmation_ref is None:
            return _non_authorizing(
                session,
                request=request,
                decision_type="needs_confirmation",
                reason_codes=["confirmation_required"],
                policy_row=policy_row,
                evaluated_at=evaluated_at,
                request_hash=request_hash,
                decision_purpose=decision_purpose,
                supersedes_decision_id=supersedes,
                scope=scope,
                required_confirmation=True,
                required_approval=rule.required_approval,
            )
        try:
            confirmation_ref = validate_confirmation_ref(
                request.confirmation_ref,
                payload_hash=request.payload_hash,
                now=evaluated_at,
            )
        except GovernanceError as exc:
            return deny([exc.reason_code], policy_row=policy_row, scope=scope)
        try:
            verified = verifier.verify_confirmation(
                confirmation_ref,
                principal_id=request.principal.principal_id,
                payload_hash=request.payload_hash,
                now=evaluated_at,
            )
        except Exception:  # noqa: BLE001 - untrusted verifier: fail closed
            verified = False
        if not verified:
            # A caller-asserted reference is not evidence.
            return _non_authorizing(
                session,
                request=request,
                decision_type="needs_confirmation",
                reason_codes=["confirmation_required"],
                policy_row=policy_row,
                evaluated_at=evaluated_at,
                request_hash=request_hash,
                decision_purpose=decision_purpose,
                supersedes_decision_id=supersedes,
                scope=scope,
                required_confirmation=True,
                required_approval=rule.required_approval,
            )
        owed_reasons.append("confirmation_satisfied")
        return None

    def _eval_approval_gate() -> GovernanceDecision | None:
        nonlocal approval_ref
        if not rule.required_approval:
            return None
        if request.approval_ref is None:
            return _non_authorizing(
                session,
                request=request,
                decision_type="needs_approval",
                reason_codes=["approval_required"],
                policy_row=policy_row,
                evaluated_at=evaluated_at,
                request_hash=request_hash,
                decision_purpose=decision_purpose,
                supersedes_decision_id=supersedes,
                scope=scope,
                required_confirmation=rule.required_confirmation,
                required_approval=True,
            )
        try:
            approval_ref = validate_approval_ref(
                request.approval_ref,
                principal_id=request.principal.principal_id,
                owner_principal_ids=_owner_principal_ids(request.principal),
                payload_hash=request.payload_hash,
                now=evaluated_at,
            )
            resolved_approver = _verify_approval_evidence(
                verifier,
                approval_ref,
                principal=request.principal,
                payload_hash=request.payload_hash,
                now=evaluated_at,
            )
        except GovernanceError as exc:
            return deny([exc.reason_code], policy_row=policy_row, scope=scope)
        except Exception:  # noqa: BLE001 - untrusted verifier: fail closed
            resolved_approver = None
        if resolved_approver is None:
            return _non_authorizing(
                session,
                request=request,
                decision_type="needs_approval",
                reason_codes=["approval_required"],
                policy_row=policy_row,
                evaluated_at=evaluated_at,
                request_hash=request_hash,
                decision_purpose=decision_purpose,
                supersedes_decision_id=supersedes,
                scope=scope,
                required_confirmation=rule.required_confirmation,
                required_approval=True,
            )
        owed_reasons.append("approval_satisfied")
        return None

    if policy.dual_gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
        gate_order = (_eval_approval_gate, _eval_confirmation_gate)
    else:
        gate_order = (_eval_confirmation_gate, _eval_approval_gate)
    for gate_check in gate_order:
        gate_result = gate_check()
        if gate_result is not None:
            return gate_result

    # Anti-confusion guard (P3-1): under approve_then_confirm, a legacy or
    # pre-approval confirmation (satisfied_at < approval.decided_at) MUST NEVER
    # be accepted as a post-approval final confirmation.
    if (
        policy.dual_gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
        and rule.required_approval
        and rule.required_confirmation
        and confirmation_ref is not None
        and approval_ref is not None
    ):
        conf_satisfied_at = _parse_rfc3339(confirmation_ref.get("satisfied_at"))
        appr_decided_at = _parse_rfc3339(approval_ref.get("decided_at"))
        if (
            conf_satisfied_at is None
            or appr_decided_at is None
            or conf_satisfied_at < appr_decided_at
        ):
            return deny(["confirmation_missing"], policy_row=policy_row, scope=scope)

    # 11. Pre-evaluation is never authorizing.
    if request.pre_evaluation:
        return _non_authorizing(
            session,
            request=request,
            decision_type="pre_evaluation",
            reason_codes=["pre_evaluation_only"],
            policy_row=policy_row,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=supersedes,
            scope=scope,
            execution_mode="none",
        )

    # 12. Authorizing decisions must bind an existing task revision.  A request
    # before task creation can only be a non-authorizing pre-evaluation.
    if not request.task_id:
        return _non_authorizing(
            session,
            request=request,
            decision_type="pre_evaluation",
            reason_codes=["task_not_created"],
            policy_row=policy_row,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=supersedes,
            scope=scope,
        )
    if (
        not isinstance(request.task_revision, int)
        or isinstance(request.task_revision, bool)
        or request.task_revision < 1
    ):
        return _non_authorizing(
            session,
            request=request,
            decision_type="needs_clarification",
            reason_codes=["required_input_missing"],
            policy_row=policy_row,
            evaluated_at=evaluated_at,
            request_hash=request_hash,
            decision_purpose=decision_purpose,
            supersedes_decision_id=supersedes,
            scope=scope,
        )

    managed_required = (
        request.execution_mode == "managed_execution"
        or rule.requires_managed_execution
    )
    decision_type = (
        "managed_execution_required" if managed_required else "allow"
    )
    execution_mode = "managed_execution" if managed_required else request.execution_mode
    ttl_seconds = min(rule.ttl_seconds, policy.decision_ttl_seconds)
    if ttl_seconds < 1:
        return deny(["policy_version_invalid"], policy_row=policy_row, scope=scope)
    expires_at = evaluated_at + timedelta(seconds=ttl_seconds)

    # Managed decisions have a narrower reason-code vocabulary than allow; the
    # gate/delegation evidence lives in constraints and is re-checked by the PEP.
    if decision_type == "managed_execution_required":
        reasons = ["managed_execution_required"]
    else:
        reasons = ["policy_allowed", *owed_reasons]
        if delegation_reference is not None:
            reasons.append("delegated_authority_valid")

    constraints = _constraints(
        execution_mode=execution_mode,
        allowed_capabilities=[request.capability],
        denied_capabilities=[],
        resource_scope=scope,
        ttl_seconds=ttl_seconds,
        max_calls=rule.max_calls,
        max_cost_units=rule.max_cost_units,
        max_runtime_seconds=rule.max_runtime_seconds,
        required_confirmation=rule.required_confirmation,
        required_approval=rule.required_approval,
        confirmation_ref=confirmation_ref,
        approval_ref=approval_ref,
        risk=_request_risk(request),
        tool_contract=_request_tool_contract(request),
    )
    decision = _build_decision(
        session=session,
        request=request,
        decision_type=decision_type,
        reason_codes=reasons,
        policy_row=policy_row,
        constraints=constraints,
        evaluated_at=evaluated_at,
        expires_at=expires_at,
        decision_purpose=decision_purpose,
        supersedes_decision_id=supersedes,
    )
    return _persist(
        session,
        request=request,
        decision=decision,
        evaluated_at=evaluated_at,
        request_hash=request_hash,
        policy_row=policy_row,
    )
