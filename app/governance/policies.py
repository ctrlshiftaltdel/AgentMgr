"""Versioned governance policy store and policy-document validation.

A policy document is a plain JSON object with an explicit policy set, semantic
version, a mandatory ``default_effect: deny``, ``hard_denies`` and ordered
``rules``.  Policy versions are immutable after publication: publishing retires
the previous published row, and rollback creates a *new* version that points at
the source version through ``supersedes_id``.

The module also hosts the RFC 8785 JCS canonicalizer used for policy content
hashes, decision hashes and payload hashes.  Keeping it here avoids a second
cross-cutting utility module while keeping the dependency direction one-way:
``policies -> models/errors``; ``pdp -> policies``; ``grants/pep -> policies``.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.audit.service import record_event
from app.governance.errors import (
    ALLOW_REASON_CODES,
    DENY_REASON_CODES,
    REASON_CODES,
    PolicyError,
)
from app.governance.models import GovernancePolicyVersion
from app.governance.nextcloud_tool_ids import is_per_tool_capability, per_tool_spec
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    require_management_permission,
)

__all__ = [
    "CAPABILITY_PATTERN",
    "DEFAULT_DECISION_TTL_SECONDS",
    "DEFAULT_POLICY_SET_ID",
    "DUAL_GATE_ORDERS",
    "DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM",
    "DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE",
    "POLICY_SCOPE_TYPES",
    "PolicyDocument",
    "PolicyRule",
    "canonical_json",
    "capability_matches",
    "content_hash",
    "create_draft",
    "get_active",
    "get_version",
    "list_versions",
    "parse_policy_document",
    "parse_policy_row",
    "policy_supports_confirmation_policy",
    "publish",
    "resolve_dual_gate_order",
    "rollback",
    "rule_satisfies_confirmation_policy",
    "scope_is_subset",
    "sha256_digest",
    "validate_resource_scope",
]

DEFAULT_POLICY_SET_ID = "polset_default"
DEFAULT_DECISION_TTL_SECONDS = 900

#: Dual-gate evaluation orders driven by policy version (Phase 3 / P3-1).
#: Legacy v1.x policies default to ``confirm_then_approve``; v2.x+ policies
#: default to ``approve_then_confirm``.
DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE = "confirm_then_approve"
DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM = "approve_then_confirm"
DUAL_GATE_ORDERS: frozenset[str] = frozenset(
    {
        DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE,
        DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    }
)

#: Capability identifiers are always ``name@x.y.z`` (frozen contract).
CAPABILITY_PATTERN = re.compile(
    r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*@[0-9]+\.[0-9]+\.[0-9]+$"
)
_POLICY_SET_ID_PATTERN = re.compile(r"^polset_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SEMVER_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_SHA256_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")

#: Scope types usable by an authorizing decision/grant.  ``none`` and
#: ``undetermined`` are deliberately excluded: they never authorize execution.
POLICY_SCOPE_TYPES: frozenset[str] = frozenset(
    {
        "self",
        "department",
        "company",
        "approval_chain",
        "project",
        "record_set",
        "connector",
    }
)
ALL_SCOPE_TYPES = POLICY_SCOPE_TYPES | {"none", "undetermined"}

#: ADR-001 §3.3.1 mapping from the existing RBAC ``permissions.scope`` to the
#: governance ``resource_scope.scope_type``.  A rule that requires an RBAC
#: permission may not declare a wider resource scope type than that permission
#: actually grants (``own`` must never authorize ``company`` data).
RBAC_SCOPE_TO_RESOURCE_SCOPE: dict[str, frozenset[str]] = {
    "own": frozenset({"self"}),
    "team": frozenset({"department"}),
    "company": frozenset({"company"}),
    "authorized": frozenset({"approval_chain"}),
}
DATA_CLASSIFICATIONS = frozenset(
    {"public", "internal", "confidential", "restricted"}
)
RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})
EXECUTION_MODES = frozenset(
    {"advisory", "governed_resource_access", "managed_execution"}
)

_RESOURCE_ID_PATTERN = re.compile(r"^res_[A-Za-z0-9][A-Za-z0-9_-]{2,95}$")
_CONNECTOR_ID_PATTERN = re.compile(r"^conn_[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")


# ---------------------------------------------------------------------------
# RFC 8785 JCS canonicalization
# ---------------------------------------------------------------------------


def _utf16_sort_key(value: str) -> tuple[int, ...]:
    """Sort key using UTF-16 code units, as RFC 8785 requires."""
    encoded = value.encode("utf-16-be")
    return tuple(
        struct.unpack(">H", encoded[index : index + 2])[0]
        for index in range(0, len(encoded), 2)
    )


MAX_SAFE_INTEGER = 2**53 - 1


def _ecmascript_number(value: float) -> str:
    """Render a finite float the way ECMAScript ``Number::toString`` does.

    Python's ``repr`` and ECMAScript both print the *shortest* round-tripping
    decimal digits, so only the presentation differs: ECMAScript uses fixed
    notation for ``1e-6 <= |x| < 1e21`` and exponential notation outside that
    range, with no zero padding in the exponent (RFC 8785 JCS number rules).
    """
    if value == 0:
        # JCS maps both +0 and -0 to "0".
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))

    rendered = repr(value)
    negative = rendered.startswith("-")
    if negative:
        rendered = rendered[1:]

    if "e" in rendered or "E" in rendered:
        mantissa, _, exponent_text = rendered.lower().partition("e")
        exponent = int(exponent_text)
    else:
        mantissa, exponent = rendered, 0

    if "." in mantissa:
        whole, fraction = mantissa.split(".", 1)
    else:
        whole, fraction = mantissa, ""
    digits = (whole + fraction).lstrip("0")
    if not digits:
        return "0"
    # Exponent of the first significant digit.
    if whole.strip("0"):
        decimal_exponent = len(whole.lstrip("0")) - 1 + exponent
    else:
        first_significant = next(
            index for index, char in enumerate(fraction) if char != "0"
        )
        decimal_exponent = -(first_significant + 1) + exponent

    digits = digits.rstrip("0") or "0"
    magnitude = abs(value)
    sign = "-" if negative else ""

    if 1e-6 <= magnitude < 1e21:
        if decimal_exponent >= 0:
            if len(digits) <= decimal_exponent + 1:
                fixed = digits + "0" * (decimal_exponent + 1 - len(digits))
                return sign + fixed
            return sign + digits[: decimal_exponent + 1] + "." + digits[
                decimal_exponent + 1 :
            ]
        return sign + "0." + "0" * (-decimal_exponent - 1) + digits

    # Exponential form: d[.ddd]e±n, no leading zeros in the exponent.
    mantissa_digits = digits[0] + (
        "." + digits[1:] if len(digits) > 1 else ""
    )
    exponent_sign = "+" if decimal_exponent >= 0 else "-"
    return f"{sign}{mantissa_digits}e{exponent_sign}{abs(decimal_exponent)}"


def _canonical_number(value: float) -> str:
    if isinstance(value, bool):
        raise TypeError("bool is not a JSON number")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(
                "JCS numbers must stay within the IEEE-754 safe integer range"
            )
        return str(value)
    if not math.isfinite(value):
        raise ValueError("JCS does not allow NaN or Infinity")
    return _ecmascript_number(value)


def canonical_json(value: Any) -> str:
    """Return the RFC 8785 JCS canonical UTF-8 JSON text for ``value``.

    Only the JSON data model is accepted.  Floats are serialized using the
    ECMAScript ``Number`` form; amounts should still be strings in business
    documents, as required by the contract.  The implementation is deliberately
    small and has no third-party dependency.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _canonical_number(value)
    if isinstance(value, Mapping):
        # RFC 8785 sorts by UTF-16 code units of JSON object *names*, which are
        # always strings.  Silently coercing a non-string key (``1`` vs
        # ``"1"``) would change meaning, so refuse it instead.
        if any(not isinstance(key, str) for key in value):
            raise TypeError("JCS object keys must be strings")
        items = sorted(value.items(), key=lambda item: _utf16_sort_key(item[0]))
        return "{" + ",".join(
            canonical_json(key) + ":" + canonical_json(item)
            for key, item in items
        ) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    raise TypeError(f"value is not JSON-serializable under JCS: {type(value)!r}")


def sha256_digest(data: bytes) -> str:
    """Return ``sha256:<hex>`` for raw bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def content_hash(document: Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 of a policy document."""
    return sha256_digest(canonical_json(document).encode("utf-8"))


def payload_hash(payload: Any) -> str:
    """Return the canonical SHA-256 of a confirmation/approval payload."""
    return sha256_digest(canonical_json(payload).encode("utf-8"))


# ---------------------------------------------------------------------------
# Policy document model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PolicyRule:
    """One deterministic rule in a policy document."""

    rule_id: str
    capability: str
    required_permissions: tuple[tuple[str, str, str], ...] = ()
    allowed_scope_types: frozenset[str] = POLICY_SCOPE_TYPES
    required_confirmation: bool = False
    required_approval: bool = False
    risk_levels: frozenset[str] = RISK_LEVELS
    delegation_allowed: bool = False
    effect: str = "allow"
    reason_code: str = "policy_allowed"
    allowed_execution_modes: frozenset[str] = EXECUTION_MODES
    requires_managed_execution: bool = False
    ttl_seconds: int = DEFAULT_DECISION_TTL_SECONDS
    max_calls: int = 20
    max_cost_units: float | None = None
    max_runtime_seconds: int | None = 300
    allowed_resource_ids: frozenset[str] | None = None
    allowed_connector_ids: frozenset[str] | None = None
    allowed_data_classifications: frozenset[str] = DATA_CLASSIFICATIONS


@dataclass(frozen=True)
class PolicyDocument:
    """A validated, immutable view over a policy document."""

    policy_set_id: str
    version: str
    default_effect: str
    hard_denies: tuple[PolicyRule, ...] = ()
    rules: tuple[PolicyRule, ...] = ()
    decision_ttl_seconds: int = DEFAULT_DECISION_TTL_SECONDS
    dual_gate_order: str = DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    raw: Mapping[str, Any] = field(default_factory=dict)

    def hard_deny_for(self, capability: str) -> PolicyRule | None:
        for rule in self.hard_denies:
            if capability_matches(rule.capability, capability):
                return rule
        spec = per_tool_spec(capability)
        if spec is not None:
            return self.hard_deny_for(spec.base_capability)
        return None

    def rule_for(self, capability: str) -> PolicyRule | None:
        """Return the effective rule for a capability.

        A Nextcloud per-tool capability starts from the rule of its shared
        capability, which is the ceiling.  Rules naming the per-tool namespace,
        and any matching deny, can only narrow it.  Other allow patterns never
        grant a per-tool capability, and unknown tools match nothing.
        """
        if not is_per_tool_capability(capability):
            return self._direct_rule_for(capability)
        spec = per_tool_spec(capability)
        if spec is None:
            return None
        effective = self._direct_rule_for(spec.base_capability)
        if effective is None or effective.effect == "deny":
            return effective
        for rule in self.rules:
            if not capability_matches(rule.capability, capability):
                continue
            if rule.effect == "deny":
                return rule
            if is_per_tool_capability(rule.capability):
                effective = _narrow_rule(effective, rule)
        return effective

    def _direct_rule_for(self, capability: str) -> PolicyRule | None:
        """Return a matching rule, with deny always winning.

        A ``deny`` rule beats every ``allow`` rule for the same capability
        regardless of document order; document order only decides between
        rules of the same effect.
        """
        first_allow: PolicyRule | None = None
        for rule in self.rules:
            if not capability_matches(rule.capability, capability):
                continue
            if rule.effect == "deny":
                return rule
            if first_allow is None:
                first_allow = rule
        return first_allow


def _lower(left, right):
    """Return the smaller of two limits, where ``None`` means unlimited."""
    if left is None:
        return right
    return left if right is None else min(left, right)


def _common(left, right):
    """Intersect two allow-lists, where ``None`` means unrestricted."""
    if left is None:
        return right
    return left if right is None else left & right


def _narrow_rule(ceiling: PolicyRule, extra: PolicyRule) -> PolicyRule:
    """Combine two allow rules, keeping the stricter value of every field."""
    return replace(
        ceiling,
        required_permissions=tuple(
            dict.fromkeys(ceiling.required_permissions + extra.required_permissions)
        ),
        allowed_scope_types=ceiling.allowed_scope_types & extra.allowed_scope_types,
        required_confirmation=(
            ceiling.required_confirmation or extra.required_confirmation
        ),
        required_approval=ceiling.required_approval or extra.required_approval,
        risk_levels=ceiling.risk_levels & extra.risk_levels,
        delegation_allowed=ceiling.delegation_allowed and extra.delegation_allowed,
        allowed_execution_modes=(
            ceiling.allowed_execution_modes & extra.allowed_execution_modes
        ),
        requires_managed_execution=(
            ceiling.requires_managed_execution or extra.requires_managed_execution
        ),
        ttl_seconds=min(ceiling.ttl_seconds, extra.ttl_seconds),
        max_calls=min(ceiling.max_calls, extra.max_calls),
        max_cost_units=_lower(ceiling.max_cost_units, extra.max_cost_units),
        max_runtime_seconds=_lower(
            ceiling.max_runtime_seconds, extra.max_runtime_seconds
        ),
        allowed_resource_ids=_common(
            ceiling.allowed_resource_ids, extra.allowed_resource_ids
        ),
        allowed_connector_ids=_common(
            ceiling.allowed_connector_ids, extra.allowed_connector_ids
        ),
        allowed_data_classifications=(
            ceiling.allowed_data_classifications & extra.allowed_data_classifications
        ),
    )


def authorization_pattern_matches(pattern: str, capability: str) -> bool:
    """Whether an authorization for ``pattern`` covers ``capability``.

    A per-tool capability needs an authorization naming exactly that tool.
    Shared capabilities and name wildcards never extend to it.
    """
    if not is_per_tool_capability(capability):
        return capability_matches(pattern, capability)
    spec = per_tool_spec(capability)
    return (
        spec is not None
        and pattern.rsplit("@", 1)[0] == spec.contract_id
        and capability_matches(pattern, capability)
    )


def capability_matches(pattern: str, capability: str) -> bool:
    """Match a policy capability pattern against an exact capability.

    Both sides must use the ``name@x.y.z`` shape.  Patterns may use ``*`` in
    either the name or the version (``expense.*@1.0.0``, ``expense.read@*``).
    """
    if "@" not in pattern or "@" not in capability:
        return False
    pattern_name, pattern_version = pattern.rsplit("@", 1)
    name, version = capability.rsplit("@", 1)
    return fnmatch.fnmatchcase(name, pattern_name) and fnmatch.fnmatchcase(
        version, pattern_version
    )


def _is_capability_pattern(value: str) -> bool:
    if not isinstance(value, str) or "@" not in value:
        return False
    name, version = value.rsplit("@", 1)
    if not name or not version:
        return False
    name_parts = name.split(".")
    if any(
        not re.fullmatch(r"[a-z*][a-z0-9_*]*", part) for part in name_parts
    ):
        return False
    return bool(re.fullmatch(r"[0-9*][0-9.*]*", version))


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(
            "policy_version_invalid", context={"field": field_name}
        )
    return value


def _require_int(
    value: Any, field_name: str, *, minimum: int, maximum: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError("policy_version_invalid", context={"field": field_name})
    if not minimum <= value <= maximum:
        raise PolicyError("policy_version_invalid", context={"field": field_name})
    return value


def _string_set(value: Any, field_name: str) -> frozenset[str]:
    if not isinstance(value, (list, tuple)) or not all(
        isinstance(item, str) for item in value
    ):
        raise PolicyError("policy_version_invalid", context={"field": field_name})
    return frozenset(value)


def _permissions(value: Any, field_name: str) -> tuple[tuple[str, str, str], ...]:
    if not isinstance(value, (list, tuple)):
        raise PolicyError("policy_version_invalid", context={"field": field_name})
    triples: list[tuple[str, str, str]] = []
    for item in value:
        if (
            not isinstance(item, (list, tuple))
            or len(item) != 3
            or not all(isinstance(part, str) for part in item)
        ):
            raise PolicyError(
                "policy_version_invalid", context={"field": field_name}
            )
        resource, action, scope = item
        if scope not in {"own", "team", "company", "authorized"}:
            raise PolicyError(
                "policy_version_invalid", context={"field": field_name}
            )
        triples.append((resource, action, scope))
    return tuple(triples)


def _resource_ids(value: Any, field_name: str, pattern: re.Pattern[str]) -> frozenset[str]:
    ids = _string_set(value, field_name)
    for resource_id in ids:
        if not pattern.fullmatch(resource_id):
            raise PolicyError(
                "policy_version_invalid", context={"field": field_name}
            )
    return ids


def _parse_rule(raw: Mapping[str, Any], *, default_effect: str = "allow") -> PolicyRule:
    if not isinstance(raw, Mapping):
        raise PolicyError("policy_version_invalid", context={"field": "rules"})
    unknown = set(raw) - {
        "rule_id",
        "capability",
        "required_permissions",
        "allowed_scope_types",
        "required_confirmation",
        "required_approval",
        "risk_levels",
        "delegation_allowed",
        "effect",
        "reason_code",
        "allowed_execution_modes",
        "requires_managed_execution",
        "ttl_seconds",
        "max_calls",
        "max_cost_units",
        "max_runtime_seconds",
        "allowed_resource_ids",
        "allowed_connector_ids",
        "allowed_data_classifications",
    }
    if unknown:
        raise PolicyError(
            "policy_version_invalid", context={"field": "rules", "unknown": sorted(unknown)}
        )

    rule_id = raw.get("rule_id")
    capability = raw.get("capability")
    if rule_id is None and default_effect == "deny" and isinstance(capability, str):
        rule_id = "hard_deny_" + re.sub(r"[^A-Za-z0-9_-]", "_", capability)
    if not isinstance(rule_id, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{2,63}", rule_id
    ):
        raise PolicyError("policy_version_invalid", context={"field": "rule_id"})
    if not isinstance(capability, str) or not _is_capability_pattern(capability):
        raise PolicyError("policy_version_invalid", context={"field": "capability"})

    effect = raw.get("effect", default_effect)
    if effect not in {"allow", "deny"}:
        raise PolicyError("policy_version_invalid", context={"field": "effect"})
    # The default reason code follows the *rule's* effect, never the document
    # default: a deny rule without a reason must emit a deny reason.
    reason_code = raw.get(
        "reason_code", "policy_denied" if effect == "deny" else "policy_allowed"
    )
    if not isinstance(reason_code, str) or reason_code not in REASON_CODES:
        raise PolicyError("policy_version_invalid", context={"field": "reason_code"})
    allowed_reasons = (
        ALLOW_REASON_CODES if effect == "allow" else DENY_REASON_CODES
    )
    if reason_code not in allowed_reasons:
        raise PolicyError(
            "policy_version_invalid",
            context={
                "field": "reason_code",
                "reason": "not_valid_for_effect",
                "effect": effect,
            },
        )

    allowed_scope_types = _string_set(
        raw.get("allowed_scope_types", sorted(POLICY_SCOPE_TYPES)),
        "allowed_scope_types",
    )
    if not allowed_scope_types.issubset(POLICY_SCOPE_TYPES):
        raise PolicyError(
            "policy_version_invalid", context={"field": "allowed_scope_types"}
        )

    required_permissions = _permissions(
        raw.get("required_permissions", []), "required_permissions"
    )
    # ADR-001 §3.3.1: RBAC scope must map onto the matching resource scope.
    # Requiring ``own`` may never authorize ``department``/``company`` data.
    for _resource, _action, rbac_scope in required_permissions:
        mapped = RBAC_SCOPE_TO_RESOURCE_SCOPE[rbac_scope]
        if not allowed_scope_types.issubset(mapped):
            raise PolicyError(
                "policy_version_invalid",
                context={
                    "field": "allowed_scope_types",
                    "reason": "rbac_scope_mismatch",
                    "rbac_scope": rbac_scope,
                },
            )

    risk_levels = _string_set(raw.get("risk_levels", sorted(RISK_LEVELS)), "risk_levels")
    if not risk_levels.issubset(RISK_LEVELS):
        raise PolicyError("policy_version_invalid", context={"field": "risk_levels"})

    allowed_modes = _string_set(
        raw.get("allowed_execution_modes", sorted(EXECUTION_MODES)),
        "allowed_execution_modes",
    )
    if not allowed_modes.issubset(EXECUTION_MODES):
        raise PolicyError(
            "policy_version_invalid", context={"field": "allowed_execution_modes"}
        )

    allowed_classes = _string_set(
        raw.get("allowed_data_classifications", sorted(DATA_CLASSIFICATIONS)),
        "allowed_data_classifications",
    )
    if not allowed_classes.issubset(DATA_CLASSIFICATIONS):
        raise PolicyError(
            "policy_version_invalid",
            context={"field": "allowed_data_classifications"},
        )

    ttl_seconds = _require_int(
        raw.get("ttl_seconds", DEFAULT_DECISION_TTL_SECONDS),
        "ttl_seconds",
        minimum=1,
        maximum=86400,
    )
    max_calls = _require_int(raw.get("max_calls", 20), "max_calls", minimum=1, maximum=100000)
    max_runtime_seconds = raw.get("max_runtime_seconds", 300)
    if max_runtime_seconds is not None:
        max_runtime_seconds = _require_int(
            max_runtime_seconds,
            "max_runtime_seconds",
            minimum=1,
            maximum=86400,
        )
        if max_runtime_seconds > ttl_seconds:
            raise PolicyError(
                "policy_version_invalid", context={"field": "max_runtime_seconds"}
            )
    max_cost_units = raw.get("max_cost_units")
    if max_cost_units is not None:
        if isinstance(max_cost_units, bool) or not isinstance(
            max_cost_units, (int, float)
        ):
            raise PolicyError(
                "policy_version_invalid", context={"field": "max_cost_units"}
            )
        if max_cost_units < 0 or max_cost_units > 100_000_000:
            raise PolicyError(
                "policy_version_invalid", context={"field": "max_cost_units"}
            )

    allowed_resource_ids = raw.get("allowed_resource_ids")
    allowed_connector_ids = raw.get("allowed_connector_ids")

    return PolicyRule(
        rule_id=rule_id,
        capability=capability,
        required_permissions=required_permissions,
        allowed_scope_types=frozenset(allowed_scope_types),
        required_confirmation=_require_bool(
            raw.get("required_confirmation", False), "required_confirmation"
        ),
        required_approval=_require_bool(
            raw.get("required_approval", False), "required_approval"
        ),
        risk_levels=frozenset(risk_levels),
        delegation_allowed=_require_bool(
            raw.get("delegation_allowed", False), "delegation_allowed"
        ),
        effect=effect,
        reason_code=reason_code,
        allowed_execution_modes=frozenset(allowed_modes),
        requires_managed_execution=_require_bool(
            raw.get("requires_managed_execution", False),
            "requires_managed_execution",
        ),
        ttl_seconds=ttl_seconds,
        max_calls=max_calls,
        max_cost_units=max_cost_units,
        max_runtime_seconds=max_runtime_seconds,
        allowed_resource_ids=(
            _resource_ids(allowed_resource_ids, "allowed_resource_ids", _RESOURCE_ID_PATTERN)
            if allowed_resource_ids is not None
            else None
        ),
        allowed_connector_ids=(
            _resource_ids(
                allowed_connector_ids, "allowed_connector_ids", _CONNECTOR_ID_PATTERN
            )
            if allowed_connector_ids is not None
            else None
        ),
        allowed_data_classifications=frozenset(allowed_classes),
    )


def resolve_dual_gate_order(
    version: str | None,
    *,
    explicit_order: str | None = None,
    allow_order_override: bool = False,
) -> str:
    """Resolve the dual-gate order from policy version (fail closed).

    * ``v1.x`` (major == 1) enforces ``confirm_then_approve``;
    * ``v2.x+`` (major >= 2) enforces ``approve_then_confirm``;
    * missing, non-semver, or ``0.x`` versions fail closed with
      ``policy_version_invalid``;
    * an explicit ``dual_gate_order`` that contradicts the major version is
      rejected unless ``allow_order_override=True`` (reserved strictly for
      verified rollback versions).
    """
    if not isinstance(version, str) or not _SEMVER_PATTERN.fullmatch(version):
        raise PolicyError("policy_version_invalid", context={"field": "version"})
    major = int(version.split(".", 1)[0])
    if major < 1:
        raise PolicyError("policy_version_invalid", context={"field": "version"})
    version_default = (
        DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
        if major == 1
        else DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
    )
    if explicit_order is not None:
        if not isinstance(explicit_order, str) or explicit_order not in DUAL_GATE_ORDERS:
            raise PolicyError(
                "policy_version_invalid", context={"field": "dual_gate_order"}
            )
        if not allow_order_override and explicit_order != version_default:
            raise PolicyError(
                "policy_version_invalid",
                context={
                    "field": "dual_gate_order",
                    "reason": "dual_gate_order_version_mismatch",
                },
            )
        return explicit_order
    return version_default


def parse_policy_document(
    document: Mapping[str, Any],
    *,
    allow_order_override: bool = False,
) -> PolicyDocument:
    """Validate a raw policy document and return an immutable view.

    Unknown top-level or rule keys are rejected: silently ignoring a field an
    author believed was enforced is a security bug, not a convenience.
    """
    if not isinstance(document, Mapping):
        raise PolicyError("policy_version_invalid", context={"field": "document"})
    allowed_keys = {
        "policy_set_id",
        "version",
        "default_effect",
        "hard_denies",
        "rules",
        "decision_ttl_seconds",
        "dual_gate_order",
        "description",
    }
    unknown = set(document) - allowed_keys
    if unknown:
        raise PolicyError(
            "policy_version_invalid", context={"unknown": sorted(unknown)}
        )

    policy_set_id = document.get("policy_set_id")
    version = document.get("version")
    if not isinstance(policy_set_id, str) or not _POLICY_SET_ID_PATTERN.fullmatch(
        policy_set_id
    ):
        raise PolicyError("policy_version_invalid", context={"field": "policy_set_id"})
    if not isinstance(version, str) or not _SEMVER_PATTERN.fullmatch(version):
        raise PolicyError("policy_version_invalid", context={"field": "version"})
    dual_gate_order = resolve_dual_gate_order(
        version,
        explicit_order=document.get("dual_gate_order"),
        allow_order_override=allow_order_override,
    )

    # Fail closed: a document that says anything other than deny-by-default is
    # not a valid AgentMgr policy.
    if document.get("default_effect") != "deny":
        raise PolicyError("policy_version_invalid", context={"field": "default_effect"})

    hard_denies_raw = document.get("hard_denies", [])
    rules_raw = document.get("rules", [])
    if not isinstance(hard_denies_raw, (list, tuple)) or not isinstance(
        rules_raw, (list, tuple)
    ):
        raise PolicyError("policy_version_invalid", context={"field": "rules"})

    hard_denies: list[PolicyRule] = []
    for index, raw in enumerate(hard_denies_raw):
        parsed = _parse_rule(raw, default_effect="deny")
        if parsed.effect != "deny":
            raise PolicyError(
                "policy_version_invalid",
                context={"field": "hard_denies", "index": index},
            )
        hard_denies.append(parsed)

    rules: list[PolicyRule] = []
    seen_rule_ids: set[str] = set()
    for raw in rules_raw:
        parsed = _parse_rule(raw)
        if parsed.rule_id in seen_rule_ids:
            raise PolicyError(
                "policy_version_invalid", context={"field": "rule_id"}
            )
        seen_rule_ids.add(parsed.rule_id)
        rules.append(parsed)

    decision_ttl_seconds = _require_int(
        document.get("decision_ttl_seconds", DEFAULT_DECISION_TTL_SECONDS),
        "decision_ttl_seconds",
        minimum=1,
        maximum=86400,
    )

    return PolicyDocument(
        policy_set_id=policy_set_id,
        version=version,
        default_effect="deny",
        hard_denies=tuple(hard_denies),
        rules=tuple(rules),
        decision_ttl_seconds=decision_ttl_seconds,
        dual_gate_order=dual_gate_order,
        raw=dict(document),
    )


# ---------------------------------------------------------------------------
# Scope helpers
# ---------------------------------------------------------------------------


def validate_resource_scope(
    scope: Mapping[str, Any] | None,
    *,
    require_concrete: bool = True,
) -> dict[str, Any]:
    """Validate and normalize a resource-scope object.

    Empty sets mean "no resources of this kind", never "all resources".  An
    authorizing scope must be concrete and must list at least one resource or
    connector plus at least one data classification.
    """
    if scope is None:
        scope = {"scope_type": "undetermined"}
    if not isinstance(scope, Mapping):
        raise PolicyError(
            "resource_scope_ambiguous", context={"field": "resource_scope"}
        )
    allowed_keys = {
        "scope_type",
        "resource_ids",
        "connector_ids",
        "data_classifications",
        "exclude_resource_ids",
    }
    unknown = set(scope) - allowed_keys
    if unknown:
        raise PolicyError(
            "resource_scope_ambiguous", context={"unknown": sorted(unknown)}
        )

    scope_type = scope.get("scope_type")
    if scope_type not in ALL_SCOPE_TYPES:
        raise PolicyError(
            "resource_scope_denied", context={"field": "scope_type"}
        )

    def _ids(field_name: str, pattern: re.Pattern[str], maximum: int) -> list[str]:
        value = scope.get(field_name, [])
        if not isinstance(value, (list, tuple)) or not all(
            isinstance(item, str) for item in value
        ):
            raise PolicyError(
                "resource_scope_ambiguous", context={"field": field_name}
            )
        if len(value) > maximum:
            raise PolicyError(
                "resource_scope_denied", context={"field": field_name}
            )
        if len(set(value)) != len(value):
            raise PolicyError(
                "resource_scope_ambiguous", context={"field": field_name}
            )
        for item in value:
            if not pattern.fullmatch(item):
                raise PolicyError(
                    "resource_scope_denied", context={"field": field_name}
                )
        return list(value)

    resource_ids = _ids("resource_ids", _RESOURCE_ID_PATTERN, 1000)
    connector_ids = _ids("connector_ids", _CONNECTOR_ID_PATTERN, 32)
    exclude_resource_ids = _ids(
        "exclude_resource_ids", _RESOURCE_ID_PATTERN, 1000
    )
    classifications = scope.get("data_classifications", [])
    if not isinstance(classifications, (list, tuple)) or not all(
        isinstance(item, str) for item in classifications
    ):
        raise PolicyError(
            "resource_scope_ambiguous", context={"field": "data_classifications"}
        )
    if len(set(classifications)) != len(classifications):
        raise PolicyError(
            "resource_scope_ambiguous", context={"field": "data_classifications"}
        )
    if not set(classifications).issubset(DATA_CLASSIFICATIONS):
        raise PolicyError(
            "data_classification_denied", context={"field": "data_classifications"}
        )

    if set(resource_ids) & set(exclude_resource_ids):
        raise PolicyError(
            "resource_scope_denied", context={"field": "exclude_resource_ids"}
        )

    if scope_type in {"none", "undetermined"}:
        if resource_ids or connector_ids or exclude_resource_ids or classifications:
            raise PolicyError(
                "resource_scope_denied", context={"field": "scope_type"}
            )
    elif require_concrete:
        if not resource_ids and not connector_ids:
            raise PolicyError(
                "resource_scope_ambiguous", context={"field": "resource_ids"}
            )
        if not classifications:
            raise PolicyError(
                "resource_scope_ambiguous", context={"field": "data_classifications"}
            )

    return {
        "scope_type": scope_type,
        "resource_ids": resource_ids,
        "connector_ids": connector_ids,
        "data_classifications": list(classifications),
        "exclude_resource_ids": exclude_resource_ids,
    }


def scope_is_subset(requested: Mapping[str, Any], allowed: Mapping[str, Any]) -> bool:
    """Return whether ``requested`` stays inside ``allowed``.

    Scope-type changes are refused (a grant cannot silently widen or reinterpret
    the type), resources/connectors/classifications must be subsets, and the
    exclusion set may only grow.
    """
    try:
        want = validate_resource_scope(requested, require_concrete=False)
        have = validate_resource_scope(allowed, require_concrete=False)
    except PolicyError:
        return False
    if want["scope_type"] != have["scope_type"]:
        return False
    if not set(want["resource_ids"]).issubset(have["resource_ids"]):
        return False
    if not set(want["connector_ids"]).issubset(have["connector_ids"]):
        return False
    if not set(want["data_classifications"]).issubset(
        have["data_classifications"]
    ):
        return False
    if not set(have["exclude_resource_ids"]).issubset(
        want["exclude_resource_ids"]
    ):
        return False
    return True


# ---------------------------------------------------------------------------
# Store operations
# ---------------------------------------------------------------------------


def _audit(
    session: Session,
    *,
    actor_id: int | None,
    action: str,
    row: GovernancePolicyVersion,
    extra: Mapping[str, Any] | None = None,
) -> None:
    details: dict[str, Any] = {
        "policy_set_id": row.policy_set_id,
        "version": row.version,
        "content_hash": row.content_hash,
        "status": row.status,
        "company_id": row.company_id,
    }
    if extra:
        details.update(extra)
    record_event(
        session,
        actor_id=actor_id,
        action=action,
        resource_type="governance_policy_version",
        resource_id=f"{row.policy_set_id}@{row.version}",
        details=details,
    )


# Append-only audit event marking a draft as generated by service onboarding.
# The mark lives outside the policy document, so copies and rollbacks of that
# document do not inherit it.
_ONBOARDING_DRAFT_ACTION = "governance.policy.onboarding_draft_created"


def lock_default_policy_set(session: Session, company_id: int) -> None:
    """Serialize changes to one company's default policy set until commit."""

    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"default_policy_set:{company_id}"},
    )


def record_onboarding_draft(
    session: Session,
    row: GovernancePolicyVersion,
    *,
    principal: GovernancePrincipal,
) -> None:
    """Bind an onboarding draft to the published version it was built from."""

    _audit(
        session,
        actor_id=audit_actor_id(principal),
        action=_ONBOARDING_DRAFT_ACTION,
        row=row,
        extra={
            "policy_version_id": row.id,
            "baseline_policy_version_id": row.supersedes_id,
        },
    )


def onboarding_draft_baseline(
    session: Session, row: GovernancePolicyVersion
) -> tuple[bool, int | None]:
    """Return (generated by onboarding, recorded baseline id) for a version."""

    events = session.scalars(
        select(AuditEvent).where(
            AuditEvent.resource_type == "governance_policy_version",
            AuditEvent.resource_id == f"{row.policy_set_id}@{row.version}",
            AuditEvent.action == _ONBOARDING_DRAFT_ACTION,
        )
    )
    for event in events:
        details = event.details
        if (
            details.get("company_id") == row.company_id
            and details.get("policy_version_id") == row.id
        ):
            return True, details.get("baseline_policy_version_id")
    return False, None


def _require_current_baseline(
    session: Session, row: GovernancePolicyVersion
) -> None:
    """Reject an onboarding draft whose baseline is no longer published.

    Manual drafts carry no mark and are unaffected.  The caller must hold
    lock_default_policy_set.
    """

    generated, baseline_id = onboarding_draft_baseline(session, row)
    if not generated:
        return
    published_id = session.scalar(
        select(GovernancePolicyVersion.id).where(
            GovernancePolicyVersion.company_id == row.company_id,
            GovernancePolicyVersion.policy_set_id == row.policy_set_id,
            GovernancePolicyVersion.status == "published",
        )
    )
    if published_id != baseline_id:
        raise PolicyError(
            "policy_version_invalid",
            context={
                "policy_set_id": row.policy_set_id,
                "version": row.version,
                "reason": "stale_onboarding_draft",
            },
        )


def _create_draft_internal(
    session: Session,
    document: Mapping[str, Any],
    *,
    principal: GovernancePrincipal,
    supersedes_id: int | None = None,
    allow_order_override: bool = False,
) -> GovernancePolicyVersion:
    require_management_permission(principal)
    company_id = principal.company_id
    if company_id is None:
        raise PolicyError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    actor_id = audit_actor_id(principal)
    parsed = parse_policy_document(
        document, allow_order_override=allow_order_override
    )
    existing = session.scalar(
        select(GovernancePolicyVersion.id).where(
            GovernancePolicyVersion.company_id == company_id,
            GovernancePolicyVersion.policy_set_id == parsed.policy_set_id,
            GovernancePolicyVersion.version == parsed.version,
        )
    )
    if existing is not None:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": parsed.policy_set_id, "version": parsed.version},
        )
    if supersedes_id is not None:
        superseded = session.get(GovernancePolicyVersion, supersedes_id)
        if (
            superseded is None
            or superseded.policy_set_id != parsed.policy_set_id
            or superseded.company_id != company_id
        ):
            raise PolicyError("policy_version_invalid", context={"field": "supersedes_id"})

    row = GovernancePolicyVersion(
        company_id=company_id,
        policy_set_id=parsed.policy_set_id,
        version=parsed.version,
        status="draft",
        document=dict(document),
        content_hash=content_hash(document),
        created_by_employee_id=actor_id,
        supersedes_id=supersedes_id,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor_id=actor_id,
        action="governance.policy.draft_created",
        row=row,
    )
    return row


def create_draft(
    session: Session,
    document: Mapping[str, Any],
    *,
    principal: GovernancePrincipal,
    supersedes_id: int | None = None,
) -> GovernancePolicyVersion:
    """Validate ``document`` and persist a new ``draft`` policy version.

    A draft is a management operation: the caller must be a resolved principal
    holding the existing ``identity/manage/company`` permission.

    ``created_by_employee_id`` and the audit actor are derived from the
    resolved principal, never from a caller-supplied id: a request body cannot
    attribute a policy change to somebody else.
    """
    return _create_draft_internal(
        session,
        document,
        principal=principal,
        supersedes_id=supersedes_id,
        allow_order_override=False,
    )


def _canonical_rollback_body(document: Mapping[str, Any]) -> str:
    """Canonical hash of a policy document excluding only rollback metadata.

    Rollback legitimately rewrites ``version`` and preserves the target's
    effective ``dual_gate_order``; every other field (rules, hard_denies,
    default_effect, policy_set_id, decision_ttl_seconds, description) MUST
    match the historical rollback target byte-for-byte under JCS.
    """
    body = dict(document)
    body.pop("version", None)
    body.pop("dual_gate_order", None)
    return content_hash(body)


def _is_verified_rollback_override(
    session: Session,
    row: Any,
    *,
    explicit_order: str,
) -> bool:
    """Verify that a contradictory ``dual_gate_order`` comes from an authorized rollback.

    A policy row may carry a ``dual_gate_order`` that contradicts its semver
    major ONLY when:
    1. ``supersedes_id`` is set and ``row.status in ('published', 'retired')``
       with an intact ``content_hash``;
    2. an append-only ``AuditEvent`` (``action='governance.policy.rolled_back'``,
       ``resource_type='governance_policy_version'``,
       ``resource_id='{policy_set_id}@{version}'``) binds ``(company_id,
       policy_set_id, version, content_hash)`` to a specific ``target_version``;
    3. that exact earlier non-draft target row (``target.id < row.id``,
       ``status in ('published', 'retired')``) has an intact ``content_hash``,
       matches the audited target hash/id when recorded, carries an effective
       ``dual_gate_order`` equal to ``explicit_order``, and has an identical
       canonical policy body (excluding only ``version`` and
       ``dual_gate_order``).
    """
    if getattr(row, "supersedes_id", None) is None:
        return False
    status = getattr(row, "status", None)
    if status not in ("published", "retired"):
        return False
    company_id = getattr(row, "company_id", None)
    policy_set_id = getattr(row, "policy_set_id", None)
    version = getattr(row, "version", None)
    row_id = getattr(row, "id", None)
    row_hash = getattr(row, "content_hash", None)
    document = getattr(row, "document", None)
    if (
        company_id is None
        or not isinstance(policy_set_id, str)
        or not policy_set_id
        or not isinstance(version, str)
        or not version
        or row_id is None
        or not isinstance(row_hash, str)
        or not isinstance(document, Mapping)
    ):
        return False
    try:
        if content_hash(document) != row_hash:
            return False
        expected_body = _canonical_rollback_body(document)
    except (TypeError, ValueError):
        return False

    audit_rows = list(
        session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.resource_type == "governance_policy_version",
                AuditEvent.resource_id == f"{policy_set_id}@{version}",
                AuditEvent.action == "governance.policy.rolled_back",
            )
            .order_by(AuditEvent.id.desc())
        )
    )
    for evt in audit_rows:
        details = evt.details
        if not isinstance(details, Mapping):
            continue
        if details.get("company_id") != company_id:
            continue
        if details.get("policy_set_id") != policy_set_id:
            continue
        if details.get("version") != version:
            continue
        if details.get("content_hash") != row_hash:
            continue
        if details.get("policy_version_id") != row_id:
            continue
        target_version = details.get("target_version")
        if not isinstance(target_version, str) or not target_version:
            continue
        target = get_version(
            session, policy_set_id, target_version, company_id=company_id
        )
        if target is None or target.id >= row_id:
            continue
        if target.status not in ("published", "retired"):
            continue
        if not isinstance(target.document, Mapping):
            continue
        try:
            if content_hash(target.document) != target.content_hash:
                continue
        except (TypeError, ValueError):
            continue
        if details.get("target_policy_version_id") != target.id:
            continue
        if details.get("target_content_hash") != target.content_hash:
            continue
        try:
            if _canonical_rollback_body(target.document) != expected_body:
                continue
            target_order = parse_policy_row(session, target).dual_gate_order
        except (PolicyError, TypeError, ValueError):
            continue
        if target_order == explicit_order:
            return True
    return False


def parse_policy_row(session: Session, row: Any) -> PolicyDocument:
    """Parse a persisted policy row with centralized rollback-provenance verification.

    Normal policies (no ``dual_gate_order`` override contradicting their semver
    major) are parsed directly without extra queries.  Contradictory orders are
    accepted ONLY when :func:`_is_verified_rollback_override` proves an
    authorized rollback audit record binds the row to an earlier non-draft
    target version carrying that gate order and canonical body.
    """
    document = getattr(row, "document", None)
    if not isinstance(document, Mapping):
        raise PolicyError("policy_version_invalid", context={"field": "document"})
    explicit_order = document.get("dual_gate_order")
    allow_override = False
    if isinstance(explicit_order, str) and explicit_order in DUAL_GATE_ORDERS:
        try:
            native_order = resolve_dual_gate_order(
                document.get("version"), explicit_order=None
            )
        except PolicyError:
            native_order = None
        if native_order is not None and explicit_order != native_order:
            allow_override = _is_verified_rollback_override(
                session, row, explicit_order=explicit_order
            )
    return parse_policy_document(
        document, allow_order_override=allow_override
    )


def _publish_internal(
    session: Session,
    policy_version_id: int,
    *,
    principal: GovernancePrincipal,
    now: datetime | None = None,
    allow_verified_rollback: bool = False,
) -> GovernancePolicyVersion:
    require_management_permission(principal)
    company_id = principal.company_id
    if company_id is None:
        raise PolicyError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    actor_id = audit_actor_id(principal)
    timestamp = now or datetime.now(UTC)
    row = session.get(
        GovernancePolicyVersion,
        policy_version_id,
        with_for_update=True,
        populate_existing=True,
    )
    if row is None:
        raise PolicyError("policy_version_invalid", context={"field": "policy_version_id"})
    if row.company_id is None or row.company_id != company_id:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_version_id": policy_version_id, "reason": "company_scope_mismatch"},
        )
    if row.status == "published":
        return row
    if row.status != "draft":
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": row.policy_set_id, "version": row.version},
        )

    # Recompute the hash: a draft whose stored hash no longer matches its
    # document must not be promoted.
    if content_hash(row.document) != row.content_hash:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": row.policy_set_id, "version": row.version},
        )
    if allow_verified_rollback:
        parse_policy_document(row.document, allow_order_override=True)
    else:
        parse_policy_row(session, row)

    if row.policy_set_id == DEFAULT_POLICY_SET_ID:
        # Every publication of the set takes the lock, so none can slip in
        # between the baseline check and the retirement below.
        lock_default_policy_set(session, company_id)
        _require_current_baseline(session, row)

    session.execute(
        update(GovernancePolicyVersion)
        .where(
            GovernancePolicyVersion.company_id == row.company_id,
            GovernancePolicyVersion.policy_set_id == row.policy_set_id,
            GovernancePolicyVersion.status == "published",
            GovernancePolicyVersion.id != row.id,
        )
        .values(status="retired", retired_at=timestamp)
    )
    session.flush()

    row.status = "published"
    row.published_at = timestamp
    row.retired_at = None
    session.flush()
    _audit(
        session,
        actor_id=actor_id,
        action="governance.policy.published",
        row=row,
    )
    return row


def publish(
    session: Session,
    policy_version_id: int,
    *,
    principal: GovernancePrincipal,
    now: datetime | None = None,
) -> GovernancePolicyVersion:
    """Publish a draft, retiring the currently published version of the set.

    The audit actor is the resolved principal, never a caller-supplied
    employee id.
    """
    return _publish_internal(
        session,
        policy_version_id=policy_version_id,
        principal=principal,
        now=now,
        allow_verified_rollback=False,
    )


def get_version(
    session: Session,
    policy_set_id: str,
    version: str,
    *,
    company_id: int | None = None,
) -> GovernancePolicyVersion | None:
    """Return a specific policy version regardless of status.

    When ``company_id`` is supplied the lookup is strictly company-scoped
    (historical isolated rows with ``NULL`` are never matched).  Without it
    the legacy single-organisation lookup is preserved and an ambiguous
    multi-company result fails closed.
    """
    stmt = select(GovernancePolicyVersion).where(
        GovernancePolicyVersion.policy_set_id == policy_set_id,
        GovernancePolicyVersion.version == version,
    )
    if company_id is not None:
        stmt = stmt.where(GovernancePolicyVersion.company_id == company_id)
    else:
        stmt = stmt.where(GovernancePolicyVersion.company_id.is_not(None))
    rows = session.scalars(stmt).all()
    if len(rows) > 1:
        raise PolicyError(
            "policy_version_invalid",
            context={
                "policy_set_id": policy_set_id,
                "version": version,
                "reason": "ambiguous_company_scope",
            },
        )
    return rows[0] if rows else None


def get_active(
    session: Session,
    policy_set_id: str = DEFAULT_POLICY_SET_ID,
    version: str | None = None,
    *,
    company_id: int | None = None,
) -> GovernancePolicyVersion | None:
    """Return the active published version, or ``None`` (callers fail closed).

    When ``version`` is supplied it must be the *published* version; an old or
    draft version reference is never silently accepted.  Passing ``company_id``
    restricts the lookup to that organisation and excludes isolated legacy rows;
    callers without a company context keep the legacy global lookup, which
    fails closed if more than one organisation publishes the same set/version.
    """
    stmt = (
        select(GovernancePolicyVersion)
        .where(
            GovernancePolicyVersion.policy_set_id == policy_set_id,
            GovernancePolicyVersion.status == "published",
        )
        .execution_options(populate_existing=True)
    )
    if company_id is not None:
        stmt = stmt.where(GovernancePolicyVersion.company_id == company_id)
    else:
        stmt = stmt.where(GovernancePolicyVersion.company_id.is_not(None))
    if version is not None:
        stmt = stmt.where(GovernancePolicyVersion.version == version)
    rows = session.scalars(stmt).all()
    if len(rows) > 1:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": policy_set_id, "reason": "multiple_published"},
        )
    return rows[0] if rows else None


def list_versions(
    session: Session,
    policy_set_id: str,
    *,
    company_id: int | None = None,
) -> list[GovernancePolicyVersion]:
    """Return all versions of a policy set, newest first by semantic version."""
    stmt = select(GovernancePolicyVersion).where(
        GovernancePolicyVersion.policy_set_id == policy_set_id
    )
    if company_id is not None:
        stmt = stmt.where(GovernancePolicyVersion.company_id == company_id)
    else:
        stmt = stmt.where(GovernancePolicyVersion.company_id.is_not(None))
    rows = list(session.scalars(stmt))

    def _key(row: GovernancePolicyVersion) -> tuple[int, int, int]:
        return tuple(int(part) for part in row.version.split("."))  # type: ignore[return-value]

    return sorted(rows, key=_key, reverse=True)


def _next_version(
    session: Session,
    policy_set_id: str,
    *,
    company_id: int,
    base: str | None = None,
) -> str:
    versions = [
        row.version
        for row in list_versions(session, policy_set_id, company_id=company_id)
    ]
    if base is None:
        if not versions:
            return "1.0.0"
        base = versions[0]
    parts = base.split(".")
    if len(parts) != 3:
        raise PolicyError("policy_version_invalid", context={"field": "version"})
    major, minor, patch = (int(part) for part in parts)
    candidate = f"{major}.{minor}.{patch + 1}"
    while (
        get_version(session, policy_set_id, candidate, company_id=company_id)
        is not None
    ):
        patch += 1
        candidate = f"{major}.{minor}.{patch + 1}"
    return candidate


def rollback(
    session: Session,
    *,
    principal: GovernancePrincipal,
    policy_set_id: str,
    target_version: str,
    new_version: str | None = None,
    now: datetime | None = None,
) -> GovernancePolicyVersion:
    """Restore a previous policy as a **new** published version.

    The target row is read, never mutated.  A new version is created with
    ``supersedes_id`` pointing at the current published version (or the target
    if there is none), preserving the full version history.  The audit actor is
    the resolved principal throughout.
    """
    require_management_permission(principal)
    company_id = principal.company_id
    if company_id is None:
        raise PolicyError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    actor_id = audit_actor_id(principal)
    if policy_set_id == DEFAULT_POLICY_SET_ID:
        # Lock before inserting the new version to keep one lock order with
        # onboarding, which locks first and inserts second.
        lock_default_policy_set(session, company_id)
    target = get_version(
        session, policy_set_id, target_version, company_id=company_id
    )
    if target is None:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": policy_set_id, "version": target_version},
        )
    if target.status == "draft":
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": policy_set_id, "version": target_version},
        )

    current = get_active(session, policy_set_id, company_id=company_id)
    version = new_version or _next_version(
        session, policy_set_id, company_id=company_id
    )
    if (
        get_version(session, policy_set_id, version, company_id=company_id)
        is not None
    ):
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": policy_set_id, "version": version},
        )

    if content_hash(target.document) != target.content_hash:
        raise PolicyError(
            "policy_version_invalid",
            context={"policy_set_id": policy_set_id, "version": target_version},
        )
    document = dict(target.document)
    target_order = parse_policy_row(session, target).dual_gate_order
    # Preserve the target policy's gate order even when rollback allocates
    # a new semver under a higher major version (e.g. 2.0.0 -> 1.0.0 as 2.0.1).
    document["dual_gate_order"] = target_order
    document["version"] = version
    if document.get("policy_set_id") != policy_set_id:
        raise PolicyError("policy_version_invalid", context={"field": "policy_set_id"})

    draft = _create_draft_internal(
        session,
        document=document,
        principal=principal,
        supersedes_id=(current.id if current is not None else target.id),
        allow_order_override=True,
    )
    published = _publish_internal(
        session,
        policy_version_id=draft.id,
        principal=principal,
        now=now,
        allow_verified_rollback=True,
    )
    _audit(
        session,
        actor_id=actor_id,
        action="governance.policy.rolled_back",
        row=published,
        extra={
            "target_version": target_version,
            "policy_version_id": published.id,
            "target_policy_version_id": target.id,
            "target_content_hash": target.content_hash,
        },
    )
    return published


# ---------------------------------------------------------------------------
# Catalog confirmation-policy alignment (P1H-2)
# ---------------------------------------------------------------------------


def rule_satisfies_confirmation_policy(
    rule: PolicyRule,
    confirmation_policy: str | None,
) -> bool:
    """Return whether ``rule`` enforces the catalog ``confirmation_policy``.

    Fails closed (``False``) on unknown policy values or whenever a policy rule
    cannot express a gate mandated by the published catalog contract (including
    ``confirm_and_approve`` dual gating).
    """
    if confirmation_policy is None or confirmation_policy == "none":
        return True
    if confirmation_policy == "confirm":
        return bool(rule.required_confirmation)
    if confirmation_policy == "approve":
        return bool(rule.required_approval)
    if confirmation_policy == "confirm_and_approve":
        return bool(rule.required_confirmation and rule.required_approval)
    return False


def policy_supports_confirmation_policy(
    policy: PolicyDocument,
    capability: str,
    confirmation_policy: str | None,
) -> bool:
    """Return whether ``policy``'s matching allow rule enforces ``confirmation_policy``."""
    rule = policy.rule_for(capability)
    if rule is None or rule.effect != "allow":
        return False
    return rule_satisfies_confirmation_policy(rule, confirmation_policy)
