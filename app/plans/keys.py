"""Pure helpers for request, business-operation and task-goal layering keys.

Reuses :func:`app.governance.policies.payload_hash` (RFC 8785 JCS SHA-256) and
:func:`app.tasks.verification.validate_goal` so hashes and goal schemas remain
consistent with the rest of AgentMgr.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from typing import Any, Literal

from app.governance.policies import payload_hash
from app.plans.errors import PlanError
from app.tasks.errors import TaskError
from app.tasks.verification import validate_goal

__all__ = [
    "CALL_ROLES",
    "EXCLUDED_FINGERPRINT_KEYS",
    "build_layered_task_goal",
    "canonical_operation_fingerprint",
    "canonical_request_input_hash",
    "derive_operation_key",
]

CALL_ROLES: frozenset[str] = frozenset(
    {"preview", "primary_write", "verify_readback", "compensation"}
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
)

EXCLUDED_FINGERPRINT_KEYS: frozenset[str] = frozenset(
    {
        "plan_revision",
        "plan_id",
        "step_id",
        "call_id",
        "request_id",
        "idempotency_key",
        "execution_order",
        "step_order",
        "handoff_url",
        "approval_url",
        "confirmation_url",
    }
)

_DOMAIN_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ACTION_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")


def _strip_sha256_prefix(digest: str) -> str:
    return digest[len("sha256:") :] if digest.startswith("sha256:") else digest


def _reject_credential_keys(value: Any, *, reason_code: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(fragment in lowered for fragment in _FORBIDDEN_KEY_FRAGMENTS):
                raise PlanError(
                    reason_code,
                    "credential material is forbidden in deduplication documents",
                    context={"reason": "forbidden_credential_field"},
                )
            _reject_credential_keys(item, reason_code=reason_code)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_credential_keys(item, reason_code=reason_code)


def _clone_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _clone_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clone_json_value(item) for item in value]
    return value


def _strip_excluded_keys(value: Mapping[str, Any]) -> dict[str, Any]:
    """Strip explicit execution-metadata keys at the top level only.

    Nested business sub-objects (e.g. ``invoice.order.amount``) are preserved
    verbatim so business payload changes can never collapse to the same digest.
    """
    cleaned: dict[str, Any] = {}
    for key, item in value.items():
        key_str = str(key)
        if key_str in EXCLUDED_FINGERPRINT_KEYS:
            continue
        cleaned[key_str] = _clone_json_value(item)
    return cleaned


def canonical_request_input_hash(normalized_input: Mapping[str, Any]) -> str:
    """Return bare 64-hex SHA-256 of a sanitized request input mapping."""

    if not isinstance(normalized_input, Mapping):
        raise PlanError(
            "invalid_request",
            "normalized_input must be a mapping",
            context={"field": "normalized_input"},
        )
    _reject_credential_keys(normalized_input, reason_code="invalid_request")
    try:
        digest = payload_hash(dict(normalized_input))
    except (TypeError, ValueError):
        raise PlanError(
            "invalid_request",
            "normalized_input must be JSON-serializable",
            context={"field": "normalized_input"},
        ) from None
    return _strip_sha256_prefix(digest)


def canonical_operation_fingerprint(
    business_content: Mapping[str, Any],
) -> tuple[dict[str, Any], str]:
    """Return ``(cleaned_content, bare_64_hex_fingerprint)`` for business content.

    Rejects credential keys and strips execution metadata (``plan_revision``,
    ``call_id``, ``step_order``, etc.) so re-approvals or plan reorderings keep
    the same fingerprint while any business-effect change yields a new digest.
    """

    if not isinstance(business_content, Mapping):
        raise PlanError(
            "invalid_business_operation",
            "business_content must be a mapping",
            context={"field": "business_content"},
        )
    _reject_credential_keys(business_content, reason_code="invalid_business_operation")
    cleaned = _strip_excluded_keys(business_content)
    try:
        digest = payload_hash(cleaned)
    except (TypeError, ValueError):
        raise PlanError(
            "invalid_business_operation",
            "business_content must be JSON-serializable",
            context={"field": "business_content"},
        ) from None
    return cleaned, _strip_sha256_prefix(digest)


def derive_operation_key(
    *,
    business_domain: str,
    action: str,
    natural_id: str | None = None,
    explicit_operation_key: str | None = None,
) -> tuple[str, str | None, Literal["natural", "generated"]]:
    """Derive ``(operation_key, natural_business_key, key_origin)``."""

    domain = business_domain.strip() if isinstance(business_domain, str) else ""
    act = action.strip() if isinstance(action, str) else ""
    if not _DOMAIN_PATTERN.fullmatch(domain):
        raise PlanError(
            "invalid_business_operation",
            "business_domain format is invalid",
            context={"field": "business_domain"},
        )
    if not _ACTION_PATTERN.fullmatch(act):
        raise PlanError(
            "invalid_business_operation",
            "action format is invalid",
            context={"field": "action"},
        )

    nat = natural_id.strip() if isinstance(natural_id, str) else ""
    expected_prefix = f"{domain}:{act}:"
    if nat:
        natural_key = f"{expected_prefix}{nat}"
        if len(natural_key) > 255:
            raise PlanError(
                "invalid_business_operation",
                "derived natural_business_key exceeds 255 characters",
                context={"field": "natural_id"},
            )
        if explicit_operation_key is not None:
            explicit = (
                explicit_operation_key.strip()
                if isinstance(explicit_operation_key, str)
                else ""
            )
            if explicit != natural_key:
                raise PlanError(
                    "invalid_business_operation",
                    "explicit_operation_key does not match derived natural_business_key",
                    context={"field": "explicit_operation_key"},
                )
        return natural_key, natural_key, "natural"

    if explicit_operation_key is not None:
        explicit = (
            explicit_operation_key.strip()
            if isinstance(explicit_operation_key, str)
            else ""
        )
        if not explicit or len(explicit) > 255:
            raise PlanError(
                "invalid_business_operation",
                "explicit_operation_key must be 1..255 characters",
                context={"field": "explicit_operation_key"},
            )
        if explicit.startswith(expected_prefix):
            if not explicit[len(expected_prefix) :]:
                raise PlanError(
                    "invalid_business_operation",
                    "explicit_operation_key natural suffix must not be empty",
                    context={"field": "explicit_operation_key"},
                )
            return explicit, explicit, "natural"
        if ":" in explicit:
            raise PlanError(
                "invalid_business_operation",
                "explicit_operation_key domain or action prefix does not match",
                context={"field": "explicit_operation_key"},
            )
        return explicit, None, "generated"

    return f"biz_{uuid.uuid4().hex[:24]}", None, "generated"


def build_layered_task_goal(
    *,
    base_goal: Mapping[str, Any],
    operation_key: str,
    operation_fingerprint: str,
    call_role: str,
    target_object_version: str | None = None,
    verification_target: str | None = None,
    verification_round: int | None = None,
) -> dict[str, Any]:
    """Attach canonical ``operation_binding`` metadata to a validated goal."""

    if call_role not in CALL_ROLES:
        raise PlanError(
            "invalid_business_operation",
            "call_role is not allowed",
            context={"field": "call_role"},
        )
    if not isinstance(operation_key, str) or not operation_key.strip():
        raise PlanError(
            "invalid_business_operation",
            "operation_key is required",
            context={"field": "operation_key"},
        )
    if not isinstance(operation_fingerprint, str) or not operation_fingerprint.strip():
        raise PlanError(
            "invalid_business_operation",
            "operation_fingerprint is required",
            context={"field": "operation_fingerprint"},
        )

    try:
        validated = validate_goal(base_goal)
    except TaskError as exc:
        raise PlanError(
            "invalid_business_operation",
            str(exc),
            context={"reason": exc.reason_code, **exc.context},
        ) from exc

    binding: dict[str, Any] = {
        "operation_key": operation_key.strip(),
        "operation_fingerprint": _strip_sha256_prefix(operation_fingerprint.strip()),
        "call_role": call_role,
        "target_object_version": target_object_version,
    }
    if call_role == "verify_readback":
        round_num = 1 if verification_round is None else verification_round
        if isinstance(round_num, bool) or not isinstance(round_num, int) or round_num < 1:
            raise PlanError(
                "invalid_business_operation",
                "verification_round must be a positive integer",
                context={"field": "verification_round"},
            )
        binding["verification_target"] = verification_target
        binding["verification_round"] = round_num

    validated["operation_binding"] = binding
    return validated
