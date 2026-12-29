"""Unified plan-level & task-level ClarificationQuestion services (Issue #194 / P3-2).

Enforces:
* Strict binding to company, requester (person + principal + employee + company),
  ``request_id``, ``plan_revision``, optional ``step_id``, and (for task scope)
  exact ``task_id`` + ``task_state_revision`` + verified ``task.payload`` hash +
  real ``BusinessOperationTask`` linkage belonging to the current request;
* Strict field naming and value whitelists with hard blocking of custom regex
  patterns, permission, authority, governance, routing, payload-override, and
  credential fields;
* Single active pending clarification per request with lock-scoped cleanup of
  TTL-expired and revision-superseded todos;
* Plan-level answers (strictly before Task creation, fill-missing-only against
  ``normalized_input`` and prior ``input_versions``) persist immutable
  versioned supplemental inputs and atomically bump ``input_revision`` and
  ``plan_revision`` while preserving ``input_hash`` and NEVER activating a DAG;
* Task-level answers invoke T11 (``provide_clarification``) strictly for missing
  ``goal.required_inputs`` fields (never overwriting existing payload keys or
  permission fields), never bumping ``plan_revision`` to bypass open todos;
* Global DAG lock ordering:
  ``HubRequest -> BusinessOperation -> AuthorizationSource -> Task -> ClarificationQuestion``
  (zero pre-locking of ``Task``; auth-source liveness and concurrent change
  verified via ``load_task_with_locked_auth_source``);
* Sanitized audit events containing zero raw answer values or credentials.
"""

from __future__ import annotations

import copy
import hmac
import re
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.governance.errors import GovernanceError
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    principal_ref,
)
from app.plans.models import (
    BusinessOperationTask,
    ClarificationQuestion,
    HubRequest,
)
from app.plans.service import lock_business_operation_scope
from app.tasks.auth_source import (
    is_task_auth_source_live,
    load_task_with_locked_auth_source,
    peek_task_auth_source_unlocked,
)
from app.tasks.errors import TaskError, TaskNotFound
from app.tasks.models import Task
from app.tasks.service import provide_clarification

__all__ = [
    "ALLOWED_FIELD_TYPES",
    "AUDIT_CLARIFICATION_ANSWERED",
    "AUDIT_CLARIFICATION_CANCELLED",
    "AUDIT_CLARIFICATION_CREATED",
    "AUDIT_CLARIFICATION_EXPIRED",
    "CLARIFICATION_REASON_CODES",
    "DEFAULT_CLARIFICATION_TTL_SECONDS",
    "MAX_CLARIFICATION_FIELDS",
    "MAX_CLARIFICATION_TTL_SECONDS",
    "MIN_CLARIFICATION_TTL_SECONDS",
    "ClarificationAnswerResult",
    "ClarificationError",
    "answer_clarification_question",
    "cancel_clarification_question",
    "create_clarification_question",
    "get_clarification_question",
    "validate_clarification_answers",
    "validate_field_schema",
]

AUDIT_CLARIFICATION_CREATED = "clarification.created"
AUDIT_CLARIFICATION_ANSWERED = "clarification.answered"
AUDIT_CLARIFICATION_EXPIRED = "clarification.expired"
AUDIT_CLARIFICATION_CANCELLED = "clarification.cancelled"

DEFAULT_CLARIFICATION_TTL_SECONDS = 900
MIN_CLARIFICATION_TTL_SECONDS = 60
MAX_CLARIFICATION_TTL_SECONDS = 86400
MAX_CLARIFICATION_FIELDS = 20
MAX_PROMPT_LENGTH = 1000
MAX_ENUM_VALUES = 50
MAX_STRING_VALUE_LENGTH = 256
MAX_INT_BOUND = 2**53 - 1

ALLOWED_FIELD_TYPES: frozenset[str] = frozenset(
    {"string", "enum", "integer", "boolean"}
)
_ALLOWED_SPEC_KEYS: frozenset[str] = frozenset(
    {
        "label",
        "type",
        "required",
        "allowed_values",
        "max_length",
        "min_value",
        "max_value",
    }
)
_TERMINAL_REQUEST_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled"}
)
_NESTED_PAYLOAD_KEYS: tuple[str, ...] = (
    "arguments",
    "args",
    "params",
    "parameters",
)

# Module-level fixed linear-time patterns only; arbitrary regexes are forbidden.
_FIELD_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_STRICT_INT_RE = re.compile(r"^-?[0-9]+$")
_SECRET_VALUE_RE = re.compile(
    r"(?i)^(?:bearer\s+\S+|basic\s+\S+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)

_FORBIDDEN_EXACT_FIELDS: frozenset[str] = frozenset(
    {
        "permission",
        "permissions",
        "role",
        "roles",
        "scope",
        "resource_scope",
        "scopes",
        "company_id",
        "employee_id",
        "principal_id",
        "requester",
        "owner",
        "approver",
        "executor",
        "assignee",
        "decision",
        "decision_type",
        "grant",
        "grant_id",
        "policy",
        "policy_version",
        "policy_set_id",
        "approval",
        "approval_ref",
        "confirmation",
        "confirmation_ref",
        "confirmation_id",
        "task_id",
        "request_id",
        "plan_revision",
        "input_revision",
        "state",
        "state_revision",
        "payload",
        "payload_hash",
        "tool",
        "tool_name",
        "tool_contract_id",
        "tool_contract_version",
        "tool_contract_hash",
        "endpoint",
        "url",
        "method",
        "execution_mode",
        "dispatch_mode",
        "risk",
        "channel",
        "channel_binding",
        "auth_source",
        "hub_authorization",
        "is_admin",
        "bypass",
        "override",
        "skip_approval",
        "skip_confirmation",
        "csrf_token",
        "expected_revision",
        "expected_task_revision",
        "expected_task_payload_hash",
        "idempotency_key",
        "question_id",
    }
)

_FORBIDDEN_FIELD_FRAGMENTS: tuple[str, ...] = (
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
    "bearer",
    "api_key",
    "apikey",
    "plaintext",
    "plan_state",
    "perm",
    "role",
    "admin",
    "bypass",
    "override",
)

CLARIFICATION_REASON_CODES: frozenset[str] = frozenset(
    {
        "clarification_not_found",
        "clarification_invalid_schema",
        "clarification_invalid_field",
        "clarification_invalid_value",
        "clarification_forbidden_field",
        "clarification_invalid_ttl",
        "clarification_expired",
        "clarification_cancelled",
        "replay_detected",
        "clarification_company_mismatch",
        "clarification_actor_invalid",
        "clarification_channel_mismatch",
        "clarification_revision_mismatch",
        "clarification_task_link_missing",
        "clarification_task_already_exists",
        "clarification_task_state_invalid",
        "clarification_payload_overwrite_forbidden",
        "clarification_request_terminal",
        "clarification_pending_exists",
    }
)


class ClarificationError(Exception):
    """Deterministic rejection from the clarification service."""

    def __init__(
        self,
        reason_code: str,
        message: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        if reason_code not in CLARIFICATION_REASON_CODES:
            raise ValueError(f"unknown clarification reason code: {reason_code!r}")
        self.reason_code = reason_code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(message or f"clarification rejected: {reason_code}")

    def to_dict(self) -> dict[str, Any]:
        return {"reason_code": self.reason_code, **self.context}


@dataclass(frozen=True)
class ClarificationAnswerResult:
    """Result of answering one clarification question."""

    question: ClarificationQuestion
    request: HubRequest
    task: Task | None
    scope: str
    input_revision: int
    plan_revision: int
    dag_activated: bool = False


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _rfc3339(value: datetime) -> str:
    utc_value = _to_utc(value)
    spec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=spec).replace("+00:00", "Z")


def _new_question_id() -> str:
    return f"clarq_{uuid.uuid4().hex[:24]}"


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_field_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in _FORBIDDEN_EXACT_FIELDS:
        return True
    return any(fragment in lowered for fragment in _FORBIDDEN_FIELD_FRAGMENTS)


def _validate_channel_binding(
    channel_binding: Mapping[str, Any] | None,
) -> dict[str, str] | None:
    if channel_binding is None:
        return None
    if not isinstance(channel_binding, Mapping):
        raise ClarificationError(
            "clarification_invalid_schema",
            "channel_binding must be a mapping",
            context={"field": "channel_binding"},
        )
    if set(channel_binding.keys()) != {"channel", "channel_identity_ref"}:
        raise ClarificationError(
            "clarification_invalid_schema",
            "channel_binding must contain exactly channel and channel_identity_ref",
            context={"field": "channel_binding"},
        )
    channel = channel_binding.get("channel")
    ref = channel_binding.get("channel_identity_ref")
    if channel not in {"web", "mcp", "rest", "wechat", "other"}:
        raise ClarificationError(
            "clarification_invalid_schema",
            "unsupported clarification channel",
            context={"field": "channel_binding.channel"},
        )
    if not isinstance(ref, str) or not ref.startswith("chan_") or len(ref) > 69:
        raise ClarificationError(
            "clarification_invalid_schema",
            "invalid channel_identity_ref format",
            context={"field": "channel_binding.channel_identity_ref"},
        )
    return {"channel": str(channel), "channel_identity_ref": str(ref)}


def _validate_disallowed_spec_keys(
    raw_name: str,
    raw_spec: Mapping[str, Any],
    disallowed: tuple[str, ...],
    field_type: str,
) -> None:
    for key in disallowed:
        if key in raw_spec:
            raise ClarificationError(
                "clarification_invalid_schema",
                f"{field_type} field must not declare {key}",
                context={"field": raw_name},
            )


def _require_person_actor(actor: GovernancePrincipal) -> None:
    actor.require_active()
    if actor.company_id is None or not _is_int(actor.company_id) or actor.company_id <= 0:
        raise ClarificationError(
            "clarification_company_mismatch",
            "actor must belong to an active company",
        )
    if (
        actor.principal_type != "person"
        or not _is_int(actor.employee_id)
        or actor.employee_id is None
        or actor.employee_id <= 0
        or not isinstance(actor.principal_id, str)
        or actor.principal_id != principal_ref("prin", actor.employee_id)
    ):
        raise ClarificationError(
            "clarification_actor_invalid",
            "only the bound human person principal may access clarification questions",
        )


def _verify_bound_requester(
    session: Session,
    *,
    actor: GovernancePrincipal,
    company_id: int,
    employee_id: int | None,
    principal_id: str | None,
) -> None:
    if actor.company_id != company_id:
        raise ClarificationError(
            "clarification_company_mismatch",
            "actor belongs to a different company",
        )
    if (
        not _is_int(employee_id)
        or employee_id is None
        or employee_id <= 0
        or not isinstance(principal_id, str)
        or principal_id != principal_ref("prin", employee_id)
    ):
        raise ClarificationError(
            "clarification_actor_invalid",
            "requester binding must reference a valid human person principal",
        )
    if actor.employee_id != employee_id or actor.principal_id != principal_id:
        raise ClarificationError(
            "clarification_actor_invalid",
            "only the bound requester may act on this clarification",
        )
    company = session.scalar(
        select(Company)
        .where(Company.id == company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        raise ClarificationError(
            "clarification_company_mismatch",
            "company is missing or inactive",
        )
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != company_id
    ):
        raise ClarificationError(
            "clarification_actor_invalid",
            "requester employee is missing, inactive, or cross-company",
        )


def validate_field_schema(
    field_schema: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Validate and canonicalize a clarification ``field_schema`` whitelist."""
    if not isinstance(field_schema, Mapping) or not field_schema:
        raise ClarificationError(
            "clarification_invalid_schema",
            "field_schema must be a non-empty mapping",
        )
    if len(field_schema) > MAX_CLARIFICATION_FIELDS:
        raise ClarificationError(
            "clarification_invalid_schema",
            f"field_schema cannot declare more than {MAX_CLARIFICATION_FIELDS} fields",
        )

    normalized: dict[str, dict[str, Any]] = {}
    for raw_name, raw_spec in field_schema.items():
        if not isinstance(raw_name, str) or not _FIELD_NAME_RE.fullmatch(raw_name):
            raise ClarificationError(
                "clarification_invalid_field",
                "clarification field name violates strict naming pattern",
                context={"field": str(raw_name)[:48]},
            )
        if _is_forbidden_field_name(raw_name):
            raise ClarificationError(
                "clarification_forbidden_field",
                "permission, authority, payload-override, and credential fields are forbidden",
                context={"field": raw_name},
            )
        if not isinstance(raw_spec, Mapping):
            raise ClarificationError(
                "clarification_invalid_schema",
                "field specification must be a mapping",
                context={"field": raw_name},
            )
        extra_spec_keys = set(raw_spec.keys()) - _ALLOWED_SPEC_KEYS
        if extra_spec_keys:
            msg = (
                "custom regex patterns are forbidden in clarification field_schema"
                if "pattern" in extra_spec_keys
                else "field specification contains unsupported keys"
            )
            raise ClarificationError(
                "clarification_invalid_schema",
                msg,
                context={"field": raw_name, "keys": sorted(str(k) for k in extra_spec_keys)},
            )
        label = raw_spec.get("label")
        if (
            not isinstance(label, str)
            or not label.strip()
            or len(label.strip()) > 120
            or _has_control_chars(label)
        ):
            raise ClarificationError(
                "clarification_invalid_schema",
                "field label must be a 1..120 character string without control chars",
                context={"field": raw_name},
            )
        field_type = raw_spec.get("type")
        if not isinstance(field_type, str) or field_type not in ALLOWED_FIELD_TYPES:
            raise ClarificationError(
                "clarification_invalid_schema",
                "unsupported field type",
                context={"field": raw_name},
            )
        required = raw_spec.get("required", True)
        if not isinstance(required, bool):
            raise ClarificationError(
                "clarification_invalid_schema",
                "field required flag must be a boolean",
                context={"field": raw_name},
            )

        clean_spec: dict[str, Any] = {
            "label": label.strip(),
            "type": field_type,
            "required": required,
        }
        if field_type == "enum":
            _validate_disallowed_spec_keys(
                raw_name, raw_spec, ("max_length", "min_value", "max_value"), "enum"
            )
            allowed = raw_spec.get("allowed_values")
            if (
                not isinstance(allowed, (list, tuple))
                or not (1 <= len(allowed) <= MAX_ENUM_VALUES)
            ):
                raise ClarificationError(
                    "clarification_invalid_schema",
                    "enum field requires 1..50 allowed_values",
                    context={"field": raw_name},
                )
            seen_vals: list[str] = []
            for item in allowed:
                if (
                    not isinstance(item, str)
                    or not item.strip()
                    or item != item.strip()
                    or len(item) > 128
                    or _has_control_chars(item)
                ):
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "enum allowed_values must be trimmed non-empty strings",
                        context={"field": raw_name},
                    )
                if item in seen_vals:
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "enum allowed_values must be unique",
                        context={"field": raw_name},
                    )
                seen_vals.append(item)
            clean_spec["allowed_values"] = seen_vals

        elif field_type == "string":
            _validate_disallowed_spec_keys(
                raw_name, raw_spec, ("min_value", "max_value"), "string"
            )
            max_len = raw_spec.get("max_length", 128)
            if not _is_int(max_len) or not (1 <= max_len <= MAX_STRING_VALUE_LENGTH):
                raise ClarificationError(
                    "clarification_invalid_schema",
                    f"string max_length must be 1..{MAX_STRING_VALUE_LENGTH}",
                    context={"field": raw_name},
                )
            clean_spec["max_length"] = int(max_len)
            if "allowed_values" in raw_spec and raw_spec["allowed_values"] is not None:
                allowed = raw_spec["allowed_values"]
                if (
                    not isinstance(allowed, (list, tuple))
                    or not (1 <= len(allowed) <= MAX_ENUM_VALUES)
                    or not all(
                        isinstance(v, str)
                        and v
                        and v == v.strip()
                        and len(v) <= int(max_len)
                        and not _has_control_chars(v)
                        for v in allowed
                    )
                ):
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "invalid string allowed_values whitelist",
                        context={"field": raw_name},
                    )
                clean_spec["allowed_values"] = list(dict.fromkeys(allowed))

        elif field_type == "integer":
            _validate_disallowed_spec_keys(raw_name, raw_spec, ("max_length",), "integer")
            min_val = raw_spec.get("min_value")
            max_val = raw_spec.get("max_value")
            if min_val is not None:
                if not _is_int(min_val) or abs(min_val) > MAX_INT_BOUND:
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "integer min_value out of safe bounds",
                        context={"field": raw_name},
                    )
                clean_spec["min_value"] = int(min_val)
            if max_val is not None:
                if not _is_int(max_val) or abs(max_val) > MAX_INT_BOUND:
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "integer max_value out of safe bounds",
                        context={"field": raw_name},
                    )
                clean_spec["max_value"] = int(max_val)
            if min_val is not None and max_val is not None and min_val > max_val:
                raise ClarificationError(
                    "clarification_invalid_schema",
                    "integer min_value must not exceed max_value",
                    context={"field": raw_name},
                )
            if "allowed_values" in raw_spec and raw_spec["allowed_values"] is not None:
                allowed = raw_spec.get("allowed_values")
                if (
                    not isinstance(allowed, (list, tuple))
                    or not (1 <= len(allowed) <= MAX_ENUM_VALUES)
                    or not all(_is_int(v) and abs(v) <= MAX_INT_BOUND for v in allowed)
                ):
                    raise ClarificationError(
                        "clarification_invalid_schema",
                        "invalid integer allowed_values whitelist",
                        context={"field": raw_name},
                    )
                clean_spec["allowed_values"] = list(dict.fromkeys(int(v) for v in allowed))

        elif field_type == "boolean":
            _validate_disallowed_spec_keys(
                raw_name,
                raw_spec,
                ("allowed_values", "max_length", "min_value", "max_value"),
                "boolean",
            )

        normalized[raw_name] = clean_spec

    return normalized, sorted(normalized.keys())


def _verify_schema_matches_allowed_fields(
    field_schema: Any,
    allowed_fields: Any,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Re-validate ``field_schema`` and enforce exact equality with ``allowed_fields``."""
    clean_schema, schema_fields = validate_field_schema(field_schema)
    if (
        not isinstance(allowed_fields, list)
        or not allowed_fields
        or not all(isinstance(item, str) for item in allowed_fields)
        or len(set(allowed_fields)) != len(allowed_fields)
        or sorted(allowed_fields) != schema_fields
    ):
        raise ClarificationError(
            "clarification_invalid_schema",
            "clarification allowed_fields does not match field_schema whitelist",
        )
    return clean_schema, schema_fields


def validate_clarification_answers(
    field_schema: Mapping[str, Mapping[str, Any]],
    answers: Mapping[str, Any],
    *,
    coerce_strings: bool = False,
) -> dict[str, Any]:
    """Validate submitted answers strictly against ``field_schema``."""
    if not isinstance(answers, Mapping):
        raise ClarificationError(
            "clarification_invalid_value",
            "answers must be a mapping",
        )
    allowed_set = set(field_schema.keys())
    extra = sorted(str(k) for k in set(answers.keys()) - allowed_set)
    if extra:
        for key in extra:
            if _is_forbidden_field_name(key):
                raise ClarificationError(
                    "clarification_forbidden_field",
                    "answer contains forbidden authority or credential field",
                    context={"field": key},
                )
        raise ClarificationError(
            "clarification_invalid_field",
            "answer contains unexpected fields outside whitelist",
            context={"fields": extra},
        )

    validated: dict[str, Any] = {}
    for field_name in sorted(field_schema.keys()):
        spec = field_schema[field_name]
        if spec.get("pattern") is not None:
            raise ClarificationError(
                "clarification_invalid_schema",
                "custom regex patterns are forbidden in clarification field_schema",
                context={"field": field_name},
            )
        required = bool(spec.get("required", True))
        if field_name not in answers or answers[field_name] is None:
            if required:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "missing required clarification field"
                    if field_name not in answers
                    else "required clarification field cannot be null",
                    context={"field": field_name},
                )
            continue

        raw_val = answers[field_name]
        if (
            coerce_strings
            and not required
            and isinstance(raw_val, str)
            and raw_val == ""
        ):
            continue
        field_type = spec["type"]
        if field_type == "enum":
            if not isinstance(raw_val, str) or raw_val not in spec["allowed_values"]:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "value is not in the allowed whitelist",
                    context={"field": field_name},
                )
            validated[field_name] = raw_val

        elif field_type == "string":
            if not isinstance(raw_val, str):
                raise ClarificationError(
                    "clarification_invalid_value",
                    "string field requires a string value",
                    context={"field": field_name},
                )
            if _has_control_chars(raw_val):
                raise ClarificationError(
                    "clarification_invalid_value",
                    "string value must not contain control characters",
                    context={"field": field_name},
                )
            cleaned = raw_val.strip()
            if not cleaned:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "required string field cannot be empty"
                    if required
                    else "string field cannot be empty",
                    context={"field": field_name},
                )
            if len(cleaned) > int(spec.get("max_length", 128)):
                raise ClarificationError(
                    "clarification_invalid_value",
                    "string value exceeds max_length",
                    context={"field": field_name},
                )
            if _SECRET_VALUE_RE.match(cleaned):
                raise ClarificationError(
                    "clarification_forbidden_field",
                    "credential-like values are forbidden in clarification answers",
                    context={"field": field_name},
                )
            allowed = spec.get("allowed_values")
            if allowed is not None and cleaned not in allowed:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "string value is not in allowed_values whitelist",
                    context={"field": field_name},
                )
            validated[field_name] = cleaned

        elif field_type == "integer":
            if coerce_strings and isinstance(raw_val, str):
                stripped = raw_val.strip()
                if not stripped:
                    raise ClarificationError(
                        "clarification_invalid_value",
                        "required integer field cannot be empty"
                        if required
                        else "integer field cannot be empty",
                        context={"field": field_name},
                    )
                if not _STRICT_INT_RE.fullmatch(stripped):
                    raise ClarificationError(
                        "clarification_invalid_value",
                        "integer field must be a base-10 integer",
                        context={"field": field_name},
                    )
                parsed_int = int(stripped)
            elif _is_int(raw_val):
                parsed_int = int(raw_val)
            else:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "integer field requires an integer value",
                    context={"field": field_name},
                )
            if abs(parsed_int) > MAX_INT_BOUND:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "integer value out of safe bounds",
                    context={"field": field_name},
                )
            if "min_value" in spec and parsed_int < int(spec["min_value"]):
                raise ClarificationError(
                    "clarification_invalid_value",
                    "integer value is below min_value",
                    context={"field": field_name},
                )
            if "max_value" in spec and parsed_int > int(spec["max_value"]):
                raise ClarificationError(
                    "clarification_invalid_value",
                    "integer value exceeds max_value",
                    context={"field": field_name},
                )
            allowed = spec.get("allowed_values")
            if allowed is not None and parsed_int not in allowed:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "integer value is not in allowed_values whitelist",
                    context={"field": field_name},
                )
            validated[field_name] = parsed_int

        elif field_type == "boolean":
            if coerce_strings and isinstance(raw_val, str):
                lowered = raw_val.strip().lower()
                if lowered not in {"true", "false"}:
                    raise ClarificationError(
                        "clarification_invalid_value",
                        "boolean field must be 'true' or 'false'",
                        context={"field": field_name},
                    )
                validated[field_name] = lowered == "true"
            elif isinstance(raw_val, bool):
                validated[field_name] = raw_val
            else:
                raise ClarificationError(
                    "clarification_invalid_value",
                    "boolean field requires a boolean value",
                    context={"field": field_name},
                )

    if not validated:
        raise ClarificationError(
            "clarification_invalid_value",
            "at least one allowed clarification field must be supplied",
        )
    return validated


def _sanitized_answer_summary(
    field_schema: Mapping[str, Mapping[str, Any]],
    validated_answers: Mapping[str, Any],
    answer_hash: str,
) -> dict[str, Any]:
    """Build redacted metadata summary (never persists raw free-text values)."""
    return {
        "fields": sorted(validated_answers.keys()),
        "field_count": len(validated_answers),
        "field_types": {
            k: str(field_schema[k]["type"])
            for k in sorted(validated_answers.keys())
            if k in field_schema
        },
        "answer_hash": answer_hash,
        "redacted": True,
    }


def _value_is_populated(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _is_key_populated(mapping: Mapping[str, Any], key: str) -> bool:
    if key in mapping and _value_is_populated(mapping[key]):
        return True
    return any(
        isinstance(nested := mapping.get(nested_key), Mapping)
        and key in nested
        and _value_is_populated(nested[key])
        for nested_key in _NESTED_PAYLOAD_KEYS
    )


def _find_overwritten_keys(
    existing: Mapping[str, Any],
    candidate_keys: Iterable[str],
) -> list[str]:
    return [
        key
        for key in sorted(set(candidate_keys))
        if _is_key_populated(existing, key)
    ]


def _assert_fill_missing_only(
    existing_payload: Mapping[str, Any],
    validated_answers: Mapping[str, Any],
) -> dict[str, Any]:
    """Enforce T11 fill-missing-only semantics against top-level and nested maps."""
    overwrites = _find_overwritten_keys(existing_payload, validated_answers.keys())
    if overwrites:
        raise ClarificationError(
            "clarification_payload_overwrite_forbidden",
            "task-level clarification may only fill missing fields and cannot overwrite existing payload values",
            context={"fields": overwrites},
        )
    merged = copy.deepcopy(dict(existing_payload))
    for key, val in validated_answers.items():
        merged[key] = val
    return merged


def _assert_plan_fill_missing_only(
    req: HubRequest,
    candidate_keys: Iterable[str],
) -> None:
    """Reject plan-level keys that overwrite original inputs or prior supplements."""
    keys = sorted(set(candidate_keys))
    overwrites: set[str] = set()
    if isinstance(req.normalized_input, Mapping):
        overwrites.update(_find_overwritten_keys(req.normalized_input, keys))
    if isinstance(req.input_versions, list):
        for entry in req.input_versions:
            if isinstance(entry, Mapping) and isinstance(
                prev_answers := entry.get("answers"), Mapping
            ):
                overwrites.update(_find_overwritten_keys(prev_answers, keys))
    if overwrites:
        raise ClarificationError(
            "clarification_payload_overwrite_forbidden",
            "plan-level clarification may only fill missing fields and cannot overwrite existing or previously supplied inputs",
            context={"fields": sorted(overwrites)},
        )


def _validate_task_required_inputs(
    task: Task,
    candidate_fields: Iterable[str],
) -> list[str]:
    raw = (task.goal or {}).get("required_inputs")
    required_inputs = (
        list(dict.fromkeys(item for item in raw if isinstance(item, str) and item.strip()))
        if isinstance(raw, (list, tuple))
        else []
    )
    unexpected = sorted(set(candidate_fields) - set(required_inputs))
    if unexpected:
        raise ClarificationError(
            "clarification_invalid_field",
            "task-level clarification may only target missing goal.required_inputs fields",
            context={"fields": unexpected},
        )
    return required_inputs


def _verified_task_payload_hash(task: Task) -> str:
    """Recompute the canonical JCS hash of ``task.payload`` and verify cached hash."""
    if not isinstance(task.payload, Mapping):
        raise ClarificationError(
            "clarification_task_state_invalid",
            "task payload must be a mapping",
        )
    if not isinstance(task.payload_hash, str) or not task.payload_hash:
        raise ClarificationError(
            "clarification_task_state_invalid",
            "task payload_hash is missing",
        )
    try:
        computed_hash = payload_hash(dict(task.payload))
    except (TypeError, ValueError) as exc:
        raise ClarificationError(
            "clarification_task_state_invalid",
            "task payload cannot be canonicalized",
        ) from exc
    if not hmac.compare_digest(computed_hash, task.payload_hash):
        raise ClarificationError(
            "clarification_revision_mismatch",
            "task payload does not match recorded payload_hash",
        )
    return computed_hash


def _lock_request_then_task(
    session: Session,
    *,
    request_db_id: int,
    task_id: str | None,
    now: datetime | None = None,
) -> tuple[HubRequest, Task | None]:
    """Lock ``HubRequest -> BusinessOperation -> AuthorizationSource -> Task``."""
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == request_db_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if req is None:
        raise ClarificationError(
            "clarification_not_found",
            "request record not found for clarification",
        )
    if task_id is None:
        return req, None

    link = session.scalar(
        select(BusinessOperationTask)
        .where(
            BusinessOperationTask.company_id == req.company_id,
            BusinessOperationTask.request_id == req.id,
            BusinessOperationTask.task_id == task_id,
        )
        .execution_options(populate_existing=True)
    )
    if link is None:
        task_company_row = session.execute(
            select(Task.company_id)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        ).one_or_none()
        if task_company_row is None:
            raise ClarificationError(
                "clarification_not_found",
                "task not found for clarification",
            )
        if task_company_row[0] != req.company_id:
            raise ClarificationError(
                "clarification_company_mismatch",
                "task belongs to a different company",
            )
        raise ClarificationError(
            "clarification_task_link_missing",
            "task is not linked to the specified request",
            context={"request_id": req.request_id, "task_id": task_id},
        )

    lock_business_operation_scope(
        session,
        company_id=req.company_id,
        operation_id=link.operation_id,
        include_parent=False,
    )
    try:
        task = load_task_with_locked_auth_source(
            session,
            task_id=task_id,
            now=now,
        )
    except TaskNotFound as exc:
        raise ClarificationError(
            "clarification_not_found",
            "task not found for clarification",
        ) from exc
    except TaskError as exc:
        raise ClarificationError(
            "clarification_actor_invalid",
            str(exc),
            context={**exc.context, "source_reason_code": exc.reason_code},
        ) from exc

    confirmed_link = session.scalar(
        select(BusinessOperationTask.id)
        .where(
            BusinessOperationTask.company_id == req.company_id,
            BusinessOperationTask.request_id == req.id,
            BusinessOperationTask.task_id == task.task_id,
            BusinessOperationTask.operation_id == link.operation_id,
        )
        .execution_options(populate_existing=True)
    )
    if confirmed_link is None:
        raise ClarificationError(
            "clarification_task_link_missing",
            "task operation linkage does not belong to the specified request",
            context={"request_id": req.request_id, "task_id": task.task_id},
        )
    return req, task


def _lock_request_questions(
    session: Session,
    *,
    req: HubRequest,
    target_question_id: int | None = None,
) -> list[ClarificationQuestion]:
    """Lock target and pending questions for ``req`` in ascending ``id`` order."""
    predicate = ClarificationQuestion.status == "pending"
    if target_question_id is not None:
        predicate = or_(ClarificationQuestion.id == target_question_id, predicate)
    return list(
        session.scalars(
            select(ClarificationQuestion)
            .where(
                ClarificationQuestion.company_id == req.company_id,
                ClarificationQuestion.request_id == req.id,
                predicate,
            )
            .order_by(ClarificationQuestion.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )


def _cleanup_stale_pending_questions(
    session: Session,
    *,
    locked_questions: Iterable[ClarificationQuestion],
    req: HubRequest,
    actor: GovernancePrincipal,
    timestamp: datetime,
    exclude_question_id: int | None = None,
) -> list[ClarificationQuestion]:
    """Expire TTL-elapsed and cancel revision-superseded pending questions."""
    active_siblings: list[ClarificationQuestion] = []
    for row in locked_questions:
        if row.id == exclude_question_id or row.status != "pending":
            continue
        if _to_utc(row.expires_at) <= timestamp:
            row.status = "expired"
            row.updated_at = timestamp
            session.flush()
            _audit_clarification(
                session,
                actor=actor,
                action=AUDIT_CLARIFICATION_EXPIRED,
                question=row,
                request_ref=req.request_id,
            )
        elif row.plan_revision < req.plan_revision:
            row.status = "cancelled"
            row.updated_at = timestamp
            session.flush()
            _audit_clarification(
                session,
                actor=actor,
                action=AUDIT_CLARIFICATION_CANCELLED,
                question=row,
                request_ref=req.request_id,
                extra={"reason": "superseded_by_plan_revision"},
            )
        else:
            active_siblings.append(row)
    return active_siblings


def _verify_question_scope_coherence(
    question: ClarificationQuestion,
    *,
    expected_scope: str,
    expected_task_id: str | None,
) -> None:
    if question.scope != expected_scope or question.task_id != expected_task_id:
        raise ClarificationError(
            "clarification_revision_mismatch",
            "clarification scope or task binding changed concurrently",
        )
    if question.scope == "plan":
        if (
            question.task_id is not None
            or question.task_state_revision is not None
            or question.task_payload_hash is not None
        ):
            raise ClarificationError(
                "clarification_invalid_schema",
                "plan-level clarification must not bind task metadata",
            )
    elif question.scope == "task":
        if (
            question.task_id is None
            or question.task_state_revision is None
            or question.task_payload_hash is None
        ):
            raise ClarificationError(
                "clarification_invalid_schema",
                "task-level clarification is missing task binding metadata",
            )
    else:
        raise ClarificationError(
            "clarification_invalid_schema",
            "unsupported clarification scope",
        )


def _audit_clarification(
    session: Session,
    *,
    actor: GovernancePrincipal,
    action: str,
    question: ClarificationQuestion,
    request_ref: str,
    extra: Mapping[str, Any] | None = None,
) -> None:
    details: dict[str, Any] = {
        "question_id": question.question_id,
        "request_id": request_ref,
        "company_id": question.company_id,
        "scope": question.scope,
        "plan_revision": question.plan_revision,
        "allowed_fields": list(question.allowed_fields or ()),
        "dag_activated": False,
    }
    if question.step_id is not None:
        details["step_id"] = question.step_id
    if question.task_id is not None:
        details["task_id"] = question.task_id
    if extra:
        details.update(dict(extra))
    record_event(
        session,
        actor_id=audit_actor_id(actor),
        action=action,
        resource_type="clarification_question",
        resource_id=question.question_id,
        details=details,
    )


def get_clarification_question(
    session: Session,
    *,
    question_id: str,
) -> ClarificationQuestion | None:
    """Unlocked read lookup of a clarification question by public ``question_id``."""
    if not isinstance(question_id, str) or not question_id:
        return None
    return session.scalar(
        select(ClarificationQuestion)
        .where(ClarificationQuestion.question_id == question_id)
        .execution_options(populate_existing=True)
    )


def create_clarification_question(
    session: Session,
    *,
    actor: GovernancePrincipal,
    request_id: str,
    scope: str,
    prompt: str,
    field_schema: Mapping[str, Any],
    plan_revision: int | None = None,
    step_id: str | None = None,
    task_id: str | None = None,
    ttl_seconds: int = DEFAULT_CLARIFICATION_TTL_SECONDS,
    channel_binding: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> ClarificationQuestion:
    """Create a strictly bound plan-level or task-level ``ClarificationQuestion``."""
    _require_person_actor(actor)
    if scope not in {"plan", "task"}:
        raise ClarificationError(
            "clarification_invalid_schema",
            "scope must be 'plan' or 'task'",
        )
    if (
        not _is_int(ttl_seconds)
        or not (MIN_CLARIFICATION_TTL_SECONDS <= ttl_seconds <= MAX_CLARIFICATION_TTL_SECONDS)
    ):
        raise ClarificationError(
            "clarification_invalid_ttl",
            f"ttl_seconds must be {MIN_CLARIFICATION_TTL_SECONDS}..{MAX_CLARIFICATION_TTL_SECONDS}",
        )
    if (
        not isinstance(prompt, str)
        or not prompt.strip()
        or len(prompt.strip()) > MAX_PROMPT_LENGTH
        or _has_control_chars(prompt)
    ):
        raise ClarificationError(
            "clarification_invalid_schema",
            "prompt must be a non-empty string up to 1000 characters without control chars",
        )
    clean_step_id: str | None = None
    if step_id is not None:
        if not isinstance(step_id, str) or not _STEP_ID_RE.fullmatch(step_id):
            raise ClarificationError(
                "clarification_invalid_schema",
                "step_id format is invalid",
                context={"field": "step_id"},
            )
        clean_step_id = step_id

    if scope == "plan" and task_id is not None:
        raise ClarificationError(
            "clarification_invalid_schema",
            "plan-level clarification must not bind a task_id",
        )
    if scope == "task" and (not isinstance(task_id, str) or not task_id.strip()):
        raise ClarificationError(
            "clarification_invalid_schema",
            "task-level clarification requires task_id",
        )

    clean_schema, allowed_fields = validate_field_schema(field_schema)
    clean_binding = _validate_channel_binding(channel_binding)

    req_meta = session.execute(
        select(
            HubRequest.id,
            HubRequest.company_id,
            HubRequest.requester_employee_id,
            HubRequest.requester_principal_id,
        ).where(HubRequest.request_id == request_id)
    ).one_or_none()
    if req_meta is None:
        raise ClarificationError(
            "clarification_not_found",
            "request not found",
            context={"request_id": request_id},
        )
    req_db_id, req_company_id, req_emp_id, req_prin_id = req_meta
    if actor.company_id != req_company_id:
        raise ClarificationError(
            "clarification_company_mismatch",
            "actor belongs to a different company",
        )
    if actor.employee_id != req_emp_id or actor.principal_id != req_prin_id:
        raise ClarificationError(
            "clarification_actor_invalid",
            "only the bound requester may create a clarification question",
        )

    now_utc = _to_utc(now) if now is not None else None
    with session.begin_nested():
        req, task = _lock_request_then_task(
            session,
            request_db_id=req_db_id,
            task_id=task_id.strip() if scope == "task" and task_id else None,
            now=now_utc,
        )
        timestamp = now_utc if now_utc is not None else _utcnow()

        _verify_bound_requester(
            session,
            actor=actor,
            company_id=req.company_id,
            employee_id=req.requester_employee_id,
            principal_id=req.requester_principal_id,
        )
        if req.status in _TERMINAL_REQUEST_STATUSES:
            raise ClarificationError(
                "clarification_request_terminal",
                f"cannot create clarification for request in status {req.status!r}",
            )
        if plan_revision is not None and (
            not _is_int(plan_revision) or plan_revision != req.plan_revision
        ):
            raise ClarificationError(
                "clarification_revision_mismatch",
                "plan_revision does not match current request plan_revision",
                context={
                    "expected_plan_revision": req.plan_revision,
                    "supplied_plan_revision": plan_revision,
                },
            )

        task_state_rev: int | None = None
        task_payload_h: str | None = None
        if scope == "plan":
            existing_link = session.scalar(
                select(BusinessOperationTask.id)
                .where(
                    BusinessOperationTask.company_id == req.company_id,
                    BusinessOperationTask.request_id == req.id,
                )
                .limit(1)
            )
            if existing_link is not None:
                raise ClarificationError(
                    "clarification_task_already_exists",
                    "plan-level clarification is only permitted before any task is created",
                )
            _assert_plan_fill_missing_only(req, clean_schema.keys())
        else:
            if task is None:
                raise ClarificationError(
                    "clarification_not_found",
                    "task not found for clarification",
                )
            if task.company_id != req.company_id:
                raise ClarificationError(
                    "clarification_company_mismatch",
                    "task belongs to a different company",
                )
            if (
                task.requester_employee_id != req.requester_employee_id
                or task.requester_principal_id != req.requester_principal_id
            ):
                raise ClarificationError(
                    "clarification_actor_invalid",
                    "task requester does not match request requester",
                )
            if task.state != "awaiting_clarification":
                raise ClarificationError(
                    "clarification_task_state_invalid",
                    "task-level clarification requires awaiting_clarification state",
                    context={"state": task.state},
                )
            task_payload_h = _verified_task_payload_hash(task)
            _validate_task_required_inputs(task, clean_schema.keys())
            _assert_fill_missing_only(
                dict(task.payload),
                {k: True for k in clean_schema},
            )
            task_state_rev = task.state_revision

        locked_pending = _lock_request_questions(session, req=req)
        active_pending = _cleanup_stale_pending_questions(
            session,
            locked_questions=locked_pending,
            req=req,
            actor=actor,
            timestamp=timestamp,
        )
        if active_pending:
            raise ClarificationError(
                "clarification_pending_exists",
                "an active pending clarification already exists for this request",
                context={
                    "request_id": req.request_id,
                    "question_id": active_pending[0].question_id,
                },
            )

        question = ClarificationQuestion(
            question_id=_new_question_id(),
            company_id=req.company_id,
            request_id=req.id,
            requester_principal_id=req.requester_principal_id,
            requester_employee_id=req.requester_employee_id,
            scope=scope,
            plan_revision=req.plan_revision,
            step_id=clean_step_id,
            task_id=task.task_id if scope == "task" and task is not None else None,
            task_state_revision=task_state_rev,
            task_payload_hash=task_payload_h,
            prompt=prompt.strip(),
            field_schema=clean_schema,
            allowed_fields=allowed_fields,
            channel_binding=clean_binding,
            status="pending",
            issued_at=timestamp,
            expires_at=timestamp + timedelta(seconds=int(ttl_seconds)),
            created_at=timestamp,
            updated_at=timestamp,
        )
        session.add(question)
        req.status = "awaiting_input"
        req.updated_at = timestamp
        session.flush()
        _audit_clarification(
            session,
            actor=actor,
            action=AUDIT_CLARIFICATION_CREATED,
            question=question,
            request_ref=req.request_id,
            extra={"expires_at": _rfc3339(question.expires_at)},
        )
        return question


def answer_clarification_question(
    session: Session,
    *,
    question_id: str,
    actor: GovernancePrincipal,
    answers: Mapping[str, Any],
    channel: str | None = None,
    expected_channel_identity_ref: str | None = None,
    expected_revision: int | None = None,
    expected_task_revision: int | None = None,
    expected_task_payload_hash: str | None = None,
    coerce_strings: bool = False,
    now: datetime | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ClarificationAnswerResult:
    """Answer a clarification question with full lock-order & replay safety."""
    if now is not None and clock is not None:
        raise ValueError("pass either now or clock, not both")
    _require_person_actor(actor)

    # Unlocked metadata peek strictly to establish global lock order.
    meta = session.execute(
        select(
            ClarificationQuestion.id,
            ClarificationQuestion.company_id,
            ClarificationQuestion.request_id,
            ClarificationQuestion.scope,
            ClarificationQuestion.task_id,
        ).where(ClarificationQuestion.question_id == question_id)
    ).one_or_none()
    if meta is None:
        raise ClarificationError(
            "clarification_not_found",
            "clarification question not found",
        )
    q_db_id, q_company_id, q_request_db_id, q_scope, q_task_id = meta

    if actor.company_id != q_company_id:
        raise ClarificationError(
            "clarification_company_mismatch",
            "actor belongs to a different company",
        )
    if q_scope not in {"plan", "task"} or (q_scope == "task" and not q_task_id):
        raise ClarificationError(
            "clarification_invalid_schema",
            "clarification scope binding is invalid",
        )

    now_utc = _to_utc(now) if now is not None else None
    auth_now_utc = (
        now_utc
        if now_utc is not None
        else (
            _to_utc(clock())
            if clock is not None
            and q_scope == "task"
            and q_task_id is not None
            and peek_task_auth_source_unlocked(session, q_task_id) is not None
            else None
        )
    )
    # Lock order: HubRequest -> BusinessOperation -> AuthorizationSource -> Task -> ClarificationQuestion (id ASC)
    req, task = _lock_request_then_task(
        session,
        request_db_id=q_request_db_id,
        task_id=q_task_id if q_scope == "task" else None,
        now=auth_now_utc,
    )
    locked_questions = _lock_request_questions(
        session, req=req, target_question_id=q_db_id
    )
    question = next((row for row in locked_questions if row.id == q_db_id), None)
    if question is None:
        raise ClarificationError(
            "clarification_not_found",
            "clarification question not found",
        )
    timestamp = (
        now_utc
        if now_utc is not None
        else (_to_utc(clock()) if clock is not None else _utcnow())
    )

    # Post-lock binding & eligibility re-verification across actor, request, and question.
    if (
        actor.company_id != question.company_id
        or req.company_id != question.company_id
    ):
        raise ClarificationError(
            "clarification_company_mismatch",
            "company scope mismatch",
        )
    if question.request_id != req.id:
        raise ClarificationError(
            "clarification_revision_mismatch",
            "clarification question is no longer bound to this request",
        )
    _verify_question_scope_coherence(
        question, expected_scope=q_scope, expected_task_id=q_task_id
    )
    _verify_bound_requester(
        session,
        actor=actor,
        company_id=question.company_id,
        employee_id=question.requester_employee_id,
        principal_id=question.requester_principal_id,
    )
    if (
        req.requester_employee_id != question.requester_employee_id
        or req.requester_principal_id != question.requester_principal_id
    ):
        raise ClarificationError(
            "clarification_actor_invalid",
            "question requester binding does not match request requester",
        )

    if question.channel_binding is not None:
        clean_binding = _validate_channel_binding(question.channel_binding)
        assert clean_binding is not None
        if channel is None or channel != clean_binding["channel"]:
            raise ClarificationError(
                "clarification_channel_mismatch",
                "clarification is bound to a different channel",
            )
        if (
            expected_channel_identity_ref is not None
            and expected_channel_identity_ref != clean_binding["channel_identity_ref"]
        ):
            raise ClarificationError(
                "clarification_channel_mismatch",
                "clarification is bound to a different channel identity",
            )

    if question.status == "answered":
        raise ClarificationError(
            "replay_detected",
            "clarification question was already answered",
        )
    if question.status == "expired":
        raise ClarificationError(
            "clarification_expired",
            "clarification question has expired",
        )
    if question.status == "cancelled":
        raise ClarificationError(
            "clarification_cancelled",
            "clarification question was cancelled",
        )
    if _to_utc(question.expires_at) <= timestamp:
        question.status = "expired"
        question.updated_at = timestamp
        session.flush()
        _audit_clarification(
            session,
            actor=actor,
            action=AUDIT_CLARIFICATION_EXPIRED,
            question=question,
            request_ref=req.request_id,
        )
        raise ClarificationError(
            "clarification_expired",
            "clarification question TTL has elapsed",
        )

    if req.status in _TERMINAL_REQUEST_STATUSES:
        raise ClarificationError(
            "clarification_request_terminal",
            f"request is in terminal status {req.status!r}",
        )
    if expected_revision is not None and (
        not _is_int(expected_revision) or expected_revision != question.plan_revision
    ):
        raise ClarificationError(
            "clarification_revision_mismatch",
            "submitted revision does not match clarification plan_revision",
        )
    if req.plan_revision != question.plan_revision:
        if question.plan_revision < req.plan_revision:
            question.status = "cancelled"
            question.updated_at = timestamp
            session.flush()
            _audit_clarification(
                session,
                actor=actor,
                action=AUDIT_CLARIFICATION_CANCELLED,
                question=question,
                request_ref=req.request_id,
                extra={"reason": "superseded_by_plan_revision"},
            )
        raise ClarificationError(
            "clarification_revision_mismatch",
            "request plan_revision changed after clarification was issued",
        )

    if clock is not None and task is not None:
        auth_live, auth_reason = is_task_auth_source_live(
            session, task, now=timestamp
        )
        if not auth_live:
            raise ClarificationError(
                "clarification_actor_invalid",
                "task authorization source is no longer valid",
                context={
                    "source_reason_code": "identity_unverified",
                    "reason": auth_reason or "revoked",
                },
            )

    # Re-validate persisted field_schema and enforce exact allowed_fields equivalence.
    clean_schema, _ = _verify_schema_matches_allowed_fields(
        question.field_schema, question.allowed_fields
    )
    validated_answers = validate_clarification_answers(
        clean_schema, answers, coerce_strings=coerce_strings
    )

    active_siblings = _cleanup_stale_pending_questions(
        session,
        locked_questions=locked_questions,
        req=req,
        actor=actor,
        timestamp=timestamp,
        exclude_question_id=question.id,
    )
    if active_siblings:
        raise ClarificationError(
            "clarification_pending_exists",
            "another active pending clarification exists for this request",
            context={
                "request_id": req.request_id,
                "question_id": active_siblings[0].question_id,
            },
        )

    ans_hash = payload_hash(validated_answers)
    summary = _sanitized_answer_summary(clean_schema, validated_answers, ans_hash)

    with session.begin_nested():
        if question.scope == "plan":
            existing_link = session.scalar(
                select(BusinessOperationTask.id)
                .where(
                    BusinessOperationTask.company_id == req.company_id,
                    BusinessOperationTask.request_id == req.id,
                )
                .limit(1)
            )
            if existing_link is not None:
                raise ClarificationError(
                    "clarification_task_already_exists",
                    "cannot apply plan-level clarification after tasks exist",
                )
            _assert_plan_fill_missing_only(req, clean_schema.keys())

            new_input_rev = int(req.input_revision) + 1
            new_plan_rev = int(req.plan_revision) + 1
            version_entry: dict[str, Any] = {
                "input_revision": new_input_rev,
                "plan_revision": new_plan_rev,
                "question_id": question.question_id,
                "step_id": question.step_id,
                "answers": copy.deepcopy(validated_answers),
                "answer_hash": ans_hash,
                "answered_by_principal_id": actor.principal_id,
                "answered_at": _rfc3339(timestamp),
                "dag_activation_blocked": True,
            }
            # Persist answered clarification state first so requests_guard can
            # verify the matching answered record atomically within this savepoint.
            question.status = "answered"
            question.answered_by_principal_id = actor.principal_id
            question.answered_at = timestamp
            question.answer_summary = summary
            question.answer_hash = ans_hash
            question.result_input_revision = new_input_rev
            question.result_plan_revision = new_plan_rev
            question.result_task_revision = None
            question.updated_at = timestamp
            session.flush()

            # Preserve original req.input_hash and req.normalized_input untouched.
            req.input_versions = [*list(req.input_versions or []), version_entry]
            req.input_revision = new_input_rev
            req.plan_revision = new_plan_rev
            req.status = "accepted"
            req.updated_at = timestamp
            session.flush()

            _audit_clarification(
                session,
                actor=actor,
                action=AUDIT_CLARIFICATION_ANSWERED,
                question=question,
                request_ref=req.request_id,
                extra={
                    "field_names": sorted(validated_answers.keys()),
                    "answer_hash": ans_hash,
                    "result_input_revision": new_input_rev,
                    "result_plan_revision": new_plan_rev,
                    "dag_activated": False,
                },
            )
            return ClarificationAnswerResult(
                question=question,
                request=req,
                task=None,
                scope="plan",
                input_revision=new_input_rev,
                plan_revision=new_plan_rev,
                dag_activated=False,
            )

        # Task-level clarification: verified linkage + raw payload hash + T11 fill-missing-only.
        if task is None:
            raise ClarificationError(
                "clarification_not_found",
                "bound task not found",
            )
        if task.company_id != question.company_id:
            raise ClarificationError(
                "clarification_company_mismatch",
                "bound task belongs to a different company",
            )
        if (
            task.requester_employee_id != actor.employee_id
            or task.requester_principal_id != actor.principal_id
            or task.requester_employee_id != req.requester_employee_id
            or task.requester_principal_id != req.requester_principal_id
        ):
            raise ClarificationError(
                "clarification_actor_invalid",
                "actor is not the current task requester",
            )
        if task.state != "awaiting_clarification":
            raise ClarificationError(
                "clarification_task_state_invalid",
                "task is no longer in awaiting_clarification state",
                context={"state": task.state},
            )
        if (
            expected_task_revision is not None
            and expected_task_revision != question.task_state_revision
        ):
            raise ClarificationError(
                "clarification_revision_mismatch",
                "submitted task revision does not match clarification binding",
            )
        if task.state_revision != question.task_state_revision:
            raise ClarificationError(
                "clarification_revision_mismatch",
                "task state_revision changed after clarification was issued",
            )
        computed_task_hash = _verified_task_payload_hash(task)
        assert question.task_payload_hash is not None
        if not hmac.compare_digest(computed_task_hash, question.task_payload_hash):
            raise ClarificationError(
                "clarification_revision_mismatch",
                "task payload changed after clarification was issued",
            )
        if expected_task_payload_hash is not None and (
            not isinstance(expected_task_payload_hash, str)
            or not hmac.compare_digest(
                expected_task_payload_hash, question.task_payload_hash
            )
        ):
            raise ClarificationError(
                "clarification_revision_mismatch",
                "submitted task payload_hash does not match clarification binding",
            )

        required_inputs = _validate_task_required_inputs(task, clean_schema.keys())
        existing_payload = dict(task.payload)
        merged_payload = _assert_fill_missing_only(existing_payload, validated_answers)
        already_populated = {
            key for key in required_inputs if _is_key_populated(existing_payload, key)
        }
        all_supplied = sorted(set(validated_answers.keys()) | already_populated)

        try:
            updated_task = provide_clarification(
                session,
                task_id=task.task_id,
                actor=actor,
                provided_inputs=all_supplied,
                payload=merged_payload,
                expected_revision=question.task_state_revision,
                now=timestamp,
            )
        except (TaskError, GovernanceError):
            raise

        question.status = "answered"
        question.answered_by_principal_id = actor.principal_id
        question.answered_at = timestamp
        question.answer_summary = summary
        question.answer_hash = ans_hash
        question.result_input_revision = None
        question.result_plan_revision = None
        question.result_task_revision = updated_task.state_revision
        question.updated_at = timestamp

        if updated_task.state == "denied":
            req.status = "failed"
        elif updated_task.state == "queued":
            req.status = "in_progress"
        elif updated_task.state in {
            "awaiting_confirmation",
            "awaiting_approval",
            "awaiting_clarification",
        }:
            req.status = "awaiting_input"
        req.updated_at = timestamp
        session.flush()

        _audit_clarification(
            session,
            actor=actor,
            action=AUDIT_CLARIFICATION_ANSWERED,
            question=question,
            request_ref=req.request_id,
            extra={
                "field_names": sorted(validated_answers.keys()),
                "answer_hash": ans_hash,
                "result_task_revision": updated_task.state_revision,
                "task_state_after": updated_task.state,
                "dag_activated": False,
            },
        )
        return ClarificationAnswerResult(
            question=question,
            request=req,
            task=updated_task,
            scope="task",
            input_revision=int(req.input_revision),
            plan_revision=int(req.plan_revision),
            dag_activated=False,
        )


def cancel_clarification_question(
    session: Session,
    *,
    question_id: str,
    actor: GovernancePrincipal,
    now: datetime | None = None,
) -> ClarificationQuestion:
    """Cancel a pending clarification question without closing sibling todos."""
    _require_person_actor(actor)
    meta = session.execute(
        select(
            ClarificationQuestion.id,
            ClarificationQuestion.company_id,
            ClarificationQuestion.request_id,
        ).where(ClarificationQuestion.question_id == question_id)
    ).one_or_none()
    if meta is None:
        raise ClarificationError(
            "clarification_not_found",
            "clarification question not found",
        )
    q_db_id, q_company_id, q_request_db_id = meta
    if actor.company_id != q_company_id:
        raise ClarificationError(
            "clarification_company_mismatch",
            "actor belongs to a different company",
        )
    req, _ = _lock_request_then_task(
        session, request_db_id=q_request_db_id, task_id=None
    )
    locked_questions = _lock_request_questions(
        session, req=req, target_question_id=q_db_id
    )
    question = next((row for row in locked_questions if row.id == q_db_id), None)
    if question is None:
        raise ClarificationError(
            "clarification_not_found",
            "clarification question not found",
        )
    if question.company_id != req.company_id or actor.company_id != req.company_id:
        raise ClarificationError(
            "clarification_company_mismatch",
            "company scope mismatch",
        )
    if question.request_id != req.id:
        raise ClarificationError(
            "clarification_revision_mismatch",
            "clarification question is no longer bound to this request",
        )
    _verify_bound_requester(
        session,
        actor=actor,
        company_id=question.company_id,
        employee_id=question.requester_employee_id,
        principal_id=question.requester_principal_id,
    )
    if (
        req.requester_employee_id != question.requester_employee_id
        or req.requester_principal_id != question.requester_principal_id
    ):
        raise ClarificationError(
            "clarification_actor_invalid",
            "question requester binding does not match request requester",
        )
    if question.status != "pending":
        raise ClarificationError(
            "replay_detected",
            f"cannot cancel clarification in status {question.status!r}",
        )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    _cleanup_stale_pending_questions(
        session,
        locked_questions=locked_questions,
        req=req,
        actor=actor,
        timestamp=timestamp,
        exclude_question_id=question.id,
    )
    if _to_utc(question.expires_at) <= timestamp:
        question.status = "expired"
        question.updated_at = timestamp
        session.flush()
        _audit_clarification(
            session,
            actor=actor,
            action=AUDIT_CLARIFICATION_EXPIRED,
            question=question,
            request_ref=req.request_id,
        )
        raise ClarificationError(
            "clarification_expired",
            "clarification question TTL has elapsed",
        )
    question.status = "cancelled"
    question.updated_at = timestamp
    session.flush()
    _audit_clarification(
        session,
        actor=actor,
        action=AUDIT_CLARIFICATION_CANCELLED,
        question=question,
        request_ref=req.request_id,
    )
    return question
