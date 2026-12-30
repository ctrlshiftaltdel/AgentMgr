"""Optional natural-language routing for the unified Hub submit entry (P5-1).

Security envelope
-----------------
* The actor is re-verified against live directory state before the model is
  ever invoked; a failed authentication never reaches Analyzer.propose.
 * The idempotency dimension is serialized before the model with a
  transaction-scoped Postgres advisory lock on
  (company, requester principal, source, idempotency_key), so concurrent
  same-key submissions cannot both reach the model.  An existing request
  bound to that dimension is replayed (same text and same fields) or
  rejected with 409 (different text or different fields) without any model
  call, so the model can never fork identity or bypass dedupe.
 * The model only ever returns an action_id.  Every other attribute is
  ignored; the structured body is derived deterministically server-side
  (hub_tool_name from the proposal, payload from the caller-supplied local
  fields).  Capability projections carry the required/allowed field
  contract extracted from the published declaration input_schema (and the
  deterministic internal-operation payload rules); after action selection
  the fields are checked against that contract and any missing-required or
  unsupported-field mismatch degrades to needs_input without creating a
  request or task.  Clean proposals are re-validated by the full
  structured submit path (capability resolution, payload schema, PDP
  checks, three-layer dedupe).
* fields are local business parameters.  They are passed to
  Analyzer.propose per the interface contract, but the Analyzer is
  responsible for never placing them into the outbound model payload; the
  service additionally rejects reserved/credential keys before the call.
* Any model failure (timeout, exception, None, unknown or ambiguous
  action_id) degrades to a needs_input envelope with no request, no task
  and no downstream call.  With analyzer=None the free-text surface stays
  closed (the structured path still rejects text with 422).

Key-binding note: analyzer-originated requests store
normalized_input['analyzer_provenance'] = {'origin', 'text_sha256'} so
same-key replays can be resolved without re-consulting the potentially
nondeterministic model.  The stored input therefore differs from a bare
structured body by design: reusing the same idempotency key from the plain
structured channel yields the standard 409 request_idempotency_conflict
(the key is already bound to a different input), matching the structured
channel's key-binding semantics.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor
from app.governance.policies import payload_hash
from app.plans.models import HubRequest

__all__ = ["submit_with_analyzer"]


_ANALYZER_BODY_KEYS = frozenset({"idempotency_key", "text", "fields"})
_STRUCTURED_BODY_KEYS = frozenset(
    {
        "payload",
        "hub_tool_name",
        "tool_contract_id",
        "tool_contract_version",
        "summary",
        "operation_key",
        "natural_id",
        "action",
        "plan",
    }
)
_RESERVED_FIELD_KEYS = frozenset(
    {
        "authorization",
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "credential",
        "credentials",
        "cookie",
        "session",
        "channel",
        "channel_id",
        "company_id",
        "employee_id",
        "principal_id",
        "requester",
        "actor",
        "identity",
    }
)
_MAX_TEXT_LENGTH = 2000
_MAX_FIELDS_KEYS = 50
_MAX_VALUE_DEPTH = 4
_ANALYZER_ORIGIN = "hub.analyzer"


def _text_digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _fields_digest(fields: Mapping[str, Any] | None) -> str | None:
    """Canonical (RFC 8785 JCS) digest of analyzer fields.

    Python equality collapses bool/int (True == 1), so replay decisions
    must compare the project canonical hash, which serializes true and 1
    differently.  Returns None when the value cannot be canonicalized;
    callers treat that as a conflict (fail closed).
    """
    if fields is None:
        return None
    try:
        return payload_hash(dict(fields))
    except (TypeError, ValueError):
        return None


def _dedupe_lock_key(
    company_id: int | None,
    principal_id: str,
    source: str,
    idempotency_key: str,
) -> int:
    """Deterministic bigint key for the dedupe-dimension advisory lock."""
    material = f"{company_id}:{principal_id}:{source}:{idempotency_key}"
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") & 0x7FFFFFFFFFFFFFFF


def _acquire_dedupe_lock(
    session: Session,
    *,
    actor: HubActor,
    source: str,
    idempotency_key: str,
) -> None:
    """Serialize concurrent same-key submissions before the model runs.

    Transaction-scoped: released when the caller commits or rolls back, so a
    waiter re-reads the committed request row and resolves replay/conflict
    without consulting the model."""
    key = _dedupe_lock_key(
        actor.company_id,
        actor.governance.principal_id,
        source,
        idempotency_key,
    )
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})


def _validate_json_value(value: Any, *, path: str, depth: int) -> None:
    if depth > _MAX_VALUE_DEPTH:
        raise ApiError(422, "invalid_request", f"{path} nests too deeply")
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key_str = str(raw_key)
            if key_str.lower() in _RESERVED_FIELD_KEYS:
                raise ApiError(
                    422,
                    "invalid_request",
                    f"{path} must not include reserved key {key_str!r}",
                )
            _validate_json_value(child, path=f"{path}.{key_str}", depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _validate_json_value(item, path=f"{path}[{idx}]", depth=depth + 1)
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise ApiError(422, "invalid_request", f"{path} must be JSON-serializable")
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        raise ApiError(
            422, "invalid_request", f"{path} must be JSON-serializable"
        ) from None


def _validate_analyzer_body(body: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Pure shape validation, performed before authentication and the model."""

    if not isinstance(body, Mapping):
        raise ApiError(400, "invalid_request", "body must be an object")
    unknown = set(body.keys()) - _ANALYZER_BODY_KEYS
    if unknown:
        raise ApiError(
            422,
            "invalid_request",
            f"unknown body fields: {sorted(str(k) for k in unknown)}",
        )
    structured = sorted(_STRUCTURED_BODY_KEYS.intersection(body.keys()))
    if structured:
        raise ApiError(
            422,
            "invalid_request",
            f"text cannot be combined with structured keys: {structured}",
        )
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ApiError(422, "invalid_request", "text must be a non-empty string")
    if len(text.strip()) > _MAX_TEXT_LENGTH:
        raise ApiError(
            422,
            "invalid_request",
            f"text must be at most {_MAX_TEXT_LENGTH} characters",
        )
    raw_fields = body.get("fields", {})
    if raw_fields is None:
        raw_fields = {}
    if not isinstance(raw_fields, Mapping):
        raise ApiError(422, "invalid_request", "fields must be an object")
    if len(raw_fields) > _MAX_FIELDS_KEYS:
        raise ApiError(
            422,
            "invalid_request",
            f"fields must contain at most {_MAX_FIELDS_KEYS} keys",
        )
    _validate_json_value(raw_fields, path="fields", depth=0)

    idempotency_key = body.get("idempotency_key")
    if (
        not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key.strip()) > 128
    ):
        raise ApiError(
            400, "invalid_request", "idempotency_key must be 1..128 characters"
        )
    return idempotency_key.strip(), dict(raw_fields)


def _find_bound_request(
    session: Session,
    *,
    actor: HubActor,
    source: str,
    idempotency_key: str,
) -> HubRequest | None:
    principal_id = actor.governance.principal_id
    return session.scalar(
        select(HubRequest)
        .where(
            HubRequest.company_id == actor.company_id,
            HubRequest.requester_principal_id == principal_id,
            HubRequest.source == source,
            HubRequest.idempotency_key == idempotency_key,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _replay_or_conflict(
    session: Session,
    *,
    actor: HubActor,
    existing: HubRequest,
    source: str,
    registry: Any | None,
    now: datetime | None,
    text_digest: str,
    fields: dict[str, Any],
) -> dict[str, Any]:
    stored = existing.normalized_input or {}
    provenance = stored.get("analyzer_provenance")
    stored_payload = stored.get("payload")
    stored_fields = (
        dict(stored_payload) if isinstance(stored_payload, Mapping) else None
    )
    stored_digest = _fields_digest(stored_fields)
    incoming_digest = _fields_digest(fields)
    if (
        not isinstance(provenance, Mapping)
        or provenance.get("origin") != _ANALYZER_ORIGIN
        or provenance.get("text_sha256") != text_digest
        or stored_digest is None
        or stored_digest != incoming_digest
    ):
        raise ApiError(
            409,
            "request_idempotency_conflict",
            "idempotency key already bound to different request input",
        )
    from app.api import hub_service

    payload = stored.get("payload")
    return hub_service.submit_hub_request(
        session,
        actor=actor,
        idempotency_key=existing.idempotency_key,
        payload=dict(payload) if isinstance(payload, Mapping) else {},
        hub_tool_name=stored.get("hub_tool_name"),
        tool_contract_id=stored.get("tool_contract_id"),
        tool_contract_version=stored.get("tool_contract_version"),
        summary=stored.get("summary"),
        operation_key=stored.get("operation_key"),
        natural_id=stored.get("natural_id"),
        source=source,
        registry=registry,
        now=now,
        normalized_extra={"analyzer_provenance": dict(provenance)},
    )


def _needs_input(
    reason_code: str,
    *,
    available_actions: list[str] | None = None,
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "status": "needs_input",
        "next_action": "submit_structured",
        "reason_code": reason_code,
    }
    if available_actions is not None:
        envelope["available_actions"] = available_actions
    return envelope


def _field_contract(cap_row: Any) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Deterministic required/allowed field contract for NL routing.

    Extracted from the published declaration input_schema (JSON Schema
    properties/required) and intersected with the deterministic
    internal-operation payload whitelist when one exists.  Returns None when
    no deterministic contract exists or the declaration requires fields
    outside its own allowed set (fail closed)."""
    declaration = getattr(cap_row, "declaration", None)
    if not isinstance(declaration, Mapping):
        return None
    schema = declaration.get("input_schema")
    if not isinstance(schema, Mapping):
        return None
    properties = schema.get("properties")
    required_raw = schema.get("required")
    schema_allowed: set[str] | None = None
    if isinstance(properties, Mapping):
        schema_allowed = {str(k) for k in properties.keys()}
    schema_required: set[str] = set()
    if isinstance(required_raw, (list, tuple)):
        schema_required = {str(k) for k in required_raw if isinstance(k, str)}
    from app.api.hub_service import _INTERNAL_OPERATION_ALLOWED_KEYS

    internal_allowed = _INTERNAL_OPERATION_ALLOWED_KEYS.get(
        getattr(cap_row, "internal_operation", None)
    )
    internal_set: set[str] | None = (
        {str(k) for k in internal_allowed}
        if internal_allowed is not None
        else None
    )
    if schema_allowed is not None and internal_set is not None:
        allowed = schema_allowed & internal_set
    else:
        allowed = schema_allowed if schema_allowed is not None else internal_set
    if not allowed or not schema_required.issubset(allowed):
        return None
    return tuple(sorted(schema_required)), tuple(sorted(allowed))


def _project_capabilities(
    session: Session,
    *,
    actor: HubActor,
    registry: Any | None,
    now: datetime | None,
) -> tuple[list[Any], list[str]]:
    """Server-side minimal capability projection shown to the model."""

    from app.api.hub_mcp import (
        _effective_hub_tool_name,
        _reverify_hub_actor,
        _visible_entries,
    )

    live_permissions, live_scopes = _reverify_hub_actor(session, actor, now=now)
    assert actor.company_id is not None
    entries = _visible_entries(
        session,
        company_id=actor.company_id,
        effective_permissions=live_permissions,
        token_scopes=live_scopes,
        registry=registry,
    )
    try:
        from app.analyzer import Capability
    except Exception:
        return [], []
    capabilities: list[Any] = []
    action_ids: list[str] = []
    seen: set[str] = set()
    for svc_row, cap_row, _is_ro in entries:
        if svc_row.driver_kind != "internal_in_process":
            continue
        if not cap_row.internal_operation:
            continue
        action_id = _effective_hub_tool_name(cap_row)
        contract = _field_contract(cap_row)
        if not action_id or action_id in seen or contract is None:
            continue
        required_fields, allowed_fields = contract
        try:
            capability = Capability(
                action_id=action_id,
                required_fields=required_fields,
                allowed_fields=allowed_fields,
            )
        except ValueError:
            # A published declaration whose field contract violates the
            # analyzer projection bounds (too many or unsafe field names)
            # must degrade that single capability instead of failing the
            # whole submit.  Skip it without marking the action seen or
            # available; the RBAC/scope/company checks above are unchanged.
            continue
        seen.add(action_id)
        capabilities.append(capability)
        action_ids.append(action_id)
    return capabilities, action_ids


def submit_with_analyzer(
    session: Session,
    *,
    actor: HubActor,
    body: Mapping[str, Any],
    source: str,
    registry: Any | None = None,
    analyzer: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Unified analyzer-driven submit (the model proposes only action_id)."""

    idempotency_key, fields = _validate_analyzer_body(body)
    text = str(body.get("text", ""))
    text_digest = _text_digest(text)

    from app.api import hub_service
    from app.api.hub_mcp import _reverify_hub_actor

    _reverify_hub_actor(session, actor, now=now)
    if source not in hub_service._ALLOWED_SOURCES:
        raise ApiError(400, "invalid_request", "unsupported request source")

    # Serialize same-key submissions before the model: a waiter re-reads the
    # committed row and resolves replay/conflict without consulting the model.
    _acquire_dedupe_lock(
        session, actor=actor, source=source, idempotency_key=idempotency_key
    )

    existing = _find_bound_request(
        session, actor=actor, source=source, idempotency_key=idempotency_key
    )
    if existing is not None:
        return _replay_or_conflict(
            session,
            actor=actor,
            existing=existing,
            source=source,
            registry=registry,
            now=now,
            text_digest=text_digest,
            fields=fields,
        )

    if analyzer is None:
        raise ApiError(
            422,
            "analyzer_unavailable",
            "natural-language input is disabled; submit a structured request",
        )

    capabilities, action_ids = _project_capabilities(
        session, actor=actor, registry=registry, now=now
    )
    if not capabilities:
        return _needs_input("no_available_capabilities", available_actions=[])

    propose = getattr(analyzer, "propose", None)
    if not callable(propose):
        return _needs_input("analyzer_unavailable", available_actions=sorted(action_ids))
    try:
        proposal = propose(text=text, capabilities=capabilities, fields=fields)
    except Exception:
        return _needs_input("analyzer_failed", available_actions=sorted(action_ids))
    proposed_action = getattr(proposal, "action_id", None)
    if not isinstance(proposed_action, str) or proposed_action not in set(action_ids):
        return _needs_input(
            "unknown_or_ambiguous_action", available_actions=sorted(action_ids)
        )

    chosen = next(
        (c for c in capabilities if getattr(c, "action_id", None) == proposed_action),
        None,
    )
    if chosen is None:  # defensive: action_ids are derived from capabilities
        return _needs_input(
            "unknown_or_ambiguous_action", available_actions=sorted(action_ids)
        )
    field_keys = set(fields.keys())
    missing = sorted(set(chosen.required_fields) - field_keys)
    unsupported = sorted(field_keys - set(chosen.allowed_fields))
    if missing or unsupported:
        if missing and unsupported:
            reason = "invalid_payload_fields"
        elif missing:
            reason = "missing_required_fields"
        else:
            reason = "unsupported_payload_fields"
        envelope = _needs_input(reason, available_actions=sorted(action_ids))
        if missing:
            envelope["missing_fields"] = missing
        if unsupported:
            envelope["unsupported_fields"] = unsupported
        return envelope

    return hub_service.submit_hub_request(
        session,
        actor=actor,
        idempotency_key=idempotency_key,
        payload=dict(fields),
        hub_tool_name=proposed_action,
        source=source,
        registry=registry,
        now=now,
        normalized_extra={
            "analyzer_provenance": {
                "origin": _ANALYZER_ORIGIN,
                "text_sha256": text_digest,
            },
        },
    )
