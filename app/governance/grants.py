"""Execution Grant issuance, lookup, consumption and revocation.

A grant is a **task-bound authorization snapshot**.  It is issued only from an
authorizing PDP decision (``allow`` / ``managed_execution_required``) and can
never exceed that decision's capabilities, resource scope, execution mode, TTL,
budget or gates.  Every sensitive call must re-read the grant; ``usable`` is a
cached observation, not an authority.

Consumption is atomic: the grant row is locked with ``SELECT ... FOR UPDATE``
before the usage counter or terminal status changes, so concurrent callers
cannot over-consume a single-use or budgeted grant.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, object_session

from app.audit.service import record_event
from app.governance.errors import (
    GRANT_REVOCATION_REASONS,
    GovernanceError,
)
from app.governance.managed_guard import assert_no_managed_downgrade_for_decision
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    ServiceIdentity,
)
from app.governance.pdp import (
    DENY_ALL_EVIDENCE,
    ApprovalEvidenceVerifier,
    GovernanceDecision,
    _parse_rfc3339,
    _task_company_mismatch,
    _verify_approval_evidence,
    validate_approval_ref,
    validate_confirmation_ref,
    verify_decision_document,
)
from app.governance.policies import (
    CAPABILITY_PATTERN,
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    EXECUTION_MODES,
    content_hash,
    get_active,
    parse_policy_document,
    scope_is_subset,
    validate_resource_scope,
)
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    principal_ref,
    reject_client_asserted_identity,
)
from app.governance.tool_contract import (
    normalize_tool_contract_hash,
    normalized_tool_contract_hash,
    tool_contract_hash_matches,
    tool_contract_id_is_valid,
    tool_contract_version_is_valid,
)

__all__ = [
    "get_grant",
    "grant_document",
    "grant_remaining_calls",
    "issue_grant",
    "revoke_grant",
]

_AUTHORIZING_DECISIONS = frozenset({"allow", "managed_execution_required"})
_SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_IDEM_KEY = re.compile(r"^idem_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]


def _normalize_idempotency_key(value: str | None) -> str:
    if value is None:
        return _new_id("idem_")
    if not isinstance(value, str) or not _IDEM_KEY.fullmatch(value):
        raise GovernanceError("required_input_missing", context={"field": "idempotency_key"})
    return value


_TASK_ID = re.compile(r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_DECISION_ID = re.compile(r"^gdec_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_CALL_ID = re.compile(r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SHA256 = re.compile(r"^sha256:[a-f0-9]{64}$")
_DELEGATION_ID = re.compile(r"^dlg_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


def _require_task_id(value: Any, *, field: str = "task_id") -> str:
    if not isinstance(value, str) or not _TASK_ID.fullmatch(value):
        raise GovernanceError("required_input_missing", context={"field": field})
    return value


def _load_decision(session: Session, decision_id: str) -> GovernanceDecisionRecord:
    """Always re-read the persisted decision; never trust an in-memory copy.

    ``populate_existing`` is mandatory: a caller may have a stale decision
    object in the identity map, and the persisted row is the only authority.
    """
    if not isinstance(decision_id, str) or not _DECISION_ID.fullmatch(decision_id):
        raise GovernanceError("grant_missing", context={"decision_id": decision_id})
    # No autoflush: a caller may have mutated a persistent record in memory,
    # and flushing that mutation before the re-read would launder the forgery
    # into the database.
    with session.no_autoflush:
        row = session.scalar(
            select(GovernanceDecisionRecord)
            .where(GovernanceDecisionRecord.decision_id == decision_id)
            .execution_options(populate_existing=True)
        )
        if row is not None:
            # Decisions are immutable.  Always refresh so a caller-mutated
            # identity-map object cannot supply forged constraints/document,
            # even if SQLAlchemy considers the object clean.
            session.refresh(row)
    if row is None:
        raise GovernanceError("grant_missing", context={"decision_id": decision_id})
    verify_decision_document(row)
    return row


def _resolve_decision(
    session: Session,
    *,
    decision: GovernanceDecision | GovernanceDecisionRecord | None,
    decision_id: str | None,
) -> GovernanceDecisionRecord:
    """Resolve a decision id and return the **persisted** row.

    A ``GovernanceDecision`` contributes only its id.  A
    ``GovernanceDecisionRecord`` must already be persistent; its fields are
    never accepted as authority.  Either way the row is re-read from the
    database, so a forged/transient record cannot carry expanded constraints.
    """
    if isinstance(decision, GovernanceDecisionRecord):
        state = sa_inspect(decision)
        if not state.persistent:
            raise GovernanceError(
                "grant_missing", context={"reason": "transient_decision_record"}
            )
        if decision_id is None:
            decision_id = decision.decision_id
        # Drop any local mutations without flushing them.  Decisions are
        # immutable; the caller's in-memory copy is not authority and must not
        # be laundered into the database by a later autoflush.
        session.expire(decision)
    elif decision is not None:
        if decision_id is None:
            decision_id = decision.decision_id
    if not decision_id:
        raise GovernanceError("grant_missing", context={"field": "decision"})
    return _load_decision(session, decision_id)


def _current_revision(
    session: Session,
    *,
    task_id: str | None,
    principal_id: str,
    company_id: int | None = None,
) -> int:
    if not task_id:
        return 0
    stmt = select(func.max(GovernanceDecisionRecord.decision_revision)).where(
        GovernanceDecisionRecord.task_id == task_id,
        GovernanceDecisionRecord.principal_id == principal_id,
    )
    if company_id is not None:
        stmt = stmt.where(GovernanceDecisionRecord.company_id == company_id)
    else:
        stmt = stmt.where(GovernanceDecisionRecord.company_id.is_not(None))
    with session.no_autoflush:
        current = session.scalar(stmt)
    return int(current or 0)


def _capabilities(value: Sequence[str] | None, constraints: Mapping[str, Any]) -> list[str]:
    if value is None:
        value = constraints.get("allowed_capabilities", [])
    if not isinstance(value, (list, tuple)) or not value:
        raise GovernanceError("capability_not_granted")
    capabilities: list[str] = []
    for item in value:
        if not isinstance(item, str) or item in capabilities:
            raise GovernanceError("capability_not_granted")
        capabilities.append(item)
    allowed = set(constraints.get("allowed_capabilities", []))
    denied = set(constraints.get("denied_capabilities", []))
    if any(item in denied for item in capabilities):
        raise GovernanceError("capability_not_granted")
    if not set(capabilities).issubset(allowed):
        raise GovernanceError("capability_not_granted")
    return capabilities


def _normalize_budget(
    budget: Mapping[str, Any] | None,
    constraints: Mapping[str, Any],
    ttl_seconds: int,
    *,
    consumption_mode: str,
) -> dict[str, Any]:
    raw = dict(budget or {})
    unknown = set(raw) - {
        "max_calls",
        "max_cost_units",
        "max_runtime_seconds",
        "currency",
    }
    if unknown:
        raise GovernanceError("budget_exceeded", context={"unknown": sorted(unknown)})

    decision_max_calls = constraints.get("max_calls", 0)
    if not isinstance(decision_max_calls, int) or decision_max_calls < 1:
        raise GovernanceError("budget_exceeded", context={"field": "max_calls"})

    # A single-use grant is exactly one call.  It never inherits the decision's
    # multi-call budget, and a caller cannot ask for more.
    if consumption_mode == "single_use":
        requested = raw.get("max_calls", 1)
        if (
            not isinstance(requested, int)
            or isinstance(requested, bool)
            or requested != 1
        ):
            raise GovernanceError("budget_exceeded", context={"field": "max_calls"})
        max_calls = 1
    else:
        max_calls = raw.get("max_calls", decision_max_calls)
        if (
            not isinstance(max_calls, int)
            or isinstance(max_calls, bool)
            or max_calls < 1
            or max_calls > decision_max_calls
        ):
            raise GovernanceError("budget_exceeded", context={"field": "max_calls"})

    # Cost: the decision's ``None`` means "no cost is authorized" (zero), not
    # "unlimited".  A caller can therefore never widen it to a positive amount.
    decision_max_cost = constraints.get("max_cost_units")
    requested_cost = raw.get("max_cost_units", decision_max_cost)
    if decision_max_cost is None:
        if requested_cost is not None:
            if isinstance(requested_cost, bool) or not isinstance(
                requested_cost, (int, float)
            ):
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_cost_units"}
                )
            if requested_cost != 0:
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_cost_units"}
                )
        max_cost_units = None
    else:
        max_cost_units = requested_cost
        if max_cost_units is not None:
            if isinstance(max_cost_units, bool) or not isinstance(
                max_cost_units, (int, float)
            ):
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_cost_units"}
                )
            if max_cost_units < 0 or max_cost_units > decision_max_cost:
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_cost_units"}
                )

    # Runtime: ``None`` on the decision means no runtime is authorized.  A
    # bounded decision can never be widened to "unlimited" by passing None.
    decision_max_runtime = constraints.get("max_runtime_seconds")
    if "max_runtime_seconds" not in raw:
        max_runtime_seconds = (
            min(decision_max_runtime, ttl_seconds)
            if decision_max_runtime is not None
            else None
        )
    else:
        requested_runtime = raw.get("max_runtime_seconds")
        if requested_runtime is None:
            # Not an unlimited request: inherit the bounded decision budget.
            max_runtime_seconds = (
                min(decision_max_runtime, ttl_seconds)
                if decision_max_runtime is not None
                else None
            )
        else:
            if decision_max_runtime is None:
                # Any positive runtime exceeds a decision that authorized none.
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_runtime_seconds"}
                )
            max_runtime_seconds = requested_runtime
            if (
                not isinstance(max_runtime_seconds, int)
                or isinstance(max_runtime_seconds, bool)
                or max_runtime_seconds < 1
            ):
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_runtime_seconds"}
                )
            if max_runtime_seconds > ttl_seconds or (
                max_runtime_seconds > decision_max_runtime
            ):
                raise GovernanceError(
                    "budget_exceeded", context={"field": "max_runtime_seconds"}
                )

    currency = raw.get(
        "currency", "NONE" if max_cost_units is None else "CNY"
    )
    if currency not in {"CNY", "USD", "NONE"}:
        raise GovernanceError("budget_exceeded", context={"field": "currency"})
    if max_cost_units is None and currency != "NONE":
        raise GovernanceError("budget_exceeded", context={"field": "currency"})

    return {
        "max_calls": max_calls,
        "max_cost_units": max_cost_units,
        "max_runtime_seconds": max_runtime_seconds,
        "currency": currency,
    }


def _default_usage() -> dict[str, Any]:
    # ``cost_consumed`` is numeric even when no cost budget exists, so callers
    # never have to treat ``None`` as "skip the check".
    return {
        "calls_consumed": 0,
        "cost_consumed": 0.0,
        "last_call_at": None,
        "concurrent_calls": 0,
    }


def _audit_grant(
    session: Session,
    *,
    actor_id: int | None,
    action: str,
    grant: ExecutionGrant,
    extra: Mapping[str, Any] | None = None,
) -> None:
    details: dict[str, Any] = {
        "grant_id": grant.grant_id,
        "decision_id": grant.decision_id,
        "task_id": grant.task_id,
        "task_revision": grant.task_revision,
        "subject_id": grant.subject_id,
        "execution_mode": grant.execution_mode,
        "capabilities": grant.capabilities,
        "policy_set_id": grant.policy_set_id,
        "policy_version": grant.policy_version,
        "policy_content_hash": grant.policy_content_hash,
        "tool_contract_version": grant.tool_contract_version,
        "status": grant.status,
        "company_id": grant.company_id,
    }
    if extra:
        details.update(extra)
    record_event(
        session,
        actor_id=actor_id,
        action=action,
        resource_type="execution_grant",
        resource_id=grant.grant_id,
        request_id=grant.correlation_id,
        details=details,
    )


def issue_grant(
    session: Session,
    *,
    principal: GovernancePrincipal,
    decision: GovernanceDecision | GovernanceDecisionRecord | None = None,
    decision_id: str | None = None,
    task_id: str | None = None,
    task_revision: int | None = None,
    execution_mode: str | None = None,
    capabilities: Sequence[str] | None = None,
    resource_scope: Mapping[str, Any] | None = None,
    ttl_seconds: int | None = None,
    budget: Mapping[str, Any] | None = None,
    consumption_mode: str = "single_use",
    tool_contract_version: str | None = None,
    tool_contract_id: str | None = None,
    tool_contract_hash: str | None = None,
    confirmation_ref: Mapping[str, Any] | None = None,
    approval_ref: Mapping[str, Any] | None = None,
    idempotency_key: str | None = None,
    client_payload: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> ExecutionGrant:
    """Issue a grant from an authorizing decision, refusing any expansion.

    All authority fields are derived from the **persisted** decision document;
    the caller may narrow capabilities/scope/TTL/budget but can never widen
    them.  Gate references are copied from the decision, so a grant cannot
    smuggle a different confirmation/approval.

    The audit actor is the resolved principal (the requester when a service
    identity acts for one, otherwise the service identity's owner).  There is
    no caller-supplied actor id and no caller-supplied issuing service
    identity: Issue #78 has no trusted service-identity registry for that
    claim, so the field stays ``NULL`` rather than being self-declared.
    """
    issued_at = now or _utcnow()
    principal.require_active()
    if principal.company_id is None:
        raise GovernanceError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    reject_client_asserted_identity(client_payload)
    record = _resolve_decision(session, decision=decision, decision_id=decision_id)
    document = verify_decision_document(record)

    if record.decision_type not in _AUTHORIZING_DECISIONS:
        raise GovernanceError(
            "policy_denied", context={"decision_type": record.decision_type}
        )
    if record.principal_id != principal.principal_id or record.principal_type != principal.principal_type:
        raise GovernanceError("grant_scope_mismatch", context={"field": "subject"})
    if record.company_id is None or record.company_id != principal.company_id:
        raise GovernanceError("grant_scope_mismatch", context={"field": "company_id"})
    if _task_company_mismatch(session, record.task_id, principal.company_id):
        raise GovernanceError(
            "grant_scope_mismatch", context={"field": "task_company_id"}
        )
    if record.expires_at <= issued_at:
        raise GovernanceError("decision_expired", context={"decision_id": record.decision_id})
    if not record.task_id or record.task_revision is None:
        raise GovernanceError("task_not_created", context={"decision_id": record.decision_id})

    # A newer decision for the same task/principal supersedes this one.
    if record.decision_revision < _current_revision(
        session,
        task_id=record.task_id,
        principal_id=record.principal_id,
        company_id=principal.company_id,
    ):
        raise GovernanceError(
            "decision_revision_stale",
            context={
                "decision_id": record.decision_id,
                "decision_revision": record.decision_revision,
            },
        )

    if task_id is None:
        task_id = record.task_id
    if task_revision is None:
        task_revision = record.task_revision
    _require_task_id(task_id)
    if task_id != record.task_id or task_revision != record.task_revision:
        raise GovernanceError("grant_scope_mismatch", context={"field": "task"})
    if not isinstance(task_revision, int) or isinstance(task_revision, bool) or task_revision < 1:
        raise GovernanceError("task_not_created")

    task_ref = document.get("task_ref") or {}
    task_idempotency_key = task_ref.get("idempotency_key")
    if (
        not isinstance(task_idempotency_key, str)
        or not _IDEM_KEY.fullmatch(task_idempotency_key)
    ):
        raise GovernanceError(
            "required_input_missing", context={"field": "task_idempotency_key"}
        )

    constraints = document.get("constraints") or {}
    decision_mode = constraints.get("execution_mode")
    if decision_mode not in EXECUTION_MODES:
        raise GovernanceError("execution_mode_mismatch")
    mode = execution_mode or decision_mode
    assert_no_managed_downgrade_for_decision(
        decision_type=record.decision_type,
        decision_execution_mode=decision_mode,
        requested_execution_mode=mode,
    )
    if mode != decision_mode:
        raise GovernanceError("execution_mode_mismatch")

    granted_capabilities = _capabilities(capabilities, constraints)
    scope = validate_resource_scope(
        resource_scope if resource_scope is not None else constraints.get("resource_scope"),
        require_concrete=True,
    )
    if not scope_is_subset(scope, constraints.get("resource_scope", {})):
        raise GovernanceError("grant_scope_mismatch", context={"field": "resource_scope"})

    decision_ttl = constraints.get("ttl_seconds", 0)
    remaining_seconds = int((record.expires_at - issued_at).total_seconds())
    if ttl_seconds is None:
        # Inherit the decision TTL, but never outlive the decision when some
        # time has elapsed between evaluation and issuance.
        ttl = min(decision_ttl, remaining_seconds)
    else:
        ttl = ttl_seconds
    if (
        not isinstance(ttl, int)
        or isinstance(ttl, bool)
        or ttl < 1
        or ttl > decision_ttl
        or ttl > remaining_seconds
    ):
        raise GovernanceError("grant_outlives_decision", context={"field": "ttl_seconds"})
    expires_at = issued_at + timedelta(seconds=ttl)
    if expires_at > record.expires_at:
        raise GovernanceError("grant_outlives_decision")

    if consumption_mode not in {"single_use", "multi_use"}:
        raise GovernanceError("unsupported_execution_mode", context={"field": "consumption_mode"})
    required_confirmation = bool(constraints.get("required_confirmation"))
    required_approval = bool(constraints.get("required_approval"))

    decision_confirmation_ref = constraints.get("confirmation_ref")
    decision_approval_ref = constraints.get("approval_ref")
    if required_confirmation and decision_confirmation_ref is None:
        raise GovernanceError("confirmation_missing")
    if required_approval and decision_approval_ref is None:
        raise GovernanceError("approval_missing")
    if confirmation_ref is not None:
        if decision_confirmation_ref is None or dict(confirmation_ref) != dict(
            decision_confirmation_ref
        ):
            raise GovernanceError(
                "confirmation_missing", context={"reason": "unsolicited_confirmation"}
            )
    if approval_ref is not None:
        if decision_approval_ref is None or dict(approval_ref) != dict(
            decision_approval_ref
        ):
            raise GovernanceError(
                "approval_missing", context={"reason": "unsolicited_approval"}
            )

    confirmation_ref = (
        dict(decision_confirmation_ref)
        if decision_confirmation_ref is not None
        else None
    )
    approval_ref = (
        dict(decision_approval_ref) if decision_approval_ref is not None else None
    )
    if confirmation_ref is not None:
        # A confirmation is single-use by contract, so the grant must be too.
        if consumption_mode != "single_use":
            raise GovernanceError(
                "grant_scope_mismatch", context={"field": "consumption_mode"}
            )
        confirmation_ref = validate_confirmation_ref(
            confirmation_ref,
            payload_hash=confirmation_ref.get("payload_hash"),
            now=issued_at,
        )
    if approval_ref is not None:
        approval_ref = validate_approval_ref(
            approval_ref,
            principal_id=principal.principal_id,
            owner_principal_ids=frozenset(
                {
                    principal.principal_id,
                    *(
                        {principal_ref("prin", principal.employee_id)}
                        if principal.employee_id is not None
                        else set()
                    ),
                    *(
                        {principal_ref("prin", principal.owner_employee_id)}
                        if principal.owner_employee_id is not None
                        else set()
                    ),
                }
            ),
            payload_hash=approval_ref.get("payload_hash"),
            now=issued_at,
        )

    normalized_budget = _normalize_budget(
        budget, constraints, ttl, consumption_mode=consumption_mode
    )

    # Decision -> Grant contract binding: a catalog-bound decision is the
    # authority for the contract identity/version/hash.  Callers may omit them
    # (they are derived) or pass the exact same values, but never a different
    # contract.  Legacy contract-free decisions keep the historical path for
    # older governance-only callers.
    decision_contract = constraints.get("tool_contract")
    if decision_contract is not None:
        if not isinstance(decision_contract, Mapping):
            raise GovernanceError(
                "tool_contract_mismatch",
                context={"field": "constraints.tool_contract"},
            )
        decision_contract_id = decision_contract.get("catalog_id")
        decision_contract_version = decision_contract.get("version")
        decision_contract_hash = decision_contract.get("content_hash")
        if (
            not tool_contract_id_is_valid(decision_contract_id)
            or not tool_contract_version_is_valid(decision_contract_version)
            or normalize_tool_contract_hash(decision_contract_hash) is None
        ):
            raise GovernanceError(
                "tool_contract_mismatch",
                context={"field": "constraints.tool_contract"},
            )
        if (
            tool_contract_id is not None
            and tool_contract_id != decision_contract_id
        ):
            raise GovernanceError(
                "tool_contract_mismatch",
                context={"field": "tool_contract_id"},
            )
        if (
            tool_contract_version is not None
            and tool_contract_version != decision_contract_version
        ):
            raise GovernanceError(
                "tool_contract_mismatch",
                context={"field": "tool_contract_version"},
            )
        if (
            tool_contract_hash is not None
            and not tool_contract_hash_matches(
                tool_contract_hash, decision_contract_hash
            )
        ):
            raise GovernanceError(
                "tool_contract_mismatch",
                context={"field": "tool_contract_hash"},
            )
        tool_contract_id = decision_contract_id
        tool_contract_version = decision_contract_version
        tool_contract_hash = decision_contract_hash
    elif tool_contract_version is None:
        raise GovernanceError(
            "tool_contract_mismatch", context={"field": "tool_contract_version"}
        )

    if not tool_contract_version_is_valid(tool_contract_version):
        raise GovernanceError("tool_contract_mismatch")
    if tool_contract_id is not None and not tool_contract_id_is_valid(
        tool_contract_id
    ):
        raise GovernanceError(
            "tool_contract_mismatch", context={"field": "tool_contract_id"}
        )
    if tool_contract_hash is not None and normalize_tool_contract_hash(
        tool_contract_hash
    ) is None:
        raise GovernanceError(
            "tool_contract_mismatch", context={"field": "tool_contract_hash"}
        )
    if (tool_contract_id is None) != (tool_contract_hash is None):
        raise GovernanceError(
            "tool_contract_mismatch",
            context={"reason": "catalog_id_and_hash_must_pair"},
        )

    # Delegation provenance: the decision subject is authoritative.
    decision_delegation = (document.get("subject") or {}).get("delegation_ref")
    principal_delegation = principal.delegation_ref
    if decision_delegation is not None and not isinstance(
        decision_delegation, str
    ):
        raise GovernanceError("grant_scope_mismatch", context={"field": "delegation_ref"})
    if decision_delegation is not None and not _DELEGATION_ID.fullmatch(
        decision_delegation
    ):
        raise GovernanceError("grant_scope_mismatch", context={"field": "delegation_ref"})
    if (decision_delegation or None) != (principal_delegation or None):
        raise GovernanceError("grant_scope_mismatch", context={"field": "delegation_ref"})

    if record.policy_set_id is None or record.policy_version is None:
        raise GovernanceError("policy_version_invalid")
    policy_row = get_active(
        session,
        record.policy_set_id,
        record.policy_version,
        company_id=record.company_id,
    )
    if policy_row is None or policy_row.company_id != record.company_id:
        raise GovernanceError("policy_version_invalid")
    if (
        record.policy_content_hash is not None
        and record.policy_content_hash != policy_row.content_hash
    ):
        raise GovernanceError("policy_version_invalid")
    policy_doc = parse_policy_document(
        policy_row.document,
        allow_order_override=(
            getattr(policy_row, "supersedes_id", None) is not None
        ),
    )
    if (
        policy_doc.dual_gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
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
            raise GovernanceError(
                "confirmation_missing",
                context={"reason": "confirmation_precedes_approval"},
            )
    for cap in granted_capabilities:
        rule = policy_doc.rule_for(cap)
        if rule is not None and rule.requires_managed_execution:
            assert_no_managed_downgrade_for_decision(
                decision_type=record.decision_type,
                decision_execution_mode=decision_mode,
                requested_execution_mode=mode,
                rule_requires_managed_execution=True,
            )

    key = _normalize_idempotency_key(idempotency_key)
    replay = {
        "decision": record,
        "task_id": task_id,
        "task_revision": task_revision,
        "task_idempotency_key": task_idempotency_key,
        "principal": principal,
        "delegation": decision_delegation or None,
        "capabilities": granted_capabilities,
        "scope": scope,
        "mode": mode,
        "consumption_mode": consumption_mode,
        "tool_contract_version": tool_contract_version,
        "tool_contract_id": tool_contract_id,
        "tool_contract_hash": tool_contract_hash,
        "confirmation_ref": confirmation_ref,
        "approval_ref": approval_ref,
        "budget": normalized_budget,
    }
    existing = _find_grant_by_idempotency_key(session, key)
    if existing is not None:
        if existing.company_id != principal.company_id:
            raise GovernanceError(
                "grant_scope_mismatch", context={"field": "company_id"}
            )
        return _replay_grant(existing, key=key, **replay)

    grant = ExecutionGrant(
        company_id=principal.company_id,
        grant_id=_new_id("grnt_"),
        idempotency_key=key,
        decision_id=record.decision_id,
        decision_revision=record.decision_revision,
        decision_hash=record.decision_hash,
        decision_purpose=record.decision_purpose,
        decision_type=record.decision_type,
        decision_evaluated_at=record.evaluated_at,
        decision_expires_at=record.expires_at,
        correlation_id=record.correlation_id,
        task_id=task_id,
        task_revision=task_revision,
        task_idempotency_key=task_idempotency_key,
        subject_type=principal.principal_type,
        subject_id=principal.principal_id,
        subject_employee_id=principal.employee_id,
        subject_service_identity_id=principal.service_identity_id,
        issued_by_service_identity_id=None,
        delegation_ref=decision_delegation or None,
        execution_mode=mode,
        capabilities=granted_capabilities,
        resource_scope=scope,
        policy_set_id=policy_row.policy_set_id,
        policy_version=policy_row.version,
        policy_content_hash=policy_row.content_hash,
        tool_contract_version=tool_contract_version,
        tool_contract_id=tool_contract_id,
        tool_contract_hash=tool_contract_hash,
        issued_at=issued_at,
        expires_at=expires_at,
        budget=normalized_budget,
        usage=_default_usage(),
        consumption_mode=consumption_mode,
        confirmation_ref=confirmation_ref,
        approval_ref=approval_ref,
        status="active",
        usable=True,
    )
    # The unique idempotency key is the concurrency guard.  Two issuers racing
    # on the same key produce one row; the loser re-reads the winner and either
    # returns it (identical request) or raises ``replay_detected``.
    try:
        with session.begin_nested():
            session.add(grant)
            session.flush()
    except IntegrityError as exc:
        existing = _find_grant_by_idempotency_key(session, key)
        if existing is None:
            raise GovernanceError(
                "replay_detected", context={"idempotency_key": key}
            ) from exc
        return _replay_grant(existing, key=key, **replay)
    _audit_grant(
        session,
        actor_id=audit_actor_id(principal),
        action="governance.grant.issued",
        grant=grant,
    )
    return grant


def _find_grant_by_idempotency_key(
    session: Session, key: str
) -> ExecutionGrant | None:
    with session.no_autoflush:
        row = session.scalar(
            select(ExecutionGrant)
            .where(ExecutionGrant.idempotency_key == key)
            .execution_options(populate_existing=True)
        )
        if row is not None:
            session.refresh(row)
        return row


def _replay_grant(
    existing: ExecutionGrant,
    *,
    key: str,
    decision: GovernanceDecisionRecord,
    task_id: str,
    task_revision: int,
    task_idempotency_key: str,
    principal: GovernancePrincipal,
    delegation: str | None,
    capabilities: Sequence[str],
    scope: Mapping[str, Any],
    mode: str,
    consumption_mode: str,
    tool_contract_version: str,
    tool_contract_id: str | None,
    tool_contract_hash: str | None,
    confirmation_ref: Mapping[str, Any] | None,
    approval_ref: Mapping[str, Any] | None,
    budget: Mapping[str, Any],
) -> ExecutionGrant:
    """Return the stored grant when the replay is identical, else fail closed."""
    same = (
        existing.decision_id == decision.decision_id
        and existing.decision_type == decision.decision_type
        and existing.task_id == task_id
        and existing.task_revision == task_revision
        and existing.task_idempotency_key == task_idempotency_key
        and existing.subject_id == principal.principal_id
        and existing.subject_type == principal.principal_type
        and existing.subject_employee_id == principal.employee_id
        and existing.subject_service_identity_id == principal.service_identity_id
        and existing.delegation_ref == delegation
        and existing.capabilities == list(capabilities)
        and existing.resource_scope == dict(scope)
        and existing.execution_mode == mode
        and existing.consumption_mode == consumption_mode
        and existing.tool_contract_version == tool_contract_version
        and existing.tool_contract_id == tool_contract_id
        and (
            existing.tool_contract_hash == tool_contract_hash
            or tool_contract_hash_matches(
                existing.tool_contract_hash, tool_contract_hash
            )
        )
        and existing.confirmation_ref == confirmation_ref
        and existing.approval_ref == approval_ref
        and existing.issued_by_service_identity_id is None
        and existing.budget == dict(budget)
    )
    if not same:
        raise GovernanceError("replay_detected", context={"idempotency_key": key})
    return existing


def get_grant(
    session: Session, grant_id: str, *, for_update: bool = False
) -> ExecutionGrant | None:
    """Read a grant, optionally taking a row lock for atomic consumption."""
    stmt = (
        select(ExecutionGrant)
        .where(ExecutionGrant.grant_id == grant_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update()
    with session.no_autoflush:
        row = session.scalar(stmt)
        if row is not None:
            # Re-read even when the identity map already holds the object; a
            # stale/locally-mutated grant must never hide a revocation or a
            # consumption committed by another session.
            session.refresh(row, with_for_update=for_update)
        return row


def grant_remaining_calls(grant: ExecutionGrant) -> int:
    """Return remaining calls computed from the persisted budget/usage."""
    max_calls = int(grant.budget.get("max_calls", 0))
    consumed = int(grant.usage.get("calls_consumed", 0))
    return max(0, max_calls - consumed)


def _usage_totals(grant: ExecutionGrant) -> tuple[int, float]:
    """Return validated ``(calls_consumed, cost_consumed)`` usage counters.

    ``usage`` is a JSONB column: a tampered or corrupted row must be refused as
    a denial, never allowed to raise ``ValueError``/``TypeError`` from ``int()``
    or ``float()`` halfway through consumption.
    """
    usage = grant.usage if isinstance(grant.usage, Mapping) else None
    if usage is None:
        raise GovernanceError("budget_exceeded", context={"field": "usage"})
    calls = usage.get("calls_consumed", 0)
    cost = usage.get("cost_consumed", 0.0)
    if isinstance(calls, bool) or not isinstance(calls, int) or calls < 0:
        raise GovernanceError(
            "budget_exceeded", context={"field": "usage.calls_consumed"}
        )
    if (
        isinstance(cost, bool)
        or not isinstance(cost, (int, float))
        or not math.isfinite(cost)
        or cost < 0
    ):
        raise GovernanceError(
            "budget_exceeded", context={"field": "usage.cost_consumed"}
        )
    return calls, float(cost)


def _deny_grant(
    session: Session,
    *,
    grant: ExecutionGrant | None,
    reason_code: str,
    actor_id: int | None,
    context: Mapping[str, Any] | None = None,
) -> None:
    details = dict(context or {})
    details["reason_code"] = reason_code
    if grant is not None:
        record_event(
            session,
            actor_id=actor_id,
            action="governance.pep.denied",
            resource_type="execution_grant",
            resource_id=grant.grant_id,
            request_id=grant.correlation_id,
            details={
                "grant_id": grant.grant_id,
                "decision_id": grant.decision_id,
                "task_id": grant.task_id,
                "task_revision": grant.task_revision,
                "status": grant.status,
                "policy_set_id": grant.policy_set_id,
                "policy_version": grant.policy_version,
                **details,
            },
        )
    exc = GovernanceError(reason_code, context=context)
    # Only a grant-aware denial wrote its own audit row here.
    exc.audited = grant is not None
    raise exc


def _validate_subject_and_binding(
    grant: ExecutionGrant,
    *,
    principal: GovernancePrincipal,
    task_id: str,
    task_revision: int,
    task_idempotency_key: str | None,
    capability: str,
    resource_scope: Mapping[str, Any],
    tool_contract_version: str,
    tool_contract_id: str | None = None,
    tool_contract_hash: str | None = None,
) -> dict[str, Any]:
    if grant.subject_id != principal.principal_id or grant.subject_type != principal.principal_type:
        raise GovernanceError("grant_scope_mismatch", context={"field": "subject"})
    if (
        grant.company_id is None
        or principal.company_id is None
        or grant.company_id != principal.company_id
    ):
        raise GovernanceError("grant_scope_mismatch", context={"field": "company_id"})
    if grant.subject_employee_id != principal.employee_id:
        raise GovernanceError(
            "grant_scope_mismatch", context={"field": "requester_identity"}
        )
    if grant.subject_service_identity_id != principal.service_identity_id:
        raise GovernanceError("grant_scope_mismatch", context={"field": "service_identity"})
    if grant.task_id != task_id or grant.task_revision != task_revision:
        raise GovernanceError("grant_scope_mismatch", context={"field": "task"})
    if (
        task_idempotency_key is not None
        and grant.task_idempotency_key != task_idempotency_key
    ):
        raise GovernanceError(
            "grant_scope_mismatch", context={"field": "task_idempotency_key"}
        )
    if capability not in grant.capabilities:
        raise GovernanceError("capability_not_granted")
    try:
        requested = validate_resource_scope(resource_scope, require_concrete=True)
    except GovernanceError as exc:
        raise GovernanceError(
            "grant_scope_mismatch", context={"field": "resource_scope"}
        ) from exc
    if not scope_is_subset(requested, grant.resource_scope):
        raise GovernanceError("grant_scope_mismatch", context={"field": "resource_scope"})
    if tool_contract_version != grant.tool_contract_version:
        raise GovernanceError(
            "tool_contract_mismatch", context={"field": "tool_contract_version"}
        )
    if tool_contract_id is not None and grant.tool_contract_id is not None:
        if tool_contract_id != grant.tool_contract_id:
            raise GovernanceError(
                "tool_contract_mismatch", context={"field": "tool_contract_id"}
            )
    if tool_contract_hash is not None and grant.tool_contract_hash is not None:
        if not tool_contract_hash_matches(
            tool_contract_hash, grant.tool_contract_hash
        ):
            raise GovernanceError(
                "tool_contract_mismatch", context={"field": "tool_contract_hash"}
            )
    return requested


def _consume_grant(
    session: Session,
    *,
    grant_id: str,
    principal: GovernancePrincipal,
    task_id: str,
    task_revision: int,
    task_idempotency_key: str | None,
    capability: str,
    call_id: str,
    resource_scope: Mapping[str, Any],
    tool_contract_version: str,
    tool_contract_id: str | None = None,
    tool_contract_hash: str | None = None,
    payload_hash: str | None = None,
    cost_units: float = 0.0,
    evidence_verifier: ApprovalEvidenceVerifier | None = None,
    now: datetime | None = None,
) -> ExecutionGrant:
    """Atomically consume one call from a grant, or fail closed.

    Private on purpose: this is the PEP's atomic primitive.  It still enforces
    every binding itself, so even a future internal caller cannot bypass the
    resource-scope, payload-hash, tool-version or gate checks by omitting a
    keyword argument.
    """
    timestamp = now or _utcnow()
    actor_id = audit_actor_id(principal)
    if not isinstance(call_id, str) or not _CALL_ID.fullmatch(call_id):
        raise GovernanceError("required_input_missing", context={"field": "call_id"})
    if not isinstance(capability, str) or not CAPABILITY_PATTERN.fullmatch(capability):
        raise GovernanceError("capability_not_granted", context={"field": "capability"})
    if not isinstance(tool_contract_version, str) or not _SEMVER.fullmatch(
        tool_contract_version
    ):
        raise GovernanceError(
            "tool_contract_mismatch", context={"field": "tool_contract_version"}
        )
    if resource_scope is None:
        # Missing context must never mean "skip the scope check".
        raise GovernanceError(
            "grant_scope_mismatch",
            context={"field": "resource_scope", "reason": "missing_context"},
        )
    if (
        isinstance(cost_units, bool)
        or not isinstance(cost_units, (int, float))
        or cost_units < 0
    ):
        raise GovernanceError("budget_exceeded", context={"field": "cost_units"})

    grant = get_grant(session, grant_id, for_update=True)
    if grant is None:
        _deny_grant(
            session,
            grant=None,
            reason_code="grant_missing",
            actor_id=actor_id,
            context={"grant_id": grant_id},
        )

    # Terminal states are immutable.  Revoked/consumed must keep their reason
    # and never be relabelled "expired" because time has passed.
    if grant.status == "revoked":
        _deny_grant(
            session,
            grant=grant,
            reason_code="grant_revoked",
            actor_id=actor_id,
            context={"call_id": call_id, "revocation_reason": grant.revocation_reason},
        )
    if grant.status == "consumed":
        reason = "replay_detected" if grant.consumption_mode == "single_use" else "grant_consumed"
        _deny_grant(
            session,
            grant=grant,
            reason_code=reason,
            actor_id=actor_id,
            context={"call_id": call_id},
        )
    if grant.status == "expired":
        _deny_grant(
            session,
            grant=grant,
            reason_code="grant_expired",
            actor_id=actor_id,
            context={"call_id": call_id},
        )
    if grant.expires_at <= timestamp:
        # Only an active grant may transition to expired.
        grant.status = "expired"
        grant.usable = False
        session.flush()
        _deny_grant(
            session,
            grant=grant,
            reason_code="grant_expired",
            actor_id=actor_id,
            context={"call_id": call_id},
        )
    if grant.status != "active" or not grant.usable:
        _deny_grant(
            session,
            grant=grant,
            reason_code="grant_revoked",
            actor_id=actor_id,
            context={"call_id": call_id, "status": grant.status},
        )
    try:
        _validate_subject_and_binding(
            grant,
            principal=principal,
            task_id=task_id,
            task_revision=task_revision,
            task_idempotency_key=task_idempotency_key,
            capability=capability,
            resource_scope=resource_scope,
            tool_contract_version=tool_contract_version,
            tool_contract_id=tool_contract_id,
            tool_contract_hash=tool_contract_hash,
        )
    except GovernanceError as exc:
        _deny_grant(
            session,
            grant=grant,
            reason_code=exc.reason_code,
            actor_id=actor_id,
            context={"call_id": call_id, **exc.context},
        )

    try:
        consumed_calls, consumed_cost = _usage_totals(grant)
    except GovernanceError as exc:
        _deny_grant(
            session,
            grant=grant,
            reason_code=exc.reason_code,
            actor_id=actor_id,
            context={"call_id": call_id, **exc.context},
        )

    if grant_remaining_calls(grant) < 1:
        _deny_grant(
            session,
            grant=grant,
            reason_code="budget_exceeded",
            actor_id=actor_id,
            context={"call_id": call_id},
        )

    # Cost budget: a grant with no numeric budget allows exactly zero cost.
    max_cost = grant.budget.get("max_cost_units")
    projected_cost = consumed_cost + float(cost_units)
    if max_cost is None:
        if projected_cost > 0:
            _deny_grant(
                session,
                grant=grant,
                reason_code="budget_exceeded",
                actor_id=actor_id,
                context={"call_id": call_id, "field": "max_cost_units"},
            )
    elif projected_cost > float(max_cost):
        _deny_grant(
            session,
            grant=grant,
            reason_code="budget_exceeded",
            actor_id=actor_id,
            context={"call_id": call_id, "field": "max_cost_units"},
        )

    # Revalidate gates against current evidence.  Without a trusted verifier
    # the default denies, so a caller-asserted reference is never sufficient.
    verifier = evidence_verifier or DENY_ALL_EVIDENCE
    if grant.confirmation_ref is not None or grant.approval_ref is not None:
        if not isinstance(payload_hash, str) or not _SHA256.fullmatch(payload_hash):
            _deny_grant(
                session,
                grant=grant,
                reason_code="payload_hash_mismatch",
                actor_id=actor_id,
                context={"call_id": call_id, "field": "payload_hash", "missing": True},
            )
    if grant.confirmation_ref is not None:
        try:
            confirmation = validate_confirmation_ref(
                grant.confirmation_ref, payload_hash=payload_hash, now=timestamp
            )
        except GovernanceError as exc:
            _deny_grant(
                session,
                grant=grant,
                reason_code=exc.reason_code,
                actor_id=actor_id,
                context={"call_id": call_id, "gate": "confirmation", **exc.context},
            )
        try:
            confirmed = verifier.verify_confirmation(
                confirmation,
                principal_id=principal.principal_id,
                payload_hash=payload_hash,
                now=timestamp,
            )
        except Exception:  # noqa: BLE001 - untrusted verifier: fail closed
            confirmed = False
        if not confirmed:
            _deny_grant(
                session,
                grant=grant,
                reason_code="confirmation_missing",
                actor_id=actor_id,
                context={"call_id": call_id, "gate": "confirmation"},
            )
    if grant.approval_ref is not None:
        try:
            approval = validate_approval_ref(
                grant.approval_ref,
                principal_id=grant.subject_id,
                owner_principal_ids=frozenset(
                    {
                        grant.subject_id,
                        *(
                            {principal_ref("prin", grant.subject_employee_id)}
                            if grant.subject_employee_id is not None
                            else set()
                        ),
                    }
                ),
                payload_hash=payload_hash,
                now=timestamp,
            )
            resolved = _verify_approval_evidence(
                verifier,
                approval,
                principal=principal,
                payload_hash=payload_hash,
                now=timestamp,
            )
        except GovernanceError as exc:
            _deny_grant(
                session,
                grant=grant,
                reason_code=exc.reason_code,
                actor_id=actor_id,
                context={"call_id": call_id, "gate": "approval", **exc.context},
            )
        except Exception:  # noqa: BLE001 - untrusted verifier: fail closed
            resolved = None
        if resolved is None:
            _deny_grant(
                session,
                grant=grant,
                reason_code="approval_missing",
                actor_id=actor_id,
                context={"call_id": call_id, "gate": "approval"},
            )
    if grant.confirmation_ref is not None and grant.approval_ref is not None:
        try:
            policy_row = get_active(
                session,
                grant.policy_set_id,
                grant.policy_version,
                company_id=grant.company_id,
            )
        except GovernanceError as exc:
            _deny_grant(
                session,
                grant=grant,
                reason_code=exc.reason_code,
                actor_id=actor_id,
                context={"call_id": call_id, **exc.context},
            )
        if (
            policy_row is None
            or policy_row.company_id != grant.company_id
            or content_hash(policy_row.document) != policy_row.content_hash
            or (
                grant.policy_content_hash is not None
                and grant.policy_content_hash != policy_row.content_hash
            )
        ):
            _deny_grant(
                session,
                grant=grant,
                reason_code="policy_version_invalid",
                actor_id=actor_id,
                context={"call_id": call_id, "reason": "policy_not_active"},
            )
        try:
            policy_doc = parse_policy_document(
                policy_row.document,
                allow_order_override=(
                    getattr(policy_row, "supersedes_id", None) is not None
                ),
            )
        except GovernanceError as exc:
            _deny_grant(
                session,
                grant=grant,
                reason_code=exc.reason_code,
                actor_id=actor_id,
                context={"call_id": call_id, **exc.context},
            )
        if policy_doc.dual_gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
            conf_satisfied_at = _parse_rfc3339(
                grant.confirmation_ref.get("satisfied_at")
            )
            appr_decided_at = _parse_rfc3339(
                grant.approval_ref.get("decided_at")
            )
            if (
                conf_satisfied_at is None
                or appr_decided_at is None
                or conf_satisfied_at < appr_decided_at
            ):
                _deny_grant(
                    session,
                    grant=grant,
                    reason_code="confirmation_missing",
                    actor_id=actor_id,
                    context={
                        "call_id": call_id,
                        "gate": "confirmation",
                        "reason": "confirmation_precedes_approval",
                    },
                )

    usage = dict(grant.usage)
    usage["calls_consumed"] = consumed_calls + 1
    usage["cost_consumed"] = projected_cost
    usage["last_call_at"] = timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")
    usage["concurrent_calls"] = 0
    grant.usage = usage

    if grant.consumption_mode == "single_use" or int(usage["calls_consumed"]) >= int(grant.budget.get("max_calls", 0)):
        grant.status = "consumed"
        grant.usable = False
        grant.consumed_at = timestamp
        grant.consumed_by_call_id = call_id

    if grant.confirmation_ref is not None:
        confirmation = dict(grant.confirmation_ref)
        confirmation["status"] = "consumed"
        confirmation["consumed_at"] = timestamp.isoformat(timespec="seconds").replace(
            "+00:00", "Z"
        )
        confirmation["consumed_by_call_id"] = call_id
        grant.confirmation_ref = confirmation

    session.flush()
    _audit_grant(
        session,
        actor_id=actor_id,
        action="governance.grant.consumed",
        grant=grant,
        extra={
            "call_id": call_id,
            "capability": capability,
            "remaining_calls": grant_remaining_calls(grant),
            "cost_units": float(cost_units),
        },
    )
    return grant


def _service_owner_employee_id(
    session: Session, service_identity_id: str | None
) -> int | None:
    """Return the accountable owner of a ``svc_*`` grant subject."""
    if not isinstance(service_identity_id, str) or not service_identity_id.startswith(
        "svc_"
    ):
        return None
    try:
        pk = int(service_identity_id[len("svc_") :])
    except ValueError:
        return None
    identity = session.get(ServiceIdentity, pk)
    return identity.owner_employee_id if identity is not None else None


def revoke_grant(
    session: Session,
    *,
    grant_id: str,
    reason_code: str,
    principal: GovernancePrincipal,
    now: datetime | None = None,
) -> ExecutionGrant:
    """Revoke a grant.  Revocation is terminal; re-issuance needs a new grant.

    The caller must supply a *resolved* principal.  The grant subject (or the
    service identity's owner) may revoke its own grant; any other principal
    needs the existing ``identity/manage/company`` RBAC permission.
    """
    if reason_code not in GRANT_REVOCATION_REASONS:
        raise GovernanceError(
            "required_input_missing", context={"field": "revocation_reason"}
        )
    if principal is None:
        raise GovernanceError("identity_unverified", context={"field": "principal"})
    principal.require_active()
    timestamp = now or _utcnow()
    grant = get_grant(session, grant_id, for_update=True)
    if grant is None:
        raise GovernanceError("grant_missing", context={"grant_id": grant_id})

    is_subject = principal.principal_id == grant.subject_id
    if grant.subject_type == "service":
        # A service grant belongs to the service identity's accountable owner;
        # the requester employee id (``subject_employee_id``) is only the
        # acting-for principal and must not confer ownership.
        owner_employee_id = _service_owner_employee_id(
            session, grant.subject_service_identity_id
        )
        is_owner = (
            principal.employee_id is not None
            and owner_employee_id is not None
            and principal.employee_id == owner_employee_id
        )
    else:
        is_owner = (
            principal.employee_id is not None
            and grant.subject_employee_id is not None
            and principal.employee_id == grant.subject_employee_id
        )
    if not (is_subject or is_owner):
        if ("identity", "manage", "company") not in principal.effective_permissions:
            raise GovernanceError(
                "capability_not_granted",
                context={
                    "field": "revocation_authority",
                    "principal_id": principal.principal_id,
                },
            )

    if grant.status == "revoked":
        return grant
    if grant.status == "consumed":
        raise GovernanceError("grant_consumed", context={"grant_id": grant_id})
    if grant.status == "expired":
        raise GovernanceError("grant_expired", context={"grant_id": grant_id})

    grant.status = "revoked"
    grant.usable = False
    grant.revoked_at = timestamp
    grant.revoked_by_principal_id = principal.principal_id
    grant.revocation_reason = reason_code
    session.flush()
    _audit_grant(
        session,
        actor_id=audit_actor_id(principal),
        action="governance.grant.revoked",
        grant=grant,
        extra={"reason_code": reason_code, "revoked_by": principal.principal_id},
    )
    return grant


def grant_document(grant: ExecutionGrant) -> dict[str, Any]:
    """Serialize the Grant fields derivable from Issue #78 state.

    This is **not** a claim of full ``execution-grant.schema.json``
    conformance: ``attempt`` (retry/task aggregate, Issue #79) and a real
    ``issued_by`` service identity (no trusted registry in #78) are
    deliberately omitted rather than fabricated.

    ``binding`` and ``decision.freshness`` are computed by comparing the grant
    against the **persisted** decision; nothing is hardcoded to ``true``.  The
    frozen contract only permits ``freshness = fresh_evaluation`` and all
    binding assertions to be true, so a grant that does not actually satisfy
    them raises a governance error instead of producing a lying document.
    """
    session = object_session(grant)
    if session is None:
        raise GovernanceError("grant_missing", context={"reason": "detached_grant"})
    decision = _load_decision(session, grant.decision_id)

    constraints = decision.constraints
    document_body = decision.document
    decision_mode = (document_body.get("constraints") or {}).get("execution_mode")

    budget = dict(grant.budget)
    max_calls = budget.get("max_calls")
    max_cost = budget.get("max_cost_units")
    max_runtime = budget.get("max_runtime_seconds")
    decision_ttl = constraints.get("ttl_seconds")
    decision_max_calls = constraints.get("max_calls")
    decision_max_cost = constraints.get("max_cost_units")
    decision_max_runtime = constraints.get("max_runtime_seconds")
    grant_ttl = max(1, int((grant.expires_at - grant.issued_at).total_seconds()))

    allowed = set(constraints.get("allowed_capabilities") or [])
    denied = set(constraints.get("denied_capabilities") or [])
    capabilities_ok = (
        bool(grant.capabilities)
        and set(grant.capabilities).issubset(allowed)
        and not (set(grant.capabilities) & denied)
    )
    scope_ok = scope_is_subset(
        grant.resource_scope, constraints.get("resource_scope") or {}
    )
    ttl_ok = (
        isinstance(decision_ttl, int)
        and not isinstance(decision_ttl, bool)
        and grant_ttl <= decision_ttl
    )
    calls_ok = (
        isinstance(decision_max_calls, int)
        and not isinstance(decision_max_calls, bool)
        and isinstance(max_calls, int)
        and not isinstance(max_calls, bool)
        and 1 <= max_calls <= decision_max_calls
    )
    if decision_max_cost is None:
        cost_ok = max_cost is None or max_cost == 0
    else:
        cost_ok = max_cost is None or (
            isinstance(max_cost, (int, float))
            and not isinstance(max_cost, bool)
            and max_cost <= decision_max_cost
        )
    if decision_max_runtime is None:
        runtime_ok = max_runtime is None
    else:
        runtime_ok = (
            isinstance(max_runtime, int)
            and not isinstance(max_runtime, bool)
            and max_runtime <= decision_max_runtime
        )
    runtime_ttl_ok = max_runtime is None or (
        isinstance(max_runtime, int)
        and not isinstance(max_runtime, bool)
        and max_runtime <= grant_ttl
    )
    expires_ok = grant.expires_at <= decision.expires_at
    mode_ok = (
        grant.execution_mode == constraints.get("execution_mode")
        and grant.execution_mode == decision_mode
    )
    decision_hash_ok = (
        grant.decision_hash == decision.decision_hash
        and grant.decision_revision == decision.decision_revision
    )
    gates_ok = (
        bool(constraints.get("required_confirmation"))
        == (grant.confirmation_ref is not None)
        and bool(constraints.get("required_approval"))
        == (grant.approval_ref is not None)
    )
    confirmation_payload_ok = True
    if grant.confirmation_ref is not None:
        confirmation_payload_ok = grant.confirmation_ref.get(
            "payload_hash"
        ) == (constraints.get("confirmation_ref") or {}).get("payload_hash")

    binding_checks = (
        ("task_revision_bound", grant.task_revision == decision.task_revision, "grant_scope_mismatch"),
        ("capabilities_subset_of_decision", capabilities_ok, "capability_not_granted"),
        ("scope_subset_of_decision", scope_ok, "grant_scope_mismatch"),
        ("ttl_within_decision", ttl_ok, "grant_outlives_decision"),
        ("budget_within_decision", calls_ok and cost_ok and runtime_ok, "budget_exceeded"),
        ("expires_within_decision", expires_ok, "grant_outlives_decision"),
        ("execution_mode_matches_decision", mode_ok, "execution_mode_mismatch"),
        ("decision_hash_bound", decision_hash_ok, "grant_scope_mismatch"),
        ("gates_match_decision", gates_ok, "grant_scope_mismatch"),
        ("confirmation_payload_hash_bound", confirmation_payload_ok, "payload_hash_mismatch"),
        ("runtime_within_grant_ttl", runtime_ttl_ok, "budget_exceeded"),
    )
    binding: dict[str, bool] = {}
    for name, ok, reason in binding_checks:
        if not ok:
            raise GovernanceError(
                reason, context={"field": "binding", "assertion": name}
            )
        binding[name] = True

    # ``freshness`` is only truthful when the grant still points at the same
    # decision document and that decision was unexpired at issuance.  A grant
    # re-used from an older/superseded decision fails closed here.
    fresh = (
        decision_hash_ok
        and decision.decision_purpose == grant.decision_purpose
        and decision.expires_at > grant.issued_at
    )
    if not fresh:
        raise GovernanceError(
            "decision_revision_stale", context={"field": "decision.freshness"}
        )

    document: dict[str, Any] = {
        "schema_version": "1.0.0",
        "grant_id": grant.grant_id,
        "correlation_id": grant.correlation_id,
        "task_ref": {
            "task_id": grant.task_id,
            "idempotency_key": grant.task_idempotency_key,
            "task_revision": grant.task_revision,
        },
        "subject": {
            "principal_id": grant.subject_id,
            "principal_type": grant.subject_type,
            "service_identity_id": grant.subject_service_identity_id,
            "delegation_ref": grant.delegation_ref,
            "account_status": "active" if grant.status != "revoked" else "disabled",
        },
        "execution_mode": grant.execution_mode,
        "capabilities": {
            "allowed": list(grant.capabilities),
            "denied": [],
        },
        "resource_scope": dict(grant.resource_scope),
        "policy_version": {
            "policy_set_id": grant.policy_set_id,
            "version": grant.policy_version,
            "content_hash": grant.policy_content_hash,
        },
        "gates": {
            "confirmation_required": grant.confirmation_ref is not None,
            "approval_required": grant.approval_ref is not None,
        },
        "issued_at": grant.issued_at.astimezone(UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "expires_at": grant.expires_at.astimezone(UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "ttl_seconds": grant_ttl,
        "budget": budget,
        "usage": dict(grant.usage),
        "confirmation_ref": dict(grant.confirmation_ref)
        if grant.confirmation_ref is not None
        else None,
        "approval_ref": dict(grant.approval_ref)
        if grant.approval_ref is not None
        else None,
        "status": grant.status,
        "usable": bool(grant.usable),
        "revocation": {
            "revoked": grant.status == "revoked",
            "revoked_at": (
                grant.revoked_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
                if grant.revoked_at is not None
                else None
            ),
            "reason_code": grant.revocation_reason,
            "revoked_by_principal_id": grant.revoked_by_principal_id,
        },
        "consumption": {
            "mode": grant.consumption_mode,
            "consumed_at": (
                grant.consumed_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
                if grant.consumed_at is not None
                else None
            ),
            "consumed_by_call_id": grant.consumed_by_call_id,
            "remaining_calls": grant_remaining_calls(grant),
        },
        "revalidation": {
            "required": True,
            "at": "each_call",
            "policy_version_bound": True,
            "tool_version_bound": True,
            "subject_bound": True,
            "resource_scope_bound": True,
            "decision_bound": True,
            "task_revision_bound": True,
            "confirmation_bound": True,
            "approval_bound": True,
            "budget_bound": True,
            "execution_mode_bound": True,
        },
        "binding": binding,
        "decision": {
            "decision_id": grant.decision_id,
            "decision_revision": grant.decision_revision,
            "decision_hash": grant.decision_hash,
            "decision_type": grant.decision_type,
            "decision_purpose": grant.decision_purpose,
            "freshness": "fresh_evaluation",
            "canonicalization": "rfc8785_jcs",
            "evaluated_at": (
                grant.decision_evaluated_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
                if grant.decision_evaluated_at is not None
                else grant.issued_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            ),
            "expires_at": (
                grant.decision_expires_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
                if grant.decision_expires_at is not None
                else grant.expires_at.astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            ),
            "execution_mode": grant.execution_mode,
            "policy_version": {
                "policy_set_id": grant.policy_set_id,
                "version": grant.policy_version,
                "content_hash": grant.policy_content_hash,
            },
            "correlation_id": grant.correlation_id,
        },
    }
    if grant.tool_contract_id is not None and grant.tool_contract_hash is not None:
        document["tool_contract"] = {
            "catalog_id": grant.tool_contract_id,
            "version": grant.tool_contract_version,
            "content_hash": normalized_tool_contract_hash(
                grant.tool_contract_hash
            ),
        }
    return document
