"""Task governance/transition context builders, approval/confirmation views, and evidence verifier."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError, PolicyError
from app.governance.grants import revoke_grant
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.pdp import _parse_rfc3339
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    content_hash,
    get_active,
    parse_policy_document,
    payload_hash,
)
from app.governance.principal import GovernancePrincipal, resolve_principal
from app.identity.authorization import employee_has_business_approval_authority
from app.tasks import verification
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    evaluate_current_attempt_no_side_effects,
)
from app.tasks.state_machine import TransitionContext
from app.tasks._service.core import (
    _actor_authorized,
    _assert_task_budget,
    _audit,
    _close_attempt,
    _current_attempt,
    _record_completeness,
    _rfc3339,
    _to_utc,
)

def _decision_record(session: Session, task: Task) -> GovernanceDecisionRecord | None:
    if not task.decision_id:
        return None
    return session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )

def _grant_record(session: Session, task: Task) -> ExecutionGrant | None:
    if not task.grant_id:
        return None
    return session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )

def _confirmation_row(
    session: Session, confirmation_id: str | None
) -> TaskConfirmation | None:
    if not confirmation_id:
        return None
    return session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.confirmation_id == confirmation_id
        )
    )

def _has_open_attempt(session: Session, task: Task) -> bool:
    return (
        session.scalar(
            select(TaskAttempt.id).where(
                TaskAttempt.task_id == task.task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        is not None
    )


def _has_consumed_confirmation(session: Session, task: Task) -> bool:
    """Return True if any single-use confirmation bound to ``task`` was consumed."""
    conf_id = (task.confirmation_ref or {}).get("confirmation_id")
    if conf_id:
        row = _confirmation_row(session, conf_id)
        if row is not None and (
            row.status == "consumed"
            or row.consumed_at is not None
            or row.consumed_by_call_id is not None
        ):
            return True
    consumed_id = session.scalar(
        select(TaskConfirmation.id)
        .where(
            TaskConfirmation.task_id == task.task_id,
            (
                (TaskConfirmation.status == "consumed")
                | TaskConfirmation.consumed_at.is_not(None)
                | TaskConfirmation.consumed_by_call_id.is_not(None)
            ),
        )
        .limit(1)
    )
    return consumed_id is not None


def _task_dual_gate_order(session: Session, task: Task) -> str:
    """Resolve the active policy's dual-gate order for ``task`` (fail closed).

    Missing policy version, retired/revoked policy, or content-hash mismatch
    all fail closed with ``policy_version_invalid``.
    """
    if (
        task.company_id is None
        or not task.policy_set_id
        or not task.policy_version
    ):
        raise TaskError(
            "policy_version_invalid",
            "task policy version is missing or unresolved",
            context={"task_id": task.task_id},
        )
    try:
        policy_row = get_active(
            session,
            task.policy_set_id,
            task.policy_version,
            company_id=task.company_id,
        )
    except PolicyError as exc:
        raise TaskError(
            exc.reason_code,
            "task policy version lookup failed",
            context=exc.context,
        ) from exc
    if policy_row is None:
        raise TaskError(
            "policy_version_invalid",
            "task policy version is retired, revoked, or unavailable",
            context={
                "task_id": task.task_id,
                "policy_set_id": task.policy_set_id,
                "policy_version": task.policy_version,
            },
        )
    if content_hash(policy_row.document) != policy_row.content_hash or (
        task.policy_content_hash is not None
        and task.policy_content_hash != policy_row.content_hash
    ):
        raise TaskError(
            "policy_version_invalid",
            "task policy content hash mismatch",
            context={"task_id": task.task_id},
        )
    try:
        policy_doc = parse_policy_document(
            policy_row.document,
            allow_order_override=(
                getattr(policy_row, "supersedes_id", None) is not None
            ),
        )
    except PolicyError as exc:
        raise TaskError(
            exc.reason_code,
            "task policy document is invalid",
            context=exc.context,
        ) from exc
    return policy_doc.dual_gate_order


def _has_committed_call_intent_for_pending_dispatch(
    session: Session, task: Task
) -> bool:
    """Return True if a pending dispatch already has committed/in-flight call intent.

    Compatible with T65 retry-requeued tasks (``task.attempt >= 1``): prior
    closed attempts do not count as a committed call intent for the next
    queued dispatch, whereas an open attempt, a newly opened attempt
    (``attempt_number > task.attempt``), a recorded next-attempt call id, an
    in-flight call marker, or a consumed/in-flight current grant all return
    ``True``.
    """
    if _has_open_attempt(session, task):
        return True
    next_attempt_id = session.scalar(
        select(TaskAttempt.id)
        .where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number > task.attempt,
        )
        .limit(1)
    )
    if next_attempt_id is not None:
        return True
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if (
        result_doc.get("committed_call_id")
        or result_doc.get("in_flight_call_id")
        or result_doc.get("dispatch_in_flight")
    ):
        return True
    attempt_calls = result_doc.get("attempt_call_ids")
    if isinstance(attempt_calls, Mapping) and attempt_calls.get(
        str(task.attempt + 1)
    ):
        return True
    grant = _grant_record(session, task)
    if grant is not None:
        usage = grant.usage if isinstance(grant.usage, Mapping) else {}
        if (
            grant.status == "consumed"
            or grant.consumed_by_call_id is not None
            or int(usage.get("calls_consumed") or 0) > 0
            or int(usage.get("concurrent_calls") or 0) > 0
        ):
            return True
    return False


def _linked_business_operation(session: Session, task: Task) -> Any | None:
    """Return the BusinessOperation linked to ``task`` (if any)."""
    from app.plans.models import BusinessOperation, BusinessOperationTask

    op_id = session.scalar(
        select(BusinessOperationTask.operation_id)
        .where(BusinessOperationTask.task_id == task.task_id)
        .order_by(BusinessOperationTask.id.desc())
        .limit(1)
    )
    if op_id is None:
        return None
    return session.scalar(
        select(BusinessOperation).where(BusinessOperation.id == op_id)
    )


def _goal_operation_binding(
    task: Task, linked_op: Any | None = None
) -> tuple[str | None, str | None]:
    """Return ``(operation_key, operation_fingerprint)`` from linked op or goal."""
    if linked_op is not None:
        return linked_op.operation_key, linked_op.operation_fingerprint
    goal_doc = task.goal if isinstance(task.goal, Mapping) else {}
    nested = goal_doc.get("operation_binding") or goal_doc.get("operation")
    nested_map = nested if isinstance(nested, Mapping) else {}
    raw_key = nested_map.get("operation_key") or goal_doc.get("operation_key")
    raw_fp = (
        nested_map.get("operation_fingerprint")
        or goal_doc.get("operation_fingerprint")
    )
    return (
        str(raw_key) if isinstance(raw_key, str) and raw_key else None,
        str(raw_fp) if isinstance(raw_fp, str) and raw_fp else None,
    )

def _confirmation_document(row: TaskConfirmation) -> dict[str, Any]:
    document: dict[str, Any] = {
        "confirmation_id": row.confirmation_id,
        "payload_hash": row.payload_hash,
        "canonicalization": "rfc8785_jcs",
        "purpose": row.purpose,
        "confirmed_by_principal_id": row.confirmed_by_principal_id,
        "status": row.status,
        "satisfied_at": (
            _rfc3339(_to_utc(row.satisfied_at))  # type: ignore[arg-type]
            if row.satisfied_at is not None
            else None
        ),
        "expires_at": _rfc3339(_to_utc(row.expires_at)),  # type: ignore[arg-type]
        "consumed_at": (
            _rfc3339(_to_utc(row.consumed_at))  # type: ignore[arg-type]
            if row.consumed_at is not None
            else None
        ),
        "consumed_by_call_id": row.consumed_by_call_id,
        "single_use": True,
    }
    if row.channel_binding is not None:
        document["channel_binding"] = dict(row.channel_binding)
    return document

def _approval_document(task: Task) -> dict[str, Any] | None:
    if not task.approval_ref:
        return None
    return dict(task.approval_ref)

def _live_confirmation_ref(
    session: Session, task: Task, *, now: datetime
) -> dict[str, Any] | None:
    """Return the contract ref only while the confirmation is still usable."""
    confirmation_id = (task.confirmation_ref or {}).get("confirmation_id")
    row = _confirmation_row(session, confirmation_id)
    if row is None or row.task_id != task.task_id:
        return None
    if row.status != "satisfied" or row.consumed_at is not None:
        return None
    if _to_utc(row.expires_at) <= now:  # type: ignore[operator]
        return None
    if row.payload_hash != task.payload_hash:
        return None
    return _confirmation_document(row)

def _live_approval_ref(task: Task, *, now: datetime) -> dict[str, Any] | None:
    approval = _approval_document(task)
    if not approval or approval.get("decision") != "approved":
        return None
    if approval.get("revoked_at"):
        return None
    expires = approval.get("expires_at")
    if not isinstance(expires, str):
        return None
    parsed = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    if _to_utc(parsed) <= now:  # type: ignore[operator]
        return None
    if approval.get("payload_hash") != task.payload_hash:
        return None
    return approval

def _base_context(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    now: datetime,
    expected_revision: int | None = None,
    safely_retryable: bool | None = None,
) -> TransitionContext:
    """Build the guard facts for one transition preview/apply.

    ``safely_retryable`` is an explicit caller override (C1): a human may
    authorise a retry of an action the task marked ``retry_safe=False``.  When
    supplied it *replaces* the persisted flag for this transition instead of
    being overwritten by it.
    """
    record = _decision_record(session, task)
    grant = _grant_record(session, task)
    constraints = dict(record.constraints) if record is not None else {}
    confirmation_row = _confirmation_row(
        session, (task.confirmation_ref or {}).get("confirmation_id")
    )
    completeness, _ = _record_completeness(task)

    confirmation_required = bool(constraints.get("required_confirmation")) or (
        task.decision_type == "needs_confirmation"
    )
    approval_required = bool(constraints.get("required_approval")) or (
        task.decision_type == "needs_approval"
    )

    confirmation_valid = False
    confirmation_satisfied = False
    confirmation_unexpired = False
    confirmation_unconsumed = not _has_consumed_confirmation(session, task)
    confirmation_payload_matches = False
    confirmation_channel_matches = True
    if confirmation_row is not None:
        confirmation_satisfied = confirmation_row.status == "satisfied"
        confirmation_unexpired = (
            _to_utc(confirmation_row.expires_at) > now  # type: ignore[operator]
        )
        confirmation_unconsumed = (
            confirmation_row.consumed_at is None
            and confirmation_row.consumed_by_call_id is None
        )
        confirmation_payload_matches = (
            confirmation_row.payload_hash == task.payload_hash
        )
        if confirmation_row.channel_binding is not None and actor is not None:
            expected_channel = (confirmation_row.channel_binding or {}).get("channel")
            actual_channel = (task.sla or {}).get("confirmation_channel")
            if expected_channel is not None:
                # A bound confirmation without a matching task channel is a
                # mismatch, not a free pass.
                confirmation_channel_matches = (
                    actual_channel is not None and expected_channel == actual_channel
                )
        confirmation_valid = (
            confirmation_satisfied
            and confirmation_unexpired
            and confirmation_unconsumed
            and confirmation_payload_matches
            and confirmation_channel_matches
            and confirmation_row.task_id == task.task_id
        )

    approval = task.approval_ref or {}
    approval_approved = approval.get("decision") == "approved"
    approval_separation = approval.get("separation_check") == "passed"
    approval_revoked = bool(approval.get("revoked_at"))
    approval_unexpired = False
    approval_payload_matches = (
        approval.get("payload_hash") == task.payload_hash
        if approval
        else False
    )
    if approval.get("expires_at"):
        parsed = datetime.fromisoformat(
            str(approval["expires_at"]).replace("Z", "+00:00")
        )
        approval_unexpired = _to_utc(parsed) > now  # type: ignore[operator]
    approval_valid = (
        approval_approved
        and approval_separation
        and approval_unexpired
        and approval_payload_matches
        and not approval_revoked
    )
    if (
        confirmation_valid
        and confirmation_required
        and approval_required
        and confirmation_row is not None
        and task.company_id is not None
        and task.policy_set_id
        and task.policy_version
    ):
        policy_row = get_active(
            session,
            task.policy_set_id,
            task.policy_version,
            company_id=task.company_id,
        )
        if policy_row is not None:
            try:
                policy_doc = parse_policy_document(
                    policy_row.document,
                    allow_order_override=(
                        getattr(policy_row, "supersedes_id", None) is not None
                    ),
                )
            except PolicyError:
                policy_doc = None
            if (
                policy_doc is not None
                and policy_doc.dual_gate_order
                == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
            ):
                appr_decided = _parse_rfc3339(approval.get("decided_at"))
                conf_sat = _to_utc(confirmation_row.satisfied_at)
                if (
                    appr_decided is None
                    or conf_sat is None
                    or conf_sat < appr_decided
                ):
                    confirmation_valid = False

    decision_task_bound = False
    decision_fresh = False
    decision_supersedes = None
    policy_resolved = False
    if record is not None:
        decision_task_bound = record.task_id == task.task_id
        decision_fresh = _to_utc(record.expires_at) > now  # type: ignore[operator]
        decision_supersedes = record.supersedes_decision_id
        policy_resolved = bool(record.policy_version)

    grant_task_matches = bool(grant and grant.task_id == task.task_id)
    grant_decision_matches = bool(
        grant
        and record is not None
        and grant.decision_id == record.decision_id
        and grant.decision_hash == record.decision_hash
    )
    grant_revision_matches = bool(
        grant
        and record is not None
        and int(grant.task_revision) == int(record.task_revision or 0)
    )
    # Issue #78 deliberately does not persist a grant attempt number (see
    # ``grant_document``), so the task layer cannot compare S-07's attempt
    # number.  The grant is bound to the task/revision/decision; the attempt is
    # recorded on task_attempts and enforced there.
    grant_attempt_matches = bool(grant)
    grant_unexpired = bool(grant and _to_utc(grant.expires_at) > now)
    grant_scope_ok = bool(grant)
    grant_consumed_by_this_attempt = bool(
        grant
        and grant.status == "consumed"
        and task.attempt >= 1
        and grant.task_id == task.task_id
    )

    open_attempt = _has_open_attempt(session, task)
    retry_safe = bool(task.retry_safe) if safely_retryable is None else bool(
        safely_retryable
    )
    current_attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == task.task_id)
        .order_by(TaskAttempt.attempt_number.desc())
        .limit(1)
    )
    result_doc = dict(task.result or {})
    linked_op = _linked_business_operation(session, task)
    expected_op_key, expected_op_fp = _goal_operation_binding(task, linked_op)
    expected_call_id = (
        confirmation_row.consumed_by_call_id
        if confirmation_row is not None and confirmation_row.consumed_by_call_id
        else None
    )
    # P2-3: ``no_side_effects`` for attempt >= 1 is derived exclusively from
    # the current attempt's persisted tri-state conclusion (``NONE``) with a
    # trusted source and valid evidence refs.  ``side_effects_reconciled=True``
    # with conclusion ``PRESENT`` or ``UNKNOWN`` MUST NEVER derive
    # ``no_side_effects=True``.
    if task.attempt == 0 and not open_attempt:
        no_side_effects = True
        effective_conclusion = SIDE_EFFECT_NONE
        derived_reconciled = bool(result_doc.get("side_effects_reconciled", False))
    else:
        recorded_call_ids = (result_doc.get("attempt_call_ids") or {}).get(
            str(task.attempt)
        )
        no_side_effects, effective_conclusion, _ = (
            evaluate_current_attempt_no_side_effects(
                task_attempt_number=task.attempt,
                attempt_row=current_attempt,
                result_doc=result_doc,
                expected_operation_key=expected_op_key,
                expected_operation_fingerprint=expected_op_fp,
                expected_call_id=expected_call_id,
                recorded_call_ids=recorded_call_ids,
            )
        )
        derived_reconciled = effective_conclusion in {
            SIDE_EFFECT_NONE,
            SIDE_EFFECT_PRESENT,
        }
    active_unreconciled = open_attempt and not no_side_effects

    # C6: both facts come from the persisted attempt row and its execution
    # result, never from a caller-supplied default.
    same_attempt_running_evidence = bool(
        current_attempt is not None
        and current_attempt.attempt_number == task.attempt
        and current_attempt.state == "running"
        and current_attempt.ended_at is None
    )
    attempt_finished_pending_verification = bool(
        current_attempt is not None
        and current_attempt.attempt_number == task.attempt
        and current_attempt.ended_at is not None
        and current_attempt.state == "verifying"
        and (
            result_doc.get("outcome") in {"completed", "succeeded"}
            or result_doc.get("attempt_finished_pending_verification")
        )
    )

    return TransitionContext(
        actor_verified=actor is not None,
        actor_active=bool(actor and actor.is_active),
        actor_authorized=bool(actor and _actor_authorized(session, actor, task)),
        actor_is_requester=bool(actor and actor.principal_id == task.requester_principal_id),
        actor_is_owner=bool(actor and actor.principal_id == task.owner_principal_id),
        actor_is_executor=bool(actor and actor.principal_id == task.executor_principal_id),
        actor_is_approver=bool(actor and actor.principal_id == task.approver_principal_id),
        state_revision=task.state_revision,
        expected_revision=expected_revision,
        goal_present=bool(task.summary),
        completion_criteria_present=bool(
            (task.goal or {}).get("completion_criteria")
        ),
        required_inputs_satisfied=bool((task.result or {}).get("inputs_satisfied", True)),
        missing_items=tuple((task.result or {}).get("missing_inputs", ())),
        owner_resolved=bool(task.owner_principal_id),
        owner_active=task.owner_account_status == "active",
        owner_escalation_present=task.owner_escalation is not None,
        approver_resolved=bool(task.approver_principal_id),
        approver_independent=bool(
            task.approver_principal_id
            and task.approver_principal_id
            not in {
                task.requester_principal_id,
                task.owner_principal_id,
                task.executor_principal_id,
            }
        ),
        assignee_present=bool(task.assignee_principal_id),
        executor_present=bool(task.executor_principal_id),
        record_completeness=completeness,
        execution_mode=task.execution_mode,
        scope_type=(task.resource_scope or {}).get("scope_type", "undetermined"),
        mode_capabilities_ok=task.execution_mode in {
            "advisory",
            "governed_resource_access",
        }
        or bool((task.result or {}).get("runtime_capabilities_verified")),
        decision_present=record is not None,
        decision_type=task.decision_type,
        decision_purpose=task.decision_purpose,
        decision_revision=int(task.decision_revision or 1),
        decision_supersedes=decision_supersedes,
        decision_task_bound=decision_task_bound,
        decision_fresh=decision_fresh,
        decision_invalidated=(
            task.decision_type == "deny"
            or (grant is not None and grant.status in {"revoked", "expired"})
        ),
        policy_resolved=policy_resolved,
        fail_closed=bool(
            record is not None and (record.document or {}).get("fail_closed", False)
        ),
        clarification_required=task.decision_type == "needs_clarification",
        confirmation_required=confirmation_required,
        approval_required=approval_required,
        grant_id=task.grant_id,
        grant_status=(
            grant.status if grant is not None else task.grant_status
        ),
        grant_task_matches=grant_task_matches,
        grant_revision_matches=grant_revision_matches,
        grant_decision_matches=grant_decision_matches,
        grant_attempt_matches=grant_attempt_matches,
        grant_unexpired=grant_unexpired,
        grant_scope_ok=grant_scope_ok,
        grant_consumed_by_this_attempt=grant_consumed_by_this_attempt,
        confirmation_valid=confirmation_valid,
        confirmation_satisfied=confirmation_satisfied,
        confirmation_payload_matches=confirmation_payload_matches,
        confirmation_unexpired=confirmation_unexpired,
        confirmation_unconsumed=confirmation_unconsumed,
        confirmation_channel_matches=confirmation_channel_matches,
        approval_valid=approval_valid,
        approval_approved=approval_approved,
        approval_separation_passed=approval_separation,
        approval_unexpired=approval_unexpired,
        approval_payload_matches=approval_payload_matches,
        gates_satisfied=(
            (not confirmation_required or confirmation_valid)
            and (not approval_required or approval_valid)
        ),
        attempt=task.attempt,
        max_attempts=task.max_attempts,
        retry_budget_remaining=task.retry_budget_remaining,
        attempt_started=task.attempt >= 1,
        attempt_open=open_attempt,
        active_attempt_unreconciled=active_unreconciled,
        stop_confirmed=task.stop_confirmed,
        stop_evidence=bool((task.result or {}).get("stop_evidence_refs")),
        no_side_effects=no_side_effects,
        side_effects_reconciled=derived_reconciled,
        safely_retryable=retry_safe,
        retry_exhausted=(
            task.attempt >= task.max_attempts
            or task.retry_budget_remaining <= 0
            or not retry_safe
            or task.attempt == 0
        ),
        retry_allowed=task.retry_budget_remaining > 0,
        execution_handle_bound=bool(task.runtime_task_id or task.execution_ref),
        runtime_supported=task.execution_mode
        in {"advisory", "governed_resource_access"},
        result_present=bool((task.result or {}).get("result_ref")),
        evidence_present=bool((task.result or {}).get("evidence_refs")),
        verification_result=str(
            ((task.result or {}).get("verification") or {}).get(
                "result", "pending"
            )
        ),
        verification_passed=(
            ((task.result or {}).get("verification") or {}).get("result")
            == "passed"
        ),
        verification_partial_allowed=bool(
            (task.result or {}).get("partial_allowed", False)
        ),
        verification_inconclusive=(
            ((task.result or {}).get("verification") or {}).get("result")
            == "inconclusive"
        ),
        evidence_unavailable=bool(
            (task.result or {}).get("evidence_unavailable", False)
        ),
        owner_accepted_partial=bool(
            (task.result or {}).get("owner_accepted_partial", False)
        ),
        all_criteria_passed=bool(
            (task.result or {}).get("all_criteria_passed", False)
        ),
        needs_human_origin=task.needs_human_origin,
        same_attempt_running_evidence=same_attempt_running_evidence,
        attempt_finished_pending_verification=attempt_finished_pending_verification,
        no_side_effect_evidence=bool(
            (task.result or {}).get("no_side_effect_evidence", False)
        ),
        no_committed_call_intent=not _has_committed_call_intent_for_pending_dispatch(
            session, task
        ),
        no_in_flight_call=(
            not open_attempt
            and not bool(
                result_doc.get("in_flight_call_id")
                or result_doc.get("dispatch_in_flight")
            )
            and not (
                grant is not None
                and int((grant.usage or {}).get("concurrent_calls") or 0) > 0
            )
        ),
        not_cancelled=task.state not in {"cancel_requested", "cancelled"},
        grant_revoked=(
            (grant is None and task.grant_status in {None, "revoked"})
            or (
                grant is not None
                and grant.status == "revoked"
                and task.grant_status == "revoked"
            )
        ),
    )

def _validate_evidence_refs(refs: Sequence[str]) -> tuple[str, ...]:
    """Validate stop/reconcile evidence references before persisting them."""
    values = tuple(refs)
    if not values:
        raise TaskError(
            "evidence_missing",
            "at least one evidence reference is required",
            context={"field": "evidence_refs"},
        )
    verification.validate_result_refs(None, values, require_result=False)
    return values

def _close_attempt_with_stop(
    session: Session,
    task: Task,
    *,
    state: str,
    now: datetime,
    evidence_refs: Sequence[str],
    result_ref: str | None = None,
    error_code: str | None = None,
    reason: str | None = None,
) -> None:
    """Close the current open attempt with stop evidence before a re-dispatch."""
    attempt = _current_attempt(session, task)
    if attempt is None or attempt.ended_at is not None:
        return
    _close_attempt(
        attempt,
        state=state,
        now=now,
        stop_confirmed=True,
        result_ref=result_ref,
        evidence_refs=evidence_refs,
        error_code=error_code,
        reason=reason,
    )

def _owner_escalation_document(
    task: Task, *, status: str, now: datetime, reason_code: str
) -> dict[str, Any]:
    return {
        "reason_code": reason_code,
        "owner_principal_id": task.owner_principal_id,
        "owner_employee_id": task.owner_employee_id,
        "owner_account_status": status,
        "escalated_at": _rfc3339(now),
        "requires_human": True,
    }

def _assert_completion_authority(
    session: Session, task: Task, *, now: datetime
) -> None:
    """Re-check the live grant and gates before declaring success.

    T36/T42/T43 must never succeed on an expired, revoked or consumed-by-
    another-attempt grant, a revoked/expired approval or a confirmation that
    was never satisfied.  A confirmation consumed by *this* attempt is allowed
    (that is what single-use consumption means).
    """
    grant = _grant_record(session, task)
    if grant is None or not task.grant_id:
        raise TaskError(
            "grant_missing",
            "completion requires the bound execution grant",
            context={"task_id": task.task_id},
        )
    if grant.task_id != task.task_id:
        raise TaskError(
            "grant_scope_mismatch",
            "the grant is bound to another task",
            context={"grant_id": grant.grant_id},
        )
    if (
        task.company_id is None
        or grant.company_id is None
        or grant.company_id != task.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "the grant is not bound to the task company",
            context={"grant_id": grant.grant_id, "field": "company_id"},
        )
    if grant.status == "revoked":
        raise TaskError("grant_revoked", context={"grant_id": grant.grant_id})
    if grant.status == "expired":
        raise TaskError("grant_expired", context={"grant_id": grant.grant_id})
    if grant.status == "consumed" and not (task.attempt >= 1):
        raise TaskError("grant_consumed", context={"grant_id": grant.grant_id})
    if _to_utc(grant.expires_at) <= now:  # type: ignore[operator]
        raise TaskError("grant_expired", context={"grant_id": grant.grant_id})
    record = _decision_record(session, task)
    if record is None or grant.decision_id != record.decision_id:
        raise TaskError(
            "grant_scope_mismatch",
            "the grant no longer matches the persisted decision",
            context={"grant_id": grant.grant_id},
        )
    if (
        record.company_id is None
        or record.company_id != task.company_id
        or record.company_id != grant.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "the decision is not bound to the task company",
            context={"decision_id": record.decision_id, "field": "company_id"},
        )
    _assert_task_budget(session, task, grant, now=now)

    constraints = dict(record.constraints or {})
    confirmation_required = bool(constraints.get("required_confirmation")) or (
        task.decision_type == "needs_confirmation"
    )
    if confirmation_required:
        row = _confirmation_row(
            session, (task.confirmation_ref or {}).get("confirmation_id")
        )
        if (
            row is None
            or row.task_id != task.task_id
            or row.payload_hash != task.payload_hash
            or row.status not in {"satisfied", "consumed"}
        ):
            raise TaskError(
                "confirmation_missing",
                "the confirmed payload is no longer valid for completion",
                context={"task_id": task.task_id},
            )
        if row.status == "satisfied" and _to_utc(row.expires_at) <= now:  # type: ignore[operator]
            raise TaskError(
                "task_confirmation_expired",
                "the confirmation expired before completion",
                context={"confirmation_id": row.confirmation_id},
            )

    approval_required = bool(constraints.get("required_approval")) or (
        task.decision_type == "needs_approval"
    )
    if approval_required:
        approval = task.approval_ref or {}
        expires_raw = approval.get("expires_at")
        expired = False
        if isinstance(expires_raw, str):
            parsed = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            expired = _to_utc(parsed) <= now  # type: ignore[operator]
        if (
            approval.get("decision") != "approved"
            or approval.get("separation_check") != "passed"
            or approval.get("payload_hash") != task.payload_hash
            or approval.get("revoked_at")
            or expired
        ):
            raise TaskError(
                "approval_missing",
                "the approval is no longer valid for completion",
                context={"task_id": task.task_id},
            )

def _approver_is_independent(
    approver: GovernancePrincipal | None, task: Task
) -> bool:
    if approver is None:
        return False
    if approver.principal_type != "person":
        return False
    if (
        approver.company_id is None
        or task.company_id is None
        or approver.company_id != task.company_id
    ):
        return False
    return approver.principal_id not in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
    }

def _approver_has_live_business_authority(
    session: Session,
    approver: GovernancePrincipal | None,
    *,
    company_id: int | None,
    capability: str | None,
) -> bool:
    """Re-check live directory/role state for business approval authority.

    This is the shared gate for both submit-time configured approvers and
    record-time independent approvals; a revoked role, inactive employee or
    cross-company approver fails closed.
    """
    if approver is None or approver.principal_type != "person":
        return False
    if approver.employee_id is None:
        return False
    if company_id is None or approver.company_id != company_id:
        return False
    return employee_has_business_approval_authority(
        session,
        approver.employee_id,
        capability=capability,
        company_id=company_id,
    )

def _invalidate_grant(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    reason_code: str,
    now: datetime,
) -> None:
    """Force the bound grant out of ``active`` within this transaction (S-10).

    Active grants are revoked through the governance service (which re-checks
    authority and audits).  A grant that already expired is converged to
    ``revoked`` because the frozen contract allows only ``revoked``/``consumed``
    on a terminal/unknown task; the fallback is audited explicitly.
    """
    if not task.grant_id:
        task.grant_status = None
        return
    grant = _grant_record(session, task)
    if grant is None:
        task.grant_status = "revoked"
        return
    if grant.status in {"revoked", "consumed"}:
        task.grant_status = grant.status
        session.flush()
        return
    if grant.status == "expired":
        grant.status = "revoked"
        grant.usable = False
        grant.revoked_at = now
        grant.revoked_by_principal_id = actor.principal_id if actor else None
        grant.revocation_reason = reason_code
        task.grant_status = "revoked"
        session.flush()
        _audit(
            session,
            actor=actor,
            action="task.grant.invalidated",
            task=task,
            details={
                "grant_id": grant.grant_id,
                "reason_code": reason_code,
                "previous_status": "expired",
            },
        )
        return
    try:
        subject = resolve_principal(
            session, grant.subject_id, principal_type=grant.subject_type
        )
        revoked = revoke_grant(
            session,
            grant_id=grant.grant_id,
            reason_code=reason_code,
            principal=subject,
            now=now,
        )
        task.grant_status = revoked.status
    except (GovernanceError, TaskError):
        # Fail closed: mark the snapshot revoked even if the governance layer
        # cannot resolve the subject (the grant is no longer usable).
        grant.status = "revoked"
        grant.usable = False
        grant.revoked_at = now
        grant.revocation_reason = reason_code
        task.grant_status = "revoked"
        session.flush()
        _audit(
            session,
            actor=actor,
            action="task.grant.invalidated",
            task=task,
            details={
                "grant_id": grant.grant_id,
                "reason_code": reason_code,
                "fallback": "terminal_grant_convergence",
            },
        )
    session.flush()

class TaskEvidenceVerifier:
    """Trusted gate verifier backed by task confirmations/approvals.

    Injected into the governance PEP so a gate is satisfied only by re-reading
    the task-owned evidence, never by a caller-asserted reference.  The verifier
    is bound to one task: a confirmation from another task can never satisfy
    this task, and the confirmer must be an authorised confirmer (requester or
    accountable owner) -- not necessarily the executing principal (C1).
    """

    def __init__(self, session: Session, *, task_id: str | None = None) -> None:
        self.session = session
        self.task_id = task_id

    def _task(self, task_id: str | None) -> Task | None:
        if task_id is None:
            return None
        return self.session.scalar(select(Task).where(Task.task_id == task_id))

    def verify_confirmation(
        self,
        ref: Mapping[str, Any],
        *,
        principal_id: str,
        payload_hash: str | None,
        now: datetime,
    ) -> bool:
        row = _confirmation_row(self.session, ref.get("confirmation_id"))
        if row is None:
            return False
        if self.task_id is None or row.task_id != self.task_id:
            return False
        task = self._task(self.task_id)
        if task is None or task.task_id != row.task_id:
            return False
        confirmer = row.confirmed_by_principal_id
        if confirmer not in {
            task.requester_principal_id,
            task.owner_principal_id,
        }:
            return False
        ref_satisfied_at = _parse_rfc3339(ref.get("satisfied_at"))
        ref_expires_at = _parse_rfc3339(ref.get("expires_at"))
        row_satisfied_at = _to_utc(row.satisfied_at)
        row_expires_at = _to_utc(row.expires_at)
        if (
            ref_satisfied_at is None
            or ref_expires_at is None
            or row_satisfied_at is None
            or row_expires_at is None
        ):
            return False
        return (
            row.status == "satisfied"
            and row.consumed_at is None
            and row.consumed_by_call_id is None
            and row_expires_at > now
            and ref_expires_at == row_expires_at
            and ref_satisfied_at == row_satisfied_at
            and ref.get("confirmed_by_principal_id") == confirmer
            and row.payload_hash == ref.get("payload_hash")
            and row.payload_hash == payload_hash
            and row.issued_at is not None
            and row_satisfied_at <= now
        )

    def verify_approval(
        self,
        ref: Mapping[str, Any],
        *,
        requester_principal_id: str,
        owner_principal_ids: frozenset[str],
        payload_hash: str | None,
        now: datetime,
    ) -> str | None:
        approval_id = ref.get("approval_id")
        if not isinstance(approval_id, str):
            return None
        task = self.session.scalar(
            select(Task)
            .where(Task.approval_ref["approval_id"].astext == approval_id)
            .limit(1)
        )
        if task is None or task.approval_ref is None:
            return None
        if self.task_id is not None and task.task_id != self.task_id:
            return None
        stored = task.approval_ref
        if stored.get("decision") != "approved":
            return None
        if stored.get("separation_check") != "passed":
            return None
        if stored.get("revoked_at"):
            return None
        if stored.get("payload_hash") != payload_hash:
            return None
        stored_decided_at = _parse_rfc3339(stored.get("decided_at"))
        ref_decided_at = _parse_rfc3339(ref.get("decided_at"))
        stored_expires_at = _parse_rfc3339(stored.get("expires_at"))
        ref_expires_at = _parse_rfc3339(ref.get("expires_at"))
        if (
            stored_decided_at is None
            or ref_decided_at is None
            or stored_expires_at is None
            or ref_expires_at is None
        ):
            return None
        if ref_decided_at != stored_decided_at or ref_expires_at != stored_expires_at:
            return None
        if stored_expires_at <= now:
            return None
        approver = str(stored.get("approver_principal_id"))
        if approver == requester_principal_id:
            return None
        if approver in owner_principal_ids:
            return None
        if approver == task.executor_principal_id:
            return None
        return approver
