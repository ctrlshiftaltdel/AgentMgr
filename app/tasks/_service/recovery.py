"""Task retry, reconciliation, replacement, and human takeover recovery flows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.grants import issue_grant
from app.governance.managed_guard import (
    MANAGED_DECISION_TYPE,
    MANAGED_EXECUTION_MODE,
    assert_no_managed_downgrade_for_decision,
)
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.pdp import (
    DEFAULT_POLICY_SET_ID,
    EvaluationRequest,
    GovernanceDecision,
    evaluate,
)
from app.governance.principal import GovernancePrincipal, resolve_principal
from app.tasks import verification
from app.tasks.auth_source import extract_task_auth_source, is_task_auth_source_live
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import TaskError, TaskStateConflict
from app.tasks.models import Task, TaskConfirmation, TaskDependency
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
    derive_trusted_evidence_source,
    evaluate_current_attempt_no_side_effects,
    normalize_side_effect_conclusion,
    project_side_effect_booleans,
    resolve_attempt_side_effect_conclusion,
    validate_side_effect_evidence_refs,
)
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _base_context,
    _close_attempt_with_stop,
    _confirmation_row,
    _goal_operation_binding,
    _has_consumed_confirmation,
    _has_open_attempt,
    _invalidate_grant,
    _live_approval_ref,
    _live_confirmation_ref,
    _validate_evidence_refs,
)
from app.tasks._service.core import (
    _BudgetClamp,
    _apply_budget_clamp,
    _assert_execution_lease,
    _clamp_budget,
    _close_attempt,
    _current_attempt,
    _deny_company_scope,
    _is_privileged,
    _load_task,
    _load_task_in_lock_order,
    _load_task_scope_in_lock_order,
    _preview_transition,
    _release_task_leases,
    _requeue_would_exceed_runtime,
    _require_actor,
    _require_human,
    _require_task_authority,
    _revoke_unbound_grant,
    _run_transition,
    _utcnow,
)
from app.tasks._service.submission import submit_task

_T70_DECISION_ESCALATION_CODES: frozenset[str] = frozenset(
    {
        "identity_unverified",
        "policy_denied",
        "capability_not_granted",
        "confirmation_missing",
        "confirmation_required",
        "confirmation_not_satisfied",
        "approval_missing",
        "approval_required",
        "approval_not_satisfied",
        "task_confirmation_expired",
        "approval_expired",
        "task_gate_unsatisfied",
    }
)

_RECOVERABLE_OP_STATUSES: frozenset[str] = frozenset(
    {"open", "failed_no_side_effects", "in_flight"}
)


def _expected_operation_binding(
    task: Task, locked_operation: Any | None
) -> tuple[str | None, str | None]:
    return _goal_operation_binding(task, locked_operation)


def _fresh_retry_decision(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal,
    now: datetime,
    capability: str | None = None,
) -> tuple[GovernanceDecision, ExecutionGrant, GovernanceDecisionRecord | None, _BudgetClamp]:
    """Evaluate a retry decision (revision >= 2, purpose=retry) and grant it.

    The new decision must supersede the **latest persisted decision** for this
    task/principal, not the decision currently bound to the task row: a retry
    whose guard was refused still persisted its allow decision, so the bound
    row may lag the chain by one or more revisions.  Superseding the bound
    decision would make every later retry fail ``decision_revision_stale`` and
    strand a ``failed`` task with no way into ``needs_human`` (C1).

    The task is deliberately **not** mutated: a caller must first prove the
    transition guards (and that the task runtime budget still allows a
    dispatch), then bind the returned decision/grant and apply the returned
    budget clamp.  A guard failure therefore cannot leave
    ``task.decision_id``/``grant_id`` pointing at an unapplied decision, an
    orphan active grant, or narrowed caps on a task that never requeued; the
    orphan grant is revoked by the caller.
    """
    del actor
    capability = capability or (task.requested_capabilities or [None])[0]
    if not capability:
        raise TaskError(
            "capability_not_granted",
            "the task has no capability to re-evaluate",
            context={"field": "requested_capabilities"},
        )
    auth_live, auth_reason = is_task_auth_source_live(session, task, now=now)
    if not auth_live:
        raise TaskError(
            "identity_unverified",
            "task authorization source is no longer valid",
            context={"reason": auth_reason or "revoked"},
        )
    contract = resolve_task_contract(session, task, capability=capability)
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    # The PDP requires a retry to supersede the current (highest-revision)
    # decision of the same task/principal; anything older is stale.
    latest = session.scalar(
        select(GovernanceDecisionRecord)
        .where(
            GovernanceDecisionRecord.task_id == task.task_id,
            GovernanceDecisionRecord.principal_id == executor.principal_id,
        )
        .order_by(GovernanceDecisionRecord.decision_revision.desc())
        .limit(1)
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=capability,
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=_live_confirmation_ref(session, task, now=now),
            approval_ref=_live_approval_ref(task, now=now),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
            decision_purpose="retry",
            supersedes_decision_id=(latest.decision_id if latest is not None else None),
        ),
        now=now,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    if decision.decision_type not in {"allow", "managed_execution_required"}:
        raise TaskError(
            "task_retry_requires_fresh_authorization",
            "a retry must be authorised by a fresh allow decision",
            context={
                "decision_type": decision.decision_type,
                "reason_codes": list(decision.reason_codes or ()),
            },
        )
    try:
        assert_no_managed_downgrade_for_decision(
            decision_type=decision.decision_type,
            decision_execution_mode=(decision.constraints or {}).get(
                "execution_mode"
            ),
            requested_execution_mode=task.execution_mode,
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"managed execution downgrade refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    if (
        task.execution_mode == MANAGED_EXECUTION_MODE
        or decision.decision_type == MANAGED_DECISION_TYPE
    ) and not bool((task.result or {}).get("runtime_capabilities_verified", False)):
        raise TaskError(
            "runtime_capability_unverified",
            "managed execution capabilities are not verified; retry refused without downgrade",
            context={
                "reason": "managed_execution_frozen_no_equivalent_boundary",
                "task_id": task.task_id,
            },
        )
    new_record = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == decision.decision_id
        )
    )
    clamp = _clamp_budget(task, new_record)
    grant = issue_grant(
        session,
        principal=executor,
        decision_id=decision.decision_id,
        task_id=task.task_id,
        task_revision=int(
            (new_record.task_revision if new_record else task.state_revision + 1) or 0
        ),
        execution_mode=task.execution_mode,
        capabilities=list(task.requested_capabilities),
        resource_scope=task.resource_scope,
        budget=clamp.budget,
        consumption_mode=clamp.consumption_mode,
        confirmation_ref=_live_confirmation_ref(session, task, now=now),
        approval_ref=_live_approval_ref(task, now=now),
        tool_contract_id=contract.tool_contract_id,
        tool_contract_version=contract.tool_contract_version,
        tool_contract_hash=contract.tool_contract_hash,
        now=now,
    )
    # The decision and grant are returned rather than bound here: the task is
    # still in ``failed`` (or ``unknown``), where an *active* grant is forbidden
    # by the database invariant.  The caller binds them (and applies the budget
    # clamp) after the transition.
    return decision, grant, new_record, clamp


def retry_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    capability: str | None = None,
    action_safely_retryable: bool | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Bounded retry of a ``failed`` task (T65) or escalation (T70).

    Retry requires ``attempt >= 1``, a remaining budget, current-attempt
    ``NONE`` side-effect evidence from a trusted source, no consumed
    single-use confirmation, and a **fresh** decision/grant; the budget is
    decremented exactly once under ``BusinessOperation -> AuthorizationSource
    -> Task`` lock order so concurrent T65 requests succeed at most once.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task, _locked_operation, _locked_siblings = _load_task_scope_in_lock_order(
        session, task_id, now=timestamp
    )
    if task.state != "failed":
        raise TaskError(
            "task_invalid_transition",
            "only a failed task can be retried",
            context={"state": task.state},
        )
    _require_task_authority(session, actor, task, operation="retry_task")
    if (
        action_safely_retryable is not None
        and type(action_safely_retryable) is not bool
    ):
        raise TaskError(
            "required_input_missing",
            "action_safely_retryable must be a boolean or None",
            context={"field": "action_safely_retryable"},
        )
    retry_safe_override_by: str | None = None
    if action_safely_retryable is True and not task.retry_safe:
        if actor.principal_type != "person" or not (
            _is_privileged(actor, task)
            or actor.principal_id == task.owner_principal_id
        ):
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "only the accountable owner or an identity manager may override retry_safe=False",
                context={"actor": actor.principal_id},
            )
        retry_safe_override_by = actor.principal_id
    retryable = (
        task.retry_safe
        if action_safely_retryable is None
        else action_safely_retryable
    )

    # P2-3: a task whose single-use confirmation has already been consumed MUST
    # NEVER auto-requeue (T65); escalate via T70 with zero auto-requeues.
    if _has_consumed_confirmation(session, task):
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="task_unsafe_retry_forbidden",
            extra={"reason": "confirmation_consumed"},
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    if task.attempt < 1:
        # F39: never-started failures cannot enter the T64/T70 loop.
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="retry_budget_exhausted",
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task
    if (
        not retryable
        or task.attempt >= task.max_attempts
        or task.retry_budget_remaining <= 0
    ):
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code=(
                "task_unsafe_retry_forbidden"
                if not retryable
                else "retry_budget_exhausted"
            ),
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    # P2-3: only a current attempt with proven NONE side-effect conclusion,
    # trusted source, valid non-conflicting evidence refs, and matching
    # business key/digest may be replayed.  Stop-only, stale-attempt, PRESENT,
    # or UNKNOWN evidence escalates via T70 without issuing a new grant.
    base_ctx = _base_context(
        session, task, actor, now=timestamp, safely_retryable=retryable
    )
    if not base_ctx.no_side_effects:
        current_attempt = _current_attempt(session, task)
        is_present = (
            current_attempt is not None
            and current_attempt.attempt_number == task.attempt
            and current_attempt.side_effect_conclusion == SIDE_EFFECT_PRESENT
        )
        reason_code = (
            "task_unsafe_retry_forbidden"
            if is_present
            else "task_reconcile_evidence_missing"
        )
        ctx = replace(
            base_ctx,
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code=reason_code,
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    restore_op_writer = False
    if _locked_operation is not None:
        from app.plans.keys import canonical_operation_fingerprint
        from app.plans.models import BusinessOperationTask
        from app.plans.service import SIDE_EFFECT_CALL_ROLES

        op_call_role = session.scalar(
            select(BusinessOperationTask.call_role)
            .where(
                BusinessOperationTask.task_id == task.task_id,
                BusinessOperationTask.operation_id == _locked_operation.id,
            )
            .order_by(BusinessOperationTask.id.desc())
            .limit(1)
        )
        if op_call_role in SIDE_EFFECT_CALL_ROLES:
            payload_doc = dict(task.payload or {})
            nested_content = payload_doc.get("business_content")
            # Plan-bound tasks carry the plan_task_payload envelope; the
            # submission path computed the stored fingerprint from the
            # business_content member, so the live fingerprint must use the
            # same source. Any other shape falls back to the whole payload
            # and fails closed on the mismatch check below.
            fingerprint_source = (
                nested_content
                if isinstance(nested_content, Mapping)
                else payload_doc
            )
            _cleaned, live_fp = canonical_operation_fingerprint(
                dict(fingerprint_source)
            )
            sibling_conflict = any(
                sib.id != _locked_operation.id
                and (
                    sib.status
                    in {
                        "succeeded",
                        "in_flight",
                        "unknown",
                        "superseded",
                        "compensated",
                    }
                    or sib.active_writer_task_id not in {None, task.task_id}
                    or (
                        sib.status == "open"
                        and sib.operation_fingerprint
                        != _locked_operation.operation_fingerprint
                    )
                )
                for sib in _locked_siblings
            )
            op_conflict = (
                _locked_operation.status not in _RECOVERABLE_OP_STATUSES
                or _locked_operation.active_writer_task_id
                not in {None, task.task_id}
                or live_fp != _locked_operation.operation_fingerprint
                or sibling_conflict
            )
            if op_conflict:
                ctx = replace(
                    base_ctx,
                    retry_exhausted=True,
                    escalation_justified=True,
                )
                _run_transition(
                    session,
                    task,
                    actor,
                    event="task.retry_exhausted",
                    target="needs_human",
                    ctx=ctx,
                    expected_revision=expected_revision,
                    reason_code="task_unsafe_retry_forbidden",
                    extra={"reason": "business_operation_writer_conflict"},
                    now=timestamp,
                )
                task.needs_human_origin = "failed"
                session.flush()
                return task
            restore_op_writer = True

    try:
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
    except TaskError as exc:
        reason_codes = set(exc.context.get("reason_codes") or ())
        should_escalate = exc.reason_code in _T70_DECISION_ESCALATION_CODES or (
            exc.reason_code == "task_retry_requires_fresh_authorization"
            and not (
                reason_codes & {"policy_version_invalid", "policy_unavailable"}
            )
        )
        if should_escalate:
            ctx = replace(
                base_ctx,
                retry_exhausted=True,
                escalation_justified=True,
            )
            _run_transition(
                session,
                task,
                actor,
                event="task.retry_exhausted",
                target="needs_human",
                ctx=ctx,
                expected_revision=expected_revision,
                reason_code=exc.reason_code,
                now=timestamp,
            )
            task.needs_human_origin = "failed"
            session.flush()
            return task
        raise
    except GovernanceError as exc:
        if exc.reason_code in _T70_DECISION_ESCALATION_CODES:
            ctx = replace(
                base_ctx,
                retry_exhausted=True,
                escalation_justified=True,
            )
            _run_transition(
                session,
                task,
                actor,
                event="task.retry_exhausted",
                target="needs_human",
                ctx=ctx,
                expected_revision=expected_revision,
                reason_code=exc.reason_code,
                now=timestamp,
            )
            task.needs_human_origin = "failed"
            session.flush()
            return task
        raise TaskError(
            exc.reason_code,
            f"retry authorisation refused: {exc.reason_code}",
            context=exc.context,
        ) from exc

    # F1: the task runtime cap is cumulative.  A requeue that already exceeds
    # the (still narrower of task/policy) cap could never be dispatched, so
    # escalate to a human instead of leaving an undispatchable queued row.
    exhausted = _requeue_would_exceed_runtime(
        session,
        task,
        max_runtime_seconds=clamp.max_runtime_seconds,
        now=timestamp,
    )
    if exhausted is not None:
        _revoke_unbound_grant(
            session, grant, reason_code="task_terminal", now=timestamp
        )
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="budget_exceeded",
            extra={
                "task_max_runtime_seconds": clamp.max_runtime_seconds,
                "elapsed_seconds": exhausted,
            },
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    budget_before = task.retry_budget_remaining
    proj_no_se, proj_reconciled = project_side_effect_booleans(SIDE_EFFECT_NONE)
    ctx = replace(
        _base_context(
            session, task, actor, now=timestamp, safely_retryable=retryable
        ),
        decision_purpose="retry",
        decision_revision=int(decision.decision_revision or 2),
        decision_supersedes=(rule.supersedes_decision_id if rule else None),
        fresh_decision_and_grant=True,
        old_grant_invalidated=True,
        # The guard reads the pre-decrement balance; the stored/reported value
        # is the post-decrement balance (the last allowed retry may be 0).
        retry_budget_remaining=budget_before,
        grant_id=grant.grant_id,
        grant_status="active",
        grant_task_matches=True,
        grant_revision_matches=True,
        grant_decision_matches=True,
        grant_attempt_matches=True,
        grant_unexpired=True,
        grant_scope_ok=True,
        gates_satisfied=(
            _live_confirmation_ref(session, task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_confirmation"))
        )
        and (
            _live_approval_ref(task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_approval"))
        ),
    )
    try:
        _preview_transition(
            task,
            event="task.retry_authorized",
            target="queued",
            ctx=ctx,
            expected_revision=expected_revision,
        )
    except TaskError as exc:
        _revoke_unbound_grant(
            session,
            grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        if (
            not isinstance(exc, TaskStateConflict)
            and exc.reason_code in _T70_DECISION_ESCALATION_CODES
        ):
            esc_ctx = replace(
                base_ctx,
                retry_exhausted=True,
                escalation_justified=True,
            )
            _run_transition(
                session,
                task,
                actor,
                event="task.retry_exhausted",
                target="needs_human",
                ctx=esc_ctx,
                expected_revision=expected_revision,
                reason_code=exc.reason_code,
                now=timestamp,
            )
            task.needs_human_origin = "failed"
            session.flush()
            return task
        raise

    previous_decision = (
        task.decision_id,
        task.decision_revision,
        task.decision_type,
        task.decision_purpose,
        task.policy_set_id,
        task.policy_version,
        task.policy_content_hash,
        task.grant_id,
        task.grant_status,
        task.retry_budget_remaining,
        task.max_calls,
        task.max_runtime_seconds,
        task.max_cost_units,
        dict(task.result or {}),
    )
    _apply_budget_clamp(task, clamp)
    task.decision_id = decision.decision_id
    task.decision_revision = decision.decision_revision
    task.decision_type = decision.decision_type
    task.decision_purpose = "retry"
    if rule is not None:
        task.policy_set_id = rule.policy_set_id
        task.policy_version = rule.policy_version
        task.policy_content_hash = rule.policy_content_hash
    task.grant_id = grant.grant_id
    task.grant_status = grant.status
    task.retry_budget_remaining = max(0, budget_before - 1)
    prior_requeues = int((task.result or {}).get("requeue_count", 0))
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "no_side_effects": proj_no_se,
        "side_effects_reconciled": proj_reconciled,
        "side_effect_conclusion": SIDE_EFFECT_NONE,
        "requeue_count": prior_requeues + 1,
    }
    previous_op_state = (
        (_locked_operation.status, _locked_operation.active_writer_task_id)
        if restore_op_writer and _locked_operation is not None
        else None
    )
    if restore_op_writer and _locked_operation is not None:
        _locked_operation.status = "in_flight"
        _locked_operation.active_writer_task_id = task.task_id
    retry_extra: dict[str, Any] = {
        "retry_budget_remaining": task.retry_budget_remaining,
        "decision_id": decision.decision_id,
        "grant_id": grant.grant_id,
    }
    if retry_safe_override_by is not None:
        retry_extra["retry_safe_override_by"] = retry_safe_override_by
    # No flush here: binding an active grant while the task is still ``failed``
    # would violate terminal_state_grant_invalidated.  The state change and the
    # grant binding must reach the database in the same UPDATE.
    try:
        _run_transition(
            session,
            task,
            actor,
            event="task.retry_authorized",
            target="queued",
            ctx=ctx,
            expected_revision=expected_revision,
            extra=retry_extra,
            now=timestamp,
        )
    except TaskError:
        # Restore *before* revoking: ``revoke_grant`` flushes, and a still-
        # ``failed`` row bound to the new grant would violate
        # terminal_state_grant_invalidated.
        (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.retry_budget_remaining,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
            previous_result,
        ) = previous_decision
        task.result = previous_result
        if previous_op_state is not None and _locked_operation is not None:
            (
                _locked_operation.status,
                _locked_operation.active_writer_task_id,
            ) = previous_op_state
        session.flush()
        _revoke_unbound_grant(
            session,
            grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise
    _release_task_leases(session, task.task_id, now=timestamp)
    return task


def reconcile_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    evidence_refs: Sequence[str] = (),
    stop_confirmed: bool = False,
    no_side_effect_evidence: bool = False,
    side_effect_conclusion: str | None = None,
    side_effect_evidence_refs: Sequence[str] = (),
    evidence_source: str | None = None,
    call_id: str | None = None,
    attempt_number: int | None = None,
    operation_key: str | None = None,
    operation_fingerprint: str | None = None,
    query_window_closed: bool | None = None,
    capability: str | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Resolve an ``unknown`` task; never resume execution directly.

    * ``not_found`` (T71) requires ``attempt = 0``, a closed query window,
      explicit no-side-effect evidence (``NONE``) and a fresh decision + grant;
    * ``failed`` (T55) / ``stopped`` (T56) / ``timed_out`` (T58) require stop
      evidence and persist an explicit per-attempt ``side_effect_conclusion``
      (``NONE`` / ``PRESENT`` / ``UNKNOWN``) in the same transaction;
    * ``unresolved`` (T57) / ``running`` (T72) / ``completed`` (T73) go to
      ``needs_human`` -- preserving external evidence and never reviving a
      revoked grant.
    """
    timestamp = now or _utcnow()
    task, locked_operation = _load_task_in_lock_order(
        session, task_id, now=timestamp
    )
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="reconcile_task",
    )
    require_none_lease = (
        outcome in {"failed", "stopped", "timed_out"}
        and side_effect_conclusion is not None
        and normalize_side_effect_conclusion(side_effect_conclusion)
        == SIDE_EFFECT_NONE
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        require_lease=require_none_lease,
    )
    if task.state != "unknown":
        raise TaskError(
            "task_invalid_transition",
            "reconciliation requires the unknown state",
            context={"state": task.state},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)

    expected_op_key, expected_op_fp = _expected_operation_binding(
        task, locked_operation
    )
    if (
        operation_key is not None
        and expected_op_key is not None
        and operation_key != expected_op_key
    ):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "reconcile operation_key does not match task business operation",
            context={"field": "operation_key"},
        )
    if (
        operation_fingerprint is not None
        and expected_op_fp is not None
        and operation_fingerprint != expected_op_fp
    ):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "reconcile operation_fingerprint does not match task content digest",
            context={"field": "operation_fingerprint"},
        )

    attempt = _current_attempt(session, task)
    t73_source: str | None = None
    t73_active_attempt = None
    t73_attribute_attempt = False
    if outcome in {"failed", "stopped", "timed_out"}:
        if not stop_confirmed or not refs:
            raise TaskError(
                "stop_not_confirmed" if not stop_confirmed else "evidence_missing",
                "reconciliation terminal facts require stop evidence",
                context={"outcome": outcome},
            )
        if attempt_number is not None and (
            attempt is None
            or attempt.attempt_number != attempt_number
            or attempt_number != task.attempt
        ):
            raise TaskError(
                "task_reconcile_evidence_missing",
                "reconcile attempt_number does not match the current attempt",
                context={
                    "expected_attempt": task.attempt,
                    "provided_attempt": attempt_number,
                },
            )
        if (
            call_id is not None
            and attempt is not None
            and attempt.call_id is not None
            and attempt.call_id != call_id
        ):
            raise TaskError(
                "task_reconcile_evidence_missing",
                "reconcile call_id does not match the current attempt",
                context={
                    "expected_call_id": attempt.call_id,
                    "provided_call_id": call_id,
                },
            )
    elif outcome == "not_found":
        if _has_consumed_confirmation(session, task):
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "T71 is forbidden after a single-use confirmation was consumed",
                context={"task_id": task.task_id, "reason": "confirmation_consumed"},
            )
        if task.attempt != 0 or _has_open_attempt(session, task):
            raise TaskError(
                "task_active_attempt_unreconciled",
                "T71 is only valid when no attempt ever started",
                context={"attempt": task.attempt},
            )
        if query_window_closed is not True:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "T71 requires query_window_closed=True; mere waiting does not trigger T71",
                context={"outcome": outcome, "reason": "query_window_open"},
            )
        if not refs:
            raise TaskError(
                "evidence_missing",
                "T71 requires at least one valid evidence reference",
                context={"outcome": outcome, "field": "evidence_refs"},
            )
        if (
            side_effect_conclusion is None
            or normalize_side_effect_conclusion(side_effect_conclusion)
            != SIDE_EFFECT_NONE
        ):
            raise TaskError(
                "task_reconcile_evidence_missing",
                "T71 requires explicit side_effect_conclusion='NONE'",
                context={
                    "outcome": outcome,
                    "side_effect_conclusion": side_effect_conclusion,
                },
            )
        no_side_effect_evidence = True
    elif outcome == "completed":
        if not refs:
            raise TaskError(
                "evidence_missing",
                "T73 external completion requires at least one valid evidence reference",
                context={"outcome": outcome, "field": "evidence_refs"},
            )
        if attempt_number is not None and attempt_number != task.attempt:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "reconcile attempt_number does not match the current attempt",
                context={
                    "expected_attempt": task.attempt,
                    "provided_attempt": attempt_number,
                },
            )
        t73_active_attempt = (
            attempt
            if (
                attempt is not None
                and attempt.attempt_number == task.attempt
                and attempt.state != "abandoned"
            )
            else None
        )
        if task.attempt >= 1:
            if t73_active_attempt is None:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "T73 external completion requires a matching active attempt row",
                    context={"expected_attempt": task.attempt},
                )
            if t73_active_attempt.call_id is not None:
                if not call_id or call_id != t73_active_attempt.call_id:
                    raise TaskError(
                        "task_reconcile_evidence_missing",
                        "reconcile call_id does not match the current attempt",
                        context={
                            "expected_call_id": t73_active_attempt.call_id,
                            "provided_call_id": call_id,
                        },
                    )
                t73_attribute_attempt = True
            elif call_id is not None:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "cannot attribute T73 call_id to an attempt with no recorded call_id",
                    context={
                        "expected_call_id": None,
                        "provided_call_id": call_id,
                    },
                )
        t73_source = derive_trusted_evidence_source(
            actor, prefix="reconciler", explicit_source=evidence_source
        )
    elif outcome not in {"unresolved", "running"}:
        raise TaskError(
            "required_input_missing",
            f"unknown reconciliation outcome {outcome!r}",
            context={"outcome": outcome},
        )

    se_conclusion = SIDE_EFFECT_UNKNOWN
    se_refs: tuple[str, ...] = ()
    se_source: str | None = None
    se_reconciled_by: str | None = None
    se_reconciled_at: datetime | None = None
    if outcome in {"failed", "stopped", "timed_out"}:
        raw_se_refs = (
            side_effect_evidence_refs
            if side_effect_evidence_refs
            else (refs if side_effect_conclusion is not None else ())
        )
        validated_se_refs = validate_side_effect_evidence_refs(
            raw_se_refs, require_non_empty=False
        )
        se_conclusion = resolve_attempt_side_effect_conclusion(
            explicit_conclusion=side_effect_conclusion,
            stop_confirmed=stop_confirmed,
            has_valid_evidence=bool(validated_se_refs),
        )
        if se_conclusion == SIDE_EFFECT_NONE:
            if attempt is None or attempt.attempt_number != task.attempt:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "NONE side-effect conclusion requires a matching current attempt",
                    context={"expected_attempt": task.attempt},
                )
            if attempt.call_id is not None and call_id != attempt.call_id:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "NONE side-effect conclusion requires matching call_id",
                    context={
                        "expected_call_id": attempt.call_id,
                        "provided_call_id": call_id,
                    },
                )
            if expected_op_key is not None and operation_key != expected_op_key:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "NONE side-effect conclusion requires matching operation_key",
                    context={"field": "operation_key"},
                )
            if expected_op_fp is not None and operation_fingerprint != expected_op_fp:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "NONE side-effect conclusion requires matching operation_fingerprint",
                    context={"field": "operation_fingerprint"},
                )
        if se_conclusion in {SIDE_EFFECT_NONE, SIDE_EFFECT_PRESENT}:
            se_refs = validated_se_refs
            se_source = derive_trusted_evidence_source(
                actor, prefix="reconciler", explicit_source=evidence_source
            )
            se_reconciled_by = actor.principal_id
            se_reconciled_at = timestamp
        elif evidence_source is not None:
            # Validate explicitly provided source even for UNKNOWN so callers
            # get immediate feedback on untrusted sources.
            derive_trusted_evidence_source(
                actor, prefix="reconciler", explicit_source=evidence_source
            )

    projected_no_se, projected_reconciled = project_side_effect_booleans(
        se_conclusion
    )

    base_ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(refs) if stop_confirmed else False,
        no_side_effect_evidence=bool(
            no_side_effect_evidence or se_conclusion == SIDE_EFFECT_NONE
        ),
        no_side_effects=(
            True
            if outcome == "not_found"
            else projected_no_se
        ),
        side_effects_reconciled=(
            True
            if outcome == "not_found"
            else projected_reconciled
        ),
    )
    if outcome == "not_found":
        # Validate T71 *before* issuing a decision/grant: an unreconciled
        # owner/record must reject instead of leaving an orphan authority.
        ctx = replace(
            base_ctx,
            no_side_effect_evidence=True,
            fresh_decision_and_grant=True,
            old_grant_invalidated=True,
            decision_purpose="retry",
            decision_revision=int(task.decision_revision or 2),
            grant_id="grant_preview",
            grant_status="active",
            grant_task_matches=True,
            grant_revision_matches=True,
            grant_decision_matches=True,
            grant_attempt_matches=True,
            grant_unexpired=True,
            grant_scope_ok=True,
            retry_budget_remaining=task.retry_budget_remaining,
        )
        _preview_transition(
            task,
            event="reconcile.not_found",
            target="queued",
            ctx=ctx,
            expected_revision=expected_revision,
        )
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
        # F1: a rolled-back attempt (T33) leaves attempt=0 but still consumes
        # cumulative task runtime.  Never requeue a task that could not be
        # dispatched again; fail closed in ``unknown`` for a human instead.
        exhausted = _requeue_would_exceed_runtime(
            session,
            task,
            max_runtime_seconds=clamp.max_runtime_seconds,
            now=timestamp,
        )
        if exhausted is not None:
            _revoke_unbound_grant(
                session, grant, reason_code="task_terminal", now=timestamp
            )
            raise TaskError(
                "budget_exceeded",
                "the task runtime budget is exhausted; reconciliation cannot requeue",
                context={
                    "task_max_runtime_seconds": clamp.max_runtime_seconds,
                    "elapsed_seconds": exhausted,
                },
            )
        ctx = replace(
            ctx,
            grant_id=grant.grant_id,
            gates_satisfied=(
                _live_confirmation_ref(session, task, now=timestamp) is not None
                or not bool(
                    (rule.constraints if rule else {}).get("required_confirmation")
                )
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool(
                    (rule.constraints if rule else {}).get("required_approval")
                )
            ),
        )
        task.result = {
            **dict(task.result or {}),
            "no_side_effect_evidence": True,
            "reconcile_outcome": outcome,
            "evidence_refs": list(refs),
            "stop_confirmed": bool(stop_confirmed),
            "stop_evidence_refs": list(refs) if stop_confirmed else [],
        }
        task.stop_confirmed = bool(stop_confirmed)
        session.flush()
        previous_authority = (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
            dict(task.result or {}),
        )
        _apply_budget_clamp(task, clamp)
        task.decision_id = decision.decision_id
        task.decision_revision = decision.decision_revision
        task.decision_type = decision.decision_type
        task.decision_purpose = "retry"
        if rule is not None:
            task.policy_set_id = rule.policy_set_id
            task.policy_version = rule.policy_version
            task.policy_content_hash = rule.policy_content_hash
        task.grant_id = grant.grant_id
        task.grant_status = grant.status
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "no_side_effect_evidence": True,
            "no_side_effects": True,
            "side_effects_reconciled": True,
            "side_effect_conclusion": SIDE_EFFECT_NONE,
        }
        # Bind and transition in one flush: an active grant on ``unknown`` is
        # forbidden by unknown_state_grant_revoked.
        try:
            _run_transition(
                session,
                task,
                actor,
                event="reconcile.not_found",
                target="queued",
                ctx=ctx,
                expected_revision=expected_revision,
                extra={"decision_id": decision.decision_id},
                now=timestamp,
            )
        except TaskError:
            (
                task.decision_id,
                task.decision_revision,
                task.decision_type,
                task.decision_purpose,
                task.policy_set_id,
                task.policy_version,
                task.policy_content_hash,
                task.grant_id,
                task.grant_status,
                task.max_calls,
                task.max_runtime_seconds,
                task.max_cost_units,
                previous_result,
            ) = previous_authority
            task.result = previous_result
            session.flush()
            _revoke_unbound_grant(
                session,
                grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        _release_task_leases(session, task.task_id, now=timestamp)
        return task

    event_target = {
        "failed": ("reconcile.failed", "failed"),
        "stopped": ("reconcile.stopped", "cancelled"),
        "timed_out": ("reconcile.timed_out", "timed_out"),
        "unresolved": ("reconcile.unresolved", "needs_human"),
        "running": ("reconcile.running", "needs_human"),
        "completed": ("reconcile.completed", "needs_human"),
    }[outcome]
    event, target = event_target
    ctx = base_ctx
    if target == "needs_human":
        ctx = replace(ctx, escalation_justified=True)
    _preview_transition(
        task,
        event=event,
        target=target,
        ctx=ctx,
        expected_revision=expected_revision,
    )

    result_doc: dict[str, Any] = {
        **dict(task.result or {}),
        "no_side_effect_evidence": bool(
            se_conclusion == SIDE_EFFECT_NONE
            if outcome in {"failed", "stopped", "timed_out"}
            else no_side_effect_evidence
        ),
        "reconcile_outcome": outcome,
        "evidence_refs": list(refs),
        "stop_confirmed": bool(stop_confirmed),
        "stop_evidence_refs": list(refs) if stop_confirmed else [],
    }
    if outcome in {"failed", "stopped", "timed_out"}:
        result_doc.update(
            {
                "no_side_effects": projected_no_se,
                "side_effects_reconciled": projected_reconciled,
                "side_effect_conclusion": se_conclusion,
                "side_effect_evidence_refs": list(se_refs),
                "side_effect_evidence_source": se_source,
            }
        )
    elif outcome == "completed":
        result_doc["external_success_evidence_refs"] = list(refs)
        result_doc["no_side_effects"] = False
        result_doc["side_effect_conclusion"] = SIDE_EFFECT_PRESENT

    task.result = result_doc
    task.stop_confirmed = bool(stop_confirmed)
    session.flush()

    effective_op_key = expected_op_key or operation_key
    effective_op_fp = expected_op_fp or operation_fingerprint
    if target == "failed":
        _run_transition(
            session,
            task,
            actor,
            event=event,
            target=target,
            ctx=ctx,
            expected_revision=expected_revision,
            extra={
                "side_effect_conclusion": se_conclusion,
                "side_effect_evidence_source": se_source,
                "side_effect_evidence_refs": list(se_refs),
            },
            now=timestamp,
        )
        _close_attempt(
            attempt,
            state="failed",
            now=timestamp,
            stop_confirmed=True,
            evidence_refs=refs,
            call_id=call_id,
            side_effect_conclusion=se_conclusion,
            side_effect_evidence_refs=se_refs,
            side_effect_evidence_source=se_source,
            side_effect_reconciled_by=se_reconciled_by,
            side_effect_reconciled_at=se_reconciled_at,
            side_effect_operation_key=effective_op_key,
            side_effect_operation_fingerprint=effective_op_fp,
        )
    elif target == "cancelled":
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event=event,
            target=target,
            ctx=ctx,
            expected_revision=expected_revision,
            extra={"side_effect_conclusion": se_conclusion},
            now=timestamp,
        )
        _close_attempt(
            attempt,
            state="cancelled",
            now=timestamp,
            stop_confirmed=True,
            evidence_refs=refs,
            call_id=call_id,
            side_effect_conclusion=se_conclusion,
            side_effect_evidence_refs=se_refs,
            side_effect_evidence_source=se_source,
            side_effect_reconciled_by=se_reconciled_by,
            side_effect_reconciled_at=se_reconciled_at,
            side_effect_operation_key=effective_op_key,
            side_effect_operation_fingerprint=effective_op_fp,
        )
    elif target == "timed_out":
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event=event,
            target=target,
            ctx=ctx,
            expected_revision=expected_revision,
            extra={"side_effect_conclusion": se_conclusion},
            now=timestamp,
        )
        _close_attempt(
            attempt,
            state="timed_out",
            now=timestamp,
            stop_confirmed=True,
            evidence_refs=refs,
            call_id=call_id,
            side_effect_conclusion=se_conclusion,
            side_effect_evidence_refs=se_refs,
            side_effect_evidence_source=se_source,
            side_effect_reconciled_by=se_reconciled_by,
            side_effect_reconciled_at=se_reconciled_at,
            side_effect_operation_key=effective_op_key,
            side_effect_operation_fingerprint=effective_op_fp,
        )
    else:
        if (
            outcome == "completed"
            and t73_attribute_attempt
            and t73_active_attempt is not None
        ):
            t73_active_attempt.side_effect_conclusion = SIDE_EFFECT_PRESENT
            t73_active_attempt.side_effect_evidence_refs = list(refs)
            t73_active_attempt.side_effect_evidence_source = t73_source
            t73_active_attempt.side_effect_reconciled_by = actor.principal_id
            t73_active_attempt.side_effect_reconciled_at = timestamp
            if effective_op_key is not None:
                t73_active_attempt.side_effect_operation_key = effective_op_key
            if effective_op_fp is not None:
                t73_active_attempt.side_effect_operation_fingerprint = (
                    effective_op_fp
                )
        _run_transition(
            session,
            task,
            actor,
            event=event,
            target=target,
            ctx=ctx,
            expected_revision=expected_revision,
            extra=(
                {"external_success_evidence_refs": list(refs)}
                if outcome == "completed"
                else None
            ),
            now=timestamp,
        )
        task.needs_human_origin = "unknown"
        session.flush()
        return task
    session.flush()
    return task


def replace_task_after_consumed_confirmation(
    session: Session,
    *,
    old_task_id: str,
    actor: GovernancePrincipal,
    idempotency_key: str,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Close an interrupted task whose confirmation was consumed and submit a replacement Task.

    Implements Design §5.2 for write interruptions after a single-use
    confirmation has already been consumed:
    1. Auto-requeue (T65) is strictly forbidden;
    2. Requires proven stopped + ``NONE`` side-effect evidence on the current
       attempt (fails closed if unproven or ``PRESENT``);
    3. Permanently closes the old task's execution eligibility (terminal
       ``cancelled``, grant invalidated, leases released, and releases the
       linked ``BusinessOperation`` writer slot as ``failed_no_side_effects``);
    4. Creates and links (``TaskDependency(type="supersedes")``) a new
       single-step Task reusing the original business operation key and content
       digest so all applicable gates (including fresh confirmation) are re-run.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    old_task, locked_operation = _load_task_in_lock_order(
        session, old_task_id, now=timestamp
    )
    _require_task_authority(
        session,
        actor,
        old_task,
        operation="replace_task_after_consumed_confirmation",
    )
    if not _has_consumed_confirmation(session, old_task):
        raise TaskError(
            "task_invalid_transition",
            "replacement flow requires a task whose single-use confirmation was consumed",
            context={"task_id": old_task.task_id},
        )
    if old_task.state not in {"failed", "needs_human"}:
        raise TaskError(
            "task_invalid_transition",
            "old task must be reconciled to failed or needs_human before replacement",
            context={"task_id": old_task.task_id, "state": old_task.state},
        )
    if expected_revision is not None and old_task.state_revision != expected_revision:
        raise TaskStateConflict(
            old_task.task_id,
            expected=expected_revision,
            actual=old_task.state_revision,
        )
    auth_live, auth_reason = is_task_auth_source_live(
        session, old_task, now=timestamp
    )
    if not auth_live:
        raise TaskError(
            "identity_unverified",
            "task authorization source is no longer valid",
            context={"reason": auth_reason or "revoked"},
        )

    current_attempt = _current_attempt(session, old_task)
    expected_op_key, expected_op_fp = _expected_operation_binding(
        old_task, locked_operation
    )
    conf_ref = (
        old_task.confirmation_ref
        if isinstance(old_task.confirmation_ref, Mapping)
        else {}
    )
    conf_id = conf_ref.get("confirmation_id")
    consumed_conf = (
        _confirmation_row(session, conf_id)
        if isinstance(conf_id, str) and conf_id
        else None
    )
    if (
        consumed_conf is None
        or consumed_conf.task_id != old_task.task_id
        or consumed_conf.consumed_at is None
    ):
        consumed_conf = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == old_task.task_id,
                TaskConfirmation.consumed_at.is_not(None),
            )
            .order_by(
                TaskConfirmation.consumed_at.desc(),
                TaskConfirmation.id.desc(),
            )
            .limit(1)
        )
    if consumed_conf is None or not consumed_conf.consumed_by_call_id:
        raise TaskError(
            "task_reconcile_evidence_missing",
            "consumed confirmation has no recorded consumed_by_call_id for replacement verification",
            context={"task_id": old_task.task_id},
        )
    expected_call_id = consumed_conf.consumed_by_call_id
    recorded_call_ids = (
        (old_task.result or {}).get("attempt_call_ids") or {}
    ).get(str(old_task.attempt))
    no_se_proven, effective_conclusion, fail_reason = (
        evaluate_current_attempt_no_side_effects(
            task_attempt_number=old_task.attempt,
            attempt_row=current_attempt,
            result_doc=old_task.result,
            expected_call_id=expected_call_id,
            recorded_call_ids=recorded_call_ids,
            expected_operation_key=expected_op_key,
            expected_operation_fingerprint=expected_op_fp,
        )
    )
    if not no_se_proven:
        raise TaskError(
            (
                "task_unsafe_retry_forbidden"
                if effective_conclusion == SIDE_EFFECT_PRESENT
                else "task_reconcile_evidence_missing"
            ),
            "cannot replace task without proven stop and NONE side-effect evidence",
            context={
                "task_id": old_task.task_id,
                "side_effect_conclusion": effective_conclusion,
                "reason": fail_reason,
            },
        )

    stop_refs = list(
        (current_attempt.side_effect_evidence_refs if current_attempt else None)
        or (current_attempt.evidence_refs if current_attempt else None)
        or (old_task.result or {}).get("stop_evidence_refs")
        or []
    )
    _validate_evidence_refs(stop_refs)

    _invalidate_grant(
        session, old_task, actor, reason_code="task_cancelled", now=timestamp
    )
    old_task.stop_confirmed = True
    old_task.result = {
        **dict(old_task.result or {}),
        "stop_confirmed": True,
        "stop_evidence_refs": stop_refs,
        "no_side_effects": True,
        "side_effects_reconciled": True,
        "side_effect_conclusion": SIDE_EFFECT_NONE,
    }
    session.flush()

    if old_task.state == "failed":
        esc_ctx = replace(
            _base_context(session, old_task, actor, now=timestamp),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session,
            old_task,
            actor,
            event="task.retry_exhausted",
            target="needs_human",
            ctx=esc_ctx,
            expected_revision=expected_revision,
            reason_code="task_unsafe_retry_forbidden",
            extra={"reason": "confirmation_consumed_replaced"},
            now=timestamp,
        )
        old_task.needs_human_origin = "failed"
        session.flush()

    close_ctx = replace(
        _base_context(session, old_task, actor, now=timestamp),
        stop_confirmed=True,
        stop_evidence=True,
        no_side_effects=True,
        side_effects_reconciled=True,
    )
    _run_transition(
        session,
        old_task,
        actor,
        event="human.stop_confirmed",
        target="cancelled",
        ctx=close_ctx,
        reason_code="task_unsafe_retry_forbidden",
        extra={"reason": "confirmation_consumed_replaced"},
        now=timestamp,
    )
    _release_task_leases(session, old_task.task_id, now=timestamp)

    if (
        locked_operation is not None
        and old_task.company_id is not None
        and locked_operation.active_writer_task_id == old_task.task_id
    ):
        from app.plans.service import release_operation_writer

        release_operation_writer(
            session,
            company_id=old_task.company_id,
            operation_id=locked_operation.id,
            task_id=old_task.task_id,
            outcome_status="failed_no_side_effects",
            reconciled=True,
            now=timestamp,
        )

    requester = resolve_principal(session, old_task.requester_principal_id)
    owner = resolve_principal(session, old_task.owner_principal_id or "")
    executor = resolve_principal(
        session,
        old_task.executor_principal_id or "",
        principal_type=old_task.executor_principal_type,
    )
    assignee = (
        resolve_principal(session, old_task.assignee_principal_id)
        if old_task.assignee_principal_id
        else executor
    )
    approver = (
        resolve_principal(session, old_task.approver_principal_id)
        if old_task.approver_principal_id
        else None
    )
    auth_source = extract_task_auth_source(old_task.result)
    original_call_role: str | None = None
    if locked_operation is not None:
        from app.plans.models import BusinessOperationTask

        original_call_role = (
            session.scalar(
                select(BusinessOperationTask.call_role)
                .where(
                    BusinessOperationTask.task_id == old_task.task_id,
                    BusinessOperationTask.operation_id == locked_operation.id,
                )
                .order_by(BusinessOperationTask.id.desc())
                .limit(1)
            )
            or "primary_write"
        )
    base_goal = dict(old_task.goal or {})
    if locked_operation is not None:
        # submit_task rebuilds the layered goal from business_operation_id.
        base_goal.pop("operation_binding", None)
        base_goal.pop("operation", None)
        for layered_key in (
            "operation_key",
            "operation_fingerprint",
            "call_role",
            "target_object_version",
            "verification_target",
            "verification_round",
        ):
            base_goal.pop(layered_key, None)

    new_task = submit_task(
        session,
        requester=requester,
        idempotency_key=idempotency_key,
        goal=base_goal,
        owner=owner,
        executor=executor,
        assignee=assignee,
        approver=approver,
        summary=old_task.summary,
        priority=old_task.priority,
        priority_authorized_by=old_task.priority_authorized_by,
        priority_rationale=old_task.priority_rationale,
        due_at=old_task.due_at,
        sla=dict(old_task.sla or {}),
        execution_mode=old_task.execution_mode,
        dispatch_mode=old_task.dispatch_mode,
        resource_scope=dict(old_task.resource_scope or {}),
        requested_capabilities=list(old_task.requested_capabilities or []),
        policy_set_id=old_task.policy_set_id or DEFAULT_POLICY_SET_ID,
        policy_version=old_task.policy_version,
        payload=dict(old_task.payload or {}),
        max_attempts=old_task.max_attempts,
        retry_budget=old_task.retry_budget_remaining,
        retry_safe=old_task.retry_safe,
        max_calls=old_task.max_calls,
        max_runtime_seconds=old_task.max_runtime_seconds,
        max_cost_units=old_task.max_cost_units,
        correlation_id=old_task.correlation_id,
        runtime_capabilities_verified=bool(
            (old_task.result or {}).get("runtime_capabilities_verified", False)
        ),
        auth_source=auth_source,
        business_operation_id=(
            locked_operation.id if locked_operation is not None else None
        ),
        business_content=(
            dict(locked_operation.canonical_content)
            if locked_operation is not None
            and isinstance(locked_operation.canonical_content, Mapping)
            else None
        ),
        call_role=original_call_role,
        now=timestamp,
    )

    session.add(
        TaskDependency(
            task_id=new_task.task_id,
            depends_on_task_id=old_task.task_id,
            type="supersedes",
        )
    )
    old_task.result = {
        **dict(old_task.result or {}),
        "superseded_by_task_id": new_task.task_id,
    }
    new_task.result = {
        **dict(new_task.result or {}),
        "supersedes_task_id": old_task.task_id,
    }
    session.flush()
    return new_task


def takeover_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    action: str,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    side_effects_reconciled: bool = False,
    side_effect_conclusion: str | None = None,
    call_id: str | None = None,
    capability: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Audited human takeover of a ``needs_human`` task (T59-T64).

    T59/T60 are refused when the state was entered from ``unknown`` or
    ``failed`` (F41): those grants are already revoked/terminal.  Redispatch
    (T61) needs stop evidence or a never-started proof plus a fresh grant, and
    never treats ``PRESENT`` side effects or a consumed confirmation as
    auto-redispatchable.
    """
    timestamp = now or _utcnow()
    _require_human(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="takeover_task",
            reason="company_scope_missing",
            message="isolated task cannot be taken over",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="takeover_task",
            reason="company_scope_mismatch",
            message="actor belongs to another company",
        )
    if task.state != "needs_human":
        raise TaskError(
            "task_invalid_transition",
            "takeover requires the needs_human state",
            context={"state": task.state},
        )
    if not (
        _is_privileged(actor, task)
        or actor.principal_id == task.owner_principal_id
    ):
        raise TaskError(
            "task_unauthorized_actor",
            "only the accountable owner or an identity manager may take over",
            context={"actor": actor.principal_id},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    ctx = _base_context(session, task, actor, now=timestamp)

    if action == "running":
        # C6: only T40/T35/T52 origins may resume the same attempt, and the
        # persisted attempt row must still be running.  Never default the
        # evidence to true.
        if task.needs_human_origin not in {
            "running",
            "dispatched",
            "cancel_requested",
        }:
            raise TaskError(
                "grant_revoked",
                "this needs_human origin cannot resume execution",
                context={"needs_human_origin": task.needs_human_origin},
            )
        if not ctx.same_attempt_running_evidence:
            raise TaskError(
                "evidence_missing",
                "no persisted evidence that the same attempt is still running",
                context={"attempt": task.attempt},
            )
        ctx = replace(
            ctx,
            needs_human_origin=task.needs_human_origin,
            same_attempt_running_evidence=True,
        )
        _run_transition(
            session,
            task,
            actor,
            event="human.takeover.running",
            target="running",
            ctx=ctx,
            expected_revision=expected_revision,
            now=timestamp,
        )
    elif action == "result_submitted":
        verification.validate_result_refs(result_ref, refs, require_result=True)
        # C6: only T45 (verification inconclusive) may submit a result for an
        # already-ended attempt.
        if task.needs_human_origin != "verifying":
            raise TaskError(
                "grant_revoked",
                "this needs_human origin cannot resume verification",
                context={"needs_human_origin": task.needs_human_origin},
            )
        # Validate the persisted attempt evidence *before* writing the new
        # result, otherwise the write itself would satisfy the check.
        ctx = _base_context(session, task, actor, now=timestamp)
        if not ctx.attempt_finished_pending_verification:
            raise TaskError(
                "evidence_missing",
                "no persisted evidence that the attempt ended pending verification",
                context={"attempt": task.attempt},
            )
        ctx = replace(
            ctx,
            needs_human_origin=task.needs_human_origin,
            attempt_finished_pending_verification=True,
            result_present=bool(result_ref),
            evidence_present=bool(refs),
        )
        _preview_transition(
            task,
            event="human.result.submitted",
            target="verifying",
            ctx=ctx,
            expected_revision=expected_revision,
        )
        task.result = {
            **dict(task.result or {}),
            "outcome": "completed",
            "result_ref": result_ref,
            "evidence_refs": list(refs),
        }
        session.flush()
        _run_transition(
            session,
            task,
            actor,
            event="human.result.submitted",
            target="verifying",
            ctx=ctx,
            expected_revision=expected_revision,
            now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task),
            state="verifying",
            now=timestamp,
            stop_confirmed=False,
            result_ref=result_ref,
            evidence_refs=refs,
        )
    elif action == "redispatch":
        # C5/S-19: attempt>=1 needs real stop evidence; an open attempt is
        # closed with that evidence *before* T61.  attempt=0 is the proof that
        # nothing was dispatched.  max_attempts is enforced honestly.
        if task.attempt >= 1 and not refs:
            raise TaskError(
                "stop_not_confirmed",
                "redispatch requires stop evidence (or a never-started proof)",
                context={"attempt": task.attempt},
            )
        if task.attempt >= task.max_attempts:
            raise TaskError(
                "retry_budget_exhausted",
                "the attempt budget is exhausted",
                context={"attempt": task.attempt, "max_attempts": task.max_attempts},
            )
        if _has_consumed_confirmation(session, task):
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "redispatch is forbidden after a single-use confirmation was consumed; use replacement flow",
                context={"task_id": task.task_id, "reason": "confirmation_consumed"},
            )
        current_attempt = _current_attempt(session, task)
        result_map = task.result if isinstance(task.result, Mapping) else {}
        has_present_side_effects = (
            result_map.get("reconcile_outcome") == "completed"
            or result_map.get("side_effect_conclusion") == SIDE_EFFECT_PRESENT
            or (
                current_attempt is not None
                and current_attempt.attempt_number == task.attempt
                and current_attempt.side_effect_conclusion == SIDE_EFFECT_PRESENT
            )
        )
        if has_present_side_effects:
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "redispatch is forbidden when side effects are PRESENT or external completion was recorded",
                context={
                    "attempt": task.attempt,
                    "side_effect_conclusion": SIDE_EFFECT_PRESENT,
                },
            )
        base = _base_context(session, task, actor, now=timestamp)
        explicit_none = (
            side_effect_conclusion is not None
            and normalize_side_effect_conclusion(side_effect_conclusion)
            == SIDE_EFFECT_NONE
            and bool(refs)
        )
        # P2-3: never treat side_effects_reconciled=True without explicit NONE
        # conclusion as no_side_effects=True.
        reconciled = bool(base.no_side_effects) or explicit_none
        if task.attempt >= 1 and not reconciled:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "redispatch requires reconciled no-side-effect evidence",
                context={"attempt": task.attempt},
            )
        if _has_open_attempt(session, task) and not reconciled:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "the open attempt must be stopped with reconciled side effects",
                context={"attempt": task.attempt},
            )
        recorded_call_ids = (
            (result_map.get("attempt_call_ids") or {}).get(str(task.attempt))
            if isinstance(result_map.get("attempt_call_ids"), Mapping)
            else None
        )
        distinct_calls = {
            c.strip()
            for c in (recorded_call_ids or ())
            if isinstance(c, str) and c.strip()
        }
        if task.attempt >= 1 and len(distinct_calls) > 1:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "redispatch cannot prove NONE across multiple calls in the same attempt",
                context={
                    "attempt": task.attempt,
                    "call_count": len(distinct_calls),
                },
            )
        effective_call_id: str | None = call_id
        if (
            current_attempt is not None
            and current_attempt.attempt_number == task.attempt
            and current_attempt.call_id is not None
        ):
            if call_id is not None and call_id != current_attempt.call_id:
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "redispatch call_id does not match the recorded attempt call_id",
                    context={
                        "expected_call_id": current_attempt.call_id,
                        "provided_call_id": call_id,
                    },
                )
            if base.no_side_effects:
                effective_call_id = current_attempt.call_id
            elif explicit_none:
                if call_id != current_attempt.call_id:
                    raise TaskError(
                        "task_reconcile_evidence_missing",
                        "NONE side-effect conclusion requires matching call_id",
                        context={
                            "expected_call_id": current_attempt.call_id,
                            "provided_call_id": call_id,
                        },
                    )
                effective_call_id = call_id
        _decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
        # F1: T61 must not requeue a task whose cumulative runtime already
        # exceeds the narrower of task/policy runtime -- it could never be
        # dispatched.  Fail closed in ``needs_human`` instead.
        exhausted = _requeue_would_exceed_runtime(
            session,
            task,
            max_runtime_seconds=clamp.max_runtime_seconds,
            now=timestamp,
        )
        if exhausted is not None:
            _revoke_unbound_grant(
                session, grant, reason_code="task_terminal", now=timestamp
            )
            raise TaskError(
                "budget_exceeded",
                "the task runtime budget is exhausted; redispatch is refused",
                context={
                    "task_max_runtime_seconds": clamp.max_runtime_seconds,
                    "elapsed_seconds": exhausted,
                },
            )
        preview = replace(
            base,
            stop_confirmed=bool(refs) or task.attempt == 0,
            stop_evidence=bool(refs),
            side_effects_reconciled=bool(reconciled),
            no_side_effects=bool(
                task.attempt == 0 or reconciled or base.no_side_effects
            ),
            active_attempt_unreconciled=False,
            fresh_decision_and_grant=True,
            old_grant_invalidated=True,
            decision_purpose="retry",
            decision_revision=int(_decision.decision_revision or 2),
            grant_id=grant.grant_id,
            grant_status="active",
            grant_task_matches=True,
            grant_revision_matches=True,
            grant_decision_matches=True,
            grant_attempt_matches=True,
            grant_unexpired=True,
            grant_scope_ok=True,
            retry_budget_remaining=task.retry_budget_remaining,
            gates_satisfied=(
                _live_confirmation_ref(session, task, now=timestamp) is not None
                or not bool(
                    (rule.constraints if rule else {}).get("required_confirmation")
                )
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool(
                    (rule.constraints if rule else {}).get("required_approval")
                )
            ),
        )
        try:
            _preview_transition(
                task,
                event="human.redispatch",
                target="queued",
                ctx=preview,
                expected_revision=expected_revision,
            )
            if refs:
                human_source = derive_trusted_evidence_source(
                    actor, prefix="human_reconciler"
                )
                _close_attempt(
                    _current_attempt(session, task),
                    state="cancelled",
                    now=timestamp,
                    stop_confirmed=True,
                    evidence_refs=refs,
                    call_id=effective_call_id,
                    side_effect_conclusion=(
                        SIDE_EFFECT_NONE if reconciled else SIDE_EFFECT_UNKNOWN
                    ),
                    side_effect_evidence_refs=(refs if reconciled else ()),
                    side_effect_evidence_source=(human_source if reconciled else None),
                    side_effect_reconciled_by=(
                        actor.principal_id if reconciled else None
                    ),
                    side_effect_reconciled_at=(timestamp if reconciled else None),
                )
            task.result = {
                **dict(task.result or {}),
                "stop_confirmed": bool(refs) or task.attempt == 0,
                "stop_evidence_refs": list(refs) if refs else [],
                "no_side_effects": bool(task.attempt == 0 or reconciled),
                "side_effects_reconciled": bool(reconciled),
                "side_effect_conclusion": (
                    SIDE_EFFECT_NONE
                    if (task.attempt == 0 or reconciled)
                    else SIDE_EFFECT_UNKNOWN
                ),
            }
            task.stop_confirmed = bool(refs) or task.attempt == 0
            session.flush()
        except TaskError:
            _revoke_unbound_grant(
                session,
                grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        previous_authority = (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
        )
        _apply_budget_clamp(task, clamp)
        task.decision_id = _decision.decision_id
        task.decision_revision = _decision.decision_revision
        task.decision_type = _decision.decision_type
        task.decision_purpose = "retry"
        if rule is not None:
            task.policy_set_id = rule.policy_set_id
            task.policy_version = rule.policy_version
            task.policy_content_hash = rule.policy_content_hash
        task.grant_id = grant.grant_id
        task.grant_status = grant.status
        try:
            _run_transition(
                session,
                task,
                actor,
                event="human.redispatch",
                target="queued",
                ctx=preview,
                expected_revision=expected_revision,
                now=timestamp,
            )
        except TaskError:
            (
                task.decision_id,
                task.decision_revision,
                task.decision_type,
                task.decision_purpose,
                task.policy_set_id,
                task.policy_version,
                task.policy_content_hash,
                task.grant_id,
                task.grant_status,
                task.max_calls,
                task.max_runtime_seconds,
                task.max_cost_units,
            ) = previous_authority
            session.flush()
            _revoke_unbound_grant(
                session,
                grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        _release_task_leases(session, task.task_id, now=timestamp)
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
        }
        session.flush()
    elif action == "authorization_revoked":
        if task.attempt >= 1 and not refs:
            raise TaskError(
                "stop_not_confirmed",
                "revoking authorization requires stop evidence for an opened attempt",
                context={"attempt": task.attempt},
            )
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="cancelled",
                now=timestamp,
                evidence_refs=refs,
            )
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            stop_confirmed=bool(refs) or task.attempt == 0,
            stop_evidence=bool(refs),
            authorization_revoked=True,
        )
        task.stop_confirmed = bool(refs) or task.attempt == 0
        if refs:
            task.result = {
                **dict(task.result or {}),
                "stop_confirmed": True,
                "stop_evidence_refs": list(refs),
            }
        session.flush()
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event="human.authorization_revoked",
            target="denied",
            ctx=ctx,
            expected_revision=expected_revision,
            now=timestamp,
        )
        _release_task_leases(session, task.task_id, now=timestamp)
    elif action == "stop_confirmed":
        refs = _validate_evidence_refs(refs)
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "cancelled",
            "stop_confirmed": True,
            "stop_evidence_refs": list(refs),
        }
        session.flush()
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            stop_confirmed=True,
            stop_evidence=True,
        )
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event="human.stop_confirmed",
            target="cancelled",
            ctx=ctx,
            expected_revision=expected_revision,
            now=timestamp,
        )
        _release_task_leases(session, task.task_id, now=timestamp)
        _close_attempt(
            _current_attempt(session, task),
            state="cancelled",
            now=timestamp,
            stop_confirmed=True,
            evidence_refs=refs,
        )
    elif action == "declared_failed":
        if task.attempt < 1:
            raise TaskError(
                "task_attempt_missing",
                "an attempt=0 human failure must be registered as cancelled/denied",
                context={"attempt": task.attempt},
            )
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="failed",
                now=timestamp,
                evidence_refs=refs,
            )
        else:
            attempt = _current_attempt(session, task)
            if attempt is not None and attempt.ended_at is None:
                _close_attempt(
                    attempt,
                    state="failed",
                    now=timestamp,
                    stop_confirmed=False,
                )
        _invalidate_grant(
            session, task, actor, reason_code="attempt_failed", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event="human.declared_failed",
            target="failed",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="evidence_missing",
            now=timestamp,
        )
        _release_task_leases(session, task.task_id, now=timestamp)
    else:
        raise TaskError(
            "required_input_missing",
            f"unknown takeover action {action!r}",
            context={"action": action},
        )
    session.flush()
    return task
