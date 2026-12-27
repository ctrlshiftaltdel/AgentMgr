"""Task retry, reconciliation, and human takeover recovery flows."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime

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
from app.tasks.auth_source import is_task_auth_source_live
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _base_context,
    _close_attempt_with_stop,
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
            context={"decision_type": decision.decision_type},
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

    Retry requires ``attempt >= 1``, a remaining budget and a **fresh**
    decision/grant; the budget is decremented exactly once.  An unsafe action,
    an exhausted budget or a task that never started goes to ``needs_human``
    (T70) instead of being replayed.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.state != "failed":
        raise TaskError(
            "task_invalid_transition",
            "only a failed task can be retried",
            context={"state": task.state},
        )
    _require_task_authority(session, actor, task, operation="retry_task")
    retryable = task.retry_safe if action_safely_retryable is None else action_safely_retryable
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
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code="retry_budget_exhausted", now=timestamp,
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
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code=(
                "task_unsafe_retry_forbidden" if not retryable else "retry_budget_exhausted"
            ),
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    # C7: only a reconciled failure may be replayed.  A failure without
    # persisted reconciliation evidence escalates to a human instead of issuing
    # a new decision/grant.
    base_ctx = _base_context(
        session, task, actor, now=timestamp, safely_retryable=retryable
    )
    if not base_ctx.no_side_effects:
        ctx = replace(
            base_ctx,
            retry_exhausted=True,
            escalation_justified=True,
        )
        _run_transition(
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code="task_reconcile_evidence_missing", now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    try:
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code, f"retry authorisation refused: {exc.reason_code}",
            context=exc.context,
        ) from exc

    # F1: the task runtime cap is cumulative.  A requeue that already exceeds
    # the (still narrower of task/policy) cap could never be dispatched, so
    # escalate to a human instead of leaving an undispatachable queued row.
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
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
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
    # C7 derivation: the retry gate above already required persisted
    # no-side-effect/reconciliation evidence, so the stored reconciliation fact
    # is derived from it instead of being asserted unconditionally.
    reconciled = bool(base_ctx.side_effects_reconciled) or bool(base_ctx.no_side_effects)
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
            task, event="task.retry_authorized", target="queued",
            ctx=ctx, expected_revision=expected_revision,
        )
    except TaskError:
        _revoke_unbound_grant(
            session,
            grant,
            reason_code="task_terminal",
            now=timestamp,
        )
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
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "no_side_effects": bool(base_ctx.no_side_effects),
        "side_effects_reconciled": reconciled,
    }
    # No flush here: binding an active grant while the task is still ``failed``
    # would violate terminal_state_grant_invalidated.  The state change and the
    # grant binding must reach the database in the same UPDATE.
    try:
        _run_transition(
            session, task, actor, event="task.retry_authorized", target="queued",
            ctx=ctx,
            expected_revision=expected_revision,
            extra={"retry_budget_remaining": task.retry_budget_remaining},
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
        session.flush()
        _revoke_unbound_grant(
            session, grant, reason_code="task_terminal",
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
    capability: str | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Resolve an ``unknown`` task; never resume execution directly.

    * ``not_found`` (T71) requires ``attempt = 0``, explicit no-side-effect
      evidence and a fresh decision + grant;
    * ``failed`` (T55) / ``stopped`` (T56) / ``timed_out`` (T58) require stop
      evidence;
    * ``unresolved`` (T57) / ``running`` (T72) / ``completed`` (T73) go to
      ``needs_human`` -- a revoked grant never resumes running/verifying.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="reconcile_task",
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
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
    if outcome in {"failed", "stopped", "timed_out"}:
        if not stop_confirmed or not refs:
            raise TaskError(
                "stop_not_confirmed" if not stop_confirmed else "evidence_missing",
                "reconciliation terminal facts require stop evidence",
                context={"outcome": outcome},
            )
    elif outcome == "not_found":
        if task.attempt != 0:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "T71 is only valid when no attempt ever started",
                context={"attempt": task.attempt},
            )
        if not no_side_effect_evidence:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "not_found requires explicit no-side-effect evidence",
                context={"outcome": outcome},
            )
    elif outcome not in {"unresolved", "running", "completed"}:
        raise TaskError(
            "required_input_missing",
            f"unknown reconciliation outcome {outcome!r}",
            context={"outcome": outcome},
        )

    base_ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(refs) if stop_confirmed else False,
        no_side_effect_evidence=no_side_effect_evidence,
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
            task, event="reconcile.not_found", target="queued", ctx=ctx,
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
                or not bool((rule.constraints if rule else {}).get("required_confirmation"))
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_approval"))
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
            # T71 only proceeds on explicit no-side-effect evidence, so the
            # reconciliation fact is derived from that evidence.
            "side_effects_reconciled": bool(no_side_effect_evidence),
        }
        # Bind and transition in one flush: an active grant on ``unknown`` is
        # forbidden by unknown_state_grant_revoked.
        try:
            _run_transition(
                session, task, actor, event="reconcile.not_found", target="queued",
                ctx=ctx, expected_revision=expected_revision,
                extra={"decision_id": decision.decision_id}, now=timestamp,
            )
        except TaskError:
            # Restore before revoking: ``revoke_grant`` flushes, and an
            # ``unknown`` row bound to the new active grant would violate
            # unknown_state_grant_revoked.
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
                session, grant, reason_code="task_terminal",
                now=timestamp,
            )
            raise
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
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    task.result = {
        **dict(task.result or {}),
        "no_side_effect_evidence": bool(no_side_effect_evidence),
        "reconcile_outcome": outcome,
        "evidence_refs": list(refs),
        "stop_confirmed": bool(stop_confirmed),
        "stop_evidence_refs": list(refs) if stop_confirmed else [],
    }
    task.stop_confirmed = bool(stop_confirmed)
    session.flush()

    if target == "failed":
        _run_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="failed", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    elif target == "cancelled":
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _run_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="cancelled", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    elif target == "timed_out":
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _run_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="timed_out", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    else:
        _run_transition(
            session, task, actor, event=event, target=target, ctx=ctx,
            expected_revision=expected_revision, now=timestamp,
        )
        task.needs_human_origin = "unknown"
        session.flush()
        return task
    session.flush()
    return task

def takeover_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    action: str,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    side_effects_reconciled: bool = False,
    capability: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Audited human takeover of a ``needs_human`` task (T59-T64).

    T59/T60 are refused when the state was entered from ``unknown`` or
    ``failed`` (F41): those grants are already revoked/terminal.  Redispatch
    (T61) needs stop evidence or a never-started proof plus a fresh grant.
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
    if not (_is_privileged(actor, task) or actor.principal_id == task.owner_principal_id):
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
        if task.needs_human_origin not in {"running", "dispatched", "cancel_requested"}:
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
            session, task, actor, event="human.takeover.running", target="running",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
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
            task, event="human.result.submitted", target="verifying", ctx=ctx,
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
            session, task, actor, event="human.result.submitted",
            target="verifying", ctx=ctx, expected_revision=expected_revision,
            now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="verifying", now=timestamp,
            stop_confirmed=False, result_ref=result_ref, evidence_refs=refs,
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
        base = _base_context(session, task, actor, now=timestamp)
        # T61 must derive reconciliation from persisted (or explicitly
        # supplied and validated) evidence -- never from a hardcoded True.
        reconciled = side_effects_reconciled is True or base.side_effects_reconciled
        if task.attempt >= 1 and not reconciled:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "redispatch requires reconciled side effects",
                context={"attempt": task.attempt},
            )
        if _has_open_attempt(session, task) and not reconciled:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "the open attempt must be stopped with reconciled side effects",
                context={"attempt": task.attempt},
            )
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
            no_side_effects=bool(task.attempt == 0 or reconciled or base.no_side_effects),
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
                or not bool((rule.constraints if rule else {}).get("required_confirmation"))
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_approval"))
            ),
        )
        try:
            _preview_transition(
                task, event="human.redispatch", target="queued", ctx=preview,
                expected_revision=expected_revision,
            )
        except TaskError:
            _revoke_unbound_grant(
                session, grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="cancelled",
                now=timestamp,
                evidence_refs=refs,
            )
        task.result = {
            **dict(task.result or {}),
            "stop_confirmed": bool(refs) or task.attempt == 0,
            "stop_evidence_refs": list(refs) if refs else [],
            "side_effects_reconciled": bool(reconciled),
        }
        task.stop_confirmed = bool(refs) or task.attempt == 0
        session.flush()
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
                session, task, actor, event="human.redispatch", target="queued",
                ctx=preview, expected_revision=expected_revision, now=timestamp,
            )
        except TaskError:
            # Restore before revoking: ``revoke_grant`` flushes, and a
            # ``needs_human`` row bound to the new active grant is an orphan.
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
                session, grant,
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
            session, task, actor, event="human.authorization_revoked",
            target="denied", ctx=ctx, expected_revision=expected_revision,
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
            session, task, actor, event="human.stop_confirmed", target="cancelled",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _release_task_leases(session, task.task_id, now=timestamp)
        _close_attempt(
            _current_attempt(session, task), state="cancelled", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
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
            session, task, actor, event="human.declared_failed", target="failed",
            ctx=ctx, expected_revision=expected_revision,
            reason_code="evidence_missing", now=timestamp,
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
