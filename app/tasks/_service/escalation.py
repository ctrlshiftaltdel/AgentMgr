"""Task escalation, clarification, denial, deadline/evidence handling, and owner account escalation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.pdp import DEFAULT_POLICY_SET_ID, EvaluationRequest, evaluate
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    is_system_recovery_principal,
    resolve_principal,
)
from app.tasks import verification
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import OwnerError, TaskError
from app.tasks.models import Task, TaskConfirmation, TaskLease
from app.tasks.state_machine import is_terminal
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _approval_document,
    _base_context,
    _decision_record,
    _has_open_attempt,
    _invalidate_grant,
    _live_approval_ref,
    _live_confirmation_ref,
    _owner_escalation_document,
    _validate_evidence_refs,
)
from app.tasks._service.core import (
    _ESCALATABLE_STATES,
    _EVIDENCE_NEVER_STARTED,
    _apply_budget_clamp,
    _assert_execution_lease,
    _assert_lease,
    _close_attempt,
    _current_attempt,
    _is_participant,
    _is_privileged,
    _load_task,
    _normalized_scope,
    _owner_status,
    _preview_transition,
    _record_completeness,
    _release_task_leases,
    _requeue_would_exceed_runtime,
    _require_actor,
    _require_execution_producer,
    _require_task_authority,
    _revoke_unbound_grant,
    _rfc3339,
    _run_transition,
    _to_utc,
    _utcnow,
)
from app.tasks._service.evaluation import _apply_decision
from app.tasks._service.recovery import _fresh_retry_decision

def escalate_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    evidence_refs: Sequence[str] = (),
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T10/T14/T18/T22/T26/T35/T40/T52: hand the task to a human.

    The origin is recorded exactly as the source state so T59 can later require
    a running/dispatched/cancel_requested origin and T60 a verifying origin.
    """
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=(worker_id is not None or fencing_token is not None),
        operation="escalate_task",
    )
    leases_to_release: list[TaskLease] = []
    if worker_id is not None or fencing_token is not None:
        _assert_execution_lease(
            session,
            task,
            actor=actor,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=now,
            require_lease=True,
        )
    elif (
        task.dispatch_mode == "online"
        or task.execution_mode in {"managed_execution", "governed_resource_access"}
    ):
        is_recovery = is_system_recovery_principal(
            actor, company_id=task.company_id
        )
        if not is_recovery and task.state in {
            "dispatched",
            "running",
            "cancel_requested",
        }:
            _assert_execution_lease(
                session,
                task,
                actor=actor,
                worker_id=worker_id,
                fencing_token=fencing_token,
                now=now,
                require_lease=True,
            )
        elif task.state == "queued":
            unreleased_leases = list(
                session.scalars(
                    select(TaskLease)
                    .where(
                        TaskLease.task_id == task.task_id,
                        TaskLease.released_at.is_(None),
                    )
                    .order_by(TaskLease.id.desc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            now_utc = _to_utc(now) if now is not None else _utcnow()
            if not is_recovery and any(
                _to_utc(lease.lease_expires_at) > now_utc  # type: ignore[operator]
                for lease in unreleased_leases
            ):
                _assert_execution_lease(
                    session,
                    task,
                    actor=actor,
                    worker_id=worker_id,
                    fencing_token=fencing_token,
                    now=now,
                    require_lease=True,
                )
            leases_to_release = unreleased_leases
    timestamp = now or _utcnow()
    if is_terminal(task.state) or task.state not in _ESCALATABLE_STATES:
        raise TaskError(
            "task_invalid_transition",
            f"escalation is not available from {task.state!r}",
            context={"state": task.state},
        )
    if not reason_code:
        raise TaskError(
            "required_input_missing",
            "an escalation reason code is required",
            context={"field": "reason_code"},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    previous = task.state
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        escalation_justified=True,
    )
    # Validate revision and transition guards before releasing any queued
    # worker leases or invalidating the grant so a rejected call never mutates
    # live lease or authority state.
    _preview_transition(
        task,
        event="human.escalation_required",
        target="needs_human",
        ctx=ctx,
        expected_revision=expected_revision,
    )
    if leases_to_release:
        now_utc = _to_utc(timestamp)
        for stale_lease in leases_to_release:
            stale_lease.released_at = max(now_utc, _to_utc(stale_lease.acquired_at))  # type: ignore[type-var]
        session.flush()
    # T40/T35/T52 retain the possibility of T59: the grant must stay usable
    # (active/consumed) for the same attempt.  Pre-execution escalation has no
    # such recovery path, so its grant is invalidated.
    if previous in {"queued"}:
        _invalidate_grant(
            session, task, actor, reason_code=reason_code, now=timestamp
        )
    _run_transition(
        session,
        task,
        actor,
        event="human.escalation_required",
        target="needs_human",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        extra={"evidence_refs": list(refs)} if refs else None,
        now=timestamp,
    )
    task.needs_human_origin = previous
    if task.owner_account_status != "active" and task.owner_escalation is None:
        task.owner_escalation = _owner_escalation_document(
            task,
            status=task.owner_account_status,
            now=timestamp,
            reason_code=reason_code,
        )
    session.flush()
    return task

def provide_clarification(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    provided_inputs: Sequence[str] | None = None,
    resource_scope: Mapping[str, Any] | None = None,
    payload: Mapping[str, Any] | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T11: the missing inputs were supplied; re-run the PDP."""
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state != "awaiting_clarification":
        raise TaskError(
            "task_invalid_transition",
            "clarification is only accepted in awaiting_clarification",
            context={"state": task.state},
        )
    required = set((task.goal or {}).get("required_inputs") or ())
    supplied = {str(item) for item in (provided_inputs or ())}
    missing = tuple(sorted(required - supplied))
    if missing:
        raise TaskError(
            "required_input_missing",
            "the clarification did not supply every required input",
            context={"missing_inputs": list(missing)},
        )
    contract = resolve_task_contract(session, task)
    if resource_scope is not None:
        scope = _normalized_scope(resource_scope)
        task.resource_scope = scope
        base_payload = (
            dict(payload)
            if payload is not None
            else {
                **dict(task.payload or {}),
                "resource_scope": scope,
            }
        )
        task.payload = base_payload
        task.payload_hash = payload_hash(base_payload)
    elif payload is not None:
        task.payload = dict(payload)
        task.payload_hash = payload_hash(dict(payload))
    task.result = {
        **dict(task.result or {}),
        "inputs_satisfied": True,
        "missing_inputs": [],
    }
    task.record_completeness, task.incomplete_reason = _record_completeness(task)
    task.incomplete_reason = None if task.record_completeness == "complete" else task.incomplete_reason
    session.flush()
    record = _decision_record(session, task)
    if record is None:
        raise TaskError(
            "required_input_missing",
            "an evaluated decision is required before clarification",
            context={"field": "decision_id"},
        )
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=(task.requested_capabilities or [""])[0],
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
            confirmation_ref=task.confirmation_ref,
            approval_ref=_approval_document(task),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
            decision_purpose="initial_execution",
            supersedes_decision_id=record.decision_id,
        ),
        now=timestamp,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    _apply_decision(
        session,
        task,
        actor,
        decision,
        from_state="awaiting_clarification",
        now=timestamp,
        runtime_capabilities_verified=bool(
            (task.result or {}).get("runtime_capabilities_verified", False)
        ),
    )
    return task

def deny_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    evidence_refs: Sequence[str] = (),
    side_effects_reconciled: bool | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T12/T25: withdraw authority for an awaiting-clarification or queued task.

    ``side_effects_reconciled`` is never asserted by the service: it is derived
    from persisted reconciliation evidence, an explicit caller fact, or the
    structural "no attempt was ever opened" proof.  A denial therefore cannot
    fabricate a clean boundary.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state not in {"awaiting_clarification", "queued"}:
        raise TaskError(
            "task_invalid_transition",
            f"denial is not a defined edge from {task.state!r}",
            context={"state": task.state},
        )
    if not reason_code:
        raise TaskError(
            "required_input_missing",
            "a denial reason code is required",
            context={"field": "reason_code"},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    previous_state = task.state
    persisted = dict(task.result or {})
    never_started = task.attempt == 0 and not _has_open_attempt(session, task)
    reconciled = bool(
        side_effects_reconciled is True
        or persisted.get("side_effects_reconciled")
        or persisted.get("no_side_effects")
        or never_started
    )
    ctx = _base_context(session, task, actor, now=timestamp)
    if previous_state == "awaiting_clarification":
        ctx = replace(ctx, decision_type="deny")
    else:
        ctx = replace(ctx, decision_invalidated=True)
    # Validate the edge before mutating: a denial rejection must not leave
    # ``stop_confirmed``/result facts (or a revoked grant) behind.
    _preview_transition(
        task, event="governance.denied", target="denied", ctx=ctx,
        expected_revision=expected_revision,
    )
    previous_result = dict(task.result or {})
    previous_stop = task.stop_confirmed
    try:
        # A denial withdraws the task's authority, which is a confirmed stop of
        # the *task* (the database requires it for denied-after-attempt).  The
        # side-effect fact stays honest.
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "stop_confirmed": True,
            "stop_evidence_refs": list(refs) or [_EVIDENCE_NEVER_STARTED],
            "no_side_effects": bool(reconciled),
            "side_effects_reconciled": bool(reconciled),
        }
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event="governance.denied",
            target="denied",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code=reason_code,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        task.stop_confirmed = previous_stop
        raise
    return task

def dispatch_deadline_exceeded(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str],
    no_side_effects_evidence: bool = False,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T34: a dispatched submission window closed with verified no side effects.

    T34 is a "nothing was accepted" claim, so its authority is never a boolean a
    caller may simply assert:

    * **Managed Execution** is inside the runtime adapter.  Only the producer
      that holds the *current* lease and fencing token (or a privileged
      recovery writer that acquired a fresh one) may declare the submission
      window closed without acceptance -- a stale worker is refused;
    * **Governed Resource Access / Online** execution shares ``TaskLease`` and
      monotonic ``fencing_token`` enforcement via ``_assert_execution_lease``
      and additionally requires explicit ``no_side_effects_evidence``;
    * **Advisory** background execution is client-driven without a worker
      lease, so the bound execution producer (or service/runtime) must supply
      explicit ``no_side_effects_evidence``.
    """
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="dispatch_deadline_exceeded",
    )
    if not _is_privileged(actor, task):
        _require_execution_producer(
            session, actor, task, operation="dispatch_deadline_exceeded"
        )
    if task.state != "dispatched":
        raise TaskError(
            "task_invalid_transition",
            "dispatch deadline expiry requires the dispatched state",
            context={"state": task.state},
        )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )
    timestamp = now or _utcnow()
    if task.execution_mode != "managed_execution" and no_side_effects_evidence is not True:
        raise TaskError(
            "task_reconcile_evidence_missing",
            "a dispatch deadline needs verified no-side-effect evidence",
            context={"outcome": "deadline_exceeded"},
        )
    refs = _validate_evidence_refs(evidence_refs)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        deadline_passed=True,
        no_side_effects=True,
        stop_confirmed=True,
        stop_evidence=True,
    )
    _preview_transition(
        task, event="dispatch.deadline_exceeded", target="timed_out", ctx=ctx,
        expected_revision=expected_revision,
    )
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "timed_out",
        "stop_confirmed": True,
        "stop_evidence_refs": list(refs),
        "no_side_effects": True,
        "side_effects_reconciled": True,
        "no_side_effect_evidence": True,
    }
    session.flush()
    _invalidate_grant(session, task, actor, reason_code="task_terminal", now=timestamp)
    _run_transition(
        session,
        task,
        actor,
        event="dispatch.deadline_exceeded",
        target="timed_out",
        ctx=replace(ctx, state_revision=task.state_revision),
        expected_revision=expected_revision,
        reason_code="dispatch_deadline_exceeded",
        extra={"evidence_refs": list(refs)},
        now=timestamp,
    )
    _close_attempt(
        _current_attempt(session, task),
        state="timed_out",
        now=timestamp,
        stop_confirmed=True,
        evidence_refs=refs,
    )
    session.flush()
    return task

def evidence_unavailable(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str] = (),
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T46: the evidence source is unavailable while verifying -> unknown."""
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=(worker_id is not None or fencing_token is not None),
        operation="evidence_unavailable",
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )
    timestamp = now or _utcnow()
    if task.state != "verifying":
        raise TaskError(
            "task_invalid_transition",
            "evidence unavailability requires the verifying state",
            context={"state": task.state},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        evidence_unavailable=True,
    )
    # Validate before mutating: a rejected T46 must leave no partial evidence
    # fact behind (a caller that catches and commits would otherwise keep it).
    _preview_transition(
        task, event="verification.evidence_unavailable", target="unknown",
        ctx=ctx, expected_revision=expected_revision,
    )
    previous_result = dict(task.result or {})
    try:
        task.result = {
            **dict(task.result or {}),
            "evidence_unavailable": True,
            "evidence_refs": list(refs),
        }
        _invalidate_grant(
            session, task, actor, reason_code="execution_evidence_lost", now=timestamp
        )
        _run_transition(
            session,
            task,
            actor,
            event="verification.evidence_unavailable",
            target="unknown",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="evidence_missing",
            extra={"evidence_refs": list(refs)} if refs else None,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        raise
    return task

def revoke_approval(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Revoke a recorded approval and re-close the gated task.

    From ``awaiting_approval`` this is T20 (denied); from
    ``awaiting_confirmation`` (e.g. under approve-then-confirm) this is T16
    (denied, expiring any open confirmations); from ``queued`` it is T25
    (authority withdrawn before dispatch, revoking grant and releasing leases).
    An approval that already authorised execution cannot be silently revoked:
    the caller must stop/reconcile first.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state not in {"awaiting_approval", "awaiting_confirmation", "queued"}:
        raise TaskError(
            "task_invalid_transition",
            "approval revocation requires awaiting_approval, awaiting_confirmation or queued",
            context={"state": task.state},
        )
    approval = dict(task.approval_ref or {})
    if not approval:
        raise TaskError(
            "approval_missing",
            "the task has no recorded approval",
            context={"task_id": task.task_id},
        )
    approval.update(
        {
            "decision": "revoked",
            "revoked_at": _rfc3339(timestamp),
            "revoked_by_principal_id": actor.principal_id,
            "revocation_reason": reason_code,
        }
    )
    task.approval_ref = approval
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "stop_confirmed": True,
        "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
        "no_side_effects": True,
        "side_effects_reconciled": True,
    }
    if task.state in {"awaiting_confirmation", "queued"}:
        open_confirmations = list(
            session.scalars(
                select(TaskConfirmation)
                .where(
                    TaskConfirmation.task_id == task.task_id,
                    TaskConfirmation.status.in_(("pending", "satisfied")),
                )
                .with_for_update()
            )
        )
        for conf_row in open_confirmations:
            conf_row.status = "expired"
    session.flush()
    ctx = _base_context(session, task, actor, now=timestamp)
    if task.state == "awaiting_approval":
        ctx = replace(ctx, approval_invalid=True)
        event = "approval.rejected"
    elif task.state == "awaiting_confirmation":
        ctx = replace(ctx, confirmation_invalid=True)
        event = "confirmation.rejected"
    else:
        ctx = replace(ctx, decision_invalidated=True)
        event = "governance.denied"
    _invalidate_grant(
        session, task, actor, reason_code="task_terminal", now=timestamp
    )
    if task.state == "queued":
        _release_task_leases(session, task.task_id, now=timestamp)
    _run_transition(
        session,
        task,
        actor,
        event=event,
        target="denied",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        now=timestamp,
    )
    return task

def escalate_owner_account(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    status: str,
    reason_code: str = "accountable_owner_inactive",
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record owner escalation and hand an active task to a human (T26).

    The owner snapshot is written in the same UPDATE as the ``needs_human``
    transition, so the active-state owner constraint is never violated.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if is_terminal(task.state) or task.state not in _ESCALATABLE_STATES:
        raise TaskError(
            "task_invalid_transition",
            f"owner escalation is not a defined edge from {task.state!r}",
            context={"state": task.state},
        )
    if status not in {"active", "disabled", "unbound", "unknown"}:
        # ``_owner_status`` reports a missing employee as ``unresolved``; the
        # persisted vocabulary is the DB-checked ``unknown``.
        status = "unknown"
    previous = task.state
    # The active-state owner constraint is satisfied only when the snapshot
    # write and the ``needs_human`` transition share the same UPDATE, so the
    # edge is proven first and nothing is written on a rejection.
    with session.no_autoflush:
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            escalation_justified=True,
            owner_active=False,
            owner_escalation_present=True,
        )
    _preview_transition(
        task, event="human.escalation_required", target="needs_human", ctx=ctx,
        expected_revision=expected_revision,
    )
    if task.state in {"queued", "dispatched", "running"}:
        _invalidate_grant(
            session, task, actor, reason_code=reason_code, now=timestamp
        )
    task.owner_account_status = status
    task.owner_escalation = _owner_escalation_document(
        task, status=status, now=timestamp, reason_code=reason_code
    )
    _run_transition(
        session,
        task,
        actor,
        event="human.escalation_required",
        target="needs_human",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        now=timestamp,
    )
    task.needs_human_origin = previous
    session.flush()
    return task

def resolve_owner_escalation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    owner: GovernancePrincipal,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Assign a new active owner and resume a pre-execution owner escalation.

    An owner-disabled escalation otherwise has no exit: ``needs_human`` has no
    generic "assign owner" edge, and T61 needs ``owner_active`` to pass.  This
    service path validates the new owner, re-evaluates a fresh decision/grant
    and requeues through T61 -- the same guards as a human redispatch.  It is
    restricted to tasks that never opened an attempt; a task with an opened
    attempt must be stopped/reconciled first.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state != "needs_human":
        raise TaskError(
            "task_invalid_transition",
            "owner escalation can only be resolved in needs_human",
            context={"state": task.state},
        )
    if task.owner_escalation is None:
        raise TaskError(
            "accountable_owner_missing",
            "the task has no owner escalation to resolve",
            context={"task_id": task.task_id},
        )
    _require_actor(owner)
    if owner.principal_type != "person":
        raise OwnerError(
            "accountable_owner_unresolved",
            "the accountable owner must be a person",
            context={"principal_type": owner.principal_type},
        )
    owner_status = _owner_status(session, owner)
    if owner_status != "active":
        raise TaskError(
            "task_owner_inactive",
            "the new accountable owner is not active",
            context={"owner": owner.principal_id, "owner_account_status": owner_status},
        )
    if task.attempt != 0 or _has_open_attempt(session, task):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "stop and reconcile the attempt before resolving the escalation",
            context={"attempt": task.attempt},
        )
    base = _base_context(session, task, actor, now=timestamp)
    capability = (task.requested_capabilities or [None])[0]
    try:
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"retry authorisation refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    # F1: a T61 requeue must be dispatchable; answer the escalation by hand
    # (still needs_human) rather than queueing a task the worker can never run.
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
            "the task runtime budget is exhausted; the escalation cannot requeue",
            context={
                "task_max_runtime_seconds": clamp.max_runtime_seconds,
                "elapsed_seconds": exhausted,
            },
        )
    ctx = replace(
        base,
        owner_resolved=True,
        owner_active=True,
        owner_escalation_present=False,
        no_side_effects=True,
        active_attempt_unreconciled=False,
        fresh_decision_and_grant=True,
        old_grant_invalidated=True,
        decision_purpose="retry",
        decision_revision=int(decision.decision_revision or 2),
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
            task, event="human.redispatch", target="queued", ctx=ctx,
            expected_revision=expected_revision,
        )
    except TaskError:
        _revoke_unbound_grant(
            session, grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise
    previous_owner = (
        task.owner_principal_id,
        task.owner_employee_id,
        task.owner_account_status,
        dict(task.owner_escalation) if task.owner_escalation else None,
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
        dict(task.result or {}),
    )
    task.owner_principal_id = owner.principal_id
    task.owner_employee_id = owner.employee_id
    task.owner_account_status = owner_status
    task.owner_escalation = None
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
    task.result = {**dict(task.result or {}), "outcome": "none"}
    try:
        _run_transition(
            session, task, actor, event="human.redispatch", target="queued",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
    except TaskError:
        # Restore before revoking: ``revoke_grant`` flushes, and a
        # ``needs_human`` row bound to the new active grant is an orphan.
        (
            task.owner_principal_id,
            task.owner_employee_id,
            task.owner_account_status,
            task.owner_escalation,
        ) = previous_owner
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
            session, grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise
    _release_task_leases(session, task.task_id, now=timestamp)
    session.flush()
    return task
