"""Execution attempts, recovery leases, dispatch failures, and cancellation/stop flows."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.managed_guard import (
    MANAGED_DECISION_TYPE,
    MANAGED_EXECUTION_MODE,
    assert_no_managed_downgrade_for_decision,
)
from app.governance.principal import GovernancePrincipal
from app.plans.execution import (
    lock_plan_business_operation,
    lock_plan_execution,
    validate_plan_business_operation_lock,
    validate_plan_execution_lock,
    verify_plan_execution,
)
from app.tasks import verification
from app.tasks.auth_source import load_task_with_locked_auth_source
from app.tasks.errors import TaskError, TaskStateConflict
from app.tasks.models import TASK_TERMINAL_STATES, Task, TaskAttempt, TaskLease
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
    derive_trusted_evidence_source,
    project_side_effect_booleans,
    resolve_attempt_side_effect_conclusion,
    validate_side_effect_evidence_refs,
)
from app.tasks.state_machine import is_terminal
from app.tasks._service.context import (
    _assert_completion_authority,
    _base_context,
    _goal_operation_binding,
    _grant_record,
    _invalidate_grant,
    _linked_business_operation,
    _validate_evidence_refs,
)
from app.tasks._service.core import (
    DEFAULT_LEASE_SECONDS,
    _EVIDENCE_NEVER_STARTED,
    _assert_execution_lease,
    _assert_lease,
    _assert_task_budget,
    _audit,
    _boundary_fields,
    _close_attempt,
    _current_attempt,
    _is_privileged,
    _load_task,
    _load_task_in_lock_order,
    _preview_transition,
    _reject_terminal,
    _require_actor,
    _require_execution_producer,
    _require_task_authority,
    _run_transition,
    _to_utc,
    _utcnow,
)
from app.tasks._service.responsibility import dependency_blockers

def acquire_recovery_lease(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> TaskLease:
    """Acquire a privileged, fresh lease for a non-queued (recovery) task.

    Managed Execution facts and stops require the *current* lease and fencing
    token, but a crash leaves the task in ``dispatched``/``running`` ->
    ``unknown`` (or ``needs_human``) with no live worker at all.  Without this
    path such a task could never be reconciled or stopped: no lease exists, so
    every managed writer refuses.  A trusted service/runtime principal (or an
    identity manager) therefore acquires a new lease with a **higher** fencing
    token, which immediately stales the crashed worker.

    ``queued`` tasks are excluded: they are claimed through
    :func:`app.tasks.worker.claim_task` (fair ordering, owner refresh), never
    through a recovery lease.
    """
    _require_actor(actor)
    task, _locked_operation = _load_task_in_lock_order(
        session, task_id, now=now
    )
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="acquire_recovery_lease",
    )
    if not _is_privileged(actor, task) and actor.principal_type not in {
        "service",
        "runtime",
    }:
        raise TaskError(
            "task_unauthorized_actor",
            "only a trusted service/runtime recovery writer may take a recovery lease",
            context={"actor": actor.principal_id},
        )
    if task.state == "queued":
        raise TaskError(
            "task_invalid_transition",
            "a queued task is claimed by the worker, not by a recovery lease",
            context={"state": task.state},
        )
    current = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task.task_id, TaskLease.released_at.is_(None))
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if current is not None:
        if _to_utc(current.lease_expires_at) > timestamp:  # type: ignore[operator]
            raise TaskError(
                "task_lease_active",
                "another worker still holds a live lease on this task",
                context={
                    "task_id": task.task_id,
                    "worker_id": current.worker_id,
                },
            )
        current.released_at = max(timestamp, _to_utc(current.acquired_at))  # type: ignore[type-var]
        session.flush()
    highest = session.scalar(
        select(func.max(TaskLease.fencing_token)).where(
            TaskLease.task_id == task.task_id
        )
    )
    lease = TaskLease(
        task_id=task.task_id,
        worker_id=f"recovery-{uuid.uuid4().hex[:12]}",
        fencing_token=int(highest or 0) + 1,
        acquired_at=timestamp,
        lease_expires_at=timestamp + timedelta(seconds=max(1, lease_seconds)),
    )
    session.add(lease)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.lease.recovered",
        task=task,
        details={
            "lease_id": lease.id,
            "worker_id": lease.worker_id,
            "fencing_token": lease.fencing_token,
            "state": task.state,
        },
    )
    return lease

def start_attempt(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    runtime_ref: str | None = None,
    execution_ref: str | None = None,
    idempotency_key: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """``queued -> dispatched`` (T23): the boundary accepted the submission.

    This is the **only** place ``attempt`` increments.  A lease with a current
    fencing token is mandatory, and the mode determines which execution handle
    must be bound (``rtask_*`` for Managed, ``exec_*`` otherwise).

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (e.g. ``b2_pep``); omitting it keeps the previous behaviour.
    """
    return _start_attempt_impl(
        session,
        task_id=task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        runtime_ref=runtime_ref,
        execution_ref=execution_ref,
        idempotency_key=idempotency_key,
        expected_revision=expected_revision,
        boundary=boundary,
        now=now,
    )


def _start_attempt_impl(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    runtime_ref: str | None = None,
    execution_ref: str | None = None,
    idempotency_key: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
    _plan_lock: Any = None,
    _plan_op_lock: Any = None,
) -> Task:
    """``queued -> dispatched`` (T23): the boundary accepted the submission.

    This is the **only** place ``attempt`` increments.  A lease with a current
    fencing token is mandatory, and the mode determines which execution handle
    must be bound (``rtask_*`` for Managed, ``exec_*`` otherwise).

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (e.g. ``b2_pep``); omitting it keeps the previous behaviour.
    """
    boundary_fields = _boundary_fields(boundary)
    _require_actor(actor)
    if _plan_lock is not None:
        if _plan_op_lock is None:
            raise TaskError(
                "task_guard_rejected",
                "plan business operation lock is required when _plan_lock is supplied",
                context={"reason": "plan_op_lock_missing", "task_id": task_id},
            )
        plan_lock = validate_plan_execution_lock(
            session, _plan_lock, task_id=task_id
        )
        locked_op, op_link = validate_plan_business_operation_lock(
            session, _plan_op_lock, plan_lock=plan_lock, task_id=task_id
        )
    elif _plan_op_lock is not None:
        raise TaskError(
            "task_guard_rejected",
            "_plan_op_lock cannot be supplied without _plan_lock",
            context={"reason": "plan_lock_missing", "task_id": task_id},
        )
    else:
        plan_lock = lock_plan_execution(session, task_id=task_id, now=now)
        locked_op = None
        op_link = None
        if plan_lock is not None:
            locked_op, op_link = lock_plan_business_operation(
                session, plan_lock=plan_lock
            )
    task = load_task_with_locked_auth_source(
        session, task_id=task_id, now=now
    )
    _require_execution_producer(session, actor, task, operation="start_attempt")
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="dispatch.accepted", target="dispatched",
            message="a terminal task cannot be dispatched",
        )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        require_lease=True,
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if plan_lock is not None:
        verify_plan_execution(
            session,
            plan_lock=plan_lock,
            task=task,
            actor=actor,
            business_operation=locked_op,
            business_operation_link=op_link,
            now=timestamp,
        )
    _assert_task_budget(session, task, _grant_record(session, task), now=timestamp)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
        )
    if task.execution_mode == "managed_execution":
        if not runtime_ref or not runtime_ref.startswith("rtask_"):
            raise TaskError(
                "task_execution_handle_missing",
                "Managed Execution requires a runtime_task_id",
                context={"execution_mode": task.execution_mode},
            )
    elif not execution_ref or not execution_ref.startswith("exec_"):
        raise TaskError(
            "task_execution_handle_missing",
            "Advisory/Governed execution requires an execution_ref",
            context={"execution_mode": task.execution_mode},
        )
    grant_row = _grant_record(session, task)
    if (
        task.execution_mode == MANAGED_EXECUTION_MODE
        or task.decision_type == MANAGED_DECISION_TYPE
        or (grant_row is not None and grant_row.execution_mode == MANAGED_EXECUTION_MODE)
    ):
        try:
            assert_no_managed_downgrade_for_decision(
                decision_type=task.decision_type,
                decision_execution_mode=(
                    grant_row.execution_mode if grant_row is not None else None
                ),
                requested_execution_mode=task.execution_mode,
            )
        except GovernanceError as exc:
            raise TaskError(
                exc.reason_code,
                f"managed execution downgrade refused: {exc.reason_code}",
                context=exc.context,
            ) from exc
        if not bool((task.result or {}).get("runtime_capabilities_verified", False)):
            raise TaskError(
                "runtime_capability_unverified",
                "managed execution capabilities are not verified",
                context={
                    "reason": "managed_execution_frozen_no_equivalent_boundary",
                    "task_id": task.task_id,
                },
            )
    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "an attempt can only start from queued",
            context={"state": task.state},
        )
    if task.attempt + 1 > task.max_attempts:
        raise TaskError(
            "retry_budget_exhausted",
            "the attempt budget is exhausted",
            context={"attempt": task.attempt, "max_attempts": task.max_attempts},
        )
    blockers = dependency_blockers(session, task.task_id)
    if blockers:
        raise TaskError(
            "task_dependency_blocked",
            "a blocking dependency has not succeeded",
            context={"blocked_by": list(blockers)},
        )

    previous_attempt = task.attempt
    previous_runtime = task.runtime_task_id
    previous_execution = task.execution_ref
    previous_result = dict(task.result or {})
    next_attempt_number = task.attempt + 1
    existing_attempt = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == next_attempt_number,
        )
    )
    if existing_attempt is not None and existing_attempt.state == "abandoned":
        # T33 voided this number; a re-dispatch reuses it instead of creating a
        # duplicate attempt number.  The voiding remains in task_events/audit.
        attempt = existing_attempt
        reuse_snapshot = {
            "state": attempt.state,
            "started_at": attempt.started_at,
            "ended_at": attempt.ended_at,
            "stop_confirmed": attempt.stop_confirmed,
            "result_ref": attempt.result_ref,
            "evidence_refs": list(attempt.evidence_refs or []),
            "runtime_ref": attempt.runtime_ref,
            "execution_ref": attempt.execution_ref,
            "idempotency_key": attempt.idempotency_key,
            "call_id": attempt.call_id,
            "side_effect_conclusion": attempt.side_effect_conclusion,
            "side_effect_evidence_refs": list(attempt.side_effect_evidence_refs or []),
            "side_effect_evidence_source": attempt.side_effect_evidence_source,
            "side_effect_reconciled_by": attempt.side_effect_reconciled_by,
            "side_effect_reconciled_at": attempt.side_effect_reconciled_at,
            "side_effect_operation_key": attempt.side_effect_operation_key,
            "side_effect_operation_fingerprint": attempt.side_effect_operation_fingerprint,
            "error_code": attempt.error_code,
            "reason": attempt.reason,
        }
        attempt.state = "dispatched"
        attempt.started_at = timestamp
        attempt.ended_at = None
        attempt.stop_confirmed = False
        attempt.result_ref = None
        attempt.evidence_refs = []
        attempt.runtime_ref = runtime_ref
        attempt.execution_ref = execution_ref
        attempt.idempotency_key = idempotency_key
        attempt.call_id = None
        attempt.side_effect_conclusion = SIDE_EFFECT_UNKNOWN
        attempt.side_effect_evidence_refs = []
        attempt.side_effect_evidence_source = None
        attempt.side_effect_reconciled_by = None
        attempt.side_effect_reconciled_at = None
        attempt.side_effect_operation_key = None
        attempt.side_effect_operation_fingerprint = None
        attempt.error_code = None
        attempt.reason = None
    else:
        reuse_snapshot = None
        attempt = TaskAttempt(
            task_id=task.task_id,
            attempt_number=next_attempt_number,
            state="dispatched",
            started_at=timestamp,
            runtime_ref=runtime_ref,
            execution_ref=execution_ref,
            idempotency_key=idempotency_key,
        )
        session.add(attempt)
    # C3: build the guard context **before** incrementing ``attempt`` so
    # ``attempt_within_max`` compares the number of *opened* attempts
    # (``attempt < max_attempts``) and the final authorised attempt is allowed.
    # T65 keeps the same guard semantics: a retry needs ``attempt < max``.
    # The execution handle is bound before the context so ``execution_handle_bound``
    # sees the submission that was just accepted.
    task.runtime_task_id = runtime_ref
    task.execution_ref = execution_ref
    attempt.attempt_number = next_attempt_number
    with session.no_autoflush:
        ctx = _base_context(session, task, actor, now=timestamp)
    task.attempt = next_attempt_number
    cleaned_result = dict(task.result or {})
    for stale_key in (
        "side_effect_conclusion",
        "side_effect_evidence_refs",
        "side_effect_evidence_source",
        "no_side_effects",
        "no_side_effect_evidence",
        "side_effects_reconciled",
        "reconcile_outcome",
        "external_success_evidence_refs",
    ):
        cleaned_result.pop(stale_key, None)
    if isinstance(cleaned_result.get("attempt_call_ids"), dict):
        cleaned_call_ids = dict(cleaned_result["attempt_call_ids"])
        cleaned_call_ids.pop(str(next_attempt_number), None)
        cleaned_result["attempt_call_ids"] = cleaned_call_ids
    task.result = cleaned_result

    def _restore() -> None:
        task.attempt = previous_attempt
        task.runtime_task_id = previous_runtime
        task.execution_ref = previous_execution
        task.result = previous_result
        if reuse_snapshot is None:
            session.expunge(attempt)
        else:
            for key, value in reuse_snapshot.items():
                setattr(attempt, key, value)

    _run_transition(
        session,
        task,
        actor,
        event="dispatch.accepted",
        target="dispatched",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code="policy_allowed",
        extra={"attempt": task.attempt, "worker_id": worker_id, **boundary_fields},
        now=timestamp,
        on_reject=_restore,
    )
    return task

def mark_running(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    evidence_ref: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """``dispatched -> running`` (T29) on fresh execution evidence.

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (ADR-011 §3.4 item 3/4); omitting it keeps the previous shape.
    """
    boundary_fields = _boundary_fields(boundary)
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(session, actor, task, operation="mark_running")
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        require_lease=True,
    )
    timestamp = now or _utcnow()
    if task.state == "cancel_requested" and expected_revision is None:
        raise TaskStateConflict(
            task.task_id,
            expected=max(0, task.state_revision - 1),
            actual=task.state_revision,
        )
    attempt = _current_attempt(session, task)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        running_evidence=True,
    )
    # Validate before mutating: a rejected transition must not leave the
    # attempt row at ``running`` while the task is still ``dispatched``.
    _run_transition(
        session,
        task,
        actor,
        event="execution.started",
        target="running",
        ctx=ctx,
        expected_revision=expected_revision,
        extra={**({"evidence_ref": evidence_ref} if evidence_ref else {}), **boundary_fields} or None,
        now=timestamp,
    )
    if attempt is not None:
        attempt.state = "running"
        session.flush()
    return task

def record_attempt_result(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    stop_confirmed: bool = False,
    error_code: str | None = None,
    reason: str | None = None,
    side_effects_reconciled: bool = False,
    side_effect_conclusion: str | None = None,
    side_effect_evidence_refs: Sequence[str] = (),
    evidence_source: str | None = None,
    call_id: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """Record an execution-boundary result (no model self-report).

    ``outcome`` is one of ``completed`` / ``failed`` / ``timed_out`` / ``lost``
    / ``stopped``.  ``lost`` enters ``unknown`` and revokes the grant in the same
    transaction.  A completed run always goes to ``verifying`` -- never directly
    to success.

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (ADR-011 §3.4 item 3/4); omitting it keeps the previous shape.
    """
    boundary_fields = _boundary_fields(boundary)
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(session, actor, task, operation="record_attempt_result")
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )
    timestamp = now or _utcnow()
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="execution.completed", target="verifying",
            message="a terminal task cannot accept another execution result",
        )
    refs = tuple(evidence_refs)
    if outcome == "completed":
        verification.validate_result_refs(result_ref, refs, require_result=True)
    elif outcome in {"failed", "timed_out", "stopped"}:
        verification.validate_result_refs(result_ref, refs, require_result=False)
        if not stop_confirmed:
            raise TaskError(
                "stop_not_confirmed",
                "failure/stop/timed-out requires confirmed stop evidence",
                context={"outcome": outcome},
            )
    elif outcome != "lost":
        raise TaskError(
            "required_input_missing",
            f"unknown execution outcome {outcome!r}",
            context={"outcome": outcome},
        )

    attempt = _current_attempt(session, task)
    if (
        call_id is not None
        and attempt is not None
        and attempt.call_id is not None
        and attempt.call_id != call_id
    ):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "call_id does not match the current attempt",
            context={
                "expected_call_id": attempt.call_id,
                "provided_call_id": call_id,
            },
        )
    if outcome == "completed":
        # Important 3: T36 must not accept a completed run on a revoked,
        # expired or otherwise invalid grant/gate.
        _assert_completion_authority(session, task, now=timestamp)

    se_conclusion = SIDE_EFFECT_UNKNOWN
    se_refs: tuple[str, ...] = ()
    se_source: str | None = None
    se_reconciled_by: str | None = None
    se_reconciled_at: datetime | None = None
    se_op_key: str | None = None
    se_op_fp: str | None = None
    if outcome in {"failed", "timed_out", "stopped"}:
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
        if se_conclusion in {SIDE_EFFECT_NONE, SIDE_EFFECT_PRESENT}:
            se_refs = validated_se_refs
            se_source = derive_trusted_evidence_source(
                actor, prefix="execution_boundary", explicit_source=evidence_source
            )
            se_reconciled_by = actor.principal_id
            se_reconciled_at = timestamp
            linked_op = _linked_business_operation(session, task)
            se_op_key, se_op_fp = _goal_operation_binding(task, linked_op)
    projected_no_se, projected_reconciled = project_side_effect_booleans(se_conclusion)
    effective_reconciled = (
        projected_reconciled
        if outcome in {"failed", "timed_out", "stopped"}
        else (False if outcome == "lost" else side_effects_reconciled)
    )

    # Validate the target edge *before* any write.  The guard facts
    # (``result_present``/``evidence_present``/``loss_evidence``/stop evidence)
    # are supplied explicitly below, so the context does not depend on the
    # result document being staged first.
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        result_present=bool(result_ref),
        evidence_present=bool(refs),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(refs) if stop_confirmed else False,
        no_side_effects=projected_no_se if outcome in {"failed", "timed_out", "stopped"} else False,
        side_effects_reconciled=effective_reconciled,
        loss_evidence=(outcome == "lost"),
        running_evidence=True,
    )
    state = task.state
    if outcome == "lost":
        if state not in {"dispatched", "running", "cancel_requested"}:
            raise TaskError(
                "task_invalid_transition",
                "execution can only be lost from dispatched/running/cancel_requested",
                context={"state": state},
            )
        event, target = "execution.lost", "unknown"
        grant_reason = "execution_evidence_lost"
    elif outcome == "completed":
        if state not in {"running", "cancel_requested"}:
            raise TaskError(
                "task_invalid_transition",
                "completion can only be reported from running/cancel_requested",
                context={"state": state},
            )
        event, target = "execution.completed", "verifying"
        grant_reason = None
    elif outcome == "stopped":
        if state != "cancel_requested":
            raise TaskError(
                "task_invalid_transition",
                "a stop is only a terminal fact after a cancel request",
                context={"state": state},
            )
        event, target = "execution.stopped", "cancelled"
        grant_reason = "task_cancelled"
    else:  # failed / timed_out
        if state not in {"dispatched", "running"}:
            raise TaskError(
                "task_invalid_transition",
                f"{outcome} can only be reported from dispatched/running",
                context={"state": state},
            )
        event = "execution.failed" if outcome == "failed" else "execution.timed_out"
        target = "failed" if outcome == "failed" else "timed_out"
        grant_reason = "attempt_failed"

    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    previous_result = dict(task.result or {})
    previous_stop = task.stop_confirmed
    try:
        result_update: dict[str, Any] = {
            **dict(task.result or {}),
            "outcome": outcome,
            "result_ref": result_ref,
            "evidence_refs": list(refs),
            "stop_confirmed": stop_confirmed,
            "stop_evidence_refs": list(refs) if stop_confirmed else [],
            "side_effects_reconciled": effective_reconciled,
            "error_code": error_code,
            "verification": {
                "result": "pending",
                "verifier_id": None,
                "verified_at": None,
                "evidence_refs": [],
            },
        }
        if outcome in {"failed", "timed_out", "stopped"}:
            result_update.update(
                {
                    "no_side_effects": projected_no_se,
                    "side_effect_conclusion": se_conclusion,
                    "side_effect_evidence_refs": list(se_refs),
                    "side_effect_evidence_source": se_source,
                }
            )
        elif outcome == "lost":
            for stale_key in (
                "side_effect_conclusion",
                "side_effect_evidence_refs",
                "side_effect_evidence_source",
                "no_side_effects",
                "no_side_effect_evidence",
                "reconcile_outcome",
                "external_success_evidence_refs",
            ):
                result_update.pop(stale_key, None)
        task.result = result_update
        task.stop_confirmed = bool(stop_confirmed)
        if grant_reason is not None:
            # Must reach the database in the same UPDATE as the state change:
            # terminal/unknown rows may not keep an ``active`` grant.
            _invalidate_grant(
                session, task, actor, reason_code=grant_reason, now=timestamp
            )
        _run_transition(
            session, task, actor, event=event, target=target, ctx=ctx,
            expected_revision=expected_revision,
            reason_code="stop_not_confirmed" if outcome == "lost" else error_code,
            extra=boundary_fields or None,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        task.stop_confirmed = previous_stop
        raise

    if outcome == "completed":
        _close_attempt(
            attempt, state="verifying", now=timestamp, stop_confirmed=False,
            result_ref=result_ref, evidence_refs=refs, call_id=call_id,
        )
    elif outcome == "stopped":
        _close_attempt(
            attempt, state="cancelled", now=timestamp, stop_confirmed=True,
            result_ref=result_ref, evidence_refs=refs, reason=reason,
            call_id=call_id,
            side_effect_conclusion=se_conclusion,
            side_effect_evidence_refs=se_refs,
            side_effect_evidence_source=se_source,
            side_effect_reconciled_by=se_reconciled_by,
            side_effect_reconciled_at=se_reconciled_at,
            side_effect_operation_key=se_op_key,
            side_effect_operation_fingerprint=se_op_fp,
        )
    elif outcome == "lost":
        return task
    else:
        _close_attempt(
            attempt, state=outcome, now=timestamp, stop_confirmed=True,
            result_ref=result_ref, evidence_refs=refs, error_code=error_code,
            reason=reason,
            call_id=call_id,
            side_effect_conclusion=se_conclusion,
            side_effect_evidence_refs=se_refs,
            side_effect_evidence_source=se_source,
            side_effect_reconciled_by=se_reconciled_by,
            side_effect_reconciled_at=se_reconciled_at,
            side_effect_operation_key=se_op_key,
            side_effect_operation_fingerprint=se_op_fp,
        )
    session.flush()
    return task

def record_dispatch_failure(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    evidence_refs: Sequence[str] = (),
    reason: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record a submission-phase result for a ``queued`` task (T27/T28/T66-T69).

    ``timeout``/``unknown`` never guess "not executed": they enter ``unknown``
    with honest unknown evidence.  For a never-dispatched task
    (``attempt = 0``) ``rejected``/``unavailable`` confirm no side effects and
    ``deadline_exceeded`` closes as T27.  For a requeued task (``attempt >= 1``)
    the attempt=0-only edges are invalid, so the same outcomes escalate to
    ``needs_human`` (T26) instead of rewriting the task or revoking its grant
    without a way forward; ``unsupported`` is T69 in both cases.
    """
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(
        session, actor, task, operation="record_dispatch_failure"
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        allow_unleased_pre_exec=True,
    )
    timestamp = now or _utcnow()
    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "submission results apply only to a queued task",
            context={"state": task.state},
        )
    if outcome not in {
        "rejected",
        "unavailable",
        "unsupported",
        "timeout",
        "unknown",
        "deadline_exceeded",
    }:
        raise TaskError(
            "required_input_missing",
            f"unknown submission outcome {outcome!r}",
            context={"outcome": outcome},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    attempt_zero = task.attempt == 0
    unknown_outcome = outcome in {"timeout", "unknown"}
    never_started_claim = attempt_zero and not unknown_outcome
    if unknown_outcome:
        # C10 / Important 10: do not fabricate "never dispatched" or a stop.
        stop_confirmed = False
        no_side_effects = False
        side_effects_reconciled = False
        stored_refs = list(refs)
    elif never_started_claim:
        stop_confirmed = True
        no_side_effects = True
        side_effects_reconciled = True
        stored_refs = list(refs) or [_EVIDENCE_NEVER_STARTED]
    else:
        # A requeued task already has an attempt: T27/T28/T66 (attempt=0 only)
        # would either reject after a partial write or strand the task with a
        # revoked grant.  It is escalated to a human/unknown instead, with no
        # fabricated stop and without overwriting the persisted reconciliation.
        stop_confirmed = False
        no_side_effects = bool((task.result or {}).get("no_side_effects", False))
        side_effects_reconciled = bool(
            (task.result or {}).get("side_effects_reconciled", False)
        )
        stored_refs = list(refs)

    if outcome in {"rejected", "unavailable", "deadline_exceeded"} and not attempt_zero:
        event, target = "human.escalation_required", "needs_human"
    elif outcome == "rejected":
        event, target = "dispatch.rejected", "failed"
    elif outcome == "unavailable":
        event, target = "dispatch.unavailable", "failed"
    elif outcome == "unsupported":
        event, target = "dispatch.unsupported", "needs_human"
    elif outcome == "timeout":
        event, target = "dispatch.timeout", "unknown"
    elif outcome == "unknown":
        event, target = "dispatch.unknown", "unknown"
    else:  # deadline_exceeded with attempt=0
        event, target = "task.deadline_exceeded", "timed_out"

    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(stored_refs) if stop_confirmed else False,
        no_side_effects=no_side_effects,
        side_effects_reconciled=side_effects_reconciled,
    )
    if outcome == "unsupported":
        ctx = replace(ctx, runtime_supported=False, escalation_justified=True)
    elif outcome in {"timeout", "unknown"}:
        ctx = replace(ctx, dispatch_outcome_unknown=True)
    elif outcome == "deadline_exceeded" and attempt_zero:
        ctx = replace(ctx, deadline_passed=True)
    elif target == "needs_human":
        ctx = replace(ctx, escalation_justified=True)
    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    # Invalidate the old authority first: its flush is safe while the task is
    # still queued.  The stop/result facts are written afterwards and reach the
    # database in the same UPDATE as the state change, so a requeued task is
    # never persisted as ``queued`` with ``stop_confirmed=false``.
    if target in TASK_TERMINAL_STATES or target in {
        "unknown",
        "failed",
        "needs_human",
    }:
        _invalidate_grant(
            session,
            task,
            actor,
            reason_code=(
                "execution_evidence_lost" if target == "unknown" else "task_terminal"
            ),
            now=timestamp,
        )
    result: dict[str, Any] = {
        **dict(task.result or {}),
        "outcome": outcome,
        "evidence_refs": stored_refs,
        "error_code": reason,
    }
    if unknown_outcome:
        result.update(
            stop_confirmed=False,
            stop_evidence_refs=[],
            no_side_effects=False,
            side_effects_reconciled=False,
        )
    elif never_started_claim:
        result.update(
            stop_confirmed=True,
            stop_evidence_refs=stored_refs,
            no_side_effects=True,
            side_effects_reconciled=True,
        )
    else:
        result.update(stop_confirmed=False, stop_evidence_refs=[])
    task.stop_confirmed = stop_confirmed
    task.result = result
    _run_transition(
        session,
        task,
        actor,
        event=event,
        target=target,
        ctx=replace(ctx, state_revision=task.state_revision),
        expected_revision=expected_revision,
        reason_code=reason,
        extra={"evidence_refs": list(refs)} if refs else None,
        now=timestamp,
    )
    if target == "needs_human":
        task.needs_human_origin = "queued"
    session.flush()
    return task

def request_cancel(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    cancel_id: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Register a cancellation request.

    Pre-execution tasks become ``cancelled`` directly (confirmed never started);
    dispatched/running/verifying tasks only become ``cancel_requested`` -- a
    request is never treated as a stop.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task, operation="request_cancel")
    if task.state in {"cancelled", "cancel_requested"}:
        return task
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="task.cancel_requested", target="cancel_requested",
            message="a terminal task cannot be cancelled",
        )
    if task.state in {
        "draft",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
    }:
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "cancelled",
            "stop_confirmed": True,
            "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
            "no_side_effects": True,
            "side_effects_reconciled": True,
        }
        session.flush()
        ctx = _base_context(session, task, actor, now=timestamp)
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _run_transition(
            session, task, actor, event="task.cancelled", target="cancelled",
            ctx=ctx, expected_revision=expected_revision,
            reason_code="never_dispatched", now=timestamp,
        )
        return task

    ctx = _base_context(session, task, actor, now=timestamp)
    _run_transition(
        session, task, actor, event="task.cancel_requested",
        target="cancel_requested", ctx=ctx, expected_revision=expected_revision,
        extra={"cancel_id": cancel_id} if cancel_id else None, now=timestamp,
    )
    return task

def confirm_stop(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str],
    stop_confirmed: bool = True,
    side_effects_reconciled: bool | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record actual stop evidence and close the task.

    ``cancel_requested -> cancelled`` requires ``stop_confirmed``, at least one
    stop evidence reference **and** an explicitly reconciled side-effect fact;
    omitting ``side_effects_reconciled`` fails closed instead of defaulting to
    true.  From ``running``/``dispatched`` the cancel request is registered
    first in the same transaction, so the audit trail still distinguishes
    "requested" from "stopped".  From ``unknown`` the reconciliation path (T56)
    is used; from ``needs_human`` T63 is used.

    Every guard is previewed before the first write: a failed/terminal task or
    an inapplicable state rejects cleanly without persisting
    ``stop_confirmed``/``side_effects_reconciled``, revoking a grant or closing
    an attempt.
    """
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="confirm_stop",
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        allow_unleased_pre_exec=True,
    )
    timestamp = now or _utcnow()
    if task.state == "cancelled":
        return task
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="execution.stopped", target="cancelled",
            message="a terminal task cannot be stopped again",
        )
    refs = _validate_evidence_refs(evidence_refs)
    if not stop_confirmed:
        raise TaskError(
            "stop_not_confirmed",
            "a stop cannot be claimed without stop_confirmed=true",
            context={"task_id": task.task_id},
        )
    reconciled = side_effects_reconciled is True
    previous = task.state
    base = _base_context(session, task, actor, now=timestamp)
    stop_ctx = replace(
        base,
        stop_confirmed=True,
        stop_evidence=True,
        side_effects_reconciled=reconciled,
    )
    two_step = previous in {"running", "dispatched", "queued", "verifying"}
    if two_step:
        _preview_transition(
            task, event="task.cancel_requested", target="cancel_requested",
            ctx=base, expected_revision=expected_revision,
        )
        _preview_transition(
            task, event="execution.stopped", target="cancelled",
            source="cancel_requested",
            ctx=replace(stop_ctx, state_revision=task.state_revision + 1),
        )
    elif previous == "cancel_requested":
        _preview_transition(
            task, event="execution.stopped", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    elif previous == "unknown":
        _preview_transition(
            task, event="reconcile.stopped", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    elif previous == "needs_human":
        _preview_transition(
            task, event="human.stop_confirmed", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    else:
        raise TaskError(
            "task_invalid_transition",
            f"stop evidence is not applicable in state {previous!r}",
            context={"state": previous},
        )

    # Only now mutate: the stop fact is persisted for every accepted branch so
    # the database backstops (terminal_stop_confirmed, denied-after-attempt)
    # never see an inconsistent row.
    _invalidate_grant(
        session, task, actor, reason_code="task_cancelled", now=timestamp
    )
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "cancelled",
        "stop_confirmed": True,
        "stop_evidence_refs": list(refs),
        "side_effects_reconciled": reconciled,
    }
    session.flush()
    if two_step:
        _run_transition(
            session, task, actor, event="task.cancel_requested",
            target="cancel_requested",
            ctx=replace(base, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
        _run_transition(
            session, task, actor, event="execution.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            extra={"evidence_refs": list(refs)}, now=timestamp,
        )
    elif previous == "cancel_requested":
        _run_transition(
            session, task, actor, event="execution.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision,
            extra={"evidence_refs": list(refs)}, now=timestamp,
        )
    elif previous == "unknown":
        _run_transition(
            session, task, actor, event="reconcile.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
    else:  # needs_human
        _run_transition(
            session, task, actor, event="human.stop_confirmed", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
    _close_attempt(
        _current_attempt(session, task),
        state="cancelled",
        now=timestamp,
        stop_confirmed=True,
        evidence_refs=refs,
    )
    session.flush()
    return task
