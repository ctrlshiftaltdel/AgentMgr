"""Phase 2 · P2-3 integration & concurrency tests: per-attempt side-effect evidence contract.

Covers Design §5.2 & §7.1:
1. T55 -> T65 concurrent retry: multiple sessions race ``retry_task`` after T55
   persists stop + ``NONE`` evidence -> exactly 1 succeeds (1 new decision,
   1 new Grant, 1 retry budget decrement, ``requeue_count == 1``).
2. T65 negative blocking (0 auto-requeues, T70 -> ``needs_human``, no old Grant
   revival):
   - stop-only evidence (``UNKNOWN``);
   - ``PRESENT`` side effects (even when ``side_effects_reconciled=True``);
   - stale evidence from attempt 1 while task is at attempt 2;
   - invalid / untrusted / conflicting evidence refs or operation key mismatch;
   - consumed single-use confirmation -> strictly 0 auto-requeues.
3. Consumed-confirmation write interruption replacement flow:
   - ``replace_task_after_consumed_confirmation`` closes old task permanently,
     releases ``BusinessOperation`` writer, creates & links a new single-step
     Task with ``supersedes`` reusing original ``operation_key`` &
     ``operation_fingerprint`` and re-running confirmation gates;
   - fails closed when side effects are ``UNKNOWN`` or ``PRESENT``.
4. Recovery path isolation & T73:
   - ``unknown`` + ``attempt == 0``: closed query window + ``NONE`` -> T71
     (attempt stays 0, fresh decision + Grant); open query window -> rejected;
   - ``attempt >= 1`` -> T71 strictly rejected; T33 rollback only while
     ``dispatched``;
   - ``unknown`` + external success record -> T73 (``needs_human``), preserves
     external evidence, never marks ``succeeded`` or revives old Grant.
5. E2E lost-executor late-writeback regression:
   - duplicate online request + background worker scan + lost executor late
     writeback: background worker never claims online task, higher-gen recovery
     lease takes over, stale-gen result write and lease release rejected, no
     second send while external outcome is unknown.
6. Alembic ``0022_attempt_side_effect_ev`` ``upgrade / downgrade / upgrade``
   round-trip, CHECK constraints, and pre-adoption downgrade guard.
"""

from __future__ import annotations

import threading
from datetime import timedelta

import pytest
from alembic import command
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.dispatch.catalog.models import DispatchService, DispatchServiceCompany
from app.governance.principal import (
    resolve_employee_principal,
    system_recovery_principal,
)
from app.plans.service import register_or_resolve_business_operation
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskDependency, TaskLease
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
)
from app.tests.governance.helpers import alembic_config, scope
from app.tests.tasks.conftest import TaskWorld, reset_task_state
from app.tests.tasks.helpers import (
    EVIDENCE_REF,
    GATED_CAPABILITY,
    READ_CAPABILITY,
    goal,
    pending_confirmation,
    submit_gated,
    submit_read,
    utcnow,
)


def _expire_lease(session: Session, lease_id: int) -> None:
    lease = session.get(TaskLease, lease_id)
    assert lease is not None
    now = utcnow()
    lease.acquired_at = now - timedelta(hours=2)
    lease.lease_expires_at = now - timedelta(hours=1)
    session.flush()


def _submit_online(
    session: Session,
    world: TaskWorld,
    *,
    key: str,
    max_attempts: int = 3,
    retry_budget: int = 2,
    retry_safe: bool = True,
    max_calls: int = 1,
) -> Task:
    return task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key=key,
        goal=goal(summary=f"P2-3 online task {key}"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority="high",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAPABILITY,),
        policy_set_id=world.policy.policy_set_id,
        max_attempts=max_attempts,
        retry_budget=retry_budget,
        retry_safe=retry_safe,
        max_calls=max_calls,
        now=utcnow(),
    )


def _drive_online_to_unknown(
    session: Session,
    world: TaskWorld,
    task: Task,
    *,
    worker_id: str,
    execution_ref: str,
    call_id: str | None = None,
) -> tuple[TaskLease, int]:
    """Claim, start, run, expire lease, and recover ``task`` into ``unknown``."""
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id=worker_id
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id=worker_id,
        fencing_token=tok,
        execution_ref=execution_ref,
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id=worker_id,
        fencing_token=tok,
        evidence_ref=f"evidence:start_{execution_ref}",
    )
    if call_id is not None:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAPABILITY,
            call_id=call_id,
            worker_id=worker_id,
            fencing_token=tok,
        )
    _expire_lease(session, claim.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert any(
        item.task_id == task.task_id and item.action == "entered_unknown"
        for item in recovered
    )
    session.refresh(task)
    assert task.state == "unknown"
    return claim.lease, tok


def _reconcile_with_recovery_lease(
    session: Session,
    world: TaskWorld,
    task: Task,
    *,
    outcome: str = "failed",
    evidence_refs: tuple[str, ...] = ("evidence:stop_0001",),
    stop_confirmed: bool = True,
    side_effect_conclusion: str | None = None,
    side_effect_evidence_refs: tuple[str, ...] = (),
    evidence_source: str | None = None,
    call_id: str | None = None,
    attempt_number: int | None = None,
    operation_key: str | None = None,
    operation_fingerprint: str | None = None,
    query_window_closed: bool | None = None,
    no_side_effect_evidence: bool = False,
) -> Task:
    recovery_actor = system_recovery_principal(world.org.company.id)
    rec_lease = task_service.acquire_recovery_lease(
        session, task_id=task.task_id, actor=recovery_actor
    )
    try:
        result = task_service.reconcile_task(
            session,
            task_id=task.task_id,
            actor=recovery_actor,
            outcome=outcome,
            evidence_refs=evidence_refs,
            stop_confirmed=stop_confirmed,
            no_side_effect_evidence=no_side_effect_evidence,
            side_effect_conclusion=side_effect_conclusion,
            side_effect_evidence_refs=side_effect_evidence_refs,
            evidence_source=evidence_source,
            call_id=call_id,
            attempt_number=attempt_number,
            operation_key=operation_key,
            operation_fingerprint=operation_fingerprint,
            query_window_closed=query_window_closed,
            worker_id=rec_lease.worker_id,
            fencing_token=rec_lease.fencing_token,
        )
        return result
    finally:
        # Release recovery lease if still active (T71 releases internally).
        session.refresh(rec_lease)
        if rec_lease.released_at is None:
            worker.release_lease(
                session,
                task_id=task.task_id,
                worker_id=rec_lease.worker_id,
                fencing_token=rec_lease.fencing_token,
            )


# ---------------------------------------------------------------------------
# 1. T55 -> T65 concurrent retry: only 1 session succeeds
# ---------------------------------------------------------------------------


def test_t55_to_t65_concurrent_retry_succeeds_exactly_once(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    task = _submit_online(
        session,
        world,
        key="idem_p2_3_concurrent_t65",
        max_attempts=3,
        retry_budget=2,
        retry_safe=True,
    )
    initial_grant_id = task.grant_id
    session.commit()

    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-t65-w1",
        execution_ref="exec_p2_3_t65_1",
        call_id="call_p2_3_t65_1",
    )

    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:p2_3_stop_1",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:p2_3_none_1",),
        evidence_source="reconciler:provider_audit",
        call_id="call_p2_3_t65_1",
        attempt_number=1,
    )
    session.commit()
    session.refresh(task)
    assert task.state == "failed"

    att = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == task.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert att is not None
    assert att.side_effect_conclusion == SIDE_EFFECT_NONE
    assert att.side_effect_evidence_source == "reconciler:provider_audit"
    assert att.side_effect_evidence_refs == ["evidence:p2_3_none_1"]
    assert att.call_id == "call_p2_3_t65_1"

    decisions_before = len(
        list(
            session.scalars(
                select(GovernanceDecisionRecord).where(
                    GovernanceDecisionRecord.task_id == task.task_id
                )
            )
        )
    )
    grants_before = len(
        list(
            session.scalars(
                select(ExecutionGrant).where(
                    ExecutionGrant.task_id == task.task_id
                )
            )
        )
    )
    budget_before = task.retry_budget_remaining
    assert budget_before == 2

    # 4 concurrent sessions race T65 retry_task.
    n_threads = 4
    barrier = threading.Barrier(n_threads)
    results: list[tuple[str, str | None]] = []
    results_lock = threading.Lock()
    unexpected_errors: list[BaseException] = []

    def _race_retry() -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                owner = resolve_employee_principal(
                    s, employee_id=world.org.manager.id
                )
                try:
                    updated = task_service.retry_task(
                        s, task_id=task.task_id, actor=owner
                    )
                    s.commit()
                    with results_lock:
                        results.append(("ok", updated.grant_id))
                except TaskError as exc:
                    s.rollback()
                    with results_lock:
                        results.append(("rejected", exc.reason_code))
        except BaseException as exc:  # noqa: BLE001
            unexpected_errors.append(exc)

    threads = [threading.Thread(target=_race_retry) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert not unexpected_errors, f"unexpected race errors: {unexpected_errors!r}"
    assert not any(isinstance(e, OperationalError) for e in unexpected_errors)

    succeeded = [r for r in results if r[0] == "ok"]
    rejected = [r for r in results if r[0] == "rejected"]
    assert len(succeeded) == 1, f"expected exactly 1 T65 winner, got {results!r}"
    assert len(rejected) == n_threads - 1

    session.expire_all()
    task_after = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert task_after is not None
    assert task_after.state == "queued"
    assert task_after.retry_budget_remaining == budget_before - 1
    assert task_after.grant_id != initial_grant_id
    assert (task_after.result or {}).get("requeue_count") == 1

    decisions_after = list(
        session.scalars(
            select(GovernanceDecisionRecord).where(
                GovernanceDecisionRecord.task_id == task.task_id
            )
        )
    )
    grants_after = list(
        session.scalars(
            select(ExecutionGrant).where(
                ExecutionGrant.task_id == task.task_id
            )
        )
    )
    assert len(decisions_after) == decisions_before + 1
    assert len(grants_after) == grants_before + 1

    # Old Grant remains invalidated/consumed (never revived to active).
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == initial_grant_id)
    )
    assert old_grant is not None and old_grant.status in {"revoked", "consumed"}


# ---------------------------------------------------------------------------
# 2. T65 negative blocking (0 auto-requeues -> T70 needs_human)
# ---------------------------------------------------------------------------


def test_t65_blocks_stop_only_evidence_without_none_conclusion(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online(session, world, key="idem_p2_3_stop_only")
    old_grant_id = task.grant_id
    session.commit()

    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-stop-only-w1",
        execution_ref="exec_stop_only_1",
    )
    # T55 with stop evidence ONLY (no side_effect_conclusion) -> persisted as UNKNOWN.
    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:stop_only_1",),
        stop_confirmed=True,
    )
    session.commit()
    session.refresh(task)
    assert task.state == "failed"
    att = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == task.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert att is not None
    assert att.side_effect_conclusion == SIDE_EFFECT_UNKNOWN

    # T65 MUST NOT requeue -> escalates via T70 to needs_human with 0 auto-requeues.
    retried = task_service.retry_task(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    session.commit()
    assert retried.state == "needs_human"
    assert retried.needs_human_origin == "failed"
    assert (retried.result or {}).get("requeue_count", 0) == 0
    assert retried.retry_budget_remaining == 2
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert old_grant is not None and old_grant.status == "revoked"


def test_t65_blocks_present_side_effects_even_with_reconciled_true(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online(session, world, key="idem_p2_3_present_block")
    old_grant_id = task.grant_id
    session.commit()

    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-present-w1",
        execution_ref="exec_present_1",
    )
    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:stop_present_1",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_PRESENT,
        side_effect_evidence_refs=("evidence:write_confirmed_1",),
    )
    session.commit()
    session.refresh(task)
    assert task.state == "failed"
    # Compatibility projection: reconciled=True, no_side_effects=False!
    assert (task.result or {}).get("side_effects_reconciled") is True
    assert (task.result or {}).get("no_side_effects") is False
    assert (task.result or {}).get("side_effect_conclusion") == SIDE_EFFECT_PRESENT

    # T65 MUST block -> T70 needs_human, 0 auto-requeues, old grant revoked.
    retried = task_service.retry_task(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    session.commit()
    assert retried.state == "needs_human"
    assert (retried.result or {}).get("requeue_count", 0) == 0
    assert retried.retry_budget_remaining == 2
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert old_grant is not None and old_grant.status == "revoked"

    # Human T61 redispatch MUST also refuse when side effects are PRESENT.
    with pytest.raises(TaskError) as exc:
        task_service.takeover_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            action="redispatch",
            evidence_refs=("evidence:human_try_redispatch",),
            side_effects_reconciled=True,
        )
    assert exc.value.reason_code == "task_unsafe_retry_forbidden"
    assert exc.value.context.get("side_effect_conclusion") == SIDE_EFFECT_PRESENT


def test_t65_blocks_stale_attempt_evidence_and_conflicting_or_untrusted_evidence(
    session: Session, world: TaskWorld
) -> None:
    # Case A: attempt 1 had NONE, retried to attempt 2, attempt 2 fails with UNKNOWN ->
    # attempt 1's NONE evidence MUST NOT carry over to attempt 2.
    task = _submit_online(
        session,
        world,
        key="idem_p2_3_stale_attempt_ev",
        max_attempts=3,
        retry_budget=2,
    )
    session.commit()

    # Attempt 1: unknown -> T55 NONE -> T65 requeued.
    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-stale-w1",
        execution_ref="exec_stale_att1",
    )
    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:stop_att1",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:none_att1",),
        attempt_number=1,
    )
    task_service.retry_task(session, task_id=task.task_id, actor=world.actors.owner)
    session.commit()
    assert task.state == "queued"
    assert (task.result or {}).get("requeue_count") == 1

    # Attempt 2: unknown -> T55 stop-only (UNKNOWN).
    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-stale-w2",
        execution_ref="exec_stale_att2",
    )
    assert task.attempt == 2
    # Reject mismatched attempt_number on T55.
    with pytest.raises(TaskError) as bad_att_err:
        _reconcile_with_recovery_lease(
            session,
            world,
            task,
            outcome="failed",
            evidence_refs=("evidence:stop_att2",),
            stop_confirmed=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            attempt_number=1,
        )
    assert bad_att_err.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:stop_att2",),
        stop_confirmed=True,
        attempt_number=2,
    )
    session.commit()
    # T65 on attempt 2 MUST NOT reuse attempt 1's NONE proof -> T70 needs_human.
    retried = task_service.retry_task(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    session.commit()
    assert retried.state == "needs_human"
    assert (retried.result or {}).get("requeue_count") == 1

    # Case B: untrusted evidence source rejected on T55; corrupted/conflicting
    # result_doc blocks T65 even if attempt row says NONE.
    task2 = _submit_online(session, world, key="idem_p2_3_conflict_ev")
    session.commit()
    _drive_online_to_unknown(
        session,
        world,
        task2,
        worker_id="p2-3-conf-w1",
        execution_ref="exec_conf_1",
    )
    with pytest.raises(TaskError) as untrusted_err:
        _reconcile_with_recovery_lease(
            session,
            world,
            task2,
            outcome="failed",
            evidence_refs=("evidence:stop_conf",),
            stop_confirmed=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            evidence_source="caller:untrusted_actor",
        )
    assert untrusted_err.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    _reconcile_with_recovery_lease(
        session,
        world,
        task2,
        outcome="failed",
        evidence_refs=("evidence:stop_conf",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:none_conf",),
    )
    # Inject conflicting conclusion in task.result -> must fail closed to T70.
    task2.result = {
        **dict(task2.result or {}),
        "side_effect_conclusion": SIDE_EFFECT_PRESENT,
    }
    session.commit()
    retried2 = task_service.retry_task(
        session, task_id=task2.task_id, actor=world.actors.owner
    )
    session.commit()
    assert retried2.state == "needs_human"
    assert (retried2.result or {}).get("requeue_count", 0) == 0


# ---------------------------------------------------------------------------
# 3. Consumed single-use confirmation: 0 auto-requeues + replacement flow
# ---------------------------------------------------------------------------


def test_consumed_confirmation_forbids_auto_requeue_and_supports_replacement_task(
    session: Session, world: TaskWorld
) -> None:
    # Create a BusinessOperation so the replacement Task proves reuse of
    # original operation_key & operation_fingerprint + fresh gate execution.
    service_id = session.scalar(
        select(DispatchService.id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .where(DispatchServiceCompany.company_id == world.org.company.id)
        .limit(1)
    )
    assert service_id is not None
    business_content = {"invoice_id": "INV-P2-3-001", "amount": "120.00"}
    op_res = register_or_resolve_business_operation(
        session,
        company_id=world.org.company.id,
        service_id=service_id,
        business_domain="expense",
        action="submit",
        business_content=business_content,
        explicit_operation_key="op_p2_3_consumed_conf_001",
        now=utcnow(),
    )
    op = op_res.operation
    session.flush()

    old_task = submit_gated(
        session,
        world,
        key="idem_p2_3_consumed_old",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        business_operation_id=op.id,
        business_content=business_content,
        call_role="primary_write",
        max_attempts=3,
        retry_budget=2,
        retry_safe=True,
    )
    # Satisfy confirmation & approval gates to reach queued.
    conf = pending_confirmation(session, old_task)
    task_service.confirm_task(
        session,
        task_id=old_task.task_id,
        actor=world.actors.requester,
        confirmation_id=conf.confirmation_id,
        channel="web",
    )
    task_service.record_approval(
        session,
        task_id=old_task.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    session.commit()
    assert old_task.state == "queued"

    # Dispatch, run, and consume the single-use confirmation during recheck_execution.
    claim = worker.claim_specific_task(
        session, task_id=old_task.task_id, worker_id="p2-3-conf-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=old_task.task_id,
        actor=world.actors.executor,
        worker_id="p2-3-conf-w1",
        fencing_token=tok,
        execution_ref="exec_p2_3_conf_1",
    )
    task_service.mark_running(
        session,
        task_id=old_task.task_id,
        actor=world.actors.executor,
        worker_id="p2-3-conf-w1",
        fencing_token=tok,
        evidence_ref="evidence:conf_start_1",
    )
    task_service.recheck_execution(
        session,
        task_id=old_task.task_id,
        actor=world.actors.executor,
        capability=GATED_CAPABILITY,
        call_id="call_p2_3_conf_1",
        worker_id="p2-3-conf-w1",
        fencing_token=tok,
    )
    # Executor crashes -> lease expires -> unknown -> T55 with NONE evidence.
    _expire_lease(session, claim.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    session.refresh(old_task)
    assert old_task.state == "unknown"

    _reconcile_with_recovery_lease(
        session,
        world,
        old_task,
        outcome="failed",
        evidence_refs=("evidence:conf_stop_1",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:conf_none_1",),
        call_id="call_p2_3_conf_1",
        attempt_number=1,
        operation_key=op.operation_key,
        operation_fingerprint=op.operation_fingerprint,
    )
    session.commit()
    session.refresh(old_task)
    assert old_task.state == "failed"

    # 1) Auto-requeue via T65 MUST be forbidden -> T70 needs_human, 0 auto-requeues.
    escalated = task_service.retry_task(
        session, task_id=old_task.task_id, actor=world.actors.owner
    )
    session.commit()
    assert escalated.state == "needs_human"
    assert (escalated.result or {}).get("requeue_count", 0) == 0

    # 2) Human T61 redispatch MUST also be forbidden after confirmation consumption.
    with pytest.raises(TaskError) as exc:
        task_service.takeover_task(
            session,
            task_id=old_task.task_id,
            actor=world.actors.owner,
            action="redispatch",
            evidence_refs=("evidence:human_redispatch_after_consume",),
            side_effects_reconciled=True,
        )
    assert exc.value.reason_code == "task_unsafe_retry_forbidden"
    assert exc.value.context.get("reason") == "confirmation_consumed"

    # 3) Replacement flow closes old task permanently and creates linked new Task
    #    reusing original operation_key & operation_fingerprint with fresh gates.
    new_task = task_service.replace_task_after_consumed_confirmation(
        session,
        old_task_id=old_task.task_id,
        actor=world.actors.owner,
        idempotency_key="idem_p2_3_consumed_replacement",
    )
    session.commit()
    session.refresh(old_task)
    session.refresh(new_task)

    assert old_task.state == "cancelled"
    assert new_task.task_id != old_task.task_id
    assert new_task.state == "awaiting_confirmation"
    goal_doc = new_task.goal or {}
    op_binding = goal_doc.get("operation_binding") or {}
    assert op_binding.get("operation_key") == op.operation_key
    assert op_binding.get("operation_fingerprint") == op.operation_fingerprint
    assert new_task.retry_budget_remaining == old_task.retry_budget_remaining

    dep = session.scalar(
        select(TaskDependency).where(
            TaskDependency.task_id == new_task.task_id,
            TaskDependency.depends_on_task_id == old_task.task_id,
            TaskDependency.type == "supersedes",
        )
    )
    assert dep is not None


def test_replacement_flow_fails_closed_when_side_effects_unknown_or_present(
    session: Session, world: TaskWorld
) -> None:
    task = submit_gated(
        session,
        world,
        key="idem_p2_3_replace_unknown",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
    )
    conf = pending_confirmation(session, task)
    task_service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        confirmation_id=conf.confirmation_id,
        channel="web",
    )
    task_service.record_approval(
        session,
        task_id=task.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="p2-3-rep-unk-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="p2-3-rep-unk-w1",
        fencing_token=tok,
        execution_ref="exec_rep_unk_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="p2-3-rep-unk-w1",
        fencing_token=tok,
        evidence_ref="evidence:rep_unk_start",
    )
    task_service.recheck_execution(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        capability=GATED_CAPABILITY,
        call_id="call_rep_unk_1",
        worker_id="p2-3-rep-unk-w1",
        fencing_token=tok,
    )
    _expire_lease(session, claim.lease.id)
    session.commit()
    recovery_actor = system_recovery_principal(world.org.company.id)
    worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()

    # T55 with PRESENT side effects -> replacement flow MUST fail closed.
    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="failed",
        evidence_refs=("evidence:rep_present_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_PRESENT,
        side_effect_evidence_refs=("evidence:rep_present_proof",),
    )
    session.commit()
    with pytest.raises(TaskError) as exc:
        task_service.replace_task_after_consumed_confirmation(
            session,
            old_task_id=task.task_id,
            actor=world.actors.owner,
            idempotency_key="idem_p2_3_replace_present_fail",
        )
    assert exc.value.reason_code == "task_unsafe_retry_forbidden"
    assert exc.value.context.get("side_effect_conclusion") == SIDE_EFFECT_PRESENT


# ---------------------------------------------------------------------------
# 4. Path isolation (T71 attempt==0 vs attempt>=1, query window, T33, T73)
# ---------------------------------------------------------------------------


def test_path_isolation_t71_query_window_and_attempt_ge_1_forbidden(
    session: Session, world: TaskWorld
) -> None:
    # (a) attempt == 0 in unknown (e.g., T33 rollback -> lost before accept or
    #     dispatched rolled back then unknown): open query window MUST NOT
    #     trigger T71; closed query window + NONE triggers T71 with attempt=0.
    task0 = _submit_online(session, world, key="idem_p2_3_t71_att0")
    old_grant0 = task0.grant_id
    claim0 = worker.claim_specific_task(
        session, task_id=task0.task_id, worker_id="p2-3-t71-w0"
    )
    tok0 = claim0.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task0.task_id,
        actor=world.actors.executor,
        worker_id="p2-3-t71-w0",
        fencing_token=tok0,
        execution_ref="exec_t71_rollback",
    )
    # T33 rollback while still dispatched (via expired lease recovery proving
    # not_accepted + no side effects) -> returns to queued with attempt == 0.
    _expire_lease(session, claim0.lease.id)
    session.commit()
    recovery_actor = system_recovery_principal(world.org.company.id)
    rolled = worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        checker=lambda **_: ("not_accepted", True),
    )
    session.commit()
    assert any(
        item.task_id == task0.task_id and item.action == "attempt_rolled_back"
        for item in rolled
    )
    session.refresh(task0)
    assert task0.state == "queued"
    assert task0.attempt == 0
    # Now enter unknown with attempt == 0 via submission timeout (dispatch.timeout).
    claim0b = worker.claim_specific_task(
        session, task_id=task0.task_id, worker_id="p2-3-t71-w0b"
    )
    task_service.record_dispatch_failure(
        session,
        task_id=task0.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        worker_id="p2-3-t71-w0b",
        fencing_token=claim0b.lease.fencing_token,
        reason="submit_timeout_window",
    )
    worker.release_lease(
        session,
        task_id=task0.task_id,
        worker_id="p2-3-t71-w0b",
        fencing_token=claim0b.lease.fencing_token,
    )
    session.commit()
    session.refresh(task0)
    assert task0.state == "unknown"
    assert task0.attempt == 0

    # Open query window (mere waiting) MUST NOT trigger T71.
    with pytest.raises(TaskError) as exc_open:
        _reconcile_with_recovery_lease(
            session,
            world,
            task0,
            outcome="not_found",
            evidence_refs=("evidence:t71_still_waiting",),
            side_effect_conclusion=SIDE_EFFECT_NONE,
            query_window_closed=False,
        )
    assert exc_open.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    # Closed query window + NONE triggers T71 -> queued, attempt stays 0, fresh Grant.
    _reconcile_with_recovery_lease(
        session,
        world,
        task0,
        outcome="not_found",
        evidence_refs=("evidence:t71_never_accepted",),
        side_effect_conclusion=SIDE_EFFECT_NONE,
        query_window_closed=True,
    )
    session.commit()
    session.refresh(task0)
    assert task0.state == "queued"
    assert task0.attempt == 0
    assert task0.grant_id != old_grant0

    # (b) attempt >= 1 in unknown MUST NEVER take T71.
    task1 = _submit_online(session, world, key="idem_p2_3_t71_att1_forbidden")
    session.commit()
    _drive_online_to_unknown(
        session,
        world,
        task1,
        worker_id="p2-3-t71-w1",
        execution_ref="exec_t71_att1",
    )
    assert task1.attempt == 1

    with pytest.raises(TaskError) as exc_att1:
        _reconcile_with_recovery_lease(
            session,
            world,
            task1,
            outcome="not_found",
            evidence_refs=("evidence:t71_att1_invalid",),
            side_effect_conclusion=SIDE_EFFECT_NONE,
            query_window_closed=True,
        )
    assert exc_att1.value.reason_code == "task_active_attempt_unreconciled"
    session.rollback()

    # (c) T33 rollback is strictly forbidden once no longer dispatched.
    session.refresh(task1)
    assert task1.state == "unknown"
    no_rollback = worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        checker=lambda **_: ("not_accepted", True),
    )
    assert not any(item.task_id == task1.task_id for item in no_rollback)
    session.refresh(task1)
    assert task1.state == "unknown"
    assert task1.attempt == 1


def test_t73_unknown_discovers_external_success_escalates_needs_human_no_grant_revival(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online(session, world, key="idem_p2_3_t73_completed")
    old_grant_id = task.grant_id
    session.commit()

    _drive_online_to_unknown(
        session,
        world,
        task,
        worker_id="p2-3-t73-w1",
        execution_ref="exec_t73_1",
    )

    # Attempt has no recorded call_id -> supplying a fabricated call_id MUST be rejected.
    with pytest.raises(TaskError) as unbound_call_exc:
        _reconcile_with_recovery_lease(
            session,
            world,
            task,
            outcome="completed",
            evidence_refs=("evidence:external_provider_success_0001",),
            call_id="call_fabricated_t73",
        )
    assert unbound_call_exc.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    # Omitting call_id preserves unmatched external success for human review
    # without attributing PRESENT to the unverified attempt row.
    _reconcile_with_recovery_lease(
        session,
        world,
        task,
        outcome="completed",
        evidence_refs=("evidence:external_provider_success_0001",),
    )
    session.commit()
    session.refresh(task)

    assert task.state == "needs_human"
    assert task.needs_human_origin == "unknown"
    assert (task.result or {}).get("external_success_evidence_refs") == [
        "evidence:external_provider_success_0001"
    ]
    assert (task.result or {}).get("side_effect_conclusion") == SIDE_EFFECT_PRESENT
    assert (task.result or {}).get("no_side_effects") is False
    att = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == task.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert att is not None and att.call_id is None
    assert att.side_effect_conclusion == SIDE_EFFECT_UNKNOWN
    # Old grant MUST remain revoked (never revived).
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert old_grant is not None and old_grant.status == "revoked"


# ---------------------------------------------------------------------------
# 5. E2E lost-executor late-writeback regression (Design §7.1)
# ---------------------------------------------------------------------------


def test_e2e_duplicate_online_request_background_scan_and_lost_executor_late_writeback(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2E regression:
    1. Same online request arrives twice (same idempotency_key) -> single Task.
    2. Background worker scans concurrently -> never claims the online Task.
    3. Online worker claims (token 1), starts & runs, then loses connection
       (lease expires) while external outcome is still unknown.
    4. Higher-gen recovery lease (token 2) moves task to ``unknown``; no second
       external send occurs while outcome is unknown.
    5. Stale executor (token 1) returns late -> both result write and lease
       release are rejected without releasing the newer recovery lease (token 3).
    """
    idem_key = "idem_p2_3_e2e_lost_late_wb"
    t1 = _submit_online(session, world, key=idem_key)
    t2 = _submit_online(session, world, key=idem_key)
    assert t1.task_id == t2.task_id
    session.commit()

    # Background worker scan MUST NOT claim the online task.
    assert (
        worker.claim_task(
            session,
            worker_id="bg-scanner-1",
            actor=world.actors.executor,
            execution_mode="governed_resource_access",
        )
        is None
    )

    # Online worker 1 claims (token 1), dispatches, runs, and sends once.
    claim1 = worker.claim_specific_task(
        session, task_id=t1.task_id, worker_id="online-exec-1"
    )
    assert claim1.lease.fencing_token == 1
    task_service.start_attempt(
        session,
        task_id=t1.task_id,
        actor=world.actors.executor,
        worker_id="online-exec-1",
        fencing_token=1,
        execution_ref="exec_e2e_1",
    )
    task_service.mark_running(
        session,
        task_id=t1.task_id,
        actor=world.actors.executor,
        worker_id="online-exec-1",
        fencing_token=1,
        evidence_ref="evidence:e2e_start_1",
    )
    class _FakeExternalAdapter:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def send(self, call_id: str) -> None:
            self.calls.append(call_id)

    adapter = _FakeExternalAdapter()
    recorded_sends: list[str] = []
    real_recheck = task_service.recheck_execution

    def _instrumented_recheck(*args, **kwargs):
        result = real_recheck(*args, **kwargs)
        recorded_sends.append(str(kwargs.get("call_id")))
        return result

    monkeypatch.setattr(task_service, "recheck_execution", _instrumented_recheck)

    def _dispatch_external_call(*, call_id: str, worker_id: str, fencing_token: int) -> None:
        task_service.recheck_execution(
            session,
            task_id=t1.task_id,
            actor=world.actors.executor,
            capability=READ_CAPABILITY,
            call_id=call_id,
            worker_id=worker_id,
            fencing_token=fencing_token,
        )
        adapter.send(call_id)

    _dispatch_external_call(
        call_id="call_e2e_1", worker_id="online-exec-1", fencing_token=1
    )
    session.commit()

    # Original executor disconnects; lease expires.
    _expire_lease(session, claim1.lease.id)
    session.commit()

    # Higher-generation recovery takes over -> enters unknown (token 2).
    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert len(recovered) == 1
    assert recovered[0].action == "entered_unknown"
    session.refresh(t1)
    assert t1.state == "unknown"

    # While external outcome is unknown, neither background scan nor online claim
    # nor recheck can trigger a second external send.
    assert (
        worker.claim_task(
            session, worker_id="bg-scanner-2", actor=world.actors.executor
        )
        is None
    )
    with pytest.raises(TaskError):
        worker.claim_specific_task(
            session, task_id=t1.task_id, worker_id="online-exec-2"
        )
    with pytest.raises(TaskError):
        _dispatch_external_call(
            call_id="call_e2e_second_send",
            worker_id="online-exec-1",
            fencing_token=1,
        )
    assert recorded_sends == ["call_e2e_1"]
    assert adapter.calls == ["call_e2e_1"]

    # Reconciler acquires recovery lease (token 3).
    rec_lease = task_service.acquire_recovery_lease(
        session, task_id=t1.task_id, actor=recovery_actor
    )
    assert rec_lease.fencing_token == 3
    session.commit()

    # Lost executor (token 1) arrives late: result write & lease release MUST fail
    # and MUST NOT release recovery lease (token 3).
    with pytest.raises(TaskError) as late_res_err:
        task_service.record_attempt_result(
            session,
            task_id=t1.task_id,
            actor=world.actors.executor,
            outcome="completed",
            worker_id="online-exec-1",
            fencing_token=1,
            result_ref="result_e2e_late_1",
            evidence_refs=(EVIDENCE_REF,),
        )
    assert late_res_err.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as late_rel_err:
        worker.release_lease(
            session,
            task_id=t1.task_id,
            worker_id="online-exec-1",
            fencing_token=1,
        )
    assert late_rel_err.value.reason_code == "task_fencing_token_stale"

    session.refresh(rec_lease)
    assert rec_lease.released_at is None
    assert recorded_sends == ["call_e2e_1"]
    assert adapter.calls == ["call_e2e_1"]

    # Recovery lease holder (token 3) writes T55 NONE and releases cleanly.
    task_service.reconcile_task(
        session,
        task_id=t1.task_id,
        actor=recovery_actor,
        outcome="failed",
        evidence_refs=("evidence:e2e_stop_1",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:e2e_none_1",),
        call_id="call_e2e_1",
        attempt_number=1,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
    )
    worker.release_lease(
        session,
        task_id=t1.task_id,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
    )
    session.commit()
    session.refresh(t1)
    assert t1.state == "failed"


# ---------------------------------------------------------------------------
# 6. Alembic 0022 upgrade / downgrade / upgrade round-trip & constraints
# ---------------------------------------------------------------------------


def _assert_0022_schema(engine: Engine) -> None:
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("task_attempts")}
    expected_cols = {
        "call_id",
        "side_effect_conclusion",
        "side_effect_evidence_refs",
        "side_effect_evidence_source",
        "side_effect_reconciled_by",
        "side_effect_reconciled_at",
        "side_effect_operation_key",
        "side_effect_operation_fingerprint",
    }
    assert expected_cols.issubset(cols)
    checks = {c["name"] for c in inspector.get_check_constraints("task_attempts")}
    assert {
        "ck_task_attempts_side_effect_conclusion_allowed",
        "ck_task_attempts_side_effect_evidence_refs_array",
        "ck_task_attempts_side_effect_conclusion_evidence_required",
        "ck_task_attempts_side_effect_none_requires_stop",
    }.issubset(checks)
    indexes = {i["name"] for i in inspector.get_indexes("task_attempts")}
    assert "ix_task_attempts_task_id_conclusion" in indexes


def test_0022_upgrade_downgrade_upgrade_round_trip_and_constraints(
    engine: Engine,
) -> None:
    config = alembic_config()
    try:
        reset_task_state(engine)

        command.upgrade(config, "head")
        _assert_0022_schema(engine)
        command.check(config)

        # Clean downgrade to 0021 removes all 8 columns, 4 CHECK constraints, and index.
        command.downgrade(config, "0021_task_lease_fencing")
        inspector = inspect(engine)
        cols = {c["name"] for c in inspector.get_columns("task_attempts")}
        assert "side_effect_conclusion" not in cols
        assert "call_id" not in cols
        checks = {c["name"] for c in inspector.get_check_constraints("task_attempts")}
        assert "ck_task_attempts_side_effect_conclusion_allowed" not in checks
        indexes = {i["name"] for i in inspector.get_indexes("task_attempts")}
        assert "ix_task_attempts_task_id_conclusion" not in indexes

        # Re-upgrade to head and verify zero schema drift.
        command.upgrade(config, "head")
        _assert_0022_schema(engine)
        command.check(config)

        # Verify CHECK constraints reject invalid conclusion or missing source/refs,
        # and pre-adoption downgrade guard blocks downgrade once definite rows exist.
        with Session(engine) as s:
            from app.identity.seed import seed_permission_catalog
            from app.tests.catalog_helpers import publish_catalog_capabilities
            from app.tests.governance.helpers import make_org, publish_policy

            seed_permission_catalog(s)
            org = make_org(s)
            pol = publish_policy(s, org)
            publish_catalog_capabilities(
                s,
                company_id=org.company.id,
                approver_employee_id=org.admin.id,
                capabilities=(READ_CAPABILITY,),
            )
            req = resolve_employee_principal(s, employee_id=org.employee.id)
            own = resolve_employee_principal(s, employee_id=org.manager.id)
            task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_p2_3_mig_guard_1",
                goal=goal(summary="Migration 0022 constraint check"),
                owner=own,
                executor=req,
                execution_mode="advisory",
                resource_scope=scope(),
                requested_capabilities=(READ_CAPABILITY,),
                policy_set_id=pol.policy_set_id,
            )
            att = TaskAttempt(
                task_id=task.task_id,
                attempt_number=1,
                idempotency_key="idem_p2_3_mig_att_1",
                state="failed",
                started_at=utcnow(),
                ended_at=utcnow(),
                stop_confirmed=True,
                side_effect_conclusion=SIDE_EFFECT_NONE,
                side_effect_evidence_refs=["evidence:mig_none_1"],
                side_effect_evidence_source="reconciler:test",
            )
            s.add(att)
            s.commit()

            # Invalid enum rejected by CHECK constraint.
            with pytest.raises(IntegrityError):
                s.execute(
                    text(
                        "UPDATE task_attempts SET side_effect_conclusion = 'INVALID' WHERE id = :aid"
                    ),
                    {"aid": att.id},
                )
                s.flush()
            s.rollback()

            # Definite conclusion without source rejected by CHECK constraint.
            with pytest.raises(IntegrityError):
                s.execute(
                    text(
                        "UPDATE task_attempts SET side_effect_evidence_source = NULL WHERE id = :aid"
                    ),
                    {"aid": att.id},
                )
                s.flush()
            s.rollback()

            # Definite conclusion with empty refs rejected by CHECK constraint.
            with pytest.raises(IntegrityError):
                s.execute(
                    text(
                        "UPDATE task_attempts SET side_effect_evidence_refs = '[]'::jsonb WHERE id = :aid"
                    ),
                    {"aid": att.id},
                )
                s.flush()
            s.rollback()

        with pytest.raises(
            RuntimeError, match="cannot downgrade 0022_attempt_side_effect_ev"
        ):
            command.downgrade(config, "0021_task_lease_fencing")
        _assert_0022_schema(engine)
    finally:
        reset_task_state(engine)
        command.upgrade(config, "head")


# ---------------------------------------------------------------------------
# 7. Round-1 adversarial review regression tests (B1-B4, H1-H5, M1-M4, L1)
# ---------------------------------------------------------------------------


def test_r1_b1_b4_legacy_booleans_never_promote_to_none_and_t73_blocks_t61_at_attempt_zero(
    session: Session, world: TaskWorld
) -> None:
    # B1: record_attempt_result(side_effects_reconciled=True) without explicit NONE stays UNKNOWN.
    t_fail = submit_read(session, world, key="idem_p2_3_r1_b1_legacy")
    session.commit()
    claim_f = worker.claim_task(
        session, worker_id="r1-b1-w1", actor=world.actors.executor
    )
    assert claim_f is not None
    task_service.start_attempt(
        session,
        task_id=t_fail.task_id,
        actor=world.actors.executor,
        worker_id="r1-b1-w1",
        fencing_token=claim_f.lease.fencing_token,
        execution_ref="exec_r1_b1_1",
    )
    task_service.mark_running(
        session,
        task_id=t_fail.task_id,
        actor=world.actors.executor,
        worker_id="r1-b1-w1",
        fencing_token=claim_f.lease.fencing_token,
        evidence_ref="evidence:r1_b1_start",
    )
    task_service.record_attempt_result(
        session,
        task_id=t_fail.task_id,
        actor=world.actors.executor,
        outcome="failed",
        evidence_refs=("evidence:r1_b1_fail",),
        stop_confirmed=True,
        side_effects_reconciled=True,
        worker_id="r1-b1-w1",
        fencing_token=claim_f.lease.fencing_token,
    )
    session.commit()
    att = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == t_fail.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert att is not None and att.side_effect_conclusion == SIDE_EFFECT_UNKNOWN
    retried = task_service.retry_task(
        session, task_id=t_fail.task_id, actor=world.actors.owner
    )
    session.commit()
    assert retried.state == "needs_human"

    # B4: T73 on attempt == 0 blocks T61 redispatch even with side_effect_conclusion=NONE.
    t_t73 = submit_read(
        session,
        world,
        key="idem_p2_3_r1_b4_t73_att0",
        goal=goal(summary="P2-3 R1 B4 T73 attempt zero"),
    )
    session.commit()
    task_service.record_dispatch_failure(
        session,
        task_id=t_t73.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        reason="submit_timeout",
    )
    task_service.reconcile_task(
        session,
        task_id=t_t73.task_id,
        actor=world.actors.owner,
        outcome="completed",
        evidence_refs=("evidence:r1_b4_external_ok",),
    )
    session.commit()
    assert t_t73.state == "needs_human"
    assert t_t73.attempt == 0
    with pytest.raises(TaskError) as exc:
        task_service.takeover_task(
            session,
            task_id=t_t73.task_id,
            actor=world.actors.owner,
            action="redispatch",
            evidence_refs=("evidence:r1_b4_try_t61",),
            side_effect_conclusion=SIDE_EFFECT_NONE,
        )
    assert exc.value.reason_code == "task_unsafe_retry_forbidden"


def test_r1_h1_h2_m1_advisory_none_requires_lease_t71_requires_closed_window_and_override_guarded(
    session: Session, world: TaskWorld
) -> None:
    # H1: T55 NONE on advisory task without recovery lease fails closed.
    t_adv = submit_read(session, world, key="idem_p2_3_r1_h1_adv", retry_safe=False)
    session.commit()
    c_adv = worker.claim_task(
        session, worker_id="r1-h1-w1", actor=world.actors.executor
    )
    assert c_adv is not None
    task_service.start_attempt(
        session,
        task_id=t_adv.task_id,
        actor=world.actors.executor,
        worker_id="r1-h1-w1",
        fencing_token=c_adv.lease.fencing_token,
        execution_ref="exec_r1_h1_1",
    )
    task_service.mark_running(
        session,
        task_id=t_adv.task_id,
        actor=world.actors.executor,
        worker_id="r1-h1-w1",
        fencing_token=c_adv.lease.fencing_token,
        evidence_ref="evidence:r1_h1_start",
    )
    task_service.record_attempt_result(
        session,
        task_id=t_adv.task_id,
        actor=world.actors.executor,
        outcome="lost",
        evidence_refs=("evidence:r1_h1_lost",),
        worker_id="r1-h1-w1",
        fencing_token=c_adv.lease.fencing_token,
    )
    _expire_lease(session, c_adv.lease.id)
    session.commit()

    with pytest.raises(TaskError) as no_lease_exc:
        task_service.reconcile_task(
            session,
            task_id=t_adv.task_id,
            actor=world.actors.owner,
            outcome="failed",
            evidence_refs=("evidence:r1_h1_stop",),
            stop_confirmed=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            side_effect_evidence_refs=("evidence:r1_h1_none",),
        )
    assert no_lease_exc.value.reason_code == "task_lease_not_held"

    # With recovery lease it succeeds.
    _reconcile_with_recovery_lease(
        session,
        world,
        t_adv,
        outcome="failed",
        evidence_refs=("evidence:r1_h1_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:r1_h1_none",),
        attempt_number=1,
    )
    session.commit()

    # M1 / NEW-M1: bound non-owner executor gets task_unsafe_retry_forbidden;
    # outsider gets task_unauthorized_actor.
    with pytest.raises(TaskError) as override_exc:
        task_service.retry_task(
            session,
            task_id=t_adv.task_id,
            actor=world.actors.executor,
            action_safely_retryable=True,
        )
    assert override_exc.value.reason_code == "task_unsafe_retry_forbidden"
    with pytest.raises(TaskError) as outsider_exc:
        task_service.retry_task(
            session,
            task_id=t_adv.task_id,
            actor=world.actors.outsider,
            action_safely_retryable=True,
        )
    assert outsider_exc.value.reason_code == "task_unauthorized_actor"

    # H2 / B1: T71 rejects omitted query_window_closed, empty evidence_refs,
    # and legacy-only no_side_effect_evidence=True without side_effect_conclusion='NONE'.
    t_q = submit_read(session, world, key="idem_p2_3_r1_h2_t71")
    session.commit()
    task_service.record_dispatch_failure(
        session,
        task_id=t_q.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        reason="submit_timeout",
    )
    session.commit()
    with pytest.raises(TaskError) as omitted_win:
        task_service.reconcile_task(
            session,
            task_id=t_q.task_id,
            actor=world.actors.executor,
            outcome="not_found",
            no_side_effect_evidence=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            evidence_refs=("evidence:r1_h2_not_found",),
        )
    assert omitted_win.value.reason_code == "task_reconcile_evidence_missing"
    with pytest.raises(TaskError) as empty_refs:
        task_service.reconcile_task(
            session,
            task_id=t_q.task_id,
            actor=world.actors.executor,
            outcome="not_found",
            no_side_effect_evidence=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            query_window_closed=True,
            evidence_refs=(),
        )
    assert empty_refs.value.reason_code == "evidence_missing"
    with pytest.raises(TaskError) as legacy_only_t71:
        task_service.reconcile_task(
            session,
            task_id=t_q.task_id,
            actor=world.actors.executor,
            outcome="not_found",
            no_side_effect_evidence=True,
            query_window_closed=True,
            evidence_refs=("evidence:r1_h2_not_found",),
        )
    assert legacy_only_t71.value.reason_code == "task_reconcile_evidence_missing"


# ---------------------------------------------------------------------------
# 8. Round-2 adversarial review regression tests (NEW-B1, B2, B4, NEW-H1, H4, M4)
# ---------------------------------------------------------------------------


def test_r2_t33_consumed_confirmation_blocked_and_multi_call_and_t73_and_input_validation(
    session: Session, world: TaskWorld
) -> None:
    # NEW-B1: T33 rollback MUST be blocked once single-use confirmation is consumed.
    t_conf = submit_gated(
        session,
        world,
        key="idem_p2_3_r2_t33_consumed",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
    )
    conf = pending_confirmation(session, t_conf)
    task_service.confirm_task(
        session,
        task_id=t_conf.task_id,
        actor=world.actors.requester,
        confirmation_id=conf.confirmation_id,
        channel="web",
    )
    task_service.record_approval(
        session,
        task_id=t_conf.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    c_conf = worker.claim_specific_task(
        session, task_id=t_conf.task_id, worker_id="r2-t33-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_conf.task_id,
        actor=world.actors.executor,
        worker_id="r2-t33-w1",
        fencing_token=c_conf.lease.fencing_token,
        execution_ref="exec_r2_t33_1",
    )
    task_service.recheck_execution(
        session,
        task_id=t_conf.task_id,
        actor=world.actors.executor,
        capability=GATED_CAPABILITY,
        call_id="call_r2_t33_1",
        worker_id="r2-t33-w1",
        fencing_token=c_conf.lease.fencing_token,
    )
    _expire_lease(session, c_conf.lease.id)
    session.commit()
    recovery_actor = system_recovery_principal(world.org.company.id)
    rec_actions = worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        checker=lambda **_: ("not_accepted", True),
    )
    session.commit()
    session.refresh(t_conf)
    assert any(
        item.task_id == t_conf.task_id and item.action == "entered_unknown"
        for item in rec_actions
    )
    assert t_conf.state == "unknown"
    assert t_conf.attempt == 1

    # B2.1: record_attempt_result(NONE) rejects omitted call_id when attempt has call_id.
    t_call = _submit_online(session, world, key="idem_p2_3_r2_b21_call_id")
    session.commit()
    c_call = worker.claim_specific_task(
        session, task_id=t_call.task_id, worker_id="r2-b21-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_call.task_id,
        actor=world.actors.executor,
        worker_id="r2-b21-w1",
        fencing_token=c_call.lease.fencing_token,
        execution_ref="exec_r2_b21_1",
    )
    task_service.mark_running(
        session,
        task_id=t_call.task_id,
        actor=world.actors.executor,
        worker_id="r2-b21-w1",
        fencing_token=c_call.lease.fencing_token,
        evidence_ref="evidence:r2_b21_start",
    )
    task_service.recheck_execution(
        session,
        task_id=t_call.task_id,
        actor=world.actors.executor,
        capability=READ_CAPABILITY,
        call_id="call_r2_b21_1",
        worker_id="r2-b21-w1",
        fencing_token=c_call.lease.fencing_token,
    )
    with pytest.raises(TaskError) as missing_call_exc:
        task_service.record_attempt_result(
            session,
            task_id=t_call.task_id,
            actor=world.actors.executor,
            outcome="failed",
            evidence_refs=("evidence:r2_b21_stop",),
            stop_confirmed=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            side_effect_evidence_refs=("evidence:r2_b21_none",),
            worker_id="r2-b21-w1",
            fencing_token=c_call.lease.fencing_token,
        )
    assert missing_call_exc.value.reason_code == "task_reconcile_evidence_missing"

    # B2.2: multi-call attempt fails closed on T65 -> escalates to T70 needs_human.
    t_multi = _submit_online(
        session, world, key="idem_p2_3_r2_b22_multicall", max_calls=3
    )
    session.commit()
    c_multi = worker.claim_specific_task(
        session, task_id=t_multi.task_id, worker_id="r2-b22-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_multi.task_id,
        actor=world.actors.executor,
        worker_id="r2-b22-w1",
        fencing_token=c_multi.lease.fencing_token,
        execution_ref="exec_r2_b22_1",
    )
    task_service.mark_running(
        session,
        task_id=t_multi.task_id,
        actor=world.actors.executor,
        worker_id="r2-b22-w1",
        fencing_token=c_multi.lease.fencing_token,
        evidence_ref="evidence:r2_b22_start",
    )
    task_service.recheck_execution(
        session,
        task_id=t_multi.task_id,
        actor=world.actors.executor,
        capability=READ_CAPABILITY,
        call_id="call_r2_b22_1",
        worker_id="r2-b22-w1",
        fencing_token=c_multi.lease.fencing_token,
    )
    task_service.recheck_execution(
        session,
        task_id=t_multi.task_id,
        actor=world.actors.executor,
        capability=READ_CAPABILITY,
        call_id="call_r2_b22_2",
        worker_id="r2-b22-w1",
        fencing_token=c_multi.lease.fencing_token,
    )
    _expire_lease(session, c_multi.lease.id)
    session.commit()
    worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    att_multi = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == t_multi.task_id,
            TaskAttempt.attempt_number == 1,
        )
    )
    assert att_multi is not None and att_multi.call_id == "call_r2_b22_1"
    with pytest.raises(TaskError) as wrong_multi_call_exc:
        _reconcile_with_recovery_lease(
            session,
            world,
            t_multi,
            outcome="failed",
            evidence_refs=("evidence:r2_b22_stop",),
            stop_confirmed=True,
            side_effect_conclusion=SIDE_EFFECT_NONE,
            side_effect_evidence_refs=("evidence:r2_b22_none",),
            call_id="call_r2_b22_2",
            attempt_number=1,
        )
    assert wrong_multi_call_exc.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    _reconcile_with_recovery_lease(
        session,
        world,
        t_multi,
        outcome="failed",
        evidence_refs=("evidence:r2_b22_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:r2_b22_none",),
        call_id="call_r2_b22_1",
        attempt_number=1,
    )
    session.commit()
    assert set(((t_multi.result or {}).get("attempt_call_ids") or {}).get("1") or ()) == {
        "call_r2_b22_1",
        "call_r2_b22_2",
    }

    # NEW-H1: non-bool action_safely_retryable rejected with required_input_missing.
    with pytest.raises(TaskError) as non_bool_exc:
        task_service.retry_task(
            session,
            task_id=t_multi.task_id,
            actor=world.actors.owner,
            action_safely_retryable=1,  # type: ignore[arg-type]
        )
    assert non_bool_exc.value.reason_code == "required_input_missing"

    # Multi-call attempt MUST escalate via T70 rather than auto-requeue.
    multi_grants_before = len(
        list(
            session.scalars(
                select(ExecutionGrant).where(
                    ExecutionGrant.task_id == t_multi.task_id
                )
            )
        )
    )
    multi_budget_before = t_multi.retry_budget_remaining
    multi_retried = task_service.retry_task(
        session, task_id=t_multi.task_id, actor=world.actors.owner
    )
    session.commit()
    multi_grants_after = len(
        list(
            session.scalars(
                select(ExecutionGrant).where(
                    ExecutionGrant.task_id == t_multi.task_id
                )
            )
        )
    )
    assert multi_retried.state == "needs_human"
    assert (multi_retried.result or {}).get("requeue_count", 0) == 0
    assert multi_grants_after == multi_grants_before
    assert multi_retried.retry_budget_remaining == multi_budget_before

    # B4: T73 rejects empty evidence_refs and persists PRESENT onto attempt.
    t_t73 = _submit_online(session, world, key="idem_p2_3_r2_b4_t73")
    session.commit()
    _drive_online_to_unknown(
        session,
        world,
        t_t73,
        worker_id="r2-b4-w1",
        execution_ref="exec_r2_b4_1",
        call_id="call_r2_b4_1",
    )
    with pytest.raises(TaskError) as empty_t73_exc:
        _reconcile_with_recovery_lease(
            session,
            world,
            t_t73,
            outcome="completed",
            evidence_refs=(),
        )
    assert empty_t73_exc.value.reason_code == "evidence_missing"
    session.rollback()

    _reconcile_with_recovery_lease(
        session,
        world,
        t_t73,
        outcome="completed",
        evidence_refs=("evidence:r2_b4_ext_ok",),
        call_id="call_r2_b4_1",
    )
    session.commit()
    att_t73 = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == t_t73.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert att_t73 is not None
    assert att_t73.side_effect_conclusion == SIDE_EFFECT_PRESENT
    assert att_t73.side_effect_evidence_refs == ["evidence:r2_b4_ext_ok"]
    assert att_t73.side_effect_evidence_source is not None


def test_r2_h4_op_conflict_and_m4_pdp_gate_failure_escalate_to_t70(
    session: Session, world: TaskWorld
) -> None:
    # H4: non-recoverable BusinessOperation status escalates retry_task to T70.
    service_id = session.scalar(
        select(DispatchService.id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .where(DispatchServiceCompany.company_id == world.org.company.id)
        .limit(1)
    )
    assert service_id is not None
    content = {"invoice_id": "INV-R2-H4-001", "amount": "50.00"}
    op = register_or_resolve_business_operation(
        session,
        company_id=world.org.company.id,
        service_id=service_id,
        business_domain="expense",
        action="read",
        business_content=content,
        explicit_operation_key="op_p2_3_r2_h4_001",
        now=utcnow(),
    ).operation
    session.flush()
    t_h4 = task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key="idem_p2_3_r2_h4",
        goal=goal(summary="R2 H4 op conflict"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority="high",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAPABILITY,),
        policy_set_id=world.policy.policy_set_id,
        business_operation_id=op.id,
        business_content=content,
        call_role="primary_write",
        max_attempts=3,
        retry_budget=2,
        retry_safe=True,
        now=utcnow(),
    )
    session.commit()
    _drive_online_to_unknown(
        session,
        world,
        t_h4,
        worker_id="r2-h4-w1",
        execution_ref="exec_r2_h4_1",
        call_id="call_r2_h4_1",
    )
    _reconcile_with_recovery_lease(
        session,
        world,
        t_h4,
        outcome="failed",
        evidence_refs=("evidence:r2_h4_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:r2_h4_none",),
        call_id="call_r2_h4_1",
        attempt_number=1,
        operation_key=op.operation_key,
        operation_fingerprint=op.operation_fingerprint,
    )
    op.status = "unknown"
    session.commit()
    h4_res = task_service.retry_task(
        session, task_id=t_h4.task_id, actor=world.actors.owner
    )
    session.commit()
    assert h4_res.state == "needs_human"
    assert h4_res.needs_human_origin == "failed"

    # M4: PDP gate failure (expired confirmation) during retry_task escalates to T70.
    t_m4 = submit_gated(
        session,
        world,
        key="idem_p2_3_r2_m4_pdp",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
    )
    conf = pending_confirmation(session, t_m4)
    task_service.confirm_task(
        session,
        task_id=t_m4.task_id,
        actor=world.actors.requester,
        confirmation_id=conf.confirmation_id,
        channel="web",
    )
    task_service.record_approval(
        session,
        task_id=t_m4.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    session.commit()
    c_m4 = worker.claim_specific_task(
        session, task_id=t_m4.task_id, worker_id="r2-m4-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_m4.task_id,
        actor=world.actors.executor,
        worker_id="r2-m4-w1",
        fencing_token=c_m4.lease.fencing_token,
        execution_ref="exec_r2_m4_1",
    )
    task_service.mark_running(
        session,
        task_id=t_m4.task_id,
        actor=world.actors.executor,
        worker_id="r2-m4-w1",
        fencing_token=c_m4.lease.fencing_token,
        evidence_ref="evidence:r2_m4_start",
    )
    _expire_lease(session, c_m4.lease.id)
    session.commit()
    recovery_actor = system_recovery_principal(world.org.company.id)
    worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    _reconcile_with_recovery_lease(
        session,
        world,
        t_m4,
        outcome="failed",
        evidence_refs=("evidence:r2_m4_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:r2_m4_none",),
        attempt_number=1,
    )
    session.commit()
    # Retry after confirmation TTL expires -> PDP requires confirmation -> T70 needs_human.
    m4_res = task_service.retry_task(
        session,
        task_id=t_m4.task_id,
        actor=world.actors.owner,
        now=utcnow() + timedelta(hours=2),
    )
    session.commit()
    assert m4_res.state == "needs_human"
    assert m4_res.needs_human_origin == "failed"


# ---------------------------------------------------------------------------
# 9. Round-3 adversarial review regression tests (NEW-R3-H1, B4, H3)
# ---------------------------------------------------------------------------


def test_r3_t61_call_id_guard_no_orphan_grant_and_t73_abandoned_attempt_guard(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    # NEW-R3-H1: T61 redispatch on an attempt with a recorded call_id rejects
    # omitted/mismatched call_id with zero orphan grants, and succeeds with matching call_id.
    t_t61 = _submit_online(session, world, key="idem_p2_3_r3_t61_call_id")
    session.commit()
    c_t61 = worker.claim_specific_task(
        session, task_id=t_t61.task_id, worker_id="r3-t61-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_t61.task_id,
        actor=world.actors.executor,
        worker_id="r3-t61-w1",
        fencing_token=c_t61.lease.fencing_token,
        execution_ref="exec_r3_t61_1",
    )
    task_service.mark_running(
        session,
        task_id=t_t61.task_id,
        actor=world.actors.executor,
        worker_id="r3-t61-w1",
        fencing_token=c_t61.lease.fencing_token,
        evidence_ref="evidence:r3_t61_start",
    )
    task_service.recheck_execution(
        session,
        task_id=t_t61.task_id,
        actor=world.actors.executor,
        capability=READ_CAPABILITY,
        call_id="call_r3_t61_1",
        worker_id="r3-t61-w1",
        fencing_token=c_t61.lease.fencing_token,
    )
    task_service.escalate_task(
        session,
        task_id=t_t61.task_id,
        actor=world.actors.owner,
        reason_code="execution_deadline_exceeded",
        worker_id="r3-t61-w1",
        fencing_token=c_t61.lease.fencing_token,
    )
    session.commit()
    assert t_t61.state == "needs_human"

    from app.tasks._service import recovery as recovery_mod

    fresh_decision_calls = 0
    real_fresh_retry_decision = recovery_mod._fresh_retry_decision

    def _counting_fresh_retry_decision(*args, **kwargs):
        nonlocal fresh_decision_calls
        fresh_decision_calls += 1
        return real_fresh_retry_decision(*args, **kwargs)

    monkeypatch.setattr(
        recovery_mod, "_fresh_retry_decision", _counting_fresh_retry_decision
    )

    grants_before = len(
        list(
            session.scalars(
                select(ExecutionGrant).where(
                    ExecutionGrant.task_id == t_t61.task_id
                )
            )
        )
    )
    # Omitted call_id -> refused BEFORE issuing a fresh grant.
    with pytest.raises(TaskError) as omit_call_exc:
        task_service.takeover_task(
            session,
            task_id=t_t61.task_id,
            actor=world.actors.owner,
            action="redispatch",
            evidence_refs=("evidence:r3_t61_stop_none",),
            side_effect_conclusion=SIDE_EFFECT_NONE,
        )
    assert omit_call_exc.value.reason_code == "task_reconcile_evidence_missing"
    assert fresh_decision_calls == 0
    assert (
        len(
            list(
                session.scalars(
                    select(ExecutionGrant).where(
                        ExecutionGrant.task_id == t_t61.task_id
                    )
                )
            )
        )
        == grants_before
    )
    session.rollback()

    # Wrong call_id -> refused BEFORE issuing a fresh grant.
    with pytest.raises(TaskError) as wrong_call_exc:
        task_service.takeover_task(
            session,
            task_id=t_t61.task_id,
            actor=world.actors.owner,
            action="redispatch",
            evidence_refs=("evidence:r3_t61_stop_none",),
            side_effect_conclusion=SIDE_EFFECT_NONE,
            call_id="call_r3_t61_wrong",
        )
    assert wrong_call_exc.value.reason_code == "task_reconcile_evidence_missing"
    assert fresh_decision_calls == 0
    assert (
        len(
            list(
                session.scalars(
                    select(ExecutionGrant).where(
                        ExecutionGrant.task_id == t_t61.task_id
                    )
                )
            )
        )
        == grants_before
    )
    session.rollback()

    # Matching call_id -> succeeds cleanly.
    redispatched = task_service.takeover_task(
        session,
        task_id=t_t61.task_id,
        actor=world.actors.owner,
        action="redispatch",
        evidence_refs=("evidence:r3_t61_stop_none",),
        side_effect_conclusion=SIDE_EFFECT_NONE,
        call_id="call_r3_t61_1",
    )
    session.commit()
    assert fresh_decision_calls == 1
    assert redispatched.state == "queued"

    # B4: T73 at attempt == 0 after a T33 rollback MUST NOT mutate the historical
    # abandoned TaskAttempt row and rejects mismatched attempt_number.
    t_ab = _submit_online(session, world, key="idem_p2_3_r3_b4_abandoned")
    session.commit()
    c_ab = worker.claim_specific_task(
        session, task_id=t_ab.task_id, worker_id="r3-b4-ab-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_ab.task_id,
        actor=world.actors.executor,
        worker_id="r3-b4-ab-w1",
        fencing_token=c_ab.lease.fencing_token,
        execution_ref="exec_r3_b4_ab_1",
    )
    _expire_lease(session, c_ab.lease.id)
    session.commit()
    recovery_actor = system_recovery_principal(world.org.company.id)
    worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        checker=lambda **_: ("not_accepted", True),
    )
    session.commit()
    session.refresh(t_ab)
    assert t_ab.state == "queued" and t_ab.attempt == 0

    c_ab2 = worker.claim_specific_task(
        session, task_id=t_ab.task_id, worker_id="r3-b4-ab-w2"
    )
    task_service.record_dispatch_failure(
        session,
        task_id=t_ab.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        worker_id="r3-b4-ab-w2",
        fencing_token=c_ab2.lease.fencing_token,
        reason="submit_timeout_after_rollback",
    )
    worker.release_lease(
        session,
        task_id=t_ab.task_id,
        worker_id="r3-b4-ab-w2",
        fencing_token=c_ab2.lease.fencing_token,
    )
    session.commit()

    # Mismatched attempt_number rejected on T73.
    with pytest.raises(TaskError) as bad_att_t73:
        _reconcile_with_recovery_lease(
            session,
            world,
            t_ab,
            outcome="completed",
            evidence_refs=("evidence:r3_b4_ab_ext_ok",),
            attempt_number=1,
        )
    assert bad_att_t73.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    _reconcile_with_recovery_lease(
        session,
        world,
        t_ab,
        outcome="completed",
        evidence_refs=("evidence:r3_b4_ab_ext_ok",),
        attempt_number=0,
    )
    session.commit()
    session.refresh(t_ab)
    assert t_ab.state == "needs_human"
    assert (t_ab.result or {}).get("side_effect_conclusion") == SIDE_EFFECT_PRESENT
    abandoned_att = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == t_ab.task_id, TaskAttempt.attempt_number == 1
        )
    )
    assert abandoned_att is not None
    assert abandoned_att.state == "abandoned"
    assert abandoned_att.side_effect_conclusion == SIDE_EFFECT_UNKNOWN


def test_r3_h3_escalate_overdue_tasks_and_retry_task_shared_auth_source_no_deadlock(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    # H3: Two distinct BusinessOperations sharing a HubToken auth source;
    # escalate_overdue_tasks and retry_task run concurrently without deadlocking.
    from app.identity.authorization import Principal
    from app.identity.hub_tokens import issue_token

    service_id = session.scalar(
        select(DispatchService.id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .where(DispatchServiceCompany.company_id == world.org.company.id)
        .limit(1)
    )
    assert service_id is not None
    now = utcnow()
    issued = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.flush()
    shared_auth_source = {
        "source_kind": "hub_token",
        "company_id": issued.company_id,
        "employee_id": issued.employee_id,
        "token_id": issued.token_id,
        "audience": issued.audience,
        "scopes": list(issued.scopes),
        "expires_at": issued.expires_at,
    }

    content_a = {"invoice_id": "INV-R3-H3-A", "amount": "10.00"}
    content_b = {"invoice_id": "INV-R3-H3-B", "amount": "20.00"}
    op_a = register_or_resolve_business_operation(
        session,
        company_id=world.org.company.id,
        service_id=service_id,
        business_domain="expense",
        action="read",
        business_content=content_a,
        explicit_operation_key="op_p2_3_r3_h3_a",
        now=now,
    ).operation
    op_b = register_or_resolve_business_operation(
        session,
        company_id=world.org.company.id,
        service_id=service_id,
        business_domain="expense",
        action="read",
        business_content=content_b,
        explicit_operation_key="op_p2_3_r3_h3_b",
        now=now,
    ).operation
    session.flush()

    # Task A: overdue queued task on op_a + shared_auth_source.
    task_a = task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key="idem_p2_3_r3_h3_task_a",
        goal=goal(summary="R3 H3 overdue A"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority="high",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAPABILITY,),
        policy_set_id=world.policy.policy_set_id,
        auth_source=shared_auth_source,
        business_operation_id=op_a.id,
        business_content=content_a,
        call_role="primary_write",
        due_at=now + timedelta(minutes=5),
        now=now,
    )
    # Task B_overdue: second SLA-eligible queued task on op_b + shared_auth_source
    # so escalate_overdue_tasks locks BOTH op_a and op_b alongside shared_auth_source
    # in the same batch while retry_task concurrently targets task_b on op_b.
    task_b_overdue = task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key="idem_p2_3_r3_h3_task_b_overdue",
        goal=goal(summary="R3 H3 overdue B readback"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority="high",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAPABILITY,),
        policy_set_id=world.policy.policy_set_id,
        auth_source=shared_auth_source,
        business_operation_id=op_b.id,
        business_content=content_b,
        call_role="verify_readback",
        due_at=now + timedelta(minutes=5),
        now=now,
    )
    # Task B: failed task with NONE proof on op_b + shared_auth_source ready for T65.
    task_b = task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key="idem_p2_3_r3_h3_task_b",
        goal=goal(summary="R3 H3 retry B"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority="high",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAPABILITY,),
        policy_set_id=world.policy.policy_set_id,
        auth_source=shared_auth_source,
        business_operation_id=op_b.id,
        business_content=content_b,
        call_role="primary_write",
        max_attempts=3,
        retry_budget=2,
        retry_safe=True,
        now=now,
    )
    session.commit()
    _drive_online_to_unknown(
        session,
        world,
        task_b,
        worker_id="r3-h3-b-w1",
        execution_ref="exec_r3_h3_b_1",
        call_id="call_r3_h3_b_1",
    )
    _reconcile_with_recovery_lease(
        session,
        world,
        task_b,
        outcome="failed",
        evidence_refs=("evidence:r3_h3_b_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:r3_h3_b_none",),
        call_id="call_r3_h3_b_1",
        attempt_number=1,
        operation_key=op_b.operation_key,
        operation_fingerprint=op_b.operation_fingerprint,
    )
    session.commit()

    later = now + timedelta(minutes=10)
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def _run_escalate() -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                rec_actor = system_recovery_principal(world.org.company.id)
                worker.escalate_overdue_tasks(s, actor=rec_actor, now=later)
                s.commit()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _run_retry() -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                owner = resolve_employee_principal(
                    s, employee_id=world.org.manager.id
                )
                task_service.retry_task(
                    s, task_id=task_b.task_id, actor=owner, now=later
                )
                s.commit()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t_esc = threading.Thread(target=_run_escalate)
    t_ret = threading.Thread(target=_run_retry)
    t_esc.start()
    t_ret.start()
    t_esc.join(timeout=15)
    t_ret.join(timeout=15)
    assert not t_esc.is_alive(), "escalate_overdue_tasks thread hung"
    assert not t_ret.is_alive(), "retry_task thread hung"

    assert not errors, f"unexpected lock-order errors: {errors!r}"
    assert not any(isinstance(e, OperationalError) for e in errors)

    session.expire_all()
    task_a_after = session.scalar(select(Task).where(Task.task_id == task_a.task_id))
    task_b_overdue_after = session.scalar(
        select(Task).where(Task.task_id == task_b_overdue.task_id)
    )
    task_b_after = session.scalar(select(Task).where(Task.task_id == task_b.task_id))
    assert task_a_after is not None and task_a_after.state in {
        "timed_out",
        "needs_human",
    }
    assert task_b_overdue_after is not None and task_b_overdue_after.state in {
        "timed_out",
        "needs_human",
    }
    assert task_b_after is not None and task_b_after.state == "queued"
