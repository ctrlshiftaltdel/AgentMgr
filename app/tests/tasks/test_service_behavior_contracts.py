"""Behavioral protection contract tests for ``app.tasks.service`` (Q1 / #172).

Locks the six core lifecycle domains — submit/intake, responsibility &
qualification, approval & confirmation, execution/dispatch/attempt, reconcile &
recovery, and result verification / PEP recheck — covering both positive
semantics and negative rejections, plus the ``_perform_transition`` facade
monkeypatch hook relied on by downstream tests.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.governance.policies import payload_hash
from app.tasks import service
from app.tasks.errors import (
    ConfirmationError,
    DependencyError,
    IdempotencyConflict,
    OwnerError,
    TaskError,
    TaskStateConflict,
)
from app.tasks.models import TaskEvent
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import (
    EVIDENCE_REF,
    GATED_CAPABILITY,
    READ_CAPABILITY,
    claim,
    dispatch_and_run,
    evidence,
    goal,
    move_to_verifying,
    pending_confirmation,
    submit_gated,
    submit_read,
)
from app.workflow.models import OutboxEvent


# ---------------------------------------------------------------------------
# 1. Submit / intake contracts
# ---------------------------------------------------------------------------


def test_contract_submit_idempotent_replay_and_conflict(
    session: Session, world: TaskWorld
) -> None:
    first = submit_read(session, world, key="idem_q1_submit_001")
    session.flush()
    event_count_after_first = len(
        session.scalars(select(TaskEvent).where(TaskEvent.task_id == first.task_id)).all()
    )

    replayed = submit_read(session, world, key="idem_q1_submit_001")
    assert replayed.task_id == first.task_id
    event_count_after_replay = len(
        session.scalars(select(TaskEvent).where(TaskEvent.task_id == first.task_id)).all()
    )
    assert event_count_after_replay == event_count_after_first

    with pytest.raises(IdempotencyConflict):
        submit_read(
            session,
            world,
            key="idem_q1_submit_001",
            goal=goal(summary="Mutated goal under same idempotency key"),
        )


def test_contract_submit_rejects_missing_owner_and_duplicate_active_goal(
    session: Session, world: TaskWorld
) -> None:
    with pytest.raises(OwnerError) as owner_exc:
        submit_read(session, world, key="idem_q1_no_owner", owner=None)  # type: ignore[arg-type]
    assert owner_exc.value.reason_code == "accountable_owner_missing"

    submit_read(
        session,
        world,
        key="idem_q1_dup_1",
        goal=goal(summary="Unique Q1 duplicate detection goal"),
    )
    session.flush()

    with pytest.raises(TaskError) as exc_info:
        submit_read(
            session,
            world,
            key="idem_q1_dup_2",
            goal=goal(summary="Unique Q1 duplicate detection goal"),
        )
    assert exc_info.value.reason_code == "task_duplicate"


# ---------------------------------------------------------------------------
# 2. Responsibility & qualification contracts
# ---------------------------------------------------------------------------


def test_contract_assign_and_dependency_graph_invariants(
    session: Session, world: TaskWorld
) -> None:
    prereq = submit_read(
        session, world, key="idem_q1_dep_prereq", goal=goal(summary="Prerequisite task")
    )
    dependent = submit_read(
        session, world, key="idem_q1_dep_child", goal=goal(summary="Dependent task")
    )
    session.flush()

    # Self-dependency is rejected
    with pytest.raises(DependencyError):
        service.add_dependency(
            session,
            task_id=dependent.task_id,
            depends_on_task_id=dependent.task_id,
            actor=world.actors.owner,
        )

    # Valid dependency blocks child until prerequisite succeeds
    service.add_dependency(
        session,
        task_id=dependent.task_id,
        depends_on_task_id=prereq.task_id,
        actor=world.actors.owner,
    )
    session.flush()
    assert service.dependency_blockers(session, dependent.task_id) == (prereq.task_id,)

    # Cycle is rejected
    with pytest.raises(DependencyError):
        service.add_dependency(
            session,
            task_id=prereq.task_id,
            depends_on_task_id=dependent.task_id,
            actor=world.actors.owner,
        )

    # Reassignment on already-queued task is refused
    with pytest.raises(TaskError) as queued_exc:
        service.assign_task(
            session,
            task_id=dependent.task_id,
            actor=world.actors.owner,
            assignee=world.actors.approver,
        )
    assert queued_exc.value.reason_code == "task_invalid_transition"

    # Pre-execution gated task accepts authorized reassignment and rejects outsider
    gated = submit_gated(
        session, world, key="idem_q1_assign_gated", goal=goal(summary="Assignable gated task")
    )
    session.flush()
    with pytest.raises(TaskError):
        service.assign_task(
            session,
            task_id=gated.task_id,
            actor=world.actors.outsider,
            assignee=world.actors.approver,
        )
    updated = service.assign_task(
        session,
        task_id=gated.task_id,
        actor=world.actors.owner,
        assignee=world.actors.approver,
    )
    assert updated.assignee_principal_id == world.actors.approver.principal_id


# ---------------------------------------------------------------------------
# 3. Approval & confirmation contracts
# ---------------------------------------------------------------------------


def test_contract_approval_independence_and_confirmation_single_use(
    session: Session, world: TaskWorld
) -> None:
    payload = {"amount": 100, "currency": "CNY"}
    task = submit_gated(session, world, key="idem_q1_gate_001", payload=payload)
    session.flush()
    assert task.state == "awaiting_confirmation"

    conf = pending_confirmation(session, task)
    task = service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        confirmation_id=conf.confirmation_id,
    )
    session.flush()
    assert task.state == "awaiting_approval"

    # Self-approval by requester or owner is refused
    with pytest.raises(OwnerError) as req_exc:
        service.record_approval(
            session,
            task_id=task.task_id,
            actor=world.actors.requester,
            decision="approve",
        )
    assert req_exc.value.reason_code == "self_approval_forbidden"
    with pytest.raises(OwnerError) as own_exc:
        service.record_approval(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            decision="approve",
        )
    assert own_exc.value.reason_code == "self_approval_forbidden"

    # Independent approver advances task to queued
    task = service.record_approval(
        session,
        task_id=task.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    session.flush()
    assert task.state == "queued"

    # Standalone confirmation TTL cap and single-use + payload hash checks
    with pytest.raises(TaskError):
        service.create_confirmation(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            payload={"amount": 100},
            ttl_seconds=service.CONFIRMATION_MAX_TTL_SECONDS + 1,
        )

    created = service.create_confirmation(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        payload=payload,
    )
    session.flush()
    service.satisfy_confirmation(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        confirmation_id=created.confirmation_id,
        payload=payload,
    )
    session.flush()

    # Wrong payload hash is rejected
    with pytest.raises(ConfirmationError):
        service.consume_confirmation(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            confirmation_id=created.confirmation_id,
            call_id="call_q1_wrong_hash",
            payload_hash_value=payload_hash({"amount": 999}),
        )

    # Matching payload hash succeeds once, second consumption is refused
    consumed = service.consume_confirmation(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        confirmation_id=created.confirmation_id,
        call_id="call_q1_valid",
        payload_hash_value=created.payload_hash,
    )
    assert consumed.status == "consumed"
    with pytest.raises(ConfirmationError):
        service.consume_confirmation(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            confirmation_id=created.confirmation_id,
            call_id="call_q1_replay",
            payload_hash_value=created.payload_hash,
        )


# ---------------------------------------------------------------------------
# 4. Execution / dispatch / attempt & cancellation contracts
# ---------------------------------------------------------------------------


def test_contract_execution_dispatch_attempt_and_cancel_terminal_guard(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world, key="idem_q1_exec_001")
    session.flush()
    initial_rev = task.state_revision

    lease = claim(session, world, worker_id="worker-q1")
    # Stale expected_revision raises exact TaskStateConflict
    with pytest.raises(TaskStateConflict):
        service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="worker-q1",
            fencing_token=lease.lease.fencing_token,
            execution_ref="exec_q1_bad_rev",
            expected_revision=initial_rev + 99,
        )

    # Wrong fencing token is rejected with exact reason code
    with pytest.raises(TaskError) as fence_exc:
        service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="worker-q1",
            fencing_token=lease.lease.fencing_token + 99,
            execution_ref="exec_q1_bad",
        )
    assert fence_exc.value.reason_code == "task_fencing_token_stale"

    dispatched = service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="worker-q1",
        fencing_token=lease.lease.fencing_token,
        execution_ref="exec_q1_ok",
    )
    assert dispatched.state == "dispatched"
    assert dispatched.state_revision > initial_rev

    running = service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="worker-q1",
        fencing_token=lease.lease.fencing_token,
        evidence_ref="evidence:q1_started",
    )
    assert running.state == "running"

    # Cancellation flow: running -> cancel_requested -> cancelled, then terminal write rejected
    cancelling = service.request_cancel(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    assert cancelling.state == "cancel_requested"
    cancelled = service.confirm_stop(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        evidence_refs=["evidence:q1_stopped"],
        stop_confirmed=True,
        side_effects_reconciled=True,
        worker_id="worker-q1",
        fencing_token=lease.lease.fencing_token,
    )
    assert cancelled.state == "cancelled"

    # Audit and outbox rows were emitted in-transaction for this task
    assert (
        session.scalars(
            select(AuditEvent).where(AuditEvent.resource_id == task.task_id)
        ).first()
        is not None
    )
    assert (
        session.scalars(
            select(OutboxEvent).where(OutboxEvent.aggregate_id == task.task_id)
        ).first()
        is not None
    )

    # Terminal tasks refuse further mutations
    with pytest.raises(TaskError) as term_exc:
        service.retry_task(session, task_id=task.task_id, actor=world.actors.owner)
    assert term_exc.value.reason_code == "task_invalid_transition"


# ---------------------------------------------------------------------------
# 5. Reconcile & recovery contracts
# ---------------------------------------------------------------------------


def test_contract_recovery_reconcile_and_escalation_takeover(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session, world, key="idem_q1_rec_001", goal=goal(summary="Recoverable read task")
    )
    session.flush()
    fencing = dispatch_and_run(session, world, task, worker_id="worker-q1-rec")

    # Lost execution outcome moves to unknown for reconciliation
    unknown = service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="lost",
        worker_id="worker-q1-rec",
        fencing_token=fencing,
        evidence_refs=["evidence:q1_lost"],
    )
    assert unknown.state == "unknown"

    # Outsider cannot reconcile
    with pytest.raises(TaskError):
        service.reconcile_task(
            session,
            task_id=task.task_id,
            actor=world.actors.outsider,
            outcome="stopped",
            stop_confirmed=True,
            evidence_refs=["evidence:q1_stopped_after_loss"],
        )

    # T71 (not_found) is rejected once an attempt has already started
    with pytest.raises(TaskError) as t71_exc:
        service.reconcile_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            outcome="not_found",
            evidence_refs=["evidence:q1_not_run"],
            no_side_effect_evidence=True,
        )
    assert t71_exc.value.reason_code == "task_active_attempt_unreconciled"

    reconciled = service.reconcile_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        outcome="stopped",
        stop_confirmed=True,
        evidence_refs=["evidence:q1_stopped_after_loss"],
    )
    assert reconciled.state == "cancelled"

    # Escalate -> takeover path on a second task
    task2 = submit_read(
        session, world, key="idem_q1_esc_001", goal=goal(summary="Escalatable read task")
    )
    session.flush()
    escalated = service.escalate_task(
        session,
        task_id=task2.task_id,
        actor=world.actors.owner,
        reason_code="manual_intervention_required",
        evidence_refs=["evidence:q1_escalated"],
    )
    assert escalated.state == "needs_human"

    with pytest.raises(TaskError):
        service.takeover_task(
            session,
            task_id=task2.task_id,
            actor=world.actors.outsider,
            action="stop_confirmed",
            evidence_refs=["evidence:q1_takeover"],
        )

    taken_over = service.takeover_task(
        session,
        task_id=task2.task_id,
        actor=world.actors.owner,
        action="stop_confirmed",
        evidence_refs=["evidence:q1_takeover"],
    )
    assert taken_over.state == "cancelled"


# ---------------------------------------------------------------------------
# 6. Result verification & PEP recheck contracts
# ---------------------------------------------------------------------------


def test_contract_verification_accepts_valid_and_rejects_mismatched_evidence(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session, world, key="idem_q1_ver_001", goal=goal(summary="Verifiable read task")
    )
    session.flush()

    # Completing before verifying state is refused
    with pytest.raises(TaskError):
        service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_q1_early",
            evidence_refs=[EVIDENCE_REF],
            evidence=[evidence()],
        )

    move_to_verifying(session, world, task, result_ref="result_q1_bad")

    # Mismatched observed value fails verification and transitions task to failed
    failed = service.complete_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        result_ref="result_q1_bad",
        evidence_refs=[EVIDENCE_REF],
        evidence=[evidence(observed="wrong_state")],
    )
    assert failed.state == "failed"
    assert failed.result["all_criteria_passed"] is False

    # Matching verified evidence completes a verifying task to succeeded
    task_ok = submit_read(
        session, world, key="idem_q1_ver_002", goal=goal(summary="Verifiable passing read task")
    )
    session.flush()
    move_to_verifying(session, world, task_ok, result_ref="result_q1_ok")
    done = service.complete_task(
        session,
        task_id=task_ok.task_id,
        actor=world.actors.owner,
        result_ref="result_q1_ok",
        evidence_refs=[EVIDENCE_REF],
        evidence=[evidence(observed="submitted")],
    )
    assert done.state == "succeeded"
    assert done.result["all_criteria_passed"] is True


def test_contract_recheck_execution_verifies_live_grant(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session, world, key="idem_q1_pep_001", goal=goal(summary="PEP recheck read task")
    )
    session.flush()
    fencing = dispatch_and_run(session, world, task, worker_id="worker-q1-pep")

    # Negative PEP contracts: outsider actor and ungranted capability are refused
    with pytest.raises(TaskError):
        service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.outsider,
            capability=READ_CAPABILITY,
            call_id="call_q1_pep_outsider",
            worker_id="worker-q1-pep",
            fencing_token=fencing,
        )
    with pytest.raises(TaskError):
        service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=GATED_CAPABILITY,
            call_id="call_q1_pep_wrong_cap",
            worker_id="worker-q1-pep",
            fencing_token=fencing,
        )

    result = service.recheck_execution(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        capability=READ_CAPABILITY,
        call_id="call_q1_pep_001",
        worker_id="worker-q1-pep",
        fencing_token=fencing,
    )
    assert result.task_id == task.task_id
    assert result.capability == READ_CAPABILITY
    assert result.grant is not None


# ---------------------------------------------------------------------------
# 7. Facade monkeypatch hook contract
# ---------------------------------------------------------------------------


def test_contract_facade_perform_transition_monkeypatch_hook(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_perform = service._perform_transition
    seen_targets: list[str] = []

    def tracking_perform(*args, **kwargs):
        target = kwargs.get("target")
        if target is not None:
            seen_targets.append(str(target))
        return real_perform(*args, **kwargs)

    monkeypatch.setattr(service, "_perform_transition", tracking_perform)

    task = submit_read(
        session, world, key="idem_q1_hook_001", goal=goal(summary="Hook tracking goal")
    )
    assert task.state == "queued"
    assert "queued" in seen_targets
