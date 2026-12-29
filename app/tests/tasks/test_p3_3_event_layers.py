"""P3-3 (#196) event-layering regression tests on real PostgreSQL.

Verifies the HUB_EVOLUTION_DESIGN.md §4.3 split between:
* high-frequency internal events kept in ``audit_events`` and ``task_events``
  only (never enqueued into ``outbox_events`` by task/worker producers); and
* user-visible creation/queue receipts, governance gates, human escalations,
  business terminal states, and the independent B2 gate producer, which
  continue flowing into ``outbox_events`` unchanged.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.integrations.wechat.notification_content import GATE_EVENT_TYPES
from app.security.approval.links import trusted_decision_path
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import TaskEvent
from app.tasks.service import (
    complete_task,
    confirm_task,
    mark_running,
    reconcile_task,
    record_approval,
    record_attempt_result,
    record_dispatch_failure,
    start_attempt,
)
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import (
    EVIDENCE_REF,
    evidence,
    goal,
    pending_confirmation,
    submit_gated,
    submit_read,
    utcnow,
)
from app.workflow.models import OutboxEvent
from app.workflow.service import claim_batch, enqueue_event

_INTERNAL_EVENTS = frozenset(
    {
        "task.evaluated",
        "worker.leased",
        "worker.lease_expired",
        "dispatch.accepted",
        "execution.started",
        "execution.completed",
        "reconcile.running",
    }
)


def _task_events(session: Session, task_id: str) -> list[TaskEvent]:
    return list(
        session.scalars(
            select(TaskEvent)
            .where(TaskEvent.task_id == task_id)
            .order_by(TaskEvent.sequence)
        )
    )


def _task_audits(session: Session, task_id: str) -> list[AuditEvent]:
    return list(
        session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.resource_type == "task",
                AuditEvent.resource_id == task_id,
            )
            .order_by(AuditEvent.id)
        )
    )


def _outbox_for_task(session: Session, task_id: str) -> list[OutboxEvent]:
    return list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.aggregate_type == "task",
                OutboxEvent.aggregate_id == task_id,
            )
            .order_by(OutboxEvent.id)
        )
    )


def test_normal_claim_and_terminal_route_high_frequency_events_to_audit_only(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world, key="idem_p3_3_normal_0001")
    session.commit()

    claimed = worker.claim_task(
        session, worker_id="worker-normal-1", actor=world.actors.executor
    )
    assert claimed is not None
    assert claimed.task.task_id == task.task_id
    assert claimed.lease.fencing_token == 1
    token = claimed.lease.fencing_token
    session.commit()

    start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="worker-normal-1",
        fencing_token=token,
        execution_ref="exec_p3_3_normal_0001",
    )
    mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="worker-normal-1",
        fencing_token=token,
        evidence_ref="evidence:execution_started_p3_3_0001",
    )
    record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        result_ref="result_p3_3_normal_0001",
        evidence_refs=[EVIDENCE_REF],
        worker_id="worker-normal-1",
        fencing_token=token,
    )
    complete_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        result_ref="result_p3_3_normal_0001",
        evidence_refs=[EVIDENCE_REF],
        evidence=[evidence()],
        worker_id="worker-normal-1",
        fencing_token=token,
    )
    session.commit()

    events = _task_events(session, task.task_id)
    assert [event.event_type for event in events] == [
        "task.created",
        "task.evaluated",
        "task.queued",
        "dispatch.accepted",
        "execution.started",
        "execution.completed",
        "verification.passed",
    ]

    audits = _task_audits(session, task.task_id)
    audit_actions = {event.action for event in audits}
    assert {
        "task.event.task.created",
        "task.event.task.evaluated",
        "task.event.task.queued",
        "task.worker.leased",
        "task.event.dispatch.accepted",
        "task.event.execution.started",
        "task.event.execution.completed",
        "task.event.verification.passed",
    } <= audit_actions
    leased_audits = [a for a in audits if a.action == "task.worker.leased"]
    assert len(leased_audits) == 1
    assert leased_audits[0].details["worker_id"] == "worker-normal-1"
    assert leased_audits[0].details["fencing_token"] == token

    outbox_types = {e.event_type for e in _outbox_for_task(session, task.task_id)}
    assert outbox_types == {"task.created", "task.queued", "verification.passed"}
    assert outbox_types.isdisjoint(_INTERNAL_EVENTS)


def test_specific_claim_fencing_and_lease_expired_rollback_keep_audit_and_no_outbox(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session,
        world,
        key="idem_p3_3_specific_0001",
        goal=goal(summary="Specific claim synthetic expense"),
    )
    task_id = task.task_id
    session.commit()

    claim1 = worker.claim_specific_task(
        session,
        task_id=task_id,
        worker_id="worker-specific-1",
        execution_mode="advisory",
    )
    token1 = claim1.lease.fencing_token
    assert token1 == 1
    session.commit()

    with pytest.raises(TaskError) as stale_exc:
        start_attempt(
            session,
            task_id=task_id,
            actor=world.actors.executor,
            worker_id="worker-specific-1",
            fencing_token=token1 + 99,
            execution_ref="exec_p3_3_stale_0001",
        )
    assert stale_exc.value.reason_code == "task_fencing_token_stale"
    session.rollback()

    start_attempt(
        session,
        task_id=task_id,
        actor=world.actors.executor,
        worker_id="worker-specific-1",
        fencing_token=token1,
        execution_ref="exec_p3_3_specific_0001",
    )
    session.commit()

    recoveries = worker.recover_expired_leases(
        session,
        actor=world.actors.executor,
        checker=lambda **_kwargs: ("not_accepted", True),
        now=utcnow() + timedelta(hours=1),
    )
    assert [item.action for item in recoveries] == ["attempt_rolled_back"]
    session.commit()

    claim2 = worker.claim_specific_task(
        session,
        task_id=task_id,
        worker_id="worker-specific-2",
        execution_mode="advisory",
    )
    token2 = claim2.lease.fencing_token
    assert token2 > token1
    session.commit()

    with pytest.raises(TaskError) as old_token_exc:
        start_attempt(
            session,
            task_id=task_id,
            actor=world.actors.executor,
            worker_id="worker-specific-1",
            fencing_token=token1,
            execution_ref="exec_p3_3_old_token_0001",
        )
    assert old_token_exc.value.reason_code == "task_fencing_token_stale"
    session.rollback()

    start_attempt(
        session,
        task_id=task_id,
        actor=world.actors.executor,
        worker_id="worker-specific-2",
        fencing_token=token2,
        execution_ref="exec_p3_3_specific_0002",
    )
    mark_running(
        session,
        task_id=task_id,
        actor=world.actors.executor,
        worker_id="worker-specific-2",
        fencing_token=token2,
        evidence_ref="evidence:execution_started_p3_3_0002",
    )
    record_attempt_result(
        session,
        task_id=task_id,
        actor=world.actors.executor,
        outcome="completed",
        result_ref="result_p3_3_specific_0001",
        evidence_refs=[EVIDENCE_REF],
        worker_id="worker-specific-2",
        fencing_token=token2,
    )
    complete_task(
        session,
        task_id=task_id,
        actor=world.actors.owner,
        result_ref="result_p3_3_specific_0001",
        evidence_refs=[EVIDENCE_REF],
        evidence=[evidence()],
        worker_id="worker-specific-2",
        fencing_token=token2,
    )
    session.commit()

    event_types = [e.event_type for e in _task_events(session, task_id)]
    assert "worker.lease_expired" in event_types
    assert "dispatch.accepted" in event_types
    assert "execution.started" in event_types
    assert "execution.completed" in event_types
    assert event_types[-1] == "verification.passed"

    audits = _task_audits(session, task_id)
    audit_actions = {a.action for a in audits}
    assert "task.event.worker.lease_expired" in audit_actions
    assert "task.worker.lease_expired" in audit_actions
    leased_audits = [a for a in audits if a.action == "task.worker.leased"]
    assert [(a.details["claim"], a.details["fencing_token"]) for a in leased_audits] == [
        ("specific", token1),
        ("specific", token2),
    ]

    outbox_types = {e.event_type for e in _outbox_for_task(session, task_id)}
    assert outbox_types == {"task.created", "task.queued", "verification.passed"}
    assert outbox_types.isdisjoint(_INTERNAL_EVENTS)


def test_gated_reevaluation_keeps_gates_and_receipts_in_outbox_only(
    session: Session, world: TaskWorld
) -> None:
    task = submit_gated(session, world, key="idem_p3_3_gated_0001")
    task_id = task.task_id
    conf_id = pending_confirmation(session, task).confirmation_id
    session.commit()

    assert task.state == "awaiting_confirmation"
    initial_outbox = {e.event_type for e in _outbox_for_task(session, task_id)}
    assert initial_outbox == {"task.created", "governance.confirmation_required"}
    assert "task.evaluated" not in initial_outbox

    confirm_task(
        session,
        task_id=task_id,
        actor=world.actors.requester,
        confirmation_id=conf_id,
    )
    session.commit()
    assert task.state == "awaiting_approval"

    record_approval(
        session,
        task_id=task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    session.commit()
    assert task.state == "queued"

    event_types = [e.event_type for e in _task_events(session, task_id)]
    assert event_types == [
        "task.created",
        "task.evaluated",
        "governance.confirmation_required",
        "confirmation.recorded",
        "governance.approval_required",
        "approval.recorded",
        "task.queued",
    ]
    audit_actions = {a.action for a in _task_audits(session, task_id)}
    assert "task.event.task.evaluated" in audit_actions

    outbox_types = {e.event_type for e in _outbox_for_task(session, task_id)}
    assert outbox_types == {
        "task.created",
        "governance.confirmation_required",
        "confirmation.recorded",
        "governance.approval_required",
        "approval.recorded",
        "task.queued",
    }
    assert "task.evaluated" not in outbox_types

    workflow_outbox_types = {
        e.event_type
        for e in session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.aggregate_type == "workflow_instance",
                OutboxEvent.aggregate_id == str(task.workflow_instance_id),
            )
        )
    }
    assert workflow_outbox_types == {"approval.requested", "approval.decided"}


def test_reconcile_running_is_audit_only_while_denied_and_reconcile_completed_emit_outbox(
    session: Session, world: TaskWorld
) -> None:
    running_task = submit_read(
        session,
        world,
        key="idem_p3_3_recon_run_0001",
        goal=goal(summary="Reconcile running synthetic expense"),
    )
    record_dispatch_failure(
        session,
        task_id=running_task.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        reason="dispatch_timeout",
    )
    reconcile_task(
        session,
        task_id=running_task.task_id,
        actor=world.actors.executor,
        outcome="running",
        evidence_refs=["evidence:still_running_p3_3_0001"],
    )

    completed_task = submit_read(
        session,
        world,
        key="idem_p3_3_recon_done_0001",
        goal=goal(summary="Reconcile completed synthetic expense"),
    )
    record_dispatch_failure(
        session,
        task_id=completed_task.task_id,
        actor=world.actors.executor,
        outcome="timeout",
        reason="dispatch_timeout",
    )
    reconcile_task(
        session,
        task_id=completed_task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        evidence_refs=["evidence:reconciled_result_p3_3_0001"],
    )

    denied_task = submit_read(
        session,
        world,
        key="idem_p3_3_denied_0001",
        goal=goal(summary="Denied synthetic expense"),
        executor=world.actors.outsider,
    )
    session.commit()

    running_events = [e.event_type for e in _task_events(session, running_task.task_id)]
    assert "reconcile.running" in running_events
    running_audits = {a.action for a in _task_audits(session, running_task.task_id)}
    assert "task.event.reconcile.running" in running_audits
    running_outbox = {e.event_type for e in _outbox_for_task(session, running_task.task_id)}
    assert running_outbox == {"task.created", "task.queued", "dispatch.timeout"}
    assert "reconcile.running" not in running_outbox

    completed_outbox = {
        e.event_type for e in _outbox_for_task(session, completed_task.task_id)
    }
    assert completed_outbox == {
        "task.created",
        "task.queued",
        "dispatch.timeout",
        "reconcile.completed",
    }

    assert denied_task.state == "denied"
    denied_events = [e.event_type for e in _task_events(session, denied_task.task_id)]
    assert denied_events == ["task.created", "task.evaluated", "governance.denied"]
    denied_audits = {a.action for a in _task_audits(session, denied_task.task_id)}
    assert "task.event.task.evaluated" in denied_audits
    denied_outbox = {e.event_type for e in _outbox_for_task(session, denied_task.task_id)}
    assert denied_outbox == {"task.created", "governance.denied"}


def test_generic_enqueue_and_independent_b2_gate_producer_unchanged(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session,
        world,
        key="idem_p3_3_b2_0001",
        goal=goal(summary="Independent B2 producer synthetic expense"),
    )
    b2_event = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"b2:gate:{task.task_id}:conf_b2_0001",
        payload={
            "task_id": task.task_id,
            "gate": "confirmation",
            "confirmation_id": "conf_b2_0001",
            "decision_path": trusted_decision_path(
                task.task_id, confirmation_id="conf_b2_0001"
            ),
        },
    )
    direct_leased = enqueue_event(
        session,
        event_type="worker.leased",
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"direct:worker.leased:{task.task_id}:1",
        payload={
            "task_id": task.task_id,
            "fencing_token": 1,
            "worker_id": "direct-worker",
        },
    )
    session.commit()

    claimed = claim_batch(
        session,
        event_types=GATE_EVENT_TYPES,
        payload_key="gate",
    )
    session.commit()

    assert [event.id for event in claimed] == [b2_event.id]
    session.refresh(b2_event)
    session.refresh(direct_leased)
    assert b2_event.status == "processing"
    assert direct_leased.status == "pending"
    task_lifecycle = [
        e
        for e in _outbox_for_task(session, task.task_id)
        if e.event_type in {"task.created", "task.queued"}
    ]
    assert {e.event_type for e in task_lifecycle} == {"task.created", "task.queued"}
    assert all(e.status == "pending" for e in task_lifecycle)
