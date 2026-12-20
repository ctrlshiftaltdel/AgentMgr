"""Issue #112 租约与边界透传测试：``claim_specific_task`` 与 ``boundary``。

覆盖 ADR-011 §3.4 第 3–5 条：
* 按任务 id 领取只接受 ``queued``；活租约拒绝（``task_lease_active``）；
  非 queued 的过期租约不静默重租（``task_invalid_transition``，交恢复路径）；
  queued 上的过期未释放租约先释放再签发更高 fencing token；
* fencing token 单调递增，stale token 无法写执行事实；
* 领取时复核 owner 状态与 execution_mode；
* ``start_attempt`` / ``mark_running`` / ``record_attempt_result`` 的
  ``boundary`` 透传写入任务事件 payload 与审计 details，缺省形状不变。
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.tasks import worker
from app.tasks.errors import TaskError, TaskNotFound
from app.tasks.models import TaskEvent, TaskLease
from app.tasks.service import (
    mark_running,
    record_attempt_result,
    start_attempt,
)
from app.tasks.worker import release_lease
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import goal, submit_read, utcnow


def _governed_task(session: Session, world: TaskWorld, *, key: str = "idem_claim_0001"):
    return submit_read(
        session,
        world,
        key=key,
        execution_mode="governed_resource_access",
        goal=goal(summary=f"Read governed task {key}"),
    )


def _expire_lease(session: Session, lease_id: int) -> None:
    """Expire one lease while respecting ``expires > acquired`` (past timestamps)."""
    lease = session.get(TaskLease, lease_id)
    now = utcnow()
    lease.acquired_at = now - timedelta(hours=2)
    lease.lease_expires_at = now - timedelta(hours=1)
    session.flush()


def _event_payloads(session: Session, task_id: str, event_type: str) -> list[dict]:
    return [
        dict(row.payload)
        for row in session.scalars(
            select(TaskEvent).where(
                TaskEvent.task_id == task_id,
                TaskEvent.event_type == event_type,
            )
        )
    ]


def _audit_rows(session: Session, action: str) -> list[AuditEvent]:
    return list(session.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def test_claim_specific_task_claims_only_named_task_and_issues_lease(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world)
    other = _governed_task(session, world, key="idem_claim_other_0001")
    session.commit()

    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    assert claim.task.task_id == task.task_id
    assert claim.lease.fencing_token == 1
    assert claim.lease.worker_id == "b2pep-1"
    # The unrelated queued task is untouched (this is why claim_task is not used).
    assert other.state == "queued"
    assert (
        session.scalar(
            select(TaskLease).where(TaskLease.task_id == other.task_id)
        )
        is None
    )
    audits = [
        row
        for row in _audit_rows(session, "task.worker.leased")
        if row.resource_id == task.task_id
    ]
    assert len(audits) == 1
    assert audits[0].details["claim"] == "specific"


def test_claim_specific_task_rejects_live_lease_any_state(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world)
    session.commit()
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(
            session, task_id=task.task_id, worker_id="b2pep-2"
        )
    assert excinfo.value.reason_code == "task_lease_active"

    # Dispatched with the same live lease: still refused as active.
    start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="b2pep-1",
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_claim_0001",
    )
    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(
            session, task_id=task.task_id, worker_id="b2pep-2"
        )
    assert excinfo.value.reason_code == "task_lease_active"


def test_claim_specific_task_never_releases_expired_non_queued_task(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world)
    session.commit()
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="b2pep-1",
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_claim_0002",
    )
    session.commit()
    # Expire the lease without writing any execution result.
    future = utcnow() + timedelta(hours=1)
    _expire_lease(session, claim.lease.id)
    session.commit()

    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(
            session,
            task_id=task.task_id,
            worker_id="b2pep-2",
            now=future,
        )
    assert excinfo.value.reason_code == "task_invalid_transition"
    leases = list(
        session.scalars(select(TaskLease).where(TaskLease.task_id == task.task_id))
    )
    assert len(leases) == 1
    assert leases[0].released_at is None  # left for the recovery path


def test_claim_specific_task_releases_expired_queued_lease_and_raises_token(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world)
    session.commit()
    first = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    session.commit()
    _expire_lease(session, first.lease.id)
    session.commit()

    future = utcnow() + timedelta(seconds=5)
    second = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="b2pep-2",
        now=future,
    )
    assert second.lease.fencing_token == 2
    first_lease = session.get(TaskLease, first.lease.id)
    assert first_lease.released_at is not None


def test_fencing_token_stays_monotonic_and_stale_tokens_are_refused(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world)
    session.commit()
    first = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    release_lease(
        session,
        task_id=task.task_id,
        worker_id="b2pep-1",
        fencing_token=first.lease.fencing_token,
    )
    second = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-2"
    )
    assert second.lease.fencing_token == 2

    with pytest.raises(TaskError) as excinfo:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="b2pep-2",
            fencing_token=first.lease.fencing_token,
            execution_ref="exec_claim_0003",
        )
    assert excinfo.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as excinfo:
        release_lease(
            session,
            task_id=task.task_id,
            worker_id="b2pep-1",
            fencing_token=first.lease.fencing_token,
        )
    assert excinfo.value.reason_code == "task_fencing_token_stale"


def test_claim_specific_task_rechecks_mode_and_owner_status(
    session: Session, world: TaskWorld
) -> None:
    advisory = submit_read(
        session,
        world,
        key="idem_claim_advisory_0001",
        goal=goal(summary="Read advisory task for claim"),
    )
    session.commit()
    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(
            session, task_id=advisory.task_id, worker_id="b2pep-1"
        )
    assert excinfo.value.reason_code == "task_invalid_transition"
    # Matching the task's mode explicitly still claims it.
    claimed = worker.claim_specific_task(
        session,
        task_id=advisory.task_id,
        worker_id="b2pep-1",
        execution_mode="advisory",
    )
    assert claimed.lease.fencing_token == 1

    governed = _governed_task(session, world, key="idem_claim_owner_0001")
    owner = session.get(Employee, world.org.manager.id)
    owner.status = "inactive"
    session.flush()
    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(
            session, task_id=governed.task_id, worker_id="b2pep-1"
        )
    assert excinfo.value.reason_code == "task_owner_inactive"

    with pytest.raises(TaskNotFound):
        worker.claim_specific_task(
            session, task_id="task_does_not_exist", worker_id="b2pep-1"
        )
    with pytest.raises(TaskError) as excinfo:
        worker.claim_specific_task(session, task_id=governed.task_id, worker_id="")
    assert excinfo.value.reason_code == "required_input_missing"


def test_boundary_pass_through_writes_event_and_audit_and_default_unchanged(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world, key="idem_boundary_0001")
    session.commit()
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    token = claim.lease.fencing_token
    start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="b2pep-1",
        fencing_token=token,
        execution_ref="exec_boundary_0001",
        boundary="b2_pep",
    )
    mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="b2pep-1",
        fencing_token=token,
        evidence_ref="evidence:start_0001",
        boundary="b2_pep",
    )
    record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="b2pep-1",
        fencing_token=token,
        result_ref="result_boundary_0001",
        evidence_refs=("evidence:boundary_0001",),
        boundary="b2_pep",
    )
    session.flush()
    for event_type, action in (
        ("dispatch.accepted", "task.event.dispatch.accepted"),
        ("execution.started", "task.event.execution.started"),
        ("execution.completed", "task.event.execution.completed"),
    ):
        payloads = _event_payloads(session, task.task_id, event_type)
        assert payloads and payloads[-1]["boundary"] == "b2_pep"
        audits = _audit_rows(session, action)
        assert audits and audits[-1].details["boundary"] == "b2_pep"

    # Default shape: no boundary key when the caller omits it.
    default_task = submit_read(
        session,
        world,
        key="idem_boundary_default_0001",
        goal=goal(summary="Read default boundary task"),
    )
    session.flush()
    default_claim = worker.claim_task(
        session, worker_id="worker-1", actor=world.actors.executor
    )
    assert default_claim is not None
    default_token = default_claim.lease.fencing_token
    start_attempt(
        session,
        task_id=default_task.task_id,
        actor=world.actors.executor,
        worker_id="worker-1",
        fencing_token=default_token,
        execution_ref="exec_boundary_0002",
    )
    mark_running(
        session,
        task_id=default_task.task_id,
        actor=world.actors.executor,
        worker_id="worker-1",
        fencing_token=default_token,
        evidence_ref="evidence:start_0002",
    )
    record_attempt_result(
        session,
        task_id=default_task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="worker-1",
        fencing_token=default_token,
        result_ref="result_boundary_0002",
        evidence_refs=("evidence:boundary_0002",),
    )
    session.flush()
    for event_type, action in (
        ("dispatch.accepted", "task.event.dispatch.accepted"),
        ("execution.started", "task.event.execution.started"),
        ("execution.completed", "task.event.execution.completed"),
    ):
        payloads = [
            row
            for row in _event_payloads(session, default_task.task_id, event_type)
        ]
        assert payloads and "boundary" not in payloads[-1]
        audits = [
            row
            for row in _audit_rows(session, action)
            if row.resource_id == default_task.task_id
        ]
        assert audits and "boundary" not in audits[-1].details


def test_invalid_boundary_is_refused_before_any_write(
    session: Session, world: TaskWorld
) -> None:
    task = _governed_task(session, world, key="idem_boundary_bad_0001")
    session.commit()
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="b2pep-1"
    )
    token = claim.lease.fencing_token
    with pytest.raises(TaskError) as excinfo:
        start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="b2pep-1",
            fencing_token=token,
            execution_ref="exec_boundary_0003",
            boundary="unknown_boundary",
        )
    assert excinfo.value.reason_code == "required_input_missing"
    session.refresh(task)
    assert task.state == "queued"
