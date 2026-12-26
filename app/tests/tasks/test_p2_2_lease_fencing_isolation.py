"""Phase 2 · P2-2 tests: unified TaskLease + monotonic fencing token & online isolation.

Covers:
1. Unauthorized zero writes & zero external sends (missing lease/fencing token
   or revoked authorization/grant).
2. Background worker polling (``claim_task``) strictly isolates
   ``dispatch_mode="online"`` tasks; only ``claim_specific_task`` claims them.
3. Monotonic ``fencing_token`` & stale-generation / expired-lease fail-closed
   rejection across ``start_attempt``, ``mark_running``, ``recheck_execution``,
   ``renew_lease``, ``record_attempt_result``, ``complete_task``,
   ``reconcile_task``, ``release_lease`` (without releasing newer leases),
   plus ``expected_revision`` conflict detection and higher-token recovery
   writing.
4. Global lock ordering & concurrent token revocation vs ``recheck_execution``
   without deadlock (revocation wins & blocks upstream send; commit-before-send
   boundary).
5. Alembic ``0021_task_lease_fencing`` self-containment,
   ``upgrade / downgrade / upgrade`` round-trip, CHECK constraint, and
   pre-adoption downgrade guard.
"""

from __future__ import annotations

import ast
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.governance.models import ExecutionGrant
from app.governance.principal import (
    resolve_employee_principal,
    system_recovery_principal,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import TaskError, TaskStateConflict
from app.tasks.models import Task, TaskAttempt, TaskLease
from app.tasks.verification import EvidenceRecord
from app.tests.governance.helpers import alembic_config, scope
from app.tests.tasks.conftest import TaskWorld, reset_task_state
from app.tests.tasks.helpers import goal, submit_read, utcnow

REPO_ROOT = Path(__file__).resolve().parents[3]
READ_CAP = "expense.read@1.0.0"


def _submit_online_task(
    session: Session,
    world: TaskWorld,
    *,
    key: str,
    execution_mode: str = "governed_resource_access",
    priority: str = "urgent",
    auth_source: dict | None = None,
) -> Task:
    return task_service.submit_task(
        session,
        requester=world.actors.requester,
        idempotency_key=key,
        goal=goal(summary=f"Online task {key}"),
        owner=world.actors.owner,
        executor=world.actors.executor,
        priority=priority,
        execution_mode=execution_mode,
        dispatch_mode="online",
        resource_scope=scope(),
        requested_capabilities=(READ_CAP,),
        policy_set_id=world.policy.policy_set_id,
        auth_source=auth_source,
        now=utcnow(),
    )


def _expire_lease(session: Session, lease_id: int) -> None:
    lease = session.get(TaskLease, lease_id)
    assert lease is not None
    now = utcnow()
    lease.acquired_at = now - timedelta(hours=2)
    lease.lease_expires_at = now - timedelta(hours=1)
    session.flush()


def _passing_evidence(ref: str = "evidence:p2_2_verified") -> list[EvidenceRecord]:
    return [
        EvidenceRecord(
            criterion_id="crit_main",
            verifier_id="ver_test",
            verifier_version="1.0.0",
            evidence_ref=ref,
            observed="passed",
            source="verifier",
        )
    ]


# ---------------------------------------------------------------------------
# 1. Background polling isolation vs claim_specific_task
# ---------------------------------------------------------------------------


def test_background_worker_polling_strictly_isolates_online_tasks(
    session: Session, world: TaskWorld
) -> None:
    online_governed = _submit_online_task(
        session,
        world,
        key="idem_p2_2_iso_online_gov",
        execution_mode="governed_resource_access",
        priority="urgent",
    )
    online_advisory = _submit_online_task(
        session,
        world,
        key="idem_p2_2_iso_online_adv",
        execution_mode="advisory",
        priority="urgent",
    )
    session.commit()

    assert online_governed.dispatch_mode == "online"
    assert online_advisory.dispatch_mode == "online"

    # Background polling returns None when only online tasks are queued.
    assert worker.claim_task(session, worker_id="bg-w1", actor=world.actors.executor) is None
    assert (
        worker.claim_task(
            session,
            worker_id="bg-w1",
            actor=world.actors.executor,
            execution_mode="governed_resource_access",
        )
        is None
    )

    # Enqueue a lower-priority background task: background worker claims ONLY it.
    bg_task = submit_read(
        session,
        world,
        key="idem_p2_2_iso_bg_1",
        execution_mode="advisory",
        priority="low",
        goal=goal(summary="Background task"),
    )
    assert bg_task.dispatch_mode == "background"
    session.commit()

    claimed_bg = worker.claim_task(
        session, worker_id="bg-w1", actor=world.actors.executor
    )
    assert claimed_bg is not None
    assert claimed_bg.task.task_id == bg_task.task_id
    assert claimed_bg.lease.fencing_token == 1

    # Online task is claimable exclusively via claim_specific_task(task_id).
    claimed_online = worker.claim_specific_task(
        session,
        task_id=online_governed.task_id,
        worker_id="online-pep-1",
        execution_mode="governed_resource_access",
    )
    assert claimed_online.task.task_id == online_governed.task_id
    assert claimed_online.lease.fencing_token == 1
    session.commit()


def test_submit_task_rejects_invalid_dispatch_mode(
    session: Session, world: TaskWorld
) -> None:
    with pytest.raises(TaskError) as exc:
        task_service.submit_task(
            session,
            requester=world.actors.requester,
            idempotency_key="idem_p2_2_bad_mode",
            goal=goal(summary="Bad dispatch mode"),
            owner=world.actors.owner,
            executor=world.actors.executor,
            execution_mode="advisory",
            dispatch_mode="streaming",
            resource_scope=scope(),
            requested_capabilities=(READ_CAP,),
            policy_set_id=world.policy.policy_set_id,
        )
    assert exc.value.reason_code == "required_input_missing"


# ---------------------------------------------------------------------------
# 2. Unauthorized zero writes & zero external sends
# ---------------------------------------------------------------------------


def test_online_task_without_lease_rejects_all_execution_writes_zero_side_effects(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_no_lease_1")
    session.commit()
    initial_rev = task.state_revision

    # start_attempt without lease -> refused, still queued, zero attempts.
    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            execution_ref="exec_no_lease",
        )
    assert exc.value.reason_code == "task_lease_not_held"
    session.refresh(task)
    assert task.state == "queued"
    assert task.state_revision == initial_rev
    assert session.scalar(select(TaskAttempt).where(TaskAttempt.task_id == task.task_id)) is None

    # Legitimately claim and advance to running.
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="online-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-w1",
        fencing_token=tok,
        execution_ref="exec_online_ok_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-w1",
        fencing_token=tok,
        evidence_ref="evidence:online_start_1",
    )
    session.commit()
    running_rev = task.state_revision

    # Calling recheck_execution, record_attempt_result, fail_task without lease -> refused.
    upstream_sent = 0
    with pytest.raises(TaskError) as recheck_err:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_no_lease_1",
        )
        upstream_sent += 1
    assert recheck_err.value.reason_code == "task_lease_not_held"
    assert upstream_sent == 0

    with pytest.raises(TaskError) as result_err:
        task_service.record_attempt_result(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            outcome="completed",
            result_ref="result_no_lease_1",
            evidence_refs=("evidence:no_lease_1",),
        )
    assert result_err.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as fail_err:
        task_service.fail_task(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            reason="unauthorized_fail",
            evidence_refs=("evidence:stop_no_lease",),
            stop_confirmed=True,
        )
    assert fail_err.value.reason_code == "task_lease_not_held"

    session.refresh(task)
    assert task.state == "running"
    assert task.state_revision == running_rev

    # Advance to verifying with valid lease, then try complete_task without lease.
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="online-w1",
        fencing_token=tok,
        result_ref="result_online_ok_1",
        evidence_refs=("evidence:p2_2_verified",),
    )
    session.commit()
    verifying_rev = task.state_revision

    with pytest.raises(TaskError) as complete_err:
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_online_ok_1",
            evidence_refs=("evidence:p2_2_verified",),
            evidence=_passing_evidence(),
        )
    assert complete_err.value.reason_code == "task_lease_not_held"
    session.refresh(task)
    assert task.state == "verifying"
    assert task.state_revision == verifying_rev

    # With valid lease + fencing token, complete_task succeeds.
    task_service.complete_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        result_ref="result_online_ok_1",
        evidence_refs=("evidence:p2_2_verified",),
        evidence=_passing_evidence(),
        worker_id="online-w1",
        fencing_token=tok,
    )
    session.commit()
    assert task.state == "succeeded"


def test_revoked_grant_blocks_recheck_with_zero_external_send(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_revoked_grant")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="online-grant-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-grant-w1",
        fencing_token=tok,
        execution_ref="exec_revoked_grant",
    )
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None
    grant.status = "revoked"
    session.commit()

    sent = 0
    with pytest.raises(TaskError) as exc:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_revoked_grant",
            worker_id="online-grant-w1",
            fencing_token=tok,
        )
        sent += 1
    assert exc.value.reason_code == "grant_revoked"
    assert sent == 0


# ---------------------------------------------------------------------------
# 3. Monotonic fencing token, stale-generation & expired-lease full-chain denial
# ---------------------------------------------------------------------------


def test_stale_fencing_token_rejected_across_all_write_points_and_preserves_new_lease(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_stale_all")
    session.commit()

    # Generation 1 claims queued task, then expires.
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="w-gen-1"
    )
    assert claim1.lease.fencing_token == 1
    session.commit()
    _expire_lease(session, claim1.lease.id)
    session.commit()

    # Generation 2 reclaims queued task -> strictly higher fencing_token == 2.
    claim2 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="w-gen-2"
    )
    assert claim2.lease.fencing_token == 2
    session.commit()

    # Stale token 1 cannot start_attempt, renew_lease, or release_lease.
    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="w-gen-1",
            fencing_token=1,
            execution_ref="exec_stale_1",
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session, task_id=task.task_id, worker_id="w-gen-1", fencing_token=1
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session, task_id=task.task_id, worker_id="w-gen-1", fencing_token=1
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    # Active generation-2 lease MUST remain unreleased.
    gen2_lease = session.get(TaskLease, claim2.lease.id)
    assert gen2_lease is not None and gen2_lease.released_at is None

    # Generation 2 dispatches and runs.
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="w-gen-2",
        fencing_token=2,
        execution_ref="exec_gen_2",
    )
    # Stale token 1 cannot mark_running, recheck_execution, record_attempt_result, escalate_task.
    with pytest.raises(TaskError) as exc:
        task_service.mark_running(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="w-gen-1",
            fencing_token=1,
            evidence_ref="evidence:stale_start",
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_stale_1",
            worker_id="w-gen-1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            reason_code="execution_failed",
            worker_id="w-gen-1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    # Generation 2 advances to running, then verifying.
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="w-gen-2",
        fencing_token=2,
        evidence_ref="evidence:gen2_start",
    )
    with pytest.raises(TaskError) as exc:
        task_service.record_attempt_result(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            outcome="completed",
            worker_id="w-gen-1",
            fencing_token=1,
            result_ref="result_stale_1",
            evidence_refs=("evidence:p2_2_verified",),
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="w-gen-2",
        fencing_token=2,
        result_ref="result_gen2_ok",
        evidence_refs=("evidence:p2_2_verified",),
    )
    session.commit()

    # Stale token 1 cannot complete_task in verifying.
    with pytest.raises(TaskError) as exc:
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_gen2_ok",
            evidence_refs=("evidence:p2_2_verified",),
            evidence=_passing_evidence(),
            worker_id="w-gen-1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"
    session.refresh(task)
    assert task.state == "verifying"

    # expected_revision mismatch is rejected on renew_lease, release_lease, complete_task.
    wrong_rev = task.state_revision + 99
    with pytest.raises(TaskStateConflict):
        worker.renew_lease(
            session,
            task_id=task.task_id,
            worker_id="w-gen-2",
            fencing_token=2,
            expected_revision=wrong_rev,
        )
    with pytest.raises(TaskStateConflict):
        worker.release_lease(
            session,
            task_id=task.task_id,
            worker_id="w-gen-2",
            fencing_token=2,
            expected_revision=wrong_rev,
        )
    with pytest.raises(TaskStateConflict):
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_gen2_ok",
            evidence_refs=("evidence:p2_2_verified",),
            evidence=_passing_evidence(),
            worker_id="w-gen-2",
            fencing_token=2,
            expected_revision=wrong_rev,
        )
    session.refresh(task)
    assert task.state == "verifying"


def test_expired_lease_recovery_requires_higher_fencing_token_and_blocks_late_writer(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_recovery_fence")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="online-crashed-w1"
    )
    assert claim1.lease.fencing_token == 1
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-crashed-w1",
        fencing_token=1,
        execution_ref="exec_crashed_w1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-crashed-w1",
        fencing_token=1,
        evidence_ref="evidence:crashed_start",
    )
    session.commit()

    # Lease expires while running -> expired lease cannot renew, release, recheck, or write result.
    _expire_lease(session, claim1.lease.id)
    session.commit()

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session,
            task_id=task.task_id,
            worker_id="online-crashed-w1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_lease_expired"

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session,
            task_id=task.task_id,
            worker_id="online-crashed-w1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_lease_expired"

    with pytest.raises(TaskError) as exc:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_expired_1",
            worker_id="online-crashed-w1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_lease_expired"

    with pytest.raises(TaskError) as exc:
        task_service.record_attempt_result(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            outcome="completed",
            worker_id="online-crashed-w1",
            fencing_token=1,
            result_ref="result_late_w1",
            evidence_refs=("evidence:p2_2_verified",),
        )
    assert exc.value.reason_code == "task_lease_expired"

    # Recovery pass transitions running online task -> unknown using a strictly higher token (2).
    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert len(recovered) == 1
    assert recovered[0].task_id == task.task_id
    assert recovered[0].action == "entered_unknown"
    session.refresh(task)
    assert task.state == "unknown"

    # Acquire a new recovery lease (fencing_token == 3) to write reconciliation facts.
    rec_lease = task_service.acquire_recovery_lease(
        session, task_id=task.task_id, actor=recovery_actor
    )
    assert rec_lease.fencing_token == 3
    session.commit()

    # Old worker (token 1) cannot reconcile_task or release the recovery lease.
    with pytest.raises(TaskError) as exc:
        task_service.reconcile_task(
            session,
            task_id=task.task_id,
            actor=recovery_actor,
            outcome="failed",
            evidence_refs=("evidence:stale_reconcile",),
            stop_confirmed=True,
            worker_id="online-crashed-w1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session,
            task_id=task.task_id,
            worker_id="online-crashed-w1",
            fencing_token=1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"
    session.refresh(rec_lease)
    assert rec_lease.released_at is None

    # Only the holder of the higher-generation recovery lease (token 3) can write recovery facts.
    task_service.reconcile_task(
        session,
        task_id=task.task_id,
        actor=recovery_actor,
        outcome="failed",
        evidence_refs=("evidence:recovery_confirmed_failed",),
        stop_confirmed=True,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
    )
    worker.release_lease(
        session,
        task_id=task.task_id,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
    )
    session.commit()
    session.refresh(task)
    assert task.state == "failed"


# ---------------------------------------------------------------------------
# 4. Concurrent token revocation vs recheck_execution (lock order, no deadlock)
# ---------------------------------------------------------------------------


def test_concurrent_token_revocation_vs_online_recheck_no_deadlock_blocks_send(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    issued = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()
    auth_source = {
        "source_kind": "hub_token",
        "company_id": issued.company_id,
        "employee_id": issued.employee_id,
        "token_id": issued.token_id,
        "audience": issued.audience,
        "scopes": list(issued.scopes),
        "expires_at": issued.expires_at,
    }

    task = _submit_online_task(
        session,
        world,
        key="idem_p2_2_concurrent_recheck_revoke",
        auth_source=auth_source,
    )
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="online-race-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-race-w1",
        fencing_token=tok,
        execution_ref="exec_race_online_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="online-race-w1",
        fencing_token=tok,
        evidence_ref="evidence:race_online_start",
    )
    session.commit()

    # Also verify expected_revision mismatch on recheck_execution before concurrency race.
    with pytest.raises(TaskStateConflict):
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_race_wrong_rev",
            worker_id="online-race-w1",
            fencing_token=tok,
            expected_revision=task.state_revision + 42,
        )
    session.rollback()

    revoke_locked = threading.Event()
    recheck_outcome: dict[str, object] = {"upstream_sent": 0}
    errors: list[BaseException] = []

    def _revoke_thread() -> None:
        try:
            with Session(engine) as s1:
                revoke_token(
                    s1,
                    principal=Principal(
                        employee_id=world.org.admin.id,
                        company_id=world.org.company.id,
                    ),
                    token_id=issued.token_id,
                    reason="manual_revoke",
                )
                revoke_locked.set()
                # Hold HubToken row lock while recheck_execution waits on AuthorizationSource first.
                threading.Event().wait(0.25)
                s1.commit()
        except BaseException as exc:  # noqa: BLE001
            revoke_locked.set()
            errors.append(exc)

    def _recheck_thread() -> None:
        try:
            revoke_locked.wait(timeout=5)
            with Session(engine) as s2:
                actor = resolve_employee_principal(s2, employee_id=world.org.employee.id)
                try:
                    task_service.recheck_execution(
                        s2,
                        task_id=task.task_id,
                        actor=actor,
                        capability=READ_CAP,
                        call_id="call_race_online_1",
                        worker_id="online-race-w1",
                        fencing_token=tok,
                    )
                    s2.commit()
                    recheck_outcome["upstream_sent"] = 1
                    recheck_outcome["status"] = "allowed"
                except TaskError as exc:
                    s2.rollback()
                    recheck_outcome["status"] = "rejected"
                    recheck_outcome["reason_code"] = exc.reason_code
                    recheck_outcome["reason"] = exc.context.get("reason")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t_rev = threading.Thread(target=_revoke_thread)
    t_rec = threading.Thread(target=_recheck_thread)
    t_rev.start()
    t_rec.start()
    t_rev.join(timeout=10)
    t_rec.join(timeout=10)

    assert not errors, f"unexpected concurrent errors (possible deadlock): {errors!r}"
    assert not any(isinstance(e, OperationalError) for e in errors)
    assert recheck_outcome == {
        "upstream_sent": 0,
        "status": "rejected",
        "reason_code": "identity_unverified",
        "reason": "token_revoked",
    }


# ---------------------------------------------------------------------------
# 5. Alembic 0021 migration self-containment & upgrade/downgrade/upgrade
# ---------------------------------------------------------------------------


def test_0021_migration_is_self_contained() -> None:
    source = (
        REPO_ROOT
        / "migrations"
        / "versions"
        / "0021_task_dispatch_mode_and_lease_fencing.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [name for name in imported if name == "app" or name.startswith("app.")]
    assert offenders == [], f"0021 must not import application code: {offenders}"
    rev_val: str | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "revision":
                    rev_val = ast.literal_eval(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "revision"
            and node.value is not None
        ):
            rev_val = ast.literal_eval(node.value)
    assert rev_val == "0021_task_lease_fencing"
    assert len(rev_val) <= 32


def _assert_0021_schema(engine: Engine) -> None:
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("tasks")}
    assert "dispatch_mode" in cols
    checks = {c["name"] for c in inspector.get_check_constraints("tasks")}
    assert "ck_tasks_dispatch_mode_allowed" in checks
    indexes = {i["name"] for i in inspector.get_indexes("tasks")}
    assert "ix_tasks_dispatch_mode_state_priority_due" in indexes


def test_0021_upgrade_downgrade_upgrade_round_trip_and_guard(
    engine: Engine,
) -> None:
    config = alembic_config()
    try:
        # Start from empty tasks table for clean downgrade/upgrade round-trip.
        reset_task_state(engine)

        command.upgrade(config, "head")
        _assert_0021_schema(engine)
        command.check(config)

        # Downgrade to 0020 removes dispatch_mode column, CHECK constraint, and index.
        command.downgrade(config, "0020_dispatch_drivers_gates")
        inspector = inspect(engine)
        cols = {c["name"] for c in inspector.get_columns("tasks")}
        assert "dispatch_mode" not in cols
        checks = {c["name"] for c in inspector.get_check_constraints("tasks")}
        assert "ck_tasks_dispatch_mode_allowed" not in checks
        indexes = {i["name"] for i in inspector.get_indexes("tasks")}
        assert "ix_tasks_dispatch_mode_state_priority_due" not in indexes

        # Re-upgrade to head and verify zero schema drift.
        command.upgrade(config, "head")
        _assert_0021_schema(engine)
        command.check(config)

        # Verify CHECK constraint rejects invalid dispatch_mode and precheck blocks
        # downgrade while online tasks exist.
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
                capabilities=(READ_CAP,),
            )
            req = resolve_employee_principal(s, employee_id=org.employee.id)
            own = resolve_employee_principal(s, employee_id=org.manager.id)
            task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_p2_2_mig_online_1",
                goal=goal(summary="Migration online guard task"),
                owner=own,
                executor=req,
                execution_mode="governed_resource_access",
                dispatch_mode="online",
                resource_scope=scope(),
                requested_capabilities=(READ_CAP,),
                policy_set_id=pol.policy_set_id,
            )
            s.commit()

            with pytest.raises(IntegrityError):
                s.execute(
                    text("UPDATE tasks SET dispatch_mode = 'invalid' WHERE task_id = :tid"),
                    {"tid": task.task_id},
                )
                s.flush()
            s.rollback()

        with pytest.raises(
            RuntimeError, match="cannot downgrade 0021_task_lease_fencing"
        ):
            command.downgrade(config, "0020_dispatch_drivers_gates")
        _assert_0021_schema(engine)
    finally:
        reset_task_state(engine)
        command.upgrade(config, "head")
