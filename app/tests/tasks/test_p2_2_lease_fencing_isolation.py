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
import json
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
from app.tests.integrations.nextcloud.fake_upstream import write_receipt
from app.tests.tasks.conftest import TaskWorld, reset_task_state
from app.tests.tasks.helpers import (
    EVIDENCE_REF,
    evidence,
    goal,
    submit_read,
    utcnow,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
READ_CAP = "expense.read@1.0.0"


def _submit_online_task(
    session: Session,
    world: TaskWorld,
    *,
    key: str,
    execution_mode: str = "governed_resource_access",
    priority: str = "high",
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


def _passing_evidence(ref: str = EVIDENCE_REF) -> list[EvidenceRecord]:
    return [evidence(evidence_ref=ref)]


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
        priority="high",
    )
    online_advisory = _submit_online_task(
        session,
        world,
        key="idem_p2_2_iso_online_adv",
        execution_mode="advisory",
        priority="high",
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
        evidence_refs=(EVIDENCE_REF,),
    )
    session.commit()
    verifying_rev = task.state_revision

    with pytest.raises(TaskError) as complete_err:
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_online_ok_1",
            evidence_refs=(EVIDENCE_REF,),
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
        evidence_refs=(EVIDENCE_REF,),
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
            evidence_refs=(EVIDENCE_REF,),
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
        evidence_refs=(EVIDENCE_REF,),
    )
    session.commit()

    # Stale token 1 cannot complete_task in verifying.
    with pytest.raises(TaskError) as exc:
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            result_ref="result_gen2_ok",
            evidence_refs=(EVIDENCE_REF,),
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
            evidence_refs=(EVIDENCE_REF,),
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
            evidence_refs=(EVIDENCE_REF,),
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


# ---------------------------------------------------------------------------
# 6. Round-1 adversarial review regression tests
#    (background governed_resource_access, escalate_task, evidence_unavailable,
#     renew/release hardening, dual-session expire_on_commit=False,
#     concurrent halt_tasks_for_revoked_token lock order, 0021 backfill)
# ---------------------------------------------------------------------------


def test_background_governed_resource_access_requires_lease_and_recovers_with_higher_token(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(
        session,
        world,
        key="idem_p2_2_bg_gov_lease_1",
        execution_mode="governed_resource_access",
        priority="normal",
        goal=goal(summary="Background governed resource access task"),
    )
    assert task.dispatch_mode == "background"
    assert task.execution_mode == "governed_resource_access"
    session.commit()

    # Unleased start_attempt is rejected even on dispatch_mode="background".
    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            execution_ref="exec_bg_gov_no_lease",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    claim = worker.claim_task(
        session,
        worker_id="bg-gov-w1",
        actor=world.actors.executor,
        execution_mode="governed_resource_access",
    )
    assert claim is not None
    assert claim.task.task_id == task.task_id
    tok = claim.lease.fencing_token
    assert tok == 1

    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="bg-gov-w1",
        fencing_token=tok,
        execution_ref="exec_bg_gov_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="bg-gov-w1",
        fencing_token=tok,
        evidence_ref="evidence:bg_gov_start_1",
    )
    session.commit()

    # Unleased recheck_execution, record_attempt_result, escalate_task are rejected.
    with pytest.raises(TaskError) as exc:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability=READ_CAP,
            call_id="call_bg_gov_no_lease",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as exc:
        task_service.record_attempt_result(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            outcome="completed",
            result_ref="res_bg_gov_no_lease",
            evidence_refs=(EVIDENCE_REF,),
        )
    assert exc.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            reason_code="execution_failed",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    # Expired lease recovery mints higher fencing_token (2) and flushes release.
    _expire_lease(session, claim.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert len(recovered) == 1
    assert recovered[0].task_id == task.task_id
    assert recovered[0].action == "entered_unknown"

    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == task.task_id)
            .order_by(TaskLease.fencing_token)
        )
    )
    assert [row.fencing_token for row in leases] == [1, 2]
    assert leases[1].released_at is not None


def test_escalate_task_enforces_lease_in_active_and_leased_queued_states(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_esc_lease_guard")
    session.commit()

    # Claim queued task -> now queued with an active unreleased lease.
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="esc-w1"
    )
    tok = claim.lease.fencing_token
    session.commit()

    # Participant/owner cannot escalate a leased queued online task without lease.
    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            reason_code="manual_escalation",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    # Advance to running and verify unleased & stale-token escalations fail closed.
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="esc-w1",
        fencing_token=tok,
        execution_ref="exec_esc_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="esc-w1",
        fencing_token=tok,
        evidence_ref="evidence:esc_start",
    )
    session.commit()

    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            reason_code="manual_escalation",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            reason_code="manual_escalation",
            worker_id="esc-w1",
            fencing_token=tok + 1,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    # system_recovery_principal is allowed to escalate without a worker lease.
    recovery_actor = system_recovery_principal(world.org.company.id)
    escalated = task_service.escalate_task(
        session,
        task_id=task.task_id,
        actor=recovery_actor,
        reason_code="execution_deadline_exceeded",
    )
    session.commit()
    assert escalated.state == "needs_human"


def test_evidence_unavailable_enforces_lease_and_verifying_recovery_mints_higher_token(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_ev_unavail_1")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="verifying-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="verifying-w1",
        fencing_token=tok,
        execution_ref="exec_verifying_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="verifying-w1",
        fencing_token=tok,
        evidence_ref="evidence:verifying_start",
    )
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="verifying-w1",
        fencing_token=tok,
        result_ref="result_verifying_1",
        evidence_refs=(EVIDENCE_REF,),
    )
    session.commit()
    assert task.state == "verifying"

    # Unleased or stale-token evidence_unavailable fails closed.
    with pytest.raises(TaskError) as exc:
        task_service.evidence_unavailable(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            evidence_refs=("evidence:missing_no_lease",),
        )
    assert exc.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as exc:
        task_service.evidence_unavailable(
            session,
            task_id=task.task_id,
            actor=world.actors.owner,
            evidence_refs=("evidence:missing_stale",),
            worker_id="verifying-w1",
            fencing_token=tok + 5,
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    # Expire lease 1 and run recover_expired_leases -> mints token 2 and flushes release.
    _expire_lease(session, claim.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert len(recovered) == 1
    assert recovered[0].action == "verifying_unknown"
    session.refresh(task)
    assert task.state == "unknown"

    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == task.task_id)
            .order_by(TaskLease.fencing_token)
        )
    )
    assert [row.fencing_token for row in leases] == [1, 2]
    assert leases[1].released_at is not None


def test_renew_and_release_lease_hardening_and_input_validation(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_lease_harden_1")
    session.commit()

    # Invalid worker_id / fencing_token arguments rejected immediately.
    for bad_worker, bad_token in [("", 1), ("w1", 0), ("w1", -3), ("w1", True)]:
        with pytest.raises(TaskError) as exc:
            worker.renew_lease(
                session,
                task_id=task.task_id,
                worker_id=bad_worker,
                fencing_token=bad_token,  # type: ignore[arg-type]
            )
        assert exc.value.reason_code == "required_input_missing"
        with pytest.raises(TaskError) as exc:
            worker.release_lease(
                session,
                task_id=task.task_id,
                worker_id=bad_worker,
                fencing_token=bad_token,  # type: ignore[arg-type]
            )
        assert exc.value.reason_code == "required_input_missing"

    # release_lease on a task with no lease ever acquired fails closed.
    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session, task_id=task.task_id, worker_id="w1", fencing_token=1
        )
    assert exc.value.reason_code == "task_lease_not_held"

    # Claim, cleanly release, verify idempotency ONLY for matching (worker_id, token).
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="w-clean-1"
    )
    tok = claim.lease.fencing_token
    worker.release_lease(
        session, task_id=task.task_id, worker_id="w-clean-1", fencing_token=tok
    )
    session.commit()

    # Idempotent retry by the same worker & token succeeds.
    worker.release_lease(
        session, task_id=task.task_id, worker_id="w-clean-1", fencing_token=tok
    )
    # Wrong worker_id or forged higher token fails closed.
    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session, task_id=task.task_id, worker_id="w-impostor", fencing_token=tok
        )
    assert exc.value.reason_code == "task_lease_not_held"

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session, task_id=task.task_id, worker_id="w-clean-1", fencing_token=999
        )
    assert exc.value.reason_code == "task_lease_not_held"

    # Re-claim (token 2), advance to succeeded (terminal) while lease still unexpired ->
    # renew_lease must reject terminal state.
    claim2 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="w-clean-2"
    )
    tok2 = claim2.lease.fencing_token
    assert tok2 == 2
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="w-clean-2",
        fencing_token=tok2,
        execution_ref="exec_harden_done",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="w-clean-2",
        fencing_token=tok2,
        evidence_ref="evidence:harden_start",
    )
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="w-clean-2",
        fencing_token=tok2,
        result_ref="result_harden_done",
        evidence_refs=(EVIDENCE_REF,),
    )
    task_service.complete_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        result_ref="result_harden_done",
        evidence_refs=(EVIDENCE_REF,),
        evidence=_passing_evidence(),
        worker_id="w-clean-2",
        fencing_token=tok2,
    )
    session.commit()
    assert task.state == "succeeded"

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session, task_id=task.task_id, worker_id="w-clean-2", fencing_token=tok2
        )
    assert exc.value.reason_code == "task_invalid_transition"


def test_dual_session_expire_on_commit_false_sees_concurrent_revision_and_lease_updates(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_dual_session_1")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="dual-w1"
    )
    session.commit()

    with (
        Session(engine, expire_on_commit=False) as s1,
        Session(engine, expire_on_commit=False) as s2,
    ):
        # Populate s1 identity map with initial Task (rev R) and Lease (token 1).
        t1 = s1.scalar(select(Task).where(Task.task_id == task.task_id))
        l1 = s1.scalar(select(TaskLease).where(TaskLease.id == claim1.lease.id))
        assert t1 is not None and l1 is not None
        stale_rev = t1.state_revision
        s1.commit()

        # s2 expires lease 1, reclaims as token 2, and advances task revision.
        _expire_lease(s2, claim1.lease.id)
        claim2 = worker.claim_specific_task(
            s2, task_id=task.task_id, worker_id="dual-w2"
        )
        assert claim2.lease.fencing_token == 2
        actor2 = resolve_employee_principal(s2, employee_id=world.org.employee.id)
        task_service.start_attempt(
            s2,
            task_id=task.task_id,
            actor=actor2,
            worker_id="dual-w2",
            fencing_token=2,
            execution_ref="exec_dual_2",
        )
        s2.commit()

        # s1 has stale cached Task & TaskLease; populate_existing=True must catch both.
        with pytest.raises(TaskStateConflict):
            worker.renew_lease(
                s1,
                task_id=task.task_id,
                worker_id="dual-w1",
                fencing_token=1,
                expected_revision=stale_rev,
            )
        s1.rollback()

        with pytest.raises(TaskError) as exc:
            worker.renew_lease(
                s1,
                task_id=task.task_id,
                worker_id="dual-w1",
                fencing_token=1,
            )
        assert exc.value.reason_code == "task_fencing_token_stale"
        s1.rollback()


def test_concurrent_halt_revoked_token_vs_lease_and_recheck_no_deadlock(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    from app.tasks.auth_source import halt_tasks_for_revoked_token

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
        key="idem_p2_2_halt_race_1",
        auth_source=auth_source,
    )
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="halt-race-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="halt-race-w1",
        fencing_token=tok,
        execution_ref="exec_halt_race_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="halt-race-w1",
        fencing_token=tok,
        evidence_ref="evidence:halt_race_start",
    )
    session.commit()

    barrier = threading.Barrier(3)
    errors: list[BaseException] = []

    def _revoke_and_halt() -> None:
        try:
            barrier.wait(timeout=5)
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
                admin_actor = resolve_employee_principal(
                    s1, employee_id=world.org.admin.id
                )
                halt_tasks_for_revoked_token(
                    s1, token_id=issued.token_id, actor=admin_actor
                )
                s1.commit()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _renew_loop() -> None:
        try:
            barrier.wait(timeout=5)
            for _ in range(3):
                with Session(engine) as s2:
                    try:
                        worker.renew_lease(
                            s2,
                            task_id=task.task_id,
                            worker_id="halt-race-w1",
                            fencing_token=tok,
                        )
                        s2.commit()
                    except TaskError:
                        s2.rollback()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _recheck_loop() -> None:
        try:
            barrier.wait(timeout=5)
            for idx in range(3):
                with Session(engine) as s3:
                    actor = resolve_employee_principal(
                        s3, employee_id=world.org.employee.id
                    )
                    try:
                        task_service.recheck_execution(
                            s3,
                            task_id=task.task_id,
                            actor=actor,
                            capability=READ_CAP,
                            call_id=f"call_halt_race_{idx}",
                            worker_id="halt-race-w1",
                            fencing_token=tok,
                        )
                        s3.commit()
                    except TaskError:
                        s3.rollback()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=_revoke_and_halt),
        threading.Thread(target=_renew_loop),
        threading.Thread(target=_recheck_loop),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert not errors, f"unexpected concurrent error / deadlock: {errors!r}"
    assert not any(isinstance(e, OperationalError) for e in errors)


def test_0021_backfills_preexisting_online_b2_and_hub_rows(
    engine: Engine,
) -> None:
    config = alembic_config()
    try:
        reset_task_state(engine)
        command.upgrade(config, "head")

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

            b2_task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_0021_backfill_b2",
                goal=goal(summary="Preexisting B2 Nextcloud task"),
                owner=own,
                executor=req,
                execution_mode="governed_resource_access",
                dispatch_mode="background",
                resource_scope=scope(),
                requested_capabilities=(READ_CAP,),
                policy_set_id=pol.policy_set_id,
            )
            hub_task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_0021_backfill_hub",
                goal=goal(summary="Preexisting Hub online task"),
                owner=own,
                executor=req,
                execution_mode="governed_resource_access",
                dispatch_mode="background",
                resource_scope=scope(),
                requested_capabilities=(READ_CAP,),
                policy_set_id=pol.policy_set_id,
            )
            bg_task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_0021_backfill_bg",
                goal=goal(summary="Preexisting background governed task"),
                owner=own,
                executor=req,
                execution_mode="governed_resource_access",
                dispatch_mode="background",
                resource_scope=scope(),
                requested_capabilities=(READ_CAP,),
                policy_set_id=pol.policy_set_id,
            )
            b2_task.policy_set_id = "polset_nextcloud"
            b2_task.result = {**dict(b2_task.result or {}), "boundary": "b2_pep"}
            hub_task.sla = {**dict(hub_task.sla or {}), "decision_auth_source": "hub"}
            hub_task.result = {
                **dict(hub_task.result or {}),
                "hub_authorization": {"source_kind": "hub_token", "token_id": 999},
            }
            b2_id, hub_id, bg_id = b2_task.task_id, hub_task.task_id, bg_task.task_id
            emp_id = org.employee.id
            s.commit()

        # Downgrade to 0020 (all 3 rows currently have dispatch_mode='background'),
        # then re-upgrade to 0021 so the real backfill SQL executes.
        command.downgrade(config, "0020_dispatch_drivers_gates")
        command.upgrade(config, "head")

        with Session(engine) as s:
            rows = {
                row.task_id: row.dispatch_mode
                for row in s.scalars(
                    select(Task).where(Task.task_id.in_([b2_id, hub_id, bg_id]))
                )
            }
            assert rows == {
                b2_id: "online",
                hub_id: "online",
                bg_id: "background",
            }
            actor = resolve_employee_principal(s, employee_id=emp_id)
            claimed = worker.claim_task(
                s,
                worker_id="backfill-bg-w1",
                actor=actor,
                execution_mode="governed_resource_access",
            )
            assert claimed is not None
            assert claimed.task.task_id == bg_id
            s.commit()
    finally:
        reset_task_state(engine)
        command.upgrade(config, "head")


# ---------------------------------------------------------------------------
# 7. Round-2 adversarial review regression tests
#    (H-1 unrelated ServiceIdentity escalate_task, H-2 post-network clock
#     resampling in execute_write_call, H-3 non-Hub populate_existing,
#     H-4 expired-lease poison pill & halt_tasks_for_revoked_token queued lease,
#     M-1 escalate_overdue_tasks on requeued/leased online queued tasks,
#     L-1 exact expiry boundary in release_lease, L-2 whitespace worker_id)
# ---------------------------------------------------------------------------


def test_r2_h1_unrelated_service_identity_cannot_escalate_unleased_managed_task(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity
    from app.tests.tasks.helpers import submit_managed

    task = submit_managed(session, world, key="idem_p2_2_r2_h1_unleased")
    session.commit()
    assert task.state == "queued"

    unrelated_identity = make_service_identity(session, owner=world.org.admin)
    unrelated = resolve_service_principal(session, unrelated_identity.id)

    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=unrelated,
            reason_code="scope_escape",
        )
    assert exc.value.reason_code == "task_unauthorized_actor"
    assert exc.value.context.get("reason") == "service_boundary_mismatch"
    session.refresh(task)
    assert task.state == "queued"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None and grant.status == "active"


def test_r2_h2_execute_write_call_resamples_post_network_clock(
    engine: Engine,
    session: Session,
    world: TaskWorld,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from datetime import UTC, datetime

    from app.governance.nextcloud_policy import publish_initial_policy
    from app.identity.models import EmployeeChannelBinding
    from app.integrations.nextcloud import ToolCallOutcome
    from app.tasks.connectors.nextcloud import B2ConnectorConfig, execute_write_call
    from app.tests.catalog_helpers import publish_catalog_capabilities

    monkeypatch.setenv("AJAIMGR_IDENTITY_HASH_SALT", "synthetic-r2-h2-salt-0001")
    admin = resolve_employee_principal(session, employee_id=world.org.admin.id)
    publish_initial_policy(session, admin, version="1.0.0")
    publish_catalog_capabilities(
        session,
        company_id=world.org.company.id,
        approver_employee_id=world.org.admin.id,
        capabilities=("nextcloud.files.create@1.4.0",),
    )
    session.add(
        EmployeeChannelBinding(
            employee_id=world.org.employee.id,
            channel_type="nextcloud",
            external_user_id="synthetic-r2-h2-uid",
            verified_at=datetime.now(UTC),
            status="active",
        )
    )
    session.commit()

    requester = resolve_employee_principal(session, employee_id=world.org.employee.id)
    config = B2ConnectorConfig()
    args = {"path": "/synthetic-r2-h2-dir", "confirm": True}

    async def _never_called() -> ToolCallOutcome:
        raise AssertionError("forward must not run while awaiting confirmation")

    gate_outcome = asyncio.run(
        execute_write_call(
            actor=requester,
            capability="nextcloud.files.create@1.4.0",
            tool_name="files_mkdir",
            arguments=args,
            config=config,
            forward=_never_called,
            session_factory=lambda: Session(engine),
        )
    )
    assert gate_outcome.kind == "gate"
    assert gate_outcome.gate is not None
    assert gate_outcome.gate.confirmation_id is not None

    with Session(engine) as s_confirm:
        actor_c = resolve_employee_principal(
            s_confirm, employee_id=world.org.employee.id
        )
        task_service.confirm_task(
            s_confirm,
            task_id=gate_outcome.task_id,
            actor=actor_c,
            confirmation_id=gate_outcome.gate.confirmation_id,
            channel="web",
        )
        s_confirm.commit()

    async def _slow_forward() -> ToolCallOutcome:
        with Session(engine) as s_exp:
            lease = s_exp.scalar(
                select(TaskLease)
                .where(
                    TaskLease.task_id == gate_outcome.task_id,
                    TaskLease.released_at.is_(None),
                )
                .order_by(TaskLease.id.desc())
                .limit(1)
            )
            assert lease is not None
            # Set expiry strictly AFTER pre-network acquired_at so reusing a
            # stale pre-network timestamp would mistakenly pass, while
            # re-sampling datetime.now(UTC) after sleep detects expiry.
            lease.lease_expires_at = lease.acquired_at + timedelta(milliseconds=10)
            s_exp.commit()
        await asyncio.sleep(0.03)
        return ToolCallOutcome(
            is_error=False,
            content=(
                {
                    "type": "text",
                    "text": json.dumps(write_receipt("files_mkdir", args)),
                },
            ),
            structured_content=None,
        )

    with pytest.raises(TaskError) as exc:
        asyncio.run(
            execute_write_call(
                actor=requester,
                capability="nextcloud.files.create@1.4.0",
                tool_name="files_mkdir",
                arguments=args,
                config=config,
                forward=_slow_forward,
                session_factory=lambda: Session(engine),
                now=None,
            )
        )
    assert exc.value.reason_code == "task_lease_expired"


def test_r2_h3_claim_specific_task_refreshes_stale_non_hub_session(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(
        session, world, key="idem_p2_2_r2_h3_non_hub", auth_source=None
    )
    session.commit()

    with (
        Session(engine, expire_on_commit=False) as s1,
        Session(engine, expire_on_commit=False) as s2,
    ):
        cached = s1.scalar(select(Task).where(Task.task_id == task.task_id))
        assert cached is not None and cached.state == "queued"
        s1.commit()

        # s2 completes and releases the lease so no active lease remains.
        claim2 = worker.claim_specific_task(
            s2, task_id=task.task_id, worker_id="r2-h3-w2"
        )
        tok2 = claim2.lease.fencing_token
        exec2 = resolve_employee_principal(s2, employee_id=world.org.employee.id)
        own2 = resolve_employee_principal(s2, employee_id=world.org.manager.id)
        task_service.start_attempt(
            s2,
            task_id=task.task_id,
            actor=exec2,
            worker_id="r2-h3-w2",
            fencing_token=tok2,
            execution_ref="exec_r2_h3_done",
        )
        task_service.mark_running(
            s2,
            task_id=task.task_id,
            actor=exec2,
            worker_id="r2-h3-w2",
            fencing_token=tok2,
            evidence_ref="evidence:r2_h3_start",
        )
        task_service.record_attempt_result(
            s2,
            task_id=task.task_id,
            actor=exec2,
            outcome="completed",
            worker_id="r2-h3-w2",
            fencing_token=tok2,
            result_ref="result_r2_h3_done",
            evidence_refs=(EVIDENCE_REF,),
        )
        task_service.complete_task(
            s2,
            task_id=task.task_id,
            actor=own2,
            result_ref="result_r2_h3_done",
            evidence_refs=(EVIDENCE_REF,),
            evidence=_passing_evidence(),
            worker_id="r2-h3-w2",
            fencing_token=tok2,
        )
        worker.release_lease(
            s2, task_id=task.task_id, worker_id="r2-h3-w2", fencing_token=tok2
        )
        s2.commit()

        # s1 still has cached state="queued"; populate_existing=True must refresh it.
        with pytest.raises(TaskError) as exc:
            worker.claim_specific_task(
                s1, task_id=task.task_id, worker_id="r2-h3-stale-w1"
            )
        assert exc.value.reason_code == "task_invalid_transition"
        s1.rollback()


def test_r2_h4_claim_task_escalates_expired_lease_poison_pills_and_claims_healthy_task(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity

    dispatcher_id = make_service_identity(session, owner=world.org.admin)
    dispatcher = resolve_service_principal(session, dispatcher_id.id)

    issued = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    auth_source = {
        "source_kind": "hub_token",
        "company_id": issued.company_id,
        "employee_id": issued.employee_id,
        "token_id": issued.token_id,
        "audience": issued.audience,
        "scopes": list(issued.scopes),
        "expires_at": issued.expires_at,
    }
    task_revoked = submit_read(
        session,
        world,
        key="idem_p2_2_r2_h4_revoked",
        execution_mode="governed_resource_access",
        priority="high",
        goal=goal(summary="Poison pill revoked auth"),
        auth_source=auth_source,
    )
    claim_rev = worker.claim_task(
        session, worker_id="old-w-rev", actor=dispatcher
    )
    assert claim_rev is not None and claim_rev.task.task_id == task_revoked.task_id
    _expire_lease(session, claim_rev.lease.id)
    revoke_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        token_id=issued.token_id,
        reason="revoked_before_reclaim",
    )

    # Task B: queued with exhausted runtime budget and an expired unreleased lease.
    task_budget = submit_read(
        session,
        world,
        key="idem_p2_2_r2_h4_budget",
        execution_mode="governed_resource_access",
        priority="high",
        goal=goal(summary="Poison pill budget exhausted"),
    )
    task_budget.max_runtime_seconds = 10
    now = utcnow()
    session.add(
        TaskAttempt(
            task_id=task_budget.task_id,
            attempt_number=1,
            idempotency_key="idem_r2_h4_att_1",
            state="failed",
            started_at=now - timedelta(seconds=120),
            ended_at=now - timedelta(seconds=60),
        )
    )
    expired_budget_lease = TaskLease(
        task_id=task_budget.task_id,
        worker_id="old-w-budget",
        fencing_token=1,
        acquired_at=now - timedelta(hours=2),
        lease_expires_at=now - timedelta(hours=1),
    )
    session.add(expired_budget_lease)

    # Task C: healthy lower-priority background task.
    task_healthy = submit_read(
        session,
        world,
        key="idem_p2_2_r2_h4_healthy",
        execution_mode="governed_resource_access",
        priority="low",
        goal=goal(summary="Healthy background task"),
    )
    session.commit()

    claimed = worker.claim_task(
        session, worker_id="bg-healthy-w1", actor=dispatcher
    )
    session.commit()
    assert claimed is not None
    assert claimed.task.task_id == task_healthy.task_id
    session.refresh(task_revoked)
    session.refresh(task_budget)
    session.refresh(claim_rev.lease)
    session.refresh(expired_budget_lease)
    assert task_revoked.state == "needs_human"
    assert task_budget.state == "needs_human"
    assert claim_rev.lease.released_at is not None
    assert expired_budget_lease.released_at is not None


def test_r2_h4_halt_revoked_token_halts_leased_queued_online_task(
    session: Session, world: TaskWorld
) -> None:
    from app.tasks.auth_source import halt_tasks_for_revoked_token

    issued = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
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
        key="idem_p2_2_r2_h4_halt_queued",
        auth_source=auth_source,
    )
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="online-queued-w1"
    )
    tok = claim.lease.fencing_token
    session.commit()

    revoke_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        token_id=issued.token_id,
        reason="manual_revoke",
    )
    admin_actor = resolve_employee_principal(session, employee_id=world.org.admin.id)
    halted = halt_tasks_for_revoked_token(
        session, token_id=issued.token_id, actor=admin_actor
    )
    session.commit()

    assert task.task_id in halted.halted_task_ids
    session.refresh(task)
    session.refresh(claim.lease)
    assert task.state == "needs_human"
    assert claim.lease.released_at is not None

    # Old worker's subsequent start_attempt fails closed.
    with pytest.raises(TaskError):
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="online-queued-w1",
            fencing_token=tok,
            execution_ref="exec_after_halt",
        )


def test_r2_m1_escalate_overdue_tasks_handles_requeued_and_leased_online_tasks(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity

    dispatcher_id = make_service_identity(session, owner=world.org.admin)
    dispatcher = resolve_service_principal(session, dispatcher_id.id)
    past = utcnow() - timedelta(minutes=10)

    # (a) Overdue queued online task with attempt >= 1 (requeued).
    requeued = _submit_online_task(
        session, world, key="idem_p2_2_r2_m1_requeued"
    )
    requeued.attempt = 1
    requeued.stop_confirmed = True
    requeued.due_at = past

    # (b) Overdue queued online task with attempt == 0 holding an active lease.
    leased_queued = _submit_online_task(
        session, world, key="idem_p2_2_r2_m1_leased"
    )
    leased_queued.due_at = past
    worker.claim_specific_task(
        session, task_id=leased_queued.task_id, worker_id="online-overdue-w1"
    )
    session.commit()

    escalations = worker.escalate_overdue_tasks(
        session, actor=dispatcher, now=utcnow()
    )
    session.commit()

    by_id = {item.task_id: item for item in escalations}
    assert requeued.task_id in by_id
    assert leased_queued.task_id in by_id
    session.refresh(requeued)
    session.refresh(leased_queued)
    assert requeued.state == "needs_human"
    assert leased_queued.state == "needs_human"


def test_r2_l1_l2_release_lease_exact_expiry_boundary_and_whitespace_worker_id(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r2_l1_l2")
    session.commit()

    # L-2: whitespace-only worker_id rejected across all worker entry points.
    with pytest.raises(TaskError) as exc:
        worker.claim_task(session, worker_id="   ", actor=world.actors.executor)
    assert exc.value.reason_code == "required_input_missing"

    with pytest.raises(TaskError) as exc:
        worker.claim_specific_task(
            session, task_id=task.task_id, worker_id=" \t\n "
        )
    assert exc.value.reason_code == "required_input_missing"

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session, task_id=task.task_id, worker_id="   ", fencing_token=1
        )
    assert exc.value.reason_code == "required_input_missing"

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session, task_id=task.task_id, worker_id="   ", fencing_token=1
        )
    assert exc.value.reason_code == "required_input_missing"

    # L-1: lease released at exact expiry boundary (released_at == lease_expires_at)
    # is NOT treated as a clean idempotent release.
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="w-boundary-1"
    )
    claim.lease.released_at = claim.lease.lease_expires_at
    session.commit()

    with pytest.raises(TaskError) as exc:
        worker.release_lease(
            session,
            task_id=task.task_id,
            worker_id="w-boundary-1",
            fencing_token=claim.lease.fencing_token,
        )
    assert exc.value.reason_code == "task_lease_not_held"


# ---------------------------------------------------------------------------
# 8. Round-3 adversarial review regression tests
#    (H-1 ServiceIdentity recover_expired_leases on online/governed tasks &
#     finally release, M-1 escalate_overdue_tasks dispatched T34 + authorized
#     human callers, M-2 escalate_task validate-before-mutate on live queued
#     lease)
# ---------------------------------------------------------------------------


def test_r3_h1_service_identity_recovers_expired_online_tasks_and_releases_recovery_lease(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity

    svc_id = make_service_identity(session, owner=world.org.admin)
    svc_actor = resolve_service_principal(session, svc_id.id)

    # 1) dispatched -> unknown (lost)
    t_disp = _submit_online_task(session, world, key="idem_p2_2_r3_h1_disp")
    c_disp = worker.claim_specific_task(
        session, task_id=t_disp.task_id, worker_id="r3-h1-disp"
    )
    task_service.start_attempt(
        session,
        task_id=t_disp.task_id,
        actor=world.actors.executor,
        worker_id="r3-h1-disp",
        fencing_token=c_disp.lease.fencing_token,
        execution_ref="exec_r3_h1_disp",
    )
    _expire_lease(session, c_disp.lease.id)

    # 2) running -> unknown (lost)
    t_run = _submit_online_task(session, world, key="idem_p2_2_r3_h1_run")
    c_run = worker.claim_specific_task(
        session, task_id=t_run.task_id, worker_id="r3-h1-run"
    )
    task_service.start_attempt(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r3-h1-run",
        fencing_token=c_run.lease.fencing_token,
        execution_ref="exec_r3_h1_run",
    )
    task_service.mark_running(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r3-h1-run",
        fencing_token=c_run.lease.fencing_token,
        evidence_ref="evidence:r3_h1_run_start",
    )
    _expire_lease(session, c_run.lease.id)

    # 3) verifying -> unknown (evidence_unavailable)
    t_ver = _submit_online_task(session, world, key="idem_p2_2_r3_h1_ver")
    c_ver = worker.claim_specific_task(
        session, task_id=t_ver.task_id, worker_id="r3-h1-ver"
    )
    task_service.start_attempt(
        session,
        task_id=t_ver.task_id,
        actor=world.actors.executor,
        worker_id="r3-h1-ver",
        fencing_token=c_ver.lease.fencing_token,
        execution_ref="exec_r3_h1_ver",
    )
    task_service.mark_running(
        session,
        task_id=t_ver.task_id,
        actor=world.actors.executor,
        worker_id="r3-h1-ver",
        fencing_token=c_ver.lease.fencing_token,
        evidence_ref="evidence:r3_h1_ver_start",
    )
    task_service.record_attempt_result(
        session,
        task_id=t_ver.task_id,
        actor=world.actors.executor,
        outcome="completed",
        worker_id="r3-h1-ver",
        fencing_token=c_ver.lease.fencing_token,
        result_ref="result_r3_h1_ver",
        evidence_refs=(EVIDENCE_REF,),
    )
    _expire_lease(session, c_ver.lease.id)
    session.commit()

    recovered = worker.recover_expired_leases(session, actor=svc_actor)
    session.commit()
    by_id = {item.task_id: item for item in recovered}
    assert set(by_id) >= {t_disp.task_id, t_run.task_id, t_ver.task_id}
    assert by_id[t_disp.task_id].action == "entered_unknown"
    assert by_id[t_run.task_id].action == "entered_unknown"
    assert by_id[t_ver.task_id].action == "verifying_unknown"

    # Every task transitioned to unknown and zero unreleased recovery leases remain.
    for t in (t_disp, t_run, t_ver):
        session.refresh(t)
        assert t.state == "unknown"
        unreleased = list(
            session.scalars(
                select(TaskLease).where(
                    TaskLease.task_id == t.task_id,
                    TaskLease.released_at.is_(None),
                )
            )
        )
        assert unreleased == []


def test_r3_m1_escalate_overdue_dispatched_t34_service_identity_and_authorized_human(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity

    svc_id = make_service_identity(session, owner=world.org.admin)
    svc_actor = resolve_service_principal(session, svc_id.id)
    past = utcnow() - timedelta(minutes=10)

    # (a) ServiceIdentity T34 on overdue dispatched online task with expired lease.
    t_disp = _submit_online_task(session, world, key="idem_p2_2_r3_m1_t34")
    c_disp = worker.claim_specific_task(
        session, task_id=t_disp.task_id, worker_id="r3-m1-disp"
    )
    task_service.start_attempt(
        session,
        task_id=t_disp.task_id,
        actor=world.actors.executor,
        worker_id="r3-m1-disp",
        fencing_token=c_disp.lease.fencing_token,
        execution_ref="exec_r3_m1_t34",
    )
    t_disp.due_at = past
    _expire_lease(session, c_disp.lease.id)
    session.commit()

    esc_svc = worker.escalate_overdue_tasks(
        session,
        actor=svc_actor,
        dispatched_no_side_effect_evidence=True,
        now=utcnow(),
    )
    session.commit()
    svc_by_id = {item.task_id: item for item in esc_svc}
    assert t_disp.task_id in svc_by_id
    assert svc_by_id[t_disp.task_id].reason_code == "dispatch_deadline_exceeded"
    session.refresh(t_disp)
    assert t_disp.state == "timed_out"

    # (b) Authorized human caller (company admin / owner) escalates overdue
    #     running and live-leased queued online tasks instead of dropping them.
    t_run = _submit_online_task(session, world, key="idem_p2_2_r3_m1_human_run")
    c_run = worker.claim_specific_task(
        session, task_id=t_run.task_id, worker_id="r3-m1-run"
    )
    task_service.start_attempt(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r3-m1-run",
        fencing_token=c_run.lease.fencing_token,
        execution_ref="exec_r3_m1_run",
    )
    task_service.mark_running(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r3-m1-run",
        fencing_token=c_run.lease.fencing_token,
        evidence_ref="evidence:r3_m1_run_start",
    )
    t_run.due_at = past

    t_leased_q = _submit_online_task(session, world, key="idem_p2_2_r3_m1_human_q")
    worker.claim_specific_task(
        session, task_id=t_leased_q.task_id, worker_id="r3-m1-q"
    )
    t_leased_q.due_at = past
    session.commit()

    esc_human = worker.escalate_overdue_tasks(
        session, actor=world.actors.owner, now=utcnow()
    )
    session.commit()
    human_by_id = {item.task_id: item for item in esc_human}
    assert t_run.task_id in human_by_id
    assert t_leased_q.task_id in human_by_id
    session.refresh(t_run)
    session.refresh(t_leased_q)
    assert t_run.state == "needs_human"
    assert t_leased_q.state == "needs_human"


def test_r3_m2_escalate_task_rejected_call_preserves_live_queued_lease(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r3_m2_preserve")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r3-m2-live-w1"
    )
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)

    # Stale expected_revision must fail closed without releasing the live lease.
    with pytest.raises(TaskStateConflict):
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=recovery_actor,
            reason_code="sla_timeout",
            expected_revision=task.state_revision + 10,
        )

    # Empty reason_code must also fail closed without releasing the live lease.
    with pytest.raises(TaskError) as exc:
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=recovery_actor,
            reason_code="",
        )
    assert exc.value.reason_code == "required_input_missing"

    session.refresh(claim.lease)
    session.refresh(task)
    assert task.state == "queued"
    assert claim.lease.released_at is None
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None and grant.status == "active"


# ---------------------------------------------------------------------------
# 9. Round-4 adversarial review regression tests
#    (H-1 prior-attempt lease released on T61 redispatch / T65 retry_task,
#     M-1 unauthorized / disabled human rejected before mutating leases or
#     minting recovery fencing tokens in recover_expired_leases,
#     L-1 disabled service/runtime principal rejected before elevation)
# ---------------------------------------------------------------------------


def test_r4_h1_takeover_redispatch_releases_attempt1_lease_and_blocks_old_token(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r4_h1_redispatch")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r4-h1-disp-w1"
    )
    tok1 = claim1.lease.fencing_token
    assert tok1 == 1
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r4-h1-disp-w1",
        fencing_token=tok1,
        execution_ref="exec_r4_h1_disp_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r4-h1-disp-w1",
        fencing_token=tok1,
        evidence_ref="evidence:r4_h1_disp_start",
    )
    # T40 escalate while lease 1 is still live and unreleased.
    task_service.escalate_task(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        reason_code="execution_failed",
        worker_id="r4-h1-disp-w1",
        fencing_token=tok1,
    )
    session.commit()
    assert task.state == "needs_human"

    # T61 redispatch must release Attempt 1's live lease in the same transaction.
    task_service.takeover_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        action="redispatch",
        evidence_refs=("evidence:r4_h1_stop_1",),
        side_effects_reconciled=True,
        side_effect_conclusion="NONE",
    )
    session.commit()
    session.refresh(task)
    session.refresh(claim1.lease)
    assert task.state == "queued"
    assert claim1.lease.released_at is not None

    # Attempt 1's worker cannot hijack Attempt 2 with stale fencing_token=1.
    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="r4-h1-disp-w1",
            fencing_token=tok1,
            execution_ref="exec_r4_h1_hijack",
        )
    assert exc.value.reason_code in {"task_lease_not_held", "task_fencing_token_stale"}

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session,
            task_id=task.task_id,
            worker_id="r4-h1-disp-w1",
            fencing_token=tok1,
        )
    assert exc.value.reason_code in {"task_lease_not_held", "task_fencing_token_stale"}

    # Fresh Worker 2 immediately claims Attempt 2 with strictly higher fencing_token=2.
    claim2 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r4-h1-disp-w2"
    )
    assert claim2.lease.fencing_token == 2
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r4-h1-disp-w2",
        fencing_token=2,
        execution_ref="exec_r4_h1_disp_2",
    )
    session.commit()
    session.refresh(task)
    assert task.state == "dispatched"
    assert task.attempt == 2


def test_r4_h1_retry_task_releases_attempt1_lease_and_blocks_old_token(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r4_h1_retry")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r4-h1-retry-w1"
    )
    tok1 = claim1.lease.fencing_token
    assert tok1 == 1
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r4-h1-retry-w1",
        fencing_token=tok1,
        execution_ref="exec_r4_h1_retry_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r4-h1-retry-w1",
        fencing_token=tok1,
        evidence_ref="evidence:r4_h1_retry_start",
    )
    # Fail Attempt 1 without calling release_lease -> lease 1 remains unreleased.
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="failed",
        worker_id="r4-h1-retry-w1",
        fencing_token=tok1,
        evidence_refs=("evidence:r4_h1_retry_fail_1",),
        stop_confirmed=True,
        side_effects_reconciled=True,
        side_effect_conclusion="NONE",
    )
    session.commit()
    assert task.state == "failed"

    # T65 retry_task must release Attempt 1's lease when requeueing.
    task_service.retry_task(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    session.commit()
    session.refresh(task)
    session.refresh(claim1.lease)
    assert task.state == "queued"
    assert claim1.lease.released_at is not None

    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="r4-h1-retry-w1",
            fencing_token=tok1,
            execution_ref="exec_r4_h1_retry_hijack",
        )
    assert exc.value.reason_code in {"task_lease_not_held", "task_fencing_token_stale"}

    claim2 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r4-h1-retry-w2"
    )
    assert claim2.lease.fencing_token == 2
    session.commit()


def test_r4_m1_recover_expired_leases_rejects_unauthorized_or_disabled_before_mutating_lease(
    session: Session, world: TaskWorld
) -> None:
    from dataclasses import replace as dc_replace

    from app.governance.principal import resolve_service_principal
    from app.audit.models import AuditEvent
    from app.tests.governance.helpers import make_service_identity

    # Expired queued online task + expired running online task.
    t_q = _submit_online_task(session, world, key="idem_p2_2_r4_m1_q")
    c_q = worker.claim_specific_task(
        session, task_id=t_q.task_id, worker_id="r4-m1-q-w1"
    )
    _expire_lease(session, c_q.lease.id)

    t_run = _submit_online_task(session, world, key="idem_p2_2_r4_m1_run")
    c_run = worker.claim_specific_task(
        session, task_id=t_run.task_id, worker_id="r4-m1-run-w1"
    )
    task_service.start_attempt(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r4-m1-run-w1",
        fencing_token=c_run.lease.fencing_token,
        execution_ref="exec_r4_m1_run",
    )
    task_service.mark_running(
        session,
        task_id=t_run.task_id,
        actor=world.actors.executor,
        worker_id="r4-m1-run-w1",
        fencing_token=c_run.lease.fencing_token,
        evidence_ref="evidence:r4_m1_run_start",
    )
    _expire_lease(session, c_run.lease.id)

    svc_id = make_service_identity(session, owner=world.org.admin)
    svc_actor = resolve_service_principal(session, svc_id.id)
    session.commit()

    # 1) Same-company unauthorized human (outsider) -> zero lease mutations, zero token bumps.
    res_outsider = worker.recover_expired_leases(session, actor=world.actors.outsider)
    session.commit()
    assert res_outsider == []

    # 2) Disabled human owner -> zero lease mutations, zero token bumps.
    disabled_owner = dc_replace(world.actors.owner, account_status="disabled")
    res_disabled_human = worker.recover_expired_leases(session, actor=disabled_owner)
    session.commit()
    assert res_disabled_human == []

    # 3) Disabled service principal (L-1) -> zero lease mutations, zero token bumps.
    disabled_svc = dc_replace(svc_actor, account_status="disabled")
    res_disabled_svc = worker.recover_expired_leases(session, actor=disabled_svc)
    session.commit()
    assert res_disabled_svc == []

    for task, orig_lease, expected_state in (
        (t_q, c_q.lease, "queued"),
        (t_run, c_run.lease, "running"),
    ):
        session.refresh(task)
        session.refresh(orig_lease)
        assert task.state == expected_state
        assert orig_lease.released_at is None
        all_leases = list(
            session.scalars(
                select(TaskLease).where(TaskLease.task_id == task.task_id)
            )
        )
        assert [row.fencing_token for row in all_leases] == [1]

    denied_audits = list(
        session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "task.company_scope.denied"
            )
        )
    )
    assert len(denied_audits) >= 2

    # 4) Active authorized owner recovers both tasks cleanly.
    recovered = worker.recover_expired_leases(session, actor=world.actors.owner)
    session.commit()
    by_id = {item.task_id: item for item in recovered}
    assert by_id[t_q.task_id].action == "released"
    assert by_id[t_run.task_id].action == "entered_unknown"


# ---------------------------------------------------------------------------
# 10. Round-5 adversarial review regression tests
#     (H-1 recover_expired_leases binds TaskLease.task_id == task.task_id,
#      H-2 post-lock clock sampling rejects writes when lock wait spans expiry,
#      M-1 claim_task rejects disabled human/service actor before claiming)
# ---------------------------------------------------------------------------


def test_r5_h1_recover_expired_leases_rejects_mismatched_candidate_task_and_lease_id(
    session: Session, world: TaskWorld
) -> None:
    task_a = _submit_online_task(session, world, key="idem_p2_2_r5_h1_task_a")
    task_b = _submit_online_task(session, world, key="idem_p2_2_r5_h1_task_b")
    claim_a = worker.claim_specific_task(
        session, task_id=task_a.task_id, worker_id="r5-h1-wa"
    )
    claim_b = worker.claim_specific_task(
        session, task_id=task_b.task_id, worker_id="r5-h1-wb"
    )
    _expire_lease(session, claim_b.lease.id)
    session.commit()

    # Pass task B's expired lease_id paired with task A's task_id: must ignore.
    recovered = worker.recover_expired_leases(
        session,
        actor=world.actors.owner,
        candidates=[(claim_b.lease.id, task_a.task_id)],
    )
    session.commit()
    assert recovered == []

    session.refresh(claim_a.lease)
    session.refresh(claim_b.lease)
    session.refresh(task_a)
    session.refresh(task_b)
    assert claim_a.lease.released_at is None
    assert claim_b.lease.released_at is None
    assert task_a.state == "queued"
    assert task_b.state == "queued"


def test_r5_h2_lock_wait_across_lease_expiry_rejects_renew_and_result_write(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r5_h2_lock_wait")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r5-h2-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r5-h2-w1",
        fencing_token=tok,
        execution_ref="exec_r5_h2_lock_wait",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r5-h2-w1",
        fencing_token=tok,
        evidence_ref="evidence:r5_h2_start",
    )
    session.commit()

    def _run_lock_wait_race(operation: str) -> dict[str, object]:
        # Set expiry ~120ms in the future so Thread 2 enters BEFORE expiry,
        # blocks on Task FOR UPDATE, and wakes up AFTER expiry (~260ms).
        with Session(engine) as s_setup:
            lease_row = s_setup.get(TaskLease, claim.lease.id)
            assert lease_row is not None
            lease_row.lease_expires_at = utcnow() + timedelta(milliseconds=120)
            s_setup.commit()

        lock_held = threading.Event()
        outcome: dict[str, object] = {}
        errors: list[BaseException] = []

        def _holder() -> None:
            try:
                with Session(engine) as s1:
                    s1.scalar(
                        select(Task)
                        .where(Task.task_id == task.task_id)
                        .with_for_update()
                    )
                    lock_held.set()
                    threading.Event().wait(0.26)
                    s1.commit()
            except BaseException as exc:  # noqa: BLE001
                lock_held.set()
                errors.append(exc)

        def _waiter() -> None:
            try:
                assert lock_held.wait(timeout=5)
                with Session(engine) as s2:
                    try:
                        if operation == "renew_lease":
                            worker.renew_lease(
                                s2,
                                task_id=task.task_id,
                                worker_id="r5-h2-w1",
                                fencing_token=tok,
                                now=None,
                            )
                        else:
                            actor2 = resolve_employee_principal(
                                s2, employee_id=world.org.employee.id
                            )
                            task_service.record_attempt_result(
                                s2,
                                task_id=task.task_id,
                                actor=actor2,
                                outcome="completed",
                                worker_id="r5-h2-w1",
                                fencing_token=tok,
                                result_ref="result_r5_h2_late",
                                evidence_refs=(EVIDENCE_REF,),
                                now=None,
                            )
                        s2.commit()
                        outcome["status"] = "allowed"
                    except TaskError as exc:
                        s2.rollback()
                        outcome["status"] = "rejected"
                        outcome["reason_code"] = exc.reason_code
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t1 = threading.Thread(target=_holder)
        t2 = threading.Thread(target=_waiter)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert not errors, f"unexpected lock-wait race errors: {errors!r}"
        return outcome

    renew_res = _run_lock_wait_race("renew_lease")
    assert renew_res == {"status": "rejected", "reason_code": "task_lease_expired"}

    result_res = _run_lock_wait_race("record_attempt_result")
    assert result_res == {"status": "rejected", "reason_code": "task_lease_expired"}

    session.refresh(task)
    assert task.state == "running"


def test_r5_m1_claim_task_rejects_disabled_actor_before_leasing(
    session: Session, world: TaskWorld
) -> None:
    from dataclasses import replace as dc_replace

    from app.governance.principal import resolve_service_principal
    from app.tests.governance.helpers import make_service_identity

    bg_task = submit_read(
        session,
        world,
        key="idem_p2_2_r5_m1_bg",
        execution_mode="advisory",
        priority="high",
        goal=goal(summary="Background task guarded against disabled actor"),
    )
    svc_id = make_service_identity(session, owner=world.org.admin)
    svc_actor = resolve_service_principal(session, svc_id.id)
    session.commit()

    disabled_human = dc_replace(world.actors.executor, account_status="disabled")
    with pytest.raises(TaskError) as exc:
        worker.claim_task(
            session, worker_id="disabled-human-w1", actor=disabled_human
        )
    assert exc.value.reason_code == "principal_disabled"

    disabled_svc = dc_replace(svc_actor, account_status="disabled")
    with pytest.raises(TaskError) as exc:
        worker.claim_task(
            session, worker_id="disabled-svc-w1", actor=disabled_svc
        )
    assert exc.value.reason_code == "principal_disabled"

    leases = list(
        session.scalars(
            select(TaskLease).where(TaskLease.task_id == bg_task.task_id)
        )
    )
    assert leases == []
    session.refresh(bg_task)
    assert bg_task.state == "queued"


# ---------------------------------------------------------------------------
# 11. Round-6 adversarial review regression tests
#     (H-1 post-TaskLease-lock clock sampling in _assert_lease,
#      H-2 execute_hub_task live post-adapter clock & ApiError translation,
#      H-3 background advisory omitted-lease fail-closed on expiry/supersession,
#      H-4 T33 not_accepted recovery mints higher fencing token & rejects stale worker,
#      M-1 mark_running rejects omitted/stale revision after cancel_requested,
#      M-2 claim_task 2-phase lock DAG locks all auth sources before any Task,
#      M-3 expired cancel_requested online task recovers to unknown under higher token)
# ---------------------------------------------------------------------------


def test_r6_h1_lease_row_lock_wait_across_expiry_rejects_writer(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r6_h1_lease_wait")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r6-h1-w1"
    )
    tok = claim.lease.fencing_token
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-h1-w1",
        fencing_token=tok,
        execution_ref="exec_r6_h1_lease_wait",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-h1-w1",
        fencing_token=tok,
        evidence_ref="evidence:r6_h1_start",
    )
    session.commit()

    # Set expiry ~120ms in the future; Thread 1 locks ONLY TaskLease FOR UPDATE
    # for ~260ms so Thread 2 acquires Task immediately, then blocks on TaskLease
    # across the expiry instant.
    with Session(engine) as s_setup:
        lease_row = s_setup.get(TaskLease, claim.lease.id)
        assert lease_row is not None
        lease_row.lease_expires_at = utcnow() + timedelta(milliseconds=120)
        s_setup.commit()

    lease_locked = threading.Event()
    outcome: dict[str, object] = {}
    errors: list[BaseException] = []

    def _lease_holder() -> None:
        try:
            with Session(engine) as s1:
                s1.scalar(
                    select(TaskLease)
                    .where(TaskLease.id == claim.lease.id)
                    .with_for_update()
                )
                lease_locked.set()
                threading.Event().wait(0.26)
                s1.commit()
        except BaseException as exc:  # noqa: BLE001
            lease_locked.set()
            errors.append(exc)

    def _writer() -> None:
        try:
            assert lease_locked.wait(timeout=5)
            with Session(engine) as s2:
                actor2 = resolve_employee_principal(
                    s2, employee_id=world.org.employee.id
                )
                try:
                    task_service.record_attempt_result(
                        s2,
                        task_id=task.task_id,
                        actor=actor2,
                        outcome="completed",
                        worker_id="r6-h1-w1",
                        fencing_token=tok,
                        result_ref="result_r6_h1_late",
                        evidence_refs=(EVIDENCE_REF,),
                        now=None,
                    )
                    s2.commit()
                    outcome["status"] = "allowed"
                except TaskError as exc:
                    s2.rollback()
                    outcome["status"] = "rejected"
                    outcome["reason_code"] = exc.reason_code
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_lease_holder)
    t2 = threading.Thread(target=_writer)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not errors, f"unexpected lease-lock race errors: {errors!r}"
    assert outcome == {"status": "rejected", "reason_code": "task_lease_expired"}
    session.refresh(task)
    assert task.state == "running"


def test_r6_h2_hub_execute_task_fails_closed_when_adapter_crosses_lease_expiry(
    session: Session, world: TaskWorld
) -> None:
    import time

    from app.api.errors import ApiError
    from app.api.hub_auth import authenticate_hub_token
    from app.api.hub_service import execute_hub_task, submit_hub_request
    from app.dispatch import (
        ConnectorOutcomeCategory,
        ConnectorRegistry,
        EvidenceProvenance,
        InProcessAdapterSpec,
        SideEffectDisposition,
    )
    from app.dispatch.catalog import (
        publish_capability,
        publish_service,
        register_capability,
        register_service,
        update_service_health,
        verify_capability,
        verify_service,
    )
    from app.dispatch.contracts import (
        InProcessAdapterContext,
        InProcessExecutionResult,
    )
    from app.governance import policies
    from app.tests.dispatch.helpers import capability_declaration

    reg = ConnectorRegistry()
    spec = InProcessAdapterSpec(
        adapter_id="fake.r6_h2_slow_lease",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )

    def _slow_expiry_handler(
        sess: Session, ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        lease_row = sess.scalar(
            select(TaskLease)
            .where(
                TaskLease.task_id == ctx.task_id,
                TaskLease.released_at.is_(None),
            )
            .order_by(TaskLease.id.desc())
            .limit(1)
        )
        assert lease_row is not None
        # Set expiry strictly after acquired_at, then sleep past it so a frozen
        # pre-adapter timestamp would pass while live clock resampling rejects.
        lease_row.lease_expires_at = lease_row.acquired_at + timedelta(
            milliseconds=15
        )
        sess.flush()
        time.sleep(0.04)
        return InProcessExecutionResult(
            result_ref="res_r6_h2_slow",
            evidence_refs=("evidence:test_double:r6_h2:ok",),
            business_state="draft",
            output={"ok": True},
            outcome_category=ConnectorOutcomeCategory.REPORTED_SUCCESS,
            side_effect_disposition=SideEffectDisposition.PRESENT,
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        )

    reg.register(spec, handler=_slow_expiry_handler)
    co_id = world.org.company.id
    admin_id = world.org.admin.id
    emp_id = world.org.employee.id

    svc = register_service(
        session,
        {
            "service_key": "fake_r6_h2_svc",
            "name": "R6 H2 Slow Lease Double",
            "transport_protocol": "internal_in_process",
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": spec.adapter_id,
            "internal_adapter_version": spec.version,
        },
        actor_id=admin_id,
        registry=reg,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, registry=reg)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_id,
        company_ids=[co_id],
        expected_contract_hash=svc.contract_hash,
        registry=reg,
    )
    svc = update_service_health(
        session, svc.id, health_status="healthy", actor_id=admin_id
    )
    decl = capability_declaration(
        required_permissions=["expense_claim/create/own"],
        internal_operation="voucher_draft.create",
        confirmation_policy="none",
        risk={"level": "low", "side_effects": ["write"]},
        tool_mapping={"hub_tool_name": "finance.r6_h2.create"},
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="finance.r6_h2.create",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin_id,
        registry=reg,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_id, registry=reg)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_id,
        company_ids=[co_id],
        expected_contract_hash=cap.tool_contract_hash,
        registry=reg,
    )

    admin_gov = resolve_employee_principal(session, employee_id=admin_id)
    draft_pol = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_default",
            "version": "9.0.1",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_r6_h2",
                    "capability": "finance.r6_h2.create@1.0.0",
                    "allowed_scope_types": ["connector"],
                    "allowed_connector_ids": ["conn_fake_r6_h2_svc"],
                    "allowed_data_classifications": ["internal"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_pol.id, principal=admin_gov)

    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=co_id),
        employee_id=emp_id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    hub_actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read", "hub.write"),
    )

    submitted = submit_hub_request(
        session,
        actor=hub_actor,
        idempotency_key="idem_r6_h2_slow_lease",
        hub_tool_name="finance.r6_h2.create",
        payload={"invoice_ref": "INV-R6-H2", "currency": "CNY", "amount": "15.00"},
        operation_key="op_r6_h2_slow_lease",
        registry=reg,
    )
    assert submitted["state"] == "queued"

    with pytest.raises(ApiError) as exc:
        execute_hub_task(
            session,
            actor=hub_actor,
            task_id=submitted["task_id"],
            registry=reg,
            now=None,
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "task_lease_expired"


def test_r6_h3_background_advisory_omitted_lease_fails_closed_when_expired_or_superseded(
    session: Session, world: TaskWorld
) -> None:
    bg_task = submit_read(
        session,
        world,
        key="idem_p2_2_r6_h3_adv",
        execution_mode="advisory",
        priority="high",
        goal=goal(summary="Background advisory lease omission guard"),
    )
    claim1 = worker.claim_task(
        session,
        worker_id="r6-h3-adv-w1",
        actor=world.actors.executor,
        execution_mode="advisory",
    )
    assert claim1 is not None and claim1.task.task_id == bg_task.task_id
    assert claim1.lease.fencing_token == 1

    task_service.start_attempt(
        session,
        task_id=bg_task.task_id,
        actor=world.actors.executor,
        worker_id="r6-h3-adv-w1",
        fencing_token=1,
        execution_ref="exec_r6_h3_1",
    )
    task_service.mark_running(
        session,
        task_id=bg_task.task_id,
        actor=world.actors.executor,
        worker_id="r6-h3-adv-w1",
        fencing_token=1,
        evidence_ref="evidence:r6_h3_start",
    )
    session.commit()

    # 1) Lease expires -> omitting worker_id/fencing_token MUST fail closed.
    _expire_lease(session, claim1.lease.id)
    session.commit()

    with pytest.raises(TaskError) as exc:
        task_service.record_attempt_result(
            session,
            task_id=bg_task.task_id,
            actor=world.actors.executor,
            outcome="completed",
            result_ref="res_r6_h3_late",
            evidence_refs=(EVIDENCE_REF,),
        )
    assert exc.value.reason_code == "task_lease_expired"
    session.refresh(bg_task)
    assert bg_task.state == "running"

    # 2) Recovery mints token 2 (released) and moves task to unknown.
    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()
    assert len(recovered) == 1 and recovered[0].action == "entered_unknown"
    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == bg_task.task_id)
            .order_by(TaskLease.fencing_token)
        )
    )
    assert [row.fencing_token for row in leases] == [1, 2]
    assert leases[1].released_at is not None

    # 3) On a superseded queued task (reclaimed as token 2), omitted lease args
    #    on start_attempt also fail closed.
    bg_task2 = submit_read(
        session,
        world,
        key="idem_p2_2_r6_h3_adv_superseded",
        execution_mode="advisory",
        priority="high",
        goal=goal(summary="Background advisory superseded token guard"),
    )
    c_first = worker.claim_task(
        session,
        worker_id="r6-h3-sup-w1",
        actor=world.actors.executor,
        execution_mode="advisory",
    )
    assert c_first is not None and c_first.task.task_id == bg_task2.task_id
    _expire_lease(session, c_first.lease.id)
    session.commit()
    c_second = worker.claim_task(
        session,
        worker_id="r6-h3-sup-w2",
        actor=world.actors.executor,
        execution_mode="advisory",
    )
    assert c_second is not None and c_second.lease.fencing_token == 2
    session.commit()

    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=bg_task2.task_id,
            actor=world.actors.executor,
            execution_ref="exec_r6_h3_omitted_superseded",
        )
    assert exc.value.reason_code == "task_lease_not_held"

    task_service.start_attempt(
        session,
        task_id=bg_task2.task_id,
        actor=world.actors.executor,
        worker_id="r6-h3-sup-w2",
        fencing_token=2,
        execution_ref="exec_r6_h3_token2",
    )
    task_service.mark_running(
        session,
        task_id=bg_task2.task_id,
        actor=world.actors.executor,
        worker_id="r6-h3-sup-w2",
        fencing_token=2,
    )
    session.commit()
    with pytest.raises(TaskError) as exc2:
        task_service.record_attempt_result(
            session,
            task_id=bg_task2.task_id,
            actor=world.actors.executor,
            outcome="completed",
            result_ref="res_r6_h3_omitted_superseded",
            evidence_refs=(EVIDENCE_REF,),
        )
    assert exc2.value.reason_code == "task_fencing_token_stale"


def test_r6_h4_t33_not_accepted_recovery_mints_higher_fencing_token_and_rejects_stale_worker(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r6_h4_t33")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r6-h4-w1"
    )
    assert claim1.lease.fencing_token == 1
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-h4-w1",
        fencing_token=1,
        execution_ref="exec_r6_h4_1",
    )
    session.commit()
    assert task.state == "dispatched"
    assert task.attempt == 1

    _expire_lease(session, claim1.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        checker=lambda **_kw: ("not_accepted", True),
    )
    session.commit()
    assert len(recovered) == 1
    assert recovered[0].action == "attempt_rolled_back"
    session.refresh(task)
    assert task.state == "queued"
    assert task.attempt == 0

    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == task.task_id)
            .order_by(TaskLease.fencing_token)
        )
    )
    assert [row.fencing_token for row in leases] == [1, 2]
    assert leases[1].released_at is not None

    # Stale worker (token 1) cannot start_attempt or renew_lease after T33 rollback.
    with pytest.raises(TaskError) as exc:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="r6-h4-w1",
            fencing_token=1,
            execution_ref="exec_r6_h4_stale",
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    with pytest.raises(TaskError) as exc:
        worker.renew_lease(
            session, task_id=task.task_id, worker_id="r6-h4-w1", fencing_token=1
        )
    assert exc.value.reason_code == "task_fencing_token_stale"

    # Fresh claim gets strictly higher fencing_token == 3.
    claim2 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r6-h4-w2"
    )
    assert claim2.lease.fencing_token == 3


def test_r6_m1_mark_running_rejects_omitted_and_stale_revision_after_cancel_requested(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r6_m1_cancel_rev")
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r6-m1-w1"
    )
    tok = claim.lease.fencing_token
    task = task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-m1-w1",
        fencing_token=tok,
        execution_ref="exec_r6_m1_1",
    )
    dispatched_rev = task.state_revision
    task_service.request_cancel(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    session.commit()
    session.refresh(task)
    assert task.state == "cancel_requested"

    # Both omitted expected_revision and stale dispatched_rev MUST be rejected.
    with pytest.raises(TaskStateConflict):
        task_service.mark_running(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="r6-m1-w1",
            fencing_token=tok,
            evidence_ref="evidence:r6_m1_omitted_rev",
        )

    with pytest.raises(TaskStateConflict):
        task_service.mark_running(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="r6-m1-w1",
            fencing_token=tok,
            evidence_ref="evidence:r6_m1_stale_rev",
            expected_revision=dispatched_rev,
        )

    session.refresh(task)
    assert task.state == "cancel_requested"


def test_r6_m2_claim_task_locks_all_auth_sources_before_any_task_across_pages(
    engine: Engine,
    session: Session,
    world: TaskWorld,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy import event, text

    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)

    tok1 = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    tok2 = issue_token(
        session,
        principal=Principal(
            employee_id=world.org.admin.id, company_id=world.org.company.id
        ),
        employee_id=world.org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    tasks: list[Task] = []
    for idx, issued in enumerate((tok1, tok2), start=1):
        tasks.append(
            submit_read(
                session,
                world,
                key=f"idem_p2_2_r6_m2_page_{idx}",
                execution_mode="governed_resource_access",
                priority="normal",
                goal=goal(summary=f"Background auth source task {idx}"),
                auth_source={
                    "source_kind": "hub_token",
                    "company_id": issued.company_id,
                    "employee_id": issued.employee_id,
                    "token_id": issued.token_id,
                    "audience": issued.audience,
                    "scopes": list(issued.scopes),
                    "expires_at": issued.expires_at,
                },
            )
        )
    session.commit()

    lock_events: list[str] = []

    def _on_sql(conn, _cursor, statement, _params, _ctx, _many) -> None:
        if conn is not session.connection():
            return
        upper = " ".join(statement.upper().split())
        if "FOR UPDATE" not in upper:
            return
        if "FROM HUB_TOKENS" in upper:
            lock_events.append("auth_source")
        elif "FROM TASKS" in upper:
            lock_events.append("task")
        elif "FROM TASK_LEASES" in upper:
            lock_events.append("task_lease")

    # Lock page 1's auth source (tok1) on a separate connection so page 1 is
    # busy and claim_task must advance to page 2 while preserving strict
    # AuthorizationSource -> Task -> TaskLease lock ordering.
    with engine.connect() as locker_conn:
        with locker_conn.begin():
            locker_conn.execute(
                text(
                    "SELECT token_id FROM hub_tokens WHERE token_id = :tid FOR UPDATE"
                ),
                {"tid": tok1.token_id},
            )
            event.listen(engine, "before_cursor_execute", _on_sql)
            try:
                claimed = worker.claim_task(
                    session,
                    worker_id="r6-m2-w1",
                    actor=world.actors.executor,
                    execution_mode="governed_resource_access",
                )
                session.commit()
            finally:
                event.remove(engine, "before_cursor_execute", _on_sql)

    assert claimed is not None
    assert claimed.task.task_id == tasks[1].task_id
    # Strict 2-phase DAG across pages: every auth_source lock occurs before any task lock.
    assert lock_events.count("auth_source") >= 2
    assert "task" in lock_events
    last_auth_idx = max(
        i for i, kind in enumerate(lock_events) if kind == "auth_source"
    )
    first_task_idx = lock_events.index("task")
    assert last_auth_idx < first_task_idx, (
        f"lock order violation: {lock_events!r}"
    )


def test_r7_m1_claim_task_skips_inadmissible_leased_and_blocked_first_page(
    session: Session,
    world: TaskWorld,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)

    t_leased = submit_read(
        session,
        world,
        key="idem_p2_2_r7_m1_leased",
        execution_mode="advisory",
        priority="normal",
        goal=goal(summary="Page 1 actively leased task"),
    )
    t_blocked = submit_read(
        session,
        world,
        key="idem_p2_2_r7_m1_blocked",
        execution_mode="advisory",
        priority="normal",
        goal=goal(summary="Page 2 blocked task"),
    )
    t_eligible = submit_read(
        session,
        world,
        key="idem_p2_2_r7_m1_eligible",
        execution_mode="advisory",
        priority="normal",
        goal=goal(summary="Page 3 eligible task"),
    )
    task_service.add_dependency(
        session,
        task_id=t_blocked.task_id,
        depends_on_task_id=t_leased.task_id,
        actor=world.actors.owner,
        type="blocks",
    )
    c1 = worker.claim_task(
        session,
        worker_id="r7-m1-holder",
        actor=world.actors.executor,
        execution_mode="advisory",
    )
    assert c1 is not None and c1.task.task_id == t_leased.task_id
    session.commit()

    c2 = worker.claim_task(
        session,
        worker_id="r7-m1-next",
        actor=world.actors.executor,
        execution_mode="advisory",
    )
    session.commit()
    assert c2 is not None
    assert c2.task.task_id == t_eligible.task_id


def test_r6_m3_expired_cancel_requested_online_task_recovers_into_unknown_under_higher_token(
    session: Session, world: TaskWorld
) -> None:
    task = _submit_online_task(session, world, key="idem_p2_2_r6_m3_cancel_exp")
    claim1 = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id="r6-m3-w1"
    )
    assert claim1.lease.fencing_token == 1
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-m3-w1",
        fencing_token=1,
        execution_ref="exec_r6_m3_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        worker_id="r6-m3-w1",
        fencing_token=1,
        evidence_ref="evidence:r6_m3_start",
    )
    task_service.request_cancel(
        session, task_id=task.task_id, actor=world.actors.owner
    )
    _expire_lease(session, claim1.lease.id)
    session.commit()
    assert task.state == "cancel_requested"

    recovery_actor = system_recovery_principal(world.org.company.id)
    recovered = worker.recover_expired_leases(session, actor=recovery_actor)
    session.commit()

    assert len(recovered) == 1
    assert recovered[0].task_id == task.task_id
    assert recovered[0].action == "entered_unknown"
    session.refresh(task)
    assert task.state == "unknown"

    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == task.task_id)
            .order_by(TaskLease.fencing_token)
        )
    )
    assert [row.fencing_token for row in leases] == [1, 2]
    assert all(row.released_at is not None for row in leases)
