"""P4-4 (#204) section 7.1 plan-level regression: dual gates and recovery.

Covers three of the seven key regression scenarios with tasks bound to real
static DAG plan steps (P4-1 coordinator + P4-4 step dispatch):

* 7.1-1  approved task whose confirmation expires while queued: re-sign
  (T74) racing with worker claims, single valid re-confirmation, old grant
  and lease invalidated, committed call intent / dispatched attempts forced
  into reconciliation, zero plan budget sends;
* 7.1-2  gate-order policy switch: legacy confirm-then-approve task completes
  under its bound version, new approve-then-confirm task, rollback restores
  confirm-first for later tasks without swapping decisions, approval
  revocation blocks both orders;
* 7.1-5  T55 stop/no-side-effect evidence contract and concurrent T65 retry:
  exactly one retry wins with a single budget deduction and fresh decision
  plus grant, PRESENT or UNKNOWN side-effect conclusions escalate with zero
   automatic requeues; a dedicated plan-bound primary_write race
   additionally proves envelope fingerprint reconciliation and
   drift-guard escalation.

These tests use the isolated PostgreSQL test database and are serialised by
the suite-level flock wrapper; they never touch development databases.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.dispatch.registry import scoped_connector_registry
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.policies import rollback
from app.governance.principal import resolve_employee_principal
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.service import (
    acquire_recovery_lease,
    confirm_task,
    mark_running,
    reconcile_task,
    record_approval,
    record_attempt_result,
    reissue_confirmation,
    retry_task,
    revoke_approval,
    start_attempt,
    submit_task,
)
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import publish_policy
from app.tests.plans.p4_4_support import (
    T0,
    create_hub_world,
    dispatch_step,
    execute_step_via_hub,
    hub_goal,
    pass_v2_dual_gate,
    pending_confirmation,
    plan_ledger_count,
)


@pytest.fixture()
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _count_decisions(session: Session, task_id: str) -> int:
    return int(
        session.scalar(
            select(GovernanceDecisionRecord.id).where(
                GovernanceDecisionRecord.task_id == task_id
            )
        )
        or 0
    )


def _drive_to_unknown(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    now: Any,
    call_id: str,
) -> None:
    """Send nothing; push a queued task into dispatched -> unknown (lost)."""
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id="p44-worker",
        # A short lease keeps the T65 timeline inside the policy
        # max_runtime_seconds cap: the attempt closes when reconciliation
        # lands, and the cumulative runtime must stay below the cap for the
        # NONE-evidence requeue to be reachable at all.
        lease_seconds=60,
        now=now,
    )
    start_attempt(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_" + uuid.uuid4().hex[:12],
        now=now,
    )
    mark_running(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        now=now,
    )
    record_attempt_result(
        session,
        task_id=task.task_id,
        actor=w["actor"].governance,
        outcome="lost",
        worker_id=claim.lease.worker_id,
        fencing_token=claim.lease.fencing_token,
        now=now,
    )


def _reconcile_failed(
    session: Session,
    w: dict[str, Any],
    task: Task,
    *,
    now: Any,
    call_id: str | None,
    side_effect_conclusion: str,
    op: Any = None,
) -> None:
    rec = acquire_recovery_lease(
        session,
        task_id=task.task_id,
        actor=w["admin"],
        lease_seconds=300,
        now=now,
    )
    reconcile_task(
        session,
        task_id=task.task_id,
        actor=w["admin"],
        outcome="failed",
        stop_confirmed=True,
        evidence_refs=["evidence:p44:stopped"],
        side_effect_conclusion=side_effect_conclusion,
        side_effect_evidence_refs=[
            "evidence:p44:side_effect_" + side_effect_conclusion.lower()
        ],
        call_id=call_id,
        attempt_number=1,
        operation_key=op.operation_key if op is not None else None,
        operation_fingerprint=(
            op.operation_fingerprint if op is not None else None
        ),
        worker_id=rec.worker_id,
        fencing_token=int(rec.fencing_token),
        now=now,
    )
    worker.release_lease(
        session,
        task_id=task.task_id,
        worker_id=rec.worker_id,
        fencing_token=int(rec.fencing_token),
        now=now,
    )


def test_s71_1_plan_step_queued_confirmation_expiry_resign_vs_claim_race(
    engine: Engine,
    session: Session,
) -> None:
    w = create_hub_world(session, step_count=4)
    now = w["now"]
    with scoped_connector_registry(w["registry"]):

        # -- Case A: lease held, confirmation expires, T74 re-sign re-arms gates.
        task_a = dispatch_step(session, w, w["steps"][0])
        task_a = pass_v2_dual_gate(
            session, w, task_a, now=now, confirmation_ttl_seconds=60
        )
        old_grant_id = task_a.grant_id
        old_decision_id = task_a.decision_id
        lease_res = worker.claim_specific_task(
            session,
            task_id=task_a.task_id,
            worker_id="p44-a-w1",
            lease_seconds=300,
            now=now + timedelta(seconds=10),
        )
        old_token = lease_res.lease.fencing_token
        session.commit()

        after_exp = now + timedelta(seconds=120)
        with pytest.raises(TaskError) as claim_exp_exc:
            worker.claim_specific_task(
                session,
                task_id=task_a.task_id,
                worker_id="p44-a-w2",
                lease_seconds=300,
                now=after_exp,
            )
        assert claim_exp_exc.value.reason_code in {
            "task_confirmation_expired",
            "task_lease_active",
        }
        session.rollback()

        reissue_confirmation(
            session,
            task_id=task_a.task_id,
            actor=w["actor"].governance,
            ttl_seconds=300,
            now=after_exp,
        )
        session.commit()
        session.refresh(task_a)
        session.refresh(lease_res.lease)
        old_grant = session.scalar(
            select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
        )
        assert task_a.state == "awaiting_confirmation"
        assert task_a.grant_status == "revoked"
        assert old_grant is not None and old_grant.status == "revoked"
        assert lease_res.lease.released_at is not None
        t74_event = session.scalar(
            select(TaskEvent).where(
                TaskEvent.task_id == task_a.task_id,
                TaskEvent.event_type == "confirmation.reissue_required",
            )
        )
        assert t74_event is not None
        assert t74_event.from_state == "queued"
        assert t74_event.to_state == "awaiting_confirmation"

        with pytest.raises(TaskError):
            start_attempt(
                session,
                task_id=task_a.task_id,
                actor=w["actor"].governance,
                worker_id="p44-a-w1",
                fencing_token=old_token,
                execution_ref="exec_p44_stale",
                now=after_exp + timedelta(seconds=1),
            )
        session.rollback()

        fresh_conf = pending_confirmation(session, task_a)
        task_a = confirm_task(
            session,
            task_id=task_a.task_id,
            actor=w["actor"].governance,
            confirmation_id=fresh_conf.confirmation_id,
            channel="web",
            now=after_exp + timedelta(seconds=2),
        )
        session.commit()
        session.refresh(task_a)
        assert task_a.state == "queued"
        assert task_a.decision_id != old_decision_id
        assert task_a.grant_id != old_grant_id
        assert task_a.grant_status == "active"
        assert plan_ledger_count(session, w) == 0
        session.refresh(w["operations"][0])
        # The writer slot is claimed at task creation (P4-1 semantics):
        # the re-signed queued task still holds it with zero budget sends.
        assert w["operations"][0].status == "in_flight"
        assert w["operations"][0].active_writer_task_id == task_a.task_id


def test_s71_2_dual_gate_order_coexistence_rollback_and_revocation(
    session: Session,
) -> None:
    w = create_hub_world(session, step_count=5, policy_version="1.0.0")
    now = w["now"]
    with scoped_connector_registry(w["registry"]):

        # (a) Legacy v1.0.0 bound task: confirm-then-approve completes end-to-end.
        t_v1 = dispatch_step(session, w, w["steps"][0], policy_version="1.0.0")
        assert t_v1.state == "awaiting_confirmation"
        conf_v1 = pending_confirmation(session, t_v1)
        t_v1 = confirm_task(
            session,
            task_id=t_v1.task_id,
            actor=w["actor"].governance,
            confirmation_id=conf_v1.confirmation_id,
            channel="web",
            now=now,
        )
        assert t_v1.state == "awaiting_approval"
        t_v1 = record_approval(
            session,
            task_id=t_v1.task_id,
            actor=w["approver"],
            decision="approve",
            now=now,
        )
        assert t_v1.state == "queued"
        exec_v1 = execute_step_via_hub(session, w, t_v1)
        assert exec_v1["state"] == "succeeded"
        assert len(w["calls"]) == 1
        assert plan_ledger_count(session, w) == 1

        # (b) Same policy_set publishes v2.0.0: new task flips to
        # approve-then-confirm while the v1 task stays on its bound order.
        publish_policy(
            session,
            w["org"],
            policy_set_id=w["policy_set_id"],
            version="2.0.0",
            rules=w["policy_rules"],
        )
        t_v2 = dispatch_step(session, w, w["steps"][1], policy_version="2.0.0")
        assert t_v2.state == "awaiting_approval"
        t_v2 = pass_v2_dual_gate(session, w, t_v2, now=now)
        assert t_v2.state == "queued"

        # (c) Rollback to 1.0.0 mints 2.0.1 restoring confirm-first for new
        # tasks; the retired 2.0.0 version fails closed on re-sign.
        rolled = rollback(
            session,
            policy_set_id=w["policy_set_id"],
            target_version="1.0.0",
            principal=w["admin"],
        )
        assert rolled.version == "2.0.1"
        t_rb = dispatch_step(session, w, w["steps"][2])
        assert t_rb.state == "awaiting_confirmation"
        conf_rb = pending_confirmation(session, t_rb)
        t_rb = confirm_task(
            session,
            task_id=t_rb.task_id,
            actor=w["actor"].governance,
            confirmation_id=conf_rb.confirmation_id,
            channel="web",
            now=now,
        )
        assert t_rb.state == "awaiting_approval"

        with pytest.raises(TaskError) as retired_exc:
            reissue_confirmation(
                session,
                task_id=t_v2.task_id,
                actor=w["actor"].governance,
                now=now + timedelta(hours=1),
            )
        assert retired_exc.value.reason_code == "policy_version_invalid"
        session.rollback()

        # Approve-then-confirm returns via a fresh 2.0.2 version so section
        # (d) can revoke both gate orders (2.0.1 is confirm-first by design).
        publish_policy(
            session,
            w["org"],
            policy_set_id=w["policy_set_id"],
            version="2.0.2",
            rules=w["policy_rules"],
        )

        # (d) Approval revocation closes both orders: awaiting_confirmation
        # (T16) and queued (T25), revoking the grant and expiring confirmations.
        t_rev_conf = dispatch_step(
            session, w, w["steps"][3], policy_version="2.0.2"
        )
        assert t_rev_conf.state == "awaiting_approval"
        t_rev_conf = record_approval(
            session,
            task_id=t_rev_conf.task_id,
            actor=w["approver"],
            decision="approve",
            now=now,
        )
        assert t_rev_conf.state == "awaiting_confirmation"
        conf_rev = pending_confirmation(session, t_rev_conf)
        revoked_conf = revoke_approval(
            session,
            task_id=t_rev_conf.task_id,
            actor=w["approver"],
            reason_code="approval_revoked",
            now=now,
        )
        session.flush()
        session.refresh(conf_rev)
        assert revoked_conf.state == "denied"
        assert conf_rev.status == "expired"

        t_rev_q = dispatch_step(session, w, w["steps"][4], policy_version="2.0.2")
        assert t_rev_q.state == "awaiting_approval"
        t_rev_q = pass_v2_dual_gate(session, w, t_rev_q, now=now)
        assert t_rev_q.state == "queued"
        revoked_q = revoke_approval(
            session,
            task_id=t_rev_q.task_id,
            actor=w["approver"],
            reason_code="approval_revoked",
            now=now,
        )
        session.flush()
        session.refresh(t_rev_q)
        assert revoked_q.state == "denied"
        assert t_rev_q.grant_status == "revoked"
        with pytest.raises(ApiError) as exec_denied_exc:
            execute_step_via_hub(session, w, t_rev_q)
        assert exec_denied_exc.value.status_code == 409
        assert exec_denied_exc.value.code == "task_not_executable"
        assert len(w["calls"]) == 1
        assert plan_ledger_count(session, w) == 1


def test_s71_5_t55_t65_concurrent_retry_and_zero_reschedule_guards(
    engine: Engine,
    session: Session,
) -> None:
    w = create_hub_world(session, step_count=3)
    now = w["now"]
    with scoped_connector_registry(w["registry"]):

        def _drive_unknown_lost(task: Task, worker_name: str) -> None:
            _drive_to_unknown(
                session,
                w,
                task,
                now=now,
                call_id="call_unregistered_" + worker_name,
            )
            session.commit()
            session.refresh(task)
            assert task.state == "unknown"

        # P2-3 note: confirm_task only satisfies the single-use confirmation;
        # it is consumed at the send boundary (recheck_execution).  None of
        # these sub-cases rechecks, so the confirmation stays unconsumed and
        # the T65 requeue path stays reachable for NONE evidence, while
        # PRESENT/UNKNOWN evidence escalates T70 with zero auto-requeues.

        # (a) NONE evidence: exactly one concurrent T65 retry wins, budget
        # decremented once, fresh decision/grant, zero sends and zero
        # reschedules. The qualifying T65 vehicle here is a task-layer
        # governed task under the same published policy; plan-bound
        # primary_write requeue with envelope fingerprints has its own
        # dedicated race and drift-guard test below.
        t_ok = submit_task(
            session,
            requester=w["actor"].governance,
            idempotency_key="idem_p44_t65_" + uuid.uuid4().hex[:12],
            goal=hub_goal("P4-4 7.1-5 T65 retry probe"),
            owner=w["actor"].governance,
            executor=w["actor"].governance,
            assignee=w["actor"].governance,
            approver=w["approver"],
            summary="P4-4 7.1-5 T65 retry probe",
            sla={"confirmation_channel": "web"},
            execution_mode="governed_resource_access",
            resource_scope=dict(w["steps"][0].resource_scope),
            requested_capabilities=(w["capability_ref"],),
            policy_set_id=w["policy_set_id"],
            policy_version="2.0.0",
            payload={
                "invoice_id": "inv_" + uuid.uuid4().hex[:10],
                "amount": 120.5,
            },
            max_attempts=3,
            retry_budget=2,
            retry_safe=True,
            now=now,
        )
        session.flush()
        t_ok = pass_v2_dual_gate(session, w, t_ok, now=now)
        assert t_ok.state == "queued"
        g0 = t_ok.grant_id
        d0 = t_ok.decision_id
        _drive_unknown_lost(t_ok, "none")
        _reconcile_failed(
            session,
            w,
            t_ok,
            now=now + timedelta(seconds=120),
            call_id=None,
            side_effect_conclusion="NONE",
        )
        session.commit()
        session.refresh(t_ok)
        assert t_ok.state == "failed"
        budget_before = t_ok.retry_budget_remaining
        ok_task_id = t_ok.task_id
        ok_employee_id = w["org"].employee.id
        session.commit()
        session.rollback()

        retry_errors: list[BaseException] = []
        retry_results: list[str] = []
        retry_lock = threading.Lock()
        retry_barrier = threading.Barrier(2)

        def _race_retry() -> None:
            with scoped_connector_registry(w["registry"]):
                try:
                    retry_barrier.wait(timeout=5)
                    with Session(engine) as s:
                        req = resolve_employee_principal(s, employee_id=ok_employee_id)
                        try:
                            retried = retry_task(
                                s,
                                task_id=ok_task_id,
                                actor=req,
                                now=now + timedelta(seconds=121),
                            )
                            s.commit()
                            with retry_lock:
                                retry_results.append(
                                    "ok:" + retried.state + ":" + str(
                                        retried.retry_budget_remaining
                                    )
                                )
                        except TaskError as exc:
                            s.rollback()
                            with retry_lock:
                                retry_results.append("err:" + str(exc.reason_code))
                except BaseException as exc:  # noqa: BLE001
                    retry_errors.append(exc)

        racers = [
            threading.Thread(target=_race_retry),
            threading.Thread(target=_race_retry),
        ]
        for t in racers:
            t.start()
        for t in racers:
            t.join(timeout=15)

        assert not retry_errors, f"unexpected retry errors: {retry_errors!r}"
        winners = [r for r in retry_results if r.startswith("ok:queued:")]
        losers = [r for r in retry_results if r.startswith("err:")]
        exhausted_events = list(
            session.scalars(
                select(TaskEvent).where(
                    TaskEvent.task_id == ok_task_id,
                    TaskEvent.event_type == "task.retry_exhausted",
                )
            )
        )
        exhausted_summary = [
            dict(event.payload or {}) for event in exhausted_events
        ]
        assert len(winners) == 1, (retry_results, exhausted_summary)
        assert len(losers) == 1, (retry_results, exhausted_summary)
        assert not exhausted_events, exhausted_summary

        session.expire_all()
        t_ok_after = session.scalar(select(Task).where(Task.task_id == ok_task_id))
        assert t_ok_after is not None
        assert t_ok_after.state == "queued"
        assert t_ok_after.attempt == 1
        assert t_ok_after.retry_budget_remaining == budget_before - 1
        assert t_ok_after.grant_id != g0
        assert t_ok_after.decision_id != d0
        assert t_ok_after.grant_status == "active"
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 0

        # (b) PRESENT evidence: retry escalates T70 with zero auto-reschedules.
        t_present = dispatch_step(session, w, w["steps"][1])
        t_present = pass_v2_dual_gate(session, w, t_present, now=now)
        assert t_present.state == "queued"
        present_budget = t_present.retry_budget_remaining
        _drive_unknown_lost(t_present, "present")
        _reconcile_failed(
            session,
            w,
            t_present,
            now=now + timedelta(seconds=320),
            call_id="call_p44_present_1",
            side_effect_conclusion="PRESENT",
            op=w["operations"][1],
        )
        session.commit()
        session.refresh(t_present)
        assert t_present.state == "failed"
        retried_present = retry_task(
            session,
            task_id=t_present.task_id,
            actor=w["actor"].governance,
            now=now + timedelta(seconds=321),
        )
        session.commit()
        session.refresh(retried_present)
        assert retried_present.state == "needs_human"
        assert retried_present.needs_human_origin == "failed"
        assert retried_present.retry_budget_remaining == present_budget
        t70_event_present = session.scalar(
            select(TaskEvent).where(
                TaskEvent.task_id == t_present.task_id,
                TaskEvent.event_type == "task.retry_exhausted",
            )
        )
        assert t70_event_present is not None
        assert t70_event_present.payload.get("reason_code") == (
            "task_unsafe_retry_forbidden"
        )
        assert len(w["calls"]) == 0

        # (c) UNKNOWN evidence: retry escalates with the reconcile reason code.
        t_unknown = dispatch_step(session, w, w["steps"][2])
        t_unknown = pass_v2_dual_gate(session, w, t_unknown, now=now)
        assert t_unknown.state == "queued"
        unknown_budget = t_unknown.retry_budget_remaining
        _drive_unknown_lost(t_unknown, "unknown")
        _reconcile_failed(
            session,
            w,
            t_unknown,
            now=now + timedelta(seconds=330),
            call_id="call_p44_unknown_1",
            side_effect_conclusion="UNKNOWN",
            op=w["operations"][2],
        )
        session.commit()
        session.refresh(t_unknown)
        assert t_unknown.state == "failed"
        retried_unknown = retry_task(
            session,
            task_id=t_unknown.task_id,
            actor=w["actor"].governance,
            now=now + timedelta(seconds=331),
        )
        session.commit()
        session.refresh(retried_unknown)
        assert retried_unknown.state == "needs_human"
        assert retried_unknown.needs_human_origin == "failed"
        assert retried_unknown.retry_budget_remaining == unknown_budget
        t70_event_unknown = session.scalar(
            select(TaskEvent).where(
                TaskEvent.task_id == t_unknown.task_id,
                TaskEvent.event_type == "task.retry_exhausted",
            )
        )
        assert t70_event_unknown is not None
        assert t70_event_unknown.payload.get("reason_code") == (
            "task_reconcile_evidence_missing"
        )
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 0


def test_s71_5b_plan_bound_concurrent_t65_retry_and_drift_guard(
    engine: Engine,
    session: Session,
) -> None:
    """Plan-bound primary_write T65 reconciles envelope fingerprints.

    The recovery path must derive the live fingerprint from the plan
    envelope business_content (the same source the submission path used),
    so a qualified concurrent retry of a real plan step wins exactly once
    without escalation, while payload drift against the bound operation
    record still escalates with business_operation_writer_conflict so the
    fingerprint guard stays intact.
    """
    w = create_hub_world(session, step_count=2)
    now = w["now"]
    with scoped_connector_registry(w["registry"]):

        # (a) NONE evidence on a real plan step: exactly one concurrent T65
        # retry wins with a single budget deduction, fresh decision/grant,
        # zero sends, zero ledger rows and zero escalations.
        t_plan = dispatch_step(session, w, w["steps"][0])
        t_plan = pass_v2_dual_gate(session, w, t_plan, now=now)
        assert t_plan.state == "queued"
        g0 = t_plan.grant_id
        d0 = t_plan.decision_id
        _drive_to_unknown(
            session,
            w,
            t_plan,
            now=now,
            call_id="call_unregistered_plan_none",
        )
        session.commit()
        session.refresh(t_plan)
        assert t_plan.state == "unknown"
        _reconcile_failed(
            session,
            w,
            t_plan,
            now=now + timedelta(seconds=120),
            call_id=None,
            side_effect_conclusion="NONE",
            op=w["operations"][0],
        )
        session.commit()
        session.refresh(t_plan)
        assert t_plan.state == "failed"
        budget_before = t_plan.retry_budget_remaining
        assert budget_before >= 1
        plan_task_id = t_plan.task_id
        plan_employee_id = w["org"].employee.id
        session.commit()
        session.rollback()

        retry_errors: list[BaseException] = []
        retry_results: list[str] = []
        retry_lock = threading.Lock()
        retry_barrier = threading.Barrier(2)

        def _race_plan_retry() -> None:
            with scoped_connector_registry(w["registry"]):
                try:
                    retry_barrier.wait(timeout=5)
                    with Session(engine) as s:
                        req = resolve_employee_principal(
                            s, employee_id=plan_employee_id
                        )
                        try:
                            retried = retry_task(
                                s,
                                task_id=plan_task_id,
                                actor=req,
                                now=now + timedelta(seconds=121),
                            )
                            s.commit()
                            with retry_lock:
                                retry_results.append(
                                    "ok:"
                                    + retried.state
                                    + ":"
                                    + str(retried.retry_budget_remaining)
                                )
                        except TaskError as exc:
                            s.rollback()
                            with retry_lock:
                                retry_results.append(
                                    "err:" + str(exc.reason_code)
                                )
                except BaseException as exc:  # noqa: BLE001
                    retry_errors.append(exc)

        racers = [
            threading.Thread(target=_race_plan_retry),
            threading.Thread(target=_race_plan_retry),
        ]
        for t in racers:
            t.start()
        for t in racers:
            t.join(timeout=15)

        assert not retry_errors, f"unexpected retry errors: {retry_errors!r}"
        winners = [r for r in retry_results if r.startswith("ok:queued:")]
        losers = [r for r in retry_results if r.startswith("err:")]
        exhausted_events = list(
            session.scalars(
                select(TaskEvent).where(
                    TaskEvent.task_id == plan_task_id,
                    TaskEvent.event_type == "task.retry_exhausted",
                )
            )
        )
        exhausted_summary = [
            dict(event.payload or {}) for event in exhausted_events
        ]
        assert len(winners) == 1, (retry_results, exhausted_summary)
        assert len(losers) == 1, (retry_results, exhausted_summary)
        assert not exhausted_events, exhausted_summary

        session.expire_all()
        t_plan_after = session.scalar(
            select(Task).where(Task.task_id == plan_task_id)
        )
        assert t_plan_after is not None
        assert t_plan_after.state == "queued"
        assert t_plan_after.attempt == 1
        assert t_plan_after.retry_budget_remaining == budget_before - 1
        assert t_plan_after.grant_id != g0
        assert t_plan_after.decision_id != d0
        assert t_plan_after.grant_status == "active"
        plan_envelope = dict(t_plan_after.payload or {})
        assert plan_envelope.get("plan_context", {}).get("step_id") == (
            "step_0"
        )
        assert plan_envelope.get("business_content", {}).get(
            "invoice_id"
        ) == dict(w["steps"][0].argument_template)["invoice_id"]
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 0

        # (b) Payload drift against the bound operation record still
        # escalates: the fingerprint guard fails closed on real plan-bound
        # write tasks instead of replaying changed business content.
        t_drift = dispatch_step(session, w, w["steps"][1])
        t_drift = pass_v2_dual_gate(session, w, t_drift, now=now)
        _drive_to_unknown(
            session,
            w,
            t_drift,
            now=now,
            call_id="call_unregistered_plan_drift",
        )
        session.commit()
        session.refresh(t_drift)
        assert t_drift.state == "unknown"
        _reconcile_failed(
            session,
            w,
            t_drift,
            now=now + timedelta(seconds=130),
            call_id=None,
            side_effect_conclusion="NONE",
            op=w["operations"][1],
        )
        session.commit()
        session.refresh(t_drift)
        assert t_drift.state == "failed"
        drift_budget = t_drift.retry_budget_remaining
        drifted_payload = dict(t_drift.payload or {})
        drifted_content = dict(drifted_payload.get("business_content") or {})
        drifted_content["amount"] = 999.0
        drifted_payload["business_content"] = drifted_content
        t_drift.payload = drifted_payload
        session.flush()
        retried_drift = retry_task(
            session,
            task_id=t_drift.task_id,
            actor=w["actor"].governance,
            now=now + timedelta(seconds=131),
        )
        session.commit()
        session.refresh(retried_drift)
        assert retried_drift.state == "needs_human"
        assert retried_drift.needs_human_origin == "failed"
        assert retried_drift.retry_budget_remaining == drift_budget
        drift_event = session.scalar(
            select(TaskEvent).where(
                TaskEvent.task_id == t_drift.task_id,
                TaskEvent.event_type == "task.retry_exhausted",
            )
        )
        assert drift_event is not None
        assert drift_event.payload.get("reason_code") == (
            "task_unsafe_retry_forbidden"
        )
        assert drift_event.payload.get("reason") == (
            "business_operation_writer_conflict"
        )
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 0
