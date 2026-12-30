"""P4-4 (#204) section 7.1 plan-level regression: retirement & rotation.

Covers section 7.1-7 on plan-bound tasks: retiring (suspending) the
published service stops queued sends immediately, preserves in-flight
evidence and still allows explicit recovery reconciliation, and token
rotation halts queued tasks without letting new credentials take over.

Requires the isolated PostgreSQL test database and is serialised by the
suite-level flock wrapper.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_service import execute_hub_task
from app.dispatch.catalog.lifecycle import suspend_service
from app.dispatch.registry import scoped_connector_registry
from app.governance.models import ExecutionGrant
from app.identity.authorization import Principal
from app.identity.hub_tokens import revoke_token
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.service import (
    acquire_recovery_lease,
    mark_running,
    recheck_execution,
    reconcile_task,
    record_attempt_result,
    start_attempt,
    takeover_task,
)
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_support import (
    build_hub_actor,
    create_hub_world,
    dispatch_step,
    execute_step_via_hub,
    pass_v2_dual_gate,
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


def test_s71_7_retirement_stops_queued_sends_preserves_inflight_and_gates_recovery(
    session: Session,
) -> None:
    w = create_hub_world(session, step_count=3)
    now = w["now"]
    with scoped_connector_registry(w["registry"]):

        # Both tasks pass their gates while the service is still published.
        t1 = dispatch_step(session, w, w["steps"][0])
        t1 = pass_v2_dual_gate(session, w, t1, now=now)
        t2 = dispatch_step(session, w, w["steps"][1])
        t2 = pass_v2_dual_gate(session, w, t2, now=now)

        # t2 sends exactly once (registered call intent + budget row), then the
        # outcome is lost -> unknown before retirement.
        call_id = "call_p44_retire_1"
        claim2 = worker.claim_specific_task(
            session,
            task_id=t2.task_id,
            worker_id="p44-ret-w1",
            lease_seconds=300,
            now=now,
        )
        start_attempt(
            session,
            task_id=t2.task_id,
            actor=w["actor"].governance,
            worker_id=claim2.lease.worker_id,
            fencing_token=claim2.lease.fencing_token,
            execution_ref="exec_retire_1",
            now=now,
        )
        recheck_execution(
            session,
            task_id=t2.task_id,
            actor=w["actor"].governance,
            capability=w["capability_ref"],
            call_id=call_id,
            channel="web",
            worker_id=claim2.lease.worker_id,
            fencing_token=claim2.lease.fencing_token,
            now=now,
        )
        mark_running(
            session,
            task_id=t2.task_id,
            actor=w["actor"].governance,
            worker_id=claim2.lease.worker_id,
            fencing_token=claim2.lease.fencing_token,
            now=now,
        )
        record_attempt_result(
            session,
            task_id=t2.task_id,
            actor=w["actor"].governance,
            outcome="lost",
            worker_id=claim2.lease.worker_id,
            fencing_token=claim2.lease.fencing_token,
            now=now,
        )
        session.commit()
        session.refresh(t2)
        assert t2.state == "unknown"
        assert plan_ledger_count(session, w) == 1

        # Retire the service through the real catalog lifecycle: queued
        # sends must stop immediately.
        suspended_svc = suspend_service(
            session,
            w["service"].id,
            actor_id=w["org"].admin.id,
            reason="manual",
        )
        assert suspended_svc.lifecycle_status == "SUSPENDED"
        session.flush()

        with pytest.raises(ApiError) as suspended_exc:
            execute_step_via_hub(session, w, t1)
        # The runtime capability resolver only sees PUBLISHED rows, so a
        # suspended service is refused before any send with the catalog's
        # fail-closed not_found response.
        assert suspended_exc.value.status_code == 404
        assert suspended_exc.value.code == "not_found"
        assert suspended_exc.value.message == "capability not available"
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 1

        # Recovery reconciliation is NOT gated by the dispatch catalog: the
        # in-flight unknown task can still be explicitly settled as failed/NONE.
        recovery = w["admin"]
        rec = acquire_recovery_lease(
            session,
            task_id=t2.task_id,
            actor=recovery,
            lease_seconds=300,
            now=now + timedelta(seconds=301),
        )
        reconcile_task(
            session,
            task_id=t2.task_id,
            actor=recovery,
            outcome="failed",
            stop_confirmed=True,
            evidence_refs=["evidence:p44d:stopped"],
            side_effect_conclusion="NONE",
            side_effect_evidence_refs=["evidence:p44d:no_side_effects"],
            call_id=call_id,
            attempt_number=1,
            operation_key=w["operations"][1].operation_key,
            operation_fingerprint=w["operations"][1].operation_fingerprint,
            worker_id=rec.worker_id,
            fencing_token=rec.fencing_token,
            now=now + timedelta(seconds=302),
        )
        worker.release_lease(
            session,
            task_id=t2.task_id,
            worker_id=rec.worker_id,
            fencing_token=rec.fencing_token,
            now=now + timedelta(seconds=302),
        )
        session.commit()
        session.refresh(t2)
        assert t2.state == "failed"
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 1

        # Token rotation: the queued task bound to the revoked token is halted,
        # the grant is revoked, and fresh credentials never take over the task.
        second_actor, _second_token_id = build_hub_actor(
            session,
            org=w["org"],
            employee_id=w["org"].employee.id,
            now=now + timedelta(hours=1),
        )
        revoke_token(
            session,
            principal=Principal(
                employee_id=w["org"].admin.id,
                company_id=w["org"].company.id,
            ),
            token_id=w["token_id"],
            reason="rotation_regression",
            now=now + timedelta(seconds=310),
        )
        session.commit()

        claimed = worker.claim_task(
            session,
            worker_id="p44-rot-w",
            actor=w["actor"].governance,
            execution_mode="governed_resource_access",
            lease_seconds=300,
            now=now + timedelta(seconds=311),
        )
        session.commit()
        assert claimed is None
        session.refresh(t1)
        assert t1.state == "needs_human"
        assert t1.result.get("authorization_status") == "awaiting_authorization"
        grant = session.scalar(
            select(ExecutionGrant).where(
                ExecutionGrant.grant_id == t1.grant_id,
            )
        )
        assert grant is not None and grant.status == "revoked"

        with pytest.raises(TaskError) as takeover_exc:
            takeover_task(
                session,
                task_id=t1.task_id,
                actor=second_actor.governance,
                action="redispatch",
                now=now + timedelta(seconds=312),
            )
        assert takeover_exc.value.reason_code == "identity_unverified"
        session.rollback()

        # The revoked credential is refused at live re-verification (fail
        # closed) before any task transition can be attempted.
        with pytest.raises(ApiError) as exec_halt_exc:
            execute_step_via_hub(session, w, t1)
        assert exec_halt_exc.value.status_code == 401
        assert exec_halt_exc.value.code == "unauthorized"
        # Fresh credentials cannot execute the halted task either: the
        # retired service is no longer resolvable from the dispatch catalog.
        with pytest.raises(ApiError) as fresh_exec_exc:
            execute_hub_task(
                session,
                actor=second_actor,
                task_id=t1.task_id,
                registry=w["registry"],
                now=now + timedelta(seconds=312),
            )
        assert fresh_exec_exc.value.status_code == 404
        assert fresh_exec_exc.value.code == "not_found"
        assert fresh_exec_exc.value.message == "capability not available"
        session.refresh(t1)
        assert t1.state == "needs_human"
        assert len(w["calls"]) == 0
        assert plan_ledger_count(session, w) == 1
