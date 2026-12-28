"""Phase 3 · P3-1 integration & concurrency tests: policy-driven dual-gate order,
state machine v1.1.0 (T74), and safe confirmation re-sign.

Covers:
1. Policy-version-driven dual-gate order:
   - Legacy v1.x keeps confirm-then-approve;
   - New v2.x enables approve-then-confirm;
   - Coexistence & rollback preserve target policy's dual_gate_order;
   - Missing/retired policy fails closed;
   - Anti-confusion blocks pre-approval confirmation (satisfied_at < decided_at)
     in both PDP and Grant issuance/consumption.
2. Approval revocation blocks both awaiting_confirmation and queued tasks
   (expires open confirmations, revokes Grant, releases leases).
3. Natural confirmation expiration re-sign vs T16 active rejection:
   - v2.x natural expiration keeps awaiting_confirmation (no wrong T16 deny);
   - v1.x natural expiration still denies via T16;
   - Active user rejection (reject_confirmation) takes T16 under v2.x;
   - Re-sign does NOT extend approval TTL, does NOT reset budget/deadline;
   - Concurrent re-sign yields at most 1 active pending confirmation;
   - Old confirmation link/ID rejected; re-sign re-runs PDP for fresh Grant.
4. Queued-state confirmation expiration re-sign (T74) racing with claim:
   - Worker claim skips/rejects expired confirmation;
   - T74 sets task.grant_status='revoked', revokes old Grant, invalidates old
     TaskLease, blocks old worker, mints at most 1 pending confirmation;
   - Committed call intent / dispatched / consumed confirmation refused for
     re-sign (reconcile only).
5. T65 retry-requeued (attempt >= 1) confirmation expiration can safely re-sign
   via T74 and re-enter queued with a fresh PDP decision and Grant.
6. Alembic 0023_p3_1_reconfirm_event upgrade / downgrade / upgrade round-trip,
   CHECK constraint verification, pre-adoption downgrade guard, and DDL vs
   runtime role separation.
"""

from __future__ import annotations

import threading
import uuid
from datetime import timedelta

import pytest
from alembic import command
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError, PolicyError
from app.governance.grants import _consume_grant, issue_grant
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernancePolicyVersion,
)
from app.governance.pdp import EvaluationRequest, decision_document_hash, evaluate
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE,
    create_draft,
    parse_policy_document,
    rollback,
)
from app.governance.tool_contract import resolve_tool_contract
from app.governance.principal import (
    resolve_employee_principal,
    system_recovery_principal,
)
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import ConfirmationError, TaskError
from app.tasks.models import Task, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.side_effects import SIDE_EFFECT_NONE
from app.tests.governance.helpers import (
    PolicyContext,
    admin_principal,
    alembic_config,
    approval_ref,
    confirmation_ref,
    publish_policy,
    scope,
    unique_policy_set,
)
from app.tests.tasks.conftest import TaskWorld, reset_task_state
from app.tests.tasks.helpers import (
    GATED_CAPABILITY,
    READ_CAPABILITY,
    goal,
    pending_confirmation,
    submit_gated,
    submit_read,
    utcnow,
)


def _publish_v2_policy(
    session: Session,
    world: TaskWorld,
    *,
    policy_set_id: str | None = None,
    version: str = "2.0.0",
) -> PolicyContext:
    pol = publish_policy(
        session,
        world.org,
        policy_set_id=policy_set_id or unique_policy_set("polset_p3_1_v2"),
        version=version,
    )
    session.flush()
    return pol


def _expire_lease(session: Session, lease_id: int) -> None:
    lease = session.get(TaskLease, lease_id)
    assert lease is not None
    now = utcnow()
    lease.acquired_at = now - timedelta(hours=2)
    lease.lease_expires_at = now - timedelta(hours=1)
    session.flush()


def _advance_v2_task_to_queued(
    session: Session,
    world: TaskWorld,
    v2_policy: PolicyContext,
    *,
    key: str,
    now=None,
    due_at=None,
    approval_ttl: int = 3600,
    confirmation_ttl: int = 120,
    max_attempts: int = 3,
    retry_budget: int = 2,
    retry_safe: bool = True,
    dispatch_mode: str = "online",
) -> tuple[Task, TaskConfirmation]:
    ts = now or utcnow()
    task = submit_gated(
        session,
        world,
        key=key,
        goal=goal(summary=f"P3-1 gated task {key}"),
        policy_set_id=v2_policy.policy_set_id,
        policy_version=v2_policy.version,
        execution_mode="governed_resource_access",
        dispatch_mode=dispatch_mode,
        due_at=due_at,
        max_attempts=max_attempts,
        retry_budget=retry_budget,
        retry_safe=retry_safe,
        now=ts,
    )
    assert task.state == "awaiting_approval"

    task_service.record_approval(
        session,
        task_id=task.task_id,
        actor=world.actors.approver,
        decision="approve",
        ttl_seconds=approval_ttl,
        now=ts + timedelta(seconds=1),
    )
    assert task.state == "awaiting_confirmation"
    conf = pending_confirmation(session, task)
    conf.expires_at = ts + timedelta(seconds=1 + confirmation_ttl)
    session.flush()

    task_service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=ts + timedelta(seconds=2),
    )
    session.flush()
    assert task.state == "queued"
    return task, conf


# ---------------------------------------------------------------------------
# 1. New/old policy coexistence, rollback, fail-closed & anti-confusion
# ---------------------------------------------------------------------------


def test_policy_v1_and_v2_coexistence_rollback_and_fail_closed(
    session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    # (a) Legacy v1.0.0 keeps confirm-then-approve.
    t_v1 = submit_gated(
        session,
        world,
        key="idem_p3_1_v1_order",
        goal=goal(summary="P3-1 v1 confirm-then-approve task"),
        policy_set_id=world.policy.policy_set_id,
        policy_version=world.policy.version,
        now=ts,
    )
    assert t_v1.state == "awaiting_confirmation"
    conf_v1 = pending_confirmation(session, t_v1)
    task_service.confirm_task(
        session,
        task_id=t_v1.task_id,
        actor=world.actors.requester,
        confirmation_id=conf_v1.confirmation_id,
        channel="web",
        now=ts + timedelta(seconds=1),
    )
    assert t_v1.state == "awaiting_approval"
    task_service.record_approval(
        session,
        task_id=t_v1.task_id,
        actor=world.actors.approver,
        decision="approve",
        now=ts + timedelta(seconds=2),
    )
    assert t_v1.state == "queued"

    # (b) New v2.0.0 on the SAME policy_set_id enables approve-then-confirm.
    v2_pol = _publish_v2_policy(
        session,
        world,
        policy_set_id=world.policy.policy_set_id,
        version="2.0.0",
    )
    t_v2 = submit_gated(
        session,
        world,
        key="idem_p3_1_v2_order",
        goal=goal(summary="P3-1 v2 approve-then-confirm task"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts + timedelta(seconds=3),
    )
    assert t_v2.state == "awaiting_approval"
    task_service.record_approval(
        session,
        task_id=t_v2.task_id,
        actor=world.actors.approver,
        decision="approve",
        now=ts + timedelta(seconds=4),
    )
    assert t_v2.state == "awaiting_confirmation"
    conf_v2 = pending_confirmation(session, t_v2)
    task_service.confirm_task(
        session,
        task_id=t_v2.task_id,
        actor=world.actors.requester,
        confirmation_id=conf_v2.confirmation_id,
        channel="web",
        now=ts + timedelta(seconds=5),
    )
    assert t_v2.state == "queued"

    # (c) Rollback to v1.0.0 restores confirm-then-approve on new tasks;
    #     retired v2.0.0 fails closed for reissue_confirmation.
    admin = admin_principal(session, world.org)
    # Fresh non-rollback draft MUST NOT contradict its semver major (B1).
    bad_draft_doc = dict(v2_pol.row.document)
    bad_draft_doc["version"] = "2.1.0"
    bad_draft_doc["dual_gate_order"] = DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    with pytest.raises(PolicyError) as bad_draft_exc:
        create_draft(session, bad_draft_doc, principal=admin)
    assert bad_draft_exc.value.reason_code == "policy_version_invalid"

    rolled = rollback(
        session,
        policy_set_id=world.policy.policy_set_id,
        target_version="1.0.0",
        principal=admin,
    )
    assert rolled.version == "2.0.1"
    assert (
        parse_policy_document(
            rolled.document, allow_order_override=True
        ).dual_gate_order
        == DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    )
    session.flush()

    t_after_rb = submit_gated(
        session,
        world,
        key="idem_p3_1_after_rollback",
        goal=goal(summary="P3-1 post-rollback v1 task"),
        policy_set_id=world.policy.policy_set_id,
        now=ts + timedelta(seconds=6),
    )
    assert t_after_rb.state == "awaiting_confirmation"

    # Retired v2.0.0 fails closed on reissue_confirmation.
    with pytest.raises(TaskError) as retired_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_v2.task_id,
            actor=world.actors.requester,
            now=ts + timedelta(hours=1),
        )
    assert retired_exc.value.reason_code == "policy_version_invalid"


def test_anti_confusion_rejects_pre_approval_confirmation_in_pdp_and_grants(
    session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    p_hash = "sha256:" + "a" * 64

    # Construct a legacy-style confirmation satisfied BEFORE approval.decided_at.
    old_conf = confirmation_ref(
        principal_id=world.actors.requester.principal_id,
        payload_hash=p_hash,
    )
    old_conf["satisfied_at"] = (ts - timedelta(minutes=5)).isoformat().replace(
        "+00:00", "Z"
    )
    later_appr = approval_ref(
        approver_principal_id=world.actors.approver.principal_id,
        payload_hash=p_hash,
    )
    later_appr["decided_at"] = (ts - timedelta(minutes=1)).isoformat().replace(
        "+00:00", "Z"
    )

    from app.tests.governance.helpers import FakeEvidenceVerifier

    verifier = FakeEvidenceVerifier()
    tc = resolve_tool_contract(
        session,
        company_id=world.org.company.id,
        capability=GATED_CAPABILITY,
    )
    # PDP MUST refuse treating pre-approval confirmation as post-approval final confirmation.
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=world.actors.executor,
            capability=GATED_CAPABILITY,
            task_id="task_p3_1_anti_conf_01",
            task_revision=1,
            task_idempotency_key="idem_p3_1_anti_conf_01",
            resource_scope=scope(),
            priority="normal",
            execution_mode="advisory",
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            confirmation_ref=old_conf,
            approval_ref=later_appr,
            payload_hash=p_hash,
            policy_set_id=v2_pol.policy_set_id,
            policy_version=v2_pol.version,
        ),
        now=ts,
        evidence_verifier=verifier,
    )
    assert decision.decision_type == "deny"
    assert "confirmation_missing" in decision.reason_codes

    # Grant layer defense-in-depth: even if a decision exists, issue_grant MUST
    # reject pre-approval confirmation under approve_then_confirm.
    fresh_conf = dict(old_conf)
    fresh_conf["satisfied_at"] = (ts - timedelta(seconds=10)).isoformat().replace(
        "+00:00", "Z"
    )
    allowed_decision = evaluate(
        session,
        EvaluationRequest(
            principal=world.actors.executor,
            capability=GATED_CAPABILITY,
            task_id="task_p3_1_anti_conf_02",
            task_revision=1,
            task_idempotency_key="idem_p3_1_anti_conf_02",
            resource_scope=scope(),
            priority="normal",
            execution_mode="advisory",
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            confirmation_ref=fresh_conf,
            approval_ref=later_appr,
            payload_hash=p_hash,
            policy_set_id=v2_pol.policy_set_id,
            policy_version=v2_pol.version,
        ),
        now=ts,
        evidence_verifier=verifier,
    )
    assert allowed_decision.decision_type == "allow"

    # Build a hash-consistent persisted decision carrying pre-approval
    # confirmation_ref + later approval_ref to exercise issue_grant's ordering
    # check directly without tripping the override check (L1).
    rec = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == allowed_decision.decision_id
        )
    )
    assert rec is not None
    orig_doc = dict(rec.document)
    orig_constraints = dict(rec.constraints)
    orig_hash = rec.decision_hash
    tampered_constraints = dict(orig_constraints)
    tampered_constraints["confirmation_ref"] = dict(old_conf)
    tampered_constraints["approval_ref"] = dict(later_appr)
    tampered_doc = dict(orig_doc)
    tampered_doc["constraints"] = tampered_constraints
    tampered_hash = decision_document_hash(tampered_doc)
    tampered_doc["decision_hash"] = tampered_hash
    rec.document = tampered_doc
    rec.constraints = tampered_constraints
    rec.decision_hash = tampered_hash
    session.flush()
    with pytest.raises(GovernanceError) as issue_exc:
        issue_grant(
            session,
            decision_id=rec.decision_id,
            principal=world.actors.executor,
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            now=ts,
        )
    assert issue_exc.value.reason_code == "confirmation_missing"
    assert issue_exc.value.context.get("reason") == "confirmation_precedes_approval"

    # Restore the valid decision, issue a valid grant, then tamper its
    # confirmation_ref back to pre-approval timestamp to verify _consume_grant.
    rec.document = orig_doc
    rec.constraints = orig_constraints
    rec.decision_hash = orig_hash
    session.flush()
    grant = issue_grant(
        session,
        decision_id=rec.decision_id,
        principal=world.actors.executor,
        tool_contract_id=tc.tool_contract_id,
        tool_contract_version=tc.tool_contract_version,
        tool_contract_hash=tc.tool_contract_hash,
        now=ts,
    )
    grant.confirmation_ref = dict(old_conf)
    session.flush()
    with pytest.raises(GovernanceError) as consume_exc:
        _consume_grant(
            session,
            grant_id=grant.grant_id,
            principal=world.actors.executor,
            task_id=grant.task_id,
            task_revision=grant.task_revision,
            task_idempotency_key=grant.task_idempotency_key,
            capability=GATED_CAPABILITY,
            call_id="call_p3_1_anti_conf_1",
            resource_scope=scope(),
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            payload_hash=p_hash,
            evidence_verifier=verifier,
            now=ts,
        )
    assert consume_exc.value.reason_code == "confirmation_missing"
    assert consume_exc.value.context.get("reason") == "confirmation_precedes_approval"


# ---------------------------------------------------------------------------
# 2. Approval revocation blocks both awaiting_confirmation and queued
# ---------------------------------------------------------------------------


def test_approval_revocation_blocks_awaiting_confirmation_and_queued(
    session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)

    # Case A: revoke_approval while in awaiting_confirmation (post-approval).
    t_wait = submit_gated(
        session,
        world,
        key="idem_p3_1_revoke_in_wait_conf",
        goal=goal(summary="P3-1 revoke in awaiting_confirmation"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_wait.task_id,
        actor=world.actors.approver,
        decision="approve",
        now=ts + timedelta(seconds=1),
    )
    assert t_wait.state == "awaiting_confirmation"
    conf_wait = pending_confirmation(session, t_wait)

    revoked_wait = task_service.revoke_approval(
        session,
        task_id=t_wait.task_id,
        actor=world.actors.approver,
        reason_code="approval_revoked",
        now=ts + timedelta(seconds=2),
    )
    session.flush()
    session.refresh(conf_wait)
    assert revoked_wait.state == "denied"
    assert conf_wait.status == "expired"
    with pytest.raises(TaskError):
        task_service.confirm_task(
            session,
            task_id=t_wait.task_id,
            actor=world.actors.requester,
            confirmation_id=conf_wait.confirmation_id,
            channel="web",
            now=ts + timedelta(seconds=3),
        )

    # Case B: revoke_approval while in queued (with an active lease).
    t_q, conf_q = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_revoke_in_queued",
        now=ts + timedelta(seconds=10),
    )
    old_grant_id = t_q.grant_id
    lease_res = worker.claim_specific_task(
        session,
        task_id=t_q.task_id,
        worker_id="p3-1-rev-w1",
        now=ts + timedelta(seconds=13),
    )
    session.flush()

    revoked_q = task_service.revoke_approval(
        session,
        task_id=t_q.task_id,
        actor=world.actors.approver,
        reason_code="approval_revoked",
        now=ts + timedelta(seconds=14),
    )
    session.flush()
    session.refresh(conf_q)
    session.refresh(lease_res.lease)
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert revoked_q.state == "denied"
    assert revoked_q.grant_status == "revoked"
    assert old_grant is not None and old_grant.status == "revoked"
    assert conf_q.status == "expired"
    assert lease_res.lease.released_at is not None


# ---------------------------------------------------------------------------
# 3. Natural expiration re-sign vs T16 active rejection + concurrency
# ---------------------------------------------------------------------------


def test_natural_expiration_resign_vs_t16_active_rejection_and_concurrent_resign(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)

    # (a) Legacy v1.0.0 natural expiration still denies via T16.
    t_v1_exp = submit_gated(
        session,
        world,
        key="idem_p3_1_v1_exp_t16",
        goal=goal(summary="P3-1 v1 natural expiration T16"),
        policy_set_id=world.policy.policy_set_id,
        policy_version=world.policy.version,
        now=ts,
    )
    conf_v1_exp = pending_confirmation(session, t_v1_exp)
    with pytest.raises(ConfirmationError) as v1_exp_exc:
        task_service.confirm_task(
            session,
            task_id=t_v1_exp.task_id,
            actor=world.actors.requester,
            confirmation_id=conf_v1_exp.confirmation_id,
            channel="web",
            now=ts + timedelta(hours=1),
        )
    assert v1_exp_exc.value.reason_code == "task_confirmation_expired"
    session.refresh(t_v1_exp)
    assert t_v1_exp.state == "denied"

    # (b) v2.0.0 active rejection takes T16 -> denied.
    t_v2_rej = submit_gated(
        session,
        world,
        key="idem_p3_1_v2_active_reject",
        goal=goal(summary="P3-1 v2 active rejection T16"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_v2_rej.task_id,
        actor=world.actors.approver,
        decision="approve",
        now=ts + timedelta(seconds=1),
    )
    conf_rej = pending_confirmation(session, t_v2_rej)
    denied_task = task_service.reject_confirmation(
        session,
        task_id=t_v2_rej.task_id,
        actor=world.actors.requester,
        confirmation_id=conf_rej.confirmation_id,
        reason="user_declined",
        now=ts + timedelta(seconds=2),
    )
    session.refresh(conf_rej)
    assert denied_task.state == "denied"
    assert denied_task.stop_confirmed is True
    assert conf_rej.status == "rejected"

    # (c) v2.0.0 natural expiration does NOT deny via T16; safe re-sign preserves
    #     approval TTL, budget, and deadline; concurrent re-sign yields <= 1
    #     pending confirmation; old link rejected; confirm re-runs PDP.
    due_at = ts + timedelta(hours=3)
    t_resign = submit_gated(
        session,
        world,
        key="idem_p3_1_v2_natural_exp_resign",
        goal=goal(summary="P3-1 v2 natural expiration safe re-sign"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        due_at=due_at,
        retry_budget=2,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_resign.task_id,
        actor=world.actors.approver,
        decision="approve",
        ttl_seconds=1800,
        now=ts + timedelta(seconds=1),
    )
    assert t_resign.state == "awaiting_confirmation"
    orig_approval_expires = (t_resign.approval_ref or {}).get("expires_at")
    orig_budget = t_resign.retry_budget_remaining
    orig_due = t_resign.due_at
    old_conf = pending_confirmation(session, t_resign)
    old_conf.expires_at = ts + timedelta(seconds=60)
    session.commit()

    # Attempt confirming after natural expiration -> error, but state STAYS awaiting_confirmation.
    after_exp = ts + timedelta(seconds=120)
    with pytest.raises(ConfirmationError) as nat_exp_exc:
        task_service.confirm_task(
            session,
            task_id=t_resign.task_id,
            actor=world.actors.requester,
            confirmation_id=old_conf.confirmation_id,
            channel="web",
            now=after_exp,
        )
    assert nat_exp_exc.value.reason_code == "task_confirmation_expired"
    session.commit()
    session.refresh(t_resign)
    assert t_resign.state == "awaiting_confirmation"

    # 4 concurrent threads race reissue_confirmation -> at most 1 pending confirmation.
    # Capture plain scalars before spawning threads so workers never touch
    # expired ORM instances bound to the main-thread session.
    resign_task_id = t_resign.task_id
    resign_emp_id = world.org.employee.id
    session.rollback()

    n_threads = 4
    barrier = threading.Barrier(n_threads)
    issued_ids: list[str] = []
    lock = threading.Lock()
    errors: list[BaseException] = []

    def _race_reissue() -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                req = resolve_employee_principal(
                    s, employee_id=resign_emp_id
                )
                row = task_service.reissue_confirmation(
                    s,
                    task_id=resign_task_id,
                    actor=req,
                    ttl_seconds=300,
                    now=after_exp + timedelta(seconds=1),
                )
                s.commit()
                with lock:
                    issued_ids.append(row.confirmation_id)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_race_reissue) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert not errors, f"unexpected concurrent reissue errors: {errors!r}"
    assert len(set(issued_ids)) == 1, f"expected single active confirmation, got {issued_ids!r}"
    new_conf_id = issued_ids[0]
    assert new_conf_id != old_conf.confirmation_id

    session.expire_all()
    t_resign = session.scalar(select(Task).where(Task.task_id == t_resign.task_id))
    assert t_resign is not None
    pending_rows = list(
        session.scalars(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == t_resign.task_id,
                TaskConfirmation.status == "pending",
            )
        )
    )
    assert len(pending_rows) == 1
    assert pending_rows[0].confirmation_id == new_conf_id

    # Approval TTL, budget, and deadline MUST NOT be extended or reset.
    assert (t_resign.approval_ref or {}).get("expires_at") == orig_approval_expires
    assert t_resign.retry_budget_remaining == orig_budget
    assert t_resign.due_at == orig_due

    # Old confirmation ID is rejected.
    with pytest.raises(ConfirmationError) as old_link_exc:
        task_service.confirm_task(
            session,
            task_id=t_resign.task_id,
            actor=world.actors.requester,
            confirmation_id=old_conf.confirmation_id,
            channel="web",
            now=after_exp + timedelta(seconds=2),
        )
    assert old_link_exc.value.reason_code == "task_confirmation_expired"

    # Confirming with new_conf_id re-runs PDP and issues a fresh Grant.
    decisions_before = len(
        list(
            session.scalars(
                select(GovernanceDecisionRecord).where(
                    GovernanceDecisionRecord.task_id == t_resign.task_id
                )
            )
        )
    )
    task_service.confirm_task(
        session,
        task_id=t_resign.task_id,
        actor=world.actors.requester,
        confirmation_id=new_conf_id,
        channel="web",
        now=after_exp + timedelta(seconds=3),
    )
    session.commit()
    assert t_resign.state == "queued"
    assert t_resign.grant_id is not None and t_resign.grant_status == "active"
    decisions_after = len(
        list(
            session.scalars(
                select(GovernanceDecisionRecord).where(
                    GovernanceDecisionRecord.task_id == t_resign.task_id
                )
            )
        )
    )
    assert decisions_after == decisions_before + 1

    # (d) Expired approval blocks reissue_confirmation (never extends approval TTL).
    t_appr_exp = submit_gated(
        session,
        world,
        key="idem_p3_1_v2_appr_expired",
        goal=goal(summary="P3-1 v2 expired approval blocks re-sign"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_appr_exp.task_id,
        actor=world.actors.approver,
        decision="approve",
        ttl_seconds=60,
        now=ts + timedelta(seconds=1),
    )
    with pytest.raises(ConfirmationError) as appr_exp_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_appr_exp.task_id,
            actor=world.actors.requester,
            now=ts + timedelta(seconds=120),
        )
    assert appr_exp_exc.value.reason_code == "approval_missing"


# ---------------------------------------------------------------------------
# 4. Queued confirmation expiration re-sign (T74) racing with claim + guards
# ---------------------------------------------------------------------------


def test_queued_confirmation_expiration_t74_race_with_claim_and_committed_intent_block(
    engine: Engine, session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)

    # Case A: worker already claimed lease before confirmation expired; then
    # confirmation expires while still queued -> T74 revokes grant, invalidates
    # lease, blocks old worker, and re-confirm issues brand-new Grant.
    t_q, old_conf = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_queued_t74_lease",
        now=ts,
        confirmation_ttl=60,
    )
    old_grant_id = t_q.grant_id
    old_decision_id = t_q.decision_id
    lease_res = worker.claim_specific_task(
        session,
        task_id=t_q.task_id,
        worker_id="p3-1-old-w1",
        now=ts + timedelta(seconds=10),
    )
    old_token = lease_res.lease.fencing_token
    session.commit()

    after_exp = ts + timedelta(seconds=120)
    # New claim after confirmation expiration MUST fail closed.
    with pytest.raises(TaskError) as claim_exp_exc:
        worker.claim_specific_task(
            session,
            task_id=t_q.task_id,
            worker_id="p3-1-new-w2",
            now=after_exp,
        )
    assert claim_exp_exc.value.reason_code in {
        "task_confirmation_expired",
        "task_lease_active",
    }
    session.rollback()

    # T74 reissue_confirmation revokes old Grant & invalidates old lease atomically.
    new_conf = task_service.reissue_confirmation(
        session,
        task_id=t_q.task_id,
        actor=world.actors.requester,
        ttl_seconds=300,
        now=after_exp,
    )
    session.commit()
    session.refresh(t_q)
    session.refresh(lease_res.lease)
    session.refresh(old_conf)
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert t_q.state == "awaiting_confirmation"
    assert t_q.grant_status == "revoked"
    assert old_grant is not None and old_grant.status == "revoked"
    assert lease_res.lease.released_at is not None
    assert old_conf.status == "expired"
    assert new_conf.status == "pending"

    # Verify T74 event persisted in task_events.
    t74_event = session.scalar(
        select(TaskEvent).where(
            TaskEvent.task_id == t_q.task_id,
            TaskEvent.event_type == "confirmation.reissue_required",
        )
    )
    assert t74_event is not None
    assert t74_event.from_state == "queued"
    assert t74_event.to_state == "awaiting_confirmation"

    # Old worker trying to start_attempt with old token MUST be blocked.
    with pytest.raises(TaskError):
        task_service.start_attempt(
            session,
            task_id=t_q.task_id,
            actor=world.actors.executor,
            worker_id="p3-1-old-w1",
            fencing_token=old_token,
            execution_ref="exec_p3_1_stale_worker",
            now=after_exp + timedelta(seconds=1),
        )
    session.rollback()

    # Re-confirm re-runs PDP and issues a brand-new decision + Grant.
    task_service.confirm_task(
        session,
        task_id=t_q.task_id,
        actor=world.actors.requester,
        confirmation_id=new_conf.confirmation_id,
        channel="web",
        now=after_exp + timedelta(seconds=2),
    )
    session.commit()
    session.refresh(t_q)
    assert t_q.state == "queued"
    assert t_q.decision_id != old_decision_id
    assert t_q.grant_id != old_grant_id
    assert t_q.grant_status == "active"

    # Case B: Concurrent race between reissue_confirmation (2 threads) and
    # claim_specific_task (2 threads) on a queued task with expired confirmation.
    t_race, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_queued_t74_race",
        now=ts,
        confirmation_ttl=60,
    )
    race_old_grant_id = t_race.grant_id
    race_task_id = t_race.task_id
    race_emp_id = world.org.employee.id
    session.commit()
    session.rollback()

    barrier = threading.Barrier(4)
    race_errors: list[BaseException] = []
    claim_results: list[str] = []
    reissue_results: list[str] = []
    rlock = threading.Lock()

    def _race_reissue_worker() -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                req = resolve_employee_principal(
                    s, employee_id=race_emp_id
                )
                try:
                    c = task_service.reissue_confirmation(
                        s,
                        task_id=race_task_id,
                        actor=req,
                        ttl_seconds=300,
                        now=after_exp,
                    )
                    s.commit()
                    with rlock:
                        reissue_results.append(c.confirmation_id)
                except TaskError as exc:
                    s.rollback()
                    with rlock:
                        reissue_results.append(f"err:{exc.reason_code}")
        except BaseException as exc:  # noqa: BLE001
            race_errors.append(exc)

    def _race_claim_worker(idx: int) -> None:
        try:
            barrier.wait(timeout=5)
            with Session(engine) as s:
                try:
                    worker.claim_specific_task(
                        s,
                        task_id=race_task_id,
                        worker_id=f"p3-1-race-claim-{idx}",
                        now=after_exp,
                    )
                    s.commit()
                    with rlock:
                        claim_results.append("claimed")
                except TaskError as exc:
                    s.rollback()
                    with rlock:
                        claim_results.append(f"rejected:{exc.reason_code}")
        except BaseException as exc:  # noqa: BLE001
            race_errors.append(exc)

    threads = [
        threading.Thread(target=_race_reissue_worker),
        threading.Thread(target=_race_reissue_worker),
        threading.Thread(target=_race_claim_worker, args=(1,)),
        threading.Thread(target=_race_claim_worker, args=(2,)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert not race_errors, f"unexpected race errors: {race_errors!r}"
    assert not any(isinstance(e, OperationalError) for e in race_errors)
    assert all(r.startswith("rejected:") for r in claim_results), claim_results

    session.expire_all()
    t_race_after = session.scalar(
        select(Task).where(Task.task_id == t_race.task_id)
    )
    assert t_race_after is not None
    assert t_race_after.state == "awaiting_confirmation"
    assert t_race_after.grant_status == "revoked"
    race_old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == race_old_grant_id)
    )
    assert race_old_grant is not None and race_old_grant.status == "revoked"
    race_pending = list(
        session.scalars(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == t_race.task_id,
                TaskConfirmation.status == "pending",
            )
        )
    )
    assert len(race_pending) == 1
    active_leases = list(
        session.scalars(
            select(TaskLease).where(
                TaskLease.task_id == t_race.task_id,
                TaskLease.released_at.is_(None),
            )
        )
    )
    assert not active_leases

    # Case C: Committed call intent on a queued task MUST block re-sign (reconcile only).
    t_intent, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_committed_intent",
        now=ts,
        confirmation_ttl=60,
    )
    t_intent.result = {
        **dict(t_intent.result or {}),
        "committed_call_id": "call_p3_1_committed_1",
    }
    session.flush()
    with pytest.raises(TaskError) as intent_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_intent.task_id,
            actor=world.actors.requester,
            now=after_exp,
        )
    assert intent_exc.value.reason_code == "task_reconcile_evidence_missing"
    session.rollback()

    # Case D: Dispatched / consumed confirmation MUST block re-sign (reconcile only).
    t_disp, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_dispatched_no_resign",
        now=ts,
        confirmation_ttl=60,
    )
    c_disp = worker.claim_specific_task(
        session,
        task_id=t_disp.task_id,
        worker_id="p3-1-disp-w1",
        now=ts + timedelta(seconds=5),
    )
    task_service.start_attempt(
        session,
        task_id=t_disp.task_id,
        actor=world.actors.executor,
        worker_id="p3-1-disp-w1",
        fencing_token=c_disp.lease.fencing_token,
        execution_ref="exec_p3_1_disp_1",
        now=ts + timedelta(seconds=6),
    )
    session.flush()
    with pytest.raises(TaskError) as disp_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_disp.task_id,
            actor=world.actors.requester,
            now=after_exp,
        )
    assert disp_exc.value.reason_code == "task_active_attempt_unreconciled"


# ---------------------------------------------------------------------------
# 5. T65 retry-requeued (attempt >= 1) confirmation expiration can re-sign
# ---------------------------------------------------------------------------


def test_t65_retry_requeued_attempt_ge_1_confirmation_expiration_resigns_cleanly(
    session: Session, world: TaskWorld
) -> None:
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)

    t_retry, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_t65_resign",
        now=ts,
        approval_ttl=7200,
        confirmation_ttl=600,
        max_attempts=3,
        retry_budget=2,
        retry_safe=True,
    )
    # Claim, start, run (without consuming single-use confirmation), lease expires -> unknown.
    claim1 = worker.claim_specific_task(
        session,
        task_id=t_retry.task_id,
        worker_id="p3-1-t65-w1",
        now=ts + timedelta(seconds=5),
    )
    task_service.start_attempt(
        session,
        task_id=t_retry.task_id,
        actor=world.actors.executor,
        worker_id="p3-1-t65-w1",
        fencing_token=claim1.lease.fencing_token,
        execution_ref="exec_p3_1_t65_1",
        now=ts + timedelta(seconds=6),
    )
    task_service.mark_running(
        session,
        task_id=t_retry.task_id,
        actor=world.actors.executor,
        worker_id="p3-1-t65-w1",
        fencing_token=claim1.lease.fencing_token,
        evidence_ref="evidence:p3_1_t65_start",
        now=ts + timedelta(seconds=7),
    )
    _expire_lease(session, claim1.lease.id)
    session.commit()

    recovery_actor = system_recovery_principal(world.org.company.id)
    worker.recover_expired_leases(
        session, actor=recovery_actor, now=ts + timedelta(seconds=20)
    )
    session.commit()
    session.refresh(t_retry)
    assert t_retry.state == "unknown"
    assert t_retry.attempt == 1

    # T55 NONE -> failed.
    rec_lease = task_service.acquire_recovery_lease(
        session,
        task_id=t_retry.task_id,
        actor=recovery_actor,
        now=ts + timedelta(seconds=21),
    )
    task_service.reconcile_task(
        session,
        task_id=t_retry.task_id,
        actor=recovery_actor,
        outcome="failed",
        evidence_refs=("evidence:p3_1_t65_stop",),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=("evidence:p3_1_t65_none",),
        attempt_number=1,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
        now=ts + timedelta(seconds=22),
    )
    worker.release_lease(
        session,
        task_id=t_retry.task_id,
        worker_id=rec_lease.worker_id,
        fencing_token=rec_lease.fencing_token,
        now=ts + timedelta(seconds=22),
    )
    session.commit()
    session.refresh(t_retry)
    assert t_retry.state == "failed"

    # T65 retry_task -> back to queued with attempt == 1, retry_budget_remaining == 1.
    task_service.retry_task(
        session,
        task_id=t_retry.task_id,
        actor=world.actors.owner,
        now=ts + timedelta(seconds=25),
    )
    session.commit()
    session.refresh(t_retry)
    assert t_retry.state == "queued"
    assert t_retry.attempt == 1
    assert t_retry.retry_budget_remaining == 1
    grant_after_t65 = t_retry.grant_id

    # Now confirmation expires while queued (attempt == 1)!
    after_conf_exp = ts + timedelta(seconds=700)
    new_conf = task_service.reissue_confirmation(
        session,
        task_id=t_retry.task_id,
        actor=world.actors.requester,
        ttl_seconds=300,
        now=after_conf_exp,
    )
    session.commit()
    session.refresh(t_retry)
    assert t_retry.state == "awaiting_confirmation"
    assert t_retry.attempt == 1
    assert t_retry.retry_budget_remaining == 1
    assert t_retry.grant_status == "revoked"
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == grant_after_t65)
    )
    assert old_grant is not None and old_grant.status == "revoked"

    # Re-confirm -> PDP issues fresh decision + fresh Grant -> back to queued.
    task_service.confirm_task(
        session,
        task_id=t_retry.task_id,
        actor=world.actors.requester,
        confirmation_id=new_conf.confirmation_id,
        channel="web",
        now=after_conf_exp + timedelta(seconds=5),
    )
    session.commit()
    session.refresh(t_retry)
    assert t_retry.state == "queued"
    assert t_retry.attempt == 1
    assert t_retry.retry_budget_remaining == 1
    assert t_retry.grant_id != grant_after_t65
    assert t_retry.grant_status == "active"


# ---------------------------------------------------------------------------
# 5b. Hardening regressions (H1-H5, M1-M2, M4)
# ---------------------------------------------------------------------------


def test_subsecond_ordering_enforced_in_pdp_and_grants(
    session: Session, world: TaskWorld
) -> None:
    """H1: Same-second sub-second ordering (100ms < 900ms) is preserved & enforced."""
    from app.tests.governance.helpers import FakeEvidenceVerifier

    base = utcnow().replace(microsecond=0)
    v2_pol = _publish_v2_policy(session, world)
    p_hash = "sha256:" + "b" * 64
    tc = resolve_tool_contract(
        session, company_id=world.org.company.id, capability=GATED_CAPABILITY
    )
    verifier = FakeEvidenceVerifier()

    early_conf = confirmation_ref(
        principal_id=world.actors.requester.principal_id, payload_hash=p_hash
    )
    early_conf["satisfied_at"] = (
        (base - timedelta(seconds=10) + timedelta(milliseconds=100))
        .isoformat()
        .replace("+00:00", "Z")
    )
    late_appr = approval_ref(
        approver_principal_id=world.actors.approver.principal_id, payload_hash=p_hash
    )
    late_appr["decided_at"] = (
        (base - timedelta(seconds=10) + timedelta(milliseconds=900))
        .isoformat()
        .replace("+00:00", "Z")
    )

    denied = evaluate(
        session,
        EvaluationRequest(
            principal=world.actors.executor,
            capability=GATED_CAPABILITY,
            task_id="task_p3_1_subsec_01",
            task_revision=1,
            task_idempotency_key="idem_p3_1_subsec_01",
            resource_scope=scope(),
            priority="normal",
            execution_mode="advisory",
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            confirmation_ref=early_conf,
            approval_ref=late_appr,
            payload_hash=p_hash,
            policy_set_id=v2_pol.policy_set_id,
            policy_version=v2_pol.version,
        ),
        now=base,
        evidence_verifier=verifier,
    )
    assert denied.decision_type == "deny"
    assert "confirmation_missing" in denied.reason_codes

    # Valid sub-second order (950ms > 900ms) succeeds.
    ok_conf = dict(early_conf)
    ok_conf["satisfied_at"] = (
        (base - timedelta(seconds=10) + timedelta(milliseconds=950))
        .isoformat()
        .replace("+00:00", "Z")
    )
    allowed = evaluate(
        session,
        EvaluationRequest(
            principal=world.actors.executor,
            capability=GATED_CAPABILITY,
            task_id="task_p3_1_subsec_02",
            task_revision=1,
            task_idempotency_key="idem_p3_1_subsec_02",
            resource_scope=scope(),
            priority="normal",
            execution_mode="advisory",
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            confirmation_ref=ok_conf,
            approval_ref=late_appr,
            payload_hash=p_hash,
            policy_set_id=v2_pol.policy_set_id,
            policy_version=v2_pol.version,
        ),
        now=base,
        evidence_verifier=verifier,
    )
    assert allowed.decision_type == "allow"

    grant = issue_grant(
        session,
        decision_id=allowed.decision_id,
        principal=world.actors.executor,
        tool_contract_id=tc.tool_contract_id,
        tool_contract_version=tc.tool_contract_version,
        tool_contract_hash=tc.tool_contract_hash,
        now=base,
    )
    # Tamper confirmation_ref back to same-second earlier microsecond -> rejected.
    grant.confirmation_ref = dict(early_conf)
    session.flush()
    with pytest.raises(GovernanceError) as subsec_consume_exc:
        _consume_grant(
            session,
            grant_id=grant.grant_id,
            principal=world.actors.executor,
            task_id=grant.task_id,
            task_revision=grant.task_revision,
            task_idempotency_key=grant.task_idempotency_key,
            capability=GATED_CAPABILITY,
            call_id="call_p3_1_subsec_1",
            resource_scope=scope(),
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            payload_hash=p_hash,
            evidence_verifier=verifier,
            now=base,
        )
    assert subsec_consume_exc.value.reason_code == "confirmation_missing"
    assert (
        subsec_consume_exc.value.context.get("reason")
        == "confirmation_precedes_approval"
    )


def test_evidence_verifier_and_worker_reject_tampered_or_pre_approval_confirmation(
    session: Session, world: TaskWorld
) -> None:
    """H2: Real TaskEvidenceVerifier rejects timestamp tampering; worker/context
    reject pre-approval confirmations under approve_then_confirm."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_q, conf = _advance_v2_task_to_queued(
        session, world, v2_pol, key="idem_p3_1_h2_verifier", now=ts
    )
    verifier = task_service.TaskEvidenceVerifier(session, task_id=t_q.task_id)
    live_conf = dict(t_q.confirmation_ref or {})
    live_appr = dict(t_q.approval_ref or {})

    assert verifier.verify_confirmation(
        live_conf,
        principal_id=world.actors.executor.principal_id,
        payload_hash=t_q.payload_hash,
        now=ts + timedelta(seconds=5),
    )
    tampered_conf = dict(live_conf)
    tampered_conf["satisfied_at"] = (
        (ts + timedelta(seconds=4)).isoformat().replace("+00:00", "Z")
    )
    assert not verifier.verify_confirmation(
        tampered_conf,
        principal_id=world.actors.executor.principal_id,
        payload_hash=t_q.payload_hash,
        now=ts + timedelta(seconds=5),
    )

    tampered_appr = dict(live_appr)
    tampered_appr["decided_at"] = (
        (ts - timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    )
    assert (
        verifier.verify_approval(
            tampered_appr,
            requester_principal_id=t_q.requester_principal_id,
            owner_principal_ids=frozenset({t_q.owner_principal_id}),
            payload_hash=t_q.payload_hash,
            now=ts + timedelta(seconds=5),
        )
        is None
    )

    # Move persisted confirmation.satisfied_at earlier than approval.decided_at ->
    # _base_context.confirmation_valid becomes False and claim_specific_task fails closed.
    conf.satisfied_at = ts - timedelta(seconds=30)
    session.flush()
    ctx = task_service._base_context(
        session, t_q, world.actors.executor, now=ts + timedelta(seconds=5)
    )
    assert ctx.confirmation_valid is False
    with pytest.raises(TaskError) as claim_exc:
        worker.claim_specific_task(
            session,
            task_id=t_q.task_id,
            worker_id="p3-1-h2-w1",
            now=ts + timedelta(seconds=5),
        )
    assert claim_exc.value.reason_code == "confirmation_missing"


def test_consume_grant_fails_closed_when_policy_retired(
    session: Session, world: TaskWorld
) -> None:
    """H3: _consume_grant must fail closed when the grant's policy version is retired."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_q, _ = _advance_v2_task_to_queued(
        session, world, v2_pol, key="idem_p3_1_h3_retired_consume", now=ts
    )
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == t_q.grant_id)
    )
    assert grant is not None
    tc = resolve_tool_contract(
        session, company_id=world.org.company.id, capability=GATED_CAPABILITY
    )
    # Publish a newer version on the same policy_set_id -> retires v2.0.0.
    _publish_v2_policy(
        session,
        world,
        policy_set_id=v2_pol.policy_set_id,
        version="2.1.0",
    )
    verifier = task_service.TaskEvidenceVerifier(session, task_id=t_q.task_id)
    with pytest.raises(GovernanceError) as exc:
        _consume_grant(
            session,
            grant_id=grant.grant_id,
            principal=world.actors.executor,
            task_id=grant.task_id,
            task_revision=grant.task_revision,
            task_idempotency_key=grant.task_idempotency_key,
            capability=GATED_CAPABILITY,
            call_id="call_p3_1_h3_retired",
            resource_scope=scope(),
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            payload_hash=t_q.payload_hash,
            evidence_verifier=verifier,
            now=ts + timedelta(seconds=5),
        )
    assert exc.value.reason_code == "policy_version_invalid"


def test_expired_reject_does_not_deny_and_gate_ops_fail_closed_on_retired_policy(
    session: Session, world: TaskWorld
) -> None:
    """H4, H5, M1, M4 regressions in gate operations."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)

    # H5: reject_confirmation with an expired/superseded confirmation_id fails
    # closed without denying a task that already has a fresh pending confirmation.
    t_h5 = submit_gated(
        session,
        world,
        key="idem_p3_1_h5_stale_reject",
        goal=goal(summary="P3-1 H5 stale reject"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_h5.task_id,
        actor=world.actors.approver,
        decision="approve",
        ttl_seconds=3600,
        now=ts + timedelta(seconds=1),
    )
    old_c = pending_confirmation(session, t_h5)
    old_c.expires_at = ts + timedelta(seconds=30)
    session.flush()
    fresh_c = task_service.reissue_confirmation(
        session,
        task_id=t_h5.task_id,
        actor=world.actors.requester,
        ttl_seconds=300,
        now=ts + timedelta(seconds=60),
    )
    session.flush()
    with pytest.raises(ConfirmationError) as stale_rej_exc:
        task_service.reject_confirmation(
            session,
            task_id=t_h5.task_id,
            actor=world.actors.requester,
            confirmation_id=old_c.confirmation_id,
            now=ts + timedelta(seconds=65),
        )
    assert stale_rej_exc.value.reason_code == "task_confirmation_expired"
    session.refresh(t_h5)
    session.refresh(fresh_c)
    assert t_h5.state == "awaiting_confirmation"
    assert fresh_c.status == "pending"

    # H4: queued task with missing/non-expired confirmation refuses reissue.
    t_h4, _ = _advance_v2_task_to_queued(
        session, world, v2_pol, key="idem_p3_1_h4_guard", now=ts
    )
    t_h4.confirmation_ref = None
    session.flush()
    with pytest.raises(ConfirmationError) as h4_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_h4.task_id,
            actor=world.actors.requester,
            now=ts + timedelta(hours=1),
        )
    assert h4_exc.value.reason_code == "confirmation_missing"

    # M4: reissue_confirmation rejects task missing workflow_instance_id.
    t_m4, _ = _advance_v2_task_to_queued(
        session, world, v2_pol, key="idem_p3_1_m4_appr", now=ts, confirmation_ttl=30
    )
    t_m4.workflow_instance_id = None
    session.flush()
    with pytest.raises(ConfirmationError) as m4_exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_m4.task_id,
            actor=world.actors.requester,
            now=ts + timedelta(seconds=60),
        )
    assert m4_exc.value.reason_code == "approval_missing"

    # M1: confirm_task and record_approval fail closed when policy is retired.
    t_m1_c = submit_gated(
        session,
        world,
        key="idem_p3_1_m1_confirm_retired",
        goal=goal(summary="P3-1 M1 confirm retired policy"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    task_service.record_approval(
        session,
        task_id=t_m1_c.task_id,
        actor=world.actors.approver,
        decision="approve",
        now=ts + timedelta(seconds=1),
    )
    m1_conf = pending_confirmation(session, t_m1_c)
    t_m1_a = submit_gated(
        session,
        world,
        key="idem_p3_1_m1_approve_retired",
        goal=goal(summary="P3-1 M1 approve retired policy"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    _publish_v2_policy(
        session, world, policy_set_id=v2_pol.policy_set_id, version="2.2.0"
    )
    with pytest.raises(TaskError) as m1_c_exc:
        task_service.confirm_task(
            session,
            task_id=t_m1_c.task_id,
            actor=world.actors.requester,
            confirmation_id=m1_conf.confirmation_id,
            channel="web",
            now=ts + timedelta(seconds=2),
        )
    assert m1_c_exc.value.reason_code == "policy_version_invalid"
    with pytest.raises(TaskError) as m1_a_exc:
        task_service.record_approval(
            session,
            task_id=t_m1_a.task_id,
            actor=world.actors.approver,
            decision="approve",
            now=ts + timedelta(seconds=2),
        )
    assert m1_a_exc.value.reason_code == "policy_version_invalid"


def test_claim_task_skips_expired_confirmation_without_starvation(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M2: Expired-confirmation queued tasks are filtered before CLAIM_SCAN_LIMIT."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_expired, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_m2_expired_head",
        now=ts,
        confirmation_ttl=30,
        dispatch_mode="background",
    )
    t_fresh, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_m2_fresh_tail",
        now=ts + timedelta(seconds=5),
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)
    claimed = worker.claim_task(
        session,
        worker_id="p3-1-m2-w1",
        now=ts + timedelta(seconds=60),
    )
    assert claimed is not None
    assert claimed.task.task_id == t_fresh.task_id
    assert claimed.task.task_id != t_expired.task_id


def test_b1_forged_supersedes_override_rejected_by_parse_policy_row_and_publish(
    session: Session, world: TaskWorld
) -> None:
    """B1: Superseding a policy must not allow forged dual_gate_order overrides."""
    from app.governance.models import GovernancePolicyVersion
    from app.governance.policies import (
        content_hash,
        parse_policy_row,
        publish,
    )

    admin = admin_principal(session, world.org)
    v2_pol = _publish_v2_policy(
        session,
        world,
        policy_set_id=world.policy.policy_set_id,
        version="2.0.0",
    )
    # Tamper a persisted draft that supersedes v2.0.0 with a modified rule and
    # forged dual_gate_order=confirm_then_approve -> publish() & parse_policy_row()
    # MUST both fail closed because no historical confirm_then_approve row matches.
    forged_doc = dict(v2_pol.row.document)
    forged_doc["version"] = "2.1.0"
    forged_doc["dual_gate_order"] = DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    forged_rules = list(forged_doc.get("rules") or [])
    forged_rules.append(
        {
            "rule_id": "forged_rule_b1",
            "capability": "nextcloud.file.read",
            "effect": "allow",
            "allowed_scope_types": ["workspace"],
            "execution_mode": "governed_resource_access",
            "ttl_seconds": 300,
            "max_calls": 1,
        }
    )
    forged_doc["rules"] = forged_rules
    forged_row = GovernancePolicyVersion(
        company_id=world.org.company.id,
        policy_set_id=world.policy.policy_set_id,
        version="2.1.0",
        status="draft",
        document=forged_doc,
        content_hash=content_hash(forged_doc),
        supersedes_id=v2_pol.row.id,
        created_by_employee_id=world.org.admin.id,
    )
    session.add(forged_row)
    session.flush()

    with pytest.raises(PolicyError) as parse_exc:
        parse_policy_row(session, forged_row)
    assert parse_exc.value.reason_code == "policy_version_invalid"

    with pytest.raises(PolicyError) as pub_exc:
        publish(session, forged_row.id, principal=admin)
    assert pub_exc.value.reason_code == "policy_version_invalid"

    # Exact-body forged superseding draft copying v1.0.0 verbatim with v2.2.0
    # and dual_gate_order=confirm_then_approve MUST ALSO fail closed without an
    # authorized rollback audit record.
    exact_forged_doc = dict(world.policy.row.document)
    exact_forged_doc["version"] = "2.2.0"
    exact_forged_doc["dual_gate_order"] = DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    exact_forged_row = GovernancePolicyVersion(
        company_id=world.org.company.id,
        policy_set_id=world.policy.policy_set_id,
        version="2.2.0",
        status="draft",
        document=exact_forged_doc,
        content_hash=content_hash(exact_forged_doc),
        supersedes_id=v2_pol.row.id,
        created_by_employee_id=world.org.admin.id,
    )
    session.add(exact_forged_row)
    session.flush()

    with pytest.raises(PolicyError) as exact_parse_exc:
        parse_policy_row(session, exact_forged_row)
    assert exact_parse_exc.value.reason_code == "policy_version_invalid"

    with pytest.raises(PolicyError) as exact_pub_exc:
        publish(session, exact_forged_row.id, principal=admin)
    assert exact_pub_exc.value.reason_code == "policy_version_invalid"

    # Incomplete rollback audit metadata (missing policy_version_id,
    # target_policy_version_id, or target_content_hash) MUST fail closed even
    # for a published exact-body copy.
    from app.audit.service import record_event

    incomplete_doc = dict(world.policy.row.document)
    incomplete_doc["version"] = "2.3.0"
    incomplete_doc["dual_gate_order"] = DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    incomplete_row = GovernancePolicyVersion(
        company_id=world.org.company.id,
        policy_set_id=world.policy.policy_set_id,
        version="2.3.0",
        status="retired",
        document=incomplete_doc,
        content_hash=content_hash(incomplete_doc),
        supersedes_id=v2_pol.row.id,
        created_by_employee_id=world.org.admin.id,
    )
    session.add(incomplete_row)
    session.flush()
    for omitted_key in (
        "policy_version_id",
        "target_policy_version_id",
        "target_content_hash",
    ):
        incomplete_details = {
            "company_id": world.org.company.id,
            "policy_set_id": world.policy.policy_set_id,
            "version": incomplete_row.version,
            "content_hash": incomplete_row.content_hash,
            "policy_version_id": incomplete_row.id,
            "target_version": world.policy.row.version,
            "target_policy_version_id": world.policy.row.id,
            "target_content_hash": world.policy.row.content_hash,
        }
        incomplete_details.pop(omitted_key)
        record_event(
            session,
            actor_id=world.org.admin.id,
            action="governance.policy.rolled_back",
            resource_type="governance_policy_version",
            resource_id=f"{incomplete_row.policy_set_id}@{incomplete_row.version}",
            details=incomplete_details,
        )
        with pytest.raises(PolicyError) as inc_exc:
            parse_policy_row(session, incomplete_row)
        assert inc_exc.value.reason_code == "policy_version_invalid"

    # Genuine rollback to v1.0.0 still passes parse_policy_row().
    rolled = rollback(
        session,
        policy_set_id=world.policy.policy_set_id,
        target_version="1.0.0",
        principal=admin,
    )
    assert (
        parse_policy_row(session, rolled).dual_gate_order
        == DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    )


def test_h3_consume_grant_fails_closed_on_retired_policy_for_ungated_grant(
    session: Session, world: TaskWorld
) -> None:
    """H3: _consume_grant unconditionally validates active policy even without gates."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_ungated = submit_read(
        session,
        world,
        key="idem_p3_1_h3_ungated_consume",
        goal=goal(summary="P3-1 H3 ungated grant"),
        policy_set_id=v2_pol.policy_set_id,
        policy_version=v2_pol.version,
        now=ts,
    )
    assert t_ungated.state == "queued"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == t_ungated.grant_id)
    )
    assert grant is not None
    assert grant.confirmation_ref is None
    assert grant.approval_ref is None
    tc = resolve_tool_contract(
        session, company_id=world.org.company.id, capability=READ_CAPABILITY
    )
    # Retire v2.0.0 by publishing v2.1.0 on the same policy_set_id.
    _publish_v2_policy(
        session,
        world,
        policy_set_id=v2_pol.policy_set_id,
        version="2.1.0",
    )
    with pytest.raises(GovernanceError) as exc:
        _consume_grant(
            session,
            grant_id=grant.grant_id,
            principal=world.actors.executor,
            task_id=grant.task_id,
            task_revision=grant.task_revision,
            task_idempotency_key=grant.task_idempotency_key,
            capability=READ_CAPABILITY,
            call_id="call_p3_1_h3_ungated",
            resource_scope=scope(),
            tool_contract_id=tc.tool_contract_id,
            tool_contract_version=tc.tool_contract_version,
            tool_contract_hash=tc.tool_contract_hash,
            now=ts + timedelta(seconds=5),
        )
    assert exc.value.reason_code == "policy_version_invalid"


def test_h4_reissue_confirmation_rejects_expired_status_with_future_expires_at(
    session: Session, world: TaskWorld
) -> None:
    """H4: T74 refuses reissue when status='expired' but expires_at is still in the future."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_q, conf = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_h4_premature_expired_status",
        now=ts,
        confirmation_ttl=600,
    )
    conf.status = "expired"
    session.flush()
    with pytest.raises(TaskError) as exc:
        task_service.reissue_confirmation(
            session,
            task_id=t_q.task_id,
            actor=world.actors.requester,
            now=ts + timedelta(seconds=10),
        )
    assert exc.value.reason_code == "task_invalid_transition"


def test_n1_n2_worker_fail_closed_on_retired_policy_and_skips_misordered_without_starvation(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N1 & N2: Retired policy fails closed in worker & _base_context; misordered task does not starve claim_task."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_misordered, conf_m = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_n2_misordered_head",
        now=ts,
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    # Force satisfied_at < approval_ref.decided_at on the older task.
    conf_m.satisfied_at = ts - timedelta(seconds=60)
    session.flush()

    t_valid, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_n2_valid_tail",
        now=ts + timedelta(seconds=5),
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)
    claimed = worker.claim_task(
        session,
        worker_id="p3-1-n2-w1",
        now=ts + timedelta(seconds=10),
    )
    assert claimed is not None
    assert claimed.task.task_id == t_valid.task_id
    assert claimed.task.task_id != t_misordered.task_id

    # N1: Create a queued governed task on v2.0.0, then retire v2.0.0.
    t_retired, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_n1_retired_policy",
        now=ts + timedelta(seconds=15),
        confirmation_ttl=600,
        dispatch_mode="online",
    )
    _publish_v2_policy(
        session,
        world,
        policy_set_id=v2_pol.policy_set_id,
        version="2.1.0",
    )
    ctx = task_service._base_context(  # noqa: SLF001
        session, t_retired, world.actors.requester, now=ts + timedelta(seconds=20)
    )
    assert ctx.confirmation_valid is False

    with pytest.raises(TaskError) as spec_exc:
        worker.claim_specific_task(
            session,
            task_id=t_retired.task_id,
            worker_id="p3-1-n1-spec-w1",
            execution_mode=t_retired.execution_mode,
            now=ts + timedelta(seconds=20),
        )
    assert spec_exc.value.reason_code == "policy_version_invalid"


def test_claim_task_skips_malformed_approval_decided_at_without_error_or_starvation(
    session: Session, world: TaskWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Malformed approval decided_at text must not abort worker scan or starve valid tasks."""
    ts = utcnow()
    v2_pol = _publish_v2_policy(session, world)
    t_bad_syntax, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_bad_ts_syntax",
        now=ts,
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    t_bad_syntax.approval_ref = {
        **dict(t_bad_syntax.approval_ref or {}),
        "decided_at": "not-a-timestamp",
    }
    t_bad_cal, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_bad_ts_calendar",
        now=ts + timedelta(seconds=2),
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    t_bad_cal.approval_ref = {
        **dict(t_bad_cal.approval_ref or {}),
        "decided_at": "2026-02-30T12:00:00Z",
    }
    t_valid, _ = _advance_v2_task_to_queued(
        session,
        world,
        v2_pol,
        key="idem_p3_1_good_ts_tail",
        now=ts + timedelta(seconds=5),
        confirmation_ttl=600,
        dispatch_mode="background",
    )
    session.flush()
    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)
    claimed = worker.claim_task(
        session,
        worker_id="p3-1-bad-ts-w1",
        now=ts + timedelta(seconds=10),
    )
    assert claimed is not None
    assert claimed.task.task_id == t_valid.task_id
    assert claimed.task.task_id not in {t_bad_syntax.task_id, t_bad_cal.task_id}


# ---------------------------------------------------------------------------
# 6. Alembic 0023 upgrade / downgrade / upgrade & DDL vs runtime role separation
# ---------------------------------------------------------------------------


def test_0023_upgrade_downgrade_upgrade_round_trip_and_role_separation(
    engine: Engine,
) -> None:
    config = alembic_config()
    runtime_role = f"p3_1_rt_{uuid.uuid4().hex[:12]}"
    role_created = False
    try:
        reset_task_state(engine)

        command.upgrade(config, "head")
        command.check(config)

        # Clean downgrade to 0022 removes confirmation.reissue_required from CHECK.
        command.downgrade(config, "0022_attempt_side_effect_ev")
        with engine.begin() as conn:
            def_before = conn.execute(
                text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conname = 'ck_task_events_event_type_allowed'"
                )
            ).scalar_one()
            assert "confirmation.reissue_required" not in def_before

        # Re-upgrade to head restores confirmation.reissue_required in CHECK.
        command.upgrade(config, "head")
        command.check(config)
        with engine.begin() as conn:
            def_after = conn.execute(
                text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conname = 'ck_task_events_event_type_allowed'"
                )
            ).scalar_one()
            assert "confirmation.reissue_required" in def_after

        # Seed a real task and verify:
        # 1) DDL vs runtime role separation: runtime role can SELECT/INSERT
        #    confirmation.reissue_required into task_events, but CANNOT ALTER TABLE.
        # 2) Invalid event_type is rejected by CHECK constraint.
        # 3) Pre-adoption downgrade guard blocks downgrade once a
        #    confirmation.reissue_required row exists.
        with Session(engine) as s:
            from app.identity.seed import seed_permission_catalog
            from app.tests.catalog_helpers import publish_catalog_capabilities
            from app.tests.governance.helpers import make_org, publish_policy

            seed_permission_catalog(s)
            org = make_org(s)
            pol = publish_policy(s, org, version="2.0.0")
            publish_catalog_capabilities(
                s,
                company_id=org.company.id,
                approver_employee_id=org.admin.id,
                capabilities=(GATED_CAPABILITY,),
            )
            req = resolve_employee_principal(s, employee_id=org.employee.id)
            own = resolve_employee_principal(s, employee_id=org.manager.id)
            appr = resolve_employee_principal(s, employee_id=org.finance.id)
            task = task_service.submit_task(
                s,
                requester=req,
                idempotency_key="idem_p3_1_mig_0023",
                goal=goal(summary="Migration 0023 CHECK & role test"),
                owner=own,
                executor=req,
                approver=appr,
                execution_mode="advisory",
                resource_scope=scope(),
                requested_capabilities=(GATED_CAPABILITY,),
                policy_set_id=pol.policy_set_id,
                policy_version=pol.version,
            )
            s.commit()

            seeded_task_id = task.task_id
            seeded_actor_id = req.principal_id

            # Reject unknown event_type via CHECK constraint.
            with pytest.raises(IntegrityError):
                s.add(
                    TaskEvent(
                        event_id="evt_p3_1_invalid_01",
                        task_id=seeded_task_id,
                        sequence=999,
                        event_type="confirmation.unknown_bogus",
                        from_state="queued",
                        to_state="awaiting_confirmation",
                        actor_principal_id=seeded_actor_id,
                        payload={},
                    )
                )
                s.flush()
            s.rollback()

        # Verify DDL vs runtime role separation (non-owner runtime role can
        # INSERT confirmation.reissue_required but cannot ALTER task_events).
        with engine.begin() as conn:
            conn.execute(text(f"CREATE ROLE {runtime_role} NOLOGIN"))
            role_created = True
            conn.execute(
                text(
                    f"GRANT USAGE ON SCHEMA public TO {runtime_role}; "
                    f"GRANT SELECT, INSERT ON public.task_events TO {runtime_role}; "
                    f"GRANT SELECT ON public.tasks TO {runtime_role}; "
                    f"GRANT USAGE, SELECT ON SEQUENCE public.task_events_id_seq TO {runtime_role};"
                )
            )

        with engine.begin() as conn:
            conn.execute(text(f"SET LOCAL ROLE {runtime_role}"))
            # Runtime role CANNOT run DDL on task_events.
            with pytest.raises(ProgrammingError):
                conn.execute(text("SAVEPOINT sp_ddl"))
                try:
                    conn.execute(
                        text(
                            "ALTER TABLE public.task_events "
                            "DROP CONSTRAINT ck_task_events_event_type_allowed"
                        )
                    )
                except ProgrammingError:
                    conn.execute(text("ROLLBACK TO SAVEPOINT sp_ddl"))
                    raise
            # Runtime role CAN insert a valid confirmation.reissue_required row.
            conn.execute(
                text(
                    "INSERT INTO public.task_events "
                    "(event_id, task_id, sequence, event_type, from_state, to_state, "
                    "actor_principal_id, payload, created_at) "
                    "VALUES (:eid, :tid, 998, 'confirmation.reissue_required', "
                    "'queued', 'awaiting_confirmation', :actor, '{}'::jsonb, NOW())"
                ),
                {
                    "eid": "evt_p3_1_reissue_role_ok",
                    "tid": seeded_task_id,
                    "actor": seeded_actor_id,
                },
            )

        # Pre-adoption downgrade guard MUST refuse downgrade once a
        # confirmation.reissue_required row exists.
        with pytest.raises(
            RuntimeError, match="cannot downgrade 0023_p3_1_reconfirm_event"
        ):
            command.downgrade(config, "0022_attempt_side_effect_ev")
    finally:
        reset_task_state(engine)
        command.upgrade(config, "head")
        if role_created:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        f"DO $$ BEGIN "
                        f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{runtime_role}') THEN "
                        f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {runtime_role}; "
                        f"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {runtime_role}; "
                        f"REVOKE USAGE ON SCHEMA public FROM {runtime_role}; "
                        f"DROP ROLE {runtime_role}; "
                        f"END IF; END $$;"
                    )
                )
