"""Lifecycle and 2-connection concurrency tests for Hub auth vs task dispatch (Issue #164)."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.governance.models import ExecutionGrant
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import hash_token, issue_token, revoke_token, rotate_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.auth_source import (
    halt_tasks_for_revoked_token,
    halt_tasks_for_unbound_channel,
    load_task_with_locked_auth_source,
    reauthorize_task_auth_source,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.catalog_helpers import publish_catalog_capability
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy, scope
from app.tests.tasks.helpers import goal

READ_CAP = "expense.read@1.0.0"


def _utcnow() -> datetime:
    return datetime.now(UTC)


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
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


def _setup_world(session: Session):
    org = make_org(session)
    policy = publish_policy(session, org)
    publish_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=READ_CAP,
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    session.commit()
    return org, policy, requester, owner, admin


def _issue(session: Session, org, *, scopes=("hub.read",), ttl=3600):
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=scopes,
        ttl=ttl,
    )
    session.commit()
    return issued


def _token_auth_source(issued) -> dict:
    return {
        "source_kind": "hub_token",
        "company_id": issued.company_id,
        "employee_id": issued.employee_id,
        "token_id": issued.token_id,
        "audience": issued.audience,
        "scopes": list(issued.scopes),
        "expires_at": issued.expires_at,
    }


def _submit_bound(session: Session, org, policy, requester, owner, *, key: str, auth_source: dict, summary: str):
    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key=key,
        goal=goal(summary=summary),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
        auth_source=auth_source,
    )
    session.commit()
    return task


def test_revoked_token_halts_queued_task_and_revokes_grant(session: Session) -> None:
    org, policy, requester, owner, admin = _setup_world(session)
    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_halt_queued_1",
        auth_source=_token_auth_source(issued),
        summary="Queued task bound to hub token",
    )
    assert task.state == "queued"
    assert task.grant_id is not None

    # Active token cannot be halted before revocation or expiry.
    with pytest.raises(TaskError) as still_active:
        halt_tasks_for_revoked_token(
            session, token_id=issued.token_id, actor=admin
        )
    assert still_active.value.reason_code == "task_invalid_transition"

    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=issued.token_id,
        reason="manual_revoke",
    )
    # Unauthorized same-company colleague cannot halt another employee's token tasks.
    with pytest.raises(TaskError) as unauthorized_halt:
        halt_tasks_for_revoked_token(
            session, token_id=issued.token_id, actor=owner
        )
    assert unauthorized_halt.value.reason_code == "task_unauthorized_actor"

    report = halt_tasks_for_revoked_token(
        session, token_id=issued.token_id, actor=admin
    )
    session.commit()

    assert report.halted_task_ids == (task.task_id,)
    assert report.in_flight_task_ids == ()
    session.refresh(task)
    assert task.state == "needs_human"
    assert task.result["authorization_status"] == "awaiting_authorization"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None and grant.status == "revoked"
    assert (
        worker.claim_task(session, worker_id="w-1", actor=requester) is None
    )
    # Plaintext token and hash never appear in task result or audit.
    digest = hash_token(issued.plaintext_token)
    assert issued.plaintext_token not in repr(task.result)
    assert digest not in repr(task.result)
    for event in session.scalars(select(AuditEvent)):
        assert issued.plaintext_token not in repr(event.details)
        assert digest not in repr(event.details)


def test_worker_claim_halts_queued_task_when_token_revoked_without_prior_halt(
    session: Session,
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_worker_halt_1",
        auth_source=_token_auth_source(issued),
        summary="Worker halts revoked token task",
    )
    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=issued.token_id,
        reason="manual_revoke",
    )
    session.commit()

    claimed = worker.claim_task(session, worker_id="w-halt", actor=requester)
    session.commit()
    assert claimed is None
    session.refresh(task)
    assert task.state == "needs_human"
    assert task.result["authorization_status"] == "awaiting_authorization"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None and grant.status == "revoked"


def test_old_task_does_not_inherit_rotated_token_and_allows_explicit_reauthorize(
    session: Session,
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    t1 = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_rotate_1",
        auth_source=_token_auth_source(t1),
        summary="Task bound to token before rotation",
    )
    old_grant_id = task.grant_id
    t2 = rotate_token(
        session,
        presented_token=t1.plaintext_token,
        audience="hub",
    )
    session.commit()

    # T2 is active, yet the old task bound to T1 is halted and never inherits T2.
    claimed = worker.claim_task(session, worker_id="w-rot", actor=requester)
    session.commit()
    assert claimed is None
    session.refresh(task)
    assert task.state == "needs_human"

    # Redispatch before re-authorization is refused while bound to rotated T1.
    with pytest.raises(TaskError) as stale_redispatch:
        task_service.takeover_task(
            session, task_id=task.task_id, actor=owner, action="redispatch"
        )
    assert stale_redispatch.value.reason_code == "identity_unverified"
    session.rollback()

    # Cross-principal re-authorization is refused.
    with pytest.raises(TaskError) as bad_actor:
        reauthorize_task_auth_source(
            session,
            task_id=task.task_id,
            actor=owner,
            new_auth_source=_token_auth_source(t2),
        )
    assert bad_actor.value.reason_code == "task_unauthorized_actor"

    # Re-authorization with revoked T1 is refused.
    with pytest.raises(TaskError) as bad_token:
        reauthorize_task_auth_source(
            session,
            task_id=task.task_id,
            actor=requester,
            new_auth_source=_token_auth_source(t1),
        )
    assert bad_token.value.reason_code == "identity_unverified"

    # Explicit same-company same-principal re-authorization with live T2 succeeds.
    reauthorize_task_auth_source(
        session,
        task_id=task.task_id,
        actor=requester,
        new_auth_source=_token_auth_source(t2),
    )
    session.commit()
    session.refresh(task)
    assert task.result["hub_authorization"]["token_id"] == t2.token_id
    assert task.result["authorization_status"] == "reauthorized"
    assert "authorization_revoked_reason" not in task.result

    # Full recovery loop: redispatch issues a fresh grant, claim and dispatch succeed.
    task_service.takeover_task(
        session, task_id=task.task_id, actor=owner, action="redispatch"
    )
    session.commit()
    session.refresh(task)
    assert task.state == "queued"
    assert task.grant_id is not None and task.grant_id != old_grant_id
    new_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert new_grant is not None and new_grant.status == "active"

    claim = worker.claim_task(session, worker_id="w-rot-ok", actor=requester)
    assert claim is not None and claim.task.task_id == task.task_id
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=requester,
        worker_id="w-rot-ok",
        fencing_token=claim.lease.fencing_token,
        execution_ref="exec_reauth_t2_ok",
    )
    session.commit()
    session.refresh(task)
    assert task.state == "dispatched"
    assert task.attempt == 1


def test_in_flight_task_is_preserved_for_reconciliation_on_revocation(
    session: Session,
) -> None:
    org, policy, requester, owner, admin = _setup_world(session)
    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_inflight_1",
        auth_source=_token_auth_source(issued),
        summary="In-flight task survives revocation",
    )
    claim_res = worker.claim_task(session, worker_id="w-live", actor=requester)
    assert claim_res is not None
    task_service.start_attempt(
        session,
        task_id=task.task_id,
        actor=requester,
        worker_id="w-live",
        fencing_token=claim_res.lease.fencing_token,
        execution_ref="exec_hub_inflight_1",
    )
    task_service.mark_running(
        session,
        task_id=task.task_id,
        actor=requester,
        worker_id="w-live",
        fencing_token=claim_res.lease.fencing_token,
        evidence_ref="evidence:hub_inflight_start",
    )
    session.commit()

    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=issued.token_id,
        reason="manual_revoke",
    )
    report = halt_tasks_for_revoked_token(
        session, token_id=issued.token_id, actor=admin
    )
    session.commit()

    assert report.halted_task_ids == ()
    assert report.in_flight_task_ids == (task.task_id,)
    session.refresh(task)
    assert task.state == "running"
    assert task.attempt == 1
    assert task.result["authorization_status"] == "reconcile_only"

    # Further execution recheck is refused after revocation while task remains running.
    with pytest.raises(TaskError) as recheck_err:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=requester,
            capability=READ_CAP,
            call_id="call_after_revoke_1",
        )
    assert recheck_err.value.reason_code == "identity_unverified"
    assert recheck_err.value.context.get("reason") == "token_revoked"
    session.rollback()
    session.refresh(task)
    assert task.state == "running"
    assert task.attempt == 1


def test_channel_unbind_halts_queued_task_and_revokes_grant(session: Session) -> None:
    org, policy, requester, owner, admin = _setup_world(session)
    binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="wechat",
        external_user_id="wx_task_user_1",
        status="active",
        verified_at=_utcnow(),
    )
    session.add(binding)
    session.commit()

    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_chan_unbind_1",
        auth_source={
            "source_kind": "channel_binding",
            "company_id": org.company.id,
            "employee_id": org.employee.id,
            "channel_type": "wechat",
            "channel_binding_id": binding.id,
            "scopes": ["hub.read"],
        },
        summary="Channel-bound task before unbind",
    )
    # Active channel binding cannot be halted before unbinding.
    with pytest.raises(TaskError) as still_active:
        halt_tasks_for_unbound_channel(
            session, channel_binding_id=binding.id, actor=admin
        )
    assert still_active.value.reason_code == "task_invalid_transition"

    binding.status = "revoked"
    session.commit()

    # Unauthorized same-company colleague cannot halt another employee's channel tasks.
    with pytest.raises(TaskError) as unauthorized_halt:
        halt_tasks_for_unbound_channel(
            session, channel_binding_id=binding.id, actor=owner
        )
    assert unauthorized_halt.value.reason_code == "task_unauthorized_actor"

    report = halt_tasks_for_unbound_channel(
        session, channel_binding_id=binding.id, actor=admin
    )
    session.commit()

    assert report.halted_task_ids == (task.task_id,)
    session.refresh(task)
    assert task.state == "needs_human"
    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None and grant.status == "revoked"


def test_concurrent_revocation_wins_serializes_without_deadlock(
    engine: Engine, session: Session
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_race_revoke_wins",
        auth_source=_token_auth_source(issued),
        summary="Concurrent revoke wins race",
    )
    claim_res = worker.claim_task(session, worker_id="w-race-1", actor=requester)
    assert claim_res is not None
    fencing = claim_res.lease.fencing_token
    session.commit()

    revoke_locked = threading.Event()
    dispatch_result: dict[str, object] = {}

    def _revoke_thread() -> None:
        with Session(engine) as s1:
            revoke_token(
                s1,
                principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
                token_id=issued.token_id,
                reason="manual_revoke",
            )
            revoke_locked.set()
            # Hold HubToken lock briefly while dispatch attempts to lock it first.
            threading.Event().wait(0.25)
            s1.commit()

    def _dispatch_thread() -> None:
        revoke_locked.wait(timeout=5)
        with Session(engine) as s2:
            try:
                actor = resolve_employee_principal(s2, employee_id=org.employee.id)
                task_service.start_attempt(
                    s2,
                    task_id=task.task_id,
                    actor=actor,
                    worker_id="w-race-1",
                    fencing_token=fencing,
                    execution_ref="exec_race_revoke_wins",
                )
                s2.commit()
                dispatch_result["outcome"] = "dispatched"
            except TaskError as exc:
                s2.rollback()
                dispatch_result["outcome"] = "rejected"
                dispatch_result["reason_code"] = exc.reason_code
                dispatch_result["reason"] = exc.context.get("reason")

    t_rev = threading.Thread(target=_revoke_thread)
    t_disp = threading.Thread(target=_dispatch_thread)
    t_rev.start()
    t_disp.start()
    t_rev.join(timeout=10)
    t_disp.join(timeout=10)

    assert dispatch_result == {
        "outcome": "rejected",
        "reason_code": "identity_unverified",
        "reason": "token_revoked",
    }
    with Session(engine) as verify_s:
        fresh_task = verify_s.scalar(
            select(Task).where(Task.task_id == task.task_id)
        )
        assert fresh_task is not None
        assert fresh_task.state == "queued"
        assert fresh_task.attempt == 0


def test_concurrent_dispatch_wins_serializes_without_deadlock(
    engine: Engine, session: Session
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_race_dispatch_wins",
        auth_source=_token_auth_source(issued),
        summary="Concurrent dispatch wins race",
    )
    claim_res = worker.claim_task(session, worker_id="w-race-2", actor=requester)
    assert claim_res is not None
    fencing = claim_res.lease.fencing_token
    session.commit()

    dispatch_locked = threading.Event()
    revoke_result: dict[str, object] = {}

    def _dispatch_thread() -> None:
        with Session(engine) as s1:
            actor = resolve_employee_principal(s1, employee_id=org.employee.id)
            locked_task = load_task_with_locked_auth_source(
                s1, task_id=task.task_id
            )
            assert locked_task.task_id == task.task_id
            dispatch_locked.set()
            threading.Event().wait(0.25)
            task_service.start_attempt(
                s1,
                task_id=task.task_id,
                actor=actor,
                worker_id="w-race-2",
                fencing_token=fencing,
                execution_ref="exec_race_dispatch_wins",
            )
            s1.commit()

    def _revoke_thread() -> None:
        dispatch_locked.wait(timeout=5)
        with Session(engine) as s2:
            revoke_token(
                s2,
                principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
                token_id=issued.token_id,
                reason="manual_revoke",
            )
            s2.commit()
            revoke_result["outcome"] = "revoked"

    t_disp = threading.Thread(target=_dispatch_thread)
    t_rev = threading.Thread(target=_revoke_thread)
    t_disp.start()
    t_rev.start()
    t_disp.join(timeout=10)
    t_rev.join(timeout=10)

    assert revoke_result == {"outcome": "revoked"}
    with Session(engine) as verify_s:
        fresh_task = verify_s.scalar(
            select(Task).where(Task.task_id == task.task_id)
        )
        fresh_token = verify_s.scalar(
            select(HubToken).where(HubToken.token_id == issued.token_id)
        )
        assert fresh_task is not None
        assert fresh_task.state == "dispatched"
        assert fresh_task.attempt == 1
        assert fresh_token is not None
        assert fresh_token.revoked_at is not None
