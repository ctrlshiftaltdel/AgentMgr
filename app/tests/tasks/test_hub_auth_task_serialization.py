"""Lifecycle and 2-connection concurrency tests for Hub auth vs task dispatch (Issue #164)."""

from __future__ import annotations

import copy
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.models import ExecutionGrant
from app.governance.principal import (
    resolve_employee_principal,
    resolve_service_principal,
)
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
from app.tasks.execution import DispatcherConfig, RuntimeDispatcher
from app.tasks.models import Task
from app.tests.catalog_helpers import publish_catalog_capability
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import (
    DEFAULT_RULES,
    make_org,
    make_service_identity,
    publish_policy,
    scope,
)
from app.tests.tasks.fake_runtime import FakeRuntimeAdapter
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


def _publish_custom_catalog_capability(
    session: Session,
    *,
    company_id: int,
    approver_employee_id: int,
    capability: str,
    declaration_overrides: dict[str, object],
) -> None:
    tool_contract_id, tool_contract_version = capability.rsplit("@", 1)
    resolver = FakeResolver()
    service = register_service(
        session,
        service_declaration(service_key=f"hub_custom_{uuid.uuid4().hex[:10]}"),
        actor_id=approver_employee_id,
    )
    service = verify_service(
        session, service.id, actor_id=approver_employee_id, resolver=resolver
    )
    service = publish_service(
        session,
        service.id,
        approver_employee_id=approver_employee_id,
        company_ids=[company_id],
        expected_contract_hash=service.contract_hash,
    )
    cap_row = register_capability(
        session,
        service_id=service.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=capability_declaration(**declaration_overrides),
        actor_id=approver_employee_id,
    )
    cap_row = verify_capability(
        session, cap_row.id, actor_id=approver_employee_id, resolver=resolver
    )
    publish_capability(
        session,
        cap_row.id,
        approver_employee_id=approver_employee_id,
        company_ids=[company_id],
        expected_contract_hash=cap_row.tool_contract_hash,
    )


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


def test_write_task_rejects_readonly_reauthorize_and_narrows_read_scope_ceiling(
    session: Session,
) -> None:
    write_cap = "expense.write@1.0.0"
    org = make_org(session)
    rules = copy.deepcopy(DEFAULT_RULES)
    rules.append(
        {
            "rule_id": "write_no_gate",
            "capability": write_cap,
            "required_permissions": [],
            "allowed_scope_types": ["self"],
            "ttl_seconds": 900,
            "max_calls": 1,
            "max_runtime_seconds": 300,
        }
    )
    policy = publish_policy(session, org, rules=rules)
    publish_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=READ_CAP,
    )
    _publish_custom_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=write_cap,
        declaration_overrides={
            "request_template": {
                "method": "POST",
                "path": "/expenses/{claim_id}",
                "headers": {"Accept": "application/json"},
            },
            "risk": {"level": "medium", "side_effects": ["write"]},
        },
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    session.commit()

    rw_token = _issue(session, org, scopes=("hub.read", "hub.write"))
    ro_token = _issue(session, org, scopes=("hub.read",))

    # Write task cannot even be submitted with a read-only token.
    with pytest.raises(TaskError) as submit_denied:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_hub_write_ro_submit",
            goal=goal(summary="Write rejected with read-only token"),
            resource_scope=scope(),
            requested_capabilities=[write_cap],
            policy_set_id=policy.policy_set_id,
            execution_mode="advisory",
            auth_source=_token_auth_source(ro_token),
        )
    assert submit_denied.value.reason_code == "identity_unverified"
    assert submit_denied.value.context.get("reason") == "scope_denied"
    session.rollback()

    # Valid write task submitted with rw_token persists required_scopes=["hub.write"].
    write_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_hub_write_rw_1",
        goal=goal(summary="Write task bound to rw token"),
        resource_scope=scope(),
        requested_capabilities=[write_cap],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
        auth_source=_token_auth_source(rw_token),
    )
    session.commit()
    assert write_task.result["hub_authorization"]["required_scopes"] == ["hub.write"]

    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=rw_token.token_id,
        reason="manual_revoke",
    )
    halt_tasks_for_revoked_token(
        session, token_id=rw_token.token_id, actor=admin
    )
    session.commit()

    # Re-authorizing a write task with a read-only token is refused.
    with pytest.raises(TaskError) as reauth_denied:
        reauthorize_task_auth_source(
            session,
            task_id=write_task.task_id,
            actor=requester,
            new_auth_source=_token_auth_source(ro_token),
        )
    assert reauth_denied.value.reason_code == "identity_unverified"
    assert reauth_denied.value.context.get("reason") == "scope_denied"
    session.rollback()

    # Even if the stored binding is tampered to swap in ro_token, redispatch fails.
    tampered = dict(write_task.result or {})
    tampered["hub_authorization"] = {
        **dict(tampered["hub_authorization"]),
        "token_id": ro_token.token_id,
        "scopes": ["hub.read"],
    }
    write_task.result = tampered
    session.commit()
    with pytest.raises(TaskError) as redispatch_denied:
        task_service.takeover_task(
            session, task_id=write_task.task_id, actor=owner, action="redispatch"
        )
    assert redispatch_denied.value.reason_code == "identity_unverified"
    assert redispatch_denied.value.context.get("reason") == "scope_denied"
    session.rollback()

    # Read task re-authorized with a broader rw token is narrowed to original ceiling.
    read_t1 = _issue(session, org, scopes=("hub.read",))
    read_task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_read_ceiling_1",
        auth_source=_token_auth_source(read_t1),
        summary="Read task ceiling preserved",
    )
    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=read_t1.token_id,
        reason="manual_revoke",
    )
    halt_tasks_for_revoked_token(
        session, token_id=read_t1.token_id, actor=admin
    )
    session.commit()

    broad_token = _issue(session, org, scopes=("hub.read", "hub.write"))
    reauthorize_task_auth_source(
        session,
        task_id=read_task.task_id,
        actor=requester,
        new_auth_source=_token_auth_source(broad_token),
    )
    session.commit()
    session.refresh(read_task)
    assert read_task.result["hub_authorization"]["scopes"] == ["hub.read"]
    assert read_task.result["hub_authorization"]["scope_ceiling"] == ["hub.read"]


def test_employee_company_transfer_blocks_token_claim_and_dispatch(
    session: Session,
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    other_company = Company(name="Transferred Co", status="active")
    session.add(other_company)
    session.commit()

    issued = _issue(session, org)
    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_emp_transfer_1",
        auth_source=_token_auth_source(issued),
        summary="Task invalidated after requester moves company",
    )

    # Employee moves to another company while staying active (old company also active).
    org.employee.company_id = other_company.id
    session.commit()

    claimed = worker.claim_task(session, worker_id="w-transfer", actor=owner)
    session.commit()
    assert claimed is None
    session.refresh(task)
    assert task.state == "needs_human"
    assert task.result["authorization_revoked_reason"] == "employee_company_mismatch"


def test_concurrent_revoke_halt_vs_claim_and_start_same_tx_no_deadlock(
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
        key="idem_hub_same_tx_race_1",
        auth_source=_token_auth_source(issued),
        summary="Concurrent revoke+halt vs same-tx claim+start_attempt",
    )

    barrier = threading.Barrier(2)
    errors: list[BaseException] = []
    outcomes: dict[str, object] = {}

    def _revoke_and_halt() -> None:
        try:
            with Session(engine) as s1:
                admin_p = resolve_employee_principal(s1, employee_id=org.admin.id)
                barrier.wait(timeout=5)
                revoke_token(
                    s1,
                    principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
                    token_id=issued.token_id,
                    reason="manual_revoke",
                )
                report = halt_tasks_for_revoked_token(
                    s1, token_id=issued.token_id, actor=admin_p
                )
                s1.commit()
                outcomes["halt"] = {
                    "halted": report.halted_task_ids,
                    "in_flight": report.in_flight_task_ids,
                }
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _claim_and_start_same_tx() -> None:
        try:
            with Session(engine) as s2:
                actor = resolve_employee_principal(s2, employee_id=org.employee.id)
                barrier.wait(timeout=5)
                claim = worker.claim_task(s2, worker_id="w-same-tx", actor=actor)
                if claim is None:
                    s2.commit()
                    outcomes["worker"] = "skipped_or_halted"
                    return
                task_service.start_attempt(
                    s2,
                    task_id=claim.task.task_id,
                    actor=actor,
                    worker_id="w-same-tx",
                    fencing_token=claim.lease.fencing_token,
                    execution_ref="exec_same_tx_race",
                )
                s2.commit()
                outcomes["worker"] = "dispatched"
        except TaskError as exc:
            outcomes["worker"] = f"rejected:{exc.reason_code}"
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_revoke_and_halt)
    t2 = threading.Thread(target=_claim_and_start_same_tx)
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert not errors, f"unexpected concurrent errors (possible deadlock): {errors!r}"
    assert not any(isinstance(e, OperationalError) for e in errors)

    with Session(engine) as verify_s:
        fresh_task = verify_s.scalar(select(Task).where(Task.task_id == task.task_id))
        assert fresh_task is not None
        if outcomes.get("worker") == "dispatched":
            assert fresh_task.state == "dispatched"
            assert fresh_task.attempt == 1
            assert outcomes["halt"]["in_flight"] == (task.task_id,)
        else:
            assert fresh_task.state == "needs_human"
            assert fresh_task.attempt == 0


def test_hub_auth_task_rejected_from_legacy_managed_execution_and_adapter_zero_submits(
    session: Session,
) -> None:
    managed_cap = "managed.task@1.0.0"
    org = make_org(session)
    policy = publish_policy(session, org)
    publish_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=managed_cap,
    )
    identity = make_service_identity(session, owner=org.admin)
    service_p = resolve_service_principal(session, identity.id)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()

    issued = _issue(session, org, scopes=("hub.read", "hub.write"))

    # submit_task refuses combining Hub auth_source with frozen managed_execution.
    with pytest.raises(TaskError) as exc_info:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=service_p,
            idempotency_key="idem_hub_managed_reject",
            goal=goal(summary="Hub task cannot use legacy managed track"),
            resource_scope=scope(),
            requested_capabilities=[managed_cap],
            policy_set_id=policy.policy_set_id,
            execution_mode="managed_execution",
            runtime_capabilities_verified=True,
            auth_source=_token_auth_source(issued),
        )
    assert exc_info.value.reason_code == "unsupported_execution_mode"
    assert (
        exc_info.value.context.get("reason")
        == "hub_auth_legacy_managed_track_forbidden"
    )
    session.rollback()

    # Defense in depth: even a pre-existing managed task with hub_authorization
    # attached directly in DB never calls adapter.submit_task.
    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=service_p,
        idempotency_key="idem_hub_managed_tamper",
        goal=goal(summary="Pre-existing managed task with hub auth"),
        resource_scope=scope(),
        requested_capabilities=[managed_cap],
        policy_set_id=policy.policy_set_id,
        execution_mode="managed_execution",
        runtime_capabilities_verified=True,
    )
    task.result = {
        **dict(task.result or {}),
        "hub_authorization": _token_auth_source(issued),
    }
    task.result["hub_authorization"]["expires_at"] = issued.expires_at.isoformat()
    session.commit()

    adapter = FakeRuntimeAdapter()
    dispatcher = RuntimeDispatcher(
        adapter,
        DispatcherConfig(
            worker_id="w-legacy-guard",
            poll_interval=0.0,
            max_status_observations=5,
        ),
        service_principal=service_p,
        session=session,
    )
    result = dispatcher.run_once()
    assert result.outcome == "rejected"
    assert result.detail == "hub_auth_legacy_managed_track_forbidden"
    assert adapter.submit_calls == []


def test_token_expiring_during_row_lock_wait_fails_closed(
    engine: Engine, session: Session
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    # Issue a valid 60s-TTL token whose expires_at falls ~5s from now so slow CI
    # can still claim and block on the HubToken row lock before expiry
    # (never updating the immutable expires_at column enforced by trigger).
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read",),
        ttl=60,
        now=_utcnow() - timedelta(seconds=55),
    )
    session.commit()
    issued_source = _token_auth_source(issued)

    task = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key="idem_hub_expire_on_wait",
        auth_source=issued_source,
        summary="Token expires while start_attempt waits for row lock",
    )
    claim_res = worker.claim_task(session, worker_id="w-expire", actor=requester)
    assert claim_res is not None
    fencing = claim_res.lease.fencing_token
    session.commit()

    employee_id = org.employee.id
    token_id = issued.token_id
    expires_at = issued.expires_at
    task_id = task.task_id

    lock_held = threading.Event()
    dispatch_pid_ready = threading.Event()
    release_lock = threading.Event()
    state_lock = threading.Lock()
    pids: dict[str, int] = {}
    errors: list[BaseException] = []
    dispatch_result: dict[str, object] = {}

    def _hold_token_lock() -> None:
        try:
            with Session(engine) as s1:
                try:
                    holder_pid = int(
                        s1.execute(text("SELECT pg_backend_pid()")).scalar_one()
                    )
                    s1.scalar(
                        select(HubToken)
                        .where(HubToken.token_id == token_id)
                        .with_for_update()
                    )
                    with state_lock:
                        pids["holder"] = holder_pid
                    lock_held.set()
                    release_lock.wait(timeout=15)
                finally:
                    s1.rollback()
        except BaseException as exc:  # noqa: BLE001
            with state_lock:
                errors.append(exc)
        finally:
            lock_held.set()

    def _attempt_dispatch() -> None:
        try:
            if not lock_held.wait(timeout=5):
                raise TimeoutError("timed out waiting for token row lock")
            with Session(engine) as s2:
                try:
                    dispatch_pid = int(
                        s2.execute(text("SELECT pg_backend_pid()")).scalar_one()
                    )
                    with state_lock:
                        pids["dispatch"] = dispatch_pid
                    dispatch_pid_ready.set()
                    actor = resolve_employee_principal(s2, employee_id=employee_id)
                    task_service.start_attempt(
                        s2,
                        task_id=task_id,
                        actor=actor,
                        worker_id="w-expire",
                        fencing_token=fencing,
                        execution_ref="exec_expire_on_wait",
                    )
                    s2.commit()
                    with state_lock:
                        dispatch_result["outcome"] = "dispatched"
                except TaskError as exc:
                    s2.rollback()
                    with state_lock:
                        dispatch_result["outcome"] = "rejected"
                        dispatch_result["reason_code"] = exc.reason_code
                        dispatch_result["reason"] = exc.context.get("reason")
        except BaseException as exc:  # noqa: BLE001
            with state_lock:
                errors.append(exc)
        finally:
            dispatch_pid_ready.set()

    t_lock = threading.Thread(target=_hold_token_lock)
    t_disp = threading.Thread(target=_attempt_dispatch)
    try:
        t_lock.start()
        t_disp.start()
        assert lock_held.wait(timeout=5), "lock holder did not acquire lock"
        assert dispatch_pid_ready.wait(timeout=5), "dispatch thread did not start"
        with state_lock:
            holder_pid = pids.get("holder")
            dispatch_pid = pids.get("dispatch")
            thread_errors = list(errors)
        assert not thread_errors, f"unexpected thread errors: {thread_errors!r}"
        assert holder_pid is not None and dispatch_pid is not None

        blocking: list[int] = []
        deadline = time.monotonic() + 5.0
        with engine.connect() as obs:
            while time.monotonic() < deadline:
                blocking = list(
                    obs.execute(
                        text("SELECT pg_blocking_pids(:pid)"),
                        {"pid": dispatch_pid},
                    ).scalar_one()
                )
                if holder_pid in blocking or not t_disp.is_alive():
                    break
                threading.Event().wait(0.02)

        with state_lock:
            thread_errors = list(errors)
        assert not thread_errors, f"unexpected thread errors: {thread_errors!r}"
        assert holder_pid in blocking, (
            f"dispatch pid {dispatch_pid} not blocked by holder pid {holder_pid}: {blocking!r}"
        )
        assert _utcnow() < expires_at, (
            "token expired before lock-wait blocking was confirmed"
        )

        remaining = (expires_at - _utcnow()).total_seconds()
        if remaining > 0:
            threading.Event().wait(remaining + 0.05)
        while _utcnow() < expires_at:
            threading.Event().wait(0.02)
    finally:
        release_lock.set()
        for t in (t_lock, t_disp):
            if t.ident is not None:
                t.join(timeout=10)

    assert not t_lock.is_alive()
    assert not t_disp.is_alive()
    with state_lock:
        thread_errors = list(errors)
    assert not thread_errors, f"unexpected thread errors: {thread_errors!r}"
    assert dispatch_result == {
        "outcome": "rejected",
        "reason_code": "identity_unverified",
        "reason": "token_expired",
    }

    with Session(engine) as verify_s:
        fresh_task = verify_s.scalar(select(Task).where(Task.task_id == task_id))
        assert fresh_task is not None
        assert fresh_task.state == "queued"
        assert fresh_task.attempt == 0


def test_readonly_named_capability_with_write_contract_rejects_readonly_token_submit_and_reauthorize(
    session: Session,
) -> None:
    check_cap = "invoice.check@1.0.0"
    org = make_org(session)
    rules = copy.deepcopy(DEFAULT_RULES)
    rules.append(
        {
            "rule_id": "invoice_check_no_gate",
            "capability": check_cap,
            "required_permissions": [],
            "allowed_scope_types": ["self"],
            "ttl_seconds": 900,
            "max_calls": 1,
            "max_runtime_seconds": 300,
        }
    )
    policy = publish_policy(session, org, rules=rules)
    _publish_custom_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=check_cap,
        declaration_overrides={
            "request_template": {
                "method": "POST",
                "path": "/invoices/{claim_id}/check",
                "headers": {"Accept": "application/json"},
            },
            "risk": {"level": "low", "side_effects": ["write"]},
        },
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    session.commit()

    ro_token = _issue(session, org, scopes=("hub.read",))
    rw_token = _issue(session, org, scopes=("hub.read", "hub.write"))

    with pytest.raises(TaskError) as submit_denied:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_hub_invoice_check_ro",
            goal=goal(summary="Read-only name with write contract rejected for RO token"),
            resource_scope=scope(),
            requested_capabilities=[check_cap],
            policy_set_id=policy.policy_set_id,
            execution_mode="advisory",
            auth_source=_token_auth_source(ro_token),
        )
    assert submit_denied.value.reason_code == "identity_unverified"
    assert submit_denied.value.context.get("reason") == "scope_denied"
    session.rollback()

    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_hub_invoice_check_rw",
        goal=goal(summary="Read-only name with write contract allowed for RW token"),
        resource_scope=scope(),
        requested_capabilities=[check_cap],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
        auth_source=_token_auth_source(rw_token),
    )
    session.commit()
    assert task.result["hub_authorization"]["required_scopes"] == ["hub.write"]

    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=rw_token.token_id,
        reason="manual_revoke",
    )
    halt_tasks_for_revoked_token(session, token_id=rw_token.token_id, actor=admin)
    session.commit()

    with pytest.raises(TaskError) as reauth_denied:
        reauthorize_task_auth_source(
            session,
            task_id=task.task_id,
            actor=requester,
            new_auth_source=_token_auth_source(ro_token),
        )
    assert reauth_denied.value.reason_code == "identity_unverified"
    assert reauth_denied.value.context.get("reason") == "scope_denied"
    session.rollback()

    # Even if persisted required_scopes is stripped, live catalog re-resolution
    # derives ("hub.write",) and still refuses a read-only token.
    stripped = dict(task.result or {})
    stripped_auth = dict(stripped["hub_authorization"])
    stripped_auth.pop("required_scopes", None)
    stripped["hub_authorization"] = stripped_auth
    task.result = stripped
    session.commit()

    with pytest.raises(TaskError) as live_reauth_denied:
        reauthorize_task_auth_source(
            session,
            task_id=task.task_id,
            actor=requester,
            new_auth_source=_token_auth_source(ro_token),
        )
    assert live_reauth_denied.value.reason_code == "identity_unverified"
    assert live_reauth_denied.value.context.get("reason") == "scope_denied"
    session.rollback()


def test_claim_task_skips_locked_task_without_blocking(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    task_1 = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_skip_locked_task_1",
        goal=goal(summary="Locked task row one"),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    session.commit()
    task_2 = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_skip_locked_task_2",
        goal=goal(summary="Unlocked task row two"),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    session.commit()
    assert (task_1.created_at, task_1.id) < (task_2.created_at, task_2.id)

    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)
    lock_held = threading.Event()
    claim_done = threading.Event()
    outcome: dict[str, object] = {}

    def _hold_task_lock() -> None:
        with Session(engine) as s1:
            try:
                s1.scalar(
                    select(Task).where(Task.task_id == task_1.task_id).with_for_update()
                )
                lock_held.set()
                claim_done.wait(timeout=10)
            finally:
                lock_held.set()
                s1.rollback()

    def _claim_other() -> None:
        try:
            lock_held.wait(timeout=5)
            with Session(engine) as s2:
                actor = resolve_employee_principal(s2, employee_id=org.employee.id)
                claimed = worker.claim_task(s2, worker_id="w-skip-task", actor=actor)
                outcome["claimed_task_id"] = claimed.task.task_id if claimed else None
                s2.commit()
        except Exception as exc:  # pragma: no cover - surfaced in assertion
            outcome["error"] = repr(exc)
        finally:
            claim_done.set()

    t_lock = threading.Thread(target=_hold_task_lock)
    t_claim = threading.Thread(target=_claim_other)
    t_lock.start()
    t_claim.start()
    t_claim.join(timeout=10)
    assert claim_done.is_set()
    assert outcome == {"claimed_task_id": task_2.task_id}
    t_lock.join(timeout=10)

    session.expire_all()
    assert (
        session.scalar(select(Task.state).where(Task.task_id == task_1.task_id))
        == "queued"
    )


@pytest.mark.parametrize("scan_limit", [1, 25])
def test_claim_task_skips_locked_auth_source_without_blocking(
    engine: Engine,
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    scan_limit: int,
) -> None:
    org, policy, requester, owner, _admin = _setup_world(session)
    token_1 = _issue(session, org, scopes=("hub.read",))
    token_2 = _issue(session, org, scopes=("hub.read",))
    task_1 = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key=f"idem_skip_locked_src_1_{scan_limit}",
        auth_source=_token_auth_source(token_1),
        summary="Task bound to busy token",
    )
    task_2 = _submit_bound(
        session,
        org,
        policy,
        requester,
        owner,
        key=f"idem_skip_locked_src_2_{scan_limit}",
        auth_source=_token_auth_source(token_2),
        summary="Task bound to free token",
    )
    assert (task_1.created_at, task_1.id) < (task_2.created_at, task_2.id)

    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", scan_limit)
    lock_held = threading.Event()
    claim_done = threading.Event()
    outcome: dict[str, object] = {}

    def _hold_token_lock() -> None:
        with Session(engine) as s1:
            try:
                s1.scalar(
                    select(HubToken)
                    .where(HubToken.token_id == token_1.token_id)
                    .with_for_update()
                )
                lock_held.set()
                claim_done.wait(timeout=10)
            finally:
                lock_held.set()
                s1.rollback()

    def _claim_other() -> None:
        try:
            lock_held.wait(timeout=5)
            with Session(engine) as s2:
                actor = resolve_employee_principal(s2, employee_id=org.employee.id)
                claimed = worker.claim_task(s2, worker_id="w-skip-src", actor=actor)
                outcome["claimed_task_id"] = claimed.task.task_id if claimed else None
                s2.commit()
        except Exception as exc:  # pragma: no cover - surfaced in assertion
            outcome["error"] = repr(exc)
        finally:
            claim_done.set()

    t_lock = threading.Thread(target=_hold_token_lock)
    t_claim = threading.Thread(target=_claim_other)
    t_lock.start()
    t_claim.start()
    t_claim.join(timeout=10)
    assert claim_done.is_set()
    assert outcome == {"claimed_task_id": task_2.task_id}
    t_lock.join(timeout=10)

    # Busy source must leave task_1 queued (never escalated as revoked/missing)
    # and claimable once the lock is released.
    session.expire_all()
    assert (
        session.scalar(select(Task.state).where(Task.task_id == task_1.task_id))
        == "queued"
    )
    later = worker.claim_task(session, worker_id="w-after-release", actor=requester)
    assert later is not None
    assert later.task.task_id == task_1.task_id
    session.commit()
