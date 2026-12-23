"""P1A-2: cross-company isolation, service principals and isolated records."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.rest import operations
from app.api.rest.models import (
    CancelTaskRequest,
    ConfirmationRequest,
    EvaluateTaskRequest,
)
from app.api.rest.principal import TrustedActor
from app.audit.models import AuditEvent
from app.governance.errors import GovernanceError
from app.governance.pdp import EvaluationRequest, evaluate
from app.governance.pep import enforce_tool_call
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
    resolve_service_principal,
)
from app.identity.authorization import Principal
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import (
    make_org,
    make_service_identity,
    publish_policy,
    scope,
)
from app.tests.tasks.conftest import TaskActors, TaskWorld
from app.tests.tasks.helpers import (
    claim,
    pending_confirmation,
    submit_gated,
    submit_managed,
    submit_read,
    utcnow,
)


def _trusted(principal: GovernancePrincipal) -> TrustedActor:
    assert principal.employee_id is not None
    assert principal.company_id is not None
    return TrustedActor(
        identity=Principal(
            employee_id=principal.employee_id,
            company_id=principal.company_id,
        ),
        governance=principal,
    )


def _second_world(session: Session) -> TaskWorld:
    org_b = make_org(session)
    policy_b = publish_policy(session, org_b)
    publish_catalog_capabilities(
        session,
        company_id=org_b.company.id,
        approver_employee_id=org_b.admin.id,
        capabilities=(
            "expense.read@1.0.0",
            "expense.submit@1.0.0",
            "inventory.read@1.0.0",
            "risk.high@1.0.0",
            "managed.task@1.0.0",
            "delegated.read@1.0.0",
        ),
    )
    actors = TaskActors(
        requester=resolve_employee_principal(session, employee_id=org_b.employee.id),
        owner=resolve_employee_principal(session, employee_id=org_b.manager.id),
        executor=resolve_employee_principal(session, employee_id=org_b.employee.id),
        approver=resolve_employee_principal(session, employee_id=org_b.finance.id),
        outsider=resolve_employee_principal(session, employee_id=org_b.auditor.id),
    )
    session.commit()
    return TaskWorld(org=org_b, policy=policy_b, actors=actors)


def _unbound_service(company_id: int | None) -> GovernancePrincipal:
    return GovernancePrincipal(
        principal_id="svc_unbound_scope_0001",
        principal_type="service",
        employee_id=None,
        service_identity_id=None,
        company_id=company_id,
        role_ids=(),
        account_status="active",
        identity_assurance="verified_signed_token",
    )


def _scope_audits(session: Session, task_id: str) -> list[AuditEvent]:
    return list(
        session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "task.company_scope.denied",
                AuditEvent.resource_id == task_id,
            )
        )
    )


def test_cross_company_user_and_sysadmin_cannot_read_or_write(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    other = _second_world(session)
    other_admin = resolve_employee_principal(
        session, employee_id=other.org.admin.id
    )
    assert ("identity", "manage", "company") in other_admin.effective_permissions

    for actor in (other.actors.requester, other_admin):
        trusted = _trusted(actor)
        with pytest.raises(TaskError) as read_denied:
            operations.get_task(session, trusted, task.task_id)
        assert read_denied.value.reason_code == "task_unauthorized_actor"
        with pytest.raises(TaskError):
            operations.get_result(session, trusted, task.task_id)
        with pytest.raises(TaskError):
            operations.evaluate_task(
                session,
                trusted,
                EvaluateTaskRequest(capability="expense.read@1.0.0", task_id=task.task_id),
            )
        with pytest.raises(TaskError):
            operations.request_confirmation(
                session, trusted, task.task_id, ConfirmationRequest(ttl_seconds=60)
            )
        with pytest.raises(TaskError):
            operations.request_approval(session, trusted, task.task_id)
        with pytest.raises(TaskError):
            operations.cancel_task(
                session,
                trusted,
                task.task_id,
                CancelTaskRequest(cancel_id="cancel_scope_0001"),
            )
        with pytest.raises(TaskError):
            operations.evaluate_task(
                session,
                trusted,
                EvaluateTaskRequest(capability="expense.read@1.0.0", task_id=task.task_id),
            )
        assert operations.list_my_tasks(session, trusted)["count"] == 0

    assert _scope_audits(session, task.task_id)

    with pytest.raises(TaskError):
        task_service.takeover_task(
            session,
            task_id=task.task_id,
            actor=other_admin,
            action="failed",
        )
    assert _scope_audits(session, task.task_id)


def test_cross_company_confirm_and_approve_are_denied_and_audited(
    session: Session, world: TaskWorld
) -> None:
    task = submit_gated(session, world)
    session.flush()
    other = _second_world(session)
    other_admin = resolve_employee_principal(
        session, employee_id=other.org.admin.id
    )
    confirmation = pending_confirmation(session, task)
    with pytest.raises(TaskError) as confirm_denied:
        task_service.confirm_task(
            session,
            task_id=task.task_id,
            actor=other_admin,
            confirmation_id=confirmation.confirmation_id,
        )
    assert confirm_denied.value.reason_code == "task_unauthorized_actor"
    assert _scope_audits(session, task.task_id)

    task_service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        confirmation_id=confirmation.confirmation_id,
    )
    session.flush()
    assert task.state == "awaiting_approval"
    with pytest.raises(TaskError) as approve_denied:
        task_service.record_approval(
            session,
            task_id=task.task_id,
            actor=other_admin,
            decision="approve",
        )
    assert approve_denied.value.reason_code == "task_unauthorized_actor"
    assert _scope_audits(session, task.task_id)


def test_unbound_revoked_and_cross_company_service_principals_cannot_write_execution_facts(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    lease = claim(session, world, worker_id="scope-worker-1")
    assert lease.task.task_id == task.task_id

    # Unbound service principal in the right company: no ServiceIdentity row.
    with pytest.raises(TaskError) as unbound:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=_unbound_service(world.org.company.id),
            worker_id="scope-worker-1",
            fencing_token=lease.lease.fencing_token,
            execution_ref="exec_scope_0001",
        )
    assert unbound.value.reason_code == "task_unauthorized_actor"
    assert "service_identity_unbound_or_revoked" in unbound.value.context.get(
        "reason", ""
    )

    # An active service identity in the same company that is not the bound
    # executor of an advisory task is outside its execution boundary.
    unrelated_identity = make_service_identity(session, owner=world.org.admin)
    unrelated = resolve_service_principal(session, unrelated_identity.id)
    with pytest.raises(TaskError) as boundary:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=unrelated,
            worker_id="scope-worker-1",
            fencing_token=lease.lease.fencing_token,
            execution_ref="exec_scope_0002",
        )
    assert boundary.value.reason_code == "task_unauthorized_actor"
    assert boundary.value.context.get("reason") == "service_boundary_mismatch"

    # Revoked ServiceIdentity is refused even with a matching company/executor.
    revoked_identity = make_service_identity(session, owner=world.org.admin)
    revoked_actor = resolve_service_principal(session, revoked_identity.id)
    revoked_task = submit_read(
        session,
        world,
        key="idem_revoked_service_0001",
        executor=revoked_actor,
        goal={"summary": "Revoked service executor task", "completion_criteria": [
            {
                "criterion_id": "crit_scope_0001",
                "type": "business_state_equals",
                "verifier": {"verifier_id": "ver_scope_0001", "version": "1.0.0"},
                "resource_ref": "res_expense_0001",
                "expected": "submitted",
                "evidence_ref": "evidence:scope_0001",
                "evidence_hash": None,
            }
        ]},
    )
    session.commit()
    revoked_identity.status = "revoked"
    session.flush()
    with pytest.raises(TaskError) as revoked_error:
        task_service.start_attempt(
            session,
            task_id=revoked_task.task_id,
            actor=revoked_actor,
            worker_id="scope-worker-revoked",
            execution_ref="exec_scope_0003",
        )
    assert revoked_error.value.reason_code == "task_unauthorized_actor"
    assert revoked_error.value.context.get("reason") == "service_identity_unbound_or_revoked"

    # A service identity from another company never writes this task's facts.
    other = _second_world(session)
    other_identity = make_service_identity(session, owner=other.org.admin)
    other_service = resolve_service_principal(session, other_identity.id)
    with pytest.raises(TaskError) as cross:
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=other_service,
            worker_id="scope-worker-1",
            fencing_token=lease.lease.fencing_token,
            execution_ref="exec_scope_0004",
        )
    assert cross.value.reason_code == "task_unauthorized_actor"
    assert cross.value.context.get("reason") == "company_scope_mismatch"

    # A runtime principal without a company cannot write either.
    runtime_unbound = replace(
        _unbound_service(None),
        principal_type="runtime",
        principal_id="rt_unbound_scope_0001",
    )
    with pytest.raises(TaskError) as runtime_error:
        task_service.record_attempt_result(
            session,
            task_id=task.task_id,
            actor=runtime_unbound,
            outcome="lost",
            evidence_refs=["evidence:scope_lost_0001"],
        )
    assert runtime_error.value.reason_code == "task_unauthorized_actor"

    assert _scope_audits(session, task.task_id)


def test_isolated_company_null_task_is_blocked_from_read_write_and_worker(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    task.company_id = None
    task.due_at = utcnow() - timedelta(minutes=5)
    session.flush()

    requester = _trusted(world.actors.requester)
    with pytest.raises(TaskError) as read_denied:
        operations.get_task(session, requester, task.task_id)
    assert read_denied.value.reason_code == "task_unauthorized_actor"
    assert read_denied.value.context.get("reason") == "company_scope_missing"

    with pytest.raises(TaskError):
        operations.request_confirmation(
            session, requester, task.task_id, ConfirmationRequest(ttl_seconds=60)
        )
    with pytest.raises(TaskError):
        operations.cancel_task(
            session,
            requester,
            task.task_id,
            CancelTaskRequest(cancel_id="cancel_isolated_0001"),
        )
    with pytest.raises(TaskError):
        task_service.start_attempt(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            worker_id="scope-isolated-1",
            execution_ref="exec_isolated_0001",
        )
    assert _scope_audits(session, task.task_id)

    # Worker passes filter the isolated row out (no claim, no SLA escalation).
    assert worker.claim_task(
        session, worker_id="scope-isolated-2", actor=world.actors.executor
    ) is None
    results = worker.escalate_overdue_tasks(session, now=utcnow())
    assert all(item.task_id != task.task_id for item in results)
    session.refresh(task)
    assert task.state == "queued"


def test_worker_system_principal_is_company_bound_per_task(
    session: Session, world: TaskWorld
) -> None:
    task_a = submit_read(session, world)
    other = _second_world(session)
    task_b = submit_read(session, other, key="idem_sla_company_b_0001")
    for task in (task_a, task_b):
        task.due_at = utcnow() - timedelta(minutes=5)
    session.commit()

    principal_a = worker._service_principal(task_a)
    principal_b = worker._service_principal(task_b)
    assert principal_a.company_id == world.org.company.id
    assert principal_b.company_id == other.org.company.id
    assert principal_a.principal_id != principal_b.principal_id
    with pytest.raises(TaskError):
        worker._service_principal(0)  # type: ignore[arg-type]
    original_company = task_a.company_id
    task_a.company_id = None
    try:
        with pytest.raises(TaskError):
            worker._service_principal(task_a)
    finally:
        task_a.company_id = original_company

    results = worker.escalate_overdue_tasks(session, now=utcnow())
    assert {item.task_id for item in results} == {task_a.task_id, task_b.task_id}


def test_governance_cross_company_task_and_grant_references_are_rejected(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    other = _second_world(session)
    other_actor = other.actors.requester

    decision = evaluate(
        session,
        EvaluationRequest(
            principal=other_actor,
            capability="expense.read@1.0.0",
            task_id=task.task_id,
            task_revision=1,
            resource_scope=scope(),
            policy_set_id=other.policy.policy_set_id,
        ),
    )
    assert decision.decision_type == "deny"
    assert "grant_scope_mismatch" in decision.reason_codes

    with pytest.raises(GovernanceError) as pep_error:
        enforce_tool_call(
            session,
            grant_id=task.grant_id,
            principal=other_actor,
            task_id=task.task_id,
            task_revision=1,
            task_idempotency_key=task.idempotency_key,
            capability="expense.read@1.0.0",
            call_id="call_scope_cross_0001",
            resource_scope=scope(),
            tool_contract_version="1.0.0",
        )
    assert pep_error.value.reason_code == "grant_scope_mismatch"


def test_same_company_service_and_system_recovery_need_task_or_lease_boundary(
    session: Session, world: TaskWorld
) -> None:
    task = submit_managed(session, world)
    session.commit()
    dispatcher_identity = make_service_identity(session, owner=world.org.admin)
    dispatcher = resolve_service_principal(session, dispatcher_identity.id)
    unrelated_identity = make_service_identity(session, owner=world.org.admin)
    unrelated = resolve_service_principal(session, unrelated_identity.id)

    # The real dispatcher identity can claim and hold a managed lease.
    claimed = worker.claim_task(
        session,
        worker_id="managed-boundary-1",
        actor=dispatcher,
        execution_mode="managed_execution",
    )
    assert claimed is not None

    # An unrelated active ServiceIdentity in the same company is still not
    # bound to this managed task: read, cancel, complete, escalate and
    # lease-free reconciliation writes must all fail closed.
    for operation in (
        lambda: task_service.request_cancel(
            session, task_id=task.task_id, actor=unrelated
        ),
        lambda: task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=unrelated,
            result_ref="result_scope_0001",
            evidence_refs=("evidence:scope_0001",),
            evidence=(),
        ),
        lambda: task_service.evidence_unavailable(
            session, task_id=task.task_id, actor=unrelated
        ),
        lambda: task_service._require_task_authority(  # noqa: SLF001
            session, unrelated, task, operation="read_task"
        ),
    ):
        with pytest.raises(TaskError) as denied:
            operation()
        assert denied.value.context.get("reason") == "service_boundary_mismatch"

    with pytest.raises(TaskError):
        task_service.escalate_task(
            session,
            task_id=task.task_id,
            actor=unrelated,
            reason_code="scope_escape",
        )

    # The controlled system recovery boundary is restricted to recovery/SLA
    # operations; it cannot cancel or certify business completion.
    recovery = worker._service_principal(task)  # noqa: SLF001
    with pytest.raises(TaskError) as recovery_cancel:
        task_service.request_cancel(
            session, task_id=task.task_id, actor=recovery
        )
    assert recovery_cancel.value.context.get("reason") == "service_boundary_mismatch"
    with pytest.raises(TaskError) as recovery_complete:
        task_service.complete_task(
            session,
            task_id=task.task_id,
            actor=recovery,
            result_ref="result_scope_0002",
            evidence_refs=("evidence:scope_0002",),
            evidence=(),
        )
    assert recovery_complete.value.context.get("reason") == "service_boundary_mismatch"
    assert _scope_audits(session, task.task_id)
