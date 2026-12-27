"""P1B-2: catalog risk and tool-contract binding across the full task chain.

Every test uses the real PostgreSQL test database and a real published catalog
capability (``register → verify → publish``); nothing here mocks the catalog,
PDP, grants or PEP.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.rest import operations
from app.api.rest.models import EvaluateTaskRequest
from app.api.rest.principal import TrustedActor
from app.dispatch.catalog import (
    detect_capability_drift,
    register_capability,
    register_service,
    remove_capability,
    resume_capability,
    suspend_capability,
    verify_service,
)
from app.dispatch.catalog.models import DispatchCapability
from app.governance.errors import GovernanceError
from app.governance.grants import get_grant, grant_document, issue_grant
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.pep import enforce_tool_call
from app.identity.authorization import Principal
from app.tasks import service as task_service
from app.tasks.contracts import task_contract_binding
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.catalog_helpers import publish_catalog_capability
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.contracts import (
    assert_decision_document,
    assert_grant_definition,
)
from app.tests.governance.helpers import (
    make_org,
    publish_policy,
    scope,
)
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import (
    GATED_CAPABILITY,
    dispatch_and_run,
    goal,
    pending_confirmation,
    submit_gated,
    submit_read,
)


def _capability_row(
    session: Session, *, company_id: int, capability: str
) -> DispatchCapability:
    tool_contract_id, tool_contract_version = capability.rsplit("@", 1)
    rows = session.scalars(
        select(DispatchCapability)
        .where(
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .execution_options(populate_existing=True)
    ).all()
    assert rows, f"catalog capability {capability} was not published"
    return rows[-1]


def _trusted(principal) -> TrustedActor:
    assert principal.employee_id is not None
    assert principal.company_id is not None
    return TrustedActor(
        identity=Principal(
            employee_id=principal.employee_id,
            company_id=principal.company_id,
        ),
        governance=principal,
    )


def _decision_record(session: Session, decision_id: str) -> GovernanceDecisionRecord:
    record = session.scalar(
        select(GovernanceDecisionRecord)
        .where(GovernanceDecisionRecord.decision_id == decision_id)
        .execution_options(populate_existing=True)
    )
    assert record is not None
    return record


def _assert_contract_binding(
    session: Session,
    *,
    task: Task,
    capability: DispatchCapability,
) -> None:
    assert task.risk == capability.risk_level
    assert task.tool_contract_id == capability.tool_contract_id
    assert task.tool_contract_version == capability.tool_contract_version
    assert task.tool_contract_hash == capability.tool_contract_hash

    decision = _decision_record(session, str(task.decision_id))
    assert decision.constraints["risk"] == capability.risk_level
    assert decision.constraints["tool_contract"] == {
        "catalog_id": capability.tool_contract_id,
        "version": capability.tool_contract_version,
        "content_hash": capability.tool_contract_hash,
    }
    assert_decision_document(decision.document)

    grant = get_grant(session, str(task.grant_id))
    assert grant is not None
    assert grant.tool_contract_id == capability.tool_contract_id
    assert grant.tool_contract_version == capability.tool_contract_version
    assert grant.tool_contract_hash == capability.tool_contract_hash
    document = grant_document(grant)
    assert document["tool_contract"]["catalog_id"] == capability.tool_contract_id
    assert document["tool_contract"]["version"] == capability.tool_contract_version
    assert document["tool_contract"]["content_hash"] == (
        "sha256:" + capability.tool_contract_hash
    )
    assert_grant_definition("toolContract", document["tool_contract"])


def _failed_attempt(session: Session, world: TaskWorld) -> Task:
    task = submit_read(session, world)
    session.commit()
    dispatch_and_run(session, world, task)
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        outcome="failed",
        evidence_refs=["evidence:contract_failed_0001"],
        stop_confirmed=True,
        side_effects_reconciled=True,
        side_effect_conclusion="NONE",
        error_code="runtime_error",
    )
    session.commit()
    assert task.state == "failed"
    return task


# ---------------------------------------------------------------------------
# Positive chain: submission -> decision -> grant -> PEP
# ---------------------------------------------------------------------------


def test_submit_records_catalog_contract_risk_decision_grant_and_pep_accepts(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()

    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    _assert_contract_binding(session, task=task, capability=capability)

    # The Task -> PEP call chain re-resolves the same catalog entry and passes.
    dispatch_and_run(session, world, task)
    result = task_service.recheck_execution(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        capability="expense.read@1.0.0",
        call_id="call_contract_positive_0001",
    )
    assert result.capability == "expense.read@1.0.0"
    assert result.grant.status == "consumed"


# ---------------------------------------------------------------------------
# Negative submission: catalog gate is fail-closed before task creation
# ---------------------------------------------------------------------------


def test_submit_rejects_unknown_contract_without_creating_rows(
    session: Session, world: TaskWorld
) -> None:
    with pytest.raises(TaskError) as excinfo:
        submit_read(
            session,
            world,
            key="idem_contract_unknown_0001",
            requested_capabilities=["expense.ghost@1.0.0"],
        )
    assert excinfo.value.reason_code == "tool_contract_mismatch"
    assert excinfo.value.context["reason"] == "unknown_contract"
    assert session.scalar(select(func.count()).select_from(Task)) == 0
    assert (
        session.scalar(select(func.count()).select_from(GovernanceDecisionRecord))
        == 0
    )
    assert session.scalar(select(func.count()).select_from(ExecutionGrant)) == 0


def test_submit_rejects_unpublished_suspended_removed_drifted_and_foreign_contracts(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    company_id = world.org.company.id

    # 1. Registered but not published capability.
    service = register_service(
        session,
        service_declaration(service_key=f"unpublished_{uuid.uuid4().hex[:10]}"),
        actor_id=admin_id,
    )
    service = verify_service(session, service.id, actor_id=admin_id, resolver=FakeResolver())
    register_capability(
        session,
        service_id=service.id,
        tool_contract_id="expense.unpublished",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(),
        actor_id=admin_id,
    )
    with pytest.raises(TaskError) as unpublished:
        submit_read(
            session,
            world,
            key="idem_contract_unpublished_0001",
            requested_capabilities=["expense.unpublished@1.0.0"],
        )
    assert unpublished.value.reason_code == "tool_contract_mismatch"
    assert "capability_not_published" in unpublished.value.context["gate_reasons"]

    # 2. Published then suspended / drifted / removed.
    for suffix, transition, expected_reason in (
        (
            "suspended",
            lambda row: suspend_capability(
                session, row.id, actor_id=admin_id, reason="manual"
            ),
            "capability_suspended",
        ),
        (
            "drifted",
            lambda row: detect_capability_drift(
                session, row.id, observed_contract_hash="0" * 64
            ),
            "capability_suspended_contract_drift",
        ),
        (
            "removed",
            lambda row: remove_capability(session, row.id, actor_id=admin_id),
            "capability_removed",
        ),
    ):
        capability_name = f"expense.{suffix}@1.0.0"
        capability = publish_catalog_capability(
            session,
            company_id=company_id,
            approver_employee_id=admin_id,
            capability=capability_name,
        )
        transition(capability)
        session.flush()
        with pytest.raises(TaskError) as excinfo:
            submit_read(
                session,
                world,
                key=f"idem_contract_{suffix}_0001",
                requested_capabilities=[capability_name],
            )
        assert excinfo.value.reason_code == "tool_contract_mismatch"
        assert expected_reason in excinfo.value.context["gate_reasons"]

    # 3. Published for another company only: company applicability fails closed.
    other = make_org(session)
    publish_catalog_capability(
        session,
        company_id=other.company.id,
        approver_employee_id=other.admin.id,
        capability="expense.foreign@1.0.0",
    )
    with pytest.raises(TaskError) as foreign:
        submit_read(
            session,
            world,
            key="idem_contract_foreign_0001",
            requested_capabilities=["expense.foreign@1.0.0"],
        )
    assert foreign.value.reason_code == "tool_contract_mismatch"
    assert "company_not_applicable" in foreign.value.context["gate_reasons"]

    assert session.scalar(select(func.count()).select_from(Task)) == 0


# ---------------------------------------------------------------------------
# Catalog risk drives PDP evaluation instead of a hardcoded low value
# ---------------------------------------------------------------------------


def _risk_policy(session: Session, org, *, capability: str, risk_levels: list[str]):
    return publish_policy(
        session,
        org,
        rules=[
            {
                "rule_id": "risk_gate_rule",
                "capability": capability,
                "required_permissions": [],
                "allowed_scope_types": ["self"],
                "risk_levels": risk_levels,
                "ttl_seconds": 900,
                "max_calls": 5,
                "max_runtime_seconds": 300,
            }
        ],
        hard_denies=[],
    )


def test_submit_uses_catalog_risk_for_policy_ceiling(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    company_id = world.org.company.id

    high_policy = _risk_policy(
        session,
        world.org,
        capability="expense.risky@1.0.0",
        risk_levels=["low"],
    )
    publish_catalog_capability(
        session,
        company_id=company_id,
        approver_employee_id=admin_id,
        capability="expense.risky@1.0.0",
        risk="high",
    )
    denied = submit_read(
        session,
        world,
        key="idem_contract_high_risk_0001",
        requested_capabilities=["expense.risky@1.0.0"],
        policy_set_id=high_policy.policy_set_id,
        goal=goal(summary="High-risk catalog capability"),
    )
    assert denied.state == "denied"
    assert denied.decision_type == "deny"
    assert denied.risk == "high"
    assert denied.grant_id is None
    record = _decision_record(session, str(denied.decision_id))
    assert "risk_above_ceiling" in record.reason_codes
    assert record.constraints["risk"] == "high"
    assert set(record.constraints["tool_contract"]) == {
        "catalog_id",
        "version",
        "content_hash",
    }

    low_capability = "expense.saferisk@1.0.0"
    low_policy = _risk_policy(
        session,
        world.org,
        capability=low_capability,
        risk_levels=["low"],
    )
    publish_catalog_capability(
        session,
        company_id=company_id,
        approver_employee_id=admin_id,
        capability=low_capability,
        risk="low",
    )
    allowed = submit_read(
        session,
        world,
        key="idem_contract_low_risk_0001",
        requested_capabilities=[low_capability],
        policy_set_id=low_policy.policy_set_id,
        goal=goal(summary="Low-risk catalog capability"),
    )
    assert allowed.state == "queued"
    assert allowed.risk == "low"
    assert allowed.decision_type == "allow"
    _assert_contract_binding(
        session,
        task=allowed,
        capability=_capability_row(
            session, company_id=company_id, capability=low_capability
        ),
    )


# ---------------------------------------------------------------------------
# Clarification / confirmation / approval / retry / reassignment re-check
# ---------------------------------------------------------------------------


def test_clarification_rechecks_catalog_contract_and_emits_bound_decision(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    task = submit_read(session, world, resource_scope=None)
    session.commit()
    assert task.state == "awaiting_clarification"
    old_decision = task.decision_id

    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as denied:
        task_service.provide_clarification(
            session,
            task_id=task.task_id,
            actor=world.actors.requester,
            resource_scope=scope(),
        )
    assert denied.value.reason_code == "tool_contract_mismatch"
    assert task.state == "awaiting_clarification"
    assert task.decision_id == old_decision

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.provide_clarification(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        resource_scope=scope(),
    )
    session.commit()
    assert task.state == "queued"
    assert task.decision_id != old_decision
    _assert_contract_binding(session, task=task, capability=capability)


def test_confirmation_and_approval_recheck_catalog_without_mutating_on_denial(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability=GATED_CAPABILITY,
    )

    task = submit_gated(session, world)
    session.commit()
    confirmation = pending_confirmation(session, task)

    # Confirmation path: suspended catalog blocks before the confirmation is
    # satisfied; resuming allows it to proceed and bind a fresh decision.
    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as confirm_denied:
        task_service.confirm_task(
            session,
            task_id=task.task_id,
            actor=world.actors.requester,
            confirmation_id=confirmation.confirmation_id,
        )
    assert confirm_denied.value.reason_code == "tool_contract_mismatch"
    assert task.state == "awaiting_confirmation"
    assert confirmation.status == "pending"

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        confirmation_id=confirmation.confirmation_id,
    )
    session.flush()
    assert task.state == "awaiting_approval"
    confirm_record = _decision_record(session, str(task.decision_id))
    assert confirm_record.constraints["risk"] == capability.risk_level
    assert confirm_record.constraints["tool_contract"]["catalog_id"] == (
        capability.tool_contract_id
    )

    # Approval path: suspended catalog blocks before approval is recorded.
    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as approval_denied:
        task_service.record_approval(
            session,
            task_id=task.task_id,
            actor=world.actors.approver,
            decision="approve",
        )
    assert approval_denied.value.reason_code == "tool_contract_mismatch"
    assert task.state == "awaiting_approval"
    assert task.approval_ref is None

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.record_approval(
        session,
        task_id=task.task_id,
        actor=world.actors.approver,
        decision="approve",
    )
    session.commit()
    assert task.state == "queued"
    _assert_contract_binding(session, task=task, capability=capability)


def test_retry_rechecks_catalog_contract_and_binds_new_decision_and_grant(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    task = _failed_attempt(session, world)
    old_decision = task.decision_id
    old_grant = task.grant_id

    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as denied:
        task_service.retry_task(
            session, task_id=task.task_id, actor=world.actors.owner
        )
    assert denied.value.reason_code == "tool_contract_mismatch"
    assert task.state == "failed"
    assert task.decision_id == old_decision
    assert task.grant_id == old_grant

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.retry_task(session, task_id=task.task_id, actor=world.actors.owner)
    session.commit()
    assert task.state == "queued"
    assert task.decision_id != old_decision
    assert task.grant_id != old_grant
    assert task.decision_purpose == "retry"
    _assert_contract_binding(session, task=task, capability=capability)


def test_reassignment_reevaluation_uses_catalog_contract(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    task = submit_read(session, world)
    session.commit()
    # Stage the transient `evaluated` state that reassignment re-evaluates.
    task.state = "evaluated"
    session.flush()

    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as denied:
        task_service.assign_task(
            session,
            task_id=task.task_id,
            actor=world.actors.requester,
            executor=world.actors.owner,
        )
    assert denied.value.reason_code == "tool_contract_mismatch"

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.assign_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        executor=world.actors.owner,
    )
    session.commit()
    assert task.state == "queued"
    _assert_contract_binding(session, task=task, capability=capability)


# ---------------------------------------------------------------------------
# PEP: identity / version / hash and live catalog checks
# ---------------------------------------------------------------------------


def test_pep_rejects_wrong_contract_id_version_hash_and_suspended_catalog(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )

    task = submit_read(session, world)
    session.commit()
    dispatch_and_run(session, world, task)

    # Wrong version / id / hash through the task service boundary.
    for overrides, field in (
        ({"tool_contract_version": "9.9.9"}, "tool_contract_version"),
        ({"tool_contract_id": "expense.other"}, "tool_contract_id"),
        ({"tool_contract_hash": "sha256:" + "0" * 64}, "tool_contract_hash"),
    ):
        recheck_kwargs = {
            "task_id": task.task_id,
            "actor": world.actors.executor,
            "capability": "expense.read@1.0.0",
            "call_id": f"call_contract_recheck_bad_{field}",
        }
        recheck_kwargs.update(overrides)
        with pytest.raises(TaskError) as wrong_context:
            task_service.recheck_execution(session, **recheck_kwargs)
        assert wrong_context.value.reason_code == "tool_contract_mismatch"
        assert wrong_context.value.context.get("field") == field

    # Wrong id / hash at the PEP boundary.
    grant = get_grant(session, str(task.grant_id))
    assert grant is not None
    for overrides, field in (
        ({"tool_contract_id": "expense.other"}, "tool_contract_id"),
        ({"tool_contract_hash": "sha256:" + "0" * 64}, "tool_contract_hash"),
    ):
        call_kwargs = {
            "grant_id": grant.grant_id,
            "principal": world.actors.executor,
            "task_id": task.task_id,
            "task_revision": grant.task_revision,
            "task_idempotency_key": task.idempotency_key,
            "capability": "expense.read@1.0.0",
            "call_id": f"call_contract_bad_{field}",
            "resource_scope": task.resource_scope,
            "tool_contract_version": capability.tool_contract_version,
            "tool_contract_id": capability.tool_contract_id,
            "tool_contract_hash": capability.tool_contract_hash,
        }
        call_kwargs.update(overrides)
        with pytest.raises(GovernanceError) as pep_denied:
            enforce_tool_call(session, **call_kwargs)
        assert pep_denied.value.reason_code == "tool_contract_mismatch"

    # Suspended catalog blocks the pre-call PEP even while the grant is active.
    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as suspended:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability="expense.read@1.0.0",
            call_id="call_contract_suspended_0001",
        )
    assert suspended.value.reason_code == "tool_contract_mismatch"
    assert task.state in {"dispatched", "running"}
    assert get_grant(session, str(task.grant_id)).status == "active"

    resume_capability(
        session,
        capability.id,
        actor_id=admin_id,
        observed_contract_hash=capability.tool_contract_hash,
    )
    session.flush()
    task_service.recheck_execution(
        session,
        task_id=task.task_id,
        actor=world.actors.executor,
        capability="expense.read@1.0.0",
        call_id="call_contract_resumed_0001",
    )
    assert get_grant(session, str(task.grant_id)).status == "consumed"


def test_pep_rejects_grant_contract_tampering_and_task_binding_mismatch(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    dispatch_and_run(session, world, task)
    grant = get_grant(session, str(task.grant_id))
    assert grant is not None

    grant.tool_contract_hash = "0" * 64
    session.flush()
    with pytest.raises(TaskError) as tampered:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability="expense.read@1.0.0",
            call_id="call_contract_tampered_grant_0001",
        )
    assert tampered.value.reason_code == "tool_contract_mismatch"

    # Restore the grant but tamper the persisted task binding.
    grant.tool_contract_hash = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    ).tool_contract_hash
    session.flush()
    binding = dict(task_contract_binding(task) or {})
    binding["tool_contract_hash"] = "1" * 64
    task.result = {**dict(task.result or {}), "tool_contract": binding}
    session.flush()
    with pytest.raises(TaskError) as mismatch:
        task_service.recheck_execution(
            session,
            task_id=task.task_id,
            actor=world.actors.executor,
            capability="expense.read@1.0.0",
            call_id="call_contract_tampered_task_0001",
        )
    assert mismatch.value.reason_code == "tool_contract_mismatch"


def test_issue_grant_refuses_catalog_contract_forgery(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    for overrides, field in (
        ({"tool_contract_id": "expense.forged"}, "tool_contract_id"),
        ({"tool_contract_version": "9.9.9"}, "tool_contract_version"),
        ({"tool_contract_hash": "sha256:" + "0" * 64}, "tool_contract_hash"),
    ):
        kwargs = {
            "principal": world.actors.executor,
            "decision_id": str(task.decision_id),
            "tool_contract_id": capability.tool_contract_id,
            "tool_contract_version": capability.tool_contract_version,
            "tool_contract_hash": capability.tool_contract_hash,
        }
        kwargs.update(overrides)
        with pytest.raises(GovernanceError) as denied:
            issue_grant(session, **kwargs)
        assert denied.value.reason_code == "tool_contract_mismatch"
        assert denied.value.context.get("field") == field


def test_rest_evaluate_task_uses_catalog_contract_and_blocks_when_suspended(
    session: Session, world: TaskWorld
) -> None:
    admin_id = world.org.admin.id
    task = submit_read(session, world)
    session.commit()
    capability = _capability_row(
        session,
        company_id=world.org.company.id,
        capability="expense.read@1.0.0",
    )
    actor = _trusted(world.actors.requester)

    result = operations.evaluate_task(
        session,
        actor,
        EvaluateTaskRequest(capability="expense.read@1.0.0", task_id=task.task_id),
    )
    assert result["decision_type"] == "allow"
    assert result["risk"] == capability.risk_level
    assert result["tool_contract"]["catalog_id"] == capability.tool_contract_id
    latest = session.scalar(
        select(GovernanceDecisionRecord)
        .where(GovernanceDecisionRecord.task_id == task.task_id)
        .order_by(GovernanceDecisionRecord.decision_revision.desc())
        .limit(1)
    )
    assert latest is not None
    assert latest.constraints["tool_contract"]["content_hash"] == (
        capability.tool_contract_hash
    )
    assert_decision_document(latest.document)

    suspend_capability(session, capability.id, actor_id=admin_id, reason="manual")
    session.flush()
    with pytest.raises(TaskError) as denied:
        operations.evaluate_task(
            session,
            actor,
            EvaluateTaskRequest(
                capability="expense.read@1.0.0", task_id=task.task_id
            ),
        )
    assert denied.value.reason_code == "tool_contract_mismatch"


def test_rest_pre_evaluation_uses_catalog_risk_instead_of_hardcoded_value(
    session: Session, world: TaskWorld
) -> None:
    from app.governance.policies import DEFAULT_POLICY_SET_ID

    capability = "expense.pre_risky@1.0.0"
    publish_policy(
        session,
        world.org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        rules=[
            {
                "rule_id": "pre_eval_risk_rule",
                "capability": capability,
                "required_permissions": [],
                "allowed_scope_types": ["self"],
                "risk_levels": ["low"],
                "ttl_seconds": 900,
                "max_calls": 5,
                "max_runtime_seconds": 300,
            }
        ],
        hard_denies=[],
    )
    catalog_row = publish_catalog_capability(
        session,
        company_id=world.org.company.id,
        approver_employee_id=world.org.admin.id,
        capability=capability,
        risk="high",
    )
    result = operations.evaluate_task(
        session,
        _trusted(world.actors.requester),
        EvaluateTaskRequest(capability=capability),
    )
    assert result["decision_type"] == "deny"
    assert "risk_above_ceiling" in result["reason_codes"]
    assert result["risk"] == "high"
    assert result["tool_contract"]["catalog_id"] == catalog_row.tool_contract_id
