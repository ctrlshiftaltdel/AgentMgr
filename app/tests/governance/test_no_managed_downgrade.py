"""Integration regression tests for P1B-3: no managed-execution downgrade.

Verifies ADR-013 invariants against real PostgreSQL tables, service catalog
entries, PDP, Grant store, PEP, task submission/retry and worker claim paths.
"""

from __future__ import annotations

from collections.abc import Iterator
import copy
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.rest import operations as rest_operations
from app.api.rest.models import Goal, ResourceScope, SubmitTaskRequest
from app.api.rest.principal import TrustedActor
from app.audit.models import AuditEvent
from app.identity.authorization import Principal
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.errors import GovernanceError
from app.governance.grants import get_grant, grant_document, issue_grant
from app.governance.managed_guard import check_no_managed_downgrade
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.pdp import EvaluationRequest, evaluate
from app.governance.pep import enforce_tool_call
from app.governance.policies import DEFAULT_POLICY_SET_ID, create_draft, publish
from app.governance.principal import (
    resolve_employee_principal,
    resolve_service_principal,
)
from app.governance.service import check_no_managed_downgrade as facade_check
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.conftest import (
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
    Org,
    PolicyContext,
    make_service_identity,
    policy_document,
    publish_policy,
    scope,
)
from app.tests.tasks.helpers import (
    EVIDENCE_REF,
    dispatch_and_run,
    goal,
)

MANAGED_CAPABILITY = "managed.task@1.0.0"
EXPENSE_READ = "expense.read@1.0.0"


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    """Isolated session cleaned with TRUNCATE to satisfy FK and audit triggers."""
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _publish_mcp_capability(
    session: Session,
    *,
    company_id: int,
    approver_employee_id: int,
    capability: str = MANAGED_CAPABILITY,
    service_key: str = "managed_mcp_alt",
) -> dict[str, str]:
    """Publish a real ``mcp_streamable_http`` catalog capability for testing."""
    resolver = FakeResolver()
    service = register_service(
        session,
        service_declaration(
            service_key=service_key,
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
            endpoint_url="https://api.example.com/v1",
        ),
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
    tool_contract_id, tool_contract_version = capability.rsplit("@", 1)
    cap_row = register_capability(
        session,
        service_id=service.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=capability_declaration(
            risk={"level": "low", "side_effects": ["read_only"]},
            tool_mapping={
                "hub_tool_name": f"alt.{tool_contract_id.replace('.', '_')}",
                "upstream_tool_name": tool_contract_id.replace(".", "_"),
                "mapping_version": "1.0.0",
            },
        ),
        actor_id=approver_employee_id,
    )
    cap_row = verify_capability(
        session, cap_row.id, actor_id=approver_employee_id, resolver=resolver
    )
    cap_row = publish_capability(
        session,
        cap_row.id,
        approver_employee_id=approver_employee_id,
        company_ids=[company_id],
        expected_contract_hash=cap_row.tool_contract_hash,
    )
    return {
        "service_key": service.service_key,
        "tool_contract_id": cap_row.tool_contract_id,
        "tool_contract_version": cap_row.tool_contract_version,
        "tool_contract_hash": cap_row.tool_contract_hash,
    }


def _publish_policy_version(
    session: Session,
    org: Org,
    *,
    policy_set_id: str,
    version: str,
    rules: list[dict],
) -> None:
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    doc = policy_document(
        policy_set_id=policy_set_id,
        version=version,
        rules=rules,
    )
    draft = create_draft(session, doc, principal=admin)
    publish(session, draft.id, principal=admin)


def _setup_managed_world(
    session: Session,
    org: Org,
    *,
    policy_set_id: str | None = None,
) -> tuple[PolicyContext, dict[str, str]]:
    policy = publish_policy(session, org, policy_set_id=policy_set_id)
    contract = _publish_mcp_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
    )
    return policy, contract


def _managed_decision(
    session: Session,
    org: Org,
    policy: PolicyContext,
    contract: dict[str, str],
    *,
    task_id: str = "task_managed_p1b3_0001",
    execution_mode: str = "advisory",
):
    principal = resolve_employee_principal(session, employee_id=org.employee.id)
    return evaluate(
        session,
        EvaluationRequest(
            principal=principal,
            capability=MANAGED_CAPABILITY,
            task_id=task_id,
            task_revision=1,
            task_idempotency_key="idem_managed_p1b3_0001",
            resource_scope=scope(),
            execution_mode=execution_mode,
            risk="low",
            tool_contract_id=contract["tool_contract_id"],
            tool_contract_version=contract["tool_contract_version"],
            tool_contract_hash=contract["tool_contract_hash"],
            policy_set_id=policy.policy_set_id,
        ),
    )


def _last_audit(session: Session, action: str) -> AuditEvent | None:
    return session.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == action)
        .order_by(AuditEvent.id.desc())
        .limit(1)
    )


def test_same_name_mcp_tool_cannot_downgrade_managed_requirement(
    session: Session, org: Org
) -> None:
    policy, contract = _setup_managed_world(session, org)
    principal = resolve_employee_principal(session, employee_id=org.employee.id)

    decision = _managed_decision(session, org, policy, contract)
    assert decision.decision_type == "managed_execution_required"
    assert decision.constraints["execution_mode"] == "managed_execution"

    for target_mode in ("advisory", "governed_resource_access"):
        with pytest.raises(GovernanceError) as exc_info:
            check_no_managed_downgrade(
                session,
                company_id=org.company.id,
                capability=MANAGED_CAPABILITY,
                policy_set_id=policy.policy_set_id,
                decision_id=decision.decision_id,
                target_execution_mode=target_mode,
                service_driver_kind="mcp_streamable_http",
            )
        assert exc_info.value.reason_code == "execution_mode_mismatch"
        assert (
            exc_info.value.context.get("reason")
            == "managed_execution_downgrade_forbidden"
        )

    with pytest.raises(GovernanceError) as exc_info:
        facade_check(
            session,
            company_id=org.company.id,
            capability=MANAGED_CAPABILITY,
            policy_set_id=policy.policy_set_id,
            decision_id=decision.decision_id,
            service_driver_kind="mcp_streamable_http",
        )
    assert exc_info.value.reason_code == "runtime_capability_unverified"
    assert (
        exc_info.value.context.get("reason")
        == "managed_execution_downgrade_forbidden"
    )

    for requested_mode in ("advisory", "governed_resource_access"):
        with pytest.raises(GovernanceError) as exc_info:
            issue_grant(
                session,
                principal=principal,
                decision=decision,
                execution_mode=requested_mode,
            )
        assert exc_info.value.reason_code == "execution_mode_mismatch"
        assert (
            exc_info.value.context.get("reason")
            == "managed_execution_downgrade_forbidden"
        )

    grant = issue_grant(
        session,
        principal=principal,
        decision=decision,
        execution_mode="managed_execution",
    )

    for requested_mode in ("advisory", "governed_resource_access"):
        with pytest.raises(GovernanceError) as exc_info:
            enforce_tool_call(
                session,
                grant_id=grant.grant_id,
                principal=principal,
                task_id=grant.task_id,
                task_revision=grant.task_revision,
                task_idempotency_key=grant.task_idempotency_key,
                capability=MANAGED_CAPABILITY,
                call_id="call_managed_downgrade_1",
                resource_scope=scope(),
                tool_contract_id=contract["tool_contract_id"],
                tool_contract_version=contract["tool_contract_version"],
                tool_contract_hash=contract["tool_contract_hash"],
                execution_mode=requested_mode,
            )
        assert exc_info.value.reason_code == "execution_mode_mismatch"
        assert (
            exc_info.value.context.get("reason")
            == "managed_execution_downgrade_forbidden"
        )
        denied = _last_audit(session, "governance.pep.denied")
        assert denied is not None
        assert denied.details["reason_code"] == "execution_mode_mismatch"

    for driver in ("mcp_streamable_http", "http_template"):
        with pytest.raises(GovernanceError) as exc_info:
            enforce_tool_call(
                session,
                grant_id=grant.grant_id,
                principal=principal,
                task_id=grant.task_id,
                task_revision=grant.task_revision,
                task_idempotency_key=grant.task_idempotency_key,
                capability=MANAGED_CAPABILITY,
                call_id="call_managed_driver_1",
                resource_scope=scope(),
                tool_contract_id=contract["tool_contract_id"],
                tool_contract_version=contract["tool_contract_version"],
                tool_contract_hash=contract["tool_contract_hash"],
                execution_mode="managed_execution",
                dispatch_driver_kind=driver,
            )
        assert exc_info.value.reason_code == "runtime_capability_unverified"
        assert (
            exc_info.value.context.get("reason")
            == "managed_execution_downgrade_forbidden"
        )


def test_task_submit_and_b1_submit_refuse_managed_downgrade(
    session: Session, org: Org
) -> None:
    policy, _contract = _setup_managed_world(
        session, org, policy_set_id=DEFAULT_POLICY_SET_ID
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)

    for idx, mode in enumerate(("advisory", "governed_resource_access"), start=1):
        with pytest.raises(TaskError) as exc_info:
            task_service.submit_task(
                session,
                requester=requester,
                owner=owner,
                executor=requester,
                idempotency_key=f"idem_submit_downgrade_{idx}",
                goal=goal(summary=f"Managed downgrade attempt {idx}"),
                resource_scope=scope(),
                requested_capabilities=[MANAGED_CAPABILITY],
                policy_set_id=policy.policy_set_id,
                execution_mode=mode,
            )
        assert exc_info.value.reason_code == "execution_mode_mismatch"
        assert (
            exc_info.value.context.get("reason")
            == "managed_execution_downgrade_forbidden"
        )
        task = session.scalar(
            select(Task).where(
                Task.idempotency_key == f"idem_submit_downgrade_{idx}"
            )
        )
        assert task is not None
        assert task.state == "needs_human"
        assert task.grant_id is None

    # Unverified managed submission is refused without issuing a Grant.
    with pytest.raises(TaskError) as exc_info:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_submit_unverified_managed",
            goal=goal(summary="Managed unverified attempt"),
            resource_scope=scope(),
            requested_capabilities=[MANAGED_CAPABILITY],
            policy_set_id=policy.policy_set_id,
            execution_mode="managed_execution",
            runtime_capabilities_verified=False,
        )
    assert exc_info.value.reason_code == "runtime_capability_unverified"
    unverified_task = session.scalar(
        select(Task).where(
            Task.idempotency_key == "idem_submit_unverified_managed"
        )
    )
    assert unverified_task is not None
    assert unverified_task.state == "needs_human"
    assert unverified_task.grant_id is None

    # B1 operations.submit_task rolls back its savepoint and audits rejection.
    actor = TrustedActor(
        identity=Principal(employee_id=org.employee.id, company_id=org.company.id),
        governance=requester,
    )
    b1_req = SubmitTaskRequest(
        idempotency_key="idem_b1_managed_downgrade",
        goal=Goal(
            summary="B1 managed downgrade attempt",
            completion_criteria=goal()["completion_criteria"],
            out_of_scope=["No payment execution."],
        ),
        resource_scope=ResourceScope(**scope()),
        requested_capabilities=[MANAGED_CAPABILITY],
    )
    with pytest.raises(TaskError) as exc_info:
        rest_operations.submit_task(session, actor, b1_req)
    assert exc_info.value.reason_code == "execution_mode_mismatch"
    assert (
        session.scalar(
            select(Task).where(
                Task.idempotency_key == "idem_b1_managed_downgrade"
            )
        )
        is None
    )
    rejected_audit = _last_audit(session, "governance.task.submission_rejected")
    assert rejected_audit is not None
    assert rejected_audit.details["reason_code"] == "execution_mode_mismatch"


def test_retry_refuses_downgrade_when_policy_tightens_to_managed(
    session: Session, org: Org
) -> None:
    policy = publish_policy(session, org)
    _publish_mcp_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=EXPENSE_READ,
        service_key="expense_read_service",
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_retry_policy_tighten",
        goal=goal(summary="Read expense before policy tightening"),
        resource_scope=scope(),
        requested_capabilities=[EXPENSE_READ],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    session.commit()

    # Fake a minimal TaskWorld-like namespace for dispatch_and_run helper.
    class _Actors:
        def __init__(self) -> None:
            self.executor = requester

    class _World:
        def __init__(self) -> None:
            self.actors = _Actors()

    fencing = dispatch_and_run(session, _World(), task)  # type: ignore[arg-type]
    task_service.record_attempt_result(
        session,
        task_id=task.task_id,
        actor=requester,
        worker_id="worker-1",
        fencing_token=fencing,
        outcome="failed",
        error_code="transient_error",
        evidence_refs=[EVIDENCE_REF],
        side_effects_reconciled=True,
        side_effect_conclusion="NONE",
        stop_confirmed=True,
    )
    session.flush()
    old_grant_id = task.grant_id

    # Tighten active policy so expense.read@1.0.0 now requires managed_execution.
    tightened_rules = copy.deepcopy(DEFAULT_RULES)
    for rule in tightened_rules:
        if rule["capability"] == EXPENSE_READ:
            rule["requires_managed_execution"] = True
    _publish_policy_version(
        session,
        org,
        policy_set_id=policy.policy_set_id,
        version="2.0.0",
        rules=tightened_rules,
    )

    # Retrying against the retired policy version fails closed first.
    with pytest.raises(TaskError) as retired_exc:
        task_service.retry_task(
            session,
            task_id=task.task_id,
            actor=owner,
            action_safely_retryable=True,
        )
    assert retired_exc.value.reason_code == "task_retry_requires_fresh_authorization"

    # Re-targeting the task to the tightened policy version refuses downgrade.
    task.policy_version = "2.0.0"
    session.flush()
    with pytest.raises(TaskError) as exc_info:
        task_service.retry_task(
            session,
            task_id=task.task_id,
            actor=owner,
            action_safely_retryable=True,
        )
    assert exc_info.value.reason_code == "execution_mode_mismatch"
    assert (
        exc_info.value.context.get("reason")
        == "managed_execution_downgrade_forbidden"
    )
    session.refresh(task)
    assert task.grant_id == old_grant_id
    active_grants = list(
        session.scalars(
            select(ExecutionGrant).where(
                ExecutionGrant.task_id == task.task_id,
                ExecutionGrant.status == "active",
            )
        )
    )
    assert active_grants == []


def test_historical_managed_records_readable_and_replacement_requires_new_policy(
    session: Session, org: Org
) -> None:
    policy, contract = _setup_managed_world(session, org)
    principal = resolve_employee_principal(session, employee_id=org.employee.id)

    old_decision = _managed_decision(session, org, policy, contract)
    old_grant = issue_grant(
        session,
        principal=principal,
        decision=old_decision,
        execution_mode="managed_execution",
    )

    # Historical decision & grant remain fully readable.
    stored_decision = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == old_decision.decision_id
        )
    )
    assert stored_decision is not None
    assert stored_decision.decision_type == "managed_execution_required"
    reloaded_grant = get_grant(session, old_grant.grant_id)
    assert reloaded_grant is not None
    doc = grant_document(reloaded_grant)
    assert doc["execution_mode"] == "managed_execution"
    assert doc["grant_id"] == old_grant.grant_id

    # Publish a new policy version explicitly replacing the managed requirement
    # for the verified & approved catalog service.
    migrated_rules = copy.deepcopy(DEFAULT_RULES)
    for rule in migrated_rules:
        if rule["capability"] == MANAGED_CAPABILITY:
            rule["requires_managed_execution"] = False
    _publish_policy_version(
        session,
        org,
        policy_set_id=policy.policy_set_id,
        version="2.0.0",
        rules=migrated_rules,
    )

    # Pre-dispatch check now permits the approved governed service under policy v2.
    check_no_managed_downgrade(
        session,
        company_id=org.company.id,
        capability=MANAGED_CAPABILITY,
        policy_set_id=policy.policy_set_id,
        target_execution_mode="governed_resource_access",
        service_driver_kind="mcp_streamable_http",
    )

    # The old managed_execution_required Grant STILL cannot be downgraded.
    with pytest.raises(GovernanceError) as exc_info:
        enforce_tool_call(
            session,
            grant_id=old_grant.grant_id,
            principal=principal,
            task_id=old_grant.task_id,
            task_revision=old_grant.task_revision,
            task_idempotency_key=old_grant.task_idempotency_key,
            capability=MANAGED_CAPABILITY,
            call_id="call_old_managed_grant",
            resource_scope=scope(),
            tool_contract_id=contract["tool_contract_id"],
            tool_contract_version=contract["tool_contract_version"],
            tool_contract_hash=contract["tool_contract_hash"],
            execution_mode="governed_resource_access",
            dispatch_driver_kind="mcp_streamable_http",
        )
    assert exc_info.value.reason_code == "execution_mode_mismatch"

    # A fresh decision + fresh Grant under policy v2 succeeds on the approved service.
    new_decision = _managed_decision(
        session,
        org,
        policy,
        contract,
        task_id="task_managed_p1b3_0002",
        execution_mode="governed_resource_access",
    )
    assert new_decision.decision_type == "allow"
    assert new_decision.constraints["execution_mode"] == "governed_resource_access"
    new_grant = issue_grant(
        session,
        principal=principal,
        decision=new_decision,
        execution_mode="governed_resource_access",
    )
    result = enforce_tool_call(
        session,
        grant_id=new_grant.grant_id,
        principal=principal,
        task_id=new_grant.task_id,
        task_revision=new_grant.task_revision,
        task_idempotency_key=new_grant.task_idempotency_key,
        capability=MANAGED_CAPABILITY,
        call_id="call_migrated_service_1",
        resource_scope=scope(),
        tool_contract_id=contract["tool_contract_id"],
        tool_contract_version=contract["tool_contract_version"],
        tool_contract_hash=contract["tool_contract_hash"],
        execution_mode="governed_resource_access",
        dispatch_driver_kind="mcp_streamable_http",
    )
    assert result.grant.grant_id == new_grant.grant_id


def test_worker_claim_skips_inconsistent_downgraded_task(
    session: Session, org: Org
) -> None:
    policy, contract = _setup_managed_world(session, org)
    identity = make_service_identity(session, owner=org.admin)
    service = resolve_service_principal(session, identity.id)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=service,
        idempotency_key="idem_worker_skip_downgrade",
        goal=goal(summary="Worker skip inconsistent managed row"),
        resource_scope=scope(),
        requested_capabilities=[MANAGED_CAPABILITY],
        policy_set_id=policy.policy_set_id,
        execution_mode="managed_execution",
        runtime_capabilities_verified=True,
    )
    # Simulate a corrupted/downgraded row left in queued with mismatched mode.
    task.execution_mode = "advisory"
    assert task.decision_type == "managed_execution_required"
    session.flush()
    assert contract["tool_contract_id"] == "managed.task"

    claimed = worker.claim_task(
        session,
        worker_id="worker-advisory-1",
        actor=requester,
        execution_mode="advisory",
    )
    assert claimed is None
    assert datetime.now(UTC) is not None


def test_check_no_managed_downgrade_rejects_retired_policy_version_without_decision(
    session: Session, org: Org
) -> None:
    policy_set_id = "polset_p1b3_retired_ver"
    v1_rules = copy.deepcopy(DEFAULT_RULES)
    for rule in v1_rules:
        if rule["capability"] == MANAGED_CAPABILITY:
            rule["requires_managed_execution"] = False
    _publish_policy_version(
        session,
        org,
        policy_set_id=policy_set_id,
        version="1.0.0",
        rules=v1_rules,
    )
    v2_rules = copy.deepcopy(DEFAULT_RULES)
    for rule in v2_rules:
        if rule["capability"] == MANAGED_CAPABILITY:
            rule["requires_managed_execution"] = True
    _publish_policy_version(
        session,
        org,
        policy_set_id=policy_set_id,
        version="2.0.0",
        rules=v2_rules,
    )

    with pytest.raises(GovernanceError) as exc_info:
        check_no_managed_downgrade(
            session,
            company_id=org.company.id,
            capability=MANAGED_CAPABILITY,
            policy_set_id=policy_set_id,
            policy_version="1.0.0",
            decision_id=None,
            service_driver_kind="mcp_streamable_http",
        )
    assert exc_info.value.reason_code == "policy_version_invalid"
    assert (
        exc_info.value.context.get("reason")
        == "managed_guard_policy_not_active"
    )


def test_worker_claim_window_not_starved_by_inconsistent_managed_row(
    session: Session, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy, _contract = _setup_managed_world(session, org)
    _publish_mcp_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        service_key="svc_advisory_read_180",
        capability="expense.read@1.0.0",
    )
    identity = make_service_identity(session, owner=org.admin)
    service = resolve_service_principal(session, identity.id)
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)

    bad_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=service,
        idempotency_key="idem_worker_starve_bad",
        goal=goal(summary="Older inconsistent managed row"),
        resource_scope=scope(),
        requested_capabilities=[MANAGED_CAPABILITY],
        policy_set_id=policy.policy_set_id,
        execution_mode="managed_execution",
        runtime_capabilities_verified=True,
    )
    bad_task.execution_mode = "advisory"
    assert bad_task.decision_type == "managed_execution_required"

    good_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_worker_starve_good",
        goal=goal(summary="Newer valid advisory row"),
        resource_scope=scope(),
        requested_capabilities=["expense.read@1.0.0"],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    session.flush()
    monkeypatch.setattr(worker, "CLAIM_SCAN_LIMIT", 1)

    claimed = worker.claim_task(
        session,
        worker_id="worker-advisory-window",
        actor=requester,
        execution_mode="advisory",
    )
    assert claimed is not None
    assert claimed.task.task_id == good_task.task_id
