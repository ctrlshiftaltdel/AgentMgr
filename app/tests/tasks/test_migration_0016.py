"""Migration 0016: deterministic company backfill, isolation, and rollback."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from alembic import command
from sqlalchemy import inspect, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernanceDelegation,
    GovernancePolicyVersion,
    ServiceIdentity,
)
from app.governance.principal import principal_ref
from app.tasks.models import Task
from app.tests.governance.helpers import alembic_config
from app.tests.tasks.conftest import reset_task_state

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
SHA_A = "sha256:" + "a" * 64
SHA_B = "sha256:" + "b" * 64
SHA_C = "sha256:" + "c" * 64
SHA_D = "sha256:" + "d" * 64


def _company(session: Session, name: str) -> Company:
    company = Company(name=name)
    session.add(company)
    session.flush()
    return company


def _employee(session: Session, company: Company, number: str) -> Employee:
    employee = Employee(company_id=company.id, employee_no=number, status="active")
    session.add(employee)
    session.flush()
    return employee


def _task(
    *,
    task_id: str,
    key: str,
    requester_employee: Employee | None,
    owner_employee: Employee | None,
    executor_employee: Employee | None,
    requester_principal: str | None = None,
    owner_principal: str | None = None,
    owner_account_status: str = "active",
) -> Task:
    requester_principal = requester_principal or (
        principal_ref("prin", requester_employee.id)
        if requester_employee is not None
        else "prin_9999"
    )
    owner_principal = owner_principal or (
        principal_ref("prin", owner_employee.id)
        if owner_employee is not None
        else "prin_9999"
    )
    executor_principal = (
        principal_ref("prin", executor_employee.id)
        if executor_employee is not None
        else "prin_9999"
    )
    return Task(
        task_id=task_id,
        idempotency_key=key,
        request_hash=SHA_A,
        correlation_id="corr_mig_0001",
        requester_principal_id=requester_principal,
        requester_employee_id=(
            requester_employee.id if requester_employee is not None else None
        ),
        owner_principal_id=owner_principal,
        owner_employee_id=(
            owner_employee.id if owner_employee is not None else None
        ),
        owner_account_status=owner_account_status,
        assignee_principal_id=executor_principal,
        executor_principal_id=executor_principal,
        executor_employee_id=(
            executor_employee.id if executor_employee is not None else None
        ),
        summary="migration fixture",
        goal={},
        execution_mode="advisory",
        resource_scope={},
        requested_capabilities=["expense.read@1.0.0"],
        payload={},
        payload_hash=SHA_B,
        record_completeness="complete",
    )


def _policy(
    session: Session,
    *,
    policy_set_id: str,
    created_by: Employee | None,
) -> GovernancePolicyVersion:
    return GovernancePolicyVersion(
        policy_set_id=policy_set_id,
        version="1.0.0",
        status="draft",
        document={},
        content_hash=SHA_C,
        created_by_employee_id=created_by.id if created_by is not None else None,
    )


def _decision(
    session: Session,
    *,
    decision_id: str,
    task_id: str | None,
    principal_id: str,
    principal_type: str = "person",
) -> GovernanceDecisionRecord:
    return GovernanceDecisionRecord(
        decision_id=decision_id,
        decision_revision=1,
        decision_hash=SHA_C,
        decision_purpose="initial_execution",
        correlation_id="corr_mig_0001",
        task_id=task_id,
        task_revision=1 if task_id is not None else None,
        principal_type=principal_type,
        principal_id=principal_id,
        decision_type="allow",
        reason_codes=["policy_allowed"],
        policy_set_id="polset_mig_dec_0001",
        policy_version="1.0.0",
        policy_content_hash=SHA_D,
        constraints={},
        document={},
        request_hash=SHA_A,
        evaluated_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


def _grant(
    session: Session,
    *,
    grant_id: str,
    key: str,
    decision_id: str,
    task: Task,
    subject_id: str,
    subject_employee_id: int | None,
) -> ExecutionGrant:
    return ExecutionGrant(
        grant_id=grant_id,
        idempotency_key=key,
        decision_id=decision_id,
        decision_revision=1,
        decision_hash=SHA_C,
        decision_purpose="initial_execution",
        decision_type="allow",
        decision_evaluated_at=NOW,
        decision_expires_at=NOW + timedelta(hours=1),
        correlation_id="corr_mig_0001",
        task_id=task.task_id,
        task_revision=1,
        task_idempotency_key=task.idempotency_key,
        subject_type="person",
        subject_id=subject_id,
        subject_employee_id=subject_employee_id,
        execution_mode="advisory",
        capabilities=["expense.read@1.0.0"],
        resource_scope={},
        policy_set_id="polset_mig_dec_0001",
        policy_version="1.0.0",
        policy_content_hash=SHA_D,
        tool_contract_version="1.0.0",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        budget={"max_calls": 1},
        usage={},
        consumption_mode="single_use",
        status="active",
        usable=True,
    )


def _company_columns(engine: Engine) -> dict[str, bool]:
    tables = (
        "service_identities",
        "governance_delegations",
        "governance_policy_versions",
        "governance_decisions",
        "execution_grants",
        "tasks",
    )
    return {
        table: "company_id"
        in {column["name"] for column in inspect(engine).get_columns(table)}
        for table in tables
    }


def _index_names(engine: Engine, table: str) -> set[str]:
    return {index["name"] for index in inspect(engine).get_indexes(table)}


def test_0016_backfills_deterministically_isolates_conflicts_and_rolls_back(
    engine: Engine,
) -> None:
    config = alembic_config()
    reset_task_state(engine)
    try:
        with Session(engine) as session:
            company_a = _company(session, "Migration Co A")
            company_b = _company(session, "Migration Co B")
            employee_a = _employee(session, company_a, "MIG-A-1")
            employee_b = _employee(session, company_b, "MIG-B-1")

            service_a = ServiceIdentity(
                name="svc-mig-a", owner_employee_id=employee_a.id, status="active"
            )
            service_b = ServiceIdentity(
                name="svc-mig-b", owner_employee_id=employee_b.id, status="active"
            )
            session.add_all([service_a, service_b])
            session.flush()

            policy_a = _policy(
                session,
                policy_set_id="polset_mig_scope_a",
                created_by=employee_a,
            )
            policy_orphan = _policy(
                session,
                policy_set_id="polset_mig_scope_orphan",
                created_by=None,
            )
            session.add_all([policy_a, policy_orphan])

            session.add_all(
                [
                    GovernanceDelegation(
                        delegation_id="dlg_mig_same_0001",
                        delegator_employee_id=employee_a.id,
                        delegatee_employee_id=employee_a.id,
                        capabilities=[],
                        resource_scope={},
                        policy_version="1.0.0",
                        starts_at=NOW,
                        expires_at=NOW + timedelta(hours=1),
                        status="active",
                    ),
                    GovernanceDelegation(
                        delegation_id="dlg_mig_service_0001",
                        delegator_employee_id=employee_a.id,
                        delegatee_service_identity_id=service_a.id,
                        capabilities=[],
                        resource_scope={},
                        policy_version="1.0.0",
                        starts_at=NOW,
                        expires_at=NOW + timedelta(hours=1),
                        status="active",
                    ),
                    GovernanceDelegation(
                        delegation_id="dlg_mig_conflict_0001",
                        delegator_employee_id=employee_a.id,
                        delegatee_employee_id=employee_b.id,
                        capabilities=[],
                        resource_scope={},
                        policy_version="1.0.0",
                        starts_at=NOW,
                        expires_at=NOW + timedelta(hours=1),
                        status="active",
                    ),
                ]
            )

            task_a = _task(
                task_id="task_mig_scope_a",
                key="idem_mig_scope_a",
                requester_employee=employee_a,
                owner_employee=employee_a,
                executor_employee=employee_a,
            )
            task_conflict = _task(
                task_id="task_mig_scope_x",
                key="idem_mig_scope_x",
                requester_employee=employee_a,
                owner_employee=employee_b,
                executor_employee=employee_a,
            )
            task_service = _task(
                task_id="task_mig_scope_s",
                key="idem_mig_scope_s",
                requester_employee=None,
                owner_employee=employee_a,
                executor_employee=employee_a,
                requester_principal=principal_ref("svc", service_a.id),
            )
            task_orphan = _task(
                task_id="task_mig_scope_o",
                key="idem_mig_scope_o",
                requester_employee=None,
                owner_employee=None,
                executor_employee=None,
                owner_account_status="unknown",
            )
            task_b = _task(
                task_id="task_mig_scope_b",
                key="idem_mig_scope_b",
                requester_employee=employee_b,
                owner_employee=employee_b,
                executor_employee=employee_b,
            )
            session.add_all(
                [task_a, task_conflict, task_service, task_orphan, task_b]
            )
            session.flush()

            decision_a = _decision(
                session,
                decision_id="gdec_mig_scope_a",
                task_id=task_a.task_id,
                principal_id=principal_ref("prin", employee_a.id),
            )
            decision_conflict = _decision(
                session,
                decision_id="gdec_mig_scope_x",
                task_id=task_a.task_id,
                principal_id=principal_ref("prin", employee_b.id),
            )
            decision_b = _decision(
                session,
                decision_id="gdec_mig_scope_b",
                task_id=None,
                principal_id=principal_ref("prin", employee_b.id),
            )
            decision_service = _decision(
                session,
                decision_id="gdec_mig_scope_s",
                task_id=None,
                principal_id=principal_ref("svc", service_a.id),
                principal_type="service",
            )
            decision_isolated_task = _decision(
                session,
                decision_id="gdec_mig_scope_o",
                task_id=task_conflict.task_id,
                principal_id=principal_ref("prin", employee_a.id),
            )
            decision_for_b_task = _decision(
                session,
                decision_id="gdec_mig_scope_bb",
                task_id=task_b.task_id,
                principal_id=principal_ref("prin", employee_b.id),
            )
            session.add_all(
                [
                    decision_a,
                    decision_conflict,
                    decision_b,
                    decision_service,
                    decision_isolated_task,
                    decision_for_b_task,
                ]
            )
            session.flush()

            session.add_all(
                [
                    _grant(
                        session,
                        grant_id="grnt_mig_scope_a",
                        key="idem_mig_grant_a",
                        decision_id=decision_a.decision_id,
                        task=task_a,
                        subject_id=principal_ref("prin", employee_a.id),
                        subject_employee_id=employee_a.id,
                    ),
                    _grant(
                        session,
                        grant_id="grnt_mig_scope_x",
                        key="idem_mig_grant_x",
                        decision_id=decision_a.decision_id,
                        task=task_a,
                        subject_id=principal_ref("prin", employee_b.id),
                        subject_employee_id=employee_b.id,
                    ),
                    _grant(
                        session,
                        grant_id="grnt_mig_scope_b",
                        key="idem_mig_grant_b",
                        decision_id=decision_for_b_task.decision_id,
                        task=task_b,
                        subject_id=principal_ref("prin", employee_b.id),
                        subject_employee_id=employee_b.id,
                    ),
                    _grant(
                        session,
                        grant_id="grnt_mig_scope_o",
                        key="idem_mig_grant_o",
                        decision_id=decision_isolated_task.decision_id,
                        task=task_conflict,
                        subject_id=principal_ref("prin", employee_a.id),
                        subject_employee_id=employee_a.id,
                    ),
                ]
            )
            session.commit()
            service_a_id = service_a.id
            service_b_id = service_b.id
            policy_a_id = policy_a.id
            policy_orphan_id = policy_orphan.id
            del (
                company_a,
                company_b,
                employee_a,
                employee_b,
                service_a,
                service_b,
                policy_a,
                policy_orphan,
                task_a,
                task_conflict,
                task_service,
                task_orphan,
                task_b,
                decision_a,
                decision_conflict,
                decision_b,
                decision_service,
                decision_isolated_task,
                decision_for_b_task,
            )

        assert all(_company_columns(engine).values())

        command.downgrade(config, "0015_task_lifecycle")
        assert not any(_company_columns(engine).values())
        downgraded_indexes = _index_names(engine, "governance_policy_versions")
        assert "uq_governance_policy_versions_published_policy_set" in downgraded_indexes
        assert (
            "uq_governance_policy_versions_company_published_policy_set"
            not in downgraded_indexes
        )

        command.upgrade(config, "head")
        assert all(_company_columns(engine).values())
        upgraded_indexes = _index_names(engine, "governance_policy_versions")
        assert (
            "uq_governance_policy_versions_company_published_policy_set"
            in upgraded_indexes
        )
        assert "uq_governance_policy_versions_published_policy_set" not in upgraded_indexes

        with Session(engine) as session:
            tasks = {
                row.task_id: row.company_id
                for row in session.scalars(select(Task)).all()
            }
            # Re-read company ids through the company rows created above.
            companies = {
                row.name: row.id for row in session.scalars(select(Company)).all()
            }
            company_a_id = companies["Migration Co A"]
            company_b_id = companies["Migration Co B"]
            assert tasks == {
                "task_mig_scope_a": company_a_id,
                "task_mig_scope_x": None,
                "task_mig_scope_s": company_a_id,
                "task_mig_scope_o": None,
                "task_mig_scope_b": company_b_id,
            }

            services = {
                row.id: row.company_id
                for row in session.scalars(select(ServiceIdentity)).all()
            }
            assert services == {
                service_a_id: company_a_id,
                service_b_id: company_b_id,
            }

            policies = {
                row.id: row.company_id
                for row in session.scalars(select(GovernancePolicyVersion)).all()
            }
            assert policies[policy_a_id] == company_a_id
            assert policies[policy_orphan_id] is None

            delegations = {
                row.delegation_id: row.company_id
                for row in session.scalars(select(GovernanceDelegation)).all()
            }
            assert delegations == {
                "dlg_mig_same_0001": company_a_id,
                "dlg_mig_service_0001": company_a_id,
                "dlg_mig_conflict_0001": None,
            }

            decisions = {
                row.decision_id: row.company_id
                for row in session.scalars(select(GovernanceDecisionRecord)).all()
            }
            assert decisions == {
                "gdec_mig_scope_a": company_a_id,
                "gdec_mig_scope_x": None,
                "gdec_mig_scope_b": company_b_id,
                "gdec_mig_scope_s": company_a_id,
                "gdec_mig_scope_o": None,
                "gdec_mig_scope_bb": company_b_id,
            }

            grants = {
                row.grant_id: row.company_id
                for row in session.scalars(select(ExecutionGrant)).all()
            }
            assert grants == {
                "grnt_mig_scope_a": company_a_id,
                "grnt_mig_scope_x": None,
                "grnt_mig_scope_b": company_b_id,
                "grnt_mig_scope_o": None,
            }
    finally:
        command.upgrade(config, "head")
        reset_task_state(engine)
