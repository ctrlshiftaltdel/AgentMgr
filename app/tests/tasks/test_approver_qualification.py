"""P1A-3: approver resolution removes sysadmin fallback and enforces qualification."""

from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

import pytest

from app.db.models.organization import Company, Employee
from app.governance.principal import resolve_employee_principal
from app.identity.approver_resolution import resolve_approver
from app.identity.authorization import employee_has_business_approval_authority
from app.identity.models import EmployeeRole, Role
from app.tasks import service as task_service
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.governance.helpers import make_org
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import (
    GATED_CAPABILITY,
    pending_confirmation,
    submit_gated,
)


def _new_employee(session: Session, company_id: int, employee_no: str) -> Employee:
    row = Employee(company_id=company_id, employee_no=employee_no)
    session.add(row)
    session.flush()
    return row


def test_qualified_direct_manager_then_qualified_fallback_then_fail_closed(
    session: Session, world: TaskWorld
) -> None:
    employee = world.org.employee
    manager = world.org.manager
    finance = world.org.finance
    admin = world.org.admin

    # A qualified same-company direct manager is selected first.
    employee.manager_id = manager.id
    session.flush()
    assert resolve_approver(
        session,
        employee_id=employee.id,
        company_id=employee.company_id,
        capability=GATED_CAPABILITY,
    ).principal_id == resolve_employee_principal(
        session, employee_id=manager.id
    ).principal_id

    # A sysadmin-only direct manager is not qualified: skip it and choose the
    # deterministically first qualified same-company fallback (manager role id
    # precedes finance_lead in the fixture).
    employee.manager_id = admin.id
    session.flush()
    resolved = resolve_approver(
        session,
        employee_id=employee.id,
        company_id=employee.company_id,
        capability=GATED_CAPABILITY,
    )
    assert resolved is not None
    assert resolved.employee_id == manager.id
    assert resolved.employee_id != admin.id

    # Deactivating the fallback leaves finance_lead as the only qualified one.
    manager.status = "inactive"
    session.flush()
    resolved = resolve_approver(
        session,
        employee_id=employee.id,
        company_id=employee.company_id,
        capability=GATED_CAPABILITY,
    )
    assert resolved is not None and resolved.employee_id == finance.id

    # No qualified active candidate -> honest fail closed (None).
    finance.status = "inactive"
    session.flush()
    assert (
        resolve_approver(
            session,
            employee_id=employee.id,
            company_id=employee.company_id,
            capability=GATED_CAPABILITY,
        )
        is None
    )


def test_capability_and_policy_context_select_the_approval_domain(
    session: Session, world: TaskWorld
) -> None:
    employee = world.org.employee
    manager = world.org.manager
    finance = world.org.finance
    employee.manager_id = manager.id
    session.flush()

    # expense domain accepts either approve/team (manager) or finance_review.
    expense = resolve_approver(
        session,
        employee_id=employee.id,
        company_id=employee.company_id,
        capability=GATED_CAPABILITY,
    )
    assert expense is not None and expense.employee_id == manager.id

    # invoice/payment domains require the finance review authority, so a
    # manager-only approver is skipped in favour of finance_lead.
    for capability in ("invoice.read@1.0.0", "payment.execute@1.0.0"):
        resolved = resolve_approver(
            session,
            employee_id=employee.id,
            company_id=employee.company_id,
            capability=capability,
        )
        assert resolved is not None and resolved.employee_id == finance.id

    # Capability may also arrive through policy context.
    via_context = resolve_approver(
        session,
        employee_id=employee.id,
        company_id=employee.company_id,
        policy_context={"rule": {"capability": "invoice.read@1.0.0"}},
    )
    assert via_context is not None and via_context.employee_id == finance.id


def test_sysadmin_and_auditor_never_qualify_and_cross_company_is_rejected(
    session: Session, world: TaskWorld
) -> None:
    admin = world.org.admin
    auditor = world.org.auditor
    manager = world.org.manager
    finance = world.org.finance

    assert not employee_has_business_approval_authority(
        session, admin.id, capability=GATED_CAPABILITY
    )
    assert not employee_has_business_approval_authority(
        session, auditor.id, capability=GATED_CAPABILITY
    )
    assert employee_has_business_approval_authority(
        session, manager.id, capability=GATED_CAPABILITY
    )
    assert employee_has_business_approval_authority(
        session, finance.id, capability=GATED_CAPABILITY
    )

    requester = _new_employee(
        session, world.org.company.id, "E-p1a3-unqualified-manager"
    )
    requester.manager_id = admin.id  # sysadmin-only manager
    manager.status = "inactive"
    finance.status = "inactive"
    session.flush()
    assert (
        resolve_approver(
            session,
            employee_id=requester.id,
            company_id=requester.company_id,
            capability=GATED_CAPABILITY,
        )
        is None
    )

    # Cross-company manager and candidate rows can never be selected.
    other = make_org(session)
    requester.manager_id = other.manager.id
    session.flush()
    assert (
        resolve_approver(
            session,
            employee_id=requester.id,
            company_id=requester.company_id,
            capability=GATED_CAPABILITY,
        )
        is None
    )
    # The other company's own requester still resolves its own manager.
    other_employee = other.employee
    other_employee.manager_id = other.manager.id
    session.flush()
    resolved_other = resolve_approver(
        session,
        employee_id=other.employee.id,
        company_id=other.company.id,
        capability=GATED_CAPABILITY,
    )
    assert resolved_other is not None
    assert resolved_other.employee_id == other.manager.id


def test_submit_task_rejects_unqualified_configured_approver(
    session: Session, world: TaskWorld
) -> None:
    admin = resolve_employee_principal(session, employee_id=world.org.admin.id)
    key = "idem_p1a3_sysadmin_approver"
    with pytest.raises(TaskError) as excinfo:
        submit_gated(session, world, key=key, approver=admin)
    assert excinfo.value.reason_code == "task_approver_unresolved"
    assert (
        session.scalar(select(Task).where(Task.idempotency_key == key)) is None
    )


def test_record_approval_rejects_role_revoked_after_submission(
    session: Session, world: TaskWorld
) -> None:
    task = submit_gated(session, world, key="idem_p1a3_revoked_approver")
    session.flush()
    confirmation = pending_confirmation(session, task)
    task_service.confirm_task(
        session,
        task_id=task.task_id,
        actor=world.actors.requester,
        confirmation_id=confirmation.confirmation_id,
    )
    session.flush()
    assert task.state == "awaiting_approval"

    # Revoke the configured approver's business approval role after the task
    # was submitted and before the approval is recorded.
    finance_role = session.scalar(
        select(Role).where(Role.name == "finance_lead")
    )
    assert finance_role is not None
    session.execute(
        delete(EmployeeRole).where(
            EmployeeRole.employee_id == world.org.finance.id,
            EmployeeRole.role_id == finance_role.id,
        )
    )
    session.flush()

    with pytest.raises(TaskError) as excinfo:
        task_service.record_approval(
            session,
            task_id=task.task_id,
            actor=world.actors.approver,
            decision="approve",
        )
    assert excinfo.value.reason_code == "task_approver_unresolved"
    session.refresh(task)
    assert task.state == "awaiting_approval"
    assert task.approval_ref is None or task.approval_ref.get("decision") != "approved"
