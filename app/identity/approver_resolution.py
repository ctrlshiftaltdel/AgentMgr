"""Server-side approver resolution from directory facts (ADR-011 §3.4 第 6 条).

The approver of a governed task is always resolved on the server from the
employee/company directory -- a client can never name one.  This module is the
single shared copy of that rule: B1 (:mod:`app.api.rest.operations`, unchanged
behaviour) and the B2 Nextcloud execution boundary (Issue #113) both call
:func:`resolve_approver`.

Resolution order (frozen, Issue #110/#113; identical to B1's original private
helper):

1. the actor's **manager** (``employees.manager_id``) when the manager is an
   ``active`` employee in the **same company** and is not the actor;
2. otherwise any ``active`` employee in the same company holding one of the
   existing independent-approval roles (``manager`` / ``finance_lead`` /
   ``sysadmin``), in ascending employee id order, excluding the actor;
3. otherwise ``None`` -- callers fail closed (an approval gate whose approver
   cannot be resolved is never opened; B2 rejects the call).

The actor is always excluded so self-approval cannot be constructed from the
directory; the manager lookup is company-scoped so a cross-company manager can
never become the approver.  The function performs no writes and never trusts a
caller-supplied approver: its inputs are employee/company facts only.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.principal import GovernancePrincipal, resolve_employee_principal
from app.identity.models import EmployeeRole, Role

__all__ = ["APPROVER_ROLE_NAMES", "resolve_approver"]

#: Existing directory roles that qualify an employee as an independent approver
#: when the requester has no (same-company, active) manager.
APPROVER_ROLE_NAMES: tuple[str, ...] = ("manager", "finance_lead", "sysadmin")


def resolve_approver(
    session: Session,
    *,
    employee_id: int | None,
    company_id: int | None,
) -> GovernancePrincipal | None:
    """Resolve one independent approver principal from directory facts.

    ``employee_id`` / ``company_id`` are the server-verified facts of the
    requester's identity (never client input).  Returns ``None`` when no
    eligible employee exists -- an honest fail-closed signal, never a guess.
    """
    employee = (
        session.get(Employee, employee_id) if employee_id is not None else None
    )
    if employee is not None and employee.manager_id is not None:
        manager = session.get(Employee, employee.manager_id)
        if (
            manager is not None
            and manager.status == "active"
            and manager.id != employee_id
            and company_id is not None
            and manager.company_id == company_id
        ):
            try:
                return resolve_employee_principal(session, manager.id)
            except GovernanceError:
                pass

    if company_id is None:
        return None
    conditions = [
        Employee.company_id == company_id,
        Employee.status == "active",
        Role.name.in_(APPROVER_ROLE_NAMES),
    ]
    if employee_id is not None:
        conditions.append(Employee.id != employee_id)
    rows = session.scalars(
        select(Employee.id)
        .join(EmployeeRole, EmployeeRole.employee_id == Employee.id)
        .join(Role, Role.id == EmployeeRole.role_id)
        .where(*conditions)
        .order_by(Employee.id)
    ).all()
    for candidate_id in rows:
        try:
            return resolve_employee_principal(session, candidate_id)
        except GovernanceError:
            continue
    return None
