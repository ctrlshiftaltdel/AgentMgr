"""Server-side approver resolution from directory facts (ADR-011 §3.4 第 6 条).

The approver of a governed task is always resolved on the server from the
employee/company directory -- a client can never name one.  This module is the
single shared copy of that rule: B1 (:mod:`app.api.rest.operations`, unchanged
behaviour) and the B2 Nextcloud execution boundary (Issue #113) both call
:func:`resolve_approver`.

Resolution order (deterministic, capability-aware):

1. the actor's **manager** (``employees.manager_id``) only when the manager is
   an ``active`` employee in the **same company**, is not the actor, and holds
   an effective business approval/review permission for the requested
   capability/domain;
2. otherwise any ``active`` employee in the same company holding a qualifying
   business approval/review permission, in ascending employee id order,
   excluding the actor;
3. otherwise ``None`` -- callers fail closed (an approval gate whose approver
   cannot be resolved is never opened; B2 rejects the call).

There is no ``sysadmin`` or ``auditor`` fallback: qualification comes from
effective permissions in the existing frozen catalog
(:func:`app.identity.authorization.employee_has_business_approval_authority`),
never from a broad role-name shortcut.  The actor is always excluded so
self-approval cannot be constructed from the directory; the manager lookup is
company-scoped so a cross-company manager can never become the approver.  The
function performs no writes and never trusts a caller-supplied approver: its
inputs are employee/company/capability facts only.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.principal import GovernancePrincipal, resolve_employee_principal
from app.identity.authorization import employee_has_business_approval_authority

__all__ = ["APPROVER_ROLE_NAMES", "resolve_approver"]

#: Retained for compatibility/documentation only.  Resolution is based on
#: effective permissions, never role names; ``sysadmin`` is deliberately absent.
APPROVER_ROLE_NAMES: tuple[str, ...] = ("manager", "finance_lead")


def _capability_from_context(
    capability: str | None,
    policy_context: Any,
    policy: Any,
) -> str | None:
    if isinstance(capability, str) and capability.strip():
        return capability
    for candidate in (policy_context, policy):
        if candidate is None:
            continue
        if isinstance(candidate, str) and candidate.strip():
            return candidate
        if isinstance(candidate, Mapping):
            for key in ("capability", "requested_capability"):
                value = candidate.get(key)
                if isinstance(value, str) and value.strip():
                    return value
            for key in ("rule", "policy_rule", "policy"):
                nested = _capability_from_context(None, candidate.get(key), None)
                if nested is not None:
                    return nested
            continue
        value = getattr(candidate, "capability", None)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _eligible_approver(
    session: Session,
    candidate: Employee | None,
    *,
    requester_employee_id: int | None,
    company_id: int,
    capability: str | None,
    excluded_employee_ids: frozenset[int],
) -> bool:
    if candidate is None:
        return False
    if candidate.id == requester_employee_id or candidate.id in excluded_employee_ids:
        return False
    if candidate.status != "active" or candidate.company_id != company_id:
        return False
    return employee_has_business_approval_authority(
        session,
        candidate.id,
        capability=capability,
        company_id=company_id,
    )


def resolve_approver(
    session: Session,
    *,
    employee_id: int | None,
    company_id: int | None,
    capability: str | None = None,
    policy_context: Any = None,
    policy: Any = None,
    exclude_employee_ids: Iterable[int] = (),
) -> GovernancePrincipal | None:
    """Resolve one independent, qualified approver from directory facts.

    ``employee_id`` / ``company_id`` are the server-verified facts of the
    requester's identity (never client input).  ``capability`` (or a policy /
    policy-context carrying it) selects the approval domain; when omitted the
    generic business approval/review permission set is required.  Returns
    ``None`` when no eligible employee exists -- an honest fail-closed signal,
    never a guess.
    """
    resolved_capability = _capability_from_context(
        capability, policy_context, policy
    )
    if company_id is None:
        return None
    excluded = frozenset(
        item for item in exclude_employee_ids if isinstance(item, int)
    )
    employee = (
        session.get(Employee, employee_id) if employee_id is not None else None
    )
    if employee is not None and employee.manager_id is not None:
        manager = session.get(Employee, employee.manager_id)
        if _eligible_approver(
            session,
            manager,
            requester_employee_id=employee_id,
            company_id=company_id,
            capability=resolved_capability,
            excluded_employee_ids=excluded,
        ):
            try:
                return resolve_employee_principal(session, manager.id)
            except GovernanceError:
                pass

    rows = session.scalars(
        select(Employee)
        .where(
            Employee.company_id == company_id,
            Employee.status == "active",
        )
        .order_by(Employee.id)
    ).all()
    for candidate in rows:
        if candidate.id == employee_id or candidate.id in excluded:
            continue
        if not _eligible_approver(
            session,
            candidate,
            requester_employee_id=employee_id,
            company_id=company_id,
            capability=resolved_capability,
            excluded_employee_ids=excluded,
        ):
            continue
        try:
            return resolve_employee_principal(session, candidate.id)
        except GovernanceError:
            continue
    return None
