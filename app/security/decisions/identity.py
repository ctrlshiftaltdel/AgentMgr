"""Hub independent human decision identity refs and eligibility checks (Issue #174).

Uses ``chan_hub_<binding_id>`` for Hub-authenticated web confirmations so that:
* It satisfies PDP's frozen regex ``^chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$``;
* It is structurally disjoint from Nextcloud B2's ``chan_nc_<binding_id>``,
  making cross-domain confirmation satisfaction impossible in either direction.
"""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.governance.errors import GovernanceError
from app.governance.principal import GovernancePrincipal, resolve_employee_principal
from app.identity.authorization import Principal, has_business_approval_authority
from app.identity.models import EmployeeChannelBinding
from app.tasks.models import Task, TaskConfirmation

__all__ = [
    "HUB_CHANNEL_REF_PATTERN",
    "HUB_CHANNEL_REF_PREFIX",
    "PDP_CHANNEL_REF_PATTERN",
    "REASON_ACTOR_NOT_ELIGIBLE",
    "REASON_COMPANY_SCOPE_MISMATCH",
    "REASON_COMPANY_SCOPE_MISSING",
    "REASON_CONFIRMATION_IDENTITY_MISMATCH",
    "hub_approval_eligibility",
    "hub_channel_identity_ref_for_binding",
    "hub_company_scope_denial",
    "hub_confirmation_binding_denial",
    "hub_confirmation_eligibility",
    "hub_question_channel_binding_denial",
    "hub_task_access_denial",
    "parse_hub_channel_identity_ref",
    "resolve_hub_human_binding",
    "resolve_hub_human_principal",
]

HUB_CHANNEL_REF_PREFIX = "chan_hub_"
HUB_CHANNEL_REF_PATTERN = re.compile(r"^chan_hub_([1-9][0-9]{0,18})$")
PDP_CHANNEL_REF_PATTERN = re.compile(r"^chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")

REASON_ACTOR_NOT_ELIGIBLE = "actor_not_eligible"
REASON_CONFIRMATION_IDENTITY_MISMATCH = "task_confirmation_identity_ref_mismatch"
REASON_COMPANY_SCOPE_MISMATCH = "company_scope_mismatch"
REASON_COMPANY_SCOPE_MISSING = "company_scope_missing"


def hub_channel_identity_ref_for_binding(binding_id: int) -> str:
    """Build ``chan_hub_<binding_id>`` from an ``employee_channel_bindings.id``."""
    if isinstance(binding_id, bool) or not isinstance(binding_id, int) or binding_id <= 0:
        raise ValueError("binding_id must be a positive integer")
    ref = f"{HUB_CHANNEL_REF_PREFIX}{binding_id}"
    if not HUB_CHANNEL_REF_PATTERN.fullmatch(ref) or not PDP_CHANNEL_REF_PATTERN.fullmatch(ref):
        raise ValueError("binding_id cannot be represented as a Hub channel identity ref")
    return ref


def parse_hub_channel_identity_ref(ref: object) -> int | None:
    """Parse canonical ``chan_hub_<binding_id>``; return ``None`` for anything else."""
    if not isinstance(ref, str):
        return None
    match = HUB_CHANNEL_REF_PATTERN.fullmatch(ref)
    if match is None:
        return None
    return int(match.group(1))


def resolve_hub_human_binding(
    session: Session,
    *,
    channel_type: str,
    external_user_id: str,
    employee_id: int,
) -> EmployeeChannelBinding | None:
    """Return the unique active, verified human IdP binding for ``employee_id``."""
    if not isinstance(channel_type, str) or not channel_type or channel_type == "nextcloud":
        return None
    if not isinstance(external_user_id, str) or not external_user_id:
        return None
    rows = session.scalars(
        select(EmployeeChannelBinding)
        .where(
            EmployeeChannelBinding.channel_type == channel_type,
            EmployeeChannelBinding.external_user_id == external_user_id,
            EmployeeChannelBinding.employee_id == employee_id,
        )
        .execution_options(populate_existing=True)
    ).all()
    if len(rows) != 1:
        return None
    binding = rows[0]
    if binding.status != "active" or binding.verified_at is None:
        return None
    return binding


def resolve_hub_human_principal(
    session: Session,
    *,
    employee_id: int,
    expected_company_id: int | None = None,
    expected_principal_id: str | None = None,
) -> tuple[Principal, GovernancePrincipal] | None:
    """Resolve an active human employee + active company into ``(Principal, GovernancePrincipal)``."""
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == employee_id)
        .execution_options(populate_existing=True)
    )
    if employee is None or employee.status != "active":
        return None
    if expected_company_id is not None and employee.company_id != expected_company_id:
        return None
    company = session.scalar(
        select(Company)
        .where(Company.id == employee.company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        return None
    try:
        governance = resolve_employee_principal(
            session,
            employee_id=employee.id,
            identity_assurance="verified_session",
            principal_type="person",
        )
        governance.require_active()
    except GovernanceError:
        return None
    if governance.company_id != employee.company_id:
        return None
    if expected_principal_id is not None and governance.principal_id != expected_principal_id:
        return None
    return Principal(employee_id=employee.id, company_id=employee.company_id), governance


def hub_company_scope_denial(governance: GovernancePrincipal, task: Task) -> str | None:
    """Fail closed on NULL-company tasks or cross-company actors."""
    if task.company_id is None:
        return REASON_COMPANY_SCOPE_MISSING
    if governance.company_id is None or governance.company_id != task.company_id:
        return REASON_COMPANY_SCOPE_MISMATCH
    return None


def hub_confirmation_eligibility(governance: GovernancePrincipal, task: Task) -> str | None:
    """Verify the human actor is the requester or accountable owner in the same company."""
    denial = hub_company_scope_denial(governance, task)
    if denial is not None:
        return denial
    if governance.principal_id not in {
        task.requester_principal_id,
        task.owner_principal_id,
    }:
        return "task_confirmation_actor_invalid"
    return None


def hub_approval_eligibility(governance: GovernancePrincipal, task: Task) -> str | None:
    """Verify independent approver eligibility, SoD, and live business approval authority."""
    denial = hub_company_scope_denial(governance, task)
    if denial is not None:
        return denial
    if task.approver_employee_id is None:
        return "task_approver_unresolved"
    if governance.principal_id in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
    }:
        return "self_approval_forbidden"
    if governance.employee_id != task.approver_employee_id:
        return "separation_of_duties_violation"
    if (
        task.approver_principal_id is not None
        and governance.principal_id != task.approver_principal_id
    ):
        return "separation_of_duties_violation"
    if not governance.is_active:
        return "task_approver_unresolved"
    capability = (
        (task.requested_capabilities or [None])[0]
        if task.requested_capabilities
        else None
    )
    if not has_business_approval_authority(
        governance.effective_permissions,
        capability=capability,
    ):
        return "task_approver_unresolved"
    return None


def hub_task_access_denial(governance: GovernancePrincipal, task: Task) -> str | None:
    """Determine whether the verified human may view or act on ``task``."""
    denial = hub_company_scope_denial(governance, task)
    if denial is not None:
        return denial
    if task.state == "awaiting_confirmation":
        return hub_confirmation_eligibility(governance, task)
    if task.state == "awaiting_approval":
        return hub_approval_eligibility(governance, task)
    if governance.principal_id in {task.requester_principal_id, task.owner_principal_id}:
        return None
    if (
        task.approver_employee_id is not None
        and governance.employee_id == task.approver_employee_id
        and governance.principal_id
        not in {
            task.requester_principal_id,
            task.owner_principal_id,
            task.executor_principal_id,
        }
    ):
        return None
    return REASON_ACTOR_NOT_ELIGIBLE


def hub_confirmation_binding_denial(
    confirmation: TaskConfirmation,
    *,
    expected_ref: str,
) -> str | None:
    """Require exact match against ``{"channel": "web", "channel_identity_ref": "chan_hub_<id>"}``."""
    binding = confirmation.channel_binding
    if not isinstance(binding, dict):
        return "task_confirmation_channel_mismatch"
    if set(binding) != {"channel", "channel_identity_ref"}:
        return "task_confirmation_channel_mismatch"
    if binding.get("channel") != "web":
        return "task_confirmation_channel_mismatch"
    ref = binding.get("channel_identity_ref")
    if parse_hub_channel_identity_ref(ref) is None or ref != expected_ref:
        return REASON_CONFIRMATION_IDENTITY_MISMATCH
    return None


def hub_question_channel_binding_denial(
    channel_binding: object,
    *,
    expected_ref: str,
) -> str | None:
    """Verify an optional question channel binding matches this Hub human identity."""
    if channel_binding is None:
        return None
    if not isinstance(channel_binding, dict):
        return "clarification_channel_mismatch"
    if set(channel_binding) != {"channel", "channel_identity_ref"}:
        return "clarification_channel_mismatch"
    if channel_binding.get("channel") != "web":
        return "clarification_channel_mismatch"
    ref = channel_binding.get("channel_identity_ref")
    if parse_hub_channel_identity_ref(ref) is None or ref != expected_ref:
        return "clarification_channel_mismatch"
    return None
