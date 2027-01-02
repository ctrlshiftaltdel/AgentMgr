"""Member & organization lifecycle service (Issue #210).

Centralizes all platform-level member, department, and role governance rules:

* Single-member creation and batch import (with precheck & dependency ordering);
* Member editing and transfer (immutable ``employee_no``, department & manager
  cycle checks, role Separation-of-Duties enforcement);
* Safe disable (``status = 'inactive'``) with atomic revocation of active Hub
  tokens, active channel bindings, active delegations, active execution grants,
  and un-dispatched queued tasks (plus halting tasks bound to revoked tokens or
  unbound channels);
* Safe restore (``status = 'active'``) that NEVER revives previously revoked
  tokens, bindings, grants, or delegations;
* Handover & logical removal (``status = 'left'``) with mandatory reassignment
  of active/inactive direct reports, reason + ``employee_no`` confirmation, and
  no physical delete;
* Department CRUD with parent cycle detection and empty-only deletion;
* Self-protection and last-active-sysadmin protection under company-scoped row
  locks (preventing AB-BA deadlocks and TOCTOU races);
* Strict company isolation and append-only ``audit_events`` recording.

All functions only ``flush()`` on the caller's ``Session`` (except Hub token
rejection audits, which follow :mod:`app.identity.hub_tokens` semantics); the
caller owns the transaction commit/rollback boundary.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Company, Department, Employee
from app.expense.models import ExpenseClaim
from app.governance.errors import GovernanceError
from app.governance.grants import revoke_grant
from app.governance.models import ExecutionGrant, GovernanceDelegation
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal, has_permission
from app.identity.channel_routing import hash_channel_identity
from app.identity.hub_tokens import HubTokenRejectedError, revoke_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, HubToken, Role
from app.plans import upstream_connections
from app.tasks.auth_source import (
    halt_tasks_for_revoked_token,
    halt_tasks_for_unbound_channel,
)
from app.tasks.models import Task, TaskEvent, TaskLease

__all__ = [
    "BatchImportPreview",
    "BatchImportResult",
    "BatchRowPreview",
    "DisableSummary",
    "IDENTITY_MANAGE_PERMISSION",
    "MAX_BATCH_IMPORT_ROWS",
    "MemberImpact",
    "MemberLifecycleError",
    "ROLE_CONFLICT_PAIRS",
    "RemoveSummary",
    "SYSADMIN_ROLE",
    "change_member_role",
    "commit_batch_import",
    "create_department",
    "create_member",
    "delete_department",
    "disable_member",
    "get_member_impact",
    "normalize_employee_no",
    "precheck_batch_import",
    "remove_member",
    "restore_member",
    "update_department",
    "update_member",
    "validate_role_set_sod",
]

IDENTITY_MANAGE_PERMISSION: tuple[str, str, str] = ("identity", "manage", "company")

SYSADMIN_ROLE = "sysadmin"

MAX_BATCH_IMPORT_ROWS = 500

#: Separation-of-Duties (SoD) conflict pairs.
#: * ``sysadmin`` must never hold business approval / finance / warehouse roles.
#: * ``finance_operator`` and ``finance_lead`` separate maker from checker.
#: * ``auditor`` is read-only oversight and must not hold operational/admin roles.
ROLE_CONFLICT_PAIRS: tuple[tuple[str, str, str], ...] = (
    (
        "sysadmin",
        "manager",
        "职责分离冲突：系统管理员（sysadmin）不得兼任业务审批角色（manager）。",
    ),
    (
        "sysadmin",
        "finance_lead",
        "职责分离冲突：系统管理员（sysadmin）不得兼任财务主管（finance_lead）。",
    ),
    (
        "sysadmin",
        "finance_operator",
        "职责分离冲突：系统管理员（sysadmin）不得兼任财务经办（finance_operator）。",
    ),
    (
        "sysadmin",
        "warehouse",
        "职责分离冲突：系统管理员（sysadmin）不得兼任仓储角色（warehouse）。",
    ),
    (
        "finance_operator",
        "finance_lead",
        "职责分离冲突：财务经办（finance_operator）与财务主管（finance_lead）不得兼任。",
    ),
    (
        "auditor",
        "sysadmin",
        "职责分离冲突：审计员（auditor）不得兼任系统管理员（sysadmin）。",
    ),
    (
        "auditor",
        "manager",
        "职责分离冲突：审计员（auditor）不得兼任业务审批角色（manager）。",
    ),
    (
        "auditor",
        "finance_lead",
        "职责分离冲突：审计员（auditor）不得兼任财务主管（finance_lead）。",
    ),
    (
        "auditor",
        "finance_operator",
        "职责分离冲突：审计员（auditor）不得兼任财务经办（finance_operator）。",
    ),
    (
        "auditor",
        "warehouse",
        "职责分离冲突：审计员（auditor）不得兼任仓储角色（warehouse）。",
    ),
    (
        "auditor",
        "employee",
        "职责分离冲突：审计员（auditor）不得兼任普通业务操作角色（employee）。",
    ),
)

EMPLOYEE_NO_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class MemberLifecycleError(Exception):
    """Typed domain error mapped to HTTP status codes by the admin router."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 422,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details: dict[str, Any] = dict(details or {})
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class MemberImpact:
    employee_id: int
    employee_no: str
    status: str
    direct_reports: tuple[Employee, ...]
    active_token_count: int
    active_binding_count: int
    active_grant_count: int
    active_delegation_count: int
    queued_task_count: int
    pending_claim_count: int


@dataclass(frozen=True)
class DisableSummary:
    employee_id: int
    revoked_tokens: int
    revoked_bindings: int
    revoked_grants: int
    revoked_delegations: int
    cancelled_tasks: int


@dataclass(frozen=True)
class RemoveSummary:
    employee_id: int
    handover_manager_id: int | None
    reassigned_reports: int
    revoked_tokens: int
    revoked_bindings: int
    revoked_grants: int
    revoked_delegations: int
    cancelled_tasks: int


@dataclass(frozen=True)
class BatchRowPreview:
    row_number: int
    employee_no: str
    department_name: str
    manager_employee_no: str
    roles: tuple[str, ...]
    resolved_department_id: int | None
    resolved_manager_id: int | None
    manager_from_batch: bool
    errors: tuple[str, ...]

    @property
    def valid(self) -> bool:
        return len(self.errors) == 0


@dataclass(frozen=True)
class BatchImportPreview:
    rows: tuple[BatchRowPreview, ...]

    @property
    def valid_count(self) -> int:
        return sum(1 for r in self.rows if r.valid)

    @property
    def error_count(self) -> int:
        return sum(1 for r in self.rows if not r.valid)


@dataclass(frozen=True)
class BatchImportResult:
    created_ids: tuple[int, ...] = field(default_factory=tuple)
    skipped_count: int = 0


# --- Helpers ------------------------------------------------------------------


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _require_identity_manage(session: Session, principal: Principal) -> None:
    actor = session.scalar(
        select(Employee)
        .where(
            Employee.id == principal.employee_id,
            Employee.company_id == principal.company_id,
            Employee.status == "active",
        )
        .execution_options(populate_existing=True)
    )
    if actor is None:
        raise MemberLifecycleError(
            "actor_inactive",
            "操作人账号不存在、跨组织或非在职状态。",
            http_status=403,
        )
    company = session.scalar(
        select(Company)
        .where(Company.id == principal.company_id, Company.status == "active")
        .execution_options(populate_existing=True)
    )
    if company is None:
        raise MemberLifecycleError(
            "company_inactive",
            "当前组织未处于激活状态。",
            http_status=403,
        )
    if not has_permission(session, principal, *IDENTITY_MANAGE_PERMISSION):
        raise MemberLifecycleError(
            "permission_denied",
            "你无权执行成员或组织管理操作。",
            http_status=403,
        )


def _lock_company_for_write(session: Session, company_id: int) -> None:
    """Serialize member & org mutations per company to prevent deadlocks & TOCTOU."""
    locked = session.scalar(
        select(Company)
        .where(Company.id == company_id, Company.status == "active")
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if locked is None:
        raise MemberLifecycleError(
            "company_inactive",
            "当前组织未处于激活状态。",
            http_status=403,
        )


def _lock_and_verify_actor(session: Session, principal: Principal) -> None:
    """Lock company row and re-verify actor active status + permission post-lock."""
    _lock_company_for_write(session, principal.company_id)
    _require_identity_manage(session, principal)


def normalize_employee_no(raw: str) -> str:
    cleaned = (raw or "").strip()
    if not cleaned or EMPLOYEE_NO_PATTERN.fullmatch(cleaned) is None:
        raise MemberLifecycleError(
            "invalid_employee_no",
            "员工号格式无效（需 1–64 位字母、数字、点、下划线或连字符，且以字母或数字开头）。",
            http_status=422,
        )
    return cleaned


def validate_role_set_sod(role_names: Iterable[str]) -> None:
    role_set = set(role_names)
    for left, right, message in ROLE_CONFLICT_PAIRS:
        if left in role_set and right in role_set:
            raise MemberLifecycleError(
                "sod_conflict",
                message,
                http_status=409,
                details={"conflicting_roles": [left, right]},
            )


def _load_roles_by_name(session: Session, role_names: Iterable[str]) -> dict[str, Role]:
    unique_names = sorted({r.strip() for r in role_names if r and r.strip()})
    if not unique_names:
        return {}
    rows = session.scalars(select(Role).where(Role.name.in_(unique_names))).all()
    by_name = {row.name: row for row in rows}
    missing = [name for name in unique_names if name not in by_name]
    if missing:
        raise MemberLifecycleError(
            "unknown_role",
            f"无法识别的角色：{', '.join(missing)}。",
            http_status=422,
        )
    return by_name


def _employee_role_names(session: Session, employee_id: int) -> set[str]:
    stmt = (
        select(Role.name)
        .join(EmployeeRole, EmployeeRole.role_id == Role.id)
        .where(EmployeeRole.employee_id == employee_id)
    )
    return set(session.scalars(stmt).all())


def _lock_active_sysadmins(session: Session, company_id: int) -> list[int]:
    """Lock all active sysadmin employee rows in ``company_id`` and return their IDs."""
    sysadmin_role_id = session.scalar(
        select(Role.id).where(Role.name == SYSADMIN_ROLE)
    )
    if sysadmin_role_id is None:
        return []
    rows = session.scalars(
        select(Employee.id)
        .join(EmployeeRole, EmployeeRole.employee_id == Employee.id)
        .where(
            Employee.company_id == company_id,
            Employee.status == "active",
            EmployeeRole.role_id == sysadmin_role_id,
        )
        .order_by(Employee.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    return list(rows)


def _ensure_not_last_active_sysadmin(
    session: Session, company_id: int, target_employee_id: int
) -> None:
    active_admins = _lock_active_sysadmins(session, company_id)
    if target_employee_id in active_admins and len(active_admins) <= 1:
        raise MemberLifecycleError(
            "last_active_sysadmin",
            "操作被拒绝：不能停用、移除或降权组织内最后一位在职系统管理员（sysadmin）。",
            http_status=409,
        )


def _check_manager_cycle(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    candidate_manager_id: int,
) -> None:
    if candidate_manager_id == employee_id:
        raise MemberLifecycleError(
            "manager_cycle",
            "直属上级不能设为成员本人。",
            http_status=422,
        )
    visited: set[int] = {employee_id}
    cursor: int | None = candidate_manager_id
    while cursor is not None:
        if cursor in visited:
            raise MemberLifecycleError(
                "manager_cycle",
                "直属上级设置形成汇报环路，已拒绝。",
                http_status=409,
            )
        visited.add(cursor)
        parent = session.scalar(
            select(Employee.manager_id).where(
                Employee.id == cursor, Employee.company_id == company_id
            )
        )
        cursor = parent


def _check_department_cycle(
    session: Session,
    *,
    company_id: int,
    dept_id: int,
    candidate_parent_id: int,
) -> None:
    if candidate_parent_id == dept_id:
        raise MemberLifecycleError(
            "department_cycle",
            "上级部门不能设为部门自身。",
            http_status=422,
        )
    visited: set[int] = {dept_id}
    cursor: int | None = candidate_parent_id
    while cursor is not None:
        if cursor in visited:
            raise MemberLifecycleError(
                "department_cycle",
                "上级部门设置形成循环层级，已拒绝。",
                http_status=409,
            )
        visited.add(cursor)
        parent = session.scalar(
            select(Department.parent_id).where(
                Department.id == cursor, Department.company_id == company_id
            )
        )
        cursor = parent


def _validate_department(
    session: Session, company_id: int, department_id: int | None
) -> Department | None:
    if department_id is None:
        return None
    dept = session.get(Department, department_id)
    if dept is None or dept.company_id != company_id:
        raise MemberLifecycleError(
            "department_not_found",
            "所选部门不存在或不属于当前组织。",
            http_status=404,
        )
    return dept


def _validate_active_manager(
    session: Session, company_id: int, manager_id: int | None
) -> Employee | None:
    if manager_id is None:
        return None
    mgr = session.get(Employee, manager_id)
    if mgr is None or mgr.company_id != company_id:
        raise MemberLifecycleError(
            "manager_not_found",
            "所选直属上级不存在或不属于当前组织。",
            http_status=404,
        )
    if mgr.status != "active":
        raise MemberLifecycleError(
            "manager_inactive",
            "直属上级必须为在职（active）成员。",
            http_status=422,
        )
    return mgr


def _revoke_member_credentials_and_work(
    session: Session,
    *,
    principal: Principal,
    target: Employee,
    token_reason: str,
    grant_reason: str,
    request_id: str | None,
    now: datetime,
) -> tuple[int, int, int, int, int]:
    """Atomically revoke active tokens, bindings, delegations, grants, and queued tasks."""
    gov_principal = resolve_employee_principal(session, principal.employee_id)
    actor_principal_id = gov_principal.principal_id

    # 1. Revoke active Hub tokens via hub_tokens.revoke_token (bounded re-query
    #    closes rotate_token races; fails closed with 409 if rotation persists).
    revoked_token_ids: list[int] = []
    halt_token_ids: list[int] = []
    for _ in range(10):
        active_tokens = session.scalars(
            select(HubToken)
            .where(
                HubToken.company_id == target.company_id,
                HubToken.employee_id == target.id,
                HubToken.revoked_at.is_(None),
                HubToken.expires_at > now,
            )
            .order_by(HubToken.token_id)
            .execution_options(populate_existing=True)
        ).all()
        if not active_tokens:
            break
        saw_already_revoked = False
        for tok in active_tokens:
            try:
                revoke_token(
                    session,
                    principal=principal,
                    token_id=tok.token_id,
                    reason=token_reason,
                    now=now,
                    request_id=request_id,
                )
                revoked_token_ids.append(tok.token_id)
                halt_token_ids.append(tok.token_id)
            except HubTokenRejectedError as exc:
                if exc.code == "already_revoked":
                    saw_already_revoked = True
                    halt_token_ids.append(tok.token_id)
                    continue
                if exc.code == "expired":
                    continue
                raise MemberLifecycleError(
                    exc.code,
                    f"成员凭据令牌撤销失败（{exc.code}）。",
                    http_status=409,
                ) from exc
        if not saw_already_revoked:
            break
    else:
        raise MemberLifecycleError(
            "concurrent_token_rotation",
            "成员令牌正发生并发轮换，停用/移除已中止，请重试。",
            http_status=409,
        )

    session.flush()
    for tid in dict.fromkeys(halt_token_ids):
        halt_tasks_for_revoked_token(
            session, token_id=tid, actor=gov_principal, now=now
        )

    # 2. Revoke active channel bindings (salted hash via canonical channel_routing helper)
    active_bindings = session.scalars(
        select(EmployeeChannelBinding)
        .where(
            EmployeeChannelBinding.employee_id == target.id,
            EmployeeChannelBinding.status == "active",
        )
        .order_by(EmployeeChannelBinding.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    revoked_binding_ids: list[int] = []
    for binding in active_bindings:
        binding.status = "revoked"
        details: dict[str, Any] = {
            "channel_type": binding.channel_type,
            "status": "revoked",
            "reason": token_reason,
        }
        ext_hash = hash_channel_identity(
            binding.channel_type, binding.external_user_id
        )
        if ext_hash is not None:
            details["external_user_id_hash"] = ext_hash
        record_event(
            session,
            actor_id=principal.employee_id,
            action="channel_binding.unbind",
            resource_type="employee_channel_binding",
            resource_id=str(target.id),
            request_id=request_id,
            details=details,
        )
        revoked_binding_ids.append(binding.id)

    session.flush()
    # 2b. Revoke live encrypted upstream OAuth connections in the same txn
    #     (8-level order: Company -> Employee -> HubToken -> Binding -> Connection).
    connection_reason = (
        "member_removed" if token_reason == "member_removed" else "member_deactivated"
    )
    upstream_connections.revoke_live_connections_for_subject(
        session,
        company_id=target.company_id,
        employee_id=target.id,
        reason=connection_reason,
        now=now,
    )
    for bid in revoked_binding_ids:
        halt_tasks_for_unbound_channel(
            session, channel_binding_id=bid, actor=gov_principal, now=now
        )

    # 3. Revoke active governance delegations (as delegator or delegatee)
    active_delegations = session.scalars(
        select(GovernanceDelegation)
        .where(
            GovernanceDelegation.company_id == target.company_id,
            GovernanceDelegation.status == "active",
            or_(
                GovernanceDelegation.delegator_employee_id == target.id,
                GovernanceDelegation.delegatee_employee_id == target.id,
            ),
        )
        .order_by(GovernanceDelegation.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    revoked_delegations = 0
    for dlg in active_delegations:
        dlg.status = "revoked"
        dlg.revoked_at = now
        dlg.reason = grant_reason
        revoked_delegations += 1

    # 4 & 5. Preserve canonical lock order (Task -> ExecutionGrant / TaskLease)
    #        to avoid AB-BA deadlocks with app/tasks/_service/*.
    #        Step A: Read candidate active grant IDs unlocked.
    candidate_grant_ids = list(
        session.scalars(
            select(ExecutionGrant.grant_id)
            .where(
                ExecutionGrant.company_id == target.company_id,
                ExecutionGrant.subject_employee_id == target.id,
                ExecutionGrant.status == "active",
            )
            .order_by(ExecutionGrant.id)
        ).all()
    )

    #        Step B: Lock all affected Task rows first (ORDER BY Task.id FOR UPDATE).
    queued_predicate = (
        (Task.state == "queued")
        & (Task.attempt == 0)
        & or_(
            Task.requester_employee_id == target.id,
            Task.owner_employee_id == target.id,
        )
    )
    if candidate_grant_ids:
        task_filter = or_(queued_predicate, Task.grant_id.in_(candidate_grant_ids))
    else:
        task_filter = queued_predicate
    affected_tasks = session.scalars(
        select(Task)
        .where(Task.company_id == target.company_id, task_filter)
        .order_by(Task.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()

    queued_tasks = [
        t
        for t in affected_tasks
        if t.state == "queued"
        and t.attempt == 0
        and (
            t.requester_employee_id == target.id
            or t.owner_employee_id == target.id
        )
    ]

    all_grant_ids_to_check = set(candidate_grant_ids)
    for t in queued_tasks:
        if t.grant_id is not None:
            all_grant_ids_to_check.add(t.grant_id)

    #        Step C: Lock & revoke ExecutionGrant rows (ORDER BY ExecutionGrant.id).
    revoked_grant_ids: list[str] = []
    consumed_grant_set: set[str] = set()
    if all_grant_ids_to_check:
        locked_grants = session.scalars(
            select(ExecutionGrant)
            .where(
                ExecutionGrant.company_id == target.company_id,
                ExecutionGrant.grant_id.in_(all_grant_ids_to_check),
            )
            .order_by(ExecutionGrant.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        for grant in locked_grants:
            if grant.status == "consumed":
                consumed_grant_set.add(grant.grant_id)
                continue
            if grant.status != "active":
                continue
            try:
                revoke_grant(
                    session,
                    grant_id=grant.grant_id,
                    reason_code="identity_disabled",
                    principal=gov_principal,
                    now=now,
                )
                revoked_grant_ids.append(grant.grant_id)
            except GovernanceError as exc:
                if exc.reason_code == "grant_consumed":
                    consumed_grant_set.add(grant.grant_id)
                    continue
                if exc.reason_code in {"grant_expired", "grant_missing"}:
                    continue
                raise

    revoked_grant_set = set(revoked_grant_ids)

    #        Step D: Sync Task.grant_status on already-locked tasks.
    for task in affected_tasks:
        if task.grant_id is None:
            continue
        if task.grant_id in consumed_grant_set:
            task.grant_status = "consumed"
        elif task.grant_id in revoked_grant_set and task.grant_status != "consumed":
            task.grant_status = "revoked"

    #        Step E: Release leases (Task -> TaskLease) & cancel queued tasks.
    cancelled_tasks = 0
    for task in queued_tasks:
        if task.grant_id is not None:
            if task.grant_id in consumed_grant_set:
                task.grant_status = "consumed"
            elif task.grant_status != "consumed":
                task.grant_status = "revoked"

        unreleased_leases = session.scalars(
            select(TaskLease)
            .where(
                TaskLease.task_id == task.task_id,
                TaskLease.released_at.is_(None),
            )
            .order_by(TaskLease.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        for lease in unreleased_leases:
            acquired = (
                lease.acquired_at.replace(tzinfo=UTC)
                if lease.acquired_at.tzinfo is None
                else lease.acquired_at.astimezone(UTC)
            )
            lease.released_at = max(now, acquired)

        task.state = "cancelled"
        task.stop_confirmed = True
        task.completed_at = now
        task.state_revision += 1
        event_id = f"evt_{secrets.token_hex(12)}"
        task.last_event_id = event_id
        session.add(
            TaskEvent(
                task_id=task.task_id,
                event_id=event_id,
                event_type="task.cancelled",
                sequence=task.state_revision,
                from_state="queued",
                to_state="cancelled",
                actor_principal_id=actor_principal_id,
                payload={"reason": grant_reason},
            )
        )
        cancelled_tasks += 1

    session.flush()
    return (
        len(revoked_token_ids),
        len(revoked_binding_ids),
        len(revoked_grant_ids),
        revoked_delegations,
        cancelled_tasks,
    )


# --- Member Lifecycle Operations ---------------------------------------------


def create_member(
    session: Session,
    principal: Principal,
    *,
    employee_no: str,
    department_id: int | None = None,
    manager_id: int | None = None,
    role_names: Iterable[str] = (),
    request_id: str | None = None,
    _company_locked: bool = False,
) -> Employee:
    """Create a single active member in ``principal.company_id``."""
    _require_identity_manage(session, principal)
    if not _company_locked:
        _lock_and_verify_actor(session, principal)
    normalized_no = normalize_employee_no(employee_no)

    duplicate = session.scalar(
        select(Employee.id).where(
            Employee.company_id == principal.company_id,
            func.lower(Employee.employee_no) == normalized_no.lower(),
        )
    )
    if duplicate is not None:
        raise MemberLifecycleError(
            "duplicate_employee_no",
            f"员工号 {normalized_no} 在当前组织中已存在（含停用或离职记录），禁止复用。",
            http_status=409,
        )

    _validate_department(session, principal.company_id, department_id)
    _validate_active_manager(session, principal.company_id, manager_id)

    roles_by_name = _load_roles_by_name(session, role_names)
    validate_role_set_sod(roles_by_name.keys())

    employee = Employee(
        company_id=principal.company_id,
        department_id=department_id,
        manager_id=manager_id,
        employee_no=normalized_no,
        status="active",
    )
    session.add(employee)
    session.flush()

    for role_obj in roles_by_name.values():
        session.add(
            EmployeeRole(
                employee_id=employee.id,
                role_id=role_obj.id,
                granted_by=principal.employee_id,
            )
        )

    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.created",
        resource_type="employee",
        resource_id=str(employee.id),
        request_id=request_id,
        details={
            "employee_no": employee.employee_no,
            "department_id": department_id,
            "manager_id": manager_id,
            "roles": sorted(roles_by_name.keys()),
        },
    )
    session.flush()
    return employee


def _validate_batch_rows_shape(rows: list[Mapping[str, Any]]) -> None:
    if not isinstance(rows, list) or not all(isinstance(r, Mapping) for r in rows):
        raise MemberLifecycleError(
            "invalid_import_payload", "导入数据格式无效。", http_status=422
        )
    if len(rows) > MAX_BATCH_IMPORT_ROWS:
        raise MemberLifecycleError(
            "batch_too_large",
            f"单次批量导入最多支持 {MAX_BATCH_IMPORT_ROWS} 行。",
            http_status=422,
        )


def precheck_batch_import(
    session: Session,
    principal: Principal,
    *,
    rows: list[Mapping[str, Any]],
) -> BatchImportPreview:
    """Validate batch import rows without mutating the database."""
    _require_identity_manage(session, principal)
    _validate_batch_rows_shape(rows)

    existing_employees = session.scalars(
        select(Employee).where(Employee.company_id == principal.company_id)
    ).all()
    existing_by_lower = {e.employee_no.lower(): e for e in existing_employees}

    departments = session.scalars(
        select(Department).where(Department.company_id == principal.company_id)
    ).all()
    dept_ids_by_name: dict[str, list[int]] = {}
    for d in departments:
        dept_ids_by_name.setdefault(d.name.strip().lower(), []).append(d.id)

    all_roles = {r.name for r in session.scalars(select(Role)).all()}

    seen_in_batch: set[str] = set()
    # First pass: collect valid employee_nos in batch so intra-batch managers resolve.
    batch_candidates: set[str] = set()
    for raw in rows:
        emp_no = str(raw.get("employee_no") or "").strip()
        if emp_no and EMPLOYEE_NO_PATTERN.fullmatch(emp_no):
            low = emp_no.lower()
            if low not in existing_by_lower and low not in batch_candidates:
                batch_candidates.add(low)

    previews: list[BatchRowPreview] = []
    for idx, raw in enumerate(rows, start=1):
        errors: list[str] = []
        raw_no = str(raw.get("employee_no") or "").strip()
        dept_name = str(raw.get("department_name") or "").strip()
        mgr_no = str(raw.get("manager_employee_no") or "").strip()
        raw_roles = raw.get("roles") or []
        if isinstance(raw_roles, str):
            role_list = [r.strip() for r in re.split(r"[,;|]+", raw_roles) if r.strip()]
        elif isinstance(raw_roles, Iterable):
            role_list = [str(r).strip() for r in raw_roles if str(r).strip()]
        else:
            role_list = []
        unique_roles = tuple(sorted(set(role_list)))

        if not raw_no or EMPLOYEE_NO_PATTERN.fullmatch(raw_no) is None:
            errors.append("员工号为空或格式无效")
        else:
            low = raw_no.lower()
            if low in existing_by_lower:
                errors.append(
                    f"员工号 {raw_no} 已存在（状态：{existing_by_lower[low].status}）"
                )
            elif low in seen_in_batch:
                errors.append(f"员工号 {raw_no} 在本批次内重复")
            seen_in_batch.add(low)

        resolved_dept_id: int | None = None
        if dept_name:
            matched_ids = dept_ids_by_name.get(dept_name.lower(), [])
            if not matched_ids:
                errors.append(f"部门不存在：{dept_name}")
            elif len(matched_ids) > 1:
                errors.append(f"部门名称存在重名歧义：{dept_name}")
            else:
                resolved_dept_id = matched_ids[0]

        resolved_mgr_id: int | None = None
        manager_from_batch = False
        if mgr_no:
            mgr_low = mgr_no.lower()
            if raw_no and mgr_low == raw_no.lower():
                errors.append("直属上级不能是本人")
            elif mgr_low in existing_by_lower:
                mgr_emp = existing_by_lower[mgr_low]
                if mgr_emp.status != "active":
                    errors.append(f"直属上级 {mgr_no} 非在职状态")
                else:
                    resolved_mgr_id = mgr_emp.id
            elif mgr_low in batch_candidates:
                manager_from_batch = True
            else:
                errors.append(f"直属上级不存在：{mgr_no}")

        unknown_roles = [r for r in unique_roles if r not in all_roles]
        if unknown_roles:
            errors.append(f"未知角色：{', '.join(unknown_roles)}")
        else:
            try:
                validate_role_set_sod(unique_roles)
            except MemberLifecycleError as exc:
                errors.append(exc.message)

        previews.append(
            BatchRowPreview(
                row_number=idx,
                employee_no=raw_no,
                department_name=dept_name,
                manager_employee_no=mgr_no,
                roles=unique_roles,
                resolved_department_id=resolved_dept_id,
                resolved_manager_id=resolved_mgr_id,
                manager_from_batch=manager_from_batch,
                errors=tuple(errors),
            )
        )

    # Check intra-batch manager cycles among valid rows
    batch_mgr_map = {
        p.employee_no.lower(): p.manager_employee_no.lower()
        for p in previews
        if p.valid and p.manager_from_batch
    }
    if batch_mgr_map:
        updated_previews: list[BatchRowPreview] = []
        for p in previews:
            if not p.valid or not p.manager_from_batch:
                updated_previews.append(p)
                continue
            visited = {p.employee_no.lower()}
            cur = p.manager_employee_no.lower()
            has_cycle = False
            while cur in batch_mgr_map:
                if cur in visited:
                    has_cycle = True
                    break
                visited.add(cur)
                cur = batch_mgr_map[cur]
            if has_cycle:
                updated_previews.append(
                    BatchRowPreview(
                        row_number=p.row_number,
                        employee_no=p.employee_no,
                        department_name=p.department_name,
                        manager_employee_no=p.manager_employee_no,
                        roles=p.roles,
                        resolved_department_id=p.resolved_department_id,
                        resolved_manager_id=p.resolved_manager_id,
                        manager_from_batch=p.manager_from_batch,
                        errors=p.errors + ("批次内直属上级形成环路",),
                    )
                )
            else:
                updated_previews.append(p)
        previews = updated_previews

    # Fixed-point pass: invalidate any row whose intra-batch manager row is invalid
    while True:
        valid_batch_nos = {p.employee_no.lower() for p in previews if p.valid}
        changed = False
        next_previews: list[BatchRowPreview] = []
        for p in previews:
            if (
                p.valid
                and p.manager_from_batch
                and p.manager_employee_no.lower() not in valid_batch_nos
            ):
                changed = True
                next_previews.append(
                    BatchRowPreview(
                        row_number=p.row_number,
                        employee_no=p.employee_no,
                        department_name=p.department_name,
                        manager_employee_no=p.manager_employee_no,
                        roles=p.roles,
                        resolved_department_id=p.resolved_department_id,
                        resolved_manager_id=p.resolved_manager_id,
                        manager_from_batch=p.manager_from_batch,
                        errors=p.errors + ("批次内直属上级行未通过校验",),
                    )
                )
            else:
                next_previews.append(p)
        previews = next_previews
        if not changed:
            break

    return BatchImportPreview(rows=tuple(previews))


def commit_batch_import(
    session: Session,
    principal: Principal,
    *,
    rows: list[Mapping[str, Any]],
    mode: str = "all_or_nothing",
    request_id: str | None = None,
) -> BatchImportResult:
    """Commit batch-imported members inside the caller's transaction."""
    _require_identity_manage(session, principal)
    _validate_batch_rows_shape(rows)
    if mode not in {"all_or_nothing", "skip_invalid"}:
        raise MemberLifecycleError(
            "invalid_import_mode",
            "导入模式只允许 all_or_nothing 或 skip_invalid。",
            http_status=422,
        )
    _lock_and_verify_actor(session, principal)
    preview = precheck_batch_import(session, principal, rows=rows)
    if not preview.rows:
        raise MemberLifecycleError(
            "empty_import", "导入数据为空。", http_status=422
        )
    if mode == "all_or_nothing" and preview.error_count > 0:
        raise MemberLifecycleError(
            "batch_validation_failed",
            f"批量导入预检失败：共 {preview.error_count} 行存在错误，全部未写入。",
            http_status=422,
        )

    valid_rows = [r for r in preview.rows if r.valid]
    if not valid_rows:
        raise MemberLifecycleError(
            "no_valid_rows", "没有可导入的有效行。", http_status=422
        )

    # First create all valid employees without intra-batch manager_id, then link
    # intra-batch managers so creation order does not matter.
    created_by_lower: dict[str, Employee] = {}
    created_ids: list[int] = []
    for r in valid_rows:
        emp = create_member(
            session,
            principal,
            employee_no=r.employee_no,
            department_id=r.resolved_department_id,
            manager_id=r.resolved_manager_id if not r.manager_from_batch else None,
            role_names=r.roles,
            request_id=request_id,
            _company_locked=True,
        )
        created_by_lower[emp.employee_no.lower()] = emp
        created_ids.append(emp.id)

    for r in valid_rows:
        if r.manager_from_batch:
            emp = created_by_lower[r.employee_no.lower()]
            mgr = created_by_lower.get(r.manager_employee_no.lower())
            if mgr is None:
                raise MemberLifecycleError(
                    "manager_not_found",
                    f"批次内直属上级 {r.manager_employee_no} 未被导入。",
                    http_status=422,
                )
            _check_manager_cycle(
                session,
                company_id=principal.company_id,
                employee_id=emp.id,
                candidate_manager_id=mgr.id,
            )
            emp.manager_id = mgr.id

    session.flush()
    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.batch_imported",
        resource_type="employee",
        resource_id=None,
        request_id=request_id,
        details={
            "mode": mode,
            "created_count": len(created_ids),
            "skipped_count": preview.error_count,
            "created_employee_ids": created_ids,
        },
    )
    session.flush()
    return BatchImportResult(
        created_ids=tuple(created_ids),
        skipped_count=preview.error_count,
    )


def update_member(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    department_id: int | None,
    manager_id: int | None,
    role_names: Iterable[str] | None = None,
    request_id: str | None = None,
) -> Employee:
    """Update department, manager, and optionally roles for an existing member."""
    _require_identity_manage(session, principal)
    _lock_and_verify_actor(session, principal)
    target = session.scalar(
        select(Employee)
        .where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
        )
    if target.status == "left":
        raise MemberLifecycleError(
            "member_already_left",
            "已离职（left）成员不可编辑或转岗。",
            http_status=409,
        )

    _validate_department(session, principal.company_id, department_id)
    if manager_id is not None:
        _validate_active_manager(session, principal.company_id, manager_id)
        _check_manager_cycle(
            session,
            company_id=principal.company_id,
            employee_id=target.id,
            candidate_manager_id=manager_id,
        )

    old_dept = target.department_id
    old_mgr = target.manager_id
    target.department_id = department_id
    target.manager_id = manager_id

    role_changes: dict[str, list[str]] = {"granted": [], "revoked": []}
    if role_names is not None:
        desired_by_name = _load_roles_by_name(session, role_names)
        desired_set = set(desired_by_name.keys())
        validate_role_set_sod(desired_set)

        current_set = _employee_role_names(session, target.id)
        to_revoke = sorted(current_set - desired_set)
        to_grant = sorted(desired_set - current_set)

        if SYSADMIN_ROLE in to_revoke:
            if target.id == principal.employee_id:
                raise MemberLifecycleError(
                    "cannot_self_demote_sysadmin",
                    "禁止撤销操作者本人的系统管理员（sysadmin）角色。",
                    http_status=409,
                )
            _ensure_not_last_active_sysadmin(
                session, principal.company_id, target.id
            )

        if to_revoke:
            revoke_roles = _load_roles_by_name(session, to_revoke)
            for name, role_obj in revoke_roles.items():
                link = session.get(EmployeeRole, (target.id, role_obj.id))
                if link is not None:
                    session.delete(link)
                record_event(
                    session,
                    actor_id=principal.employee_id,
                    action="identity.role_revoke",
                    resource_type="employee_role",
                    resource_id=str(target.id),
                    request_id=request_id,
                    details={"role": name, "change": "revoke"},
                )
            role_changes["revoked"] = to_revoke

        if to_grant:
            for name in to_grant:
                role_obj = desired_by_name[name]
                if session.get(EmployeeRole, (target.id, role_obj.id)) is None:
                    session.add(
                        EmployeeRole(
                            employee_id=target.id,
                            role_id=role_obj.id,
                            granted_by=principal.employee_id,
                        )
                    )
                record_event(
                    session,
                    actor_id=principal.employee_id,
                    action="identity.role_grant",
                    resource_type="employee_role",
                    resource_id=str(target.id),
                    request_id=request_id,
                    details={"role": name, "change": "grant"},
                )
            role_changes["granted"] = to_grant

    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.updated",
        resource_type="employee",
        resource_id=str(target.id),
        request_id=request_id,
        details={
            "from_department_id": old_dept,
            "to_department_id": department_id,
            "from_manager_id": old_mgr,
            "to_manager_id": manager_id,
            "roles_granted": role_changes["granted"],
            "roles_revoked": role_changes["revoked"],
        },
    )
    session.flush()
    return target


def change_member_role(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    role_name: str,
    action: str,
    request_id: str | None = None,
) -> None:
    """Grant or revoke a single role with SoD and last-sysadmin protection."""
    _require_identity_manage(session, principal)
    if action not in {"grant", "revoke"}:
        raise MemberLifecycleError(
            "invalid_role_action", "允许的操作只有 grant 与 revoke。", http_status=422
        )

    _lock_and_verify_actor(session, principal)
    target = session.scalar(
        select(Employee)
        .where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标员工不存在或不属于当前公司。", http_status=404
        )
    if target.status == "left":
        raise MemberLifecycleError(
            "member_already_left",
            "已离职（left）成员不可变更角色。",
            http_status=409,
        )

    role_obj = session.scalar(select(Role).where(Role.name == role_name))
    if role_obj is None:
        raise MemberLifecycleError(
            "unknown_role", "请求的角色不在权限目录中。", http_status=422
        )

    current_roles = _employee_role_names(session, target.id)
    if action == "grant":
        validate_role_set_sod(current_roles | {role_name})
        existing = session.get(EmployeeRole, (employee_id, role_obj.id))
        if existing is None:
            session.add(
                EmployeeRole(
                    employee_id=employee_id,
                    role_id=role_obj.id,
                    granted_by=principal.employee_id,
                )
            )
    else:
        if role_name == SYSADMIN_ROLE and role_name in current_roles:
            if target.id == principal.employee_id:
                raise MemberLifecycleError(
                    "cannot_self_demote_sysadmin",
                    "禁止撤销操作者本人的系统管理员（sysadmin）角色。",
                    http_status=409,
                )
            _ensure_not_last_active_sysadmin(
                session, principal.company_id, target.id
            )
        existing = session.get(EmployeeRole, (employee_id, role_obj.id))
        if existing is not None:
            session.delete(existing)

    record_event(
        session,
        actor_id=principal.employee_id,
        action=f"identity.role_{action}",
        resource_type="employee_role",
        resource_id=str(employee_id),
        request_id=request_id,
        details={"role": role_name, "change": action},
    )
    session.flush()


def get_member_impact(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    now: datetime | None = None,
) -> MemberImpact:
    """Inspect active dependencies before disabling or removing a member."""
    _require_identity_manage(session, principal)
    current = _utcnow(now)
    target = session.scalar(
        select(Employee).where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
        )

    direct_reports = tuple(
        session.scalars(
            select(Employee)
            .where(
                Employee.company_id == principal.company_id,
                Employee.manager_id == target.id,
                Employee.status != "left",
            )
            .order_by(Employee.id)
        ).all()
    )
    active_token_count = (
        session.scalar(
            select(func.count())
            .select_from(HubToken)
            .where(
                HubToken.company_id == principal.company_id,
                HubToken.employee_id == target.id,
                HubToken.revoked_at.is_(None),
                HubToken.expires_at > current,
            )
        )
        or 0
    )
    active_binding_count = (
        session.scalar(
            select(func.count())
            .select_from(EmployeeChannelBinding)
            .where(
                EmployeeChannelBinding.employee_id == target.id,
                EmployeeChannelBinding.status == "active",
            )
        )
        or 0
    )
    active_grant_count = (
        session.scalar(
            select(func.count())
            .select_from(ExecutionGrant)
            .where(
                ExecutionGrant.company_id == principal.company_id,
                ExecutionGrant.subject_employee_id == target.id,
                ExecutionGrant.status == "active",
            )
        )
        or 0
    )
    active_delegation_count = (
        session.scalar(
            select(func.count())
            .select_from(GovernanceDelegation)
            .where(
                GovernanceDelegation.company_id == principal.company_id,
                GovernanceDelegation.status == "active",
                or_(
                    GovernanceDelegation.delegator_employee_id == target.id,
                    GovernanceDelegation.delegatee_employee_id == target.id,
                ),
            )
        )
        or 0
    )
    queued_task_count = (
        session.scalar(
            select(func.count())
            .select_from(Task)
            .where(
                Task.company_id == principal.company_id,
                Task.state == "queued",
                Task.attempt == 0,
                or_(
                    Task.requester_employee_id == target.id,
                    Task.owner_employee_id == target.id,
                ),
            )
        )
        or 0
    )
    pending_claim_count = (
        session.scalar(
            select(func.count())
            .select_from(ExpenseClaim)
            .where(
                ExpenseClaim.employee_id == target.id,
                ExpenseClaim.status == "submitted",
            )
        )
        or 0
    )
    return MemberImpact(
        employee_id=target.id,
        employee_no=target.employee_no,
        status=target.status,
        direct_reports=direct_reports,
        active_token_count=int(active_token_count),
        active_binding_count=int(active_binding_count),
        active_grant_count=int(active_grant_count),
        active_delegation_count=int(active_delegation_count),
        queued_task_count=int(queued_task_count),
        pending_claim_count=int(pending_claim_count),
    )


def disable_member(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    reason: str = "",
    request_id: str | None = None,
    now: datetime | None = None,
) -> DisableSummary:
    """Disable an active member and atomically revoke credentials & queued work."""
    _require_identity_manage(session, principal)
    current = _utcnow(now)
    if employee_id == principal.employee_id:
        raise MemberLifecycleError(
            "cannot_disable_self",
            "禁止停用当前登录的操作者本人账号。",
            http_status=409,
        )

    _lock_and_verify_actor(session, principal)
    target = session.scalar(
        select(Employee)
        .where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
        )
    if target.status == "left":
        raise MemberLifecycleError(
            "member_already_left", "已离职（left）成员不可再次停用。", http_status=409
        )
    if target.status == "inactive":
        raise MemberLifecycleError(
            "member_already_inactive", "该成员已处于停用（inactive）状态。", http_status=409
        )

    _ensure_not_last_active_sysadmin(session, principal.company_id, target.id)

    target.status = "inactive"
    session.flush()

    (
        revoked_tokens,
        revoked_bindings,
        revoked_grants,
        revoked_delegations,
        cancelled_tasks,
    ) = _revoke_member_credentials_and_work(
        session,
        principal=principal,
        target=target,
        token_reason="member_disabled",
        grant_reason="member_disabled",
        request_id=request_id,
        now=current,
    )

    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.disabled",
        resource_type="employee",
        resource_id=str(target.id),
        request_id=request_id,
        details={
            "employee_no": target.employee_no,
            "reason": (reason or "").strip()[:200],
            "revoked_tokens": revoked_tokens,
            "revoked_bindings": revoked_bindings,
            "revoked_grants": revoked_grants,
            "revoked_delegations": revoked_delegations,
            "cancelled_tasks": cancelled_tasks,
        },
    )
    session.flush()
    return DisableSummary(
        employee_id=target.id,
        revoked_tokens=revoked_tokens,
        revoked_bindings=revoked_bindings,
        revoked_grants=revoked_grants,
        revoked_delegations=revoked_delegations,
        cancelled_tasks=cancelled_tasks,
    )


def restore_member(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    reason: str = "",
    request_id: str | None = None,
) -> Employee:
    """Restore an ``inactive`` member to ``active`` WITHOUT reviving credentials."""
    _require_identity_manage(session, principal)
    _lock_and_verify_actor(session, principal)
    target = session.scalar(
        select(Employee)
        .where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
        )
    if target.status == "left":
        raise MemberLifecycleError(
            "cannot_restore_left",
            "已离职（left）成员不可恢复；如需重新入职请以新员工号创建。",
            http_status=409,
        )
    if target.status == "active":
        raise MemberLifecycleError(
            "already_active", "该成员已处于在职（active）状态。", http_status=409
        )

    target.status = "active"
    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.restored",
        resource_type="employee",
        resource_id=str(target.id),
        request_id=request_id,
        details={
            "employee_no": target.employee_no,
            "reason": (reason or "").strip()[:200],
            "credentials_revived": False,
        },
    )
    session.flush()
    return target


def remove_member(
    session: Session,
    principal: Principal,
    employee_id: int,
    *,
    confirm_employee_no: str,
    reason: str,
    handover_manager_id: int | None = None,
    request_id: str | None = None,
    now: datetime | None = None,
) -> RemoveSummary:
    """Hand over direct reports and logically remove member (``status = 'left'``)."""
    _require_identity_manage(session, principal)
    current = _utcnow(now)

    if employee_id == principal.employee_id:
        raise MemberLifecycleError(
            "cannot_remove_self",
            "禁止离职移除当前登录的操作者本人账号。",
            http_status=409,
        )

    cleaned_reason = (reason or "").strip()
    if not cleaned_reason:
        raise MemberLifecycleError(
            "reason_required", "离职移除必须填写原因说明。", http_status=422
        )

    _lock_and_verify_actor(session, principal)
    target = session.scalar(
        select(Employee)
        .where(
            Employee.id == employee_id,
            Employee.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if target is None:
        raise MemberLifecycleError(
            "member_not_found", "目标成员不存在或不属于当前组织。", http_status=404
        )
    if target.status == "left":
        raise MemberLifecycleError(
            "member_already_left", "该成员已处于离职（left）状态。", http_status=409
        )

    if (confirm_employee_no or "").strip() != target.employee_no:
        raise MemberLifecycleError(
            "confirm_mismatch",
            f"二次确认失败：请输入准确的员工号 {target.employee_no}。",
            http_status=422,
        )

    _ensure_not_last_active_sysadmin(session, principal.company_id, target.id)

    direct_reports = session.scalars(
        select(Employee)
        .where(
            Employee.company_id == principal.company_id,
            Employee.manager_id == target.id,
            Employee.status != "left",
        )
        .order_by(Employee.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()

    effective_handover_manager_id: int | None = None
    reassigned_reports = 0
    if direct_reports:
        if handover_manager_id is None:
            raise MemberLifecycleError(
                "handover_required",
                f"该成员仍有 {len(direct_reports)} 名直属下属，必须先指定在职接任主管完成移交。",
                http_status=422,
            )
        if handover_manager_id == target.id:
            raise MemberLifecycleError(
                "invalid_handover_manager",
                "接任主管不能是被移除成员本人。",
                http_status=422,
            )
        _validate_active_manager(session, principal.company_id, handover_manager_id)
        effective_handover_manager_id = handover_manager_id

        inherited_manager_id: int | None = None
        if target.manager_id is not None:
            target_mgr = session.get(Employee, target.manager_id)
            if (
                target_mgr is not None
                and target_mgr.company_id == principal.company_id
                and target_mgr.status == "active"
            ):
                inherited_manager_id = target_mgr.id

        for report in direct_reports:
            if report.id == handover_manager_id:
                report.manager_id = (
                    inherited_manager_id
                    if inherited_manager_id != report.id
                    else None
                )
            else:
                _check_manager_cycle(
                    session,
                    company_id=principal.company_id,
                    employee_id=report.id,
                    candidate_manager_id=handover_manager_id,
                )
                report.manager_id = handover_manager_id
            reassigned_reports += 1

    target.status = "left"
    session.flush()

    (
        revoked_tokens,
        revoked_bindings,
        revoked_grants,
        revoked_delegations,
        cancelled_tasks,
    ) = _revoke_member_credentials_and_work(
        session,
        principal=principal,
        target=target,
        token_reason="member_removed",
        grant_reason="member_removed",
        request_id=request_id,
        now=current,
    )

    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.member.removed",
        resource_type="employee",
        resource_id=str(target.id),
        request_id=request_id,
        details={
            "employee_no": target.employee_no,
            "reason": cleaned_reason[:200],
            "handover_manager_id": effective_handover_manager_id,
            "reassigned_reports": reassigned_reports,
            "revoked_tokens": revoked_tokens,
            "revoked_bindings": revoked_bindings,
            "revoked_grants": revoked_grants,
            "revoked_delegations": revoked_delegations,
            "cancelled_tasks": cancelled_tasks,
        },
    )
    session.flush()
    return RemoveSummary(
        employee_id=target.id,
        handover_manager_id=effective_handover_manager_id,
        reassigned_reports=reassigned_reports,
        revoked_tokens=revoked_tokens,
        revoked_bindings=revoked_bindings,
        revoked_grants=revoked_grants,
        revoked_delegations=revoked_delegations,
        cancelled_tasks=cancelled_tasks,
    )


# --- Department CRUD ----------------------------------------------------------


def create_department(
    session: Session,
    principal: Principal,
    *,
    name: str,
    parent_id: int | None = None,
    request_id: str | None = None,
) -> Department:
    """Create a department inside ``principal.company_id``."""
    _require_identity_manage(session, principal)
    cleaned_name = (name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise MemberLifecycleError(
            "invalid_department_name",
            "部门名称不能为空且不超过 100 个字符。",
            http_status=422,
        )
    _lock_and_verify_actor(session, principal)
    _validate_department(session, principal.company_id, parent_id)

    duplicate_stmt = select(Department.id).where(
        Department.company_id == principal.company_id,
        Department.name == cleaned_name,
    )
    if parent_id is None:
        duplicate_stmt = duplicate_stmt.where(Department.parent_id.is_(None))
    else:
        duplicate_stmt = duplicate_stmt.where(Department.parent_id == parent_id)
    if session.scalar(duplicate_stmt) is not None:
        raise MemberLifecycleError(
            "duplicate_department",
            f"同级目录下已存在名为「{cleaned_name}」的部门。",
            http_status=409,
        )

    dept = Department(
        company_id=principal.company_id,
        parent_id=parent_id,
        name=cleaned_name,
    )
    session.add(dept)
    session.flush()
    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.department.created",
        resource_type="department",
        resource_id=str(dept.id),
        request_id=request_id,
        details={"name": cleaned_name, "parent_id": parent_id},
    )
    session.flush()
    return dept


def update_department(
    session: Session,
    principal: Principal,
    dept_id: int,
    *,
    name: str,
    parent_id: int | None = None,
    request_id: str | None = None,
) -> Department:
    """Rename or reparent a department with cycle detection."""
    _require_identity_manage(session, principal)
    cleaned_name = (name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise MemberLifecycleError(
            "invalid_department_name",
            "部门名称不能为空且不超过 100 个字符。",
            http_status=422,
        )
    _lock_and_verify_actor(session, principal)
    dept = session.scalar(
        select(Department)
        .where(
            Department.id == dept_id,
            Department.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if dept is None:
        raise MemberLifecycleError(
            "department_not_found", "目标部门不存在或不属于当前组织。", http_status=404
        )
    if parent_id is not None:
        _validate_department(session, principal.company_id, parent_id)
        _check_department_cycle(
            session,
            company_id=principal.company_id,
            dept_id=dept.id,
            candidate_parent_id=parent_id,
        )

    duplicate_stmt = select(Department.id).where(
        Department.company_id == principal.company_id,
        Department.name == cleaned_name,
        Department.id != dept.id,
    )
    if parent_id is None:
        duplicate_stmt = duplicate_stmt.where(Department.parent_id.is_(None))
    else:
        duplicate_stmt = duplicate_stmt.where(Department.parent_id == parent_id)
    if session.scalar(duplicate_stmt) is not None:
        raise MemberLifecycleError(
            "duplicate_department",
            f"同级目录下已存在名为「{cleaned_name}」的部门。",
            http_status=409,
        )

    old_name = dept.name
    old_parent = dept.parent_id
    dept.name = cleaned_name
    dept.parent_id = parent_id
    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.department.updated",
        resource_type="department",
        resource_id=str(dept.id),
        request_id=request_id,
        details={
            "from_name": old_name,
            "to_name": cleaned_name,
            "from_parent_id": old_parent,
            "to_parent_id": parent_id,
        },
    )
    session.flush()
    return dept


def delete_department(
    session: Session,
    principal: Principal,
    dept_id: int,
    *,
    request_id: str | None = None,
) -> None:
    """Delete an empty department (0 members of any status and 0 child departments)."""
    _require_identity_manage(session, principal)
    _lock_and_verify_actor(session, principal)
    dept = session.scalar(
        select(Department)
        .where(
            Department.id == dept_id,
            Department.company_id == principal.company_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if dept is None:
        raise MemberLifecycleError(
            "department_not_found", "目标部门不存在或不属于当前组织。", http_status=404
        )

    member_count = (
        session.scalar(
            select(func.count())
            .select_from(Employee)
            .where(Employee.department_id == dept.id)
        )
        or 0
    )
    if member_count > 0:
        raise MemberLifecycleError(
            "department_not_empty",
            f"该部门仍关联 {member_count} 名成员记录（含停用/离职），禁止删除。",
            http_status=409,
        )

    child_count = (
        session.scalar(
            select(func.count())
            .select_from(Department)
            .where(Department.parent_id == dept.id)
        )
        or 0
    )
    if child_count > 0:
        raise MemberLifecycleError(
            "department_has_children",
            f"该部门下仍有 {child_count} 个子部门，请先移出或删除子部门。",
            http_status=409,
        )

    dept_name = dept.name
    session.delete(dept)
    record_event(
        session,
        actor_id=principal.employee_id,
        action="identity.department.deleted",
        resource_type="department",
        resource_id=str(dept_id),
        request_id=request_id,
        details={"name": dept_name},
    )
    session.flush()
