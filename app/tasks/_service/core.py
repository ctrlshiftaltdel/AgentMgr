"""Core task-service primitives: constants, authority checks, leases, budgets, and transition engine."""

from __future__ import annotations

import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.grants import revoke_grant
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.policies import validate_resource_scope
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    is_system_recovery_principal,
    resolve_principal,
    verified_service_identity,
)
from app.tasks.errors import TaskError, TaskNotFound, TaskStateConflict
from app.tasks.models import (
    TASK_TERMINAL_STATES,
    Task,
    TaskAttempt,
    TaskEvent,
    TaskLease,
)
from app.tasks.state_machine import (
    AllowedTransition,
    TransitionContext,
    apply_transition,
    check_transition,
)
from app.workflow.service import enqueue_event

#: Task columns whose value makes a principal a participant.  Kept in one
#: place so list/read projections cannot drift from ``_is_participant``.
PARTICIPANT_PRINCIPAL_ATTRIBUTES: tuple[str, ...] = (
    "requester_principal_id",
    "owner_principal_id",
    "assignee_principal_id",
    "executor_principal_id",
    "approver_principal_id",
)

CONFIRMATION_TTL_SECONDS = 900

APPROVAL_TTL_SECONDS = 3600

#: Hard upper bound for a gate TTL; a caller cannot mint an effectively
#: permanent confirmation/approval.
CONFIRMATION_MAX_TTL_SECONDS = 86400

APPROVAL_MAX_TTL_SECONDS = 86400

DEFAULT_LEASE_SECONDS = 300

_EVIDENCE_NEVER_STARTED = "evidence:task_never_dispatched"

#: Closed set of execution boundaries recorded on execution facts
#: (``docs/architecture/task-state-machine.md`` §3; ADR-011 §3.4 items 3/4).
EXECUTION_BOUNDARIES: frozenset[str] = frozenset(
    {"b1_client", "b2_pep", "b3_runtime"}
)

#: Audit action for every company-scope / isolation rejection.
COMPANY_SCOPE_DENIED_ACTION = "task.company_scope.denied"

#: Operations the controlled system recovery principal may perform.  It is a
#: recovery/SLA boundary, not a general company super-user: business actions
#: (completion, cancellation, assignment, approvals, confirmations, reads) must
#: be performed by a real participant, privileged human or bound service.
SYSTEM_RECOVERY_OPERATIONS: frozenset[str] = frozenset(
    {
        "acquire_recovery_lease",
        "dispatch_deadline_exceeded",
        "escalate_task",
        "evidence_unavailable",
        "fail_task",
        "reconcile_task",
    }
)

#: Execution-fact writes the controlled system recovery principal may perform.
SYSTEM_RECOVERY_EXECUTION_OPERATIONS: frozenset[str] = frozenset(
    {
        "dispatch_deadline_exceeded",
        "record_attempt_result",
        "record_dispatch_failure",
    }
)

_ESCALATABLE_STATES = {
    "evaluated",
    "awaiting_clarification",
    "awaiting_confirmation",
    "awaiting_approval",
    "queued",
    "dispatched",
    "running",
    "cancel_requested",
}

def _utcnow() -> datetime:
    return datetime.now(UTC)

def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]

def _boundary_fields(boundary: str | None) -> dict[str, Any]:
    """Validate and return the optional ``boundary`` extra for one transition.

    B2 (#112) passes ``boundary="b2_pep"`` so the task event payload and the
    audit ``details`` carry the event producer; callers that omit it keep the
    previous shape (default behaviour unchanged).
    """
    if boundary is None:
        return {}
    if not isinstance(boundary, str) or boundary not in EXECUTION_BOUNDARIES:
        raise TaskError(
            "required_input_missing",
            "boundary must be one of the frozen execution boundaries",
            context={"field": "boundary"},
        )
    return {"boundary": boundary}

def _rfc3339(value: datetime) -> str:
    utc_value = value.astimezone(UTC)
    spec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=spec).replace("+00:00", "Z")

def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)

def _audit(
    session: Session,
    *,
    actor: GovernancePrincipal | None,
    action: str,
    task: Task,
    details: Mapping[str, Any] | None = None,
) -> None:
    record_event(
        session,
        actor_id=audit_actor_id(actor) if actor is not None else None,
        action=action,
        resource_type="task",
        resource_id=task.task_id,
        details=dict(details or {}),
    )

def _reject_terminal(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    event: str,
    target: str,
    message: str,
) -> None:
    """Audit and reject an attempted write on a terminal task."""
    _audit(
        session,
        actor=actor,
        action="task.transition.rejected",
        task=task,
        details={
            "from_state": task.state,
            "event": event,
            "to_state": target,
            "reason_code": "task_terminal_state_immutable",
        },
    )
    raise TaskError(
        "task_terminal_state_immutable",
        message,
        context={
            "task_id": task.task_id,
            "state": task.state,
            "event": event,
            "to_state": target,
        },
    )

def _load_task(
    session: Session, task_id: str, *, for_update: bool = False
) -> Task:
    stmt = select(Task).where(Task.task_id == task_id)
    if for_update:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    task = session.scalar(stmt)
    if task is None:
        raise TaskNotFound(task_id)
    return task


def _load_task_scope_in_lock_order(
    session: Session,
    task_id: str,
    *,
    now: datetime | None = None,
) -> tuple[Task, Any | None, list[Any]]:
    """Lock BusinessOperation scope -> AuthorizationSource -> Task in global DAG order."""
    from app.plans.models import BusinessOperationTask
    from app.plans.service import lock_business_operation_scope
    from app.tasks.auth_source import (
        lock_auth_source_row,
        peek_task_auth_source_unlocked,
    )

    del now
    company_id = session.scalar(
        select(Task.company_id).where(Task.task_id == task_id)
    )
    op_id = session.scalar(
        select(BusinessOperationTask.operation_id)
        .where(BusinessOperationTask.task_id == task_id)
        .order_by(BusinessOperationTask.id.desc())
        .limit(1)
    )
    locked_operation = None
    locked_siblings: list[Any] = []
    if op_id is not None and company_id is not None:
        locked_operation, siblings, _parent = lock_business_operation_scope(
            session,
            company_id=company_id,
            operation_id=op_id,
            include_parent=False,
        )
        locked_siblings = list(siblings)
    auth_source = peek_task_auth_source_unlocked(session, task_id=task_id)
    if auth_source is not None:
        lock_auth_source_row(session, auth_source)
    task = _load_task(session, task_id, for_update=True)
    return task, locked_operation, locked_siblings


def _load_task_in_lock_order(
    session: Session,
    task_id: str,
    *,
    now: datetime | None = None,
) -> tuple[Task, Any | None]:
    """Lock BusinessOperation -> AuthorizationSource -> Task in global DAG order."""
    task, locked_operation, _siblings = _load_task_scope_in_lock_order(
        session, task_id, now=now
    )
    return task, locked_operation

def _audit_company_denied(
    session: Session,
    actor: GovernancePrincipal | None,
    task: Task,
    *,
    operation: str,
    reason: str,
) -> None:
    record_event(
        session,
        actor_id=audit_actor_id(actor) if actor is not None else None,
        action=COMPANY_SCOPE_DENIED_ACTION,
        resource_type="task",
        resource_id=task.task_id,
        details={
            "operation": operation,
            "reason_code": reason,
            "principal_id": getattr(actor, "principal_id", None),
            "principal_type": getattr(actor, "principal_type", None),
            "actor_company_id": getattr(actor, "company_id", None),
            "task_company_id": task.company_id,
        },
    )

def _deny_company_scope(
    session: Session,
    actor: GovernancePrincipal | None,
    task: Task,
    *,
    operation: str,
    reason: str,
    message: str = "task company scope check failed",
) -> NoReturn:
    _audit_company_denied(session, actor, task, operation=operation, reason=reason)
    raise TaskError(
        "task_unauthorized_actor",
        message,
        context={
            "task_id": task.task_id,
            "reason": reason,
            "operation": operation,
        },
    )

def _is_privileged(
    actor: GovernancePrincipal, task: Task | None = None
) -> bool:
    if ("identity", "manage", "company") not in actor.effective_permissions:
        return False
    if actor.company_id is None:
        return False
    if task is not None:
        return task.company_id is not None and actor.company_id == task.company_id
    return True

def _is_participant(actor: GovernancePrincipal, task: Task) -> bool:
    if (
        actor.company_id is None
        or task.company_id is None
        or actor.company_id != task.company_id
    ):
        return False
    return any(
        getattr(task, attribute) == actor.principal_id
        for attribute in PARTICIPANT_PRINCIPAL_ATTRIBUTES
    )

def _actor_authorized(
    session: Session, actor: GovernancePrincipal, task: Task
) -> bool:
    if (
        actor.company_id is None
        or task.company_id is None
        or actor.company_id != task.company_id
    ):
        return False
    if actor.principal_type in {"service", "runtime"}:
        if is_system_recovery_principal(actor, company_id=task.company_id):
            return True
        if verified_service_identity(session, actor) is None:
            return False
        if _is_participant(actor, task):
            return True
        # Managed Execution is bound by the active lease/fencing token (checked
        # by each write); an active service identity in the same company is
        # accepted for the dispatcher boundary only on managed tasks.
        return task.execution_mode == "managed_execution"
    return _is_privileged(actor, task) or _is_participant(actor, task)

def _require_actor(actor: GovernancePrincipal) -> GovernancePrincipal:
    actor.require_active()
    return actor

def _require_human(actor: GovernancePrincipal) -> GovernancePrincipal:
    _require_actor(actor)
    if actor.principal_type != "person":
        raise TaskError(
            "task_unauthorized_actor",
            "this action is reserved for a human principal",
            context={"principal_type": actor.principal_type},
        )
    return actor

def _owner_status(session: Session, owner: GovernancePrincipal) -> str:
    if owner.principal_type == "person" and owner.employee_id is not None:
        employee = session.get(Employee, owner.employee_id)
        if employee is None:
            return "unresolved"
        return "active" if employee.status == "active" else "disabled"
    if owner.principal_type == "person":
        return "unbound"
    return "active"

def _is_execution_producer(
    session: Session, actor: GovernancePrincipal, task: Task
) -> bool:
    """Only the bound execution boundary may write execution facts.

    Every producer must belong to the task's verified company.  Service/runtime
    principals must resolve to an active ``ServiceIdentity`` in that company (or
    the controlled system recovery boundary) and bind to the task's executor or
    managed-execution lease; there is no principal-type wildcard.
    """
    if (
        actor.company_id is None
        or task.company_id is None
        or actor.company_id != task.company_id
    ):
        return False
    if actor.principal_type in {"service", "runtime"}:
        if is_system_recovery_principal(actor, company_id=task.company_id):
            return True
        if verified_service_identity(session, actor) is None:
            return False
        if task.execution_mode == "managed_execution":
            return True
        return actor.principal_id == task.executor_principal_id
    if actor.principal_id == task.executor_principal_id:
        return True
    # A person/agent principal resolving to the same employee is the same
    # execution subject (agent_instance vs person for the same human).
    return bool(
        actor.employee_id is not None
        and task.executor_employee_id is not None
        and actor.employee_id == task.executor_employee_id
    )

def _require_execution_producer(
    session: Session,
    actor: GovernancePrincipal,
    task: Task,
    *,
    operation: str = "execution_fact",
) -> None:
    _require_actor(actor)
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="company_scope_missing",
            message="isolated task cannot receive execution facts",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="company_scope_mismatch",
            message="execution producer belongs to another company",
        )
    if actor.principal_type in {"service", "runtime"}:
        if not is_system_recovery_principal(actor, company_id=task.company_id):
            if verified_service_identity(session, actor) is None:
                _deny_company_scope(
                    session,
                    actor,
                    task,
                    operation=operation,
                    reason="service_identity_unbound_or_revoked",
                    message="service/runtime producer has no active company binding",
                )
    if actor.principal_type in {"service", "runtime"} and is_system_recovery_principal(
        actor, company_id=task.company_id
    ):
        if operation in SYSTEM_RECOVERY_EXECUTION_OPERATIONS:
            return
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="service_boundary_mismatch",
            message="system recovery principal is not allowed for this execution fact",
        )
    if not _is_execution_producer(session, actor, task):
        if actor.principal_type in {"service", "runtime"}:
            _deny_company_scope(
                session,
                actor,
                task,
                operation=operation,
                reason="service_boundary_mismatch",
                message="service/runtime producer is not bound to this task boundary",
            )
        raise TaskError(
            "task_unauthorized_actor",
            "only the bound executor or a trusted service may write execution facts",
            context={"actor": actor.principal_id, "executor": task.executor_principal_id},
        )

def _require_task_authority(
    session: Session,
    actor: GovernancePrincipal,
    task: Task,
    *,
    allow_service: bool = True,
    allow_managed_service: bool = False,
    operation: str = "task",
) -> None:
    """Participants, company-matched privileged identities and bound services.

    ``allow_managed_service`` is only set by callers that verify a current
    managed-execution lease/fencing token (or are acquiring a recovery lease)
    right after this check.  A plain same-company ``ServiceIdentity`` is never
    enough on its own for reads, business actions or lease-free writes.
    """
    _require_actor(actor)
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="company_scope_missing",
            message="isolated task has no verified company ownership",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="company_scope_mismatch",
            message="actor belongs to another company",
        )
    if actor.principal_type in {"service", "runtime"}:
        if is_system_recovery_principal(actor, company_id=task.company_id):
            if allow_service and operation in SYSTEM_RECOVERY_OPERATIONS:
                return
            _deny_company_scope(
                session,
                actor,
                task,
                operation=operation,
                reason="service_boundary_mismatch",
                message="system recovery principal is restricted to recovery/SLA operations",
            )
        if not allow_service:
            _deny_company_scope(
                session,
                actor,
                task,
                operation=operation,
                reason="service_not_allowed",
                message="service principal is not allowed for this operation",
            )
        if verified_service_identity(session, actor) is None:
            _deny_company_scope(
                session,
                actor,
                task,
                operation=operation,
                reason="service_identity_unbound_or_revoked",
                message="service/runtime principal has no active company binding",
            )
        if _is_participant(actor, task):
            return
        if allow_managed_service and task.execution_mode == "managed_execution":
            return
        _deny_company_scope(
            session,
            actor,
            task,
            operation=operation,
            reason="service_boundary_mismatch",
            message="service/runtime principal is not bound to this task boundary",
        )
    if _is_privileged(actor, task) or _is_participant(actor, task):
        return
    raise TaskError(
        "task_unauthorized_actor",
        "only a participant, identity manager or trusted service may do this",
        context={"actor": actor.principal_id},
    )

def _assert_lease(
    session: Session,
    task: Task,
    *,
    worker_id: str | None,
    fencing_token: int | None,
    now: datetime | None = None,
) -> TaskLease:
    """Require the *current*, unexpired lease and its fencing token.

    Only an unreleased lease is considered, so a recovered/expired lease can
    never be reused by the worker that used to hold it.  A recovery writer must
    acquire a fresh lease (and therefore a higher fencing token) first.
    """
    if worker_id is None or fencing_token is None:
        raise TaskError(
            "task_lease_not_held",
            "a worker lease and fencing token are required",
            context={"task_id": task.task_id},
        )
    if not isinstance(worker_id, str) or not worker_id.strip():
        raise TaskError(
            "task_lease_not_held",
            "worker_id must be a non-empty string",
            context={"task_id": task.task_id},
        )
    if (
        isinstance(fencing_token, bool)
        or not isinstance(fencing_token, int)
        or fencing_token < 1
    ):
        raise TaskError(
            "task_fencing_token_stale",
            "fencing_token must be a positive integer",
            context={"task_id": task.task_id},
        )
    lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == task.task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # Sample clock AFTER locking TaskLease so a lease expiring while waiting
    # on a row lock fails closed.
    now_utc = _to_utc(now) if now is not None else _utcnow()
    if lease is None:
        highest = session.scalar(
            select(func.max(TaskLease.fencing_token)).where(
                TaskLease.task_id == task.task_id
            )
        )
        if highest is not None and fencing_token < int(highest):
            raise TaskError(
                "task_fencing_token_stale",
                "the fencing token has been superseded by a newer lease",
                context={
                    "task_id": task.task_id,
                    "current_token": int(highest),
                },
            )
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task.task_id, "worker_id": worker_id},
        )
    if lease.fencing_token != fencing_token:
        raise TaskError(
            "task_fencing_token_stale",
            "the fencing token is not the current lease",
            context={
                "task_id": task.task_id,
                "current_token": lease.fencing_token,
            },
        )
    if lease.worker_id != worker_id:
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task.task_id, "worker_id": worker_id},
        )
    if _to_utc(lease.lease_expires_at) <= now_utc:  # type: ignore[operator]
        raise TaskError(
            "task_lease_expired",
            "the lease has expired; recover it before writing execution state",
            context={"task_id": task.task_id},
        )
    return lease

def _assert_execution_lease(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal,
    worker_id: str | None,
    fencing_token: int | None,
    now: datetime | None = None,
    allow_unleased_pre_exec: bool = False,
    require_managed_lease: bool = True,
    require_lease: bool = False,
) -> TaskLease | None:
    """Enforce lease + fencing-token ownership across online and background writes.

    Rules (Phase 2 · P2-2):
    * Whenever ``worker_id`` or ``fencing_token`` is supplied (or
      ``require_lease=True``) on any mode, the current unexpired lease and exact
      token/worker match are mandatory.
    * ``managed_execution`` requires a service/runtime actor and an active lease
      whenever ``require_managed_lease`` is true.
    * ``dispatch_mode == 'online'`` and ``execution_mode == 'governed_resource_access'``
      always require an active lease and current fencing token, except
      pre-execution cancellation/timeout (``attempt == 0`` in
      ``queued``/``cancel_requested``) when no unreleased lease exists.
    * Legacy background ``advisory`` callers omitting ``worker_id`` and
      ``fencing_token`` are only tolerated while no lease exists, while a
      single generation-1 lease is still live and unexpired, or when the latest
      lease was cleanly released before expiry
      (``released_at < lease_expires_at``) and the task is in ``queued``
      (requeued) or ``verifying`` (independent verifier, including
      ``managed_execution`` when ``require_managed_lease=False``).  Once a
      lease expires, is released in an active execution state, or is superseded
      by a higher fencing token (``fencing_token > 1``), omission fails closed.
    """
    if require_lease or worker_id is not None or fencing_token is not None:
        if require_managed_lease and task.execution_mode == "managed_execution":
            if actor.principal_type not in {"service", "runtime"}:
                raise TaskError(
                    "task_unauthorized_actor",
                    "Managed Execution facts require a trusted service/runtime producer",
                    context={"actor": actor.principal_id},
                )
        return _assert_lease(
            session,
            task,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=now,
        )
    if require_managed_lease and task.execution_mode == "managed_execution":
        if actor.principal_type not in {"service", "runtime"}:
            raise TaskError(
                "task_unauthorized_actor",
                "Managed Execution facts require a trusted service/runtime producer",
                context={"actor": actor.principal_id},
            )
        return _assert_lease(
            session,
            task,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=now,
        )
    if (
        task.dispatch_mode == "online"
        or task.execution_mode == "governed_resource_access"
    ):
        if (
            allow_unleased_pre_exec
            and task.attempt == 0
            and task.state in {"queued", "cancel_requested"}
        ):
            active_lease_id = session.scalar(
                select(TaskLease.id)
                .where(
                    TaskLease.task_id == task.task_id,
                    TaskLease.released_at.is_(None),
                )
                .limit(1)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if active_lease_id is None:
                return None
        return _assert_lease(
            session,
            task,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=now,
        )
    latest_lease = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task.task_id)
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if latest_lease is None:
        return None
    now_utc = _to_utc(now) if now is not None else _utcnow()
    if latest_lease.released_at is not None:
        if (
            _to_utc(latest_lease.released_at) < _to_utc(latest_lease.lease_expires_at)  # type: ignore[operator]
            and task.state in {"queued", "verifying"}
        ):
            return None
        if latest_lease.fencing_token > 1:
            raise TaskError(
                "task_fencing_token_stale",
                "the fencing token has been superseded by a newer lease",
                context={
                    "task_id": task.task_id,
                    "current_token": latest_lease.fencing_token,
                },
            )
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task.task_id},
        )
    if _to_utc(latest_lease.lease_expires_at) <= now_utc:  # type: ignore[operator]
        raise TaskError(
            "task_lease_expired",
            "the lease has expired; recover it before writing execution state",
            context={"task_id": task.task_id},
        )
    if latest_lease.fencing_token > 1:
        raise TaskError(
            "task_fencing_token_stale",
            "a worker lease and fencing token are required after lease recovery or supersession",
            context={
                "task_id": task.task_id,
                "current_token": latest_lease.fencing_token,
            },
        )
    return None

def _assert_managed_lease(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal,
    worker_id: str | None,
    fencing_token: int | None,
    now: datetime | None = None,
) -> None:
    """Backward-compatible wrapper delegating to :func:`_assert_execution_lease`."""
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )

def _release_task_leases(
    session: Session,
    task_id: str,
    *,
    now: datetime,
) -> None:
    """Release all unreleased TaskLease rows for ``task_id`` under Task -> TaskLease lock order.

    Callers must already hold ``FOR UPDATE`` on the ``Task`` row and have
    validated/completed the transition before releasing prior-attempt leases.
    """
    unreleased = list(
        session.scalars(
            select(TaskLease)
            .where(
                TaskLease.task_id == task_id,
                TaskLease.released_at.is_(None),
            )
            .order_by(TaskLease.id.desc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    if not unreleased:
        return
    now_utc = _to_utc(now)
    for lease in unreleased:
        lease.released_at = max(now_utc, _to_utc(lease.acquired_at))  # type: ignore[type-var]
    session.flush()

def _current_attempt(session: Session, task: Task) -> TaskAttempt | None:
    return session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == task.task_id)
        .order_by(TaskAttempt.attempt_number.desc())
        .limit(1)
    )

def _close_attempt(
    attempt: TaskAttempt | None,
    *,
    state: str,
    now: datetime,
    stop_confirmed: bool,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    error_code: str | None = None,
    reason: str | None = None,
    call_id: str | None = None,
    side_effect_conclusion: str | None = None,
    side_effect_evidence_refs: Sequence[str] | None = None,
    side_effect_evidence_source: str | None = None,
    side_effect_reconciled_by: str | None = None,
    side_effect_reconciled_at: datetime | None = None,
    side_effect_operation_key: str | None = None,
    side_effect_operation_fingerprint: str | None = None,
) -> None:
    if attempt is None:
        return
    if (
        call_id is not None
        and attempt.call_id is not None
        and attempt.call_id != call_id
    ):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "attempt call_id does not match the recorded execution call_id",
            context={
                "expected_call_id": attempt.call_id,
                "provided_call_id": call_id,
            },
        )
    if (
        side_effect_conclusion == "NONE"
        and attempt.call_id is not None
        and call_id != attempt.call_id
    ):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "NONE side-effect conclusion requires matching call_id",
            context={
                "expected_call_id": attempt.call_id,
                "provided_call_id": call_id,
            },
        )
    if attempt.ended_at is not None:
        # A closed attempt is immutable.  The only refinement allowed is the
        # terminal verification outcome of an already-ended ``verifying``
        # attempt (``complete_task``); its closing timestamp/evidence are kept.
        if attempt.state != "verifying" or state == "verifying":
            return
        attempt.state = state
        if stop_confirmed:
            # Terminal refinements may add stop proof (cancelled/timed_out
            # require it) but never remove it.
            attempt.stop_confirmed = True
        if result_ref is not None:
            attempt.result_ref = result_ref
        if evidence_refs:
            attempt.evidence_refs = list(evidence_refs)
        if error_code is not None:
            attempt.error_code = error_code
        if reason is not None:
            attempt.reason = reason
        if call_id is not None and attempt.call_id is None:
            attempt.call_id = call_id
        if side_effect_conclusion is not None:
            attempt.side_effect_conclusion = side_effect_conclusion
        if side_effect_evidence_refs is not None:
            attempt.side_effect_evidence_refs = list(side_effect_evidence_refs)
        if side_effect_evidence_source is not None:
            attempt.side_effect_evidence_source = side_effect_evidence_source
        if side_effect_reconciled_by is not None:
            attempt.side_effect_reconciled_by = side_effect_reconciled_by
        if side_effect_reconciled_at is not None:
            attempt.side_effect_reconciled_at = side_effect_reconciled_at
        if side_effect_operation_key is not None:
            attempt.side_effect_operation_key = side_effect_operation_key
        if side_effect_operation_fingerprint is not None:
            attempt.side_effect_operation_fingerprint = (
                side_effect_operation_fingerprint
            )
        return
    attempt.state = state
    attempt.ended_at = now
    attempt.stop_confirmed = stop_confirmed
    if result_ref is not None:
        attempt.result_ref = result_ref
    if evidence_refs:
        attempt.evidence_refs = list(evidence_refs)
    if error_code is not None:
        attempt.error_code = error_code
    if reason is not None:
        attempt.reason = reason
    if call_id is not None and attempt.call_id is None:
        attempt.call_id = call_id
    if side_effect_conclusion is not None:
        attempt.side_effect_conclusion = side_effect_conclusion
    if side_effect_evidence_refs is not None:
        attempt.side_effect_evidence_refs = list(side_effect_evidence_refs)
    if side_effect_evidence_source is not None:
        attempt.side_effect_evidence_source = side_effect_evidence_source
    if side_effect_reconciled_by is not None:
        attempt.side_effect_reconciled_by = side_effect_reconciled_by
    if side_effect_reconciled_at is not None:
        attempt.side_effect_reconciled_at = side_effect_reconciled_at
    if side_effect_operation_key is not None:
        attempt.side_effect_operation_key = side_effect_operation_key
    if side_effect_operation_fingerprint is not None:
        attempt.side_effect_operation_fingerprint = (
            side_effect_operation_fingerprint
        )

@dataclass(frozen=True)
class _BudgetClamp:
    """The intersection of the task caps and the persisted policy ceiling.

    Computed without touching the task row, so a caller can first prove that a
    requeue is actually dispatchable (and, on refusal, restore nothing) before
    narrowing the persisted caps.
    """

    budget: dict[str, Any]
    consumption_mode: str
    max_calls: int
    max_runtime_seconds: int
    max_cost_units: float | None

def _clamp_budget(task: Task, record: GovernanceDecisionRecord | None) -> _BudgetClamp:
    """Return the grant budget and consumption mode for a task.

    The task-level caps are the caller's *ceiling*; the persisted decision is
    the policy ceiling.  The intersection is what a grant may carry, and the
    task row is narrowed to that intersection so a queued task can never hold a
    grant budget below its own (already narrowed) cap.  A single-use grant is
    always exactly one call; a multi-call task uses ``multi_use`` so
    ``max_calls > 1`` is representable instead of being refused by the grant
    issuer.

    The task row is deliberately **not** mutated here: ``retry_task`` and the
    human redispatch paths must be able to refuse a requeue (an exhausted task
    runtime, a rejected guard) without leaving narrowed budget fields behind.
    """
    constraints = dict(record.constraints) if record is not None else {}
    policy_calls = constraints.get("max_calls")
    if not isinstance(policy_calls, int) or isinstance(policy_calls, bool):
        policy_calls = None
    policy_runtime = constraints.get("max_runtime_seconds")
    if not isinstance(policy_runtime, int) or isinstance(policy_runtime, bool):
        policy_runtime = None
    ttl = constraints.get("ttl_seconds")
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        ttl = 0

    mode = "single_use" if int(task.max_calls) == 1 else "multi_use"
    if policy_calls is None or policy_calls < 1 or ttl < 1:
        # A non-authorizing decision (deny/clarification/gate) carries an empty
        # constraint set.  It must not narrow the caller's caps, otherwise a
        # later clarification could never restore them.
        budget: dict[str, Any] = {
            "max_calls": int(task.max_calls),
            "max_runtime_seconds": int(task.max_runtime_seconds),
        }
        if task.max_cost_units is not None:
            budget["max_cost_units"] = float(task.max_cost_units)
        return _BudgetClamp(
            budget=budget,
            consumption_mode=mode,
            max_calls=int(task.max_calls),
            max_runtime_seconds=int(task.max_runtime_seconds),
            max_cost_units=(
                None if task.max_cost_units is None else float(task.max_cost_units)
            ),
        )

    calls = max(1, min(int(task.max_calls), policy_calls))
    if bool(constraints.get("required_confirmation")):
        # A confirmation is single-use by contract, so the grant and the task
        # cap it backs are exactly one call.
        calls = 1
    budget = {"max_calls": calls}
    runtime: int | None = None
    if policy_runtime is not None:
        runtime = max(1, min(int(task.max_runtime_seconds), policy_runtime, ttl))
        budget["max_runtime_seconds"] = runtime

    policy_cost = constraints.get("max_cost_units")
    cost: float | None
    if task.max_cost_units is None:
        cost = None
    elif policy_cost is None:
        # The decision authorises no cost at all; a positive task cap is
        # clamped to "no cost" rather than silently widening the decision.
        cost = 0.0
    else:
        cost = float(min(float(task.max_cost_units), float(policy_cost)))
    if cost is not None:
        budget["max_cost_units"] = cost

    return _BudgetClamp(
        budget=budget,
        consumption_mode="single_use" if calls == 1 else "multi_use",
        max_calls=calls,
        max_runtime_seconds=(
            int(task.max_runtime_seconds) if runtime is None else runtime
        ),
        max_cost_units=cost,
    )

def _apply_budget_clamp(task: Task, clamp: _BudgetClamp) -> None:
    """Persist the narrowed caps (only after the transition is proven)."""
    task.max_calls = clamp.max_calls
    task.max_runtime_seconds = clamp.max_runtime_seconds
    task.max_cost_units = clamp.max_cost_units

def _clamped_task_budget(
    task: Task, record: GovernanceDecisionRecord | None
) -> tuple[dict[str, Any], str]:
    """Narrow the task caps to the policy ceiling and return the grant budget."""
    clamp = _clamp_budget(task, record)
    _apply_budget_clamp(task, clamp)
    return clamp.budget, clamp.consumption_mode

def _attempt_runtime_elapsed(
    session: Session, task: Task, *, now: datetime
) -> timedelta | None:
    """Actual execution runtime consumed by the task's attempts.

    Only time spent inside an attempt counts: the closed attempts contribute
    ``ended_at - started_at`` and the currently open attempt contributes
    ``now - started_at``.  Queue time and human time between attempts are
    therefore excluded (I2).  A T33-voided attempt (``abandoned``: the
    submission was never accepted) consumed no execution time and is skipped,
    including when ``start_attempt`` later reuses the row.

    ``None`` means no attempt row exists at all, so no runtime was consumed.
    """
    rows = session.execute(
        select(
            TaskAttempt.started_at,
            TaskAttempt.ended_at,
            TaskAttempt.state,
        ).where(TaskAttempt.task_id == task.task_id)
    ).all()
    if not rows:
        return None
    total = timedelta(0)
    for started_at, ended_at, state in rows:
        if state == "abandoned":
            continue
        started = _to_utc(started_at)
        ended = _to_utc(ended_at) if ended_at is not None else _to_utc(now)
        if ended <= started:  # type: ignore[operator]
            continue
        total += ended - started  # type: ignore[operator]
    return total

def _requeue_would_exceed_runtime(
    session: Session,
    task: Task,
    *,
    max_runtime_seconds: int,
    now: datetime,
) -> int | None:
    """Return the elapsed seconds when a requeue could never be dispatched.

    The task runtime cap is **cumulative across attempts**, measured as the sum
    of actual attempt execution time (see :func:`_attempt_runtime_elapsed`).  A
    requeue that already exceeds it would sit in ``queued`` forever, because
    ``start_attempt`` refuses the dispatch while no worker may claim the row
    away.  Callers therefore escalate (T70) or fail closed instead of
    requeueing.
    """
    elapsed = _attempt_runtime_elapsed(session, task, now=now)
    if elapsed is None:
        return None
    if elapsed > timedelta(seconds=max(1, int(max_runtime_seconds))):
        return int(elapsed.total_seconds())
    return None

def _assert_task_budget(
    session: Session, task: Task, grant: ExecutionGrant | None, *, now: datetime
) -> None:
    """Enforce the persisted task budget at dispatch and the PEP boundary.

    Beyond the per-grant ceiling, a task has a total (cumulative) runtime budget
    measured from the actual execution time of its attempts (closed attempt
    windows plus the open one).  ``now`` is therefore authoritative for the
    open attempt: a worker whose attempt outlived the task's runtime cap can
    never dispatch or execute another call, even if its individual grant is
    still live.  Queue/human time between attempts is not charged.  Because the
    cap is cumulative, every requeue path must prove the task can still be
    dispatched (:func:`_requeue_would_exceed_runtime`) rather than narrowing the
    cap.
    """
    if grant is None:
        return
    budget = dict(grant.budget or {})
    grant_calls = budget.get("max_calls")
    grant_runtime = budget.get("max_runtime_seconds")
    grant_cost = budget.get("max_cost_units")
    if isinstance(grant_calls, int) and grant_calls > int(task.max_calls):
        raise TaskError(
            "budget_exceeded",
            "the grant exceeds the task call budget",
            context={"grant_max_calls": grant_calls, "task_max_calls": task.max_calls},
        )
    if isinstance(grant_runtime, int) and grant_runtime > int(task.max_runtime_seconds):
        raise TaskError(
            "budget_exceeded",
            "the grant exceeds the task runtime budget",
            context={
                "grant_max_runtime_seconds": grant_runtime,
                "task_max_runtime_seconds": task.max_runtime_seconds,
            },
        )
    if (
        task.max_cost_units is not None
        and isinstance(grant_cost, (int, float))
        and float(grant_cost) > float(task.max_cost_units)
    ):
        raise TaskError(
            "budget_exceeded",
            "the grant exceeds the task cost budget",
            context={
                "grant_max_cost_units": grant_cost,
                "task_max_cost_units": task.max_cost_units,
            },
        )
    elapsed = _attempt_runtime_elapsed(session, task, now=now)
    if elapsed is not None:
        if elapsed > timedelta(seconds=int(task.max_runtime_seconds)):
            raise TaskError(
                "budget_exceeded",
                "the task runtime budget is exhausted",
                context={
                    "task_max_runtime_seconds": task.max_runtime_seconds,
                    "elapsed_seconds": int(elapsed.total_seconds()),
                },
            )

def _urgency_authority(principal: GovernancePrincipal) -> bool:
    """Urgent priority needs a real management/approval authority.

    Phase 0 has no dedicated ``task/prioritize`` permission, so urgency is
    authorised by the existing identity-management permission or an existing
    approval permission.  A caller-supplied string alone is never authority.
    """
    if _is_privileged(principal):
        return True
    return any(
        resource == "expense_claim" and action == "approve"
        for resource, action, _scope in principal.effective_permissions
    )

def _normalized_scope(scope: Mapping[str, Any] | None) -> dict[str, Any]:
    if scope is None:
        return {"scope_type": "undetermined"}
    try:
        return validate_resource_scope(scope, require_concrete=True)
    except GovernanceError as exc:
        raise TaskError(exc.reason_code, context=exc.context) from exc

def _normalize_sla(sla: Mapping[str, Any] | None) -> dict[str, Any]:
    if sla is None:
        return {}
    out: dict[str, Any] = {}
    for key in ("response_by", "complete_by"):
        value = sla.get(key)
        if value is not None:
            if not isinstance(value, datetime):
                raise TaskError(
                    "required_input_missing",
                    f"SLA {key} must be a datetime",
                    context={"field": f"sla.{key}"},
                )
            out[key] = _rfc3339(_to_utc(value))  # type: ignore[arg-type]
    channel = sla.get("confirmation_channel")
    if channel is not None:
        if not isinstance(channel, str) or not channel.strip():
            raise TaskError(
                "required_input_missing",
                "SLA confirmation_channel must be a non-empty string",
                context={"field": "sla.confirmation_channel"},
            )
        out["confirmation_channel"] = channel
    auth_source = sla.get("decision_auth_source")
    if auth_source is not None:
        if not isinstance(auth_source, str) or not auth_source.strip():
            raise TaskError(
                "required_input_missing",
                "SLA decision_auth_source must be a non-empty string",
                context={"field": "sla.decision_auth_source"},
            )
        out["decision_auth_source"] = auth_source.strip()
    escalation = sla.get("escalation_after_minutes")
    if escalation is not None:
        if not isinstance(escalation, int) or isinstance(escalation, bool) or escalation < 1:
            raise TaskError(
                "required_input_missing",
                "SLA escalation_after_minutes must be a positive integer",
                context={"field": "sla.escalation_after_minutes"},
            )
        out["escalation_after_minutes"] = escalation
    return out

def _record_completeness(task: Task) -> tuple[str, str | None]:
    missing: list[str] = []
    if not task.summary:
        missing.append("goal_missing")
    if not (task.goal or {}).get("completion_criteria"):
        missing.append("completion_criteria_missing")
    if not task.owner_principal_id:
        missing.append("owner_unresolved")
    if task.execution_mode == "undetermined":
        missing.append("execution_mode_undetermined")
    if (task.resource_scope or {}).get("scope_type") in {None, "undetermined"}:
        missing.append("scope_undetermined")
    if not missing:
        return "complete", None
    if len(missing) > 1:
        return "pre_execution_incomplete", "multiple_incomplete_fields"
    return "pre_execution_incomplete", missing[0]

def _event_payload(
    task: Task,
    transition: AllowedTransition,
    *,
    reason_code: str | None,
    extra: Mapping[str, Any] | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "transition": transition.id,
        "event": transition.event,
        "from_state": transition.source,
        "to_state": transition.target,
        "state_revision": task.state_revision,
        "attempt": task.attempt,
        "retry_budget_remaining": task.retry_budget_remaining,
    }
    if reason_code is not None:
        payload["reason_code"] = reason_code
    if extra:
        payload.update(dict(extra))
    return payload

def _append_event(
    session: Session,
    task: Task,
    transition: AllowedTransition,
    *,
    actor: GovernancePrincipal | None,
    reason_code: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> TaskEvent:
    event = TaskEvent(
        task_id=task.task_id,
        event_id=_new_id("evt_"),
        event_type=transition.event,
        sequence=task.state_revision,
        from_state=transition.source,
        to_state=transition.target,
        actor_principal_id=(
            actor.principal_id if actor is not None else "svc_task_service"
        ),
        payload=_event_payload(
            task, transition, reason_code=reason_code, extra=extra
        ),
    )
    session.add(event)
    session.flush()
    task.last_event_id = event.event_id
    return event

#: High-frequency internal lifecycle/worker events routed to ``audit_events``
#: and ``task_events`` only (``HUB_EVOLUTION_DESIGN.md`` §4.3 / P3-3 #196).
#: User-visible receipts (``task.created`` / ``task.queued``), gates, human
#: escalations, and business terminal states continue into ``outbox_events``.
_INTERNAL_AUDIT_ONLY_EVENTS: frozenset[str] = frozenset(
    {
        "task.evaluated",
        "worker.leased",
        "worker.lease_expired",
        "dispatch.accepted",
        "execution.started",
        "execution.completed",
        "reconcile.running",
    }
)

def _emit_outbox(
    session: Session,
    task: Task,
    transition: AllowedTransition,
    *,
    reason_code: str | None,
) -> None:
    if transition.event in _INTERNAL_AUDIT_ONLY_EVENTS:
        return
    enqueue_event(
        session,
        event_type=transition.event,
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=(
            f"task:{transition.event}:{task.task_id}:{task.state_revision}"
        ),
        payload={
            "task_id": task.task_id,
            "state": task.state,
            "state_revision": task.state_revision,
            "transition": transition.id,
            "reason_code": reason_code,
        },
    )

def _reject_and_audit(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal | None,
    event: str,
    target: str,
    exc: TaskError,
) -> None:
    _audit(
        session,
        actor=actor,
        action="task.transition.rejected",
        task=task,
        details={
            "from_state": task.state,
            "event": event,
            "to_state": target,
            "reason_code": exc.reason_code,
            **{k: v for k, v in exc.context.items() if k not in {"task_id"}},
        },
    )

def _preview_transition(
    task: Task,
    *,
    event: str,
    target: str,
    ctx: TransitionContext,
    source: str | None = None,
    expected_revision: int | None = None,
) -> AllowedTransition:
    """Validate an edge/guards *before* any mutation is staged.

    A service function that must write facts before the transition (grant
    binding, stop evidence, attempt closure) calls this first, so a rejected
    transition can never leave a committed partial write behind.
    """
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
        )
    bounded = replace(ctx, expected_revision=expected_revision)
    return check_transition(
        task.state if source is None else source, event, target, bounded
    )

def _revoke_unbound_grant(
    session: Session,
    grant: ExecutionGrant,
    *,
    reason_code: str,
    now: datetime,
) -> None:
    """Revoke a freshly issued grant that will not be bound to a task.

    A guard failure after issuance must not leak an active authority: the
    caller catches the rejection, and the orphan grant is revoked in the same
    transaction.
    """
    if grant.status in {"revoked", "consumed"}:
        return
    try:
        subject = resolve_principal(
            session, grant.subject_id, principal_type=grant.subject_type
        )
        revoke_grant(
            session,
            grant_id=grant.grant_id,
            reason_code=reason_code,
            principal=subject,
            now=now,
        )
    except (GovernanceError, TaskError):
        grant.status = "revoked"
        grant.usable = False
        grant.revoked_at = now
        grant.revocation_reason = reason_code
        session.flush()

def _perform_transition(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    event: str,
    target: str,
    ctx: TransitionContext,
    expected_revision: int | None = None,
    reason_code: str | None = None,
    extra: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    on_reject: Callable[[], None] | None = None,
) -> AllowedTransition:
    """Validate, apply and record exactly one transition (never commits)."""
    timestamp = now or _utcnow()
    if target in TASK_TERMINAL_STATES and task.state in TASK_TERMINAL_STATES:
        raise TaskError(
            "task_terminal_state_immutable",
            f"task {task.task_id!r} is in terminal state {task.state!r}",
            context={"task_id": task.task_id, "state": task.state},
        )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
        )
    bounded = replace(
        ctx,
        state_revision=task.state_revision,
        expected_revision=expected_revision,
    )
    source: str | None = task.state
    if event == "task.created" and task.state_revision == 0:
        # T00 has no source state: the row exists as an uncommitted shell with
        # the column default ``draft`` but no lifecycle revision yet.
        source = None
    try:
        transition = check_transition(source, event, target, bounded)
    except TaskError as exc:
        if on_reject is not None:
            on_reject()
        _reject_and_audit(
            session,
            task,
            actor=actor,
            event=event,
            target=target,
            exc=exc,
        )
        raise

    apply_transition(task, transition)
    if transition.target == "queued":
        task.queued_at = timestamp
    if transition.target == "evaluated":
        task.evaluated_at = timestamp
    if transition.target in TASK_TERMINAL_STATES:
        task.completed_at = timestamp
    _append_event(
        session,
        task,
        transition,
        actor=actor,
        reason_code=reason_code,
        extra=extra,
    )
    _audit(
        session,
        actor=actor,
        action=f"task.event.{transition.event}",
        task=task,
        details={
            "transition": transition.id,
            "from_state": transition.source,
            "to_state": transition.target,
            "state_revision": task.state_revision,
            "attempt": task.attempt,
            "reason_code": reason_code,
            **dict(extra or {}),
        },
    )
    _emit_outbox(session, task, transition, reason_code=reason_code)
    return transition

def _run_transition(*args: Any, **kwargs: Any) -> AllowedTransition:
    """Invoke ``_perform_transition`` via the ``app.tasks.service`` facade.

    Preserves ``monkeypatch.setattr(service, "_perform_transition", ...)``
    interception across split submodules without recursing when a test wrapper
    delegates back to the saved original ``_perform_transition``.
    """
    facade = sys.modules.get("app.tasks.service")
    fn = (
        getattr(facade, "_perform_transition", _perform_transition)
        if facade is not None
        else _perform_transition
    )
    return fn(*args, **kwargs)
