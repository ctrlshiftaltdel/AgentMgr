"""Task responsibility assignment and dependency graph management."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.principal import GovernancePrincipal
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import DependencyError, OwnerError, TaskError, TaskStateConflict
from app.tasks.models import Task, TaskDependency
from app.tasks.state_machine import is_terminal
from app.workflow.service import enqueue_event
from app.tasks._service.context import _invalidate_grant
from app.tasks._service.core import (
    _audit,
    _load_task,
    _owner_status,
    _record_completeness,
    _reject_terminal,
    _require_actor,
    _require_task_authority,
    _utcnow,
)
from app.tasks._service.evaluation import _reapply_decision_after_reassignment

def assign_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    assignee: GovernancePrincipal | None = None,
    executor: GovernancePrincipal | None = None,
    owner: GovernancePrincipal | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Update responsibility fields before execution starts.

    Assignment is an audited fact, not a state transition: it cannot move a
    task across the lifecycle, and it is refused once execution has begun.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="task.assigned", target=task.state,
            message="a terminal task cannot be reassigned",
        )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
        )
    _require_task_authority(session, actor, task, operation="assign_task")
    if task.state not in {
        "draft",
        "evaluated",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
    }:
        raise TaskError(
            "task_invalid_transition",
            "assignment is only allowed before execution",
            context={"state": task.state},
        )
    prospective_change = (
        (owner is not None and owner.principal_id != task.owner_principal_id)
        or (assignee is not None and assignee.principal_id != task.assignee_principal_id)
        or (
            executor is not None
            and (
                executor.principal_id != task.executor_principal_id
                or executor.principal_type != task.executor_principal_type
            )
        )
    )
    if prospective_change:
        # Responsibility changes invalidate prior authority and trigger a
        # re-evaluation; prove the catalog contract is still usable before
        # mutating the task row so a denial leaves no partial assignment.
        resolve_task_contract(session, task)
    changed = False
    if owner is not None:
        _require_actor(owner)
        if owner.principal_type != "person":
            raise OwnerError(
                "accountable_owner_unresolved",
                "the accountable owner must be a person",
                context={"principal_type": owner.principal_type},
            )
        owner_status = _owner_status(session, owner)
        if owner_status != "active":
            # Reject deterministically before mutating.  Writing a disabled
            # owner into an active state would otherwise surface as a raw
            # database IntegrityError (active_state_owner_resolved).
            raise TaskError(
                "task_owner_inactive",
                "the new accountable owner is not active",
                context={
                    "owner": owner.principal_id,
                    "owner_account_status": owner_status,
                    "state": task.state,
                },
            )
        changed = changed or owner.principal_id != task.owner_principal_id
        task.owner_principal_id = owner.principal_id
        task.owner_employee_id = owner.employee_id
        task.owner_account_status = owner_status
        task.owner_escalation = None
    if assignee is not None:
        _require_actor(assignee)
        changed = changed or assignee.principal_id != task.assignee_principal_id
        task.assignee_principal_id = assignee.principal_id
    if executor is not None:
        _require_actor(executor)
        changed = changed or executor.principal_id != task.executor_principal_id
        task.executor_principal_id = executor.principal_id
        task.executor_principal_type = executor.principal_type
        task.executor_employee_id = executor.employee_id
    completeness, incomplete_reason = _record_completeness(task)
    task.record_completeness = completeness
    task.incomplete_reason = incomplete_reason
    session.flush()
    if changed:
        # Important 13: stale authority must not survive a responsibility
        # change.  Revoke the current grant, then re-evaluate an already
        # evaluated task so the new executor/owner gets a fresh decision.
        if task.grant_id:
            _invalidate_grant(
                session, task, actor, reason_code="task_terminal", now=timestamp
            )
            task.grant_id = None
            task.grant_status = None
            session.flush()
        if task.state == "evaluated":
            _reapply_decision_after_reassignment(
                session, task, actor, now=timestamp
            )
        elif task.state in {"awaiting_confirmation", "awaiting_approval"}:
            # The pending gate is re-evaluated by the next confirmation/
            # approval; drop the stale snapshot so it cannot be reused.
            task.confirmation_ref = None
            session.flush()
    _audit(
        session,
        actor=actor,
        action="task.assigned",
        task=task,
        details={
            "owner": task.owner_principal_id,
            "assignee": task.assignee_principal_id,
            "executor": task.executor_principal_id,
            "record_completeness": task.record_completeness,
        },
    )
    enqueue_event(
        session,
        event_type="task.assigned",
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"task:task.assigned:{task.task_id}:{task.state_revision}",
        payload={"task_id": task.task_id, "state_revision": task.state_revision},
    )
    return task

def add_dependency(
    session: Session,
    *,
    task_id: str,
    depends_on_task_id: str,
    actor: GovernancePrincipal,
    type: str = "blocks",
    now: datetime | None = None,
) -> TaskDependency:
    """Create a dependency, rejecting self-references and cycles."""
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    dependency_task = _load_task(session, depends_on_task_id)
    if type not in {"blocks", "relates_to", "supersedes"}:
        raise DependencyError(
            "task_dependency_invalid",
            f"unknown dependency type {type!r}",
            context={"type": type},
        )
    if task.task_id == dependency_task.task_id:
        raise DependencyError(
            "task_dependency_invalid",
            "a task cannot depend on itself",
            context={"task_id": task.task_id},
        )
    _require_task_authority(session, actor, task, operation="add_dependency")
    if task.state in {"dispatched", "running", "verifying"} or is_terminal(task.state):
        raise TaskError(
            "task_invalid_transition",
            "dependencies may only change before execution starts",
            context={"state": task.state},
        )
    if _dependency_reaches(session, dependency_task.task_id, task.task_id):
        raise DependencyError(
            "task_dependency_cycle",
            "the dependency would create a cycle",
            context={
                "task_id": task.task_id,
                "depends_on_task_id": dependency_task.task_id,
            },
        )
    existing = session.scalar(
        select(TaskDependency).where(
            TaskDependency.task_id == task.task_id,
            TaskDependency.depends_on_task_id == dependency_task.task_id,
            TaskDependency.type == type,
        )
    )
    if existing is not None:
        return existing
    row = TaskDependency(
        task_id=task.task_id,
        depends_on_task_id=dependency_task.task_id,
        type=type,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.dependency.added",
        task=task,
        details={
            "depends_on_task_id": dependency_task.task_id,
            "type": type,
        },
    )
    return row

def _dependency_reaches(session: Session, start: str, target: str) -> bool:
    seen: set[str] = set()
    stack = [start]
    while stack:
        current = stack.pop()
        if current == target:
            return True
        if current in seen:
            continue
        seen.add(current)
        stack.extend(
            session.scalars(
                select(TaskDependency.depends_on_task_id).where(
                    TaskDependency.task_id == current,
                    TaskDependency.type == "blocks",
                )
            ).all()
        )
    return False

def dependency_blockers(session: Session, task_id: str) -> tuple[str, ...]:
    """Return unsatisfied blocking dependency ids for ``task_id``.

    ``blocks`` dependencies are satisfied only by a task that reached
    ``succeeded``; a terminal failure or cancellation keeps the blocker.
    """
    rows = session.execute(
        select(TaskDependency.depends_on_task_id, Task.state)
        .join(
            Task,
            Task.task_id == TaskDependency.depends_on_task_id,
        )
        .where(
            TaskDependency.task_id == task_id,
            TaskDependency.type == "blocks",
        )
    ).all()
    return tuple(
        depends_on for depends_on, state in rows if state != "succeeded"
    )
