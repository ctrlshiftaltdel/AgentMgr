"""Task lifecycle service: submission, responsibility, gates, attempts, recovery.

Every public function is deterministic, never commits and never writes state
outside the frozen transition table.  A mutation follows the same shape:

1. load the task ``FOR UPDATE`` (or fail with ``task_not_found``);
2. refuse any write on a terminal task;
3. validate caller authority and gather *verified* facts;
4. run the pure state machine (:mod:`app.tasks.state_machine`);
5. in **one** transaction: increment ``state_revision``, append the task event,
   append an audit event and enqueue the matching transactional Outbox event.

Responsibilities are distinct columns: ``requester``, ``accountable owner``,
``assignee``, ``executor`` and ``approver``.  Missing owners are rejected, and
self-approval is refused by comparing the *actual* approving principal with the
requester/owner/executor -- not by trusting a task-level field.

Approval reuses ``workflow_instances`` / ``approval_steps`` through
:mod:`app.workflow.service`; confirmations are task-owned but their hash is the
RFC 8785 JCS hash of the execution payload.  Execution authorisation is
re-checked with the governance PEP (:func:`app.governance.pep.enforce_tool_call`)
immediately before a call and the task confirmation is consumed at most once.
"""

from __future__ import annotations

import hmac
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.grants import get_grant, issue_grant, revoke_grant
from app.governance.managed_guard import (
    MANAGED_DECISION_TYPE,
    MANAGED_EXECUTION_MODE,
    assert_no_managed_downgrade_for_decision,
)
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.pdp import (
    DEFAULT_POLICY_SET_ID,
    EvaluationRequest,
    GovernanceDecision,
    evaluate,
)
from app.governance.pep import EnforcementResult, enforce_tool_call
from app.governance.tool_contract import tool_contract_hash_matches
from app.governance.policies import payload_hash, validate_resource_scope
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    is_system_recovery_principal,
    resolve_principal,
    verified_service_identity,
)
from app.identity.authorization import employee_has_business_approval_authority
from app.identity.models import EmployeeChannelBinding
from app.security.approval.identity import channel_identity_ref_for_binding
from app.tasks import priority as scheduling
from app.tasks import verification
from app.tasks.auth_source import (
    HUB_AUTH_RESULT_KEY,
    AuthorizationHaltReport,
    auth_source_identity,
    derive_required_auth_scopes,
    extract_task_auth_source,
    halt_tasks_for_revoked_token,
    halt_tasks_for_unbound_channel,
    is_task_auth_source_live,
    load_task_with_locked_auth_source,
    lock_auth_source_row,
    normalize_task_auth_source,
    peek_task_auth_source_unlocked,
    reauthorize_task_auth_source,
    resolve_required_auth_scopes,
    try_lock_auth_source_row,
    verify_locked_auth_source,
)
from app.tasks.contracts import (
    bind_task_contract,
    resolve_capability_contract,
    resolve_task_contract,
)
from app.tasks.errors import (
    ConfirmationError,
    DependencyError,
    IdempotencyConflict,
    NecessityDecision,
    OwnerError,
    TaskError,
    TaskNotFound,
    TaskStateConflict,
    VerificationError,
)
from app.tasks.models import (
    TASK_TERMINAL_STATES,
    Task,
    TaskAttempt,
    TaskConfirmation,
    TaskDependency,
    TaskEvent,
    TaskLease,
)
from app.tasks.state_machine import (
    AllowedTransition,
    TransitionContext,
    apply_transition,
    check_transition,
    is_terminal,
)
from app.tasks.verification import EvidenceRecord, VerificationOutcome
from app.workflow.models import ApprovalStep, WorkflowInstance
from app.workflow.service import (
    StepAlreadyDecidedError,
    enqueue_event,
    record_decision,
    start_approval,
)

#: Task columns whose value makes a principal a participant.  Kept in one
#: place so list/read projections cannot drift from ``_is_participant``.
PARTICIPANT_PRINCIPAL_ATTRIBUTES: tuple[str, ...] = (
    "requester_principal_id",
    "owner_principal_id",
    "assignee_principal_id",
    "executor_principal_id",
    "approver_principal_id",
)

__all__ = [
    "APPROVAL_MAX_TTL_SECONDS",
    "APPROVAL_TTL_SECONDS",
    "AuthorizationHaltReport",
    "CONFIRMATION_MAX_TTL_SECONDS",
    "CONFIRMATION_TTL_SECONDS",
    "DEFAULT_LEASE_SECONDS",
    "NecessityResult",
    "PARTICIPANT_PRINCIPAL_ATTRIBUTES",
    "TaskEvidenceVerifier",
    "acquire_recovery_lease",
    "add_dependency",
    "assign_task",
    "classify_necessity",
    "complete_task",
    "confirm_stop",
    "confirm_task",
    "consume_confirmation",
    "create_confirmation",
    "deny_task",
    "dependency_blockers",
    "dispatch_deadline_exceeded",
    "escalate_owner_account",
    "escalate_task",
    "evidence_unavailable",
    "fail_task",
    "halt_tasks_for_revoked_token",
    "halt_tasks_for_unbound_channel",
    "mark_running",
    "provide_clarification",
    "reauthorize_task_auth_source",
    "recheck_execution",
    "reconcile_task",
    "record_approval",
    "record_attempt_result",
    "record_dispatch_failure",
    "request_cancel",
    "resolve_owner_escalation",
    "retry_task",
    "revoke_approval",
    "satisfy_confirmation",
    "start_attempt",
    "submit_task",
    "takeover_task",
    "web_channel_binding_for_task",
]

CONFIRMATION_TTL_SECONDS = 900
APPROVAL_TTL_SECONDS = 3600
#: Hard upper bound for a gate TTL; a caller cannot mint an effectively
#: permanent confirmation/approval.
CONFIRMATION_MAX_TTL_SECONDS = 86400
APPROVAL_MAX_TTL_SECONDS = 86400
DEFAULT_LEASE_SECONDS = 300
_EVIDENCE_NEVER_STARTED = "evidence:task_never_dispatched"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _new_id(prefix: str) -> str:
    return prefix + uuid.uuid4().hex[:24]


#: Closed set of execution boundaries recorded on execution facts
#: (``docs/architecture/task-state-machine.md`` §3; ADR-011 §3.4 items 3/4).
EXECUTION_BOUNDARIES: frozenset[str] = frozenset(
    {"b1_client", "b2_pep", "b3_runtime"}
)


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
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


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


def _assert_managed_lease(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal,
    worker_id: str | None,
    fencing_token: int | None,
    now: datetime,
) -> None:
    """Managed Execution writes must hold the current lease/fencing token.

    Advisory/Governed boundaries are client/PEP-driven and do not necessarily
    hold a worker lease; Managed Execution is inside the runtime adapter, where
    a stale worker must never write an execution or stop fact (F23/C9).  There
    is deliberately no "expired lease is still mine" escape hatch: an expired
    or released lease can never authorise a fact write.

    After a crash the task has no live worker, so a service/runtime recovery
    writer first calls :func:`acquire_recovery_lease` (a fresh, higher-token
    lease) and passes its ``worker_id``/``fencing_token`` here.  The human
    T63/T64 path (``takeover_task``) is deliberately lease-free: it is a person
    acting on ``needs_human`` with owner/identity authority, not a boundary
    producer claiming a managed fact.
    """
    if task.execution_mode != "managed_execution":
        return
    if actor.principal_type not in {"service", "runtime"}:
        raise TaskError(
            "task_unauthorized_actor",
            "Managed Execution facts require a trusted service/runtime producer",
            context={"actor": actor.principal_id},
        )
    _assert_lease(
        session,
        task,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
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


def _emit_outbox(
    session: Session,
    task: Task,
    transition: AllowedTransition,
    *,
    reason_code: str | None,
) -> None:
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


# ---------------------------------------------------------------------------
# Context construction
# ---------------------------------------------------------------------------


def _decision_record(session: Session, task: Task) -> GovernanceDecisionRecord | None:
    if not task.decision_id:
        return None
    return session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )


def _grant_record(session: Session, task: Task) -> ExecutionGrant | None:
    if not task.grant_id:
        return None
    return session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )


def _confirmation_row(
    session: Session, confirmation_id: str | None
) -> TaskConfirmation | None:
    if not confirmation_id:
        return None
    return session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.confirmation_id == confirmation_id
        )
    )


def _has_open_attempt(session: Session, task: Task) -> bool:
    return (
        session.scalar(
            select(TaskAttempt.id).where(
                TaskAttempt.task_id == task.task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        is not None
    )


def _confirmation_document(row: TaskConfirmation) -> dict[str, Any]:
    document: dict[str, Any] = {
        "confirmation_id": row.confirmation_id,
        "payload_hash": row.payload_hash,
        "canonicalization": "rfc8785_jcs",
        "purpose": row.purpose,
        "confirmed_by_principal_id": row.confirmed_by_principal_id,
        "status": row.status,
        "satisfied_at": (
            _rfc3339(_to_utc(row.satisfied_at))  # type: ignore[arg-type]
            if row.satisfied_at is not None
            else None
        ),
        "expires_at": _rfc3339(_to_utc(row.expires_at)),  # type: ignore[arg-type]
        "consumed_at": (
            _rfc3339(_to_utc(row.consumed_at))  # type: ignore[arg-type]
            if row.consumed_at is not None
            else None
        ),
        "consumed_by_call_id": row.consumed_by_call_id,
        "single_use": True,
    }
    if row.channel_binding is not None:
        document["channel_binding"] = dict(row.channel_binding)
    return document


def _approval_document(task: Task) -> dict[str, Any] | None:
    if not task.approval_ref:
        return None
    return dict(task.approval_ref)


def _live_confirmation_ref(
    session: Session, task: Task, *, now: datetime
) -> dict[str, Any] | None:
    """Return the contract ref only while the confirmation is still usable."""
    confirmation_id = (task.confirmation_ref or {}).get("confirmation_id")
    row = _confirmation_row(session, confirmation_id)
    if row is None or row.task_id != task.task_id:
        return None
    if row.status != "satisfied" or row.consumed_at is not None:
        return None
    if _to_utc(row.expires_at) <= now:  # type: ignore[operator]
        return None
    if row.payload_hash != task.payload_hash:
        return None
    return _confirmation_document(row)


def _live_approval_ref(task: Task, *, now: datetime) -> dict[str, Any] | None:
    approval = _approval_document(task)
    if not approval or approval.get("decision") != "approved":
        return None
    if approval.get("revoked_at"):
        return None
    expires = approval.get("expires_at")
    if not isinstance(expires, str):
        return None
    parsed = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    if _to_utc(parsed) <= now:  # type: ignore[operator]
        return None
    if approval.get("payload_hash") != task.payload_hash:
        return None
    return approval


def _base_context(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    now: datetime,
    expected_revision: int | None = None,
    safely_retryable: bool | None = None,
) -> TransitionContext:
    """Build the guard facts for one transition preview/apply.

    ``safely_retryable`` is an explicit caller override (C1): a human may
    authorise a retry of an action the task marked ``retry_safe=False``.  When
    supplied it *replaces* the persisted flag for this transition instead of
    being overwritten by it.
    """
    record = _decision_record(session, task)
    grant = _grant_record(session, task)
    constraints = dict(record.constraints) if record is not None else {}
    confirmation_row = _confirmation_row(
        session, (task.confirmation_ref or {}).get("confirmation_id")
    )
    completeness, _ = _record_completeness(task)

    confirmation_required = bool(constraints.get("required_confirmation")) or (
        task.decision_type == "needs_confirmation"
    )
    approval_required = bool(constraints.get("required_approval")) or (
        task.decision_type == "needs_approval"
    )

    confirmation_valid = False
    confirmation_satisfied = False
    confirmation_unexpired = False
    confirmation_unconsumed = False
    confirmation_payload_matches = False
    confirmation_channel_matches = True
    if confirmation_row is not None:
        confirmation_satisfied = confirmation_row.status == "satisfied"
        confirmation_unexpired = (
            _to_utc(confirmation_row.expires_at) > now  # type: ignore[operator]
        )
        confirmation_unconsumed = (
            confirmation_row.consumed_at is None
            and confirmation_row.consumed_by_call_id is None
        )
        confirmation_payload_matches = (
            confirmation_row.payload_hash == task.payload_hash
        )
        if confirmation_row.channel_binding is not None and actor is not None:
            expected_channel = (confirmation_row.channel_binding or {}).get("channel")
            actual_channel = (task.sla or {}).get("confirmation_channel")
            if expected_channel is not None:
                # A bound confirmation without a matching task channel is a
                # mismatch, not a free pass.
                confirmation_channel_matches = (
                    actual_channel is not None and expected_channel == actual_channel
                )
        confirmation_valid = (
            confirmation_satisfied
            and confirmation_unexpired
            and confirmation_unconsumed
            and confirmation_payload_matches
            and confirmation_channel_matches
            and confirmation_row.task_id == task.task_id
        )

    approval = task.approval_ref or {}
    approval_approved = approval.get("decision") == "approved"
    approval_separation = approval.get("separation_check") == "passed"
    approval_revoked = bool(approval.get("revoked_at"))
    approval_unexpired = False
    approval_payload_matches = (
        approval.get("payload_hash") == task.payload_hash
        if approval
        else False
    )
    if approval.get("expires_at"):
        parsed = datetime.fromisoformat(
            str(approval["expires_at"]).replace("Z", "+00:00")
        )
        approval_unexpired = _to_utc(parsed) > now  # type: ignore[operator]
    approval_valid = (
        approval_approved
        and approval_separation
        and approval_unexpired
        and approval_payload_matches
        and not approval_revoked
    )

    decision_task_bound = False
    decision_fresh = False
    decision_supersedes = None
    policy_resolved = False
    if record is not None:
        decision_task_bound = record.task_id == task.task_id
        decision_fresh = _to_utc(record.expires_at) > now  # type: ignore[operator]
        decision_supersedes = record.supersedes_decision_id
        policy_resolved = bool(record.policy_version)

    grant_task_matches = bool(grant and grant.task_id == task.task_id)
    grant_decision_matches = bool(
        grant
        and record is not None
        and grant.decision_id == record.decision_id
        and grant.decision_hash == record.decision_hash
    )
    grant_revision_matches = bool(
        grant
        and record is not None
        and int(grant.task_revision) == int(record.task_revision or 0)
    )
    # Issue #78 deliberately does not persist a grant attempt number (see
    # ``grant_document``), so the task layer cannot compare S-07's attempt
    # number.  The grant is bound to the task/revision/decision; the attempt is
    # recorded on task_attempts and enforced there.
    grant_attempt_matches = bool(grant)
    grant_unexpired = bool(grant and _to_utc(grant.expires_at) > now)
    grant_scope_ok = bool(grant)
    grant_consumed_by_this_attempt = bool(
        grant
        and grant.status == "consumed"
        and task.attempt >= 1
        and grant.task_id == task.task_id
    )

    open_attempt = _has_open_attempt(session, task)
    retry_safe = bool(task.retry_safe) if safely_retryable is None else bool(
        safely_retryable
    )
    current_attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == task.task_id)
        .order_by(TaskAttempt.attempt_number.desc())
        .limit(1)
    )
    result_doc = dict(task.result or {})
    # C7: ``no_side_effects`` is never asserted by the service layer.  It is
    # derived from persisted reconciliation facts only: an explicit no-side-
    # effect proof, a reconciled stop, or a task that never opened an attempt.
    no_side_effects = bool(result_doc.get("no_side_effects")) or bool(
        result_doc.get("side_effects_reconciled")
    )
    if task.attempt == 0 and not open_attempt:
        # No attempt was ever opened, so no side effect can have been produced
        # through this task.  This is a structural fact, not a caller default.
        no_side_effects = True
    active_unreconciled = open_attempt and not bool(
        result_doc.get("no_side_effect_evidence")
    )

    # C6: both facts come from the persisted attempt row and its execution
    # result, never from a caller-supplied default.
    same_attempt_running_evidence = bool(
        current_attempt is not None
        and current_attempt.attempt_number == task.attempt
        and current_attempt.state == "running"
        and current_attempt.ended_at is None
    )
    attempt_finished_pending_verification = bool(
        current_attempt is not None
        and current_attempt.attempt_number == task.attempt
        and current_attempt.ended_at is not None
        and current_attempt.state == "verifying"
        and (
            result_doc.get("outcome") in {"completed", "succeeded"}
            or result_doc.get("attempt_finished_pending_verification")
        )
    )

    return TransitionContext(
        actor_verified=actor is not None,
        actor_active=bool(actor and actor.is_active),
        actor_authorized=bool(actor and _actor_authorized(session, actor, task)),
        actor_is_requester=bool(actor and actor.principal_id == task.requester_principal_id),
        actor_is_owner=bool(actor and actor.principal_id == task.owner_principal_id),
        actor_is_executor=bool(actor and actor.principal_id == task.executor_principal_id),
        actor_is_approver=bool(actor and actor.principal_id == task.approver_principal_id),
        state_revision=task.state_revision,
        expected_revision=expected_revision,
        goal_present=bool(task.summary),
        completion_criteria_present=bool(
            (task.goal or {}).get("completion_criteria")
        ),
        required_inputs_satisfied=bool((task.result or {}).get("inputs_satisfied", True)),
        missing_items=tuple((task.result or {}).get("missing_inputs", ())),
        owner_resolved=bool(task.owner_principal_id),
        owner_active=task.owner_account_status == "active",
        owner_escalation_present=task.owner_escalation is not None,
        approver_resolved=bool(task.approver_principal_id),
        approver_independent=bool(
            task.approver_principal_id
            and task.approver_principal_id
            not in {
                task.requester_principal_id,
                task.owner_principal_id,
                task.executor_principal_id,
            }
        ),
        assignee_present=bool(task.assignee_principal_id),
        executor_present=bool(task.executor_principal_id),
        record_completeness=completeness,
        execution_mode=task.execution_mode,
        scope_type=(task.resource_scope or {}).get("scope_type", "undetermined"),
        mode_capabilities_ok=task.execution_mode in {
            "advisory",
            "governed_resource_access",
        }
        or bool((task.result or {}).get("runtime_capabilities_verified")),
        decision_present=record is not None,
        decision_type=task.decision_type,
        decision_purpose=task.decision_purpose,
        decision_revision=int(task.decision_revision or 1),
        decision_supersedes=decision_supersedes,
        decision_task_bound=decision_task_bound,
        decision_fresh=decision_fresh,
        decision_invalidated=(
            task.decision_type == "deny"
            or (grant is not None and grant.status in {"revoked", "expired"})
        ),
        policy_resolved=policy_resolved,
        fail_closed=bool(
            record is not None and (record.document or {}).get("fail_closed", False)
        ),
        clarification_required=task.decision_type == "needs_clarification",
        confirmation_required=confirmation_required,
        approval_required=approval_required,
        grant_id=task.grant_id,
        grant_status=(
            grant.status if grant is not None else task.grant_status
        ),
        grant_task_matches=grant_task_matches,
        grant_revision_matches=grant_revision_matches,
        grant_decision_matches=grant_decision_matches,
        grant_attempt_matches=grant_attempt_matches,
        grant_unexpired=grant_unexpired,
        grant_scope_ok=grant_scope_ok,
        grant_consumed_by_this_attempt=grant_consumed_by_this_attempt,
        confirmation_valid=confirmation_valid,
        confirmation_satisfied=confirmation_satisfied,
        confirmation_payload_matches=confirmation_payload_matches,
        confirmation_unexpired=confirmation_unexpired,
        confirmation_unconsumed=confirmation_unconsumed,
        confirmation_channel_matches=confirmation_channel_matches,
        approval_valid=approval_valid,
        approval_approved=approval_approved,
        approval_separation_passed=approval_separation,
        approval_unexpired=approval_unexpired,
        approval_payload_matches=approval_payload_matches,
        gates_satisfied=(
            (not confirmation_required or confirmation_valid)
            and (not approval_required or approval_valid)
        ),
        attempt=task.attempt,
        max_attempts=task.max_attempts,
        retry_budget_remaining=task.retry_budget_remaining,
        attempt_started=task.attempt >= 1,
        attempt_open=open_attempt,
        active_attempt_unreconciled=active_unreconciled,
        stop_confirmed=task.stop_confirmed,
        stop_evidence=bool((task.result or {}).get("stop_evidence_refs")),
        no_side_effects=no_side_effects,
        side_effects_reconciled=bool(
            (task.result or {}).get("side_effects_reconciled", False)
        ),
        safely_retryable=retry_safe,
        retry_exhausted=(
            task.attempt >= task.max_attempts
            or task.retry_budget_remaining <= 0
            or not retry_safe
            or task.attempt == 0
        ),
        retry_allowed=task.retry_budget_remaining > 0,
        execution_handle_bound=bool(task.runtime_task_id or task.execution_ref),
        runtime_supported=task.execution_mode
        in {"advisory", "governed_resource_access"},
        result_present=bool((task.result or {}).get("result_ref")),
        evidence_present=bool((task.result or {}).get("evidence_refs")),
        verification_result=str(
            ((task.result or {}).get("verification") or {}).get(
                "result", "pending"
            )
        ),
        verification_passed=(
            ((task.result or {}).get("verification") or {}).get("result")
            == "passed"
        ),
        verification_partial_allowed=bool(
            (task.result or {}).get("partial_allowed", False)
        ),
        verification_inconclusive=(
            ((task.result or {}).get("verification") or {}).get("result")
            == "inconclusive"
        ),
        evidence_unavailable=bool(
            (task.result or {}).get("evidence_unavailable", False)
        ),
        owner_accepted_partial=bool(
            (task.result or {}).get("owner_accepted_partial", False)
        ),
        all_criteria_passed=bool(
            (task.result or {}).get("all_criteria_passed", False)
        ),
        needs_human_origin=task.needs_human_origin,
        same_attempt_running_evidence=same_attempt_running_evidence,
        attempt_finished_pending_verification=attempt_finished_pending_verification,
        no_side_effect_evidence=bool(
            (task.result or {}).get("no_side_effect_evidence", False)
        ),
    )


def _validate_evidence_refs(refs: Sequence[str]) -> tuple[str, ...]:
    """Validate stop/reconcile evidence references before persisting them."""
    values = tuple(refs)
    if not values:
        raise TaskError(
            "evidence_missing",
            "at least one evidence reference is required",
            context={"field": "evidence_refs"},
        )
    verification.validate_result_refs(None, values, require_result=False)
    return values


def _close_attempt_with_stop(
    session: Session,
    task: Task,
    *,
    state: str,
    now: datetime,
    evidence_refs: Sequence[str],
    result_ref: str | None = None,
    error_code: str | None = None,
    reason: str | None = None,
) -> None:
    """Close the current open attempt with stop evidence before a re-dispatch."""
    attempt = _current_attempt(session, task)
    if attempt is None or attempt.ended_at is not None:
        return
    _close_attempt(
        attempt,
        state=state,
        now=now,
        stop_confirmed=True,
        result_ref=result_ref,
        evidence_refs=evidence_refs,
        error_code=error_code,
        reason=reason,
    )


def _owner_escalation_document(
    task: Task, *, status: str, now: datetime, reason_code: str
) -> dict[str, Any]:
    return {
        "reason_code": reason_code,
        "owner_principal_id": task.owner_principal_id,
        "owner_employee_id": task.owner_employee_id,
        "owner_account_status": status,
        "escalated_at": _rfc3339(now),
        "requires_human": True,
    }


def _assert_completion_authority(
    session: Session, task: Task, *, now: datetime
) -> None:
    """Re-check the live grant and gates before declaring success.

    T36/T42/T43 must never succeed on an expired, revoked or consumed-by-
    another-attempt grant, a revoked/expired approval or a confirmation that
    was never satisfied.  A confirmation consumed by *this* attempt is allowed
    (that is what single-use consumption means).
    """
    grant = _grant_record(session, task)
    if grant is None or not task.grant_id:
        raise TaskError(
            "grant_missing",
            "completion requires the bound execution grant",
            context={"task_id": task.task_id},
        )
    if grant.task_id != task.task_id:
        raise TaskError(
            "grant_scope_mismatch",
            "the grant is bound to another task",
            context={"grant_id": grant.grant_id},
        )
    if (
        task.company_id is None
        or grant.company_id is None
        or grant.company_id != task.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "the grant is not bound to the task company",
            context={"grant_id": grant.grant_id, "field": "company_id"},
        )
    if grant.status == "revoked":
        raise TaskError("grant_revoked", context={"grant_id": grant.grant_id})
    if grant.status == "expired":
        raise TaskError("grant_expired", context={"grant_id": grant.grant_id})
    if grant.status == "consumed" and not (task.attempt >= 1):
        raise TaskError("grant_consumed", context={"grant_id": grant.grant_id})
    if _to_utc(grant.expires_at) <= now:  # type: ignore[operator]
        raise TaskError("grant_expired", context={"grant_id": grant.grant_id})
    record = _decision_record(session, task)
    if record is None or grant.decision_id != record.decision_id:
        raise TaskError(
            "grant_scope_mismatch",
            "the grant no longer matches the persisted decision",
            context={"grant_id": grant.grant_id},
        )
    if (
        record.company_id is None
        or record.company_id != task.company_id
        or record.company_id != grant.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "the decision is not bound to the task company",
            context={"decision_id": record.decision_id, "field": "company_id"},
        )
    _assert_task_budget(session, task, grant, now=now)

    constraints = dict(record.constraints or {})
    confirmation_required = bool(constraints.get("required_confirmation")) or (
        task.decision_type == "needs_confirmation"
    )
    if confirmation_required:
        row = _confirmation_row(
            session, (task.confirmation_ref or {}).get("confirmation_id")
        )
        if (
            row is None
            or row.task_id != task.task_id
            or row.payload_hash != task.payload_hash
            or row.status not in {"satisfied", "consumed"}
        ):
            raise TaskError(
                "confirmation_missing",
                "the confirmed payload is no longer valid for completion",
                context={"task_id": task.task_id},
            )
        if row.status == "satisfied" and _to_utc(row.expires_at) <= now:  # type: ignore[operator]
            raise TaskError(
                "task_confirmation_expired",
                "the confirmation expired before completion",
                context={"confirmation_id": row.confirmation_id},
            )

    approval_required = bool(constraints.get("required_approval")) or (
        task.decision_type == "needs_approval"
    )
    if approval_required:
        approval = task.approval_ref or {}
        expires_raw = approval.get("expires_at")
        expired = False
        if isinstance(expires_raw, str):
            parsed = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            expired = _to_utc(parsed) <= now  # type: ignore[operator]
        if (
            approval.get("decision") != "approved"
            or approval.get("separation_check") != "passed"
            or approval.get("payload_hash") != task.payload_hash
            or approval.get("revoked_at")
            or expired
        ):
            raise TaskError(
                "approval_missing",
                "the approval is no longer valid for completion",
                context={"task_id": task.task_id},
            )


def _approver_is_independent(
    approver: GovernancePrincipal | None, task: Task
) -> bool:
    if approver is None:
        return False
    if approver.principal_type != "person":
        return False
    if (
        approver.company_id is None
        or task.company_id is None
        or approver.company_id != task.company_id
    ):
        return False
    return approver.principal_id not in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
    }


def _approver_has_live_business_authority(
    session: Session,
    approver: GovernancePrincipal | None,
    *,
    company_id: int | None,
    capability: str | None,
) -> bool:
    """Re-check live directory/role state for business approval authority.

    This is the shared gate for both submit-time configured approvers and
    record-time independent approvals; a revoked role, inactive employee or
    cross-company approver fails closed.
    """
    if approver is None or approver.principal_type != "person":
        return False
    if approver.employee_id is None:
        return False
    if company_id is None or approver.company_id != company_id:
        return False
    return employee_has_business_approval_authority(
        session,
        approver.employee_id,
        capability=capability,
        company_id=company_id,
    )


# ---------------------------------------------------------------------------
# Necessity
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NecessityResult:
    """Deterministic outcome of the duplicate/missing-input/already-done check."""

    outcome: str
    existing_task_id: str | None = None
    missing_inputs: tuple[str, ...] = field(default_factory=tuple)
    reason_code: str | None = None

    @property
    def is_new(self) -> bool:
        return self.outcome == NecessityDecision.NEW


def classify_necessity(
    session: Session,
    *,
    requester: GovernancePrincipal,
    goal: Mapping[str, Any] | None,
    provided_inputs: Sequence[str] | None = None,
    goal_hash: str | None = None,
    operation_key: str | None = None,
    operation_fingerprint: str | None = None,
    call_role: str | None = None,
    service_id: int | None = None,
    natural_business_key: str | None = None,
) -> NecessityResult:
    """Classify a submission before creating anything.

    * ``missing_input``      -- the goal declares required inputs that were not
                                supplied (or the goal itself is incomplete);
    * ``already_satisfied``  -- the same requester already has a ``succeeded``
                                task with an identical goal (or a succeeded
                                primary write on the same business operation);
    * ``duplicate``          -- the same requester already has a live task with
                                an identical goal (or an active/unknown/conflicting
                                business operation);
    * ``new``                -- safe to create.
    """
    inputs = {str(item) for item in (provided_inputs or ())}
    try:
        normalized_goal = verification.validate_goal(goal)
    except TaskError as exc:
        return NecessityResult(
            NecessityDecision.MISSING_INPUT,
            missing_inputs=(str(exc.context.get("field", "goal")),),
            reason_code=exc.reason_code,
        )
    required = set(normalized_goal.get("required_inputs") or ())
    missing = tuple(sorted(required - inputs))
    if missing:
        return NecessityResult(
            NecessityDecision.MISSING_INPUT,
            missing_inputs=missing,
            reason_code="required_input_missing",
        )
    if (operation_key is not None or natural_business_key is not None) and requester.company_id is not None:
        from app.plans.models import BusinessOperation
        from app.plans.service import SIDE_EFFECT_CALL_ROLES

        if natural_business_key is not None:
            # Cross-service natural-key check: never filter by service_id.
            op_stmt = select(BusinessOperation).where(
                BusinessOperation.company_id == requester.company_id,
                or_(
                    BusinessOperation.natural_business_key == natural_business_key,
                    BusinessOperation.operation_key == operation_key,
                ),
            )
        else:
            op_stmt = select(BusinessOperation).where(
                BusinessOperation.company_id == requester.company_id,
                BusinessOperation.operation_key == operation_key,
            )
        op_rows = list(
            session.scalars(
                op_stmt.execution_options(populate_existing=True)
            ).all()
        )
        check_side_effects = call_role is None or call_role in SIDE_EFFECT_CALL_ROLES
        for op_row in op_rows:
            if (
                operation_fingerprint is not None
                and op_row.status in {"open", "in_flight", "unknown", "succeeded"}
                and op_row.operation_fingerprint != operation_fingerprint
            ):
                return NecessityResult(
                    NecessityDecision.DUPLICATE,
                    existing_task_id=op_row.active_writer_task_id,
                    reason_code="task_idempotency_conflict",
                )
            if check_side_effects:
                if op_row.status == "succeeded":
                    return NecessityResult(
                        NecessityDecision.ALREADY_SATISFIED,
                        existing_task_id=op_row.active_writer_task_id,
                        reason_code="task_already_satisfied",
                    )
                if (
                    op_row.status in {"in_flight", "unknown"}
                    or op_row.active_writer_task_id is not None
                ):
                    return NecessityResult(
                        NecessityDecision.DUPLICATE,
                        existing_task_id=op_row.active_writer_task_id,
                        reason_code="task_duplicate",
                    )
                if op_row.status in {"superseded", "compensated"}:
                    return NecessityResult(
                        NecessityDecision.DUPLICATE,
                        existing_task_id=op_row.active_writer_task_id,
                        reason_code="task_idempotency_conflict",
                    )
    fingerprint = goal_hash or payload_hash(normalized_goal)

    succeeded = session.scalar(
        select(Task.task_id)
        .where(
            Task.requester_principal_id == requester.principal_id,
            Task.company_id.is_not(None),
            Task.company_id == requester.company_id,
            Task.goal_hash == fingerprint,
            Task.state == "succeeded",
        )
        .limit(1)
    )
    if succeeded is not None:
        return NecessityResult(
            NecessityDecision.ALREADY_SATISFIED,
            existing_task_id=succeeded,
            reason_code="evidence_missing",
        )
    live = session.scalar(
        select(Task.task_id)
        .where(
            Task.requester_principal_id == requester.principal_id,
            Task.company_id.is_not(None),
            Task.company_id == requester.company_id,
            Task.goal_hash == fingerprint,
            Task.state.notin_(tuple(TASK_TERMINAL_STATES) + ("failed",)),
        )
        .limit(1)
    )
    if live is not None:
        return NecessityResult(
            NecessityDecision.DUPLICATE,
            existing_task_id=live,
            reason_code="task_duplicate",
        )
    return NecessityResult(NecessityDecision.NEW)


# ---------------------------------------------------------------------------
# Submission
# ---------------------------------------------------------------------------


def _request_fingerprint(
    *,
    goal_hash: str,
    payload_hash_value: str,
    owner: GovernancePrincipal,
    executor: GovernancePrincipal,
    approver: GovernancePrincipal | None,
    priority: str,
    due_at: datetime | None,
    sla: Mapping[str, Any],
    execution_mode: str,
    scope: Mapping[str, Any],
    capabilities: Sequence[str],
    max_calls: int = 1,
    max_runtime_seconds: int = 300,
    max_cost_units: float | None = None,
) -> str:
    return payload_hash(
        {
            "goal_hash": goal_hash,
            "payload_hash": payload_hash_value,
            "owner": owner.principal_id,
            "executor": executor.principal_id,
            "approver": approver.principal_id if approver else None,
            "priority": priority,
            "due_at": _rfc3339(_to_utc(due_at)) if due_at else None,
            "sla": dict(sla),
            "execution_mode": execution_mode,
            "scope": dict(scope),
            "capabilities": sorted(capabilities),
            "max_calls": max_calls,
            "max_runtime_seconds": max_runtime_seconds,
            "max_cost_units": max_cost_units,
        }
    )


def submit_task(
    session: Session,
    *,
    requester: GovernancePrincipal,
    idempotency_key: str,
    goal: Mapping[str, Any],
    owner: GovernancePrincipal,
    executor: GovernancePrincipal,
    assignee: GovernancePrincipal | None = None,
    approver: GovernancePrincipal | None = None,
    summary: str | None = None,
    priority: str = "normal",
    priority_authorized_by: str | None = None,
    priority_rationale: str | None = None,
    due_at: datetime | None = None,
    sla: Mapping[str, Any] | None = None,
    execution_mode: str = "advisory",
    resource_scope: Mapping[str, Any] | None = None,
    requested_capabilities: Sequence[str] = (),
    policy_set_id: str = DEFAULT_POLICY_SET_ID,
    policy_version: str | None = None,
    payload: Mapping[str, Any] | None = None,
    confirmation_ref: Mapping[str, Any] | None = None,
    approval_ref: Mapping[str, Any] | None = None,
    provided_inputs: Sequence[str] | None = None,
    max_attempts: int = 3,
    retry_budget: int | None = None,
    retry_safe: bool = True,
    max_calls: int = 1,
    max_runtime_seconds: int = 300,
    max_cost_units: float | None = None,
    client_task_ref: str | None = None,
    correlation_id: str | None = None,
    runtime_capabilities_verified: bool = False,
    auth_source: Mapping[str, Any] | None = None,
    required_auth_scopes: Sequence[str] | None = None,
    request_record_id: int | None = None,
    business_operation_id: int | None = None,
    business_content: Mapping[str, Any] | None = None,
    call_role: str | None = None,
    target_object_version: str | None = None,
    verification_target: str | None = None,
    verification_round: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Create, evaluate and (when admissible) queue one task.

    The submission idempotency key is scoped to the verified requester: the same
    key with the same canonical request returns the existing task without a
    second side effect; the same key with a different request is a conflict.
    """
    timestamp = now or _utcnow()
    _require_actor(requester)
    if not idempotency_key.startswith("idem_") or len(idempotency_key) < 9:
        raise TaskError(
            "required_input_missing",
            "idempotency_key must match idem_*",
            context={"field": "idempotency_key"},
        )
    if owner is None:
        raise OwnerError(
            "accountable_owner_missing",
            "an accountable owner is required",
            context={"field": "owner"},
        )
    _require_actor(owner)
    if owner.principal_type != "person":
        raise OwnerError(
            "accountable_owner_unresolved",
            "the accountable owner must be a person or organisation role",
            context={"principal_type": owner.principal_type},
        )
    if executor is None:
        raise TaskError(
            "accountable_owner_unresolved",
            "an executor is required",
            context={"field": "executor"},
        )
    _require_actor(executor)
    assignee = assignee or executor
    _require_actor(assignee)

    if (
        isinstance(max_attempts, bool)
        or not isinstance(max_attempts, int)
        or max_attempts < 1
        or max_attempts > 100
    ):
        raise TaskError(
            "required_input_missing",
            "max_attempts must be between 1 and 100",
            context={"field": "max_attempts"},
        )
    if retry_budget is not None and (
        isinstance(retry_budget, bool) or not isinstance(retry_budget, int)
    ):
        raise TaskError(
            "required_input_missing",
            "retry_budget must be an integer",
            context={"field": "retry_budget"},
        )
    budget = (
        max(0, max_attempts - 1)
        if retry_budget is None
        else int(retry_budget)
    )
    if budget < 0 or budget > 100:
        raise TaskError(
            "required_input_missing",
            "retry_budget must be between 0 and 100",
            context={"field": "retry_budget"},
        )

    level, authorized_by, rationale = scheduling.effective_priority(
        priority,
        authorized_by=priority_authorized_by,
        rationale=priority_rationale,
    )
    if level == "urgent" and authorized_by:
        # C-urgent: a caller-supplied string is not authority.  Resolve the
        # named principal from the directory and require a real management or
        # approval permission.
        try:
            authorizer = resolve_principal(session, authorized_by)
        except GovernanceError as exc:
            raise TaskError(
                "task_priority_unauthorized",
                "the urgent authorising principal cannot be resolved",
                context={"authorized_by": authorized_by, **exc.context},
            ) from exc
        if not _urgency_authority(authorizer):
            raise TaskError(
                "task_priority_unauthorized",
                "the urgent authorising principal lacks urgency authority",
                context={"authorized_by": authorizer.principal_id},
            )
    if (
        isinstance(max_calls, bool)
        or not isinstance(max_calls, int)
        or max_calls < 1
        or max_calls > 1000
    ):
        raise TaskError(
            "required_input_missing",
            "max_calls must be an integer between 1 and 1000",
            context={"field": "max_calls"},
        )
    if (
        isinstance(max_runtime_seconds, bool)
        or not isinstance(max_runtime_seconds, int)
        or max_runtime_seconds < 1
        or max_runtime_seconds > 86400
    ):
        raise TaskError(
            "required_input_missing",
            "max_runtime_seconds must be an integer between 1 and 86400",
            context={"field": "max_runtime_seconds"},
        )
    if max_cost_units is not None and (
        isinstance(max_cost_units, bool) or float(max_cost_units) < 0
    ):
        raise TaskError(
            "required_input_missing",
            "max_cost_units must be non-negative",
            context={"field": "max_cost_units"},
        )
    normalized_goal = verification.validate_goal(goal)
    goal_hash = payload_hash(normalized_goal)
    scope = _normalized_scope(resource_scope)
    sla_value = _normalize_sla(sla)
    capabilities = tuple(dict.fromkeys(requested_capabilities))
    for capability in capabilities:
        if not isinstance(capability, str) or "@" not in capability:
            raise TaskError(
                "capability_not_granted",
                f"malformed capability {capability!r}",
                context={"field": "requested_capabilities"},
            )
    if not capabilities:
        raise TaskError(
            "required_input_missing",
            "at least one requested capability is required",
            context={"field": "requested_capabilities"},
        )
    if approver is not None:
        _require_actor(approver)
        if approver.principal_id in {
            requester.principal_id,
            owner.principal_id,
            executor.principal_id,
        }:
            raise OwnerError(
                "self_approval_forbidden",
                "the approver must be independent of requester, owner and executor",
                context={"approver": approver.principal_id},
            )

    # Every participant must resolve to one verified company before any task
    # row is created; organisation-less or cross-company submissions fail
    # closed instead of persisting a task without a company scope.
    participant_principals = [requester, owner, executor, assignee]
    if approver is not None:
        participant_principals.append(approver)
    participant_companies: set[int] = set()
    for participant in participant_principals:
        if participant.company_id is None:
            raise TaskError(
                "identity_unverified",
                "all task participants must belong to a company",
                context={
                    "field": "company_id",
                    "reason": "company_scope_missing",
                    "principal_id": participant.principal_id,
                },
            )
        participant_companies.add(participant.company_id)
    if len(participant_companies) != 1:
        raise TaskError(
            "identity_unverified",
            "all task participants must belong to the same company",
            context={"field": "company_id", "reason": "participant_company_mismatch"},
        )
    company_id = next(iter(participant_companies))

    # Layer-2 business-operation locking MUST happen before AuthorizationSource
    # and Task locks (global DAG: BusinessOperation -> AuthorizationSource ->
    # Task -> TaskLease).
    locked_operation = None
    effective_call_role: str | None = None
    derived_execution_payload: dict[str, Any] | None = None
    if request_record_id is not None:
        from app.plans.errors import PlanError
        from app.plans.service import validate_request_company

        try:
            validate_request_company(
                session, company_id=company_id, request_id=request_record_id
            )
        except PlanError as exc:
            raise TaskError(
                "identity_unverified"
                if exc.reason_code == "business_operation_company_mismatch"
                else "required_input_missing",
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc

    if business_operation_id is not None:
        from app.plans.errors import PlanError
        from app.plans.keys import (
            EXCLUDED_FINGERPRINT_KEYS,
            build_layered_task_goal,
            canonical_operation_fingerprint,
        )
        from app.plans.service import (
            SIDE_EFFECT_CALL_ROLES,
            lock_business_operation_scope,
        )

        effective_call_role = call_role or "primary_write"
        try:
            locked_operation, _siblings, locked_parent = lock_business_operation_scope(
                session,
                company_id=company_id,
                operation_id=business_operation_id,
                include_parent=True,
            )
        except PlanError as exc:
            code = (
                "identity_unverified"
                if exc.reason_code == "business_operation_company_mismatch"
                else "required_input_missing"
            )
            raise TaskError(
                code,
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc

        if effective_call_role == "compensation":
            if (
                locked_operation.relation_kind != "compensation"
                or locked_parent is None
            ):
                raise TaskError(
                    "required_input_missing",
                    "compensation call_role requires a compensation operation linked to a parent",
                    context={"operation_id": locked_operation.operation_id},
                )
            if locked_parent.status == "compensated":
                raise TaskError(
                    "task_already_satisfied",
                    "parent business operation has already been compensated",
                    context={"parent_operation_id": locked_parent.operation_id},
                )
            if locked_parent.status != "succeeded":
                raise TaskError(
                    "task_idempotency_conflict",
                    "parent business operation must be succeeded before compensation",
                    context={
                        "parent_operation_id": locked_parent.operation_id,
                        "parent_status": locked_parent.status,
                    },
                )
        elif (
            effective_call_role == "primary_write"
            and locked_operation.relation_kind == "compensation"
        ):
            raise TaskError(
                "required_input_missing",
                "compensation operation must be submitted with call_role='compensation'",
                context={"operation_id": locked_operation.operation_id},
            )
        elif (
            effective_call_role == "primary_write"
            and locked_operation.relation_kind == "replacement"
            and (locked_parent is None or locked_parent.status != "superseded")
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "replacement operation requires its parent operation to be superseded",
                context={
                    "operation_id": locked_operation.operation_id,
                    "parent_status": (
                        locked_parent.status if locked_parent is not None else None
                    ),
                },
            )

        if effective_call_role in SIDE_EFFECT_CALL_ROLES:
            if payload is None and business_content is None:
                raise TaskError(
                    "required_input_missing",
                    "business_content or payload is required for side-effecting business operation submission",
                    context={"field": "payload"},
                )
            if payload is None:
                assert business_content is not None
                try:
                    _cleaned_bc, recomputed_fp = canonical_operation_fingerprint(
                        business_content
                    )
                except PlanError as exc:
                    raise TaskError(
                        "required_input_missing",
                        str(exc),
                        context={"reason": exc.reason_code, **exc.context},
                    ) from exc
                derived_execution_payload = dict(business_content)
            else:
                derived_execution_payload = dict(payload)
                if "business_content" in derived_execution_payload:
                    nested = derived_execution_payload["business_content"]
                    if not isinstance(nested, Mapping):
                        raise TaskError(
                            "required_input_missing",
                            "payload.business_content must be a mapping",
                            context={"field": "payload.business_content"},
                        )
                    extra_keys = sorted(
                        str(k)
                        for k in derived_execution_payload
                        if k != "business_content"
                        and str(k) not in EXCLUDED_FINGERPRINT_KEYS
                    )
                    if extra_keys:
                        raise TaskError(
                            "task_idempotency_conflict",
                            "payload contains non-metadata fields outside payload.business_content",
                            context={
                                "operation_id": locked_operation.operation_id,
                                "reason": "business_content_extra_payload_fields",
                                "fields": extra_keys,
                            },
                        )
                    payload_source: Mapping[str, Any] = nested
                else:
                    payload_source = derived_execution_payload
                try:
                    _cleaned_sub, recomputed_fp = canonical_operation_fingerprint(
                        payload_source
                    )
                except PlanError as exc:
                    raise TaskError(
                        "required_input_missing",
                        str(exc),
                        context={"reason": exc.reason_code, **exc.context},
                    ) from exc
                if business_content is not None:
                    try:
                        _cleaned_arg, arg_fp = canonical_operation_fingerprint(
                            business_content
                        )
                    except PlanError as exc:
                        raise TaskError(
                            "required_input_missing",
                            str(exc),
                            context={"reason": exc.reason_code, **exc.context},
                        ) from exc
                    if arg_fp != recomputed_fp:
                        raise TaskError(
                            "task_idempotency_conflict",
                            "business_content conflicts with execution payload",
                            context={
                                "operation_id": locked_operation.operation_id,
                                "reason": "business_content_payload_mismatch",
                            },
                        )
            if recomputed_fp != locked_operation.operation_fingerprint:
                raise TaskError(
                    "task_idempotency_conflict",
                    "submitted business content fingerprint does not match registered business operation",
                    context={
                        "operation_id": locked_operation.operation_id,
                        "reason": "business_operation_fingerprint_mismatch",
                    },
                )
            registered_version = (
                locked_operation.canonical_content.get("target_object_version")
                if isinstance(locked_operation.canonical_content, Mapping)
                else None
            )
            if (
                target_object_version is not None
                and registered_version is not None
                and str(registered_version) != str(target_object_version)
            ):
                raise TaskError(
                    "task_idempotency_conflict",
                    "target_object_version does not match registered business operation",
                    context={
                        "operation_id": locked_operation.operation_id,
                        "reason": "target_object_version_mismatch",
                    },
                )

        try:
            normalized_goal = build_layered_task_goal(
                base_goal=normalized_goal,
                operation_key=locked_operation.operation_key,
                operation_fingerprint=locked_operation.operation_fingerprint,
                call_role=effective_call_role,
                target_object_version=target_object_version,
                verification_target=verification_target,
                verification_round=verification_round,
            )
        except PlanError as exc:
            raise TaskError(
                "required_input_missing",
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc
        goal_hash = payload_hash(normalized_goal)

    execution_payload = (
        derived_execution_payload
        if derived_execution_payload is not None
        else dict(
            payload
            if payload is not None
            else {
                "goal": normalized_goal,
                "resource_scope": scope,
                "requested_capabilities": list(capabilities),
                "execution_mode": execution_mode,
            }
        )
    )
    payload_hash_value = payload_hash(execution_payload)
    request_hash = _request_fingerprint(
        goal_hash=goal_hash,
        payload_hash_value=payload_hash_value,
        owner=owner,
        executor=executor,
        approver=approver,
        priority=level,
        due_at=due_at,
        sla=sla_value,
        execution_mode=execution_mode,
        scope=scope,
        capabilities=capabilities,
        max_calls=max_calls,
        max_runtime_seconds=max_runtime_seconds,
        max_cost_units=max_cost_units,
    )
    correlation = correlation_id or _new_id("corr_")

    # Idempotency: same key + same canonical request returns the same task.
    existing = session.scalar(
        select(Task).where(
            Task.requester_principal_id == requester.principal_id,
            Task.idempotency_key == idempotency_key,
        )
    )
    if existing is not None:
        if existing.company_id is None or existing.company_id != company_id:
            raise TaskError(
                "identity_unverified",
                "the idempotency key is bound to a different company scope",
                context={
                    "field": "company_id",
                    "reason": "idempotent_replay_company_mismatch",
                },
            )
        if existing.request_hash != request_hash:
            raise IdempotencyConflict(
                existing.task_id, idempotency_key=idempotency_key
            )
        return existing

    if approver is not None and not _approver_has_live_business_authority(
        session,
        approver,
        company_id=company_id,
        capability=capabilities[0],
    ):
        raise OwnerError(
            "task_approver_unresolved",
            "the configured approver lacks active business approval authority",
            context={
                "approver": approver.principal_id,
                "field": "approver",
            },
        )

    necessity = classify_necessity(
        session,
        requester=requester,
        goal=normalized_goal,
        provided_inputs=provided_inputs,
        goal_hash=goal_hash,
        operation_key=(
            locked_operation.operation_key if locked_operation is not None else None
        ),
        operation_fingerprint=(
            locked_operation.operation_fingerprint
            if locked_operation is not None
            else None
        ),
        call_role=effective_call_role,
        service_id=(
            locked_operation.service_id if locked_operation is not None else None
        ),
        natural_business_key=(
            locked_operation.natural_business_key
            if locked_operation is not None
            else None
        ),
    )
    if necessity.outcome == NecessityDecision.MISSING_INPUT:
        raise TaskError(
            necessity.reason_code or "required_input_missing",
            "the submission is missing required inputs",
            context={"missing_inputs": list(necessity.missing_inputs)},
        )
    if necessity.outcome == NecessityDecision.ALREADY_SATISFIED:
        raise TaskError(
            "task_already_satisfied",
            "an equivalent task has already succeeded",
            context={"existing_task_id": necessity.existing_task_id},
        )
    if necessity.outcome == NecessityDecision.DUPLICATE:
        duplicate_code = (
            "task_idempotency_conflict"
            if necessity.reason_code == "task_idempotency_conflict"
            else "task_duplicate"
        )
        raise TaskError(
            duplicate_code,
            "an equivalent task is already in flight",
            context={"existing_task_id": necessity.existing_task_id},
        )

    primary_capability = capabilities[0]
    contract = resolve_capability_contract(
        session, company_id=company_id, capability=primary_capability
    )
    if locked_operation is not None and effective_call_role is not None:
        from app.dispatch.catalog.models import DispatchCapability, DispatchService
        from app.tasks.auth_source import contract_declaration_is_read_only

        for cap_name in capabilities:
            resolved_contract = (
                contract
                if cap_name == primary_capability
                else resolve_capability_contract(
                    session, company_id=company_id, capability=cap_name
                )
            )
            cap_service = session.scalar(
                select(DispatchService).where(
                    DispatchService.service_key == resolved_contract.service_key
                )
            )
            if cap_service is None or cap_service.id != locked_operation.service_id:
                raise TaskError(
                    "capability_not_granted",
                    "requested capability does not belong to the business operation service",
                    context={
                        "operation_id": locked_operation.operation_id,
                        "capability": cap_name,
                        "reason": "business_operation_service_mismatch",
                    },
                )
            if effective_call_role in {"preview", "verify_readback"}:
                cap_row = session.scalar(
                    select(DispatchCapability).where(
                        DispatchCapability.service_id == cap_service.id,
                        DispatchCapability.tool_contract_id
                        == resolved_contract.tool_contract_id,
                        DispatchCapability.tool_contract_version
                        == resolved_contract.tool_contract_version,
                    )
                )
                if cap_row is None or not contract_declaration_is_read_only(
                    cap_row.declaration, driver_kind=cap_service.driver_kind
                ):
                    raise TaskError(
                        "capability_not_granted",
                        "preview/verify_readback requires a proven read-only capability contract",
                        context={
                            "operation_id": locked_operation.operation_id,
                            "capability": cap_name,
                            "call_role": effective_call_role,
                            "reason": "read_only_contract_required",
                        },
                    )
    normalized_auth_source: dict[str, Any] | None = None
    if auth_source is not None:
        if execution_mode == "managed_execution":
            raise TaskError(
                "unsupported_execution_mode",
                "hub-authorized tasks cannot use the frozen legacy managed_execution runtime track",
                context={
                    "reason": "hub_auth_legacy_managed_track_forbidden",
                    "execution_mode": execution_mode,
                },
            )
        derived_required = resolve_required_auth_scopes(
            session,
            company_id=company_id,
            capabilities=capabilities,
            explicit_required_scopes=required_auth_scopes,
        )
        normalized_auth_source = normalize_task_auth_source(
            auth_source,
            required_scopes=derived_required,
            scope_ceiling=auth_source.get("scopes"),
        )
        locked_auth_row = lock_auth_source_row(session, normalized_auth_source)
        auth_now = now or _utcnow()
        verify_locked_auth_source(
            session,
            task_company_id=company_id,
            task_requester_employee_id=requester.employee_id,
            auth_source=normalized_auth_source,
            locked_row=locked_auth_row,
            required_scopes=derived_required,
            now=auth_now,
        )

    initial_result: dict[str, Any] = {
        "runtime_capabilities_verified": runtime_capabilities_verified,
        "inputs_satisfied": True,
    }
    if normalized_auth_source is not None:
        initial_result[HUB_AUTH_RESULT_KEY] = normalized_auth_source
        initial_result["authorization_status"] = "active"

    task = Task(
        company_id=company_id,
        task_id=_new_id("task_"),
        idempotency_key=idempotency_key,
        request_hash=request_hash,
        goal_hash=goal_hash,
        client_task_ref=client_task_ref,
        correlation_id=correlation,
        requester_principal_id=requester.principal_id,
        requester_employee_id=requester.employee_id,
        owner_principal_id=owner.principal_id,
        owner_employee_id=owner.employee_id,
        owner_account_status=_owner_status(session, owner),
        assignee_principal_id=assignee.principal_id,
        executor_principal_id=executor.principal_id,
        executor_principal_type=executor.principal_type,
        executor_employee_id=executor.employee_id,
        approver_principal_id=approver.principal_id if approver else None,
        approver_employee_id=approver.employee_id if approver else None,
        summary=summary or normalized_goal["summary"],
        goal=normalized_goal,
        priority=level,
        priority_requested=priority,
        priority_rationale=rationale,
        priority_authorized_by=authorized_by,
        due_at=_to_utc(due_at),
        sla=sla_value,
        execution_mode=execution_mode,
        resource_scope=scope,
        requested_capabilities=list(capabilities),
        policy_set_id=policy_set_id,
        policy_version=policy_version,
        state="draft",
        state_revision=0,
        attempt=0,
        max_attempts=max_attempts,
        retry_budget_remaining=budget,
        payload=execution_payload,
        payload_hash=payload_hash_value,
        retry_safe=retry_safe,
        max_calls=max_calls,
        max_runtime_seconds=max_runtime_seconds,
        max_cost_units=(
            float(max_cost_units) if max_cost_units is not None else None
        ),
        created_at=timestamp,
        updated_at=timestamp,
        result=initial_result,
    )
    bind_task_contract(task, contract)
    completeness, incomplete_reason = _record_completeness(task)
    task.record_completeness = completeness
    task.incomplete_reason = incomplete_reason
    task.submitted_at = timestamp

    # Claim the idempotency key before any PDP side effect.  A concurrent
    # duplicate blocks on the unique index and is resolved to the existing row
    # instead of creating a second decision/outbox event.
    try:
        with session.begin_nested():
            session.add(task)
            session.flush()
    except IntegrityError:
        existing = session.scalar(
            select(Task).where(
                Task.requester_principal_id == requester.principal_id,
                Task.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            if existing.company_id is None or existing.company_id != company_id:
                raise TaskError(
                    "identity_unverified",
                    "the idempotency key is bound to a different company scope",
                    context={
                        "field": "company_id",
                        "reason": "idempotent_replay_company_mismatch",
                    },
                ) from None
            if existing.request_hash != request_hash:
                raise IdempotencyConflict(
                    existing.task_id, idempotency_key=idempotency_key
                ) from None
            return existing
        # C8: the partial unique index serialised two equivalent goals that
        # were submitted concurrently with different idempotency keys.  The
        # loser is answered deterministically instead of creating a duplicate.
        duplicate = session.scalar(
            select(Task.task_id)
            .where(
                Task.requester_principal_id == requester.principal_id,
                Task.company_id.is_not(None),
                Task.company_id == company_id,
                Task.goal_hash == goal_hash,
                Task.state.notin_(tuple(TASK_TERMINAL_STATES) + ("failed",)),
            )
            .limit(1)
        )
        if duplicate is not None:
            raise TaskError(
                "task_duplicate",
                "an equivalent task is already in flight",
                context={"existing_task_id": duplicate},
            ) from None
        raise

    if locked_operation is not None and effective_call_role is not None:
        from app.plans.errors import PlanError
        from app.plans.service import claim_operation_writer

        try:
            claim_operation_writer(
                session,
                company_id=company_id,
                operation_id=locked_operation.id,
                task_id=task.task_id,
                call_role=effective_call_role,
                request_id=request_record_id,
                target_object_version=target_object_version,
                verification_round=verification_round,
                now=timestamp,
            )
        except PlanError as exc:
            if exc.reason_code == "business_operation_already_succeeded":
                mapped_code = "task_already_satisfied"
            elif exc.reason_code == "business_operation_conflict":
                mapped_code = "task_idempotency_conflict"
            elif exc.reason_code == "business_operation_company_mismatch":
                mapped_code = "identity_unverified"
            else:
                mapped_code = "task_duplicate"
            raise TaskError(
                mapped_code,
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc

    ctx = _base_context(session, task, requester, now=timestamp)
    _perform_transition(
        session,
        task,
        requester,
        event="task.created",
        target="draft",
        ctx=ctx,
        now=timestamp,
    )

    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=capabilities[0],
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=scope,
            priority=level,
            execution_mode=execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=confirmation_ref,
            approval_ref=approval_ref,
            payload_hash=payload_hash_value,
            policy_set_id=policy_set_id,
            policy_version=policy_version,
            correlation_id=correlation,
        ),
        now=timestamp,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    _apply_decision(
        session,
        task,
        requester,
        decision,
        from_state="draft",
        now=timestamp,
        runtime_capabilities_verified=runtime_capabilities_verified,
    )
    return task


# ---------------------------------------------------------------------------
# Evaluation / gates
# ---------------------------------------------------------------------------


def _apply_decision(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    decision: GovernanceDecision,
    *,
    from_state: str,
    now: datetime,
    runtime_capabilities_verified: bool = False,
) -> None:
    record = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == decision.decision_id
        )
    )
    if record is None:  # pragma: no cover - the PDP always persists
        raise TaskError(
            "required_input_missing",
            "the PDP decision was not persisted",
            context={"decision_id": decision.decision_id},
        )
    task.decision_id = decision.decision_id
    task.decision_revision = decision.decision_revision
    task.decision_type = decision.decision_type
    task.decision_purpose = decision.decision_purpose
    task.policy_set_id = record.policy_set_id
    task.policy_version = record.policy_version
    task.policy_content_hash = record.policy_content_hash
    task.evaluated_at = now
    # Persist only the policy-bounded task caps: a submitted task may never
    # carry a budget ceiling above what its decision authorises, so no later
    # grant can be narrower than the task cap it claims to enforce.
    _clamped_task_budget(task, record)
    if runtime_capabilities_verified:
        task.result = {**dict(task.result or {}), "runtime_capabilities_verified": True}

    event_by_source = {
        "draft": ("task.evaluated", "task.evaluated"),
        "awaiting_clarification": (
            "clarification.provided",
            "clarification.provided",
        ),
        "awaiting_confirmation": ("confirmation.recorded", "confirmation.recorded"),
        "awaiting_approval": ("approval.recorded", "approval.recorded"),
    }
    if from_state not in event_by_source:
        raise TaskError(
            "task_invalid_transition",
            f"cannot apply an evaluation from {from_state!r}",
            context={"from_state": from_state},
        )
    event, _ = event_by_source[from_state]
    ctx = _base_context(session, task, actor, now=now)
    _perform_transition(
        session,
        task,
        actor,
        event=event,
        target="evaluated",
        ctx=ctx,
        now=now,
    )
    _after_evaluated(
        session,
        task,
        actor,
        decision,
        now=now,
        runtime_capabilities_verified=runtime_capabilities_verified,
    )


def _reapply_decision_after_reassignment(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    *,
    now: datetime,
) -> None:
    """Re-evaluate an ``evaluated`` task after responsibility changed.

    The old decision/grant is already invalidated by the caller.  This mirrors
    :func:`_after_evaluated` without the ``draft -> evaluated`` edge: the task is
    already evaluated, so only the downstream T04-T08 edge is applied.
    """
    record = _decision_record(session, task)
    contract = resolve_task_contract(session, task)
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=(task.requested_capabilities or [""])[0],
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=task.confirmation_ref,
            approval_ref=_approval_document(task),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
            decision_purpose="initial_execution",
            supersedes_decision_id=record.decision_id if record is not None else None,
        ),
        now=now,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    new_record = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == decision.decision_id
        )
    )
    if new_record is None:  # pragma: no cover - the PDP always persists
        raise TaskError(
            "required_input_missing",
            "the PDP decision was not persisted",
            context={"decision_id": decision.decision_id},
        )
    task.decision_id = decision.decision_id
    task.decision_revision = decision.decision_revision
    task.decision_type = decision.decision_type
    task.decision_purpose = decision.decision_purpose
    task.policy_set_id = new_record.policy_set_id
    task.policy_version = new_record.policy_version
    task.policy_content_hash = new_record.policy_content_hash
    task.evaluated_at = now
    _clamped_task_budget(task, new_record)
    session.flush()
    _after_evaluated(
        session,
        task,
        actor,
        decision,
        now=now,
        runtime_capabilities_verified=bool(
            (task.result or {}).get("runtime_capabilities_verified", False)
        ),
    )


def _after_evaluated(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    decision: GovernanceDecision,
    *,
    now: datetime,
    runtime_capabilities_verified: bool,
) -> None:
    if decision.decision_type == "deny":
        ctx = _base_context(session, task, actor, now=now)
        _perform_transition(
            session,
            task,
            actor,
            event="governance.denied",
            target="denied",
            ctx=ctx,
            reason_code=(
                decision.reason_codes[0] if decision.reason_codes else "policy_denied"
            ),
            now=now,
        )
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "stop_confirmed": True,
            "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
        }
        session.flush()
        return

    if decision.decision_type == "needs_clarification":
        missing = tuple(decision.reason_codes)
        task.result = {**dict(task.result or {}), "missing_inputs": list(missing)}
        ctx = replace(
            _base_context(session, task, actor, now=now),
            missing_items=missing or ("required_input_missing",),
        )
        _perform_transition(
            session,
            task,
            actor,
            event="governance.clarification_required",
            target="awaiting_clarification",
            ctx=ctx,
            reason_code=missing[0] if missing else "required_input_missing",
            now=now,
        )
        return

    if decision.decision_type == "needs_confirmation":
        _open_confirmation(
            session,
            task,
            actor,
            now=now,
            channel_binding=web_channel_binding_for_task(session, task),
        )
        ctx = _base_context(session, task, actor, now=now)
        _perform_transition(
            session,
            task,
            actor,
            event="governance.confirmation_required",
            target="awaiting_confirmation",
            ctx=ctx,
            reason_code="confirmation_required",
            now=now,
        )
        return

    if decision.decision_type == "needs_approval":
        _open_approval(session, task, actor, now=now)
        ctx = _base_context(session, task, actor, now=now)
        _perform_transition(
            session,
            task,
            actor,
            event="governance.approval_required",
            target="awaiting_approval",
            ctx=ctx,
            reason_code="approval_required",
            now=now,
        )
        return

    if decision.decision_type in {"allow", "managed_execution_required"}:
        _issue_grant_and_queue(
            session,
            task,
            actor,
            now=now,
            runtime_capabilities_verified=runtime_capabilities_verified,
        )
        return

    raise TaskError(
        "required_input_missing",
        f"unsupported decision type {decision.decision_type!r}",
        context={"decision_type": decision.decision_type},
    )


def _resolve_web_binding_channel_domain(
    task: Task, *, hub_channel_type: str | None = None
) -> tuple[str, str, int | None]:
    """Dispatch web confirmation binding by task service and auth source (fail closed).

    Returns ``(domain, channel_type, expected_binding_id)`` where ``domain`` is
    either ``"nextcloud"`` (preserving the legacy B2 ``chan_nc_<id>`` contract)
    or ``"hub"`` (independent Hub human decision ``chan_hub_<id>`` contract).
    Unknown sources, conflicting hints, or ambiguous tasks fail closed with
    :class:`ConfirmationError`.
    """
    from app.security.decisions.config import (
        HubDecisionConfigError,
        hub_decision_channel_type,
    )

    sla = task.sla if isinstance(task.sla, Mapping) else {}
    raw_explicit = sla.get("decision_auth_source")
    explicit_source: str | None = None
    if raw_explicit is not None:
        if not isinstance(raw_explicit, str) or not raw_explicit.strip():
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "invalid decision_auth_source on web-channel task",
                context={"task_id": task.task_id},
            )
        explicit_source = raw_explicit.strip().lower()

    auth_source = extract_task_auth_source(task.result)
    tool_contract = task.tool_contract_binding
    service_key = (
        str(tool_contract.get("service_key") or "").strip().lower()
        if isinstance(tool_contract, Mapping)
        else ""
    )
    capabilities = [
        str(cap).strip().lower()
        for cap in (task.requested_capabilities or ())
        if str(cap).strip()
    ]
    has_nextcloud_cap = any(cap.startswith("nextcloud.") for cap in capabilities)
    all_nextcloud_caps = bool(capabilities) and all(
        cap.startswith("nextcloud.") for cap in capabilities
    )
    is_nextcloud_key = (
        service_key == "nextcloud"
        or service_key.startswith("nextcloud_")
        or service_key.startswith("nextcloud-")
    )
    if has_nextcloud_cap and not all_nextcloud_caps:
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "mixed nextcloud and non-nextcloud capabilities are ambiguous",
            context={"task_id": task.task_id},
        )
    if is_nextcloud_key and capabilities and not all_nextcloud_caps:
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "nextcloud service_key conflicts with non-nextcloud capability",
            context={"task_id": task.task_id},
        )
    is_nextcloud_service = is_nextcloud_key or all_nextcloud_caps

    def _hub_channel_and_aliases() -> tuple[str, frozenset[str]]:
        if hub_channel_type is not None:
            hc = hub_channel_type.strip().lower()
            if not hc or hc == "nextcloud":
                raise ConfirmationError(
                    "task_confirmation_channel_mismatch",
                    "hub decision channel configuration is invalid",
                    context={"task_id": task.task_id},
                )
        else:
            try:
                hc = hub_decision_channel_type()
            except HubDecisionConfigError as exc:
                raise ConfirmationError(
                    "task_confirmation_channel_mismatch",
                    "hub decision channel configuration is invalid",
                    context={"task_id": task.task_id},
                ) from exc
        return hc, frozenset({"hub", "hub_oidc", "oidc", hc})

    if auth_source is not None:
        source_kind = auth_source.get("source_kind")
        if source_kind == "channel_binding":
            channel_type = str(auth_source.get("channel_type") or "").strip().lower()
            binding_id_raw = auth_source.get("channel_binding_id")
            expected_bid = (
                int(binding_id_raw)
                if isinstance(binding_id_raw, int) and not isinstance(binding_id_raw, bool)
                else None
            )
            if channel_type == "nextcloud":
                if explicit_source not in {None, "nextcloud"}:
                    raise ConfirmationError(
                        "task_confirmation_channel_mismatch",
                        "decision_auth_source conflicts with nextcloud channel binding",
                        context={"task_id": task.task_id},
                    )
                return ("nextcloud", "nextcloud", expected_bid)
            hub_channel, hub_source_aliases = _hub_channel_and_aliases()
            if channel_type == hub_channel:
                if is_nextcloud_service:
                    raise ConfirmationError(
                        "task_confirmation_channel_mismatch",
                        "nextcloud service task cannot use hub human channel binding",
                        context={"task_id": task.task_id},
                    )
                if explicit_source is not None and explicit_source not in hub_source_aliases:
                    raise ConfirmationError(
                        "task_confirmation_channel_mismatch",
                        "decision_auth_source conflicts with hub human channel binding",
                        context={"task_id": task.task_id},
                    )
                return ("hub", hub_channel, expected_bid)
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "unsupported channel_binding auth source for web confirmation",
                context={"task_id": task.task_id, "channel_type": channel_type},
            )
        if source_kind == "hub_token":
            if is_nextcloud_service:
                raise ConfirmationError(
                    "task_confirmation_channel_mismatch",
                    "nextcloud service task cannot use hub_token web confirmation",
                    context={"task_id": task.task_id},
                )
            hub_channel, hub_source_aliases = _hub_channel_and_aliases()
            if explicit_source is not None and explicit_source not in hub_source_aliases:
                raise ConfirmationError(
                    "task_confirmation_channel_mismatch",
                    "decision_auth_source conflicts with hub_token auth source",
                    context={"task_id": task.task_id},
                )
            return ("hub", hub_channel, None)
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "unknown task auth_source for web confirmation",
            context={"task_id": task.task_id},
        )

    # Legacy tasks without persisted hub_authorization:
    if is_nextcloud_service:
        if explicit_source not in {None, "nextcloud"}:
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "decision_auth_source conflicts with nextcloud service task",
                context={"task_id": task.task_id},
            )
        return ("nextcloud", "nextcloud", None)

    hub_channel, hub_source_aliases = _hub_channel_and_aliases()
    if explicit_source in hub_source_aliases:
        return ("hub", hub_channel, None)

    if service_key and not is_nextcloud_key and explicit_source is None:
        return ("hub", hub_channel, None)

    raise ConfirmationError(
        "task_confirmation_channel_mismatch",
        "cannot determine web confirmation auth source for task",
        context={"task_id": task.task_id},
    )


def resolve_task_decision_domain(
    task: Task, *, hub_channel_type: str | None = None
) -> str:
    """Return ``"hub"`` or ``"nextcloud"`` for a task's decision domain (fail closed)."""
    domain, _channel_type, _expected_bid = _resolve_web_binding_channel_domain(
        task, hub_channel_type=hub_channel_type
    )
    return domain


def web_channel_binding_for_task(
    session: Session, task: Task
) -> dict[str, str] | None:
    """Return the trusted-page binding for a task that names the web channel.

    Only a task whose ``sla.confirmation_channel`` is ``"web"`` carries a bound
    confirmation (ADR-011 §3.6, ADR-012 / Issue #174); any other task keeps the
    unbound behaviour (``None``).

    Dispatches strictly by task service and auth source:
    * Nextcloud B2 tasks resolve the requester's single active, verified
      ``nextcloud`` binding to ``chan_nc_<binding_id>`` (preserving the exact
      B2 contract unchanged).
    * Independent Hub / non-Nextcloud tasks resolve the requester's single
      active, verified human IdP binding (default ``oidc``) to
      ``chan_hub_<binding_id>``.
    * Unknown auth sources, conflicting hints, missing bindings, inactive
      employee/company, or ambiguous (>1) bindings fail closed with
      :class:`ConfirmationError`.
    """
    if (task.sla or {}).get("confirmation_channel") != "web":
        return None
    if task.requester_employee_id is None:
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "web-channel task has no requester employee",
            context={"task_id": task.task_id},
        )

    domain, channel_type, expected_binding_id = _resolve_web_binding_channel_domain(task)

    rows = session.scalars(
        select(EmployeeChannelBinding)
        .where(
            EmployeeChannelBinding.employee_id == task.requester_employee_id,
            EmployeeChannelBinding.channel_type == channel_type,
            EmployeeChannelBinding.status == "active",
            EmployeeChannelBinding.verified_at.is_not(None),
        )
        .execution_options(populate_existing=True)
    ).all()
    if len(rows) != 1:
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            f"the task has no single verified {channel_type} binding for the web channel",
            context={"task_id": task.task_id, "channel_type": channel_type},
        )
    binding = rows[0]
    if expected_binding_id is not None and binding.id != expected_binding_id:
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "the task auth_source binding does not match the requester's active binding",
            context={"task_id": task.task_id, "channel_type": channel_type},
        )

    if domain == "nextcloud":
        return {
            "channel": "web",
            "channel_identity_ref": channel_identity_ref_for_binding(binding.id),
        }

    from app.db.models.organization import Company, Employee
    from app.security.decisions.identity import hub_channel_identity_ref_for_binding

    employee = session.scalar(
        select(Employee)
        .where(Employee.id == task.requester_employee_id)
        .execution_options(populate_existing=True)
    )
    if (
        employee is None
        or employee.status != "active"
        or task.company_id is None
        or employee.company_id != task.company_id
    ):
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "the task requester is inactive or cross-company for hub web binding",
            context={"task_id": task.task_id},
        )
    company = session.scalar(
        select(Company)
        .where(Company.id == employee.company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        raise ConfirmationError(
            "task_confirmation_channel_mismatch",
            "the task company is inactive for hub web binding",
            context={"task_id": task.task_id},
        )

    return {
        "channel": "web",
        "channel_identity_ref": hub_channel_identity_ref_for_binding(binding.id),
    }


def _open_confirmation(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    *,
    now: datetime,
    confirmation: TaskConfirmation | None = None,
    channel_binding: Mapping[str, Any] | None = None,
) -> TaskConfirmation:
    existing = confirmation
    if existing is None:
        existing = session.scalar(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status.in_(("pending", "satisfied")),
                TaskConfirmation.payload_hash == task.payload_hash,
            )
        )
    if existing is not None:
        return existing
    row = TaskConfirmation(
        confirmation_id=_new_id("conf_"),
        task_id=task.task_id,
        payload_hash=str(task.payload_hash),
        purpose="high_impact_action",
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(seconds=CONFIRMATION_TTL_SECONDS),
        single_use=True,
        channel_binding=dict(channel_binding) if channel_binding is not None else None,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.confirmation.requested",
        task=task,
        details={"confirmation_id": row.confirmation_id},
    )
    return row


def _open_approval(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    *,
    now: datetime,
) -> WorkflowInstance:
    if not task.approver_employee_id:
        raise OwnerError(
            "accountable_owner_unresolved",
            "an approver employee is required for this decision",
            context={"field": "approver"},
        )
    if (
        task.approver_principal_id in {
            task.requester_principal_id,
            task.owner_principal_id,
            task.executor_principal_id,
        }
    ):
        raise OwnerError(
            "self_approval_forbidden",
            "the configured approver is not independent",
            context={"approver": task.approver_principal_id},
        )
    instance = start_approval(
        session,
        business_type="task",
        business_id=task.id,
        workflow_type="task_approval",
        approver_id=task.approver_employee_id,
    )
    task.workflow_instance_id = instance.id
    session.flush()
    return instance


def _escalate_after_queue_rejection(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    *,
    reason_code: str,
    now: datetime,
) -> bool:
    """Hand a task whose queue guard failed to a human (T10).

    ``claim_task`` only claims ``queued`` rows, so a task left in ``evaluated``
    has no worker path at all.  A queue-guard rejection (including a guard that
    only fails after the grant was issued) therefore escalates through T10 so
    the task stays recoverable; the original rejection is still reported to the
    caller.  Returns ``False`` when the state has no such edge, in which case
    the caller simply re-raises.
    """
    if task.state != "evaluated":
        return False
    try:
        with session.no_autoflush:
            ctx = replace(
                _base_context(session, task, actor, now=now),
                escalation_justified=True,
            )
        _perform_transition(
            session,
            task,
            actor,
            event="human.escalation_required",
            target="needs_human",
            ctx=ctx,
            reason_code=reason_code,
            now=now,
        )
    except TaskError:
        return False
    task.needs_human_origin = "evaluated"
    if task.owner_account_status != "active" and task.owner_escalation is None:
        task.owner_escalation = _owner_escalation_document(
            task,
            status=task.owner_account_status,
            now=now,
            reason_code=reason_code,
        )
    session.flush()
    return True


def _issue_grant_and_queue(
    session: Session,
    task: Task,
    actor: GovernancePrincipal,
    *,
    now: datetime,
    runtime_capabilities_verified: bool,
) -> None:
    record = _decision_record(session, task)
    if record is None:
        raise TaskError(
            "required_input_missing",
            "a persisted decision is required before queueing",
            context={"field": "decision_id"},
        )
    auth_live, auth_reason = is_task_auth_source_live(session, task, now=now)
    if not auth_live:
        task.result = {
            **dict(task.result or {}),
            "authorization_status": "awaiting_authorization",
            "authorization_revoked_reason": auth_reason or "revoked",
        }
        _escalate_after_queue_rejection(
            session, task, actor, reason_code="identity_unverified", now=now
        )
        raise TaskError(
            "identity_unverified",
            "task authorization source is no longer valid",
            context={"reason": auth_reason or "revoked"},
        )
    contract = resolve_task_contract(session, task)
    decision_constraints = (record.document or {}).get("constraints") or {}
    decision_mode = decision_constraints.get("execution_mode")
    try:
        assert_no_managed_downgrade_for_decision(
            decision_type=record.decision_type,
            decision_execution_mode=decision_mode,
            requested_execution_mode=task.execution_mode,
        )
    except GovernanceError as exc:
        _escalate_after_queue_rejection(
            session, task, actor, reason_code=exc.reason_code, now=now
        )
        raise TaskError(
            exc.reason_code,
            f"managed execution downgrade refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    confirmation_ref = None
    if task.confirmation_ref:
        row = _confirmation_row(
            session, task.confirmation_ref.get("confirmation_id")
        )
        if row is not None:
            confirmation_ref = _confirmation_document(row)
    approval_ref = _approval_document(task)

    # Validate every non-grant guard *before* issuing authority.  A rejection
    # here must not leave a decision/grant behind for a task that never queued,
    # and it must not strand the task in ``evaluated`` (no worker path): the
    # rejection escalates through T10 for the caller to keep or roll back.
    ctx = _base_context(session, task, actor, now=now)
    if (
        (
            task.execution_mode == MANAGED_EXECUTION_MODE
            or record.decision_type == MANAGED_DECISION_TYPE
        )
        and not runtime_capabilities_verified
    ):
        ctx = replace(ctx, mode_capabilities_ok=False)
    try:
        _preview_transition(
            task,
            event="task.queued",
            target="queued",
            ctx=replace(
                ctx,
                grant_id="grant_preview",
                grant_status="active",
                grant_unexpired=True,
                grant_task_matches=True,
                grant_revision_matches=True,
                grant_decision_matches=True,
                grant_scope_ok=True,
            ),
        )
    except TaskStateConflict:
        # A concurrent writer won the revision; the caller retries with a fresh
        # revision instead of escalating a task that may queue next time.
        raise
    except TaskError as exc:
        _escalate_after_queue_rejection(
            session, task, actor, reason_code=exc.reason_code, now=now
        )
        raise

    clamp = _clamp_budget(task, record)
    previous_budget = (
        task.max_calls,
        task.max_runtime_seconds,
        task.max_cost_units,
    )
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    try:
        grant = issue_grant(
            session,
            principal=executor,
            decision_id=record.decision_id,
            task_id=task.task_id,
            task_revision=int(record.task_revision or 0),
            execution_mode=task.execution_mode,
            capabilities=list(task.requested_capabilities),
            resource_scope=task.resource_scope,
            budget=clamp.budget,
            consumption_mode=clamp.consumption_mode,
            confirmation_ref=confirmation_ref,
            approval_ref=approval_ref,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            now=now,
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"grant issuance refused: {exc.reason_code}",
            context=exc.context,
        ) from exc

    _apply_budget_clamp(task, clamp)
    task.grant_id = grant.grant_id
    task.grant_status = grant.status
    session.flush()

    ctx = _base_context(session, task, actor, now=now)
    if (
        task.execution_mode == "managed_execution"
        and not runtime_capabilities_verified
    ):
        ctx = replace(ctx, mode_capabilities_ok=False)
    try:
        _perform_transition(
            session,
            task,
            actor,
            event="task.queued",
            target="queued",
            ctx=ctx,
            reason_code="policy_allowed",
            now=now,
        )
    except TaskError as exc:
        # Important 11: never leave an orphan active grant when a queue guard
        # rejects the task.  Revoke it in the same transaction so a caller that
        # catches the error and commits does not leak authority.
        task.max_calls, task.max_runtime_seconds, task.max_cost_units = (
            previous_budget
        )
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=now
        )
        # F7: an ``evaluated`` task has no worker path (``claim_task`` only
        # claims ``queued``), so a queue-guard rejection would strand it.  Hand
        # it to a human (T10) so the caller still has a recoverable task, then
        # report the rejection honestly.
        _escalate_after_queue_rejection(
            session, task, actor, reason_code=exc.reason_code, now=now
        )
        raise


# ---------------------------------------------------------------------------
# Responsibility / dependencies
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Attempts / execution facts
# ---------------------------------------------------------------------------


def _assert_lease(
    session: Session,
    task: Task,
    *,
    worker_id: str | None,
    fencing_token: int | None,
    now: datetime,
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
    lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == task.task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
    )
    if lease is None or lease.worker_id != worker_id:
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
    if _to_utc(lease.lease_expires_at) <= now:  # type: ignore[operator]
        raise TaskError(
            "task_lease_expired",
            "the lease has expired; recover it before writing execution state",
            context={"task_id": task.task_id},
        )
    return lease


def acquire_recovery_lease(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> TaskLease:
    """Acquire a privileged, fresh lease for a non-queued (recovery) task.

    Managed Execution facts and stops require the *current* lease and fencing
    token, but a crash leaves the task in ``dispatched``/``running`` ->
    ``unknown`` (or ``needs_human``) with no live worker at all.  Without this
    path such a task could never be reconciled or stopped: no lease exists, so
    every managed writer refuses.  A trusted service/runtime principal (or an
    identity manager) therefore acquires a new lease with a **higher** fencing
    token, which immediately stales the crashed worker.

    ``queued`` tasks are excluded: they are claimed through
    :func:`app.tasks.worker.claim_task` (fair ordering, owner refresh), never
    through a recovery lease.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="acquire_recovery_lease",
    )
    if not _is_privileged(actor, task) and actor.principal_type not in {
        "service",
        "runtime",
    }:
        raise TaskError(
            "task_unauthorized_actor",
            "only a trusted service/runtime recovery writer may take a recovery lease",
            context={"actor": actor.principal_id},
        )
    if task.state == "queued":
        raise TaskError(
            "task_invalid_transition",
            "a queued task is claimed by the worker, not by a recovery lease",
            context={"state": task.state},
        )
    current = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task.task_id, TaskLease.released_at.is_(None))
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
    )
    if current is not None:
        if _to_utc(current.lease_expires_at) > timestamp:  # type: ignore[operator]
            raise TaskError(
                "task_lease_active",
                "another worker still holds a live lease on this task",
                context={
                    "task_id": task.task_id,
                    "worker_id": current.worker_id,
                },
            )
        current.released_at = timestamp
        session.flush()
    highest = session.scalar(
        select(func.max(TaskLease.fencing_token)).where(
            TaskLease.task_id == task.task_id
        )
    )
    lease = TaskLease(
        task_id=task.task_id,
        worker_id=f"recovery-{uuid.uuid4().hex[:12]}",
        fencing_token=int(highest or 0) + 1,
        acquired_at=timestamp,
        lease_expires_at=timestamp + timedelta(seconds=max(1, lease_seconds)),
    )
    session.add(lease)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.lease.recovered",
        task=task,
        details={
            "lease_id": lease.id,
            "worker_id": lease.worker_id,
            "fencing_token": lease.fencing_token,
            "state": task.state,
        },
    )
    return lease


def start_attempt(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    runtime_ref: str | None = None,
    execution_ref: str | None = None,
    idempotency_key: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """``queued -> dispatched`` (T23): the boundary accepted the submission.

    This is the **only** place ``attempt`` increments.  A lease with a current
    fencing token is mandatory, and the mode determines which execution handle
    must be bound (``rtask_*`` for Managed, ``exec_*`` otherwise).

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (e.g. ``b2_pep``); omitting it keeps the previous behaviour.
    """
    boundary_fields = _boundary_fields(boundary)
    _require_actor(actor)
    task = load_task_with_locked_auth_source(
        session, task_id=task_id, now=now
    )
    timestamp = now or _utcnow()
    _require_execution_producer(session, actor, task, operation="start_attempt")
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="dispatch.accepted", target="dispatched",
            message="a terminal task cannot be dispatched",
        )
    _assert_lease(
        session, task, worker_id=worker_id, fencing_token=fencing_token, now=timestamp
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    _assert_task_budget(session, task, _grant_record(session, task), now=timestamp)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
        )
    if task.execution_mode == "managed_execution":
        if not runtime_ref or not runtime_ref.startswith("rtask_"):
            raise TaskError(
                "task_execution_handle_missing",
                "Managed Execution requires a runtime_task_id",
                context={"execution_mode": task.execution_mode},
            )
    elif not execution_ref or not execution_ref.startswith("exec_"):
        raise TaskError(
            "task_execution_handle_missing",
            "Advisory/Governed execution requires an execution_ref",
            context={"execution_mode": task.execution_mode},
        )
    grant_row = _grant_record(session, task)
    if (
        task.execution_mode == MANAGED_EXECUTION_MODE
        or task.decision_type == MANAGED_DECISION_TYPE
        or (grant_row is not None and grant_row.execution_mode == MANAGED_EXECUTION_MODE)
    ):
        try:
            assert_no_managed_downgrade_for_decision(
                decision_type=task.decision_type,
                decision_execution_mode=(
                    grant_row.execution_mode if grant_row is not None else None
                ),
                requested_execution_mode=task.execution_mode,
            )
        except GovernanceError as exc:
            raise TaskError(
                exc.reason_code,
                f"managed execution downgrade refused: {exc.reason_code}",
                context=exc.context,
            ) from exc
        if not bool((task.result or {}).get("runtime_capabilities_verified", False)):
            raise TaskError(
                "runtime_capability_unverified",
                "managed execution capabilities are not verified",
                context={
                    "reason": "managed_execution_frozen_no_equivalent_boundary",
                    "task_id": task.task_id,
                },
            )
    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "an attempt can only start from queued",
            context={"state": task.state},
        )
    if task.attempt + 1 > task.max_attempts:
        raise TaskError(
            "retry_budget_exhausted",
            "the attempt budget is exhausted",
            context={"attempt": task.attempt, "max_attempts": task.max_attempts},
        )
    blockers = dependency_blockers(session, task.task_id)
    if blockers:
        raise TaskError(
            "task_dependency_blocked",
            "a blocking dependency has not succeeded",
            context={"blocked_by": list(blockers)},
        )

    previous_attempt = task.attempt
    previous_runtime = task.runtime_task_id
    previous_execution = task.execution_ref
    next_attempt_number = task.attempt + 1
    existing_attempt = session.scalar(
        select(TaskAttempt).where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == next_attempt_number,
        )
    )
    if existing_attempt is not None and existing_attempt.state == "abandoned":
        # T33 voided this number; a re-dispatch reuses it instead of creating a
        # duplicate attempt number.  The voiding remains in task_events/audit.
        attempt = existing_attempt
        reuse_snapshot = {
            "state": attempt.state,
            "started_at": attempt.started_at,
            "ended_at": attempt.ended_at,
            "stop_confirmed": attempt.stop_confirmed,
            "result_ref": attempt.result_ref,
            "evidence_refs": list(attempt.evidence_refs or []),
            "runtime_ref": attempt.runtime_ref,
            "execution_ref": attempt.execution_ref,
            "idempotency_key": attempt.idempotency_key,
            "error_code": attempt.error_code,
            "reason": attempt.reason,
        }
        attempt.state = "dispatched"
        attempt.started_at = timestamp
        attempt.ended_at = None
        attempt.stop_confirmed = False
        attempt.result_ref = None
        attempt.evidence_refs = []
        attempt.runtime_ref = runtime_ref
        attempt.execution_ref = execution_ref
        attempt.idempotency_key = idempotency_key
        attempt.error_code = None
        attempt.reason = None
    else:
        reuse_snapshot = None
        attempt = TaskAttempt(
            task_id=task.task_id,
            attempt_number=next_attempt_number,
            state="dispatched",
            started_at=timestamp,
            runtime_ref=runtime_ref,
            execution_ref=execution_ref,
            idempotency_key=idempotency_key,
        )
        session.add(attempt)
    # C3: build the guard context **before** incrementing ``attempt`` so
    # ``attempt_within_max`` compares the number of *opened* attempts
    # (``attempt < max_attempts``) and the final authorised attempt is allowed.
    # T65 keeps the same guard semantics: a retry needs ``attempt < max``.
    # The execution handle is bound before the context so ``execution_handle_bound``
    # sees the submission that was just accepted.
    task.runtime_task_id = runtime_ref
    task.execution_ref = execution_ref
    attempt.attempt_number = next_attempt_number
    with session.no_autoflush:
        ctx = _base_context(session, task, actor, now=timestamp)
    task.attempt = next_attempt_number

    def _restore() -> None:
        task.attempt = previous_attempt
        task.runtime_task_id = previous_runtime
        task.execution_ref = previous_execution
        if reuse_snapshot is None:
            session.expunge(attempt)
        else:
            for key, value in reuse_snapshot.items():
                setattr(attempt, key, value)

    _perform_transition(
        session,
        task,
        actor,
        event="dispatch.accepted",
        target="dispatched",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code="policy_allowed",
        extra={"attempt": task.attempt, "worker_id": worker_id, **boundary_fields},
        now=timestamp,
        on_reject=_restore,
    )
    return task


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
) -> None:
    if attempt is None:
        return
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


def mark_running(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    evidence_ref: str | None = None,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """``dispatched -> running`` (T29) on fresh execution evidence.

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (ADR-011 §3.4 item 3/4); omitting it keeps the previous shape.
    """
    timestamp = now or _utcnow()
    boundary_fields = _boundary_fields(boundary)
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(session, actor, task, operation="mark_running")
    _assert_lease(
        session, task, worker_id=worker_id, fencing_token=fencing_token, now=timestamp
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    attempt = _current_attempt(session, task)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        running_evidence=True,
    )
    # Validate before mutating: a rejected transition must not leave the
    # attempt row at ``running`` while the task is still ``dispatched``.
    _perform_transition(
        session,
        task,
        actor,
        event="execution.started",
        target="running",
        ctx=ctx,
        expected_revision=expected_revision,
        extra={**({"evidence_ref": evidence_ref} if evidence_ref else {}), **boundary_fields} or None,
        now=timestamp,
    )
    if attempt is not None:
        attempt.state = "running"
        session.flush()
    return task


def record_attempt_result(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    stop_confirmed: bool = False,
    error_code: str | None = None,
    reason: str | None = None,
    side_effects_reconciled: bool = False,
    expected_revision: int | None = None,
    boundary: str | None = None,
    now: datetime | None = None,
) -> Task:
    """Record an execution-boundary result (no model self-report).

    ``outcome`` is one of ``completed`` / ``failed`` / ``timed_out`` / ``lost``
    / ``stopped``.  ``lost`` enters ``unknown`` and revokes the grant in the same
    transaction.  A completed run always goes to ``verifying`` -- never directly
    to success.

    ``boundary`` is an optional pass-through into the task event payload and
    audit details (ADR-011 §3.4 item 3/4); omitting it keeps the previous shape.
    """
    timestamp = now or _utcnow()
    boundary_fields = _boundary_fields(boundary)
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(session, actor, task, operation="record_attempt_result")
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="execution.completed", target="verifying",
            message="a terminal task cannot accept another execution result",
        )
    refs = tuple(evidence_refs)
    if outcome == "completed":
        verification.validate_result_refs(result_ref, refs, require_result=True)
    elif outcome in {"failed", "timed_out", "stopped"}:
        verification.validate_result_refs(result_ref, refs, require_result=False)
        if not stop_confirmed:
            raise TaskError(
                "stop_not_confirmed",
                "failure/stop/timed-out requires confirmed stop evidence",
                context={"outcome": outcome},
            )
    elif outcome != "lost":
        raise TaskError(
            "required_input_missing",
            f"unknown execution outcome {outcome!r}",
            context={"outcome": outcome},
        )

    attempt = _current_attempt(session, task)
    if outcome == "completed":
        # Important 3: T36 must not accept a completed run on a revoked,
        # expired or otherwise invalid grant/gate.
        _assert_completion_authority(session, task, now=timestamp)

    # Validate the target edge *before* any write.  The guard facts
    # (``result_present``/``evidence_present``/``loss_evidence``/stop evidence)
    # are supplied explicitly below, so the context does not depend on the
    # result document being staged first.
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        result_present=bool(result_ref),
        evidence_present=bool(refs),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(refs) if stop_confirmed else False,
        side_effects_reconciled=side_effects_reconciled,
        loss_evidence=(outcome == "lost"),
        running_evidence=True,
    )
    state = task.state
    if outcome == "lost":
        if state not in {"dispatched", "running", "cancel_requested"}:
            raise TaskError(
                "task_invalid_transition",
                "execution can only be lost from dispatched/running/cancel_requested",
                context={"state": state},
            )
        event, target = "execution.lost", "unknown"
        grant_reason = "execution_evidence_lost"
    elif outcome == "completed":
        if state not in {"running", "cancel_requested"}:
            raise TaskError(
                "task_invalid_transition",
                "completion can only be reported from running/cancel_requested",
                context={"state": state},
            )
        event, target = "execution.completed", "verifying"
        grant_reason = None
    elif outcome == "stopped":
        if state != "cancel_requested":
            raise TaskError(
                "task_invalid_transition",
                "a stop is only a terminal fact after a cancel request",
                context={"state": state},
            )
        event, target = "execution.stopped", "cancelled"
        grant_reason = "task_cancelled"
    else:  # failed / timed_out
        if state not in {"dispatched", "running"}:
            raise TaskError(
                "task_invalid_transition",
                f"{outcome} can only be reported from dispatched/running",
                context={"state": state},
            )
        event = "execution.failed" if outcome == "failed" else "execution.timed_out"
        target = "failed" if outcome == "failed" else "timed_out"
        grant_reason = "attempt_failed"

    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    previous_result = dict(task.result or {})
    previous_stop = task.stop_confirmed
    try:
        task.result = {
            **dict(task.result or {}),
            "outcome": outcome,
            "result_ref": result_ref,
            "evidence_refs": list(refs),
            "stop_confirmed": stop_confirmed,
            "stop_evidence_refs": list(refs) if stop_confirmed else [],
            "side_effects_reconciled": side_effects_reconciled,
            "error_code": error_code,
            "verification": {
                "result": "pending",
                "verifier_id": None,
                "verified_at": None,
                "evidence_refs": [],
            },
        }
        task.stop_confirmed = bool(stop_confirmed)
        if grant_reason is not None:
            # Must reach the database in the same UPDATE as the state change:
            # terminal/unknown rows may not keep an ``active`` grant.
            _invalidate_grant(
                session, task, actor, reason_code=grant_reason, now=timestamp
            )
        _perform_transition(
            session, task, actor, event=event, target=target, ctx=ctx,
            expected_revision=expected_revision,
            reason_code="stop_not_confirmed" if outcome == "lost" else error_code,
            extra=boundary_fields or None,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        task.stop_confirmed = previous_stop
        raise

    if outcome == "completed":
        _close_attempt(
            attempt, state="verifying", now=timestamp, stop_confirmed=False,
            result_ref=result_ref, evidence_refs=refs,
        )
    elif outcome == "stopped":
        _close_attempt(
            attempt, state="cancelled", now=timestamp, stop_confirmed=True,
            result_ref=result_ref, evidence_refs=refs, reason=reason,
        )
    elif outcome == "lost":
        return task
    else:
        _close_attempt(
            attempt, state=outcome, now=timestamp, stop_confirmed=True,
            result_ref=result_ref, evidence_refs=refs, error_code=error_code,
            reason=reason,
        )
    session.flush()
    return task


def _invalidate_grant(
    session: Session,
    task: Task,
    actor: GovernancePrincipal | None,
    *,
    reason_code: str,
    now: datetime,
) -> None:
    """Force the bound grant out of ``active`` within this transaction (S-10).

    Active grants are revoked through the governance service (which re-checks
    authority and audits).  A grant that already expired is converged to
    ``revoked`` because the frozen contract allows only ``revoked``/``consumed``
    on a terminal/unknown task; the fallback is audited explicitly.
    """
    if not task.grant_id:
        task.grant_status = None
        return
    grant = _grant_record(session, task)
    if grant is None:
        task.grant_status = "revoked"
        return
    if grant.status in {"revoked", "consumed"}:
        task.grant_status = grant.status
        session.flush()
        return
    if grant.status == "expired":
        grant.status = "revoked"
        grant.usable = False
        grant.revoked_at = now
        grant.revoked_by_principal_id = actor.principal_id if actor else None
        grant.revocation_reason = reason_code
        task.grant_status = "revoked"
        session.flush()
        _audit(
            session,
            actor=actor,
            action="task.grant.invalidated",
            task=task,
            details={
                "grant_id": grant.grant_id,
                "reason_code": reason_code,
                "previous_status": "expired",
            },
        )
        return
    try:
        subject = resolve_principal(
            session, grant.subject_id, principal_type=grant.subject_type
        )
        revoked = revoke_grant(
            session,
            grant_id=grant.grant_id,
            reason_code=reason_code,
            principal=subject,
            now=now,
        )
        task.grant_status = revoked.status
    except (GovernanceError, TaskError):
        # Fail closed: mark the snapshot revoked even if the governance layer
        # cannot resolve the subject (the grant is no longer usable).
        grant.status = "revoked"
        grant.usable = False
        grant.revoked_at = now
        grant.revocation_reason = reason_code
        task.grant_status = "revoked"
        session.flush()
        _audit(
            session,
            actor=actor,
            action="task.grant.invalidated",
            task=task,
            details={
                "grant_id": grant.grant_id,
                "reason_code": reason_code,
                "fallback": "terminal_grant_convergence",
            },
        )
    session.flush()


def record_dispatch_failure(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    evidence_refs: Sequence[str] = (),
    reason: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record a submission-phase result for a ``queued`` task (T27/T28/T66-T69).

    ``timeout``/``unknown`` never guess "not executed": they enter ``unknown``
    with honest unknown evidence.  For a never-dispatched task
    (``attempt = 0``) ``rejected``/``unavailable`` confirm no side effects and
    ``deadline_exceeded`` closes as T27.  For a requeued task (``attempt >= 1``)
    the attempt=0-only edges are invalid, so the same outcomes escalate to
    ``needs_human`` (T26) instead of rewriting the task or revoking its grant
    without a way forward; ``unsupported`` is T69 in both cases.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_execution_producer(
        session, actor, task, operation="record_dispatch_failure"
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "submission results apply only to a queued task",
            context={"state": task.state},
        )
    if outcome not in {
        "rejected",
        "unavailable",
        "unsupported",
        "timeout",
        "unknown",
        "deadline_exceeded",
    }:
        raise TaskError(
            "required_input_missing",
            f"unknown submission outcome {outcome!r}",
            context={"outcome": outcome},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    attempt_zero = task.attempt == 0
    unknown_outcome = outcome in {"timeout", "unknown"}
    never_started_claim = attempt_zero and not unknown_outcome
    if unknown_outcome:
        # C10 / Important 10: do not fabricate "never dispatched" or a stop.
        stop_confirmed = False
        no_side_effects = False
        side_effects_reconciled = False
        stored_refs = list(refs)
    elif never_started_claim:
        stop_confirmed = True
        no_side_effects = True
        side_effects_reconciled = True
        stored_refs = list(refs) or [_EVIDENCE_NEVER_STARTED]
    else:
        # A requeued task already has an attempt: T27/T28/T66 (attempt=0 only)
        # would either reject after a partial write or strand the task with a
        # revoked grant.  It is escalated to a human/unknown instead, with no
        # fabricated stop and without overwriting the persisted reconciliation.
        stop_confirmed = False
        no_side_effects = bool((task.result or {}).get("no_side_effects", False))
        side_effects_reconciled = bool(
            (task.result or {}).get("side_effects_reconciled", False)
        )
        stored_refs = list(refs)

    if outcome in {"rejected", "unavailable", "deadline_exceeded"} and not attempt_zero:
        event, target = "human.escalation_required", "needs_human"
    elif outcome == "rejected":
        event, target = "dispatch.rejected", "failed"
    elif outcome == "unavailable":
        event, target = "dispatch.unavailable", "failed"
    elif outcome == "unsupported":
        event, target = "dispatch.unsupported", "needs_human"
    elif outcome == "timeout":
        event, target = "dispatch.timeout", "unknown"
    elif outcome == "unknown":
        event, target = "dispatch.unknown", "unknown"
    else:  # deadline_exceeded with attempt=0
        event, target = "task.deadline_exceeded", "timed_out"

    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(stored_refs) if stop_confirmed else False,
        no_side_effects=no_side_effects,
        side_effects_reconciled=side_effects_reconciled,
    )
    if outcome == "unsupported":
        ctx = replace(ctx, runtime_supported=False, escalation_justified=True)
    elif outcome in {"timeout", "unknown"}:
        ctx = replace(ctx, dispatch_outcome_unknown=True)
    elif outcome == "deadline_exceeded" and attempt_zero:
        ctx = replace(ctx, deadline_passed=True)
    elif target == "needs_human":
        ctx = replace(ctx, escalation_justified=True)
    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    # Invalidate the old authority first: its flush is safe while the task is
    # still queued.  The stop/result facts are written afterwards and reach the
    # database in the same UPDATE as the state change, so a requeued task is
    # never persisted as ``queued`` with ``stop_confirmed=false``.
    if target in TASK_TERMINAL_STATES or target in {
        "unknown",
        "failed",
        "needs_human",
    }:
        _invalidate_grant(
            session,
            task,
            actor,
            reason_code=(
                "execution_evidence_lost" if target == "unknown" else "task_terminal"
            ),
            now=timestamp,
        )
    result: dict[str, Any] = {
        **dict(task.result or {}),
        "outcome": outcome,
        "evidence_refs": stored_refs,
        "error_code": reason,
    }
    if unknown_outcome:
        result.update(
            stop_confirmed=False,
            stop_evidence_refs=[],
            no_side_effects=False,
            side_effects_reconciled=False,
        )
    elif never_started_claim:
        result.update(
            stop_confirmed=True,
            stop_evidence_refs=stored_refs,
            no_side_effects=True,
            side_effects_reconciled=True,
        )
    else:
        result.update(stop_confirmed=False, stop_evidence_refs=[])
    task.stop_confirmed = stop_confirmed
    task.result = result
    _perform_transition(
        session,
        task,
        actor,
        event=event,
        target=target,
        ctx=replace(ctx, state_revision=task.state_revision),
        expected_revision=expected_revision,
        reason_code=reason,
        extra={"evidence_refs": list(refs)} if refs else None,
        now=timestamp,
    )
    if target == "needs_human":
        task.needs_human_origin = "queued"
    session.flush()
    return task


# ---------------------------------------------------------------------------
# Cancellation / stop
# ---------------------------------------------------------------------------

def request_cancel(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    cancel_id: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Register a cancellation request.

    Pre-execution tasks become ``cancelled`` directly (confirmed never started);
    dispatched/running/verifying tasks only become ``cancel_requested`` -- a
    request is never treated as a stop.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task, operation="request_cancel")
    if task.state in {"cancelled", "cancel_requested"}:
        return task
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="task.cancel_requested", target="cancel_requested",
            message="a terminal task cannot be cancelled",
        )
    if task.state in {
        "draft",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
    }:
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "cancelled",
            "stop_confirmed": True,
            "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
            "no_side_effects": True,
            "side_effects_reconciled": True,
        }
        session.flush()
        ctx = _base_context(session, task, actor, now=timestamp)
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _perform_transition(
            session, task, actor, event="task.cancelled", target="cancelled",
            ctx=ctx, expected_revision=expected_revision,
            reason_code="never_dispatched", now=timestamp,
        )
        return task

    ctx = _base_context(session, task, actor, now=timestamp)
    _perform_transition(
        session, task, actor, event="task.cancel_requested",
        target="cancel_requested", ctx=ctx, expected_revision=expected_revision,
        extra={"cancel_id": cancel_id} if cancel_id else None, now=timestamp,
    )
    return task


def confirm_stop(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str],
    stop_confirmed: bool = True,
    side_effects_reconciled: bool | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record actual stop evidence and close the task.

    ``cancel_requested -> cancelled`` requires ``stop_confirmed``, at least one
    stop evidence reference **and** an explicitly reconciled side-effect fact;
    omitting ``side_effects_reconciled`` fails closed instead of defaulting to
    true.  From ``running``/``dispatched`` the cancel request is registered
    first in the same transaction, so the audit trail still distinguishes
    "requested" from "stopped".  From ``unknown`` the reconciliation path (T56)
    is used; from ``needs_human`` T63 is used.

    Every guard is previewed before the first write: a failed/terminal task or
    an inapplicable state rejects cleanly without persisting
    ``stop_confirmed``/``side_effects_reconciled``, revoking a grant or closing
    an attempt.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="confirm_stop",
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    if task.state == "cancelled":
        return task
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="execution.stopped", target="cancelled",
            message="a terminal task cannot be stopped again",
        )
    refs = _validate_evidence_refs(evidence_refs)
    if not stop_confirmed:
        raise TaskError(
            "stop_not_confirmed",
            "a stop cannot be claimed without stop_confirmed=true",
            context={"task_id": task.task_id},
        )
    reconciled = side_effects_reconciled is True
    previous = task.state
    base = _base_context(session, task, actor, now=timestamp)
    stop_ctx = replace(
        base,
        stop_confirmed=True,
        stop_evidence=True,
        side_effects_reconciled=reconciled,
    )
    two_step = previous in {"running", "dispatched", "queued", "verifying"}
    if two_step:
        _preview_transition(
            task, event="task.cancel_requested", target="cancel_requested",
            ctx=base, expected_revision=expected_revision,
        )
        _preview_transition(
            task, event="execution.stopped", target="cancelled",
            source="cancel_requested",
            ctx=replace(stop_ctx, state_revision=task.state_revision + 1),
        )
    elif previous == "cancel_requested":
        _preview_transition(
            task, event="execution.stopped", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    elif previous == "unknown":
        _preview_transition(
            task, event="reconcile.stopped", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    elif previous == "needs_human":
        _preview_transition(
            task, event="human.stop_confirmed", target="cancelled", ctx=stop_ctx,
            expected_revision=expected_revision,
        )
    else:
        raise TaskError(
            "task_invalid_transition",
            f"stop evidence is not applicable in state {previous!r}",
            context={"state": previous},
        )

    # Only now mutate: the stop fact is persisted for every accepted branch so
    # the database backstops (terminal_stop_confirmed, denied-after-attempt)
    # never see an inconsistent row.
    _invalidate_grant(
        session, task, actor, reason_code="task_cancelled", now=timestamp
    )
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "cancelled",
        "stop_confirmed": True,
        "stop_evidence_refs": list(refs),
        "side_effects_reconciled": reconciled,
    }
    session.flush()
    if two_step:
        _perform_transition(
            session, task, actor, event="task.cancel_requested",
            target="cancel_requested",
            ctx=replace(base, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
        _perform_transition(
            session, task, actor, event="execution.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            extra={"evidence_refs": list(refs)}, now=timestamp,
        )
    elif previous == "cancel_requested":
        _perform_transition(
            session, task, actor, event="execution.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision,
            extra={"evidence_refs": list(refs)}, now=timestamp,
        )
    elif previous == "unknown":
        _perform_transition(
            session, task, actor, event="reconcile.stopped", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
    else:  # needs_human
        _perform_transition(
            session, task, actor, event="human.stop_confirmed", target="cancelled",
            ctx=replace(stop_ctx, state_revision=task.state_revision),
            expected_revision=expected_revision, now=timestamp,
        )
    _close_attempt(
        _current_attempt(session, task),
        state="cancelled",
        now=timestamp,
        stop_confirmed=True,
        evidence_refs=refs,
    )
    session.flush()
    return task


# ---------------------------------------------------------------------------
# Completion verification
# ---------------------------------------------------------------------------


def complete_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    result_ref: str,
    evidence_refs: Sequence[str],
    evidence: Iterable[EvidenceRecord | Mapping[str, Any]],
    allow_partial: bool = False,
    owner_accepted_partial: bool = False,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Verify structured evidence and move ``verifying`` to a terminal result.

    The verifier recomputes every criterion from the submitted evidence; an
    agent/runtime self-report is rejected outright.  A passing run goes to
    ``succeeded`` only after all criteria pass.  ``partial_success`` needs an
    explicitly policy-allowed subset **and** owner acceptance.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task, operation="complete_task")
    if task.state != "verifying":
        raise TaskError(
            "task_invalid_transition",
            "completion verification requires the verifying state",
            context={"state": task.state},
        )
    if (
        task.executor_principal_id == actor.principal_id
        and actor.principal_type != "person"
    ):
        raise VerificationError(
            "task_verification_self_report",
            "an agent cannot certify its own completion",
            context={"actor": actor.principal_id},
        )
    verification.validate_result_refs(result_ref, evidence_refs, require_result=True)
    # Important 3: never declare success on an expired/revoked grant or gate.
    _assert_completion_authority(session, task, now=timestamp)
    evidence_records = [
        item if isinstance(item, EvidenceRecord) else EvidenceRecord.from_mapping(item)
        for item in evidence
    ]
    outcome = verification.verify_completion(
        task.goal, evidence_records, allow_partial=allow_partial
    )
    if owner_accepted_partial and actor.principal_id != task.owner_principal_id:
        # Partial completion is an acceptance of unfinished work: only the
        # accountable owner may grant it, never the executor/assignee.
        raise TaskError(
            "task_unauthorized_actor",
            "only the accountable owner may accept a partial result",
            context={"actor": actor.principal_id, "owner": task.owner_principal_id},
        )
    evidence_tuple = tuple(evidence_refs)
    verifier_ids = sorted({record.verifier_id for record in evidence_records})
    verification_doc = {
        "result": outcome.result,
        "verifier_id": verifier_ids[0] if verifier_ids else None,
        "verified_at": _rfc3339(timestamp),
        "evidence_refs": list(evidence_tuple),
    }

    if outcome.result == "passed":
        event, target = "verification.passed", "succeeded"
    elif outcome.result == "partial" and owner_accepted_partial:
        event, target = "verification.partial", "partial_success"
    elif outcome.result == "inconclusive":
        event, target = "verification.inconclusive", "needs_human"
    else:
        # A rejected partial/failed verification is a ``verification.failed``
        # edge; the persisted shape must say so even when the raw outcome was
        # ``partial`` (Important 12).
        event, target = "verification.failed", "failed"
        verification_doc = {**verification_doc, "result": "failed"}

    extra: dict[str, Any] | None = None
    if target == "succeeded":
        extra = {"verifier": verification_doc["verifier_id"]}
    elif target == "partial_success":
        extra = {"failed_criteria": list(outcome.failed_criteria)}
    reason_code = (
        "evidence_missing"
        if target == "needs_human"
        else outcome.reason_code
        if target == "failed"
        else None
    )

    previous_result = dict(task.result or {})
    # Build every guard fact explicitly, then prove the edge *before* staging
    # the result: ``_base_context`` issues queries, and an autoflush there would
    # persist the staged result before the guards ran.
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        result_present=bool(result_ref),
        evidence_present=bool(evidence_tuple),
        verification_result=(
            "failed" if target == "failed" else outcome.result
        ),
        verification_passed=outcome.result == "passed",
        verification_partial_allowed=bool(allow_partial),
        verification_inconclusive=target == "needs_human",
        owner_accepted_partial=bool(owner_accepted_partial),
        all_criteria_passed=outcome.result == "passed",
    )
    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )
    task.result = {
        **dict(task.result or {}),
        "outcome": outcome.result,
        "result_ref": result_ref,
        "evidence_refs": list(evidence_tuple),
        "verification": verification_doc,
        "all_criteria_passed": outcome.result == "passed",
        "partial_allowed": allow_partial,
        "owner_accepted_partial": owner_accepted_partial,
        "failed_criteria": list(outcome.failed_criteria),
        "verified_at": _rfc3339(timestamp),
    }
    try:
        if target in {"succeeded", "partial_success", "failed"}:
            # Terminal targets may not keep an ``active`` grant; the revocation
            # must share the UPDATE with the state change.
            _invalidate_grant(
                session, task, actor, reason_code="task_terminal", now=timestamp
            )
        _perform_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision,
            reason_code=reason_code, extra=extra, now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        raise

    if target == "needs_human":
        # T45: the attempt has ended and its result is pending a human
        # verification (T60 becomes the only resumable origin).
        task.needs_human_origin = "verifying"
        task.result = {
            **dict(task.result or {}),
            "attempt_finished_pending_verification": True,
        }
        _close_attempt(
            _current_attempt(session, task),
            state="verifying",
            now=timestamp,
            stop_confirmed=False,
            result_ref=result_ref,
            evidence_refs=evidence_tuple,
        )
        session.flush()
        return task
    _close_attempt(
        _current_attempt(session, task),
        # The attempt outcome must match the applied task state: a rejected
        # partial is a failed verification even though the raw verifier result
        # was ``partial``.
        state=(
            "succeeded"
            if task.state in {"succeeded", "partial_success"}
            else "failed"
        ),
        now=timestamp,
        stop_confirmed=True,
        result_ref=result_ref,
        evidence_refs=evidence_tuple,
    )
    session.flush()
    return task


def fail_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason: str,
    evidence_refs: Sequence[str] = (),
    stop_confirmed: bool = False,
    error_code: str | None = None,
    dispatch_outcome: str = "rejected",
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record a deterministic failure without pretending a result exists.

    From ``queued`` only pre-dispatch failure outcomes are allowed; those are
    delegated to :func:`record_dispatch_failure`, which produces T28/T66/T69
    for a never-dispatched task and T26/T69 for a requeued (``attempt >= 1``)
    task.  From
    ``dispatched``/``running`` stop evidence is required.  From ``needs_human``
    a human declaration requires ``attempt >= 1`` (F39).
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="fail_task",
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="execution.failed", target="failed",
            message="a terminal task cannot be failed again",
        )
    if task.state == "queued":
        # Important 2/round-2 5: the queued arm is exactly the submission-result
        # path.  A requeued task (attempt >= 1) is routed by
        # ``record_dispatch_failure`` to T26/T69 instead of the attempt=0-only
        # T27/T28/T66 edges.
        if dispatch_outcome not in {"rejected", "unavailable", "unsupported"}:
            raise TaskError(
                "required_input_missing",
                "queued failures use dispatch.rejected/unavailable/unsupported",
                context={"dispatch_outcome": dispatch_outcome},
            )
        return record_dispatch_failure(
            session,
            task_id=task.task_id,
            actor=actor,
            outcome=dispatch_outcome,
            worker_id=worker_id,
            fencing_token=fencing_token,
            evidence_refs=evidence_refs,
            reason=reason or error_code,
            expected_revision=expected_revision,
            now=timestamp,
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    previous = task.state
    if previous in {"dispatched", "running"}:
        if not stop_confirmed:
            raise TaskError(
                "stop_not_confirmed",
                "an execution failure requires stop_confirmed=true",
                context={"state": previous},
            )
        event, target = "execution.failed", "failed"
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            stop_confirmed=True,
            stop_evidence=bool(refs),
        )
    elif previous == "verifying":
        event, target = "verification.failed", "failed"
        ctx = _base_context(session, task, actor, now=timestamp)
    elif previous == "needs_human":
        if task.attempt < 1:
            raise TaskError(
                "task_attempt_missing",
                "an attempt=0 human failure must be registered as cancelled/denied",
                context={"attempt": task.attempt},
            )
        event, target = "human.declared_failed", "failed"
        ctx = _base_context(session, task, actor, now=timestamp)
    else:
        raise TaskError(
            "task_invalid_transition",
            f"failure is not a defined edge from {previous!r}",
            context={"state": previous},
        )
    # Every rejection above happens before this write: a caught failure leaves
    # the task exactly as it was.
    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )
    task.stop_confirmed = bool(stop_confirmed)
    task.result = {
        **dict(task.result or {}),
        "outcome": "failed",
        "result_ref": None,
        "evidence_refs": list(refs),
        "stop_confirmed": bool(stop_confirmed),
        "stop_evidence_refs": list(refs) if stop_confirmed else [],
        "error_code": error_code,
        "reason": reason,
    }
    session.flush()
    _invalidate_grant(
        session,
        task,
        actor,
        reason_code=(
            "attempt_failed" if previous != "verifying" else "task_terminal"
        ),
        now=timestamp,
    )
    _perform_transition(
        session, task, actor, event=event, target=target,
        ctx=replace(ctx, state_revision=task.state_revision),
        expected_revision=expected_revision, reason_code=error_code,
        now=timestamp,
    )
    _close_attempt(
        _current_attempt(session, task),
        state="failed",
        now=timestamp,
        stop_confirmed=bool(stop_confirmed),
        evidence_refs=refs,
        error_code=error_code,
        reason=reason,
    )
    session.flush()
    return task


# ---------------------------------------------------------------------------
# Retry / recovery / takeover
# ---------------------------------------------------------------------------


def _fresh_retry_decision(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal,
    now: datetime,
    capability: str | None = None,
) -> tuple[GovernanceDecision, ExecutionGrant, GovernanceDecisionRecord | None, _BudgetClamp]:
    """Evaluate a retry decision (revision >= 2, purpose=retry) and grant it.

    The new decision must supersede the **latest persisted decision** for this
    task/principal, not the decision currently bound to the task row: a retry
    whose guard was refused still persisted its allow decision, so the bound
    row may lag the chain by one or more revisions.  Superseding the bound
    decision would make every later retry fail ``decision_revision_stale`` and
    strand a ``failed`` task with no way into ``needs_human`` (C1).

    The task is deliberately **not** mutated: a caller must first prove the
    transition guards (and that the task runtime budget still allows a
    dispatch), then bind the returned decision/grant and apply the returned
    budget clamp.  A guard failure therefore cannot leave
    ``task.decision_id``/``grant_id`` pointing at an unapplied decision, an
    orphan active grant, or narrowed caps on a task that never requeued; the
    orphan grant is revoked by the caller.
    """
    capability = capability or (task.requested_capabilities or [None])[0]
    if not capability:
        raise TaskError(
            "capability_not_granted",
            "the task has no capability to re-evaluate",
            context={"field": "requested_capabilities"},
        )
    auth_live, auth_reason = is_task_auth_source_live(session, task, now=now)
    if not auth_live:
        raise TaskError(
            "identity_unverified",
            "task authorization source is no longer valid",
            context={"reason": auth_reason or "revoked"},
        )
    contract = resolve_task_contract(session, task, capability=capability)
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    # The PDP requires a retry to supersede the current (highest-revision)
    # decision of the same task/principal; anything older is stale.
    latest = session.scalar(
        select(GovernanceDecisionRecord)
        .where(
            GovernanceDecisionRecord.task_id == task.task_id,
            GovernanceDecisionRecord.principal_id == executor.principal_id,
        )
        .order_by(GovernanceDecisionRecord.decision_revision.desc())
        .limit(1)
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=capability,
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=_live_confirmation_ref(session, task, now=now),
            approval_ref=_live_approval_ref(task, now=now),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
            decision_purpose="retry",
            supersedes_decision_id=(latest.decision_id if latest is not None else None),
        ),
        now=now,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    if decision.decision_type not in {"allow", "managed_execution_required"}:
        raise TaskError(
            "task_retry_requires_fresh_authorization",
            "a retry must be authorised by a fresh allow decision",
            context={"decision_type": decision.decision_type},
        )
    try:
        assert_no_managed_downgrade_for_decision(
            decision_type=decision.decision_type,
            decision_execution_mode=(decision.constraints or {}).get(
                "execution_mode"
            ),
            requested_execution_mode=task.execution_mode,
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"managed execution downgrade refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    if (
        task.execution_mode == MANAGED_EXECUTION_MODE
        or decision.decision_type == MANAGED_DECISION_TYPE
    ) and not bool((task.result or {}).get("runtime_capabilities_verified", False)):
        raise TaskError(
            "runtime_capability_unverified",
            "managed execution capabilities are not verified; retry refused without downgrade",
            context={
                "reason": "managed_execution_frozen_no_equivalent_boundary",
                "task_id": task.task_id,
            },
        )
    new_record = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == decision.decision_id
        )
    )
    clamp = _clamp_budget(task, new_record)
    grant = issue_grant(
        session,
        principal=executor,
        decision_id=decision.decision_id,
        task_id=task.task_id,
        task_revision=int(
            (new_record.task_revision if new_record else task.state_revision + 1) or 0
        ),
        execution_mode=task.execution_mode,
        capabilities=list(task.requested_capabilities),
        resource_scope=task.resource_scope,
        budget=clamp.budget,
        consumption_mode=clamp.consumption_mode,
        confirmation_ref=_live_confirmation_ref(session, task, now=now),
        approval_ref=_live_approval_ref(task, now=now),
        tool_contract_id=contract.tool_contract_id,
        tool_contract_version=contract.tool_contract_version,
        tool_contract_hash=contract.tool_contract_hash,
        now=now,
    )
    # The decision and grant are returned rather than bound here: the task is
    # still in ``failed`` (or ``unknown``), where an *active* grant is forbidden
    # by the database invariant.  The caller binds them (and applies the budget
    # clamp) after the transition.
    return decision, grant, new_record, clamp


def retry_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    capability: str | None = None,
    action_safely_retryable: bool | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Bounded retry of a ``failed`` task (T65) or escalation (T70).

    Retry requires ``attempt >= 1``, a remaining budget and a **fresh**
    decision/grant; the budget is decremented exactly once.  An unsafe action,
    an exhausted budget or a task that never started goes to ``needs_human``
    (T70) instead of being replayed.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.state != "failed":
        raise TaskError(
            "task_invalid_transition",
            "only a failed task can be retried",
            context={"state": task.state},
        )
    _require_task_authority(session, actor, task, operation="retry_task")
    retryable = task.retry_safe if action_safely_retryable is None else action_safely_retryable
    if task.attempt < 1:
        # F39: never-started failures cannot enter the T64/T70 loop.
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _perform_transition(
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code="retry_budget_exhausted", now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task
    if (
        not retryable
        or task.attempt >= task.max_attempts
        or task.retry_budget_remaining <= 0
    ):
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _perform_transition(
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code=(
                "task_unsafe_retry_forbidden" if not retryable else "retry_budget_exhausted"
            ),
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    # C7: only a reconciled failure may be replayed.  A failure without
    # persisted reconciliation evidence escalates to a human instead of issuing
    # a new decision/grant.
    base_ctx = _base_context(
        session, task, actor, now=timestamp, safely_retryable=retryable
    )
    if not base_ctx.no_side_effects:
        ctx = replace(
            base_ctx,
            retry_exhausted=True,
            escalation_justified=True,
        )
        _perform_transition(
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code="task_reconcile_evidence_missing", now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    try:
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code, f"retry authorisation refused: {exc.reason_code}",
            context=exc.context,
        ) from exc

    # F1: the task runtime cap is cumulative.  A requeue that already exceeds
    # the (still narrower of task/policy) cap could never be dispatched, so
    # escalate to a human instead of leaving an undispatachable queued row.
    exhausted = _requeue_would_exceed_runtime(
        session,
        task,
        max_runtime_seconds=clamp.max_runtime_seconds,
        now=timestamp,
    )
    if exhausted is not None:
        _revoke_unbound_grant(
            session, grant, reason_code="task_terminal", now=timestamp
        )
        ctx = replace(
            _base_context(
                session, task, actor, now=timestamp, safely_retryable=retryable
            ),
            retry_exhausted=True,
            escalation_justified=True,
        )
        _perform_transition(
            session, task, actor, event="task.retry_exhausted",
            target="needs_human", ctx=ctx, expected_revision=expected_revision,
            reason_code="budget_exceeded",
            extra={
                "task_max_runtime_seconds": clamp.max_runtime_seconds,
                "elapsed_seconds": exhausted,
            },
            now=timestamp,
        )
        task.needs_human_origin = "failed"
        session.flush()
        return task

    budget_before = task.retry_budget_remaining
    # C7 derivation: the retry gate above already required persisted
    # no-side-effect/reconciliation evidence, so the stored reconciliation fact
    # is derived from it instead of being asserted unconditionally.
    reconciled = bool(base_ctx.side_effects_reconciled) or bool(base_ctx.no_side_effects)
    ctx = replace(
        _base_context(
            session, task, actor, now=timestamp, safely_retryable=retryable
        ),
        decision_purpose="retry",
        decision_revision=int(decision.decision_revision or 2),
        decision_supersedes=(rule.supersedes_decision_id if rule else None),
        fresh_decision_and_grant=True,
        old_grant_invalidated=True,
        # The guard reads the pre-decrement balance; the stored/reported value
        # is the post-decrement balance (the last allowed retry may be 0).
        retry_budget_remaining=budget_before,
        grant_id=grant.grant_id,
        grant_status="active",
        grant_task_matches=True,
        grant_revision_matches=True,
        grant_decision_matches=True,
        grant_attempt_matches=True,
        grant_unexpired=True,
        grant_scope_ok=True,
        gates_satisfied=(
            _live_confirmation_ref(session, task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_confirmation"))
        )
        and (
            _live_approval_ref(task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_approval"))
        ),
    )
    try:
        _preview_transition(
            task, event="task.retry_authorized", target="queued",
            ctx=ctx, expected_revision=expected_revision,
        )
    except TaskError:
        _revoke_unbound_grant(
            session,
            grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise

    previous_decision = (
        task.decision_id,
        task.decision_revision,
        task.decision_type,
        task.decision_purpose,
        task.policy_set_id,
        task.policy_version,
        task.policy_content_hash,
        task.grant_id,
        task.grant_status,
        task.retry_budget_remaining,
        task.max_calls,
        task.max_runtime_seconds,
        task.max_cost_units,
        dict(task.result or {}),
    )
    _apply_budget_clamp(task, clamp)
    task.decision_id = decision.decision_id
    task.decision_revision = decision.decision_revision
    task.decision_type = decision.decision_type
    task.decision_purpose = "retry"
    if rule is not None:
        task.policy_set_id = rule.policy_set_id
        task.policy_version = rule.policy_version
        task.policy_content_hash = rule.policy_content_hash
    task.grant_id = grant.grant_id
    task.grant_status = grant.status
    task.retry_budget_remaining = max(0, budget_before - 1)
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "no_side_effects": bool(base_ctx.no_side_effects),
        "side_effects_reconciled": reconciled,
    }
    # No flush here: binding an active grant while the task is still ``failed``
    # would violate terminal_state_grant_invalidated.  The state change and the
    # grant binding must reach the database in the same UPDATE.
    try:
        _perform_transition(
            session, task, actor, event="task.retry_authorized", target="queued",
            ctx=ctx,
            expected_revision=expected_revision,
            extra={"retry_budget_remaining": task.retry_budget_remaining},
            now=timestamp,
        )
    except TaskError:
        # Restore *before* revoking: ``revoke_grant`` flushes, and a still-
        # ``failed`` row bound to the new grant would violate
        # terminal_state_grant_invalidated.
        (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.retry_budget_remaining,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
            previous_result,
        ) = previous_decision
        task.result = previous_result
        session.flush()
        _revoke_unbound_grant(
            session, grant, reason_code="task_terminal",
            now=timestamp,
        )
        raise
    return task


def reconcile_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    outcome: str,
    evidence_refs: Sequence[str] = (),
    stop_confirmed: bool = False,
    no_side_effect_evidence: bool = False,
    capability: str | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Resolve an ``unknown`` task; never resume execution directly.

    * ``not_found`` (T71) requires ``attempt = 0``, explicit no-side-effect
      evidence and a fresh decision + grant;
    * ``failed`` (T55) / ``stopped`` (T56) / ``timed_out`` (T58) require stop
      evidence;
    * ``unresolved`` (T57) / ``running`` (T72) / ``completed`` (T73) go to
      ``needs_human`` -- a revoked grant never resumes running/verifying.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="reconcile_task",
    )
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )
    if task.state != "unknown":
        raise TaskError(
            "task_invalid_transition",
            "reconciliation requires the unknown state",
            context={"state": task.state},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    if outcome in {"failed", "stopped", "timed_out"}:
        if not stop_confirmed or not refs:
            raise TaskError(
                "stop_not_confirmed" if not stop_confirmed else "evidence_missing",
                "reconciliation terminal facts require stop evidence",
                context={"outcome": outcome},
            )
    elif outcome == "not_found":
        if task.attempt != 0:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "T71 is only valid when no attempt ever started",
                context={"attempt": task.attempt},
            )
        if not no_side_effect_evidence:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "not_found requires explicit no-side-effect evidence",
                context={"outcome": outcome},
            )
    elif outcome not in {"unresolved", "running", "completed"}:
        raise TaskError(
            "required_input_missing",
            f"unknown reconciliation outcome {outcome!r}",
            context={"outcome": outcome},
        )

    base_ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        stop_confirmed=stop_confirmed,
        stop_evidence=bool(refs) if stop_confirmed else False,
        no_side_effect_evidence=no_side_effect_evidence,
    )
    if outcome == "not_found":
        # Validate T71 *before* issuing a decision/grant: an unreconciled
        # owner/record must reject instead of leaving an orphan authority.
        ctx = replace(
            base_ctx,
            no_side_effect_evidence=True,
            fresh_decision_and_grant=True,
            old_grant_invalidated=True,
            decision_purpose="retry",
            decision_revision=int(task.decision_revision or 2),
            grant_id="grant_preview",
            grant_status="active",
            grant_task_matches=True,
            grant_revision_matches=True,
            grant_decision_matches=True,
            grant_attempt_matches=True,
            grant_unexpired=True,
            grant_scope_ok=True,
            retry_budget_remaining=task.retry_budget_remaining,
        )
        _preview_transition(
            task, event="reconcile.not_found", target="queued", ctx=ctx,
            expected_revision=expected_revision,
        )
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
        # F1: a rolled-back attempt (T33) leaves attempt=0 but still consumes
        # cumulative task runtime.  Never requeue a task that could not be
        # dispatched again; fail closed in ``unknown`` for a human instead.
        exhausted = _requeue_would_exceed_runtime(
            session,
            task,
            max_runtime_seconds=clamp.max_runtime_seconds,
            now=timestamp,
        )
        if exhausted is not None:
            _revoke_unbound_grant(
                session, grant, reason_code="task_terminal", now=timestamp
            )
            raise TaskError(
                "budget_exceeded",
                "the task runtime budget is exhausted; reconciliation cannot requeue",
                context={
                    "task_max_runtime_seconds": clamp.max_runtime_seconds,
                    "elapsed_seconds": exhausted,
                },
            )
        ctx = replace(
            ctx,
            grant_id=grant.grant_id,
            gates_satisfied=(
                _live_confirmation_ref(session, task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_confirmation"))
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_approval"))
            ),
        )
        task.result = {
            **dict(task.result or {}),
            "no_side_effect_evidence": True,
            "reconcile_outcome": outcome,
            "evidence_refs": list(refs),
            "stop_confirmed": bool(stop_confirmed),
            "stop_evidence_refs": list(refs) if stop_confirmed else [],
        }
        task.stop_confirmed = bool(stop_confirmed)
        session.flush()
        previous_authority = (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
            dict(task.result or {}),
        )
        _apply_budget_clamp(task, clamp)
        task.decision_id = decision.decision_id
        task.decision_revision = decision.decision_revision
        task.decision_type = decision.decision_type
        task.decision_purpose = "retry"
        if rule is not None:
            task.policy_set_id = rule.policy_set_id
            task.policy_version = rule.policy_version
            task.policy_content_hash = rule.policy_content_hash
        task.grant_id = grant.grant_id
        task.grant_status = grant.status
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "no_side_effect_evidence": True,
            # T71 only proceeds on explicit no-side-effect evidence, so the
            # reconciliation fact is derived from that evidence.
            "side_effects_reconciled": bool(no_side_effect_evidence),
        }
        # Bind and transition in one flush: an active grant on ``unknown`` is
        # forbidden by unknown_state_grant_revoked.
        try:
            _perform_transition(
                session, task, actor, event="reconcile.not_found", target="queued",
                ctx=ctx, expected_revision=expected_revision,
                extra={"decision_id": decision.decision_id}, now=timestamp,
            )
        except TaskError:
            # Restore before revoking: ``revoke_grant`` flushes, and an
            # ``unknown`` row bound to the new active grant would violate
            # unknown_state_grant_revoked.
            (
                task.decision_id,
                task.decision_revision,
                task.decision_type,
                task.decision_purpose,
                task.policy_set_id,
                task.policy_version,
                task.policy_content_hash,
                task.grant_id,
                task.grant_status,
                task.max_calls,
                task.max_runtime_seconds,
                task.max_cost_units,
                previous_result,
            ) = previous_authority
            task.result = previous_result
            session.flush()
            _revoke_unbound_grant(
                session, grant, reason_code="task_terminal",
                now=timestamp,
            )
            raise
        return task

    event_target = {
        "failed": ("reconcile.failed", "failed"),
        "stopped": ("reconcile.stopped", "cancelled"),
        "timed_out": ("reconcile.timed_out", "timed_out"),
        "unresolved": ("reconcile.unresolved", "needs_human"),
        "running": ("reconcile.running", "needs_human"),
        "completed": ("reconcile.completed", "needs_human"),
    }[outcome]
    event, target = event_target
    ctx = base_ctx
    if target == "needs_human":
        ctx = replace(ctx, escalation_justified=True)
    _preview_transition(
        task, event=event, target=target, ctx=ctx,
        expected_revision=expected_revision,
    )

    task.result = {
        **dict(task.result or {}),
        "no_side_effect_evidence": bool(no_side_effect_evidence),
        "reconcile_outcome": outcome,
        "evidence_refs": list(refs),
        "stop_confirmed": bool(stop_confirmed),
        "stop_evidence_refs": list(refs) if stop_confirmed else [],
    }
    task.stop_confirmed = bool(stop_confirmed)
    session.flush()

    if target == "failed":
        _perform_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="failed", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    elif target == "cancelled":
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _perform_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="cancelled", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    elif target == "timed_out":
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _perform_transition(
            session, task, actor, event=event, target=target,
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="timed_out", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    else:
        _perform_transition(
            session, task, actor, event=event, target=target, ctx=ctx,
            expected_revision=expected_revision, now=timestamp,
        )
        task.needs_human_origin = "unknown"
        session.flush()
        return task
    session.flush()
    return task


def takeover_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    action: str,
    result_ref: str | None = None,
    evidence_refs: Sequence[str] = (),
    side_effects_reconciled: bool = False,
    capability: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Audited human takeover of a ``needs_human`` task (T59-T64).

    T59/T60 are refused when the state was entered from ``unknown`` or
    ``failed`` (F41): those grants are already revoked/terminal.  Redispatch
    (T61) needs stop evidence or a never-started proof plus a fresh grant.
    """
    timestamp = now or _utcnow()
    _require_human(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="takeover_task",
            reason="company_scope_missing",
            message="isolated task cannot be taken over",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="takeover_task",
            reason="company_scope_mismatch",
            message="actor belongs to another company",
        )
    if task.state != "needs_human":
        raise TaskError(
            "task_invalid_transition",
            "takeover requires the needs_human state",
            context={"state": task.state},
        )
    if not (_is_privileged(actor, task) or actor.principal_id == task.owner_principal_id):
        raise TaskError(
            "task_unauthorized_actor",
            "only the accountable owner or an identity manager may take over",
            context={"actor": actor.principal_id},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    ctx = _base_context(session, task, actor, now=timestamp)

    if action == "running":
        # C6: only T40/T35/T52 origins may resume the same attempt, and the
        # persisted attempt row must still be running.  Never default the
        # evidence to true.
        if task.needs_human_origin not in {"running", "dispatched", "cancel_requested"}:
            raise TaskError(
                "grant_revoked",
                "this needs_human origin cannot resume execution",
                context={"needs_human_origin": task.needs_human_origin},
            )
        if not ctx.same_attempt_running_evidence:
            raise TaskError(
                "evidence_missing",
                "no persisted evidence that the same attempt is still running",
                context={"attempt": task.attempt},
            )
        ctx = replace(
            ctx,
            needs_human_origin=task.needs_human_origin,
            same_attempt_running_evidence=True,
        )
        _perform_transition(
            session, task, actor, event="human.takeover.running", target="running",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
    elif action == "result_submitted":
        verification.validate_result_refs(result_ref, refs, require_result=True)
        # C6: only T45 (verification inconclusive) may submit a result for an
        # already-ended attempt.
        if task.needs_human_origin != "verifying":
            raise TaskError(
                "grant_revoked",
                "this needs_human origin cannot resume verification",
                context={"needs_human_origin": task.needs_human_origin},
            )
        # Validate the persisted attempt evidence *before* writing the new
        # result, otherwise the write itself would satisfy the check.
        ctx = _base_context(session, task, actor, now=timestamp)
        if not ctx.attempt_finished_pending_verification:
            raise TaskError(
                "evidence_missing",
                "no persisted evidence that the attempt ended pending verification",
                context={"attempt": task.attempt},
            )
        ctx = replace(
            ctx,
            needs_human_origin=task.needs_human_origin,
            attempt_finished_pending_verification=True,
            result_present=bool(result_ref),
            evidence_present=bool(refs),
        )
        _preview_transition(
            task, event="human.result.submitted", target="verifying", ctx=ctx,
            expected_revision=expected_revision,
        )
        task.result = {
            **dict(task.result or {}),
            "outcome": "completed",
            "result_ref": result_ref,
            "evidence_refs": list(refs),
        }
        session.flush()
        _perform_transition(
            session, task, actor, event="human.result.submitted",
            target="verifying", ctx=ctx, expected_revision=expected_revision,
            now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="verifying", now=timestamp,
            stop_confirmed=False, result_ref=result_ref, evidence_refs=refs,
        )
    elif action == "redispatch":
        # C5/S-19: attempt>=1 needs real stop evidence; an open attempt is
        # closed with that evidence *before* T61.  attempt=0 is the proof that
        # nothing was dispatched.  max_attempts is enforced honestly.
        if task.attempt >= 1 and not refs:
            raise TaskError(
                "stop_not_confirmed",
                "redispatch requires stop evidence (or a never-started proof)",
                context={"attempt": task.attempt},
            )
        if task.attempt >= task.max_attempts:
            raise TaskError(
                "retry_budget_exhausted",
                "the attempt budget is exhausted",
                context={"attempt": task.attempt, "max_attempts": task.max_attempts},
            )
        base = _base_context(session, task, actor, now=timestamp)
        # T61 must derive reconciliation from persisted (or explicitly
        # supplied and validated) evidence -- never from a hardcoded True.
        reconciled = side_effects_reconciled is True or base.side_effects_reconciled
        if task.attempt >= 1 and not reconciled:
            raise TaskError(
                "task_reconcile_evidence_missing",
                "redispatch requires reconciled side effects",
                context={"attempt": task.attempt},
            )
        if _has_open_attempt(session, task) and not reconciled:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "the open attempt must be stopped with reconciled side effects",
                context={"attempt": task.attempt},
            )
        _decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
        # F1: T61 must not requeue a task whose cumulative runtime already
        # exceeds the narrower of task/policy runtime -- it could never be
        # dispatched.  Fail closed in ``needs_human`` instead.
        exhausted = _requeue_would_exceed_runtime(
            session,
            task,
            max_runtime_seconds=clamp.max_runtime_seconds,
            now=timestamp,
        )
        if exhausted is not None:
            _revoke_unbound_grant(
                session, grant, reason_code="task_terminal", now=timestamp
            )
            raise TaskError(
                "budget_exceeded",
                "the task runtime budget is exhausted; redispatch is refused",
                context={
                    "task_max_runtime_seconds": clamp.max_runtime_seconds,
                    "elapsed_seconds": exhausted,
                },
            )
        preview = replace(
            base,
            stop_confirmed=bool(refs) or task.attempt == 0,
            stop_evidence=bool(refs),
            side_effects_reconciled=bool(reconciled),
            no_side_effects=bool(task.attempt == 0 or reconciled or base.no_side_effects),
            active_attempt_unreconciled=False,
            fresh_decision_and_grant=True,
            old_grant_invalidated=True,
            decision_purpose="retry",
            decision_revision=int(_decision.decision_revision or 2),
            grant_id=grant.grant_id,
            grant_status="active",
            grant_task_matches=True,
            grant_revision_matches=True,
            grant_decision_matches=True,
            grant_attempt_matches=True,
            grant_unexpired=True,
            grant_scope_ok=True,
            retry_budget_remaining=task.retry_budget_remaining,
            gates_satisfied=(
                _live_confirmation_ref(session, task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_confirmation"))
            )
            and (
                _live_approval_ref(task, now=timestamp) is not None
                or not bool((rule.constraints if rule else {}).get("required_approval"))
            ),
        )
        try:
            _preview_transition(
                task, event="human.redispatch", target="queued", ctx=preview,
                expected_revision=expected_revision,
            )
        except TaskError:
            _revoke_unbound_grant(
                session, grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="cancelled",
                now=timestamp,
                evidence_refs=refs,
            )
        task.result = {
            **dict(task.result or {}),
            "stop_confirmed": bool(refs) or task.attempt == 0,
            "stop_evidence_refs": list(refs) if refs else [],
            "side_effects_reconciled": bool(reconciled),
        }
        task.stop_confirmed = bool(refs) or task.attempt == 0
        session.flush()
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        previous_authority = (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
        )
        _apply_budget_clamp(task, clamp)
        task.decision_id = _decision.decision_id
        task.decision_revision = _decision.decision_revision
        task.decision_type = _decision.decision_type
        task.decision_purpose = "retry"
        if rule is not None:
            task.policy_set_id = rule.policy_set_id
            task.policy_version = rule.policy_version
            task.policy_content_hash = rule.policy_content_hash
        task.grant_id = grant.grant_id
        task.grant_status = grant.status
        try:
            _perform_transition(
                session, task, actor, event="human.redispatch", target="queued",
                ctx=preview, expected_revision=expected_revision, now=timestamp,
            )
        except TaskError:
            # Restore before revoking: ``revoke_grant`` flushes, and a
            # ``needs_human`` row bound to the new active grant is an orphan.
            (
                task.decision_id,
                task.decision_revision,
                task.decision_type,
                task.decision_purpose,
                task.policy_set_id,
                task.policy_version,
                task.policy_content_hash,
                task.grant_id,
                task.grant_status,
                task.max_calls,
                task.max_runtime_seconds,
                task.max_cost_units,
            ) = previous_authority
            session.flush()
            _revoke_unbound_grant(
                session, grant,
                reason_code="task_terminal",
                now=timestamp,
            )
            raise
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
        }
        session.flush()
    elif action == "authorization_revoked":
        if task.attempt >= 1 and not refs:
            raise TaskError(
                "stop_not_confirmed",
                "revoking authorization requires stop evidence for an opened attempt",
                context={"attempt": task.attempt},
            )
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="cancelled",
                now=timestamp,
                evidence_refs=refs,
            )
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            stop_confirmed=bool(refs) or task.attempt == 0,
            stop_evidence=bool(refs),
            authorization_revoked=True,
        )
        task.stop_confirmed = bool(refs) or task.attempt == 0
        if refs:
            task.result = {
                **dict(task.result or {}),
                "stop_confirmed": True,
                "stop_evidence_refs": list(refs),
            }
        session.flush()
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _perform_transition(
            session, task, actor, event="human.authorization_revoked",
            target="denied", ctx=ctx, expected_revision=expected_revision,
            now=timestamp,
        )
    elif action == "stop_confirmed":
        refs = _validate_evidence_refs(refs)
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "cancelled",
            "stop_confirmed": True,
            "stop_evidence_refs": list(refs),
        }
        session.flush()
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            stop_confirmed=True,
            stop_evidence=True,
        )
        _invalidate_grant(
            session, task, actor, reason_code="task_cancelled", now=timestamp
        )
        _perform_transition(
            session, task, actor, event="human.stop_confirmed", target="cancelled",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
        _close_attempt(
            _current_attempt(session, task), state="cancelled", now=timestamp,
            stop_confirmed=True, evidence_refs=refs,
        )
    elif action == "declared_failed":
        if task.attempt < 1:
            raise TaskError(
                "task_attempt_missing",
                "an attempt=0 human failure must be registered as cancelled/denied",
                context={"attempt": task.attempt},
            )
        if refs:
            _close_attempt_with_stop(
                session,
                task,
                state="failed",
                now=timestamp,
                evidence_refs=refs,
            )
        else:
            attempt = _current_attempt(session, task)
            if attempt is not None and attempt.ended_at is None:
                _close_attempt(
                    attempt,
                    state="failed",
                    now=timestamp,
                    stop_confirmed=False,
                )
        _invalidate_grant(
            session, task, actor, reason_code="attempt_failed", now=timestamp
        )
        _perform_transition(
            session, task, actor, event="human.declared_failed", target="failed",
            ctx=ctx, expected_revision=expected_revision,
            reason_code="evidence_missing", now=timestamp,
        )
    else:
        raise TaskError(
            "required_input_missing",
            f"unknown takeover action {action!r}",
            context={"action": action},
        )
    session.flush()
    return task


# ---------------------------------------------------------------------------
# Remaining legal edges (escalation, clarification, denial, evidence loss)
# ---------------------------------------------------------------------------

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


def escalate_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    evidence_refs: Sequence[str] = (),
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T10/T14/T18/T22/T26/T35/T40/T52: hand the task to a human.

    The origin is recorded exactly as the source state so T59 can later require
    a running/dispatched/cancel_requested origin and T60 a verifying origin.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="escalate_task",
    )
    if (
        task.execution_mode == "managed_execution"
        and actor.principal_type in {"service", "runtime"}
        and not is_system_recovery_principal(actor, company_id=task.company_id)
        and not _is_participant(actor, task)
    ):
        # A plain company ServiceIdentity may escalate a managed task only
        # while it is bound to the task as executor/participant or holds the
        # current lease/fencing token.
        _assert_managed_lease(
            session,
            task,
            actor=actor,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=timestamp,
        )
    if is_terminal(task.state) or task.state not in _ESCALATABLE_STATES:
        raise TaskError(
            "task_invalid_transition",
            f"escalation is not available from {task.state!r}",
            context={"state": task.state},
        )
    if not reason_code:
        raise TaskError(
            "required_input_missing",
            "an escalation reason code is required",
            context={"field": "reason_code"},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    previous = task.state
    # T40/T35/T52 retain the possibility of T59: the grant must stay usable
    # (active/consumed) for the same attempt.  Pre-execution escalation has no
    # such recovery path, so its grant is invalidated.
    if previous in {"queued"}:
        _invalidate_grant(
            session, task, actor, reason_code=reason_code, now=timestamp
        )
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        escalation_justified=True,
    )
    _perform_transition(
        session,
        task,
        actor,
        event="human.escalation_required",
        target="needs_human",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        extra={"evidence_refs": list(refs)} if refs else None,
        now=timestamp,
    )
    task.needs_human_origin = previous
    if task.owner_account_status != "active" and task.owner_escalation is None:
        task.owner_escalation = _owner_escalation_document(
            task,
            status=task.owner_account_status,
            now=timestamp,
            reason_code=reason_code,
        )
    session.flush()
    return task


def provide_clarification(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    provided_inputs: Sequence[str] | None = None,
    resource_scope: Mapping[str, Any] | None = None,
    payload: Mapping[str, Any] | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T11: the missing inputs were supplied; re-run the PDP."""
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state != "awaiting_clarification":
        raise TaskError(
            "task_invalid_transition",
            "clarification is only accepted in awaiting_clarification",
            context={"state": task.state},
        )
    required = set((task.goal or {}).get("required_inputs") or ())
    supplied = {str(item) for item in (provided_inputs or ())}
    missing = tuple(sorted(required - supplied))
    if missing:
        raise TaskError(
            "required_input_missing",
            "the clarification did not supply every required input",
            context={"missing_inputs": list(missing)},
        )
    contract = resolve_task_contract(session, task)
    if resource_scope is not None:
        scope = _normalized_scope(resource_scope)
        task.resource_scope = scope
        base_payload = (
            dict(payload)
            if payload is not None
            else {
                **dict(task.payload or {}),
                "resource_scope": scope,
            }
        )
        task.payload = base_payload
        task.payload_hash = payload_hash(base_payload)
    elif payload is not None:
        task.payload = dict(payload)
        task.payload_hash = payload_hash(dict(payload))
    task.result = {
        **dict(task.result or {}),
        "inputs_satisfied": True,
        "missing_inputs": [],
    }
    task.record_completeness, task.incomplete_reason = _record_completeness(task)
    task.incomplete_reason = None if task.record_completeness == "complete" else task.incomplete_reason
    session.flush()
    record = _decision_record(session, task)
    if record is None:
        raise TaskError(
            "required_input_missing",
            "an evaluated decision is required before clarification",
            context={"field": "decision_id"},
        )
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=(task.requested_capabilities or [""])[0],
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=task.confirmation_ref,
            approval_ref=_approval_document(task),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
            decision_purpose="initial_execution",
            supersedes_decision_id=record.decision_id,
        ),
        now=timestamp,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    _apply_decision(
        session,
        task,
        actor,
        decision,
        from_state="awaiting_clarification",
        now=timestamp,
        runtime_capabilities_verified=bool(
            (task.result or {}).get("runtime_capabilities_verified", False)
        ),
    )
    return task


def deny_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    evidence_refs: Sequence[str] = (),
    side_effects_reconciled: bool | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T12/T25: withdraw authority for an awaiting-clarification or queued task.

    ``side_effects_reconciled`` is never asserted by the service: it is derived
    from persisted reconciliation evidence, an explicit caller fact, or the
    structural "no attempt was ever opened" proof.  A denial therefore cannot
    fabricate a clean boundary.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state not in {"awaiting_clarification", "queued"}:
        raise TaskError(
            "task_invalid_transition",
            f"denial is not a defined edge from {task.state!r}",
            context={"state": task.state},
        )
    if not reason_code:
        raise TaskError(
            "required_input_missing",
            "a denial reason code is required",
            context={"field": "reason_code"},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    previous_state = task.state
    persisted = dict(task.result or {})
    never_started = task.attempt == 0 and not _has_open_attempt(session, task)
    reconciled = bool(
        side_effects_reconciled is True
        or persisted.get("side_effects_reconciled")
        or persisted.get("no_side_effects")
        or never_started
    )
    ctx = _base_context(session, task, actor, now=timestamp)
    if previous_state == "awaiting_clarification":
        ctx = replace(ctx, decision_type="deny")
    else:
        ctx = replace(ctx, decision_invalidated=True)
    # Validate the edge before mutating: a denial rejection must not leave
    # ``stop_confirmed``/result facts (or a revoked grant) behind.
    _preview_transition(
        task, event="governance.denied", target="denied", ctx=ctx,
        expected_revision=expected_revision,
    )
    previous_result = dict(task.result or {})
    previous_stop = task.stop_confirmed
    try:
        # A denial withdraws the task's authority, which is a confirmed stop of
        # the *task* (the database requires it for denied-after-attempt).  The
        # side-effect fact stays honest.
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "stop_confirmed": True,
            "stop_evidence_refs": list(refs) or [_EVIDENCE_NEVER_STARTED],
            "no_side_effects": bool(reconciled),
            "side_effects_reconciled": bool(reconciled),
        }
        _invalidate_grant(
            session, task, actor, reason_code="task_terminal", now=timestamp
        )
        _perform_transition(
            session,
            task,
            actor,
            event="governance.denied",
            target="denied",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code=reason_code,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        task.stop_confirmed = previous_stop
        raise
    return task


def dispatch_deadline_exceeded(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str],
    no_side_effects_evidence: bool = False,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T34: a dispatched submission window closed with verified no side effects.

    T34 is a "nothing was accepted" claim, so its authority is never a boolean a
    caller may simply assert:

    * **Managed Execution** is inside the runtime adapter.  Only the producer
      that holds the *current* lease and fencing token (or a privileged
      recovery writer that acquired a fresh one) may declare the submission
      window closed without acceptance -- a stale worker is refused;
    * **Advisory/Governed** execution is client/PEP-driven and has no worker
      lease, so the bound execution producer (or service/runtime) must supply
      explicit ``no_side_effects_evidence``.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="dispatch_deadline_exceeded",
    )
    if not _is_privileged(actor, task):
        _require_execution_producer(
            session, actor, task, operation="dispatch_deadline_exceeded"
        )
    if task.state != "dispatched":
        raise TaskError(
            "task_invalid_transition",
            "dispatch deadline expiry requires the dispatched state",
            context={"state": task.state},
        )
    if task.execution_mode == "managed_execution":
        # The current lease/fencing token *is* the no-side-effect authority for
        # a managed submission: it proves this producer owned the accepted
        # submission and observed the window close without acceptance.
        _assert_managed_lease(
            session,
            task,
            actor=actor,
            worker_id=worker_id,
            fencing_token=fencing_token,
            now=timestamp,
        )
    elif no_side_effects_evidence is not True:
        raise TaskError(
            "task_reconcile_evidence_missing",
            "a dispatch deadline needs verified no-side-effect evidence",
            context={"outcome": "deadline_exceeded"},
        )
    refs = _validate_evidence_refs(evidence_refs)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        deadline_passed=True,
        no_side_effects=True,
        stop_confirmed=True,
        stop_evidence=True,
    )
    _preview_transition(
        task, event="dispatch.deadline_exceeded", target="timed_out", ctx=ctx,
        expected_revision=expected_revision,
    )
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "timed_out",
        "stop_confirmed": True,
        "stop_evidence_refs": list(refs),
        "no_side_effects": True,
        "side_effects_reconciled": True,
        "no_side_effect_evidence": True,
    }
    session.flush()
    _invalidate_grant(session, task, actor, reason_code="task_terminal", now=timestamp)
    _perform_transition(
        session,
        task,
        actor,
        event="dispatch.deadline_exceeded",
        target="timed_out",
        ctx=replace(ctx, state_revision=task.state_revision),
        expected_revision=expected_revision,
        reason_code="dispatch_deadline_exceeded",
        extra={"evidence_refs": list(refs)},
        now=timestamp,
    )
    _close_attempt(
        _current_attempt(session, task),
        state="timed_out",
        now=timestamp,
        stop_confirmed=True,
        evidence_refs=refs,
    )
    session.flush()
    return task


def evidence_unavailable(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    evidence_refs: Sequence[str] = (),
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """T46: the evidence source is unavailable while verifying -> unknown."""
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session, actor, task, operation="evidence_unavailable"
    )
    if task.state != "verifying":
        raise TaskError(
            "task_invalid_transition",
            "evidence unavailability requires the verifying state",
            context={"state": task.state},
        )
    refs = tuple(evidence_refs)
    if refs:
        verification.validate_result_refs(None, refs, require_result=False)
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        evidence_unavailable=True,
    )
    # Validate before mutating: a rejected T46 must leave no partial evidence
    # fact behind (a caller that catches and commits would otherwise keep it).
    _preview_transition(
        task, event="verification.evidence_unavailable", target="unknown",
        ctx=ctx, expected_revision=expected_revision,
    )
    previous_result = dict(task.result or {})
    try:
        task.result = {
            **dict(task.result or {}),
            "evidence_unavailable": True,
            "evidence_refs": list(refs),
        }
        _invalidate_grant(
            session, task, actor, reason_code="execution_evidence_lost", now=timestamp
        )
        _perform_transition(
            session,
            task,
            actor,
            event="verification.evidence_unavailable",
            target="unknown",
            ctx=ctx,
            expected_revision=expected_revision,
            reason_code="evidence_missing",
            extra={"evidence_refs": list(refs)} if refs else None,
            now=timestamp,
        )
    except TaskError:
        task.result = previous_result
        raise
    return task


def revoke_approval(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    reason_code: str,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Revoke a recorded approval and re-close the gated task.

    From ``awaiting_approval`` this is T20 (denied); from ``queued`` it is T25
    (authority withdrawn before dispatch).  An approval that already authorised
    execution cannot be silently revoked: the caller must stop/reconcile first.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state not in {"awaiting_approval", "queued"}:
        raise TaskError(
            "task_invalid_transition",
            "approval revocation requires awaiting_approval or queued",
            context={"state": task.state},
        )
    approval = dict(task.approval_ref or {})
    if not approval:
        raise TaskError(
            "approval_missing",
            "the task has no recorded approval",
            context={"task_id": task.task_id},
        )
    approval.update(
        {
            "decision": "revoked",
            "revoked_at": _rfc3339(timestamp),
            "revoked_by_principal_id": actor.principal_id,
            "revocation_reason": reason_code,
        }
    )
    task.approval_ref = approval
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "stop_confirmed": True,
        "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
        "no_side_effects": True,
        "side_effects_reconciled": True,
    }
    session.flush()
    ctx = _base_context(session, task, actor, now=timestamp)
    if task.state == "awaiting_approval":
        ctx = replace(ctx, approval_invalid=True)
        event = "approval.rejected"
    else:
        ctx = replace(ctx, decision_invalidated=True)
        event = "governance.denied"
    _invalidate_grant(
        session, task, actor, reason_code="task_terminal", now=timestamp
    )
    _perform_transition(
        session,
        task,
        actor,
        event=event,
        target="denied",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        now=timestamp,
    )
    return task


def escalate_owner_account(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    status: str,
    reason_code: str = "accountable_owner_inactive",
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Record owner escalation and hand an active task to a human (T26).

    The owner snapshot is written in the same UPDATE as the ``needs_human``
    transition, so the active-state owner constraint is never violated.
    """
    timestamp = now or _utcnow()
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if is_terminal(task.state) or task.state not in _ESCALATABLE_STATES:
        raise TaskError(
            "task_invalid_transition",
            f"owner escalation is not a defined edge from {task.state!r}",
            context={"state": task.state},
        )
    if status not in {"active", "disabled", "unbound", "unknown"}:
        # ``_owner_status`` reports a missing employee as ``unresolved``; the
        # persisted vocabulary is the DB-checked ``unknown``.
        status = "unknown"
    previous = task.state
    # The active-state owner constraint is satisfied only when the snapshot
    # write and the ``needs_human`` transition share the same UPDATE, so the
    # edge is proven first and nothing is written on a rejection.
    with session.no_autoflush:
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            escalation_justified=True,
            owner_active=False,
            owner_escalation_present=True,
        )
    _preview_transition(
        task, event="human.escalation_required", target="needs_human", ctx=ctx,
        expected_revision=expected_revision,
    )
    if task.state in {"queued", "dispatched", "running"}:
        _invalidate_grant(
            session, task, actor, reason_code=reason_code, now=timestamp
        )
    task.owner_account_status = status
    task.owner_escalation = _owner_escalation_document(
        task, status=status, now=timestamp, reason_code=reason_code
    )
    _perform_transition(
        session,
        task,
        actor,
        event="human.escalation_required",
        target="needs_human",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason_code,
        now=timestamp,
    )
    task.needs_human_origin = previous
    session.flush()
    return task


def resolve_owner_escalation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    owner: GovernancePrincipal,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Assign a new active owner and resume a pre-execution owner escalation.

    An owner-disabled escalation otherwise has no exit: ``needs_human`` has no
    generic "assign owner" edge, and T61 needs ``owner_active`` to pass.  This
    service path validates the new owner, re-evaluates a fresh decision/grant
    and requeues through T61 -- the same guards as a human redispatch.  It is
    restricted to tasks that never opened an attempt; a task with an opened
    attempt must be stopped/reconciled first.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task)
    if task.state != "needs_human":
        raise TaskError(
            "task_invalid_transition",
            "owner escalation can only be resolved in needs_human",
            context={"state": task.state},
        )
    if task.owner_escalation is None:
        raise TaskError(
            "accountable_owner_missing",
            "the task has no owner escalation to resolve",
            context={"task_id": task.task_id},
        )
    _require_actor(owner)
    if owner.principal_type != "person":
        raise OwnerError(
            "accountable_owner_unresolved",
            "the accountable owner must be a person",
            context={"principal_type": owner.principal_type},
        )
    owner_status = _owner_status(session, owner)
    if owner_status != "active":
        raise TaskError(
            "task_owner_inactive",
            "the new accountable owner is not active",
            context={"owner": owner.principal_id, "owner_account_status": owner_status},
        )
    if task.attempt != 0 or _has_open_attempt(session, task):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "stop and reconcile the attempt before resolving the escalation",
            context={"attempt": task.attempt},
        )
    base = _base_context(session, task, actor, now=timestamp)
    capability = (task.requested_capabilities or [None])[0]
    try:
        decision, grant, rule, clamp = _fresh_retry_decision(
            session, task, actor=actor, now=timestamp, capability=capability
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"retry authorisation refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    # F1: a T61 requeue must be dispatchable; answer the escalation by hand
    # (still needs_human) rather than queueing a task the worker can never run.
    exhausted = _requeue_would_exceed_runtime(
        session,
        task,
        max_runtime_seconds=clamp.max_runtime_seconds,
        now=timestamp,
    )
    if exhausted is not None:
        _revoke_unbound_grant(
            session, grant, reason_code="task_terminal", now=timestamp
        )
        raise TaskError(
            "budget_exceeded",
            "the task runtime budget is exhausted; the escalation cannot requeue",
            context={
                "task_max_runtime_seconds": clamp.max_runtime_seconds,
                "elapsed_seconds": exhausted,
            },
        )
    ctx = replace(
        base,
        owner_resolved=True,
        owner_active=True,
        owner_escalation_present=False,
        no_side_effects=True,
        active_attempt_unreconciled=False,
        fresh_decision_and_grant=True,
        old_grant_invalidated=True,
        decision_purpose="retry",
        decision_revision=int(decision.decision_revision or 2),
        grant_id=grant.grant_id,
        grant_status="active",
        grant_task_matches=True,
        grant_revision_matches=True,
        grant_decision_matches=True,
        grant_attempt_matches=True,
        grant_unexpired=True,
        grant_scope_ok=True,
        retry_budget_remaining=task.retry_budget_remaining,
        gates_satisfied=(
            _live_confirmation_ref(session, task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_confirmation"))
        )
        and (
            _live_approval_ref(task, now=timestamp) is not None
            or not bool((rule.constraints if rule else {}).get("required_approval"))
        ),
    )
    try:
        _preview_transition(
            task, event="human.redispatch", target="queued", ctx=ctx,
            expected_revision=expected_revision,
        )
    except TaskError:
        _revoke_unbound_grant(
            session, grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise
    previous_owner = (
        task.owner_principal_id,
        task.owner_employee_id,
        task.owner_account_status,
        dict(task.owner_escalation) if task.owner_escalation else None,
    )
    previous_authority = (
        task.decision_id,
        task.decision_revision,
        task.decision_type,
        task.decision_purpose,
        task.policy_set_id,
        task.policy_version,
        task.policy_content_hash,
        task.grant_id,
        task.grant_status,
        task.max_calls,
        task.max_runtime_seconds,
        task.max_cost_units,
        dict(task.result or {}),
    )
    task.owner_principal_id = owner.principal_id
    task.owner_employee_id = owner.employee_id
    task.owner_account_status = owner_status
    task.owner_escalation = None
    _apply_budget_clamp(task, clamp)
    task.decision_id = decision.decision_id
    task.decision_revision = decision.decision_revision
    task.decision_type = decision.decision_type
    task.decision_purpose = "retry"
    if rule is not None:
        task.policy_set_id = rule.policy_set_id
        task.policy_version = rule.policy_version
        task.policy_content_hash = rule.policy_content_hash
    task.grant_id = grant.grant_id
    task.grant_status = grant.status
    task.result = {**dict(task.result or {}), "outcome": "none"}
    try:
        _perform_transition(
            session, task, actor, event="human.redispatch", target="queued",
            ctx=ctx, expected_revision=expected_revision, now=timestamp,
        )
    except TaskError:
        # Restore before revoking: ``revoke_grant`` flushes, and a
        # ``needs_human`` row bound to the new active grant is an orphan.
        (
            task.owner_principal_id,
            task.owner_employee_id,
            task.owner_account_status,
            task.owner_escalation,
        ) = previous_owner
        (
            task.decision_id,
            task.decision_revision,
            task.decision_type,
            task.decision_purpose,
            task.policy_set_id,
            task.policy_version,
            task.policy_content_hash,
            task.grant_id,
            task.grant_status,
            task.max_calls,
            task.max_runtime_seconds,
            task.max_cost_units,
            previous_result,
        ) = previous_authority
        task.result = previous_result
        session.flush()
        _revoke_unbound_grant(
            session, grant,
            reason_code="task_terminal",
            now=timestamp,
        )
        raise
    session.flush()
    return task


# ---------------------------------------------------------------------------
# Confirmations
# ---------------------------------------------------------------------------


def create_confirmation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    payload: Mapping[str, Any] | None = None,
    purpose: str = "high_impact_action",
    ttl_seconds: int = CONFIRMATION_TTL_SECONDS,
    channel_binding: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> TaskConfirmation:
    """Create a pending confirmation for the task's current payload."""
    timestamp = now or _utcnow()
    _require_actor(actor)
    if ttl_seconds < 1 or ttl_seconds > CONFIRMATION_MAX_TTL_SECONDS:
        raise TaskError(
            "required_input_missing",
            "ttl_seconds is outside the allowed confirmation TTL",
            context={"field": "ttl_seconds", "max": CONFIRMATION_MAX_TTL_SECONDS},
        )
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="create_confirmation",
            reason="company_scope_missing",
            message="isolated task cannot receive a confirmation",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="create_confirmation",
            reason="company_scope_mismatch",
            message="actor belongs to another company",
        )
    # Only the parties who own the request may mint a confirmation; an
    # executor/assignee must not be able to generate the consent it needs.
    _require_confirmation_issuer(actor, task)
    if is_terminal(task.state):
        _reject_terminal(
            session, task, actor,
            event="governance.confirmation_required",
            target="awaiting_confirmation",
            message="a terminal task cannot request a confirmation",
        )
    if (task.sla or {}).get("confirmation_channel") == "web":
        # A task whose confirmation is bound to the trusted web page must never
        # be minted an unbound (or non-web) confirmation: channel binding is
        # enforced here, at the minting primitive, for every caller.  The
        # requester's single verified nextcloud binding is authoritative: an
        # explicitly passed binding must be identical to the derived one, so a
        # caller can neither forge another identity nor weaken the binding.
        derived = web_channel_binding_for_task(session, task)
        if derived is None:
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "a web-channel task requires a web-bound confirmation",
                context={"task_id": task.task_id},
            )
        if channel_binding is not None and dict(channel_binding) != derived:
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "an explicit web binding must match the task's derived binding",
                context={"task_id": task.task_id},
            )
        channel_binding = derived
    value = dict(payload) if payload is not None else dict(task.payload or {})
    row = TaskConfirmation(
        confirmation_id=_new_id("conf_"),
        task_id=task.task_id,
        payload_hash=payload_hash(value),
        purpose=purpose,
        status="pending",
        issued_at=timestamp,
        expires_at=timestamp + timedelta(seconds=max(1, ttl_seconds)),
        single_use=True,
        channel_binding=dict(channel_binding) if channel_binding is not None else None,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.confirmation.created",
        task=task,
        details={
            "confirmation_id": row.confirmation_id,
            "payload_hash": row.payload_hash,
            "purpose": row.purpose,
        },
    )
    return row


def _confirmation_for_task(
    session: Session, task: Task, confirmation_id: str
) -> TaskConfirmation:
    row = session.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.confirmation_id == confirmation_id,
            TaskConfirmation.task_id == task.task_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise ConfirmationError(
            "task_confirmation_not_found",
            "the confirmation does not belong to this task",
            context={"confirmation_id": confirmation_id},
        )
    return row


def _confirmer_authorized(actor: GovernancePrincipal, task: Task) -> bool:
    if (
        actor.company_id is None
        or task.company_id is None
        or actor.company_id != task.company_id
    ):
        return False
    return actor.principal_id in {
        task.requester_principal_id,
        task.owner_principal_id,
    }


def _require_confirmation_issuer(
    actor: GovernancePrincipal, task: Task
) -> None:
    """Requester, accountable owner or an identity manager may mint a gate."""
    _require_actor(actor)
    if _is_privileged(actor, task):
        return
    if _confirmer_authorized(actor, task):
        return
    raise TaskError(
        "task_unauthorized_actor",
        "only the requester, accountable owner or an identity manager may "
        "create a confirmation",
        context={"actor": actor.principal_id},
    )


def satisfy_confirmation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    confirmation_id: str,
    payload: Mapping[str, Any] | None = None,
    channel: str | None = None,
    now: datetime | None = None,
) -> TaskConfirmation:
    """Record the affected user's confirmation for exactly this payload."""
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None or actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="satisfy_confirmation",
            reason="company_scope_missing" if task.company_id is None else "company_scope_mismatch",
            message="confirmation actor must belong to the task company",
        )
    row = _confirmation_for_task(session, task, confirmation_id)
    if not _confirmer_authorized(actor, task):
        raise ConfirmationError(
            "task_confirmation_actor_invalid",
            "the confirmation must come from the requester or accountable owner",
            context={"actor": actor.principal_id},
        )
    if row.status == "consumed":
        raise ConfirmationError(
            "replay_detected",
            "a consumed confirmation cannot be satisfied again",
            context={"confirmation_id": confirmation_id},
        )
    if row.status == "satisfied":
        if row.confirmed_by_principal_id == actor.principal_id:
            return row
        raise ConfirmationError(
            "replay_detected",
            "the confirmation was already satisfied by another principal",
            context={"confirmation_id": confirmation_id},
        )
    if row.status in {"expired", "rejected"}:
        raise ConfirmationError(
            "task_confirmation_expired"
            if row.status == "expired"
            else "confirmation_missing",
            f"the confirmation is {row.status}",
            context={"confirmation_id": confirmation_id, "status": row.status},
        )
    if _to_utc(row.expires_at) <= timestamp:  # type: ignore[operator]
        row.status = "expired"
        session.flush()
        raise ConfirmationError(
            "task_confirmation_expired",
            "the confirmation TTL has elapsed",
            context={"confirmation_id": confirmation_id},
        )
    supplied_hash = payload_hash(dict(payload)) if payload is not None else task.payload_hash
    if supplied_hash != row.payload_hash or task.payload_hash != row.payload_hash:
        raise ConfirmationError(
            "payload_hash_mismatch",
            "the payload changed after the confirmation was issued",
            context={
                "confirmation_id": confirmation_id,
                "confirmation_payload_hash": row.payload_hash,
                "current_payload_hash": task.payload_hash,
            },
        )
    if row.channel_binding is not None:
        # Omitting the channel must not bypass a bound confirmation.
        if channel is None or row.channel_binding.get("channel") != channel:
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "the confirmation is bound to a different channel",
                context={"confirmation_id": confirmation_id},
            )
    row.status = "satisfied"
    row.confirmed_by_principal_id = actor.principal_id
    row.satisfied_at = timestamp
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.confirmation.satisfied",
        task=task,
        details={"confirmation_id": row.confirmation_id},
    )
    return row


def confirm_task(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    confirmation_id: str,
    payload: Mapping[str, Any] | None = None,
    channel: str | None = None,
    expected_revision: int | None = None,
    expected_payload_hash: str | None = None,
    now: datetime | None = None,
) -> Task:
    """Satisfy a confirmation and re-evaluate the task (T15).

    The confirmation is bound to the JCS hash of the exact payload; a changed
    payload, an elapsed TTL or a replayed confirmation is rejected and the task
    is denied (``confirmation.rejected``, T16) rather than silently queued.
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None or actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="confirm_task",
            reason="company_scope_missing" if task.company_id is None else "company_scope_mismatch",
            message="confirmation actor must belong to the task company",
        )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id,
            expected=expected_revision,
            actual=task.state_revision,
        )
    if expected_payload_hash is not None:
        actual_hash = task.payload_hash or ""
        if not actual_hash or not hmac.compare_digest(
            expected_payload_hash.encode("utf-8"),
            actual_hash.encode("utf-8"),
        ):
            raise ConfirmationError(
                "payload_hash_mismatch",
                "the submitted payload hash does not match the current task payload",
                context={"task_id": task.task_id},
            )
    if task.state != "awaiting_confirmation":
        if task.state in {"evaluated", "queued", "awaiting_approval"} and task.confirmation_ref:
            return task
        raise TaskError(
            "task_invalid_transition",
            "confirmation is not expected in this state",
            context={"state": task.state},
        )
    contract = resolve_task_contract(session, task)
    row = _confirmation_for_task(session, task, confirmation_id)
    try:
        row = satisfy_confirmation(
            session,
            task_id=task_id,
            actor=actor,
            confirmation_id=confirmation_id,
            payload=payload,
            channel=channel,
            now=timestamp,
        )
    except ConfirmationError as exc:
        if exc.reason_code in {
            "payload_hash_mismatch",
            "task_confirmation_expired",
            "replay_detected",
        }:
            task.confirmation_ref = _confirmation_document(row)
            ctx = replace(
                _base_context(session, task, actor, now=timestamp),
                confirmation_invalid=True,
            )
            _perform_transition(
                session, task, actor, event="confirmation.rejected",
                target="denied", ctx=ctx,
                expected_revision=expected_revision,
                reason_code=exc.reason_code, now=timestamp,
            )
            task.stop_confirmed = True
            task.result = {
                **dict(task.result or {}),
                "outcome": "none",
                "stop_confirmed": True,
                "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
            }
            session.flush()
        raise

    task.confirmation_ref = _confirmation_document(row)
    session.flush()
    record = _decision_record(session, task)
    if record is None:
        raise TaskError(
            "required_input_missing",
            "an evaluated decision is required before confirmation",
            context={"field": "decision_id"},
        )
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    decision = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=(task.requested_capabilities or [""])[0],
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=task.confirmation_ref,
            approval_ref=_approval_document(task),
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
        ),
        now=timestamp,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    _apply_decision(
        session,
        task,
        actor,
        decision,
        from_state="awaiting_confirmation",
        now=timestamp,
        runtime_capabilities_verified=bool(
            (task.result or {}).get("runtime_capabilities_verified", False)
        ),
    )
    return task


def consume_confirmation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    confirmation_id: str,
    call_id: str,
    payload_hash_value: str | None = None,
    channel: str | None = None,
    allow_managed_service: bool = False,
    now: datetime | None = None,
) -> TaskConfirmation:
    """Consume a satisfied confirmation exactly once (atomic, replay-proof)."""
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    # Consumption is an execution-boundary action: the bound executor (or
    # another participant/service) may consume, but an outsider may not burn
    # someone else's single-use consent.
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=allow_managed_service,
        operation="consume_confirmation",
    )
    row = _confirmation_for_task(session, task, confirmation_id)
    if row.status == "consumed":
        raise ConfirmationError(
            "replay_detected",
            "this confirmation has already been consumed",
            context={
                "confirmation_id": confirmation_id,
                "consumed_by_call_id": row.consumed_by_call_id,
            },
        )
    if row.status != "satisfied":
        raise ConfirmationError(
            "confirmation_missing" if row.status != "expired" else "task_confirmation_expired",
            f"the confirmation is {row.status}, not satisfied",
            context={"confirmation_id": confirmation_id, "status": row.status},
        )
    if _to_utc(row.expires_at) <= timestamp:  # type: ignore[operator]
        row.status = "expired"
        session.flush()
        raise ConfirmationError(
            "task_confirmation_expired",
            "the confirmation TTL has elapsed",
            context={"confirmation_id": confirmation_id},
        )
    expected_hash = payload_hash_value or task.payload_hash
    if expected_hash != row.payload_hash or task.payload_hash != row.payload_hash:
        raise ConfirmationError(
            "payload_hash_mismatch",
            "the call payload is not the confirmed payload",
            context={"confirmation_id": confirmation_id},
        )
    if row.channel_binding is not None:
        # Omitting the channel must not bypass a bound confirmation.
        if channel is None or row.channel_binding.get("channel") != channel:
            raise ConfirmationError(
                "task_confirmation_channel_mismatch",
                "the confirmation is bound to a different channel",
                context={"confirmation_id": confirmation_id},
            )
    row.status = "consumed"
    row.consumed_at = timestamp
    row.consumed_by_call_id = call_id
    session.flush()
    if task.confirmation_ref and (
        task.confirmation_ref.get("confirmation_id") == confirmation_id
    ):
        task.confirmation_ref = _confirmation_document(row)
        session.flush()
    _audit(
        session,
        actor=actor,
        action="task.confirmation.consumed",
        task=task,
        details={"confirmation_id": confirmation_id, "call_id": call_id},
    )
    return row


# ---------------------------------------------------------------------------
# Approvals (existing workflow instance)
# ---------------------------------------------------------------------------


def record_approval(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    decision: str,
    reason: str | None = None,
    ttl_seconds: int = APPROVAL_TTL_SECONDS,
    expected_revision: int | None = None,
    expected_payload_hash: str | None = None,
    now: datetime | None = None,
) -> Task:
    """Record an independent approval through the existing workflow service.

    Self-approval (requester/owner/executor) is refused by comparing the actual
    principal, as is an approver that differs from the configured approver
    (S-14).  Approval re-evaluates the PDP before any queueing.
    """
    timestamp = now or _utcnow()
    _require_human(actor)
    task = _load_task(session, task_id, for_update=True)
    if task.company_id is None or actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="record_approval",
            reason="company_scope_missing" if task.company_id is None else "company_scope_mismatch",
            message="approver must belong to the task company",
        )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id,
            expected=expected_revision,
            actual=task.state_revision,
        )
    if expected_payload_hash is not None:
        actual_hash = task.payload_hash or ""
        if not actual_hash or not hmac.compare_digest(
            expected_payload_hash.encode("utf-8"),
            actual_hash.encode("utf-8"),
        ):
            raise ConfirmationError(
                "payload_hash_mismatch",
                "the submitted payload hash does not match the current task payload",
                context={"task_id": task.task_id},
            )
    if task.state != "awaiting_approval":
        if task.approval_ref and task.state in {"evaluated", "queued"}:
            expected_ref_decision = "approved" if decision == "approve" else "rejected"
            if task.approval_ref.get("decision") == expected_ref_decision:
                return task
        raise TaskError(
            "task_invalid_transition",
            "approval is not expected in this state",
            context={"state": task.state},
        )
    if decision not in {"approve", "reject"}:
        raise TaskError(
            "required_input_missing",
            "approval decision must be approve or reject",
            context={"field": "decision"},
        )
    if ttl_seconds < 1 or ttl_seconds > APPROVAL_MAX_TTL_SECONDS:
        raise TaskError(
            "required_input_missing",
            "ttl_seconds is outside the allowed approval TTL",
            context={"field": "ttl_seconds", "max": APPROVAL_MAX_TTL_SECONDS},
        )
    if task.workflow_instance_id is None:
        raise ConfirmationError(
            "task_approval_not_found",
            "the task has no workflow approval instance",
            context={"task_id": task.task_id},
        )
    if not _approver_is_independent(actor, task):
        raise OwnerError(
            "self_approval_forbidden",
            "requester/owner/executor cannot approve their own task",
            context={"actor": actor.principal_id},
        )
    if (
        task.approver_employee_id is not None
        and actor.employee_id != task.approver_employee_id
    ):
        raise OwnerError(
            "separation_of_duties_violation",
            "the actual approver does not match the configured approver",
            context={
                "configured_approver": task.approver_principal_id,
                "actual_approver": actor.principal_id,
            },
        )
    capability = (
        (task.requested_capabilities or [None])[0]
        if task.requested_capabilities
        else None
    )
    contract = resolve_task_contract(session, task)
    if not _approver_has_live_business_authority(
        session,
        actor,
        company_id=task.company_id,
        capability=capability,
    ):
        raise OwnerError(
            "task_approver_unresolved",
            "the approver no longer holds active business approval authority",
            context={
                "approver": actor.principal_id,
                "task_id": task.task_id,
                "field": "approver",
            },
        )
    instance = session.scalar(
        select(WorkflowInstance)
        .where(WorkflowInstance.id == task.workflow_instance_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if instance is None:
        raise ConfirmationError(
            "task_approval_not_found",
            "the workflow instance is missing",
            context={"instance_id": task.workflow_instance_id},
        )

    step = session.scalar(
        select(ApprovalStep)
        .where(
            ApprovalStep.instance_id == instance.id,
            ApprovalStep.status == "pending",
        )
        .order_by(ApprovalStep.step_no)
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if step is None:
        # Already decided: idempotent for the same outcome.
        if instance.status == "approved" and decision == "approve":
            return task
        if instance.status == "rejected" and decision == "reject":
            return task
        raise TaskError(
            "task_approval_not_found",
            "the approval was already decided differently",
            context={"instance_status": instance.status},
        )
    try:
        record_decision(
            session,
            instance_id=instance.id,
            decision=decision,
            actor_id=int(actor.employee_id or 0),
        )
    except StepAlreadyDecidedError:
        expected_inst_status = "approved" if decision == "approve" else "rejected"
        if instance.status == expected_inst_status:
            return task
        raise TaskError(
            "task_approval_not_found",
            "the approval was already decided differently",
            context={"instance_status": instance.status},
        ) from None

    if decision == "reject":
        task.approval_ref = {
            "approval_id": _new_id("appr_"),
            "approver_principal_id": actor.principal_id,
            "payload_hash": task.payload_hash,
            "canonicalization": "rfc8785_jcs",
            "decision": "rejected",
            "decided_at": _rfc3339(timestamp),
            "expires_at": _rfc3339(timestamp + timedelta(seconds=max(1, ttl_seconds))),
            "separation_check": "passed",
        }
        session.flush()
        ctx = replace(
            _base_context(session, task, actor, now=timestamp),
            approval_invalid=True,
        )
        _perform_transition(
            session, task, actor, event="approval.rejected", target="denied",
            ctx=ctx, expected_revision=expected_revision,
            reason_code=reason or "approval_missing", now=timestamp,
        )
        task.stop_confirmed = True
        task.result = {
            **dict(task.result or {}),
            "outcome": "none",
            "stop_confirmed": True,
            "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
        }
        session.flush()
        return task

    task.approval_ref = {
        "approval_id": _new_id("appr_"),
        "approver_principal_id": actor.principal_id,
        "payload_hash": task.payload_hash,
        "canonicalization": "rfc8785_jcs",
        "decision": "approved",
        "decided_at": _rfc3339(timestamp),
        "expires_at": _rfc3339(timestamp + timedelta(seconds=max(1, ttl_seconds))),
        "separation_check": "passed",
    }
    session.flush()
    record = _decision_record(session, task)
    if record is None:
        raise TaskError(
            "required_input_missing",
            "an evaluated decision is required before approval",
            context={"field": "decision_id"},
        )
    executor = resolve_principal(
        session,
        task.executor_principal_id or "",
        principal_type=task.executor_principal_type,
    )
    fresh = evaluate(
        session,
        EvaluationRequest(
            principal=executor,
            capability=(task.requested_capabilities or [""])[0],
            task_id=task.task_id,
            task_revision=task.state_revision + 1,
            task_idempotency_key=task.idempotency_key,
            resource_scope=task.resource_scope,
            priority=task.priority,
            execution_mode=task.execution_mode,
            risk=contract.risk,
            tool_contract_id=contract.tool_contract_id,
            tool_contract_version=contract.tool_contract_version,
            tool_contract_hash=contract.tool_contract_hash,
            confirmation_ref=(
                task.confirmation_ref if task.confirmation_ref else None
            ),
            approval_ref=task.approval_ref,
            payload_hash=task.payload_hash,
            policy_set_id=task.policy_set_id or DEFAULT_POLICY_SET_ID,
            policy_version=task.policy_version,
            correlation_id=task.correlation_id,
        ),
        now=timestamp,
        evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
    )
    _apply_decision(
        session,
        task,
        actor,
        fresh,
        from_state="awaiting_approval",
        now=timestamp,
        runtime_capabilities_verified=bool(
            (task.result or {}).get("runtime_capabilities_verified", False)
        ),
    )
    return task


# ---------------------------------------------------------------------------
# Execution recheck (governance PEP + confirmation consumption)
# ---------------------------------------------------------------------------


class TaskEvidenceVerifier:
    """Trusted gate verifier backed by task confirmations/approvals.

    Injected into the governance PEP so a gate is satisfied only by re-reading
    the task-owned evidence, never by a caller-asserted reference.  The verifier
    is bound to one task: a confirmation from another task can never satisfy
    this task, and the confirmer must be an authorised confirmer (requester or
    accountable owner) -- not necessarily the executing principal (C1).
    """

    def __init__(self, session: Session, *, task_id: str | None = None) -> None:
        self.session = session
        self.task_id = task_id

    def _task(self, task_id: str | None) -> Task | None:
        if task_id is None:
            return None
        return self.session.scalar(select(Task).where(Task.task_id == task_id))

    def verify_confirmation(
        self,
        ref: Mapping[str, Any],
        *,
        principal_id: str,
        payload_hash: str | None,
        now: datetime,
    ) -> bool:
        row = _confirmation_row(self.session, ref.get("confirmation_id"))
        if row is None:
            return False
        if self.task_id is None or row.task_id != self.task_id:
            return False
        task = self._task(self.task_id)
        if task is None or task.task_id != row.task_id:
            return False
        confirmer = row.confirmed_by_principal_id
        if confirmer not in {
            task.requester_principal_id,
            task.owner_principal_id,
        }:
            return False
        return (
            row.status == "satisfied"
            and row.consumed_at is None
            and row.consumed_by_call_id is None
            and _to_utc(row.expires_at) > now  # type: ignore[operator]
            and row.payload_hash == ref.get("payload_hash")
            and row.payload_hash == payload_hash
            and row.issued_at is not None
            and row.satisfied_at is not None
            and (_to_utc(row.satisfied_at) or now) <= now  # type: ignore[operator]
        )

    def verify_approval(
        self,
        ref: Mapping[str, Any],
        *,
        requester_principal_id: str,
        owner_principal_ids: frozenset[str],
        payload_hash: str | None,
        now: datetime,
    ) -> str | None:
        approval_id = ref.get("approval_id")
        if not isinstance(approval_id, str):
            return None
        task = self.session.scalar(
            select(Task)
            .where(Task.approval_ref["approval_id"].astext == approval_id)
            .limit(1)
        )
        if task is None or task.approval_ref is None:
            return None
        if self.task_id is not None and task.task_id != self.task_id:
            return None
        stored = task.approval_ref
        if stored.get("decision") != "approved":
            return None
        if stored.get("separation_check") != "passed":
            return None
        if stored.get("revoked_at"):
            return None
        if stored.get("payload_hash") != payload_hash:
            return None
        expires = datetime.fromisoformat(
            str(stored.get("expires_at", "")).replace("Z", "+00:00")
        )
        if _to_utc(expires) <= now:  # type: ignore[operator]
            return None
        approver = str(stored.get("approver_principal_id"))
        if approver == requester_principal_id:
            return None
        if approver in owner_principal_ids:
            return None
        if approver == task.executor_principal_id:
            return None
        return approver


def recheck_execution(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    capability: str,
    call_id: str,
    payload_hash_value: str | None = None,
    resource_scope: Mapping[str, Any] | None = None,
    tool_contract_version: str | None = None,
    tool_contract_id: str | None = None,
    tool_contract_hash: str | None = None,
    channel: str | None = None,
    confirmation_id: str | None = None,
    worker_id: str | None = None,
    fencing_token: int | None = None,
    now: datetime | None = None,
) -> EnforcementResult:
    """Re-check the live task, grant, RBAC and gates immediately before a call.

    Terminal and ``unknown`` tasks refuse any active grant (S-09/F34).  A bound
    confirmation is consumed at most once, in the same transaction as the
    successful enforcement.
    """
    _require_actor(actor)
    task = load_task_with_locked_auth_source(
        session, task_id=task_id, now=now
    )
    timestamp = now or _utcnow()
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="recheck_execution",
    )
    if task.state in TASK_TERMINAL_STATES or task.state == "unknown":
        raise TaskError(
            "grant_revoked",
            "a terminal/unknown task cannot execute",
            context={"state": task.state},
        )
    if task.state not in {"dispatched", "running"}:
        # A ``queued`` task has no accepted submission yet: letting the PEP
        # consume a single-use grant (or a bound confirmation) here would strand
        # the task, because T23 then refuses ``grant_consumed`` forever.  The
        # caller must dispatch first (``start_attempt``).
        raise TaskError(
            "task_invalid_transition",
            "controlled calls require a dispatched or running task",
            context={
                "state": task.state,
                "required_state": ["dispatched", "running"],
            },
        )
    if not task.grant_id:
        raise TaskError(
            "grant_missing",
            "the task has no execution grant",
            context={"task_id": task.task_id},
        )
    grant = _grant_record(session, task)
    if grant is None:
        raise TaskError(
            "grant_missing",
            "the bound grant no longer exists",
            context={"grant_id": task.grant_id},
        )
    if grant.status == "revoked":
        raise TaskError("grant_revoked", context={"grant_id": grant.grant_id})
    if grant.status == "expired":
        raise TaskError("grant_expired", context={"grant_id": grant.grant_id})
    if grant.status == "consumed" and not (
        task.state in {"running", "verifying"} and task.attempt >= 1
    ):
        raise TaskError("grant_consumed", context={"grant_id": grant.grant_id})
    _assert_task_budget(session, task, grant, now=timestamp)
    # Managed Execution is inside the runtime adapter: a stale worker must not
    # reach the PEP/tool call at all.  Advisory/Governed remain client-driven.
    _assert_managed_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=timestamp,
    )

    try:
        assert_no_managed_downgrade_for_decision(
            decision_type=task.decision_type,
            decision_execution_mode=grant.execution_mode,
            requested_execution_mode=task.execution_mode,
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"managed execution downgrade refused: {exc.reason_code}",
            context=exc.context,
        ) from exc
    if (
        task.execution_mode == MANAGED_EXECUTION_MODE
        and not bool((task.result or {}).get("runtime_capabilities_verified", False))
    ):
        raise TaskError(
            "runtime_capability_unverified",
            "managed execution capabilities are not verified",
            context={
                "reason": "managed_execution_frozen_no_equivalent_boundary",
                "task_id": task.task_id,
            },
        )
    contract = resolve_task_contract(session, task, capability=capability)
    resolved_contract_version = (
        contract.tool_contract_version
        if tool_contract_version is None
        else tool_contract_version
    )
    if resolved_contract_version != contract.tool_contract_version:
        raise TaskError(
            "tool_contract_mismatch",
            "the requested tool contract version differs from the catalog contract",
            context={"field": "tool_contract_version"},
        )
    if tool_contract_id is not None and tool_contract_id != contract.tool_contract_id:
        raise TaskError(
            "tool_contract_mismatch",
            "the requested tool contract id differs from the catalog contract",
            context={"field": "tool_contract_id"},
        )
    if tool_contract_hash is not None and not tool_contract_hash_matches(
        tool_contract_hash, contract.tool_contract_hash
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "the requested tool contract hash differs from the catalog contract",
            context={"field": "tool_contract_hash"},
        )
    effective_contract_id = tool_contract_id or contract.tool_contract_id
    effective_contract_hash = tool_contract_hash or contract.tool_contract_hash
    bound_confirmation = confirmation_id or (
        (task.confirmation_ref or {}).get("confirmation_id")
    )
    try:
        result = enforce_tool_call(
            session,
            grant_id=grant.grant_id,
            principal=actor,
            task_id=task.task_id,
            task_revision=int(grant.task_revision),
            task_idempotency_key=task.idempotency_key,
            capability=capability,
            call_id=call_id,
            resource_scope=resource_scope or task.resource_scope,
            payload_hash=payload_hash_value or task.payload_hash,
            tool_contract_version=resolved_contract_version,
            tool_contract_id=effective_contract_id,
            tool_contract_hash=effective_contract_hash,
            execution_mode=task.execution_mode,
            evidence_verifier=TaskEvidenceVerifier(session, task_id=task.task_id),
            now=timestamp,
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code, f"execution recheck denied: {exc.reason_code}",
            context=exc.context,
        ) from exc

    if bound_confirmation:
        consume_confirmation(
            session,
            task_id=task.task_id,
            actor=actor,
            confirmation_id=bound_confirmation,
            call_id=call_id,
            payload_hash_value=payload_hash_value or task.payload_hash,
            channel=channel,
            allow_managed_service=True,
            now=timestamp,
        )
    return result
