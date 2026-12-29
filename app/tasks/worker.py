"""Worker-side lease claiming, fencing and crash recovery.

The worker never writes a state directly.  It claims a lease with
``FOR UPDATE SKIP LOCKED``, and every execution transition is a service call
that re-checks the *current* fencing token.  Two workers therefore cannot write
the same attempt: the loser sees ``task_fencing_token_stale``.

Lease expiry is fail-closed.  A queued task simply becomes claimable again; a
dispatched/running task is only rolled back (T33) when the execution boundary
explicitly proves it never accepted the submission and produced no side effect.
Without that proof the task enters ``unknown`` (grant revoked) and is handed to
reconciliation -- it is never blindly replayed.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from sqlalchemy import DateTime, and_, case, cast, exists, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.audit.service import record_event
from app.db.models.organization import Employee
from app.governance.models import GovernancePolicyVersion
from app.governance.pdp import _parse_rfc3339
from app.governance.policies import DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    is_system_recovery_principal,
    system_recovery_principal,
    verified_service_identity,
)
from app.tasks import priority as scheduling
from app.tasks import service
from app.tasks.errors import TaskError, TaskNotFound, TaskStateConflict
from app.tasks.models import (
    TASK_TERMINAL_STATES,
    Task,
    TaskAttempt,
    TaskConfirmation,
    TaskDependency,
    TaskLease,
)
from app.tasks.service import DEFAULT_LEASE_SECONDS
from app.workflow.service import enqueue_event

__all__ = [
    "LeaseClaim",
    "LeaseRecovery",
    "RecoveryChecker",
    "SlaEscalation",
    "claim_specific_task",
    "claim_task",
    "escalate_overdue_tasks",
    "release_lease",
    "recover_expired_leases",
    "renew_lease",
    "retry_or_escalate",
]

#: How many queued rows one claim pass inspects before applying the bounded
#: fair/ageing order.  A larger window is required so an urgent arrival cannot
#: be hidden behind a burst of older low-priority rows.
CLAIM_SCAN_LIMIT = 500

#: Strict PostgreSQL-safe RFC 3339 / ISO-8601 regex that validates calendar
#: dates (including leap years) and PostgreSQL timezone displacement bounds
#: ([-15:59, +15:59]) before evaluating ``CAST(... AS TIMESTAMPTZ)`` inside a
#: short-circuiting ``CASE WHEN`` expression.
_PG_SAFE_TIMESTAMPTZ_REGEX = (
    r"^(?:"
    r"(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})"
    r"-(?:(?:01|03|05|07|08|10|12)-(?:0[1-9]|[12][0-9]|3[01])"
    r"|(?:04|06|09|11)-(?:0[1-9]|[12][0-9]|30)"
    r"|02-(?:0[1-9]|1[0-9]|2[0-8]))"
    r"|(?:[0-9]{2}(?:0[48]|[2468][048]|[13579][26])"
    r"|(?:0[48]|[2468][048]|[13579][26])00)-02-29)"
    r"[Tt ](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?"
    r"(?:[Zz]|[+-](?:0[0-9]|1[0-5]):[0-5][0-9])$"
)


@dataclass(frozen=True)
class SlaEscalation:
    """One deadline/escalation action taken by the SLA worker pass."""

    task_id: str
    action: str
    state: str
    reason_code: str = ""

BoundaryOutcome = Literal[
    "not_accepted", "running", "completed", "failed", "unknown"
]


class RecoveryChecker(Protocol):
    """Ask the execution boundary what happened to a lost submission."""

    def __call__(
        self, *, task: Task, attempt_number: int, idempotency_key: str | None
    ) -> tuple[BoundaryOutcome, bool]:
        """Return ``(outcome, stop_confirmed)``.

        ``not_accepted`` must only be returned together with a guarantee of no
        side effects; the worker treats any uncertainty as ``unknown``.
        """


@dataclass(frozen=True)
class LeaseClaim:
    task: Task
    lease: TaskLease


@dataclass(frozen=True)
class LeaseRecovery:
    task_id: str
    previous_lease_id: int
    action: str
    state: str
    detail: str = ""


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _schedulable(task: Task) -> scheduling.SchedulableTask:
    response_by = None
    raw_response = (task.sla or {}).get("response_by")
    if isinstance(raw_response, str):
        try:
            response_by = datetime.fromisoformat(
                raw_response.replace("Z", "+00:00")
            )
        except ValueError:
            response_by = None
    owner = task.owner_principal_id or task.assignee_principal_id
    return scheduling.SchedulableTask(
        task_id=task.task_id,
        priority=task.priority,
        created_at=_to_utc(task.created_at),
        due_at=_to_utc(task.due_at) if task.due_at is not None else None,
        owner_principal_id=owner,
        state=task.state,
        response_by=_to_utc(response_by) if response_by is not None else None,
    )


def _audit(
    session: Session,
    *,
    actor: GovernancePrincipal | None,
    action: str,
    task: Task,
    details: dict[str, Any],
) -> None:
    record_event(
        session,
        actor_id=audit_actor_id(actor) if actor is not None else None,
        action=action,
        resource_type="task",
        resource_id=task.task_id,
        details=details,
    )


def _owner_status(session: Session, task: Task) -> str:
    """Re-read the accountable owner's live account status (Important 5)."""
    if task.owner_employee_id is not None:
        employee = session.get(Employee, task.owner_employee_id)
        if employee is None:
            return "unresolved"
        return "active" if employee.status == "active" else "disabled"
    if task.owner_principal_id and str(task.owner_principal_id).startswith("role_"):
        # Role-owner resolution is an explicit Phase 0 deferral; treat it as
        # resolved for scheduling.
        return "active"
    return "unbound"


def claim_task(
    session: Session,
    *,
    worker_id: str,
    actor: GovernancePrincipal | None = None,
    execution_mode: str | None = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> LeaseClaim | None:
    """Claim the highest-priority admissible task, or return ``None``.

    Ordering uses the bounded ageing score plus :func:`fair_order`, so one
    owner or a burst of older rows cannot starve an urgent task.  Tasks with an
    unsatisfied ``blocks`` dependency are skipped.  Owner account status is
    re-read from the directory: a disabled/unbound owner is never claimed, it
    is escalated to ``needs_human`` with ``owner_escalation``.

    ``execution_mode`` narrows the candidate scan to one mode so a dispatcher
    only ever leases work it can execute.  ``None`` keeps the unfiltered scan
    used by the generic worker pool.
    """
    if not isinstance(worker_id, str) or not worker_id.strip():
        raise TaskError(
            "required_input_missing",
            "worker_id is required",
            context={"field": "worker_id"},
        )
    if actor is not None:
        if not actor.is_active:
            raise TaskError(
                "principal_disabled",
                "inactive actor cannot claim tasks",
                context={
                    "actor": actor.principal_id,
                    "account_status": actor.account_status,
                },
            )
        if actor.company_id is None:
            raise TaskError(
                "task_unauthorized_actor",
                "claiming actor has no verified company scope",
                context={"reason": "company_scope_missing", "actor": actor.principal_id},
            )
        if actor.principal_type in {"service", "runtime"}:
            if not is_system_recovery_principal(
                actor, company_id=actor.company_id
            ) and verified_service_identity(session, actor) is None:
                raise TaskError(
                    "task_unauthorized_actor",
                    "service/runtime claimer has no active company binding",
                    context={
                        "reason": "service_identity_unbound_or_revoked",
                        "actor": actor.principal_id,
                    },
                )
    candidate_query = select(Task).where(
        Task.state == "queued",
        Task.company_id.is_not(None),
        Task.dispatch_mode == "background",
    )
    if actor is not None:
        candidate_query = candidate_query.where(
            Task.company_id == actor.company_id
        )
    if execution_mode is not None:
        # The filter belongs in the locked scan, not after it: a different
        # mode's older rows must not consume the bounded window and hide a
        # claimable row of the requested mode.
        candidate_query = candidate_query.where(
            Task.execution_mode == execution_mode
        )
    # P1B-3 / ADR-013: exclude downgraded/inconsistent managed rows BEFORE LIMIT
    # (preserving NULL decision_type semantics) so they cannot starve valid tasks.
    candidate_query = candidate_query.where(
        or_(
            Task.decision_type.is_(None),
            Task.decision_type != "managed_execution_required",
            Task.execution_mode == "managed_execution",
        ),
        or_(
            Task.grant_status.is_(None),
            Task.grant_status == "active",
        ),
    )
    # Strict 2-phase lock DAG (AuthorizationSource -> Task -> TaskLease):
    # Phase 1 peeks candidate Task rows unlocked (no row locks taken).
    # Phase 2 locks newly-discovered AuthorizationSource rows non-blockingly
    # FIRST, then locks eligible Task rows in one FOR UPDATE SKIP LOCKED batch
    # ordered by Task.id.  If an entire page yields zero locked Task rows
    # (e.g. CLAIM_SCAN_LIMIT=1 with a locked first row or busy auth source),
    # zero Task locks are held so advancing to the next page preserves the
    # strict lock DAG without starvation.
    target_count = max(1, CLAIM_SCAN_LIMIT)
    max_rounds = max(64, target_count)
    scan_timestamp = _to_utc(now) if now is not None else _utcnow()
    blocker_task = aliased(Task)
    has_live_lease = exists(
        select(1).where(
            TaskLease.task_id == Task.task_id,
            TaskLease.released_at.is_(None),
            TaskLease.lease_expires_at > scan_timestamp,
        )
    )
    has_unsatisfied_blocker = exists(
        select(1)
        .select_from(TaskDependency)
        .join(
            blocker_task,
            blocker_task.task_id == TaskDependency.depends_on_task_id,
        )
        .where(
            TaskDependency.task_id == Task.task_id,
            TaskDependency.type == "blocks",
            blocker_task.state != "succeeded",
        )
    )
    has_valid_bound_confirmation = exists(
        select(1).where(
            TaskConfirmation.confirmation_id
            == Task.confirmation_ref["confirmation_id"].astext,
            TaskConfirmation.task_id == Task.task_id,
            TaskConfirmation.status == "satisfied",
            TaskConfirmation.consumed_at.is_(None),
            TaskConfirmation.consumed_by_call_id.is_(None),
            TaskConfirmation.expires_at > scan_timestamp,
        )
    )
    decided_at_text = Task.approval_ref["decided_at"].astext
    safe_decided_at = case(
        (
            decided_at_text.op("~")(_PG_SAFE_TIMESTAMPTZ_REGEX),
            cast(decided_at_text, DateTime(timezone=True)),
        ),
        else_=None,
    )
    has_valid_dual_gate_order = exists(
        select(1)
        .select_from(TaskConfirmation)
        .join(
            GovernancePolicyVersion,
            and_(
                GovernancePolicyVersion.company_id == Task.company_id,
                GovernancePolicyVersion.policy_set_id == Task.policy_set_id,
                GovernancePolicyVersion.version == Task.policy_version,
                GovernancePolicyVersion.status == "published",
            ),
        )
        .where(
            TaskConfirmation.confirmation_id
            == Task.confirmation_ref["confirmation_id"].astext,
            TaskConfirmation.task_id == Task.task_id,
            or_(
                Task.policy_content_hash.is_(None),
                GovernancePolicyVersion.content_hash
                == Task.policy_content_hash,
            ),
            or_(
                GovernancePolicyVersion.document["dual_gate_order"].astext
                == "confirm_then_approve",
                and_(
                    GovernancePolicyVersion.document[
                        "dual_gate_order"
                    ].astext.is_(None),
                    func.split_part(GovernancePolicyVersion.version, ".", 1)
                    == "1",
                ),
                and_(
                    TaskConfirmation.satisfied_at.is_not(None),
                    safe_decided_at.is_not(None),
                    TaskConfirmation.satisfied_at >= safe_decided_at,
                ),
            ),
        )
    )
    cursor: tuple[datetime, int] | None = None
    seen_peeked_ids: set[int] = set()
    peeked_sources: dict[int, dict[str, Any] | None] = {}
    locked_sources: dict[tuple[str, int], Any] = {}
    busy_sources: set[tuple[str, int]] = set()
    candidates: list[Task] = []
    for _round in range(max_rounds):
        with session.no_autoflush:
            peek_stmt = select(Task.id, Task.created_at, Task.result).where(
                *candidate_query._where_criteria,
                ~has_live_lease,
                ~has_unsatisfied_blocker,
                or_(
                    Task.confirmation_ref.is_(None),
                    Task.confirmation_ref["confirmation_id"].astext.is_(None),
                    has_valid_bound_confirmation,
                ),
                or_(
                    Task.confirmation_ref.is_(None),
                    Task.confirmation_ref["confirmation_id"].astext.is_(None),
                    Task.approval_ref.is_(None),
                    Task.approval_ref["decided_at"].astext.is_(None),
                    has_valid_dual_gate_order,
                ),
            )
            if cursor is not None:
                cursor_created_at, cursor_id = cursor
                peek_stmt = peek_stmt.where(
                    or_(
                        Task.created_at > cursor_created_at,
                        and_(
                            Task.created_at == cursor_created_at,
                            Task.id > cursor_id,
                        ),
                    )
                )
            peeked_rows = list(
                session.execute(
                    peek_stmt.order_by(Task.created_at, Task.id)
                    .limit(target_count)
                    .execution_options(populate_existing=True)
                ).all()
            )
        if not peeked_rows:
            break
        cursor = (peeked_rows[-1][1], peeked_rows[-1][0])
        page_ids: list[int] = []
        new_sources: dict[tuple[str, int], dict[str, Any]] = {}
        for row_id, _created_at, row_result in peeked_rows:
            if row_id in seen_peeked_ids:
                continue
            seen_peeked_ids.add(row_id)
            page_ids.append(row_id)
            src = service.extract_task_auth_source(row_result)
            peeked_sources[row_id] = src
            key = service.auth_source_identity(src)
            if (
                src is not None
                and key is not None
                and key not in locked_sources
                and key not in busy_sources
                and key not in new_sources
            ):
                new_sources[key] = src
        for key in sorted(new_sources):
            attempt = service.try_lock_auth_source_row(session, new_sources[key])
            if attempt.status == "busy":
                busy_sources.add(key)
            else:
                locked_sources[key] = attempt.row
        eligible_ids = [
            row_id
            for row_id in page_ids
            if (
                (src_key := service.auth_source_identity(peeked_sources.get(row_id))) is None
                or src_key not in busy_sources
            )
        ]
        if eligible_ids:
            candidates = list(
                session.scalars(
                    candidate_query.where(Task.id.in_(eligible_ids))
                    .order_by(Task.id)
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
            )
        if candidates or len(peeked_rows) < target_count:
            break
    if not candidates:
        return None
    # Sample clock AFTER acquiring source + task locks so tokens that expire
    # while waiting on a row lock fail closed.
    timestamp = _to_utc(now) if now is not None else _utcnow()
    leased = set(
        session.scalars(
            select(TaskLease.task_id).where(
                TaskLease.task_id.in_([task.task_id for task in candidates]),
                TaskLease.released_at.is_(None),
                TaskLease.lease_expires_at > timestamp,
            )
        )
    )
    admissible: list[Task] = []
    for task in candidates:
        if task.task_id in leased:
            continue
        if (
            task.decision_type == "managed_execution_required"
            and task.execution_mode != "managed_execution"
        ):
            # P1B-3 / ADR-013: never claim a downgraded or inconsistent task.
            continue
        status = _owner_status(session, task)
        if status != "active":
            # Escalate instead of claiming: the database forbids an active
            # state with a disabled/unbound owner.
            if actor is not None:
                service.escalate_owner_account(
                    session,
                    task_id=task.task_id,
                    actor=actor,
                    status=status,
                    reason_code=(
                        "accountable_owner_missing"
                        if status == "unbound"
                        else "accountable_owner_inactive"
                    ),
                    now=timestamp,
                )
            continue
        if task.owner_account_status != status:
            task.owner_account_status = status
        if service.dependency_blockers(session, task.task_id):
            continue
        current_src = service.extract_task_auth_source(task.result)
        peeked_src = peeked_sources.get(task.id)
        if service.auth_source_identity(current_src) != service.auth_source_identity(peeked_src):
            # Auth source changed concurrently; skip without locking out of order.
            continue
        if current_src is not None:
            current_key = service.auth_source_identity(current_src)
            try:
                service.verify_locked_auth_source(
                    session,
                    task_company_id=task.company_id,
                    task_requester_employee_id=task.requester_employee_id,
                    auth_source=current_src,
                    locked_row=locked_sources.get(current_key) if current_key is not None else None,
                    now=timestamp,
                )
            except TaskError as exc:
                auth_reason = str(exc.context.get("reason") or exc.reason_code)
                if actor is not None:
                    escalation_actor = (
                        _service_principal(task)
                        if actor.is_active and actor.principal_type in {"service", "runtime"}
                        else actor
                    )
                    service.escalate_task(
                        session,
                        task_id=task.task_id,
                        actor=escalation_actor,
                        reason_code="identity_unverified",
                        now=timestamp,
                    )
                    task.result = {
                        **dict(task.result or {}),
                        "authorization_status": "awaiting_authorization",
                        "authorization_revoked_reason": auth_reason,
                    }
                continue
        if service._requeue_would_exceed_runtime(  # noqa: SLF001 - same domain
            session,
            task,
            max_runtime_seconds=int(task.max_runtime_seconds),
            now=timestamp,
        ) is not None:
            # The task runtime cap is cumulative across attempts.  A queued row
            # that already spent it can never be dispatched, so claiming it
            # would only burn leases forever; hand it to a human instead.
            if actor is not None:
                escalation_actor = (
                    _service_principal(task)
                    if actor.is_active and actor.principal_type in {"service", "runtime"}
                    else actor
                )
                service.escalate_task(
                    session,
                    task_id=task.task_id,
                    actor=escalation_actor,
                    reason_code="budget_exceeded",
                    now=timestamp,
                )
            continue
        if task.grant_status is not None and task.grant_status != "active":
            continue
        if isinstance(task.confirmation_ref, dict) and task.confirmation_ref.get(
            "confirmation_id"
        ):
            conf_row = service._confirmation_row(  # noqa: SLF001 - same domain
                session, task.confirmation_ref.get("confirmation_id")
            )
            if (
                conf_row is None
                or conf_row.status != "satisfied"
                or conf_row.consumed_at is not None
                or conf_row.consumed_by_call_id is not None
                or _to_utc(conf_row.expires_at) <= timestamp
            ):
                continue
            if isinstance(task.approval_ref, dict) and task.approval_ref.get(
                "decided_at"
            ):
                try:
                    gate_order = service._task_dual_gate_order(  # noqa: SLF001
                        session, task
                    )
                except TaskError:
                    continue
                if gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
                    appr_decided = _parse_rfc3339(
                        task.approval_ref.get("decided_at")
                    )
                    conf_sat = (
                        _to_utc(conf_row.satisfied_at)
                        if conf_row.satisfied_at is not None
                        else None
                    )
                    if (
                        appr_decided is None
                        or conf_sat is None
                        or conf_sat < appr_decided
                    ):
                        continue
        admissible.append(task)
    if not admissible:
        session.flush()
        return None
    ordered = scheduling.fair_order(
        [_schedulable(task) for task in admissible], now=timestamp
    )
    chosen_id = ordered[0].task_id
    task = next(item for item in admissible if item.task_id == chosen_id)

    current = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task.task_id, TaskLease.released_at.is_(None))
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # Re-sample clock AFTER locking TaskLease so expiry boundary is checked
    # against the post-lock instant.
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if current is not None:
        if _to_utc(current.lease_expires_at) > timestamp:
            return None
        current.released_at = max(timestamp, _to_utc(current.acquired_at))
        session.flush()

    highest = session.scalar(
        select(func.max(TaskLease.fencing_token)).where(
            TaskLease.task_id == task.task_id
        )
    )
    lease = TaskLease(
        task_id=task.task_id,
        worker_id=worker_id,
        fencing_token=int(highest or 0) + 1,
        acquired_at=timestamp,
        lease_expires_at=timestamp + timedelta(seconds=max(1, lease_seconds)),
    )
    session.add(lease)
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.worker.leased",
        task=task,
        details={
            "worker_id": worker_id,
            "fencing_token": lease.fencing_token,
            "lease_expires_at": lease.lease_expires_at.isoformat(),
        },
    )
    enqueue_event(
        session,
        event_type="worker.leased",
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"task:worker.leased:{task.task_id}:{lease.fencing_token}",
        payload={
            "task_id": task.task_id,
            "fencing_token": lease.fencing_token,
            "worker_id": worker_id,
        },
    )
    return LeaseClaim(task=task, lease=lease)


def claim_specific_task(
    session: Session,
    *,
    task_id: str,
    worker_id: str,
    execution_mode: str = "governed_resource_access",
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> LeaseClaim:
    """Claim one named, already-queued task (ADR-011 §3.4 item 5).

    This is the synchronous B2 PEP entry point: the executor runs the task it
    just created itself, so it cannot use :func:`claim_task` (which picks the
    queue's highest-priority admissible row and could lease an unrelated task).
    The same ``TaskLease`` / fencing-token issuance rules are reused.

    Concurrency contract (frozen):

    * the task row is loaded ``FOR UPDATE``; only ``state == "queued"`` is
      claimable -- any other state is refused with
      ``task_invalid_transition`` (never silently re-leased);
    * a live lease on the task (any state) is refused as
      ``task_lease_active``; a non-queued task whose lease has expired is
      refused and left to the recovery path (``acquire_recovery_lease`` /
      ``recover_expired_leases``), never re-leased here;
    * a queued task carrying an unreleased *expired* lease has that lease
      released first and a higher fencing token is issued, so a stale worker
      token can never write execution facts again;
    * the accountable owner's live account status and the task's
      ``execution_mode`` are re-checked (no escalation / mode upgrade).
    """
    if not isinstance(worker_id, str) or not worker_id.strip():
        raise TaskError(
            "required_input_missing",
            "worker_id is required",
            context={"field": "worker_id"},
        )
    peeked_auth = service.peek_task_auth_source_unlocked(session, task_id)
    locked_auth_row = (
        service.lock_auth_source_row(session, peeked_auth)
        if peeked_auth is not None
        else None
    )
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if task is None:
        raise TaskNotFound(task_id)
    current_auth = service.extract_task_auth_source(task.result)
    if service.auth_source_identity(peeked_auth) != service.auth_source_identity(current_auth):
        raise TaskError(
            "identity_unverified",
            "task authorization source changed concurrently",
            context={"reason": "auth_source_changed_concurrently"},
        )
    if current_auth is not None:
        service.verify_locked_auth_source(
            session,
            task_company_id=task.company_id,
            task_requester_employee_id=task.requester_employee_id,
            auth_source=current_auth,
            locked_row=locked_auth_row,
            now=timestamp,
        )
    if task.company_id is None:
        _audit(
            session,
            actor=None,
            action="task.company_scope.denied",
            task=task,
            details={
                "operation": "claim_specific_task",
                "reason_code": "company_scope_missing",
            },
        )
        raise TaskError(
            "task_unauthorized_actor",
            "isolated task has no verified company ownership",
            context={"task_id": task.task_id, "reason": "company_scope_missing"},
        )
    current = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task.task_id, TaskLease.released_at.is_(None))
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if current is not None and _to_utc(current.lease_expires_at) > timestamp:
        raise TaskError(
            "task_lease_active",
            "another worker still holds a live lease on this task",
            context={"task_id": task.task_id, "worker_id": current.worker_id},
        )
    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "a named claim only accepts a queued task; non-queued tasks go "
            "through the recovery path",
            context={"task_id": task.task_id, "state": task.state},
        )
    if task.execution_mode != execution_mode:
        raise TaskError(
            "task_invalid_transition",
            "the task execution mode does not match this claimer",
            context={
                "task_id": task.task_id,
                "execution_mode": task.execution_mode,
                "requested_mode": execution_mode,
            },
        )
    status = _owner_status(session, task)
    if status != "active":
        raise TaskError(
            "task_owner_inactive",
            "the accountable owner is not active",
            context={"task_id": task.task_id, "owner_account_status": status},
        )
    if task.grant_status is not None and task.grant_status != "active":
        raise TaskError(
            "grant_revoked",
            "cannot claim a task whose grant is not active",
            context={"task_id": task.task_id, "grant_status": task.grant_status},
        )
    if isinstance(task.confirmation_ref, dict) and task.confirmation_ref.get(
        "confirmation_id"
    ):
        conf_row = service._confirmation_row(  # noqa: SLF001 - same domain
            session, task.confirmation_ref.get("confirmation_id")
        )
        if (
            conf_row is None
            or conf_row.status != "satisfied"
            or conf_row.consumed_at is not None
            or conf_row.consumed_by_call_id is not None
            or _to_utc(conf_row.expires_at) <= timestamp
        ):
            raise TaskError(
                "task_confirmation_expired",
                "cannot claim a task whose confirmation has expired",
                context={"task_id": task.task_id},
            )
        if isinstance(task.approval_ref, dict) and task.approval_ref.get(
            "decided_at"
        ):
            gate_order = service._task_dual_gate_order(  # noqa: SLF001
                session, task
            )
            if gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
                appr_decided = _parse_rfc3339(
                    task.approval_ref.get("decided_at")
                )
                conf_sat = (
                    _to_utc(conf_row.satisfied_at)
                    if conf_row.satisfied_at is not None
                    else None
                )
                if (
                    appr_decided is None
                    or conf_sat is None
                    or conf_sat < appr_decided
                ):
                    raise TaskError(
                        "confirmation_missing",
                        "pre-approval confirmation cannot authorize approve_then_confirm claim",
                        context={"task_id": task.task_id},
                    )
    task.owner_account_status = status
    if current is not None:
        # Expired, unreleased lease on a still-queued task: release it so the
        # fresh, higher fencing token is unambiguous.
        current.released_at = max(timestamp, _to_utc(current.acquired_at))
        session.flush()
    highest = session.scalar(
        select(func.max(TaskLease.fencing_token)).where(
            TaskLease.task_id == task.task_id
        )
    )
    lease = TaskLease(
        task_id=task.task_id,
        worker_id=worker_id,
        fencing_token=int(highest or 0) + 1,
        acquired_at=timestamp,
        lease_expires_at=timestamp + timedelta(seconds=max(1, lease_seconds)),
    )
    session.add(lease)
    session.flush()
    _audit(
        session,
        actor=None,
        action="task.worker.leased",
        task=task,
        details={
            "worker_id": worker_id,
            "fencing_token": lease.fencing_token,
            "lease_expires_at": lease.lease_expires_at.isoformat(),
            "claim": "specific",
        },
    )
    enqueue_event(
        session,
        event_type="worker.leased",
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"task:worker.leased:{task.task_id}:{lease.fencing_token}",
        payload={
            "task_id": task.task_id,
            "fencing_token": lease.fencing_token,
            "worker_id": worker_id,
        },
    )
    return LeaseClaim(task=task, lease=lease)


def _validate_lease_holder_args(
    *, task_id: str, worker_id: str, fencing_token: int
) -> None:
    if not isinstance(worker_id, str) or not worker_id.strip():
        raise TaskError(
            "required_input_missing",
            "worker_id is required",
            context={"task_id": task_id, "field": "worker_id"},
        )
    if (
        isinstance(fencing_token, bool)
        or not isinstance(fencing_token, int)
        or fencing_token < 1
    ):
        raise TaskError(
            "required_input_missing",
            "fencing_token must be a positive integer",
            context={"task_id": task_id, "field": "fencing_token"},
        )


def renew_lease(
    session: Session,
    *,
    task_id: str,
    worker_id: str,
    fencing_token: int,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> TaskLease:
    """Extend the current lease; a stale token or expired lease can never renew."""
    _validate_lease_holder_args(
        task_id=task_id, worker_id=worker_id, fencing_token=fencing_token
    )
    # Always lock Task before TaskLease (global lock DAG: Task -> TaskLease).
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise TaskNotFound(task_id)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task_id, expected=expected_revision, actual=task.state_revision
        )
    if task.state in TASK_TERMINAL_STATES or task.state == "unknown":
        raise TaskError(
            "task_invalid_transition",
            "a lease cannot be renewed for a terminal or unknown task",
            context={"task_id": task_id, "state": task.state},
        )
    lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if lease is None:
        highest = session.scalar(
            select(func.max(TaskLease.fencing_token)).where(
                TaskLease.task_id == task_id
            )
        )
        if highest is not None and int(highest) > fencing_token:
            raise TaskError(
                "task_fencing_token_stale",
                "the fencing token is not the current lease",
                context={"task_id": task_id, "current_token": int(highest)},
            )
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task_id, "worker_id": worker_id},
        )
    if lease.fencing_token != fencing_token:
        raise TaskError(
            "task_fencing_token_stale",
            "the fencing token is not the current lease",
            context={"task_id": task_id, "current_token": lease.fencing_token},
        )
    if lease.worker_id != worker_id:
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task_id, "worker_id": worker_id},
        )
    if _to_utc(lease.lease_expires_at) <= timestamp:
        raise TaskError(
            "task_lease_expired",
            "an expired lease cannot be renewed; recover it first",
            context={"task_id": task_id},
        )
    lease.lease_expires_at = timestamp + timedelta(seconds=max(1, lease_seconds))
    session.flush()
    return lease


def release_lease(
    session: Session,
    *,
    task_id: str,
    worker_id: str,
    fencing_token: int,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> None:
    """Release a lease the worker still owns (idempotent for the latest token)."""
    _validate_lease_holder_args(
        task_id=task_id, worker_id=worker_id, fencing_token=fencing_token
    )
    # Always lock Task before TaskLease (global lock DAG: Task -> TaskLease).
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise TaskNotFound(task_id)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task_id, expected=expected_revision, actual=task.state_revision
        )
    lease = session.scalar(
        select(TaskLease)
        .where(TaskLease.task_id == task_id, TaskLease.released_at.is_(None))
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if lease is None:
        latest = session.scalar(
            select(TaskLease)
            .where(TaskLease.task_id == task_id)
            .order_by(TaskLease.id.desc())
            .limit(1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if latest is None:
            raise TaskError(
                "task_lease_not_held",
                "no active lease is held by this worker",
                context={"task_id": task_id, "worker_id": worker_id},
            )
        if latest.fencing_token > fencing_token:
            raise TaskError(
                "task_fencing_token_stale",
                "only the current lease holder may release the lease",
                context={"task_id": task_id, "current_token": latest.fencing_token},
            )
        if (
            latest.fencing_token == fencing_token
            and latest.worker_id == worker_id
            and latest.released_at is not None
            and _to_utc(latest.released_at) < _to_utc(latest.lease_expires_at)
        ):
            return
        raise TaskError(
            "task_lease_not_held",
            "no active lease is held by this worker",
            context={"task_id": task_id, "worker_id": worker_id},
        )
    if lease.fencing_token != fencing_token or lease.worker_id != worker_id:
        raise TaskError(
            "task_fencing_token_stale",
            "only the current lease holder may release the lease",
            context={"task_id": task_id, "current_token": lease.fencing_token},
        )
    if _to_utc(lease.lease_expires_at) <= timestamp:
        raise TaskError(
            "task_lease_expired",
            "an expired lease cannot be released directly; recover it first",
            context={"task_id": task_id},
        )
    lease.released_at = max(timestamp, _to_utc(lease.acquired_at))
    session.flush()


def recover_expired_leases(
    session: Session,
    *,
    actor: GovernancePrincipal | None = None,
    checker: RecoveryChecker | None = None,
    now: datetime | None = None,
    limit: int = 50,
    execution_mode: str | None = None,
    candidates: Sequence[tuple[int, str]] | None = None,
) -> list[LeaseRecovery]:
    """Recover every expired lease, fail-closed.

    * ``queued``: no execution fact exists; release the lease only.
    * ``dispatched``: only a checker that can prove ``not_accepted`` **and** no
      side effects may roll the attempt back (T33) and leave the grant active.
      ``RuntimeRecoveryChecker`` never makes that claim (the adapter contract
      has no explicit no-side-effect guarantee), so a managed expiry normally
      enters ``unknown`` and revokes the grant.
    * ``running``/``verifying``: never replayed; enter ``unknown``.

    ``execution_mode`` narrows the candidate scan (and re-checks the loaded
    row) to one execution mode; ``None`` keeps the unfiltered generic-worker
    scan.  ``candidates`` lets a caller that already observed the runtime
    outside the lock supply the exact ``(lease_id, task_id)`` batch; they are
    still re-read and re-verified under ``FOR UPDATE``.

    The checker is called **while the task and lease rows are locked**.  A
    caller whose checker performs network I/O must therefore prefetch its facts
    (see :meth:`app.tasks.execution.RuntimeDispatcher.recover_leases`) and pass
    a cached, no-network checker; otherwise the adapter call blocks external
    writers for its duration.
    """
    scan_timestamp = _to_utc(now) if now is not None else _utcnow()
    # I1: take the same lock order as ``claim_task`` / ``acquire_recovery_lease``
    # -- task first, then lease.  The candidate list is read without a lock and
    # every row is re-checked under the task lock, so a worker claiming or a
    # recovery pass racing this one is skipped instead of deadlocking.
    if candidates is not None:
        lease_candidates = list(candidates)
    else:
        candidate_query = (
            select(TaskLease.id, TaskLease.task_id)
            .join(Task, Task.task_id == TaskLease.task_id)
            .where(
                TaskLease.released_at.is_(None),
                TaskLease.lease_expires_at <= scan_timestamp,
            )
            .order_by(TaskLease.id)
            .limit(limit)
        )
        if execution_mode is not None:
            candidate_query = candidate_query.where(
                Task.execution_mode == execution_mode
            )
        lease_candidates = list(session.execute(candidate_query))
    results: list[LeaseRecovery] = []
    for lease_id, lease_task_id in lease_candidates:
        task = session.scalar(
            select(Task)
            .where(Task.task_id == lease_task_id)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if task is None:
            continue
        if task.company_id is None:
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "recover_expired_leases",
                    "reason_code": "company_scope_missing",
                },
            )
            continue
        if actor is not None and (
            actor.company_id is None or actor.company_id != task.company_id
        ):
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "recover_expired_leases",
                    "reason_code": "company_scope_mismatch",
                },
            )
            continue
        if actor is not None and not actor.is_active:
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "recover_expired_leases",
                    "reason_code": "principal_disabled",
                },
            )
            continue
        if (
            actor is not None
            and actor.principal_type in {"service", "runtime"}
            and not is_system_recovery_principal(
                actor, company_id=task.company_id
            )
            and verified_service_identity(session, actor) is None
        ):
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "recover_expired_leases",
                    "reason_code": "service_identity_unbound_or_revoked",
                },
            )
            continue
        if (
            actor is not None
            and actor.principal_type not in {"service", "runtime"}
            and not (
                service._is_privileged(actor, task)  # noqa: SLF001 - same domain
                or service._is_participant(actor, task)  # noqa: SLF001 - same domain
            )
        ):
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "recover_expired_leases",
                    "reason_code": "task_unauthorized_actor",
                },
            )
            continue
        task_actor = actor if actor is not None else _service_principal(task)
        if execution_mode is not None and task.execution_mode != execution_mode:
            # Another mode's lease: this pass must not release or rewrite it.
            continue
        lease = session.scalar(
            select(TaskLease)
            .where(
                TaskLease.id == lease_id,
                TaskLease.task_id == task.task_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        timestamp = _to_utc(now) if now is not None else _utcnow()
        if (
            lease is None
            or lease.released_at is not None
            or _to_utc(lease.lease_expires_at) > timestamp
        ):
            # Another pass/claim handled it after the unlocked read; never
            # recover a lease we do not still hold exclusively.
            continue
        lease.released_at = max(timestamp, _to_utc(lease.acquired_at))
        session.flush()
        attempt = session.scalar(
            select(TaskAttempt)
            .where(TaskAttempt.task_id == task.task_id)
            .order_by(TaskAttempt.attempt_number.desc())
            .limit(1)
        )

        if task.state == "queued":
            _audit(
                session,
                actor=task_actor,
                action="task.worker.lease_expired",
                task=task,
                details={"lease_id": lease.id, "action": "released"},
            )
            results.append(
                LeaseRecovery(
                    task_id=task.task_id,
                    previous_lease_id=lease.id,
                    action="released",
                    state=task.state,
                )
            )
            continue

        outcome: BoundaryOutcome = "unknown"
        stop_confirmed = False
        if checker is not None and task.state == "dispatched":
            try:
                outcome, stop_confirmed = checker(
                    task=task,
                    attempt_number=attempt.attempt_number if attempt else 0,
                    idempotency_key=attempt.idempotency_key if attempt else None,
                )
            except Exception:  # noqa: BLE001 - an unavailable checker is "unknown"
                outcome, stop_confirmed = "unknown", False

        if task.state == "dispatched" and outcome == "not_accepted":
            # T33: void a submission that never started.  No retry budget is
            # consumed and the original grant remains valid.  ``not_accepted``
            # is an explicit checker guarantee (never inferred from a mere
            # lookup ``not_found``); without it the task takes the ``unknown``
            # path below and is never replayed.  If a single-use confirmation
            # has already been consumed, T33 rollback is forbidden.
            new_attempt = max(0, task.attempt - 1)
            if service._has_consumed_confirmation(session, task) or (  # noqa: SLF001
                new_attempt > 0 and not task.stop_confirmed
            ):
                outcome = "unknown"
            else:
                recovery_actor, recovery_worker, recovery_token, recovery_lease = (
                    _recovery_writer(session, task, actor=task_actor, now=timestamp)
                )
                try:
                    rolled_result = {
                        **dict(task.result or {}),
                        "no_side_effects": True,
                        "side_effect_evidence": [
                            "evidence:worker_lease_expired_no_accept"
                        ],
                    }
                    if attempt is not None and isinstance(
                        rolled_result.get("attempt_call_ids"), dict
                    ):
                        cleaned_calls = dict(rolled_result["attempt_call_ids"])
                        cleaned_calls.pop(str(attempt.attempt_number), None)
                        rolled_result["attempt_call_ids"] = cleaned_calls
                    task.result = rolled_result
                    task.attempt = new_attempt
                    if attempt is not None:
                        attempt.state = "abandoned"
                        attempt.ended_at = timestamp
                        attempt.reason = "lease_expired_not_accepted"
                        attempt.evidence_refs = list(
                            [
                                *attempt.evidence_refs,
                                "evidence:worker_lease_expired_no_accept",
                            ]
                        )
                    with session.no_autoflush:
                        ctx = service._base_context(  # noqa: SLF001 - same domain
                            session, task, recovery_actor, now=timestamp
                        )
                    ctx = replace(
                        ctx,
                        lease_expired_evidence=True,
                        no_side_effects=True,
                        stop_confirmed=task.stop_confirmed,
                    )
                    service._perform_transition(  # noqa: SLF001
                        session,
                        task,
                        recovery_actor,
                        event="worker.lease_expired",
                        target="queued",
                        ctx=ctx,
                        extra={
                            "lease_id": lease.id,
                            "recovery_worker_id": recovery_worker,
                            "fencing_token": recovery_token,
                        },
                        now=timestamp,
                    )
                finally:
                    _release_recovery_lease(session, recovery_lease, now=timestamp)
                _audit(
                    session,
                    actor=task_actor,
                    action="task.worker.lease_expired",
                    task=task,
                    details={
                        "lease_id": lease.id,
                        "action": "attempt_rolled_back",
                        "fencing_token": recovery_token,
                    },
                )
                results.append(
                    LeaseRecovery(
                        task_id=task.task_id,
                        previous_lease_id=lease.id,
                        action="attempt_rolled_back",
                        state=task.state,
                    )
                )
                continue

        if task.state == "dispatched" and outcome == "failed" and stop_confirmed:
            recovery_actor, recovery_worker, recovery_token, recovery_lease = (
                _recovery_writer(session, task, actor=task_actor, now=timestamp)
            )
            try:
                service.fail_task(
                    session,
                    task_id=task.task_id,
                    actor=recovery_actor,
                    reason="lease_expired_failed",
                    evidence_refs=["evidence:worker_lease_expired_failed"],
                    stop_confirmed=True,
                    error_code="execution_failed",
                    worker_id=recovery_worker,
                    fencing_token=recovery_token,
                    now=timestamp,
                )
            finally:
                _release_recovery_lease(session, recovery_lease, now=timestamp)
            results.append(
                LeaseRecovery(
                    task_id=task.task_id,
                    previous_lease_id=lease.id,
                    action="failed",
                    state=task.state,
                )
            )
            continue

        if task.state in {"dispatched", "running"}:
            recovery_actor, recovery_worker, recovery_token, recovery_lease = (
                _recovery_writer(session, task, actor=task_actor, now=timestamp)
            )
            try:
                service.record_attempt_result(
                    session,
                    task_id=task.task_id,
                    actor=recovery_actor,
                    outcome="lost",
                    evidence_refs=["evidence:worker_lease_expired_lost"],
                    worker_id=recovery_worker,
                    fencing_token=recovery_token,
                    now=timestamp,
                )
            finally:
                _release_recovery_lease(session, recovery_lease, now=timestamp)
            _audit(
                session,
                actor=task_actor,
                action="task.worker.lease_expired",
                task=task,
                details={"lease_id": lease.id, "action": "entered_unknown"},
            )
            results.append(
                LeaseRecovery(
                    task_id=task.task_id,
                    previous_lease_id=lease.id,
                    action="entered_unknown",
                    state=task.state,
                )
            )
            continue

        if task.state == "verifying":
            # The attempt ended; an expired lease only means the evidence
            # source is no longer reachable.  Never replay it (T46).
            recovery_actor, recovery_worker, recovery_token, recovery_lease = (
                _recovery_writer(session, task, actor=task_actor, now=timestamp)
            )
            try:
                service.evidence_unavailable(
                    session,
                    task_id=task.task_id,
                    actor=recovery_actor,
                    evidence_refs=["evidence:worker_lease_expired_evidence_unavailable"],
                    worker_id=recovery_worker,
                    fencing_token=recovery_token,
                    now=timestamp,
                )
            finally:
                _release_recovery_lease(session, recovery_lease, now=timestamp)
            _audit(
                session,
                actor=task_actor,
                action="task.worker.lease_expired",
                task=task,
                details={"lease_id": lease.id, "action": "verifying_unknown"},
            )
            results.append(
                LeaseRecovery(
                    task_id=task.task_id,
                    previous_lease_id=lease.id,
                    action="verifying_unknown",
                    state=task.state,
                )
            )
            continue

        if (
            task.state == "cancel_requested"
            and task.execution_mode != "managed_execution"
        ):
            # Expired lease during cancel_requested on non-managed tasks
            # (which have no RuntimeDispatcher cancel-reconciliation loop):
            # stop was never confirmed, so fail closed into ``unknown`` (T51)
            # under a higher-generation recovery lease instead of leaving the
            # task stranded.
            recovery_actor, recovery_worker, recovery_token, recovery_lease = (
                _recovery_writer(session, task, actor=task_actor, now=timestamp)
            )
            try:
                service.record_attempt_result(
                    session,
                    task_id=task.task_id,
                    actor=recovery_actor,
                    outcome="lost",
                    evidence_refs=["evidence:worker_lease_expired_cancel_lost"],
                    worker_id=recovery_worker,
                    fencing_token=recovery_token,
                    now=timestamp,
                )
            finally:
                _release_recovery_lease(session, recovery_lease, now=timestamp)
            _audit(
                session,
                actor=task_actor,
                action="task.worker.lease_expired",
                task=task,
                details={"lease_id": lease.id, "action": "cancel_entered_unknown"},
            )
            results.append(
                LeaseRecovery(
                    task_id=task.task_id,
                    previous_lease_id=lease.id,
                    action="entered_unknown",
                    state=task.state,
                )
            )
            continue

        _audit(
            session,
            actor=task_actor,
            action="task.worker.lease_expired",
            task=task,
            details={
                "lease_id": lease.id,
                "action": "released",
                "state": task.state,
            },
        )
        results.append(
            LeaseRecovery(
                task_id=task.task_id,
                previous_lease_id=lease.id,
                action="released",
                state=task.state,
            )
        )
    return results


def _recovery_writer(
    session: Session,
    task: Task,
    *,
    actor: GovernancePrincipal | None,
    now: datetime,
) -> tuple[GovernancePrincipal, str, int, TaskLease]:
    """Return the actor/lease a recovery fact write must use.

    Every recovery fact write (across managed, governed, online, and advisory
    tasks) acquires a fresh lease with a strictly higher fencing token instead
    of reusing the expired one, so the old worker's token is stale immediately.
    """
    resolved = actor if actor is not None else _service_principal(task)
    if resolved.is_active and (
        resolved.principal_type in {"service", "runtime"}
        or service._is_privileged(resolved, task)  # noqa: SLF001 - same domain
        or service._is_participant(resolved, task)  # noqa: SLF001 - same domain
    ):
        resolved = _service_principal(task)
    highest = session.scalar(
        select(func.max(TaskLease.fencing_token)).where(
            TaskLease.task_id == task.task_id
        )
    )
    lease = TaskLease(
        task_id=task.task_id,
        worker_id=f"recovery-{uuid.uuid4().hex[:12]}",
        fencing_token=int(highest or 0) + 1,
        acquired_at=now,
        lease_expires_at=now + timedelta(seconds=DEFAULT_LEASE_SECONDS),
    )
    session.add(lease)
    session.flush()
    return resolved, lease.worker_id, lease.fencing_token, lease


def _release_recovery_lease(
    session: Session, lease: TaskLease | None, *, now: datetime
) -> None:
    if lease is not None and lease.released_at is None:
        lease.released_at = max(_to_utc(now), _to_utc(lease.acquired_at))
        session.flush()


def escalate_overdue_tasks(
    session: Session,
    *,
    actor: GovernancePrincipal | None = None,
    now: datetime | None = None,
    limit: int = 100,
    dispatched_no_side_effect_evidence: bool = False,
) -> list[SlaEscalation]:
    """Deadline/SLA worker pass for T26/T27/T34/T40 (Important 4).

    * ``queued`` past ``due_at``/``complete_by`` -> T27 ``timed_out`` (nothing
      was dispatched); past ``response_by`` -> T26 ``needs_human``.  A managed
      queued task cannot write the T27 submission fact without a producer
      lease, so its deadline is escalated through the lease-free T26 edge
      instead of being dropped (I3).
    * ``dispatched`` past deadline -> T34 only with explicit no-side-effect
      evidence; otherwise T35 ``needs_human`` (never claim a stop).
    * ``running`` past deadline -> T40 ``needs_human`` (stop not confirmed).
    """
    timestamp = _to_utc(now) if now is not None else _utcnow()
    # A response_by-only row (no due_at) must not be starved behind every row
    # that has a due date.  Order by the *earliest* of the two deadlines;
    # PostgreSQL ``LEAST`` ignores NULLs, so a row with only one deadline still
    # sorts by it.
    response_deadline = cast(
        Task.sla["response_by"].astext, DateTime(timezone=True)
    )
    earliest_deadline = func.least(Task.due_at, response_deadline)
    # Global lock DAG: scan candidate tasks unlocked first, then lock the entire
    # batch in strict BusinessOperation -> AuthorizationSource -> Task order
    # before mutating any row so two tasks sharing an auth source never deadlock
    # against concurrent retry_task / reconcile_task transactions (H3).
    from app.plans.models import BusinessOperationTask
    from app.plans.service import lock_business_operation_scope

    peeked_candidates = list(
        session.execute(
            select(Task.task_id, Task.company_id, Task.result)
            .where(
                Task.state.in_(("queued", "dispatched", "running")),
                Task.company_id.is_not(None),
            )
            .order_by(earliest_deadline.asc().nulls_last(), Task.created_at)
            .limit(limit)
        ).all()
    )
    if not peeked_candidates:
        return []

    candidate_order = [row[0] for row in peeked_candidates]
    company_by_task = {
        row[0]: row[1] for row in peeked_candidates if row[1] is not None
    }
    op_links = list(
        session.execute(
            select(
                BusinessOperationTask.task_id,
                BusinessOperationTask.operation_id,
            )
            .where(BusinessOperationTask.task_id.in_(candidate_order))
            .order_by(BusinessOperationTask.id.desc())
        ).all()
    )
    latest_op_by_task: dict[str, int] = {}
    for link_task_id, link_op_id in op_links:
        if link_task_id not in latest_op_by_task:
            latest_op_by_task[link_task_id] = link_op_id
    distinct_ops = sorted(
        {
            (company_by_task[tid], op_id)
            for tid, op_id in latest_op_by_task.items()
            if tid in company_by_task
        }
    )
    for op_company_id, op_id in distinct_ops:
        lock_business_operation_scope(
            session,
            company_id=op_company_id,
            operation_id=op_id,
            include_parent=False,
        )

    auth_sources_by_key: dict[tuple[str, int], dict[str, Any]] = {}
    for _tid, _cid, row_result in peeked_candidates:
        src = service.extract_task_auth_source(row_result)
        key = service.auth_source_identity(src)
        if src is not None and key is not None and key not in auth_sources_by_key:
            auth_sources_by_key[key] = src
    for auth_key in sorted(auth_sources_by_key):
        service.lock_auth_source_row(session, auth_sources_by_key[auth_key])

    locked_tasks = list(
        session.scalars(
            select(Task)
            .where(Task.task_id.in_(candidate_order))
            .order_by(Task.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    tasks_by_id = {t.task_id: t for t in locked_tasks}

    results: list[SlaEscalation] = []
    for candidate_task_id in candidate_order:
        task = tasks_by_id.get(candidate_task_id)
        if task is None:
            continue
        if (
            task.state not in {"queued", "dispatched", "running"}
            or task.company_id is None
        ):
            continue
        if actor is not None and (
            actor.company_id is None or actor.company_id != task.company_id
        ):
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "escalate_overdue_tasks",
                    "reason_code": "company_scope_mismatch",
                },
            )
            continue
        if (
            actor is not None
            and actor.principal_type in {"service", "runtime"}
            and not is_system_recovery_principal(
                actor, company_id=task.company_id
            )
            and verified_service_identity(session, actor) is None
        ):
            _audit(
                session,
                actor=actor,
                action="task.company_scope.denied",
                task=task,
                details={
                    "operation": "escalate_overdue_tasks",
                    "reason_code": "service_identity_unbound_or_revoked",
                },
            )
            continue
        due = _to_utc(task.due_at) if task.due_at is not None else None
        raw_response = (task.sla or {}).get("response_by")
        response_by = None
        if isinstance(raw_response, str):
            try:
                response_by = _to_utc(
                    datetime.fromisoformat(raw_response.replace("Z", "+00:00"))
                )
            except ValueError:
                response_by = None
        due_passed = due is not None and due <= timestamp
        response_passed = response_by is not None and response_by <= timestamp
        if not (due_passed or response_passed):
            continue
        try:
            resolved_actor = (
                actor if actor is not None else _service_principal(task)
            )
            if resolved_actor.is_active and (
                resolved_actor.principal_type in {"service", "runtime"}
                or service._is_privileged(resolved_actor, task)  # noqa: SLF001 - same domain
                or service._is_participant(resolved_actor, task)  # noqa: SLF001 - same domain
            ):
                escalation_actor = _service_principal(task)
            else:
                escalation_actor = resolved_actor
            if task.state == "queued":
                if due_passed:
                    if (
                        task.execution_mode == "managed_execution"
                        or (
                            (
                                task.execution_mode == "governed_resource_access"
                                or task.dispatch_mode == "online"
                            )
                            and task.attempt >= 1
                        )
                    ):
                        # I3 / P2-2: a managed submission fact or requeued
                        # online/governed task cannot write T27 without a
                        # producer lease, and ``acquire_recovery_lease``
                        # deliberately refuses ``queued`` rows.  Do not swallow
                        # the deadline: hand the task to a human through T26.
                        service.escalate_task(
                            session,
                            task_id=task.task_id,
                            actor=escalation_actor,
                            reason_code="task_deadline_exceeded",
                            evidence_refs=["evidence:sla_deadline_exceeded"],
                            now=timestamp,
                        )
                        results.append(
                            SlaEscalation(
                                task_id=task.task_id,
                                action="needs_human",
                                state=task.state,
                                reason_code="task_deadline_exceeded",
                            )
                        )
                    else:
                        try:
                            service.record_dispatch_failure(
                                session,
                                task_id=task.task_id,
                                actor=escalation_actor,
                                outcome="deadline_exceeded",
                                evidence_refs=["evidence:sla_deadline_exceeded"],
                                reason="task_deadline_exceeded",
                                now=timestamp,
                            )
                        except TaskError as exc:
                            if exc.reason_code not in {
                                "task_lease_not_held",
                                "task_lease_expired",
                                "task_fencing_token_stale",
                            }:
                                raise
                            service.escalate_task(
                                session,
                                task_id=task.task_id,
                                actor=escalation_actor,
                                reason_code="task_deadline_exceeded",
                                evidence_refs=["evidence:sla_deadline_exceeded"],
                                now=timestamp,
                            )
                        results.append(
                            SlaEscalation(
                                task_id=task.task_id,
                                # Honest label: T27 closes a never-dispatched task as
                                # ``timed_out``; a requeued (attempt >= 1) or leased
                                # task escalates to ``needs_human``.
                                action=task.state,
                                state=task.state,
                                reason_code="task_deadline_exceeded",
                            )
                        )
                else:
                    service.escalate_task(
                        session,
                        task_id=task.task_id,
                        actor=escalation_actor,
                        reason_code="response_deadline_exceeded",
                        now=timestamp,
                    )
                    results.append(
                        SlaEscalation(
                            task_id=task.task_id,
                            action=task.state,
                            state=task.state,
                            reason_code="response_deadline_exceeded",
                        )
                    )
            elif task.state == "dispatched":
                if due_passed and dispatched_no_side_effect_evidence:
                    recovery_lease = None
                    t34_failed = False
                    try:
                        if (
                            task.execution_mode in {"managed_execution", "governed_resource_access"}
                            or task.dispatch_mode == "online"
                        ):
                            # T34 for Managed Execution, governed_resource_access,
                            # and online tasks is authorised by the current
                            # lease/fencing token, never by a caller boolean.
                            # The pass holds no worker lease, so it takes a
                            # privileged recovery lease first.
                            recovery_lease = service.acquire_recovery_lease(
                                session,
                                task_id=task.task_id,
                                actor=escalation_actor,
                                now=timestamp,
                            )
                        service.dispatch_deadline_exceeded(
                            session,
                            task_id=task.task_id,
                            actor=escalation_actor,
                            evidence_refs=["evidence:dispatch_deadline_exceeded"],
                            no_side_effects_evidence=True,
                            worker_id=(
                                recovery_lease.worker_id
                                if recovery_lease is not None
                                else None
                            ),
                            fencing_token=(
                                recovery_lease.fencing_token
                                if recovery_lease is not None
                                else None
                            ),
                            now=timestamp,
                        )
                    except TaskError:
                        t34_failed = True
                    finally:
                        _release_recovery_lease(
                            session, recovery_lease, now=timestamp
                        )
                    if t34_failed:
                        # A still-live managed lease means the submission window
                        # cannot be declared closed; escalate instead of
                        # silently doing nothing.
                        service.escalate_task(
                            session,
                            task_id=task.task_id,
                            actor=escalation_actor,
                            reason_code="dispatch_acceptance_unreconciled",
                            now=timestamp,
                        )
                        results.append(
                            SlaEscalation(
                                task_id=task.task_id,
                                action=task.state,
                                state=task.state,
                                reason_code="dispatch_acceptance_unreconciled",
                            )
                        )
                        continue
                    results.append(
                        SlaEscalation(
                            task_id=task.task_id,
                            action=task.state,
                            state=task.state,
                            reason_code="dispatch_deadline_exceeded",
                        )
                    )
                else:
                    service.escalate_task(
                        session,
                        task_id=task.task_id,
                        actor=escalation_actor,
                        reason_code="dispatch_acceptance_unreconciled",
                        now=timestamp,
                    )
                    results.append(
                        SlaEscalation(
                            task_id=task.task_id,
                            action=task.state,
                            state=task.state,
                            reason_code="dispatch_acceptance_unreconciled",
                        )
                    )
            else:  # running
                service.escalate_task(
                    session,
                    task_id=task.task_id,
                    actor=escalation_actor,
                    reason_code="execution_deadline_exceeded",
                    now=timestamp,
                )
                results.append(
                    SlaEscalation(
                        task_id=task.task_id,
                        action=task.state,
                        state=task.state,
                        reason_code="execution_deadline_exceeded",
                    )
                )
        except TaskError:
            continue
    return results


def _service_principal(task_or_company: Task | int) -> GovernancePrincipal:
    """A company-bound system recovery principal (never company-less)."""
    company_id = (
        task_or_company.company_id
        if isinstance(task_or_company, Task)
        else task_or_company
    )
    if (
        company_id is None
        or isinstance(company_id, bool)
        or not isinstance(company_id, int)
        or company_id <= 0
    ):
        raise TaskError(
            "task_unauthorized_actor",
            "task has no verified company scope",
            context={"reason": "company_scope_missing"},
        )
    return system_recovery_principal(company_id)


def retry_or_escalate(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    capability: str | None = None,
    now: datetime | None = None,
) -> Task:
    """Retry a failed task if safe, otherwise escalate (no blind replay)."""
    return service.retry_task(
        session,
        task_id=task_id,
        actor=actor,
        capability=capability,
        now=now,
    )
