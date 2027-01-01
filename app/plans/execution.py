"""Pre-execution locking, readiness checks, and budget accounting for plan-bound tasks (P4-1 / #198).

Enforces the cross-table lock ordering defined in ``docs/HUB_EVOLUTION_DESIGN.md``:

    Plan -> Steps (ORDER BY id ASC) -> PlanStepTask (ORDER BY id ASC)
         -> BusinessOperation -> AuthorizationSource -> Task -> TaskLease

Non-plan tasks are unaffected: :func:`lock_plan_execution` returns ``None``
when no ``plan_step_tasks`` row exists for ``task_id``.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import event, func, or_, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, SessionTransaction

from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.errors import PolicyError
from app.governance.policies import payload_hash, validate_resource_scope
from app.governance.principal import GovernancePrincipal
from app.governance.tool_contract import tool_contract_hash_matches
from app.plans.errors import PlanError
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    PLAN_TERMINAL_STATUSES,
    BusinessOperation,
    BusinessOperationTask,
    ClarificationQuestion,
    HubRequest,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import SIDE_EFFECT_CALL_ROLES, lock_business_operation_scope
from app.tasks.contracts import task_contract_binding
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.sealed_payload import is_sealed, payload_intact

__all__ = [
    "PlanBusinessOperationLock",
    "PlanExecutionLock",
    "VerifiedPlanExecution",
    "assert_plan_call_id_unused",
    "assert_plan_ready",
    "lock_plan_business_operation",
    "lock_plan_business_operation_context",
    "lock_plan_execution",
    "plan_task_payload",
    "record_plan_budget_call",
    "translate_plan_ledger_error",
    "validate_plan_business_operation_lock",
    "validate_plan_call_id",
    "validate_plan_execution_lock",
    "verify_plan_execution",
]

_LOCK_TOKEN = object()
_CALL_ID_RE = re.compile(r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_PLAN_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "plan_id",
        "revision",
        "plan_hash",
        "step_id",
        "input_revision",
        "service_key",
        "tool_contract_hash",
        "resource_scope",
    }
)
_ROLLBACK_HOOK_KEY = "_plan_exec_rollback_hook"
_ROLLED_BACK_TX_IDS_KEY = "_plan_exec_rolled_back_tx_ids"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _read_db_tx_key(session: Session) -> tuple[int, Any]:
    row = session.execute(
        text("SELECT pg_backend_pid(), transaction_timestamp()")
    ).one()
    return (int(row[0]), row[1])


def _install_rollback_hook(session: Session) -> None:
    if session.info.get(_ROLLBACK_HOOK_KEY):
        return

    def _on_soft_rollback(sess: Session, previous_transaction: Any) -> None:
        rolled_back: set[int] = sess.info.setdefault(_ROLLED_BACK_TX_IDS_KEY, set())
        rolled_back.add(id(previous_transaction))

    def _on_transaction_end(sess: Session, transaction: Any) -> None:
        if getattr(transaction, "parent", None) is None:
            rolled_back = sess.info.get(_ROLLED_BACK_TX_IDS_KEY)
            if isinstance(rolled_back, set):
                rolled_back.clear()

    event.listen(session, "after_soft_rollback", _on_soft_rollback)
    event.listen(session, "after_transaction_end", _on_transaction_end)
    session.info[_ROLLBACK_HOOK_KEY] = True


def _collect_nested_transactions(
    session: Session,
) -> tuple[tuple[SessionTransaction, ...], tuple[int, ...]]:
    txs: list[SessionTransaction] = []
    ids: list[int] = []
    current = session.get_nested_transaction()
    while current is not None and getattr(current, "nested", False):
        txs.append(current)
        ids.append(id(current))
        current = getattr(current, "parent", None)
    return tuple(txs), tuple(ids)


@dataclass(frozen=True)
class PlanExecutionLock:
    """Private transaction-scoped proof that ``Plan -> Steps -> Binding`` are locked."""

    task_id: str
    plan: Plan
    step: PlanStep
    steps: tuple[PlanStep, ...]
    binding: PlanStepTask
    _session: Session = field(repr=False)
    _transaction: SessionTransaction = field(repr=False)
    _connection: Connection = field(repr=False)
    _db_tx_key: tuple[int, Any] = field(repr=False)
    _nested_txs: tuple[SessionTransaction, ...] = field(repr=False)
    _nested_tx_ids: tuple[int, ...] = field(repr=False)
    _token: object = field(repr=False)


@dataclass(frozen=True)
class PlanBusinessOperationLock:
    """Private transaction-scoped proof that ``BusinessOperation`` is locked after ``PlanExecutionLock``."""

    plan_lock: PlanExecutionLock
    operation: BusinessOperation | None
    link: BusinessOperationTask | None
    _session: Session = field(repr=False)
    _transaction: SessionTransaction = field(repr=False)
    _connection: Connection = field(repr=False)
    _db_tx_key: tuple[int, Any] = field(repr=False)
    _nested_txs: tuple[SessionTransaction, ...] = field(repr=False)
    _nested_tx_ids: tuple[int, ...] = field(repr=False)
    _token: object = field(repr=False)


@dataclass(frozen=True)
class VerifiedPlanExecution:
    """Verified plan execution context with extracted ``business_content``."""

    plan_lock: PlanExecutionLock
    business_content: dict[str, Any]
    payload_hash: str


def plan_task_payload(
    plan: Plan,
    step: PlanStep,
    *,
    business_content: Mapping[str, Any] | None = None,
    step_outputs: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return the canonical task payload envelope for an explicitly bound plan task."""
    plan_context: dict[str, Any] = {
        "plan_id": plan.plan_id,
        "revision": plan.revision,
        "plan_hash": plan.plan_hash,
        "step_id": step.step_id,
        "input_revision": plan.input_revision,
        "service_key": step.service_key,
        "tool_contract_hash": step.tool_contract_hash,
        "resource_scope": step.resource_scope,
    }
    if step_outputs:
        plan_context["step_outputs"] = [dict(item) for item in step_outputs]
    return {
        "business_content": (
            dict(business_content)
            if business_content is not None
            else dict(step.argument_template)
        ),
        "plan_context": plan_context,
    }


def _resolve_plan_step_envelope(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Resolve step inputs via ``app.plans.outputs`` and return final envelope."""
    from app.plans.dag import extract_step_input_refs
    from app.plans.outputs import resolve_plan_inputs

    raw_template = step.argument_template
    if not isinstance(raw_template, Mapping):
        raise TaskError(
            "payload_hash_mismatch",
            "plan step argument_template must be a mapping",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
            },
        )
    expected_refs = extract_step_input_refs(raw_template)
    resolved_content, step_outputs = resolve_plan_inputs(
        session,
        plan=plan,
        step=step,
    )
    if not isinstance(resolved_content, Mapping) or not isinstance(step_outputs, list):
        raise TaskError(
            "task_guard_rejected",
            "resolve_plan_inputs returned an invalid payload shape",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
            },
        )
    if not expected_refs:
        if step_outputs:
            raise TaskError(
                "payload_hash_mismatch",
                "unexpected step_outputs metadata for a step without input references",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
        if payload_hash(dict(resolved_content)) != payload_hash(dict(raw_template)):
            raise TaskError(
                "payload_hash_mismatch",
                "resolved business_content changed a step without input references",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
    else:
        if len(step_outputs) != len(expected_refs) or any(
            not isinstance(item, Mapping) for item in step_outputs
        ):
            raise TaskError(
                "payload_hash_mismatch",
                "resolved step_outputs metadata does not match declared input references",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
        if set(resolved_content.keys()) != set(raw_template.keys()):
            raise TaskError(
                "payload_hash_mismatch",
                "resolved business_content keys do not match step argument_template",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
        ref_target_keys = {target_field for target_field, _src, _out in expected_refs}
        for key, template_val in raw_template.items():
            if key in ref_target_keys:
                resolved_val = resolved_content[key]
                if isinstance(resolved_val, Mapping) and (
                    "source_step" in resolved_val or "output_field" in resolved_val
                ):
                    raise TaskError(
                        "payload_hash_mismatch",
                        "resolved business_content retained an unresolved step reference",
                        context={
                            "plan_id": plan.plan_id,
                            "revision": plan.revision,
                            "step_id": step.step_id,
                            "field": key,
                        },
                    )
                continue
            if payload_hash({"v": resolved_content[key]}) != payload_hash(
                {"v": template_val}
            ):
                raise TaskError(
                    "payload_hash_mismatch",
                    "resolved business_content modified a non-reference argument",
                    context={
                        "plan_id": plan.plan_id,
                        "revision": plan.revision,
                        "step_id": step.step_id,
                        "field": key,
                    },
                )
    cleaned_content = dict(resolved_content)
    cleaned_outputs = [dict(item) for item in step_outputs]
    envelope = plan_task_payload(
        plan,
        step,
        business_content=cleaned_content,
        step_outputs=cleaned_outputs,
    )
    return cleaned_content, cleaned_outputs, envelope


def validate_plan_execution_lock(
    session: Session,
    plan_lock: Any,
    *,
    task_id: str,
) -> PlanExecutionLock:
    """Ensure a passed lock context belongs to this exact active transaction and task."""
    if (
        type(plan_lock) is not PlanExecutionLock
        or plan_lock._token is not _LOCK_TOKEN
    ):
        raise TaskError(
            "task_guard_rejected",
            "invalid plan execution lock context",
            context={"reason": "invalid_plan_lock_context", "task_id": task_id},
        )
    if plan_lock.task_id != task_id:
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock context is bound to a different task",
            context={
                "reason": "plan_lock_task_mismatch",
                "task_id": task_id,
                "lock_task_id": plan_lock.task_id,
            },
        )
    if plan_lock._session is not session or not session.in_transaction():
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock context is bound to a different session or inactive transaction",
            context={"reason": "plan_lock_session_mismatch", "task_id": task_id},
        )
    current_tx = session.get_transaction()
    if (
        current_tx is None
        or current_tx is not plan_lock._transaction
        or not current_tx.is_active
    ):
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock context is no longer bound to the active transaction",
            context={"reason": "plan_lock_transaction_mismatch", "task_id": task_id},
        )
    rolled_back: set[int] = session.info.get(_ROLLED_BACK_TX_IDS_KEY) or set()
    if any(tx_id in rolled_back for tx_id in plan_lock._nested_tx_ids):
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock savepoint was rolled back",
            context={"reason": "plan_lock_savepoint_rolled_back", "task_id": task_id},
        )
    current_conn = session.connection()
    if current_conn is not plan_lock._connection:
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock connection changed",
            context={"reason": "plan_lock_connection_mismatch", "task_id": task_id},
        )
    if _read_db_tx_key(session) != plan_lock._db_tx_key:
        raise TaskError(
            "task_guard_rejected",
            "plan execution lock database transaction changed",
            context={"reason": "plan_lock_db_tx_mismatch", "task_id": task_id},
        )
    return plan_lock


def lock_plan_execution(
    session: Session,
    *,
    task_id: str,
    now: datetime | None = None,
) -> PlanExecutionLock | None:
    """Lock ``Plan -> Steps (by id) -> PlanStepTask (by id)`` for a plan-bound task.

    Returns ``None`` when ``task_id`` has no ``plan_step_tasks`` binding.
    Must be called BEFORE locking ``BusinessOperation``, ``AuthorizationSource``,
    ``Task``, or ``TaskLease``.
    """
    del now
    with session.no_autoflush:
        peek = session.execute(
            select(
                PlanStepTask.id,
                PlanStepTask.company_id,
                PlanStepTask.request_id,
                PlanStepTask.plan_row_id,
                PlanStepTask.plan_id,
                PlanStepTask.revision,
                PlanStepTask.step_row_id,
                PlanStepTask.step_id,
                PlanStepTask.call_role,
            ).where(PlanStepTask.task_id == task_id)
        ).one_or_none()
    if peek is None:
        return None

    (
        peek_binding_id,
        peek_company_id,
        peek_request_id,
        peek_plan_row_id,
        peek_plan_id,
        peek_revision,
        peek_step_row_id,
        peek_step_id,
        peek_call_role,
    ) = peek

    plan = session.scalar(
        select(Plan)
        .where(Plan.id == peek_plan_row_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if plan is None:
        raise TaskError(
            "task_guard_rejected",
            "bound plan revision not found",
            context={"task_id": task_id, "plan_row_id": peek_plan_row_id},
        )
    if (
        plan.company_id != peek_company_id
        or plan.request_id != peek_request_id
        or plan.plan_id != peek_plan_id
        or plan.revision != peek_revision
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan identity does not match task binding",
            context={"task_id": task_id, "plan_id": plan.plan_id},
        )

    steps = tuple(
        session.scalars(
            select(PlanStep)
            .where(PlanStep.plan_row_id == plan.id)
            .order_by(PlanStep.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    if len(steps) != int(plan.step_count):
        raise TaskError(
            "task_guard_rejected",
            "locked plan step count does not match plan definition",
            context={
                "task_id": task_id,
                "plan_id": plan.plan_id,
                "expected_steps": int(plan.step_count),
                "actual_steps": len(steps),
            },
        )
    target_step: PlanStep | None = None
    for s in steps:
        if (
            s.company_id != plan.company_id
            or s.request_id != plan.request_id
            or s.plan_id != plan.plan_id
            or s.revision != plan.revision
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "plan step identity does not match plan revision",
                context={"task_id": task_id, "plan_id": plan.plan_id, "step_id": s.step_id},
            )
        if s.id == peek_step_row_id:
            target_step = s
    if (
        target_step is None
        or target_step.step_id != peek_step_id
        or target_step.call_role != peek_call_role
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan step does not match task binding",
            context={"task_id": task_id, "plan_id": plan.plan_id, "step_id": peek_step_id},
        )

    bindings = list(
        session.scalars(
            select(PlanStepTask)
            .where(PlanStepTask.plan_row_id == plan.id)
            .order_by(PlanStepTask.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    binding = next((b for b in bindings if b.task_id == task_id), None)
    if (
        binding is None
        or binding.id != peek_binding_id
        or binding.company_id != plan.company_id
        or binding.request_id != plan.request_id
        or binding.plan_row_id != plan.id
        or binding.plan_id != plan.plan_id
        or binding.revision != plan.revision
        or binding.step_row_id != target_step.id
        or binding.step_id != target_step.step_id
        or binding.call_role != target_step.call_role
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan step task binding changed or mismatched",
            context={"task_id": task_id, "plan_id": plan.plan_id, "step_id": target_step.step_id},
        )
    if binding.binding_status != "active":
        raise TaskError(
            "grant_revoked",
            "plan step task binding is no longer active",
            context={
                "task_id": task_id,
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": target_step.step_id,
                "binding_status": binding.binding_status,
            },
        )

    _install_rollback_hook(session)
    current_tx = session.get_transaction()
    if current_tx is None or not current_tx.is_active:
        raise TaskError(
            "task_guard_rejected",
            "plan execution locking requires an active transaction",
            context={"task_id": task_id},
        )
    nested_txs, nested_tx_ids = _collect_nested_transactions(session)
    return PlanExecutionLock(
        task_id=task_id,
        plan=plan,
        step=target_step,
        steps=steps,
        binding=binding,
        _session=session,
        _transaction=current_tx,
        _connection=session.connection(),
        _db_tx_key=_read_db_tx_key(session),
        _nested_txs=nested_txs,
        _nested_tx_ids=nested_tx_ids,
        _token=_LOCK_TOKEN,
    )


def lock_plan_business_operation(
    session: Session,
    *,
    plan_lock: PlanExecutionLock,
) -> tuple[BusinessOperation | None, BusinessOperationTask | None]:
    """Lock the ``BusinessOperation`` scope associated with a locked plan step/task."""
    plan = plan_lock.plan
    step = plan_lock.step
    with session.no_autoflush:
        peek_link = session.scalar(
            select(BusinessOperationTask)
            .where(BusinessOperationTask.task_id == plan_lock.task_id)
            .execution_options(populate_existing=True)
        )
    if (
        step.operation_id is not None
        and peek_link is not None
        and peek_link.operation_id != step.operation_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task business operation does not match plan step operation",
            context={
                "task_id": plan_lock.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "expected_operation_id": step.operation_id,
                "actual_operation_id": peek_link.operation_id,
            },
        )
    target_op_id = (
        step.operation_id
        if step.operation_id is not None
        else (peek_link.operation_id if peek_link is not None else None)
    )
    if target_op_id is None:
        return None, None
    try:
        locked_op, _siblings, _parent = lock_business_operation_scope(
            session,
            company_id=plan.company_id,
            operation_id=target_op_id,
            include_parent=False,
        )
    except PlanError as exc:
        raise TaskError(
            "grant_scope_mismatch",
            str(exc),
            context={"reason": exc.reason_code, **exc.context},
        ) from exc
    link = session.scalar(
        select(BusinessOperationTask)
        .where(BusinessOperationTask.task_id == plan_lock.task_id)
        .execution_options(populate_existing=True)
    )
    return locked_op, link


def lock_plan_business_operation_context(
    session: Session,
    *,
    plan_lock: PlanExecutionLock,
) -> PlanBusinessOperationLock:
    """Lock ``BusinessOperation`` for a locked plan task and return a tx-bound proof.

    Must be called AFTER :func:`lock_plan_execution` and BEFORE locking
    ``AuthorizationSource``, ``Task``, or ``TaskLease``.
    """
    validated = validate_plan_execution_lock(
        session, plan_lock, task_id=plan_lock.task_id
    )
    locked_op, link = lock_plan_business_operation(
        session, plan_lock=validated
    )
    current_tx = session.get_transaction()
    if current_tx is None or not current_tx.is_active:
        raise TaskError(
            "task_guard_rejected",
            "plan business operation locking requires an active transaction",
            context={"task_id": validated.task_id},
        )
    nested_txs, nested_tx_ids = _collect_nested_transactions(session)
    return PlanBusinessOperationLock(
        plan_lock=validated,
        operation=locked_op,
        link=link,
        _session=session,
        _transaction=current_tx,
        _connection=session.connection(),
        _db_tx_key=_read_db_tx_key(session),
        _nested_txs=nested_txs,
        _nested_tx_ids=nested_tx_ids,
        _token=_LOCK_TOKEN,
    )


def validate_plan_business_operation_lock(
    session: Session,
    op_lock: Any,
    *,
    plan_lock: PlanExecutionLock,
    task_id: str,
) -> tuple[BusinessOperation | None, BusinessOperationTask | None]:
    """Validate a passed ``PlanBusinessOperationLock`` without acquiring any new locks."""
    if (
        type(op_lock) is not PlanBusinessOperationLock
        or op_lock._token is not _LOCK_TOKEN
    ):
        raise TaskError(
            "task_guard_rejected",
            "invalid plan business operation lock context",
            context={"reason": "invalid_plan_op_lock_context", "task_id": task_id},
        )
    if op_lock.plan_lock is not plan_lock:
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock is not bound to this plan lock",
            context={"reason": "plan_op_lock_plan_mismatch", "task_id": task_id},
        )
    if op_lock._session is not session or not session.in_transaction():
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock is bound to a different session or inactive transaction",
            context={"reason": "plan_op_lock_session_mismatch", "task_id": task_id},
        )
    current_tx = session.get_transaction()
    if (
        current_tx is None
        or current_tx is not op_lock._transaction
        or not current_tx.is_active
    ):
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock is no longer bound to the active transaction",
            context={"reason": "plan_op_lock_transaction_mismatch", "task_id": task_id},
        )
    rolled_back: set[int] = session.info.get(_ROLLED_BACK_TX_IDS_KEY) or set()
    if any(tx_id in rolled_back for tx_id in op_lock._nested_tx_ids):
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock savepoint was rolled back",
            context={"reason": "plan_op_lock_savepoint_rolled_back", "task_id": task_id},
        )
    if session.connection() is not op_lock._connection:
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock connection changed",
            context={"reason": "plan_op_lock_connection_mismatch", "task_id": task_id},
        )
    if _read_db_tx_key(session) != op_lock._db_tx_key:
        raise TaskError(
            "task_guard_rejected",
            "plan business operation lock database transaction changed",
            context={"reason": "plan_op_lock_db_tx_mismatch", "task_id": task_id},
        )

    if op_lock.operation is None:
        if plan_lock.step.operation_id is not None:
            raise TaskError(
                "grant_scope_mismatch",
                "missing locked business operation for plan step",
                context={"task_id": task_id, "step_id": plan_lock.step.step_id},
            )
        with session.no_autoflush:
            unexpected_link = session.scalar(
                select(BusinessOperationTask.id)
                .where(BusinessOperationTask.task_id == task_id)
                .limit(1)
            )
        if unexpected_link is not None:
            raise TaskError(
                "grant_scope_mismatch",
                "business operation link appeared after plan lock context",
                context={"task_id": task_id},
            )
        return None, None

    if op_lock.link is None:
        raise TaskError(
            "grant_scope_mismatch",
            "locked business operation is missing task link",
            context={"task_id": task_id},
        )
    fresh_op = session.scalar(
        select(BusinessOperation)
        .where(BusinessOperation.id == op_lock.operation.id)
        .execution_options(populate_existing=True)
    )
    if (
        fresh_op is None
        or fresh_op.operation_id != op_lock.operation.operation_id
        or fresh_op.company_id != plan_lock.plan.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "locked business operation disappeared or mismatched",
            context={"task_id": task_id},
        )
    fresh_link = session.scalar(
        select(BusinessOperationTask)
        .where(BusinessOperationTask.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    if (
        fresh_link is None
        or fresh_link.id != op_lock.link.id
        or fresh_link.operation_id != fresh_op.id
        or fresh_link.company_id != plan_lock.plan.company_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "locked business operation task link changed or disappeared",
            context={"task_id": task_id},
        )
    return fresh_op, fresh_link


def assert_plan_ready(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    now: datetime | None = None,
) -> None:
    """Validate active revision, input revision, clarifications, deps, budget, runtime, and deadline.

    Caller must already hold row locks on ``plan`` and all ``plan_steps`` of
    this revision.  Reads ``requests`` and ``clarification_questions`` without
    row locks so callers never invert ``HubRequest -> Plan`` lock order.
    Raises :class:`TaskError` when execution is not permitted or any
    budget/time limit is exhausted.
    """
    if (
        step.plan_row_id != plan.id
        or step.company_id != plan.company_id
        or step.request_id != plan.request_id
        or step.plan_id != plan.plan_id
        or step.revision != plan.revision
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan step does not belong to plan revision",
            context={"plan_id": plan.plan_id, "revision": plan.revision, "step_id": step.step_id},
        )
    if plan.revision_state != "active":
        raise TaskError(
            "decision_revision_stale",
            "plan revision is not active",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "revision_state": plan.revision_state,
            },
        )
    higher_revision = session.scalar(
        select(func.max(Plan.revision)).where(
            Plan.request_id == plan.request_id,
            Plan.revision > plan.revision,
        )
    )
    if higher_revision is not None:
        raise TaskError(
            "decision_revision_stale",
            "a newer plan revision exists for this request",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "newer_revision": int(higher_revision),
                "step_id": step.step_id,
                "reason": "higher_revision_exists",
            },
        )
    if plan.status in PLAN_TERMINAL_STATUSES:
        raise TaskError(
            "task_terminal_state_immutable",
            "plan is already in a terminal status",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "status": plan.status,
            },
        )

    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == plan.request_id)
        .execution_options(populate_existing=True)
    )
    if (
        req is None
        or req.company_id != plan.company_id
        or req.requester_principal_id != plan.requester_principal_id
        or req.requester_employee_id != plan.requester_employee_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan request identity is inconsistent",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
            },
        )
    # A durably cancelled request must never schedule again.  Only the
    # explicit cancel marker blocks here: the coarse per-task statuses
    # ("completed" after one step, "failed" after a retriable step) stay
    # dispatchable while the revision itself remains active.
    if req.status == "cancelled":
        raise TaskError(
            "task_terminal_state_immutable",
            "the plan request has been durably cancelled",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "request_status": req.status,
                "reason": "request_cancelled",
            },
        )
    if plan.input_revision != req.input_revision:
        raise TaskError(
            "decision_revision_stale",
            "plan input_revision does not match current request input_revision",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "plan_input_revision": plan.input_revision,
                "request_input_revision": req.input_revision,
                "reason": "input_revision_mismatch",
            },
        )

    timestamp = _to_utc(now) if now is not None else _utcnow()
    pending_question_id = session.scalar(
        select(ClarificationQuestion.question_id)
        .where(
            ClarificationQuestion.company_id == plan.company_id,
            ClarificationQuestion.request_id == plan.request_id,
            ClarificationQuestion.scope == "plan",
            ClarificationQuestion.plan_revision == req.plan_revision,
            ClarificationQuestion.status == "pending",
            ClarificationQuestion.expires_at > timestamp,
        )
        .order_by(ClarificationQuestion.id.asc())
        .limit(1)
    )
    if pending_question_id is not None:
        raise TaskError(
            "required_input_missing",
            "an unresolved plan-level clarification blocks execution",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "question_id": pending_question_id,
                "request_plan_revision": req.plan_revision,
                "reason": "plan_clarification_pending",
            },
        )
    if plan.deadline_at is not None and timestamp >= _to_utc(plan.deadline_at):
        raise TaskError(
            "budget_exceeded",
            "plan deadline has passed",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "reason": "deadline_exceeded",
            },
        )

    earliest_activated = session.scalar(
        select(func.min(Plan.activated_at)).where(
            Plan.request_id == plan.request_id,
            Plan.activated_at.is_not(None),
        )
    )
    if earliest_activated is None:
        raise TaskError(
            "task_guard_rejected",
            "active plan revision has no activation timestamp",
            context={"plan_id": plan.plan_id, "revision": plan.revision},
        )
    elapsed = timestamp - _to_utc(earliest_activated)
    if elapsed >= timedelta(seconds=int(plan.budget_max_runtime_seconds)):
        raise TaskError(
            "budget_exceeded",
            "plan total runtime budget is exhausted",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "reason": "runtime_exhausted",
                "budget_max_runtime_seconds": int(plan.budget_max_runtime_seconds),
            },
        )

    deps = list(step.depends_on or ())
    if deps:
        dep_rows = {
            row.step_id: row
            for row in session.scalars(
                select(PlanStep)
                .where(
                    PlanStep.plan_row_id == plan.id,
                    PlanStep.step_id.in_(deps),
                )
                .execution_options(populate_existing=True)
            ).all()
        }
        for dep_step_id in deps:
            dep_step = dep_rows.get(dep_step_id)
            if dep_step is None or dep_step_id == step.step_id:
                raise TaskError(
                    "task_dependency_blocked",
                    "plan step dependency is missing or invalid",
                    context={
                        "plan_id": plan.plan_id,
                        "revision": plan.revision,
                        "step_id": step.step_id,
                        "blocked_by": dep_step_id,
                    },
                )
            dep_binding = session.scalar(
                select(PlanStepTask)
                .where(
                    PlanStepTask.step_row_id == dep_step.id,
                    PlanStepTask.binding_status == "active",
                )
                .execution_options(populate_existing=True)
            )
            if dep_binding is None:
                raise TaskError(
                    "task_dependency_blocked",
                    "plan step dependency has no active task binding",
                    context={
                        "plan_id": plan.plan_id,
                        "revision": plan.revision,
                        "step_id": step.step_id,
                        "blocked_by": dep_step_id,
                    },
                )
            # Unlocked fresh read: ``succeeded`` is terminal and immutable,
            # avoiding AB-BA deadlocks across sibling task rows.
            dep_task = session.execute(
                select(Task.state, Task.company_id)
                .where(Task.task_id == dep_binding.task_id)
                .execution_options(populate_existing=True)
            ).one_or_none()
            if (
                dep_task is None
                or dep_task.company_id != plan.company_id
                or dep_task.state != "succeeded"
            ):
                raise TaskError(
                    "task_dependency_blocked",
                    "plan step dependency has not succeeded",
                    context={
                        "plan_id": plan.plan_id,
                        "revision": plan.revision,
                        "step_id": step.step_id,
                        "blocked_by": dep_step_id,
                        "dependency_task_id": dep_binding.task_id,
                        "dependency_state": dep_task.state if dep_task is not None else None,
                    },
                )

    used_calls_raw, used_cost_raw = session.execute(
        select(
            func.count(PlanBudgetLedger.id),
            func.coalesce(func.sum(PlanBudgetLedger.cost_units), 0),
        ).where(PlanBudgetLedger.request_id == plan.request_id)
    ).one()
    used_calls = int(used_calls_raw or 0)
    used_cost = Decimal(str(used_cost_raw or 0))
    if used_calls + 1 > int(plan.budget_max_calls):
        raise TaskError(
            "budget_exceeded",
            "plan cumulative call budget is exhausted",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "reason": "calls_exhausted",
                "used_calls": used_calls,
                "budget_max_calls": int(plan.budget_max_calls),
            },
        )
    step_cost = Decimal(str(step.estimated_cost_units))
    if plan.budget_max_cost_units is not None:
        max_cost = Decimal(str(plan.budget_max_cost_units))
        if used_cost + step_cost > max_cost:
            raise TaskError(
                "budget_exceeded",
                "plan cumulative cost budget is exhausted",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                    "reason": "cost_exhausted",
                    "used_cost_units": str(used_cost),
                    "step_cost_units": str(step_cost),
                    "budget_max_cost_units": str(max_cost),
                },
            )


def _refresh_locked_plan_objects(
    session: Session, plan_lock: PlanExecutionLock
) -> tuple[Plan, PlanStep, PlanStepTask]:
    plan = session.scalar(
        select(Plan)
        .where(Plan.id == plan_lock.plan.id)
        .execution_options(populate_existing=True)
    )
    step = session.scalar(
        select(PlanStep)
        .where(PlanStep.id == plan_lock.step.id)
        .execution_options(populate_existing=True)
    )
    binding = session.scalar(
        select(PlanStepTask)
        .where(PlanStepTask.task_id == plan_lock.task_id)
        .execution_options(populate_existing=True)
    )
    if plan is None or step is None or binding is None:
        raise TaskError(
            "task_guard_rejected",
            "plan execution binding disappeared",
            context={"task_id": plan_lock.task_id},
        )
    if (
        binding.id != plan_lock.binding.id
        or binding.company_id != plan.company_id
        or binding.request_id != plan.request_id
        or binding.plan_row_id != plan.id
        or binding.plan_id != plan.plan_id
        or binding.revision != plan.revision
        or binding.step_row_id != step.id
        or binding.step_id != step.step_id
        or binding.call_role != step.call_role
        or binding.binding_status != "active"
    ):
        raise TaskError(
            "grant_revoked",
            "plan step task binding is invalid or no longer active",
            context={
                "task_id": plan_lock.task_id,
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
                "binding_status": binding.binding_status,
            },
        )
    return plan, step, binding


def _verify_live_catalog(
    session: Session, *, plan: Plan, step: PlanStep
) -> None:
    svc = session.scalar(
        select(DispatchService)
        .where(DispatchService.id == step.service_id)
        .execution_options(populate_existing=True)
    )
    if (
        svc is None
        or svc.service_key != step.service_key
        or svc.lifecycle_status != "PUBLISHED"
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "plan step dispatch service is unavailable or changed",
            context={
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "service_key": step.service_key,
            },
        )
    svc_company = session.scalar(
        select(DispatchServiceCompany.company_id).where(
            DispatchServiceCompany.service_id == svc.id,
            DispatchServiceCompany.company_id == plan.company_id,
        )
    )
    if svc_company is None:
        raise TaskError(
            "tool_contract_mismatch",
            "plan step dispatch service is not applicable to plan company",
            context={"plan_id": plan.plan_id, "step_id": step.step_id},
        )
    cap = session.scalar(
        select(DispatchCapability)
        .where(DispatchCapability.id == step.capability_id)
        .execution_options(populate_existing=True)
    )
    if (
        cap is None
        or cap.service_id != svc.id
        or cap.tool_contract_id != step.tool_contract_id
        or cap.tool_contract_version != step.tool_contract_version
        or cap.lifecycle_status != "PUBLISHED"
        or not tool_contract_hash_matches(
            cap.tool_contract_hash, step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "plan step capability contract is unavailable or drifted",
            context={
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "tool_contract_id": step.tool_contract_id,
                "tool_contract_version": step.tool_contract_version,
            },
        )
    cap_company = session.scalar(
        select(DispatchCapabilityCompany.company_id).where(
            DispatchCapabilityCompany.capability_id == cap.id,
            DispatchCapabilityCompany.company_id == plan.company_id,
        )
    )
    if cap_company is None:
        raise TaskError(
            "tool_contract_mismatch",
            "plan step capability is not applicable to plan company",
            context={"plan_id": plan.plan_id, "step_id": step.step_id},
        )


def _canonical_resource_scope_hash(
    raw_scope: Any,
    *,
    task_id: str,
    plan_id: str,
    step_id: str,
    label: str,
) -> str:
    """Validate and canonically hash a resource scope across P4-1 and B2 shapes.

    B2 omits empty ``resource_ids`` / ``exclude_resource_ids`` and preserves
    config order in ``data_classifications``, while P4-1 stores explicit empty
    lists with sorted arrays.  Both must validate as concrete scopes and match
    identically once normalized through :func:`validate_resource_scope`.
    """
    if not isinstance(raw_scope, Mapping):
        raise TaskError(
            "resource_scope_denied",
            f"{label} resource_scope must be a mapping",
            context={"task_id": task_id, "plan_id": plan_id, "step_id": step_id},
        )
    try:
        normalized = validate_resource_scope(raw_scope, require_concrete=True)
    except PolicyError as exc:
        raise TaskError(
            "resource_scope_denied",
            f"{label} resource_scope is invalid: {exc.reason_code}",
            context={
                "task_id": task_id,
                "plan_id": plan_id,
                "step_id": step_id,
                "reason": exc.reason_code,
            },
        ) from exc
    canonical = {
        "scope_type": normalized["scope_type"],
        "resource_ids": sorted(normalized["resource_ids"]),
        "connector_ids": sorted(normalized["connector_ids"]),
        "exclude_resource_ids": sorted(normalized["exclude_resource_ids"]),
        "data_classifications": sorted(normalized["data_classifications"]),
    }
    return payload_hash(canonical)


def _resolve_online_handoff(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
) -> tuple[Any, str] | None:
    """Return ``(handoff, slot_phase)`` when ``task`` belongs to an OnlineHandoff.

    Fails closed if multiple handoffs bind the task, if the task matches
    ambiguous or mismatched slots, if another handoff owns the step, or if a
    bare task carries spoofed B2/handoff markers without a persisted binding.
    """
    from app.plans.models import OnlineHandoff

    task_handoffs = list(
        session.scalars(
            select(OnlineHandoff)
            .where(
                or_(
                    OnlineHandoff.task_id == task.task_id,
                    OnlineHandoff.preview_task_id == task.task_id,
                    OnlineHandoff.readback_task_id == task.task_id,
                )
            )
            .execution_options(populate_existing=True)
        ).all()
    )
    if len(task_handoffs) > 1:
        raise TaskError(
            "grant_scope_mismatch",
            "task is bound to multiple online handoffs",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    if len(task_handoffs) == 1:
        handoff = task_handoffs[0]
        if (
            handoff.company_id != plan.company_id
            or handoff.request_id != plan.request_id
            or handoff.plan_row_id != plan.id
            or handoff.plan_id != plan.plan_id
            or handoff.revision != plan.revision
            or handoff.requester_principal_id != plan.requester_principal_id
            or handoff.employee_id != plan.requester_employee_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "online handoff identity does not match bound plan",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                },
            )
        matched_slots: list[tuple[str, int | None, str]] = []
        if handoff.preview_task_id == task.task_id:
            matched_slots.append(("preview", handoff.preview_step_row_id, "preview"))
        if handoff.task_id == task.task_id:
            matched_slots.append(("write", handoff.step_row_id, "primary_write"))
        if handoff.readback_task_id == task.task_id:
            matched_slots.append(
                ("readback", handoff.readback_step_row_id, "verify_readback")
            )
        if len(matched_slots) != 1:
            raise TaskError(
                "grant_scope_mismatch",
                "task matches ambiguous online handoff slots",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                },
            )
        slot_phase, expected_step_row_id, expected_call_role = matched_slots[0]
        if (
            expected_step_row_id is None
            or step.id != expected_step_row_id
            or step.call_role != expected_call_role
            or (slot_phase == "write" and step.step_id != handoff.step_id)
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "online handoff slot does not match bound plan step",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                    "phase": slot_phase,
                },
            )
        return handoff, slot_phase

    step_handoff_id = session.scalar(
        select(OnlineHandoff.handoff_id)
        .where(
            or_(
                OnlineHandoff.step_row_id == step.id,
                OnlineHandoff.preview_step_row_id == step.id,
                OnlineHandoff.readback_step_row_id == step.id,
            )
        )
        .limit(1)
    )
    if step_handoff_id is not None:
        raise TaskError(
            "grant_scope_mismatch",
            "task is not bound to the plan step online handoff",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "handoff_id": step_handoff_id,
            },
        )
    task_result = task.result if isinstance(task.result, Mapping) else {}
    if (
        task_result.get("handoff_id") is not None
        or task_result.get("online_handoff") is not None
        or task_result.get("boundary") == "b2_pep"
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff metadata present without a bound OnlineHandoff record",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    return None


def _verify_online_handoff_payload(
    *,
    task: Task,
    plan: Plan,
    step: PlanStep,
    handoff: Any,
    slot_phase: str,
    expected_capability: str,
    expected_scope_hash: str,
    payload_hash_value: str | None,
) -> str:
    """Recompute and verify the raw B2 task payload and hash without altering it."""
    raw_payload = task.payload
    if not isinstance(raw_payload, Mapping):
        raise TaskError(
            "payload_hash_mismatch",
            "online handoff task payload must be a mapping",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    try:
        # A sealed row cannot be rehashed here. verify_online_execution
        # rebuilds the complete payload from the authorized plan_state.
        expected_payload_hash = (
            task.payload_hash
            if is_sealed(task) and payload_intact(task)
            else payload_hash(dict(raw_payload))
        )
    except (TypeError, ValueError) as exc:
        raise TaskError(
            "payload_hash_mismatch",
            "online handoff task payload is not canonically serializable",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        ) from exc
    if (
        task.payload_hash != expected_payload_hash
        or (
            payload_hash_value is not None
            and payload_hash_value != expected_payload_hash
        )
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "online handoff task payload hash mismatch",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    raw_args = raw_payload.get("arguments")
    if (
        raw_payload.get("tool_name") != step.action_id
        or raw_payload.get("capability") != expected_capability
        or not isinstance(raw_args, Mapping)
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "online handoff task payload does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "phase": slot_phase,
            },
        )
    if slot_phase == "write":
        if (
            raw_payload.get("tool_name") != handoff.tool_name
            or raw_payload.get("confirm") is not True
            or raw_args.get("confirm") is not True
            or not handoff.payload_hash
            or handoff.payload_hash != expected_payload_hash
        ):
            raise TaskError(
                "payload_hash_mismatch",
                "online handoff write payload does not match bound handoff",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                },
            )
        if "resource_scope" in raw_payload:
            payload_scope_hash = _canonical_resource_scope_hash(
                raw_payload["resource_scope"],
                task_id=task.task_id,
                plan_id=plan.plan_id,
                step_id=step.step_id,
                label="task payload",
            )
            if payload_scope_hash != expected_scope_hash:
                raise TaskError(
                    "resource_scope_denied",
                    "online handoff payload resource_scope does not match bound plan step",
                    context={
                        "task_id": task.task_id,
                        "plan_id": plan.plan_id,
                        "step_id": step.step_id,
                    },
                )
    else:
        if slot_phase == "preview" and raw_payload.get("tool_name") != handoff.tool_name:
            raise TaskError(
                "payload_hash_mismatch",
                "online handoff preview tool_name does not match bound handoff",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                },
            )
        if raw_args.get("confirm") is True:
            raise TaskError(
                "payload_hash_mismatch",
                "read or preview online handoff call must not set confirm=true",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "phase": slot_phase,
                },
            )
    return expected_payload_hash


def _verify_business_operation_and_writer(
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
    business_operation: BusinessOperation | None,
    business_operation_link: BusinessOperationTask | None,
    business_content: Mapping[str, Any],
) -> None:
    """Verify business operation linkage, active writer slot, and fingerprint."""
    if step.operation_id is not None:
        if (
            business_operation is None
            or business_operation_link is None
            or business_operation.id != step.operation_id
            or business_operation_link.operation_id != step.operation_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task is missing the bound plan step business operation",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )
        if (
            business_operation.company_id != plan.company_id
            or business_operation.service_id != step.service_id
            or business_operation.operation_key != step.operation_key
            or business_operation.operation_fingerprint != step.operation_fingerprint
            or business_operation_link.company_id != plan.company_id
            or business_operation_link.call_role != step.call_role
            or (
                business_operation_link.request_id is not None
                and business_operation_link.request_id != plan.request_id
            )
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "business operation binding does not match plan step",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )
    elif business_operation is not None or business_operation_link is not None:
        if (
            business_operation is None
            or business_operation_link is None
            or business_operation_link.operation_id != business_operation.id
            or business_operation.company_id != plan.company_id
            or business_operation.service_id != step.service_id
            or business_operation_link.company_id != plan.company_id
            or business_operation_link.call_role != step.call_role
            or (
                business_operation_link.request_id is not None
                and business_operation_link.request_id != plan.request_id
            )
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task business operation link is inconsistent with plan step",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )

    if business_operation is not None and step.call_role in SIDE_EFFECT_CALL_ROLES:
        if (
            business_operation.status != "in_flight"
            or business_operation.active_writer_task_id != task.task_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task does not hold the active in-flight business operation writer slot",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "operation_status": business_operation.status,
                },
            )
        try:
            _cleaned, live_fp = canonical_operation_fingerprint(business_content)
        except PlanError as exc:
            raise TaskError(
                "payload_hash_mismatch",
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc
        if live_fp != business_operation.operation_fingerprint:
            raise TaskError(
                "payload_hash_mismatch",
                "business_content fingerprint does not match locked business operation",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )


def verify_plan_execution(
    session: Session,
    *,
    plan_lock: PlanExecutionLock,
    task: Task,
    actor: GovernancePrincipal | None = None,
    business_operation: BusinessOperation | None = None,
    business_operation_link: BusinessOperationTask | None = None,
    capability: str | None = None,
    payload_hash_value: str | None = None,
    resource_scope: Mapping[str, Any] | None = None,
    tool_contract_id: str | None = None,
    tool_contract_version: str | None = None,
    tool_contract_hash: str | None = None,
    now: datetime | None = None,
) -> VerifiedPlanExecution:
    """Verify every binding, identity, contract, writer, payload, revision, dep, and budget."""
    validated = validate_plan_execution_lock(session, plan_lock, task_id=task.task_id)
    plan, step, _binding = _refresh_locked_plan_objects(session, validated)

    # Organization and request attribution checks (require exact input_revision match).
    if task.company_id is None or task.company_id != plan.company_id:
        raise TaskError(
            "grant_scope_mismatch",
            "task company does not match plan company",
            context={"task_id": task.task_id, "plan_id": plan.plan_id},
        )
    if actor is not None and actor.company_id != plan.company_id:
        raise TaskError(
            "grant_scope_mismatch",
            "actor company does not match plan company",
            context={"task_id": task.task_id, "plan_id": plan.plan_id},
        )
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == plan.request_id)
        .execution_options(populate_existing=True)
    )
    if (
        req is None
        or req.company_id != plan.company_id
        or req.requester_principal_id != plan.requester_principal_id
        or req.requester_employee_id != plan.requester_employee_id
        or plan.input_revision != req.input_revision
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan request identity or input revision is inconsistent",
            context={"task_id": task.task_id, "plan_id": plan.plan_id},
        )

    # Identity checks: prevent requester / owner substitution.
    if (
        task.requester_principal_id != plan.requester_principal_id
        or task.requester_employee_id != plan.requester_employee_id
        or task.owner_principal_id != plan.owner_principal_id
        or task.owner_employee_id != plan.owner_employee_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task identity does not match bound plan",
            context={"task_id": task.task_id, "plan_id": plan.plan_id},
        )

    # Contract & capability checks (task binding + caller args + live catalog).
    expected_capability = f"{step.tool_contract_id}@{step.tool_contract_version}"
    task_caps = list(task.requested_capabilities or ())
    if task_caps != [expected_capability]:
        raise TaskError(
            "tool_contract_mismatch",
            "task capability does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    if capability is not None and capability != expected_capability:
        raise TaskError(
            "tool_contract_mismatch",
            "requested capability does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    stored_contract = task_contract_binding(task)
    if (
        stored_contract is None
        or stored_contract.get("service_key") != step.service_key
        or stored_contract.get("tool_contract_id") != step.tool_contract_id
        or stored_contract.get("tool_contract_version") != step.tool_contract_version
        or not tool_contract_hash_matches(
            stored_contract.get("tool_contract_hash"), step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "task contract binding does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    if tool_contract_id is not None and tool_contract_id != step.tool_contract_id:
        raise TaskError(
            "tool_contract_mismatch",
            "requested tool_contract_id does not match bound plan step",
            context={"field": "tool_contract_id", "plan_id": plan.plan_id},
        )
    if (
        tool_contract_version is not None
        and tool_contract_version != step.tool_contract_version
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "requested tool_contract_version does not match bound plan step",
            context={"field": "tool_contract_version", "plan_id": plan.plan_id},
        )
    if tool_contract_hash is not None and not tool_contract_hash_matches(
        tool_contract_hash, step.tool_contract_hash
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "requested tool_contract_hash does not match bound plan step",
            context={"field": "tool_contract_hash", "plan_id": plan.plan_id},
        )
    _verify_live_catalog(session, plan=plan, step=step)

    # Resource scope checks (minimal semantic compatibility between P4-1
    # normalized scopes and B2 scopes that omit empty arrays / preserve order).
    expected_scope_hash = _canonical_resource_scope_hash(
        step.resource_scope,
        task_id=task.task_id,
        plan_id=plan.plan_id,
        step_id=step.step_id,
        label="plan step",
    )
    if (
        _canonical_resource_scope_hash(
            task.resource_scope,
            task_id=task.task_id,
            plan_id=plan.plan_id,
            step_id=step.step_id,
            label="task",
        )
        != expected_scope_hash
    ):
        raise TaskError(
            "resource_scope_denied",
            "task resource_scope does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    if (
        resource_scope is not None
        and _canonical_resource_scope_hash(
            resource_scope,
            task_id=task.task_id,
            plan_id=plan.plan_id,
            step_id=step.step_id,
            label="requested",
        )
        != expected_scope_hash
    ):
        raise TaskError(
            "resource_scope_denied",
            "requested resource_scope does not match bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )

    # OnlineHandoff branch (P4-3 / #202): keep B2's raw payload/hash intact
    # while requiring an authorized handoff context, exact slot/business
    # binding, writer eligibility, fresh raw payload hash, and remaining budget.
    online_match = _resolve_online_handoff(
        session, plan=plan, step=step, task=task
    )
    if online_match is not None:
        handoff, slot_phase = online_match
        if task.dispatch_mode != "online":
            raise TaskError(
                "execution_mode_mismatch",
                "online handoff task must use online dispatch_mode",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "dispatch_mode": task.dispatch_mode,
                },
            )
        if actor is None:
            raise TaskError(
                "task_unauthorized_actor",
                "actor is required to verify online handoff execution",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )
        if (
            slot_phase == "write"
            and (step.operation_id is None or step.operation_id != handoff.operation_id)
        ) or (
            slot_phase == "preview"
            and step.operation_id is not None
            and step.operation_id != handoff.operation_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "online handoff operation does not match plan step",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                    "handoff_id": handoff.handoff_id,
                },
            )

        from app.plans.handoffs import verify_online_execution

        raw_business_args = verify_online_execution(
            session,
            actor=actor,
            plan=plan,
            step=step,
            task=task,
            payload_hash_value=payload_hash_value,
            now=now,
        )
        if not isinstance(raw_business_args, Mapping):
            raise TaskError(
                "payload_hash_mismatch",
                "verify_online_execution returned an invalid business arguments mapping",
                context={
                    "task_id": task.task_id,
                    "plan_id": plan.plan_id,
                    "step_id": step.step_id,
                },
            )
        business_content = copy.deepcopy(dict(raw_business_args))
        expected_payload_hash = _verify_online_handoff_payload(
            task=task,
            plan=plan,
            step=step,
            handoff=handoff,
            slot_phase=slot_phase,
            expected_capability=expected_capability,
            expected_scope_hash=expected_scope_hash,
            payload_hash_value=payload_hash_value,
        )
        _verify_business_operation_and_writer(
            plan=plan,
            step=step,
            task=task,
            business_operation=business_operation,
            business_operation_link=business_operation_link,
            business_content=business_content,
        )
        assert_plan_ready(session, plan=plan, step=step, now=now)
        return VerifiedPlanExecution(
            plan_lock=validated,
            business_content=business_content,
            payload_hash=expected_payload_hash,
        )

    # Final envelope payload and full-envelope payload_hash checks (non-handoff).
    raw_payload = task.payload
    if (
        not isinstance(raw_payload, Mapping)
        or set(raw_payload.keys()) != {"business_content", "plan_context"}
        or not isinstance(raw_payload.get("business_content"), Mapping)
        or not isinstance(raw_payload.get("plan_context"), Mapping)
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the required plan envelope schema",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "reason": "plan_payload_invalid_envelope",
            },
        )
    raw_plan_ctx = raw_payload["plan_context"]
    raw_ctx_keys = set(raw_plan_ctx.keys())
    if raw_ctx_keys not in {
        _PLAN_CONTEXT_KEYS,
        _PLAN_CONTEXT_KEYS | {"step_outputs"},
    } or (
        "step_outputs" in raw_plan_ctx
        and (
            not isinstance(raw_plan_ctx["step_outputs"], list)
            or any(
                not isinstance(item, Mapping)
                for item in raw_plan_ctx["step_outputs"]
            )
        )
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the required plan envelope schema",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "reason": "plan_payload_invalid_envelope",
            },
        )
    _resolved_content, resolved_step_outputs, expected_envelope = (
        _resolve_plan_step_envelope(session, plan=plan, step=step)
    )
    expected_ctx_keys = (
        _PLAN_CONTEXT_KEYS | {"step_outputs"}
        if resolved_step_outputs
        else _PLAN_CONTEXT_KEYS
    )
    if raw_ctx_keys != expected_ctx_keys:
        raise TaskError(
            "payload_hash_mismatch",
            "task payload does not match the required plan envelope schema",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
                "reason": "plan_payload_invalid_envelope",
            },
        )
    expected_payload_hash = payload_hash(expected_envelope)
    actual_payload_hash = payload_hash(dict(raw_payload))
    if (
        actual_payload_hash != expected_payload_hash
        or task.payload_hash != expected_payload_hash
        or (
            payload_hash_value is not None
            and payload_hash_value != expected_payload_hash
        )
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "task payload or hash does not match the bound plan step",
            context={
                "task_id": task.task_id,
                "plan_id": plan.plan_id,
                "step_id": step.step_id,
            },
        )
    business_content = copy.deepcopy(dict(raw_payload["business_content"]))

    _verify_business_operation_and_writer(
        plan=plan,
        step=step,
        task=task,
        business_operation=business_operation,
        business_operation_link=business_operation_link,
        business_content=business_content,
    )

    assert_plan_ready(session, plan=plan, step=step, now=now)
    return VerifiedPlanExecution(
        plan_lock=validated,
        business_content=business_content,
        payload_hash=expected_payload_hash,
    )


def validate_plan_call_id(call_id: str) -> None:
    """Validate that ``call_id`` matches ``plan_budget_ledger`` format rules."""
    if not isinstance(call_id, str) or not _CALL_ID_RE.fullmatch(call_id):
        raise TaskError(
            "required_input_missing",
            "call_id format is invalid for plan budget ledger",
            context={"field": "call_id"},
        )


def assert_plan_call_id_unused(session: Session, *, call_id: str) -> None:
    """Fail closed if ``call_id`` was already recorded in ``plan_budget_ledger``."""
    existing = session.scalar(
        select(PlanBudgetLedger.id)
        .where(PlanBudgetLedger.call_id == call_id)
        .limit(1)
    )
    if existing is not None:
        raise TaskError(
            "replay_detected",
            "call_id already recorded in plan budget ledger",
            context={"call_id": call_id},
        )


def record_plan_budget_call(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
    call_id: str,
    attempt: int,
    now: datetime | None = None,
) -> PlanBudgetLedger:
    """Insert one call intent into ``plan_budget_ledger`` (caller controls transaction)."""
    validate_plan_call_id(call_id)
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise TaskError(
            "task_attempt_missing",
            "plan budget ledger requires attempt >= 1",
            context={"task_id": task.task_id, "attempt": attempt},
        )
    entry = PlanBudgetLedger(
        call_id=call_id,
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task.task_id,
        call_role=step.call_role,
        attempt=attempt,
        cost_units=Decimal(str(step.estimated_cost_units)),
        recorded_at=_to_utc(now) if now is not None else _utcnow(),
    )
    session.add(entry)
    session.flush()
    return entry


def translate_plan_ledger_error(
    exc: Exception,
    *,
    call_id: str,
    plan: Plan,
    step: PlanStep,
) -> TaskError | None:
    """Map known ``plan_budget_ledger`` constraint/trigger failures to ``TaskError``."""
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    msg = str(orig or exc).lower()
    if isinstance(exc, IntegrityError) and (
        sqlstate == "23505"
        or "uq_plan_budget_ledger_call_id" in msg
        or ("call_id" in msg and "unique" in msg)
    ):
        return TaskError(
            "replay_detected",
            "call_id already recorded in plan budget ledger",
            context={
                "call_id": call_id,
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
            },
        )
    if isinstance(exc, DBAPIError):
        if (
            "plan cumulative call budget exceeded" in msg
            or "plan cumulative cost budget exceeded" in msg
        ):
            return TaskError(
                "budget_exceeded",
                str(orig or exc),
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
        if (
            "plan_budget_ledger requires active plan revision" in msg
            or "plan_budget_ledger requires an active matching plan_step_tasks binding"
            in msg
        ):
            return TaskError(
                "decision_revision_stale",
                str(orig or exc),
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                },
            )
    return None
