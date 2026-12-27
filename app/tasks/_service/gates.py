"""Task confirmation and business approval gate operations."""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.pdp import DEFAULT_POLICY_SET_ID, EvaluationRequest, evaluate
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    get_active,
    parse_policy_document,
    payload_hash,
)
from app.governance.principal import GovernancePrincipal, resolve_principal
from app.tasks.auth_source import is_task_auth_source_live
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import ConfirmationError, OwnerError, TaskError, TaskStateConflict
from app.tasks.models import Task, TaskConfirmation
from app.tasks.state_machine import is_terminal
from app.workflow.models import ApprovalStep, WorkflowInstance
from app.workflow.service import StepAlreadyDecidedError, record_decision
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _approval_document,
    _approver_has_live_business_authority,
    _approver_is_independent,
    _base_context,
    _confirmation_document,
    _confirmation_row,
    _decision_record,
    _has_committed_call_intent_for_pending_dispatch,
    _has_consumed_confirmation,
    _has_open_attempt,
    _invalidate_grant,
    _live_approval_ref,
    _task_dual_gate_order,
)
from app.tasks._service.core import (
    APPROVAL_MAX_TTL_SECONDS,
    APPROVAL_TTL_SECONDS,
    CONFIRMATION_MAX_TTL_SECONDS,
    CONFIRMATION_TTL_SECONDS,
    _EVIDENCE_NEVER_STARTED,
    _audit,
    _deny_company_scope,
    _is_privileged,
    _load_task,
    _load_task_scope_in_lock_order,
    _new_id,
    _preview_transition,
    _reject_terminal,
    _release_task_leases,
    _require_actor,
    _require_human,
    _require_task_authority,
    _rfc3339,
    _run_transition,
    _to_utc,
    _utcnow,
)
from app.tasks._service.evaluation import _apply_decision, web_channel_binding_for_task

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
        if exc.reason_code == "task_confirmation_expired":
            # Under v2.x+ (approve_then_confirm), natural confirmation
            # expiration does NOT deny via T16: keep the task in
            # awaiting_confirmation so the caller can safely reissue a fresh
            # confirmation without extending approval TTL or resetting budget.
            try:
                gate_order = _task_dual_gate_order(session, task)
            except TaskError:
                gate_order = None
            if gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
                task.confirmation_ref = _confirmation_document(row)
                session.flush()
                raise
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
            _run_transition(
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
    # Fail closed if the task's bound policy version is missing/retired.
    _task_dual_gate_order(session, task)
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
        _run_transition(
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
    # Fail closed if the task's bound policy version is missing/retired.
    _task_dual_gate_order(session, task)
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


def reject_confirmation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    confirmation_id: str,
    reason: str | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Actively reject a pending confirmation and deny the task (T16).

    Unlike natural confirmation expiration under ``approve_then_confirm``
    (which preserves ``awaiting_confirmation`` for safe re-sign), an explicit
    user rejection always takes T16 (``confirmation.rejected -> denied``).
    """
    timestamp = now or _utcnow()
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    if (
        task.company_id is None
        or actor.company_id is None
        or actor.company_id != task.company_id
    ):
        _deny_company_scope(
            session,
            actor,
            task,
            operation="reject_confirmation",
            reason=(
                "company_scope_missing"
                if task.company_id is None
                else "company_scope_mismatch"
            ),
            message="confirmation actor must belong to the task company",
        )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id,
            expected=expected_revision,
            actual=task.state_revision,
        )
    if task.state != "awaiting_confirmation":
        raise TaskError(
            "task_invalid_transition",
            "confirmation rejection is only allowed in awaiting_confirmation",
            context={"state": task.state},
        )
    if not _confirmer_authorized(actor, task):
        raise ConfirmationError(
            "task_confirmation_actor_invalid",
            "only the requester or accountable owner may reject confirmation",
            context={"actor": actor.principal_id},
        )
    row = _confirmation_for_task(session, task, confirmation_id)
    if row.status == "consumed":
        raise ConfirmationError(
            "replay_detected",
            "a consumed confirmation cannot be rejected",
            context={"confirmation_id": confirmation_id},
        )
    if row.status == "satisfied":
        raise TaskError(
            "task_invalid_transition",
            "a satisfied confirmation cannot be rejected",
            context={"confirmation_id": confirmation_id},
        )
    if row.status == "expired":
        raise ConfirmationError(
            "task_confirmation_expired",
            "an expired confirmation link cannot reject the task",
            context={"confirmation_id": confirmation_id},
        )
    if row.status == "rejected":
        raise ConfirmationError(
            "confirmation_missing",
            "this confirmation was already rejected",
            context={"confirmation_id": confirmation_id},
        )
    if row.status != "pending":
        raise ConfirmationError(
            "confirmation_missing",
            f"confirmation is {row.status}, not pending",
            context={"confirmation_id": confirmation_id, "status": row.status},
        )
    if _to_utc(row.expires_at) <= timestamp:  # type: ignore[operator]
        row.status = "expired"
        session.flush()
        raise ConfirmationError(
            "task_confirmation_expired",
            "an expired confirmation link cannot reject the task",
            context={"confirmation_id": confirmation_id},
        )
    if row.payload_hash != task.payload_hash:
        raise ConfirmationError(
            "payload_hash_mismatch",
            "the confirmation payload hash no longer matches the task",
            context={"confirmation_id": confirmation_id},
        )
    row.status = "rejected"
    task.confirmation_ref = _confirmation_document(row)
    session.flush()
    ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        confirmation_invalid=True,
    )
    _run_transition(
        session,
        task,
        actor,
        event="confirmation.rejected",
        target="denied",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code=reason or "confirmation_missing",
        now=timestamp,
    )
    task.stop_confirmed = True
    task.result = {
        **dict(task.result or {}),
        "outcome": "none",
        "stop_confirmed": True,
        "stop_evidence_refs": [_EVIDENCE_NEVER_STARTED],
    }
    session.flush()
    _audit(
        session,
        actor=actor,
        action="task.confirmation.rejected",
        task=task,
        details={
            "confirmation_id": row.confirmation_id,
            "reason": reason or "confirmation_missing",
        },
    )
    return task


def reissue_confirmation(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    purpose: str = "high_impact_action",
    ttl_seconds: int = CONFIRMATION_TTL_SECONDS,
    channel_binding: Mapping[str, Any] | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> TaskConfirmation:
    """Safely reissue a confirmation after natural expiration (Phase 3 / P3-1).

    Allowed only under ``approve_then_confirm`` (v2.x+) policies when:
    * the task is in ``awaiting_confirmation`` or ``queued`` (never dispatched,
      running, verifying, unknown, cancel_requested, or terminal);
    * no open attempt, no committed/in-flight call intent, and no consumed
      confirmation exist (compatible with T65 retry-requeued ``attempt >= 1``);
    * the task deadline has not passed (never resets deadline or budget);
    * live approval (when required) is still valid without extending its TTL.

    From ``queued``, locks in global DAG order
    (``BusinessOperation -> AuthorizationSource -> Task -> TaskLease``) and in
    the same transaction revokes the bound Grant (``task.grant_status =
    'revoked'``), releases all unreleased ``TaskLease`` rows, expires old
    confirmations, mints at most one fresh ``pending`` confirmation, and
    executes ``T74 (queued -> awaiting_confirmation)``.
    """
    _require_actor(actor)
    if ttl_seconds < 1 or ttl_seconds > CONFIRMATION_MAX_TTL_SECONDS:
        raise TaskError(
            "required_input_missing",
            "ttl_seconds is outside the allowed confirmation TTL",
            context={"field": "ttl_seconds", "max": CONFIRMATION_MAX_TTL_SECONDS},
        )

    task, _locked_op, _siblings = _load_task_scope_in_lock_order(
        session, task_id, now=now
    )
    # Sample clock AFTER acquiring BusinessOperation -> AuthorizationSource -> Task locks.
    timestamp = _to_utc(now) if now is not None else _utcnow()
    if task.company_id is None:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="reissue_confirmation",
            reason="company_scope_missing",
            message="isolated task cannot reissue a confirmation",
        )
    if actor.company_id is None or actor.company_id != task.company_id:
        _deny_company_scope(
            session,
            actor,
            task,
            operation="reissue_confirmation",
            reason="company_scope_mismatch",
            message="actor belongs to another company",
        )
    _require_confirmation_issuer(actor, task)
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id,
            expected=expected_revision,
            actual=task.state_revision,
        )
    if task.due_at is not None and _to_utc(task.due_at) <= timestamp:  # type: ignore[operator]
        raise TaskError(
            "task_deadline_exceeded",
            "task deadline has passed; confirmation cannot be reissued",
            context={"task_id": task.task_id},
        )
    if task.state in {"dispatched", "running", "verifying", "unknown"}:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "dispatched or unknown task must go through reconciliation, not confirmation re-sign",
            context={"task_id": task.task_id, "state": task.state},
        )
    if is_terminal(task.state) or task.state not in {
        "awaiting_confirmation",
        "queued",
    }:
        raise TaskError(
            "task_invalid_transition",
            f"confirmation re-sign is not allowed from state {task.state!r}",
            context={"task_id": task.task_id, "state": task.state},
        )

    gate_order = _task_dual_gate_order(session, task)
    if gate_order != DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
        raise TaskError(
            "policy_version_invalid",
            "confirmation re-sign is only enabled for approve_then_confirm policy versions",
            context={
                "task_id": task.task_id,
                "policy_version": task.policy_version,
                "dual_gate_order": gate_order,
            },
        )

    auth_live, auth_reason = is_task_auth_source_live(session, task, now=timestamp)
    if not auth_live:
        raise TaskError(
            "identity_unverified",
            "task authorization source is no longer valid",
            context={"task_id": task.task_id, "reason": auth_reason or "revoked"},
        )

    if _has_consumed_confirmation(session, task):
        raise ConfirmationError(
            "replay_detected",
            "consumed confirmation cannot be re-signed; reconcile instead",
            context={"task_id": task.task_id},
        )
    if _has_open_attempt(session, task):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "open execution attempt must be reconciled before any confirmation change",
            context={"task_id": task.task_id},
        )
    if _has_committed_call_intent_for_pending_dispatch(session, task):
        raise TaskError(
            "task_reconcile_evidence_missing",
            "committed or in-flight call intent detected; reconcile instead",
            context={"task_id": task.task_id},
        )

    # Re-verify confirmation requirement and approval validity WITHOUT extending approval TTL.
    record = _decision_record(session, task)
    constraints = dict(record.constraints) if record is not None else {}
    confirmation_required = bool(constraints.get("required_confirmation")) or (
        task.decision_type == "needs_confirmation"
    )
    approval_required = bool(constraints.get("required_approval"))
    if task.policy_set_id and task.policy_version:
        policy_row = get_active(
            session,
            task.policy_set_id,
            task.policy_version,
            company_id=task.company_id,
        )
        if policy_row is not None:
            policy_doc = parse_policy_document(
                policy_row.document,
                allow_order_override=(
                    getattr(policy_row, "supersedes_id", None) is not None
                ),
            )
            cap = (task.requested_capabilities or [""])[0]
            rule = policy_doc.rule_for(cap)
            if rule is not None:
                if rule.required_confirmation:
                    confirmation_required = True
                if rule.required_approval:
                    approval_required = True
    if not confirmation_required:
        raise TaskError(
            "task_invalid_transition",
            "task does not require confirmation; re-sign is not applicable",
            context={"task_id": task.task_id},
        )
    if approval_required:
        live_approval = _live_approval_ref(task, now=timestamp)
        if live_approval is None:
            raise ConfirmationError(
                "approval_missing",
                "approval is missing, expired, or revoked; confirmation cannot be reissued",
                context={"task_id": task.task_id},
            )
        if task.workflow_instance_id is None:
            raise ConfirmationError(
                "approval_missing",
                "workflow approval instance is missing",
                context={"task_id": task.task_id},
            )
        wf = session.scalar(
            select(WorkflowInstance)
            .where(WorkflowInstance.id == task.workflow_instance_id)
            .execution_options(populate_existing=True)
        )
        if wf is None or wf.status != "approved":
            raise ConfirmationError(
                "approval_missing",
                "workflow approval instance is no longer approved",
                context={"task_id": task.task_id},
            )
        approver_id = live_approval.get("approver_principal_id")
        if not isinstance(approver_id, str) or not approver_id.startswith("prin_"):
            raise ConfirmationError(
                "approval_missing",
                "approver identity is missing or unresolved",
                context={"task_id": task.task_id},
            )
        if (
            task.approver_principal_id is not None
            and approver_id != task.approver_principal_id
        ):
            raise ConfirmationError(
                "approval_missing",
                "approver does not match the task's configured approver",
                context={"task_id": task.task_id, "approver": approver_id},
            )
        try:
            approver_principal = resolve_principal(
                session, approver_id, principal_type="person"
            )
        except (GovernanceError, TaskError) as exc:
            raise ConfirmationError(
                "approval_missing",
                "approver principal could not be resolved",
                context={"task_id": task.task_id, "approver": approver_id},
            ) from exc
        if (
            task.approver_employee_id is not None
            and approver_principal.employee_id != task.approver_employee_id
        ):
            raise ConfirmationError(
                "approval_missing",
                "approver employee does not match the configured approver",
                context={"task_id": task.task_id, "approver": approver_id},
            )
        cap = (
            (task.requested_capabilities or [None])[0]
            if task.requested_capabilities
            else None
        )
        if not _approver_is_independent(
            approver_principal, task
        ) or not _approver_has_live_business_authority(
            session,
            approver_principal,
            company_id=task.company_id,
            capability=cap,
        ):
            raise ConfirmationError(
                "approval_missing",
                "approver no longer holds independent live approval authority",
                context={"task_id": task.task_id, "approver": approver_id},
            )

    if (task.sla or {}).get("confirmation_channel") == "web":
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

    existing_rows = list(
        session.scalars(
            select(TaskConfirmation)
            .where(TaskConfirmation.task_id == task.task_id)
            .order_by(TaskConfirmation.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )

    if task.state == "awaiting_confirmation":
        active_pending: TaskConfirmation | None = None
        for row in existing_rows:
            if row.status in {"pending", "satisfied"}:
                if _to_utc(row.expires_at) <= timestamp:  # type: ignore[operator]
                    row.status = "expired"
                elif (
                    row.status == "pending"
                    and row.payload_hash == task.payload_hash
                    and active_pending is None
                ):
                    active_pending = row
                else:
                    # Expire any extra/stale rows so at most 1 valid confirmation exists.
                    row.status = "expired"
        session.flush()
        if active_pending is not None:
            return active_pending
        new_row = TaskConfirmation(
            confirmation_id=_new_id("conf_"),
            task_id=task.task_id,
            payload_hash=str(task.payload_hash),
            purpose=purpose,
            status="pending",
            issued_at=timestamp,
            expires_at=timestamp + timedelta(seconds=max(1, ttl_seconds)),
            single_use=True,
            channel_binding=(
                dict(channel_binding) if channel_binding is not None else None
            ),
        )
        session.add(new_row)
        task.confirmation_ref = None
        session.flush()
        _audit(
            session,
            actor=actor,
            action="task.confirmation.reissued",
            task=task,
            details={
                "confirmation_id": new_row.confirmation_id,
                "from_state": "awaiting_confirmation",
                "payload_hash": new_row.payload_hash,
            },
        )
        return new_row

    # task.state == "queued": require a bound, satisfied, unconsumed
    # confirmation that has actually expired naturally, then preview T74,
    # revoke grant, release leases, expire old confirmations, mint 1 fresh
    # confirmation, and execute T74 using real persisted guard state.
    bound_conf_id = (task.confirmation_ref or {}).get("confirmation_id")
    bound_row = (
        next(
            (r for r in existing_rows if r.confirmation_id == bound_conf_id),
            None,
        )
        if isinstance(bound_conf_id, str) and bound_conf_id
        else None
    )
    if (
        bound_row is None
        or bound_row.task_id != task.task_id
        or bound_row.payload_hash != task.payload_hash
        or bound_row.consumed_at is not None
        or bound_row.consumed_by_call_id is not None
        or bound_row.satisfied_at is None
        or bound_row.status not in {"satisfied", "expired"}
    ):
        raise ConfirmationError(
            "confirmation_missing",
            "queued task has no naturally expired confirmation eligible for re-sign",
            context={"task_id": task.task_id, "confirmation_id": bound_conf_id},
        )
    if (
        bound_row.status == "satisfied"
        and _to_utc(bound_row.expires_at) > timestamp  # type: ignore[operator]
    ):
        raise ConfirmationError(
            "task_invalid_transition",
            "queued task confirmation is still valid; re-sign requires expiration",
            context={
                "task_id": task.task_id,
                "confirmation_id": bound_row.confirmation_id,
            },
        )

    preview_ctx = replace(
        _base_context(session, task, actor, now=timestamp),
        grant_revoked=True,
    )
    _preview_transition(
        task,
        event="confirmation.reissue_required",
        target="awaiting_confirmation",
        ctx=preview_ctx,
        expected_revision=expected_revision,
    )

    revoked_grant_id = task.grant_id
    _invalidate_grant(
        session, task, actor, reason_code="manual_revoke", now=timestamp
    )
    task.grant_status = "revoked"
    _release_task_leases(session, task.task_id, now=timestamp)

    for row in existing_rows:
        if row.status in {"pending", "satisfied"}:
            row.status = "expired"
    task.confirmation_ref = None
    new_row = TaskConfirmation(
        confirmation_id=_new_id("conf_"),
        task_id=task.task_id,
        payload_hash=str(task.payload_hash),
        purpose=purpose,
        status="pending",
        issued_at=timestamp,
        expires_at=timestamp + timedelta(seconds=max(1, ttl_seconds)),
        single_use=True,
        channel_binding=(
            dict(channel_binding) if channel_binding is not None else None
        ),
    )
    session.add(new_row)
    session.flush()

    ctx = _base_context(session, task, actor, now=timestamp)
    _run_transition(
        session,
        task,
        actor,
        event="confirmation.reissue_required",
        target="awaiting_confirmation",
        ctx=ctx,
        expected_revision=expected_revision,
        reason_code="task_confirmation_expired",
        extra={
            "new_confirmation_id": new_row.confirmation_id,
            "revoked_grant_id": revoked_grant_id,
        },
        now=timestamp,
    )
    _audit(
        session,
        actor=actor,
        action="task.confirmation.reissued",
        task=task,
        details={
            "confirmation_id": new_row.confirmation_id,
            "from_state": "queued",
            "revoked_grant_id": revoked_grant_id,
            "payload_hash": new_row.payload_hash,
        },
    )
    return new_row
