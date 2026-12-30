"""Task completion verification, failure finalization, and PEP execution recheck."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any

from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.managed_guard import (
    MANAGED_EXECUTION_MODE,
    assert_no_managed_downgrade_for_decision,
)
from app.governance.pep import EnforcementResult, enforce_tool_call
from app.governance.principal import GovernancePrincipal
from app.governance.tool_contract import tool_contract_hash_matches
from app.plans.execution import (
    assert_plan_call_id_unused,
    lock_plan_business_operation,
    lock_plan_execution,
    record_plan_budget_call,
    translate_plan_ledger_error,
    validate_plan_business_operation_lock,
    validate_plan_call_id,
    validate_plan_execution_lock,
    verify_plan_execution,
)
from app.tasks import verification
from app.tasks.auth_source import load_task_with_locked_auth_source
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import TaskError, TaskStateConflict, VerificationError
from app.tasks.models import TASK_TERMINAL_STATES, Task
from app.tasks.state_machine import is_terminal
from app.tasks.verification import EvidenceRecord
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _assert_completion_authority,
    _base_context,
    _grant_record,
    _invalidate_grant,
)
from app.tasks._service.core import (
    _assert_execution_lease,
    _assert_task_budget,
    _close_attempt,
    _current_attempt,
    _load_task,
    _preview_transition,
    _reject_terminal,
    _require_actor,
    _require_task_authority,
    _rfc3339,
    _run_transition,
    _to_utc,
    _utcnow,
)
from app.tasks._service.execution_ops import record_dispatch_failure
from app.tasks._service.gates import consume_confirmation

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
    worker_id: str | None = None,
    fencing_token: int | None = None,
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> Task:
    """Verify structured evidence and move ``verifying`` to a terminal result.

    The verifier recomputes every criterion from the submitted evidence; an
    agent/runtime self-report is rejected outright.  A passing run goes to
    ``succeeded`` only after all criteria pass.  ``partial_success`` needs an
    explicitly policy-allowed subset **and** owner acceptance.
    """
    _require_actor(actor)
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(session, actor, task, operation="complete_task")
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        require_managed_lease=False,
    )
    timestamp = now or _utcnow()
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
    selected_verifier_id = verifier_ids[0] if verifier_ids else None
    # Only a version tied to a criterion that actually passed is verified.
    # Missing or ambiguous evidence is recorded as null, never defaulted.
    verified_criteria = set(outcome.passed_criteria)
    verified_versions = sorted(
        {
            record.verifier_version
            for record in evidence_records
            if record.criterion_id in verified_criteria
            and record.verifier_id == selected_verifier_id
        }
    )
    verification_doc = {
        "result": outcome.result,
        "verifier_id": selected_verifier_id,
        "verifier_version": (
            verified_versions[0] if len(verified_versions) == 1 else None
        ),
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
        _run_transition(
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
    task = _load_task(session, task_id, for_update=True)
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="fail_task",
    )
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
        allow_unleased_pre_exec=(task.state == "queued"),
    )
    timestamp = now or _utcnow()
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
            now=now,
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
        "no_side_effects": False,
        "side_effects_reconciled": False,
        "side_effect_conclusion": "UNKNOWN",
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
    _run_transition(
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
        side_effect_conclusion="UNKNOWN",
    )
    session.flush()
    return task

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
    expected_revision: int | None = None,
    now: datetime | None = None,
) -> EnforcementResult:
    """Re-check the live task, grant, RBAC and gates immediately before a call.

    Terminal and ``unknown`` tasks refuse any active grant (S-09/F34).  A bound
    confirmation is consumed at most once, in the same transaction as the
    successful enforcement.
    """
    return _recheck_execution_impl(
        session,
        task_id=task_id,
        actor=actor,
        capability=capability,
        call_id=call_id,
        payload_hash_value=payload_hash_value,
        resource_scope=resource_scope,
        tool_contract_version=tool_contract_version,
        tool_contract_id=tool_contract_id,
        tool_contract_hash=tool_contract_hash,
        channel=channel,
        confirmation_id=confirmation_id,
        worker_id=worker_id,
        fencing_token=fencing_token,
        expected_revision=expected_revision,
        now=now,
    )


def _recheck_execution_impl(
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
    expected_revision: int | None = None,
    now: datetime | None = None,
    _plan_lock: Any = None,
    _plan_op_lock: Any = None,
) -> EnforcementResult:
    """Re-check the live task, grant, RBAC and gates immediately before a call.

    Terminal and ``unknown`` tasks refuse any active grant (S-09/F34).  A bound
    confirmation is consumed at most once, in the same transaction as the
    successful enforcement.
    """
    _require_actor(actor)
    if _plan_lock is not None:
        if _plan_op_lock is None:
            raise TaskError(
                "task_guard_rejected",
                "plan business operation lock is required when _plan_lock is supplied",
                context={"reason": "plan_op_lock_missing", "task_id": task_id},
            )
        plan_lock = validate_plan_execution_lock(
            session, _plan_lock, task_id=task_id
        )
        locked_op, op_link = validate_plan_business_operation_lock(
            session, _plan_op_lock, plan_lock=plan_lock, task_id=task_id
        )
    elif _plan_op_lock is not None:
        raise TaskError(
            "task_guard_rejected",
            "_plan_op_lock cannot be supplied without _plan_lock",
            context={"reason": "plan_lock_missing", "task_id": task_id},
        )
    else:
        plan_lock = lock_plan_execution(session, task_id=task_id, now=now)
        locked_op = None
        op_link = None
        if plan_lock is not None:
            locked_op, op_link = lock_plan_business_operation(
                session, plan_lock=plan_lock
            )
    task = load_task_with_locked_auth_source(
        session, task_id=task_id, now=now
    )
    _require_task_authority(
        session,
        actor,
        task,
        allow_managed_service=True,
        operation="recheck_execution",
    )
    if expected_revision is not None and task.state_revision != expected_revision:
        raise TaskStateConflict(
            task.task_id, expected=expected_revision, actual=task.state_revision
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
    # Enforce lease + fencing token before PEP consumption (covers managed,
    # online, and any caller supplying worker_id/fencing_token).
    _assert_execution_lease(
        session,
        task,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        now=now,
    )
    timestamp = now or _utcnow()
    _assert_task_budget(session, task, grant, now=timestamp)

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
    if plan_lock is not None:
        plan_timestamp = _to_utc(now) if now is not None else _utcnow()
        verify_plan_execution(
            session,
            plan_lock=plan_lock,
            task=task,
            actor=actor,
            business_operation=locked_op,
            business_operation_link=op_link,
            capability=capability,
            payload_hash_value=payload_hash_value,
            resource_scope=resource_scope,
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
            tool_contract_hash=tool_contract_hash,
            now=plan_timestamp,
        )
        attempt = _current_attempt(session, task)
        if (
            attempt is None
            or attempt.attempt_number < 1
            or attempt.attempt_number != task.attempt
        ):
            raise TaskError(
                "task_attempt_missing",
                "plan-bound execution recheck requires an active attempt",
                context={"task_id": task.task_id, "attempt": task.attempt},
            )
        validate_plan_call_id(call_id)
        assert_plan_call_id_unused(session, call_id=call_id)
        try:
            with session.begin_nested():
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
                    evidence_verifier=TaskEvidenceVerifier(
                        session, task_id=task.task_id
                    ),
                    now=plan_timestamp,
                )
                if attempt.call_id is None:
                    attempt.call_id = call_id
                attempt_key = str(attempt.attempt_number)
                current_result = dict(task.result or {})
                call_ids_map = dict(current_result.get("attempt_call_ids") or {})
                existing_ids = list(call_ids_map.get(attempt_key) or [])
                if call_id not in existing_ids:
                    existing_ids.append(call_id)
                call_ids_map[attempt_key] = existing_ids
                current_result["attempt_call_ids"] = call_ids_map
                task.result = current_result
                session.flush()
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
                        now=plan_timestamp,
                    )
                record_plan_budget_call(
                    session,
                    plan=plan_lock.plan,
                    step=plan_lock.step,
                    task=task,
                    call_id=call_id,
                    attempt=int(attempt.attempt_number),
                    now=plan_timestamp,
                )
        except GovernanceError as exc:
            raise TaskError(
                exc.reason_code,
                f"execution recheck denied: {exc.reason_code}",
                context=exc.context,
            ) from exc
        except (IntegrityError, DBAPIError) as exc:
            translated = translate_plan_ledger_error(
                exc, call_id=call_id, plan=plan_lock.plan, step=plan_lock.step
            )
            if translated is not None:
                raise translated from exc
            raise
        return result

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

    attempt = _current_attempt(session, task)
    if attempt is not None:
        if attempt.call_id is None:
            attempt.call_id = call_id
        attempt_key = str(attempt.attempt_number)
        current_result = dict(task.result or {})
        call_ids_map = dict(current_result.get("attempt_call_ids") or {})
        existing_ids = list(call_ids_map.get(attempt_key) or [])
        if call_id not in existing_ids:
            existing_ids.append(call_id)
        call_ids_map[attempt_key] = existing_ids
        current_result["attempt_call_ids"] = call_ids_map
        task.result = current_result
        session.flush()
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
