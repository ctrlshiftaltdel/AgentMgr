"""Plan-bound two-phase OnlineHandoff execution for the B2 Nextcloud connector (P4-3 / #202).

Reuses the existing B2 connector primitives in :mod:`app.tasks.connectors.nextcloud`
for policy evaluation, task submission, leasing, PEP recheck, audit logging,
gate surfacing and outcome recording.  No raw ``plan_state``, upstream response
or credential is persisted or logged.

Lock ordering on every pre-network ``prepare`` transaction:

    Plan -> Steps -> PlanStepTask / OnlineHandoff -> BusinessOperation (incl. parent)
         -> AuthorizationSource -> Task -> TaskLease

Plan-bound tasks always obtain ``PlanExecutionLock`` and
``PlanBusinessOperationLock`` *before* claiming the task lease, then invoke the
private ``_start_attempt_impl`` and ``_recheck_execution_impl`` entries with
those locks so no ``Task -> Plan`` lock inversion can occur.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.governance.errors import GovernanceError
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.principal import GovernancePrincipal
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.plans import handoffs
from app.plans.errors import PlanError
from app.plans.execution import (
    lock_plan_business_operation_context,
    lock_plan_execution,
)
from app.plans.models import Plan, PlanStep
from app.plans.output_policy import NEXTCLOUD_ARCHIVE_WRITE_IDENTITY
from app.plans.outputs import issue_step_output
from app.tasks import worker
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.connectors import nextcloud as nc
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.service import mark_running, record_attempt_result

__all__ = [
    "execute_handoff_preview",
    "execute_handoff_readback",
    "execute_handoff_write",
]


def _extract_preview_plan_state(outcome: ToolCallOutcome) -> tuple[bool, str | None]:
    """Return ``(requires_confirmation, plan_state)`` from a preview outcome."""
    structured = outcome.structured_content
    if not isinstance(structured, Mapping) or structured.get("requiresConfirmation") is not True:
        return False, None
    raw_plan_state = structured.get("plan_state")
    if raw_plan_state is None:
        return True, None
    if isinstance(raw_plan_state, str) and raw_plan_state.strip():
        return True, raw_plan_state
    raise nc.ConnectorRejected(
        "upstream_bad_response",
        message="preview returned an invalid plan_state",
    )


def _record_archive_handoff_readback(
    session: Session,
    *,
    handoff: Any,
    readback_task: Task,
    readback_outcome: ToolCallOutcome,
    arguments: Mapping[str, Any],
    now: datetime,
) -> tuple[Plan, PlanStep, str, str] | None:
    """Record the verified read-back fact for the new archive output policy.

    Existing B2 handoffs do not declare output fields and keep their previous
    settlement semantics.  Only the new Nextcloud archive output policy, whose
    single producer field is ``file_id``, records the connector facts and
    issues an immutable ``StepOutput`` snapshot.  The returned context is used
    after ``settle_call`` completes the handoff.
    """
    write_step = session.scalar(
        select(PlanStep)
        .where(PlanStep.id == handoff.step_row_id)
        .execution_options(populate_existing=True)
    )
    if write_step is None:
        raise TaskError(
            "task_not_found",
            "online handoff write step is missing",
            context={"handoff_id": handoff.handoff_id},
        )
    declared_outputs = tuple(write_step.allowed_output_fields or ())
    if (
        declared_outputs != ("file_id",)
        or write_step.tool_contract_id
        != NEXTCLOUD_ARCHIVE_WRITE_IDENTITY.tool_contract_id
        or write_step.tool_contract_version
        != NEXTCLOUD_ARCHIVE_WRITE_IDENTITY.tool_contract_version
    ):
        return

    plan = session.scalar(
        select(Plan)
        .where(Plan.id == handoff.plan_row_id)
        .execution_options(populate_existing=True)
    )
    if plan is None:
        raise TaskError(
            "task_not_found",
            "online handoff plan is missing",
            context={"handoff_id": handoff.handoff_id},
        )
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip():
        raise TaskError(
            "required_input_missing",
            "archive read-back requires the governed archive path",
            context={"field": "path", "handoff_id": handoff.handoff_id},
        )
    readback_call_id = handoff.readback_call_id
    write_call_id = handoff.write_call_id
    write_task_id = handoff.task_id
    if (
        not isinstance(readback_call_id, str)
        or not readback_call_id
        or not isinstance(write_call_id, str)
        or not write_call_id
        or not isinstance(write_task_id, str)
        or not write_task_id
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff is missing bound task or call identifiers",
            context={"handoff_id": handoff.handoff_id},
        )

    handoffs.record_archive_readback_fact(
        session,
        task=readback_task,
        call_id=readback_call_id,
        outcome=handoffs.RemoteReadbackOutcome(
            is_error=readback_outcome.is_error,
            structured_content=readback_outcome.structured_content,
        ),
        path=path,
        now=now,
    )
    return plan, write_step, write_task_id, write_call_id


def _issue_archive_handoff_output(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    write_task_id: str,
    write_call_id: str,
    now: datetime,
) -> None:
    """Project verified write facts and issue the immutable archive output."""
    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == write_task_id)
        .execution_options(populate_existing=True)
    )
    if write_task is None:
        raise TaskError(
            "task_not_found",
            "completed archive handoff write task is missing",
            context={"write_task_id": write_task_id},
        )
    handoffs.record_verified_write_execution_facts(
        session,
        task=write_task,
        call_id=write_call_id,
        now=now,
    )
    issue_step_output(
        session,
        plan=plan,
        step=step,
        task=write_task,
        call_id=write_call_id,
        now=now,
    )


def _acquire_plan_locks(
    session: Session, *, task_id: str, now: datetime
) -> tuple[Any, Any]:
    plan_lock = lock_plan_execution(session, task_id=task_id, now=now)
    if plan_lock is None:
        raise TaskError(
            "task_guard_rejected",
            "plan-bound handoff task is missing its plan step binding",
            context={"task_id": task_id},
        )
    plan_op_lock = lock_plan_business_operation_context(
        session, plan_lock=plan_lock
    )
    return plan_lock, plan_op_lock


def _prepare_handoff_read(
    session: Session,
    *,
    handoff_id: str,
    phase: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    upstream_version: str | None,
    now: datetime,
) -> nc.PreparedReadCall:
    handoff = handoffs.lock_handoff(
        session,
        actor=actor,
        handoff_id=handoff_id,
        phase=phase,
        now=now,
    )
    task = nc._create_read_task(  # noqa: SLF001 - connector internal helper
        session,
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        now=now,
    )
    handoffs.attach_read(
        session,
        actor=actor,
        handoff=handoff,
        phase=phase,
        task=task,
        call_id=call_id,
        now=now,
    )
    handoffs.authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase=phase,
        task=task,
        call_id=call_id,
        tool_name=tool_name,
        arguments=arguments,
        now=now,
    )
    plan_lock, plan_op_lock = _acquire_plan_locks(
        session, task_id=task.task_id, now=now
    )
    return nc._dispatch_read_task(  # noqa: SLF001 - connector internal helper
        session,
        task=task,
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        call_id=call_id,
        now=now,
        plan_lock=plan_lock,
        plan_op_lock=plan_op_lock,
    )


def _dispatch_handoff_write(
    session: Session,
    *,
    handoff: Any,
    task: Task,
    actor: GovernancePrincipal,
    plan: nc.WriteCallPlan,
    call_id: str,
    now: datetime,
) -> nc.PreparedReadCall:
    handoffs.authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=task,
        call_id=call_id,
        tool_name=plan.tool_name,
        arguments=plan.arguments,
        now=now,
    )
    plan_lock, plan_op_lock = _acquire_plan_locks(
        session, task_id=task.task_id, now=now
    )
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=nc.B2_EXECUTION_MODE,
        now=now,
    )
    fencing_token = int(claim.lease.fencing_token)
    execution_ref = "exec_" + call_id[len("call_") :]
    task = _start_attempt_impl(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        expected_revision=task.state_revision,
        boundary=nc.B2_BOUNDARY,
        now=now,
        _plan_lock=plan_lock,
        _plan_op_lock=plan_op_lock,
    )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=nc._start_evidence_ref(call_id),  # noqa: SLF001
        expected_revision=task.state_revision,
        boundary=nc.B2_BOUNDARY,
        now=now,
    )
    recheck = _recheck_execution_impl(
        session,
        task_id=task.task_id,
        actor=actor,
        capability=plan.capability,
        call_id=call_id,
        payload_hash_value=plan.payload_hash,
        channel="web",
        worker_id=worker_id,
        fencing_token=fencing_token,
        expected_revision=task.state_revision,
        now=now,
        _plan_lock=plan_lock,
        _plan_op_lock=plan_op_lock,
    )
    confirmation_ref = (
        task.confirmation_ref if isinstance(task.confirmation_ref, Mapping) else {}
    )
    approval_ref = task.approval_ref if isinstance(task.approval_ref, Mapping) else {}
    return nc.PreparedReadCall(
        task_id=task.task_id,
        decision_id=str(task.decision_id),
        grant_id=str(task.grant_id),
        call_id=call_id,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        capability=plan.capability,
        tool_name=plan.tool_name,
        policy_set_id=str(task.policy_set_id or NEXTCLOUD_POLICY_SET_ID),
        policy_version=recheck.policy_version or task.policy_version,
        criterion_id=nc.B2_WRITE_CRITERION_ID,
        evidence_ref=plan.evidence_ref,
        result_ref=plan.result_ref,
        confirmation_id=(
            str(confirmation_ref["confirmation_id"])
            if confirmation_ref.get("confirmation_id")
            else None
        ),
        approval_id=(
            str(approval_ref["approval_id"]) if approval_ref.get("approval_id") else None
        ),
        state_revision=task.state_revision,
    )


def _record_handoff_plan_changed(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    plan: nc.WriteCallPlan,
    upstream_version: str | None,
    now: datetime | None,
) -> nc.WriteCallOutcome:
    """Record a stale-plan answer for a handoff write without reopening or storing ``plan_state``."""
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="failed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(nc._stop_evidence_ref(prepared.call_id),),  # noqa: SLF001
            stop_confirmed=True,
            error_code=nc.PLAN_CHANGED_CODE,
            reason=nc.PLAN_CHANGED_CODE,
            expected_revision=prepared.state_revision,
            boundary=nc.B2_BOUNDARY,
            now=now,
        )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            expected_revision=updated.state_revision,
            now=now,
        )
        task = session.scalar(
            select(Task).where(Task.task_id == prepared.task_id).with_for_update()
        )
        if task is not None:
            task.result = {
                **dict(task.result or {}),
                "plan_changed": True,
            }
        nc._record_audit(  # noqa: SLF001
            session,
            actor=actor,
            action=nc.AUDIT_CALL,
            call_id=prepared.call_id,
            details=nc._audit_details(  # noqa: SLF001
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=nc.PLAN_CHANGED_CODE,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=nc._consume_keys(prepared.tool_name, plan.arguments),  # noqa: SLF001
                arguments_hash=nc._arguments_hash(plan.arguments),  # noqa: SLF001
                upstream_version=upstream_version,
            ),
        )
        session.commit()
    return nc.WriteCallOutcome(
        kind="terminal",
        connector=nc.ConnectorOutcome(
            kind="failed",
            error_code=nc.PLAN_CHANGED_CODE,
            outcome=None,
            task_id=prepared.task_id,
            task_state="failed",
            call_id=prepared.call_id,
            decision_id=prepared.decision_id,
            grant_id=prepared.grant_id,
        ),
        task_id=prepared.task_id,
        payload_hash=plan.payload_hash,
    )


async def _prepare_read_or_fail(
    factory: Callable[[], Session],
    *,
    handoff_id: str,
    phase: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    upstream_version: str | None,
    timestamp: datetime,
) -> nc.PreparedReadCall:
    rejection: nc.ConnectorRejected | None = None
    protocol_error: Exception | None = None
    prepared: nc.PreparedReadCall | None = None
    with factory() as session:
        try:
            prepared = _prepare_handoff_read(
                session,
                handoff_id=handoff_id,
                phase=phase,
                actor=actor,
                capability=capability,
                tool_name=tool_name,
                arguments=arguments,
                call_id=call_id,
                config=config,
                upstream_version=upstream_version,
                now=timestamp,
            )
            session.commit()
        except nc.ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc
    if rejection is not None or protocol_error is not None:
        code = (
            rejection.code
            if rejection is not None
            else str(getattr(protocol_error, "reason_code", "task_rejected"))
        )
        await nc._record_denial(  # noqa: SLF001
            factory,
            actor=actor,
            config=config,
            call_id=call_id,
            tool_name=tool_name,
            capability=capability,
            arguments=arguments,
            reason=code,
            upstream_version=upstream_version,
        )
        if rejection is not None:
            raise rejection
        assert protocol_error is not None
        raise protocol_error
    assert prepared is not None
    return prepared


async def _forward_read_call(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    arguments: Mapping[str, Any],
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None,
    now: datetime | None,
) -> ToolCallOutcome | nc.ConnectorOutcome:
    try:
        return await forward()
    except NextcloudUpstreamError as exc:
        return nc._record_upstream_error(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code=exc.code,
            upstream_status=exc.status,
            www_authenticate=exc.www_authenticate,
            timed_out=exc.code == "upstream_timeout",
            upstream_version=upstream_version,
            now=now,
        )
    except NextcloudConfigError:
        return nc._record_upstream_error(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code="upstream_config_invalid",
            upstream_status=None,
            www_authenticate=None,
            timed_out=False,
            upstream_version=upstream_version,
            now=now,
        )


def _bind_write_after_preview(
    session: Session,
    *,
    handoff: Any,
    preview_task: Task,
    actor: GovernancePrincipal,
    tool_name: str,
    write_capability: str,
    arguments: Mapping[str, Any],
    plan_state: str | None,
    config: nc.B2ConnectorConfig,
    base_url: str | None,
    now: datetime,
) -> None:
    handoffs.finish_preview(
        session,
        actor=actor,
        handoff=handoff,
        task=preview_task,
        plan_state=plan_state,
        now=now,
    )
    write_args = dict(arguments)
    write_args["confirm"] = True
    if plan_state is not None:
        write_args["plan_state"] = plan_state
    else:
        write_args.pop("plan_state", None)
    write_plan = nc.build_write_call_plan(
        capability=write_capability,
        tool_name=tool_name,
        arguments=write_args,
        config=config,
    )
    write_task, _effective_plan, _created = nc._open_write_task_impl(  # noqa: SLF001
        session,
        actor=actor,
        plan=write_plan,
        config=config,
        now=now,
        base_url=base_url,
        reuse_existing=False,
    )
    handoffs.bind_write(
        session,
        actor=actor,
        handoff=handoff,
        task=write_task,
        now=now,
    )
    if write_task.state == "awaiting_confirmation":
        gate = nc._gate_for_task(  # noqa: SLF001
            session,
            task=write_task,
            actor=actor,
            now=now,
            base_url=base_url,
            mint=True,
        )
        if gate is not None:
            nc._enqueue_gate_surfaced(session, task=write_task, gate=gate)  # noqa: SLF001
    elif write_task.state == "awaiting_approval":
        gate = nc._gate_for_task(  # noqa: SLF001
            session,
            task=write_task,
            actor=actor,
            now=now,
            base_url=base_url,
            mint=False,
        )
        if gate is not None:
            nc._enqueue_gate_surfaced(session, task=write_task, gate=gate)  # noqa: SLF001


async def execute_handoff_preview(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    write_capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    base_url: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> nc.ConnectorOutcome:
    """Run a plan-bound B2 preview, finish preview and atomically bind the write task."""
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared = await _prepare_read_or_fail(
        factory,
        handoff_id=handoff_id,
        phase="preview",
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        timestamp=prep_now,
    )
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return forwarded
    outcome = forwarded
    if outcome.is_error:
        return nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )

    settle_now = now or datetime.now(UTC)
    bind_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="bind",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            bind_error = exc
            lock_failed = True
        if not lock_failed:
            result, preview_task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                session,
                prepared,
                actor=actor,
                config=config,
                arguments=arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=settle_now,
            )
            try:
                with session.begin_nested():
                    requires_confirm, plan_state = _extract_preview_plan_state(outcome)
                    if not requires_confirm:
                        raise nc.ConnectorRejected(
                            "upstream_bad_response",
                            message="preview response did not indicate requiresConfirmation",
                        )
                    _bind_write_after_preview(
                        session,
                        handoff=handoff,
                        preview_task=preview_task,
                        actor=actor,
                        tool_name=tool_name,
                        write_capability=write_capability,
                        arguments=arguments,
                        plan_state=plan_state,
                        config=config,
                        base_url=base_url,
                        now=settle_now,
                    )
            except (
                nc.ConnectorRejected,
                TaskError,
                GovernanceError,
                PlanError,
                SQLAlchemyError,
            ) as exc:
                bind_error = exc
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    session.rollback()
                    lock_failed = True
            if not lock_failed:
                session.commit()

    if lock_failed:
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    if bind_error is not None:
        raise bind_error
    assert result is not None
    return result


async def execute_handoff_write(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    base_url: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> nc.WriteCallOutcome:
    """Execute only the exact bound write task of ``handoff_id`` (never opens a new task)."""
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared: nc.PreparedReadCall | None = None
    gate_outcome: nc.WriteCallOutcome | None = None
    rejection: nc.ConnectorRejected | None = None
    protocol_error: Exception | None = None
    current_call_id: str | None = None
    effective_plan: nc.WriteCallPlan | None = None

    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="write",
                now=prep_now,
            )
            if not handoff.task_id:
                raise nc.ConnectorRejected(
                    "task_not_found",
                    message="handoff has no bound write task",
                )
            task = session.scalar(
                select(Task)
                .where(Task.task_id == handoff.task_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                task is None
                or task.company_id != actor.company_id
                or task.requester_principal_id != actor.principal_id
                or not nc._is_b2_write_task(task)  # noqa: SLF001
            ):
                raise nc.ConnectorRejected(
                    "task_unauthorized_actor",
                    message="bound write task does not belong to this handoff actor",
                )
            stored_payload = dict(task.payload or {})
            attempt = stored_payload.get("attempt")
            if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
                raise nc.ConnectorRejected(
                    "payload_hash_mismatch",
                    message="the bound task payload is not a valid write call plan",
                )
            effective_plan = nc.build_write_call_plan(
                capability=capability,
                tool_name=tool_name,
                arguments=arguments,
                config=config,
                attempt=attempt,
            )
            if (
                effective_plan.payload_hash != task.payload_hash
                or (
                    handoff.payload_hash
                    and effective_plan.payload_hash != handoff.payload_hash
                )
                or effective_plan.tool_name != handoff.tool_name
            ):
                raise nc.ConnectorRejected(
                    "payload_hash_mismatch",
                    message="the call payload does not match the bound handoff task",
                )
            state = task.state
            if state == "awaiting_confirmation":
                gate = nc._gate_for_task(  # noqa: SLF001
                    session,
                    task=task,
                    actor=actor,
                    now=prep_now,
                    base_url=base_url,
                    mint=True,
                )
                if gate is None:
                    raise nc.ConnectorRejected(
                        "confirmation_missing",
                        message="the confirmation gate is missing",
                    )
                nc._enqueue_gate_surfaced(session, task=task, gate=gate)  # noqa: SLF001
                session.commit()
                gate_outcome = nc.WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective_plan.payload_hash,
                )
            elif state == "awaiting_approval":
                gate = nc._gate_for_task(  # noqa: SLF001
                    session,
                    task=task,
                    actor=actor,
                    now=prep_now,
                    base_url=base_url,
                    mint=False,
                )
                if gate is None:
                    raise nc.ConnectorRejected(
                        "approval_missing",
                        message="the approval gate is missing",
                    )
                nc._enqueue_gate_surfaced(session, task=task, gate=gate)  # noqa: SLF001
                session.commit()
                gate_outcome = nc.WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective_plan.payload_hash,
                )
            elif state == "queued":
                call_id = nc.new_call_id()
                current_call_id = call_id
                prepared = _dispatch_handoff_write(
                    session,
                    handoff=handoff,
                    task=task,
                    actor=actor,
                    plan=effective_plan,
                    call_id=call_id,
                    now=prep_now,
                )
                nc._enqueue_gate_decided(  # noqa: SLF001
                    session,
                    task=task,
                    prepared=prepared,
                    base_url=base_url,
                )
                session.commit()
            elif state == "denied":
                code = nc._denied_code(session, task)  # noqa: SLF001
                nc._enqueue_gate_rejected(  # noqa: SLF001
                    session,
                    task=task,
                    reason_code=code,
                    base_url=base_url,
                )
                session.commit()
                raise nc.ConnectorRejected(
                    code, message="the governed gate rejected this call"
                )
            elif state in nc._B2_IN_FLIGHT_STATES:  # noqa: SLF001
                raise nc.ConnectorRejected(
                    "task_in_flight",
                    message="an attempt of this handoff write is already executing",
                )
            elif state == "failed" and bool((task.result or {}).get("plan_changed")):
                raise nc.ConnectorRejected(
                    nc.PLAN_CHANGED_CODE,
                    message="the upstream plan changed; handoff writes cannot reopen",
                )
            else:
                raise nc.ConnectorRejected(
                    nc._state_error_code(task),  # noqa: SLF001
                    message="the bound handoff task cannot execute in its current state",
                )
        except nc.ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc

    if gate_outcome is not None:
        return gate_outcome
    if rejection is not None or protocol_error is not None:
        code = (
            rejection.code
            if rejection is not None
            else str(getattr(protocol_error, "reason_code", "task_rejected"))
        )
        await nc._record_denial(  # noqa: SLF001
            factory,
            actor=actor,
            config=config,
            call_id=current_call_id or nc.new_call_id(),
            tool_name=tool_name,
            capability=capability,
            arguments=arguments,
            reason=code,
            upstream_version=upstream_version,
        )
        if rejection is not None:
            raise rejection
        assert protocol_error is not None
        raise protocol_error

    assert prepared is not None and effective_plan is not None
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=effective_plan.arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return nc.WriteCallOutcome(
            kind="terminal",
            connector=forwarded,
            task_id=prepared.task_id,
            payload_hash=effective_plan.payload_hash,
        )
    outcome = forwarded
    if nc._is_new_plan_outcome(outcome):  # noqa: SLF001
        return _record_handoff_plan_changed(
            factory,
            prepared,
            actor=actor,
            config=config,
            plan=effective_plan,
            upstream_version=upstream_version,
            now=now,
        )
    if outcome.is_error:
        return nc.WriteCallOutcome(
            kind="terminal",
            connector=nc._record_tool_outcome(  # noqa: SLF001
                factory,
                prepared,
                actor=actor,
                config=config,
                arguments=effective_plan.arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=now,
            ),
            task_id=prepared.task_id,
            payload_hash=effective_plan.payload_hash,
        )

    settle_now = now or datetime.now(UTC)
    settle_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="settle",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            settle_error = exc
            lock_failed = True
        if not lock_failed:
            result, task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                session,
                prepared,
                actor=actor,
                config=config,
                arguments=effective_plan.arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=settle_now,
            )
            try:
                with session.begin_nested():
                    handoffs.settle_call(
                        session,
                        actor=actor,
                        handoff=handoff,
                        phase="write",
                        task=task,
                        call_id=prepared.call_id,
                        now=settle_now,
                    )
            except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
                settle_error = exc
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    session.rollback()
                    lock_failed = True
            if not lock_failed:
                session.commit()

    if lock_failed:
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=effective_plan.arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    if settle_error is not None:
        raise settle_error
    assert result is not None
    return nc.WriteCallOutcome(
        kind="terminal",
        connector=result,
        task_id=prepared.task_id,
        payload_hash=effective_plan.payload_hash,
    )


async def execute_handoff_readback(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> nc.ConnectorOutcome:
    """Run a plan-bound readback verification call and atomically settle evidence."""
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared = await _prepare_read_or_fail(
        factory,
        handoff_id=handoff_id,
        phase="readback",
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        timestamp=prep_now,
    )
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return forwarded
    outcome = forwarded
    if outcome.is_error:
        return nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )

    settle_now = now or datetime.now(UTC)
    settle_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="settle",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            settle_error = exc
            lock_failed = True
        if not lock_failed:
            result, task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                session,
                prepared,
                actor=actor,
                config=config,
                arguments=arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=settle_now,
            )
            try:
                with session.begin_nested():
                    output_ctx = _record_archive_handoff_readback(
                        session,
                        handoff=handoff,
                        readback_task=task,
                        readback_outcome=outcome,
                        arguments=arguments,
                        now=settle_now,
                    )
                    handoffs.settle_call(
                        session,
                        actor=actor,
                        handoff=handoff,
                        phase="readback",
                        task=task,
                        call_id=prepared.call_id,
                        now=settle_now,
                    )
                    if output_ctx is not None:
                        plan, step, write_task_id, write_call_id = output_ctx
                        _issue_archive_handoff_output(
                            session,
                            plan=plan,
                            step=step,
                            write_task_id=write_task_id,
                            write_call_id=write_call_id,
                            now=settle_now,
                        )
            except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
                settle_error = exc
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    session.rollback()
                    lock_failed = True
            if not lock_failed:
                session.commit()

    if lock_failed:
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    if settle_error is not None:
        raise settle_error
    assert result is not None
    return result
