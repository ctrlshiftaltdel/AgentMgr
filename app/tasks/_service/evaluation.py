"""Governance decision application, web channel binding resolution, and grant queueing."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.governance.errors import GovernanceError
from app.governance.grants import issue_grant
from app.governance.managed_guard import (
    MANAGED_DECISION_TYPE,
    MANAGED_EXECUTION_MODE,
    assert_no_managed_downgrade_for_decision,
)
from app.governance.models import GovernanceDecisionRecord
from app.governance.pdp import (
    DEFAULT_POLICY_SET_ID,
    EvaluationRequest,
    GovernanceDecision,
    evaluate,
)
from app.governance.principal import GovernancePrincipal, resolve_principal
from app.identity.models import EmployeeChannelBinding
from app.security.approval.identity import channel_identity_ref_for_binding
from app.tasks.auth_source import extract_task_auth_source, is_task_auth_source_live
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import ConfirmationError, OwnerError, TaskError, TaskStateConflict
from app.tasks.models import Task, TaskConfirmation
from app.workflow.models import WorkflowInstance
from app.workflow.service import start_approval
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _approval_document,
    _base_context,
    _confirmation_document,
    _confirmation_row,
    _decision_record,
    _invalidate_grant,
    _owner_escalation_document,
)
from app.tasks._service.core import (
    CONFIRMATION_TTL_SECONDS,
    _EVIDENCE_NEVER_STARTED,
    _apply_budget_clamp,
    _audit,
    _clamp_budget,
    _clamped_task_budget,
    _new_id,
    _preview_transition,
    _run_transition,
)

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
    _run_transition(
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
        _run_transition(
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
        _run_transition(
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
        _run_transition(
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
        _run_transition(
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
    # Expire any stale pending/satisfied confirmations before checking reuse so
    # an elapsed or pre-approval confirmation is never reused.
    stale_rows = list(
        session.scalars(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status.in_(("pending", "satisfied")),
                TaskConfirmation.expires_at <= now,
            )
        )
    )
    for stale in stale_rows:
        stale.status = "expired"
    if stale_rows:
        session.flush()

    existing = confirmation
    if existing is None:
        existing = session.scalar(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
                TaskConfirmation.payload_hash == task.payload_hash,
                TaskConfirmation.expires_at > now,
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
        _run_transition(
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
        _run_transition(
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
