"""Task necessity classification, idempotency fingerprinting, and task submission."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.pdp import DEFAULT_POLICY_SET_ID, EvaluationRequest, evaluate
from app.governance.policies import payload_hash
from app.governance.principal import GovernancePrincipal, resolve_principal
from app.governance.tool_contract import tool_contract_hash_matches
from app.tasks import priority as scheduling, verification
from app.tasks.auth_source import (
    HUB_AUTH_RESULT_KEY,
    lock_auth_source_row,
    normalize_task_auth_source,
    resolve_required_auth_scopes,
    verify_locked_auth_source,
)
from app.tasks.contracts import bind_task_contract, resolve_capability_contract
from app.tasks.errors import (
    IdempotencyConflict,
    NecessityDecision,
    OwnerError,
    TaskError,
)
from app.tasks.models import TASK_DISPATCH_MODES, TASK_TERMINAL_STATES, Task
from app.tasks._service.context import (
    TaskEvidenceVerifier,
    _approver_has_live_business_authority,
    _base_context,
)
from app.tasks._service.core import (
    _new_id,
    _normalize_sla,
    _normalized_scope,
    _owner_status,
    _record_completeness,
    _require_actor,
    _rfc3339,
    _run_transition,
    _to_utc,
    _urgency_authority,
    _utcnow,
)
from app.tasks._service.evaluation import _apply_decision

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
    dispatch_mode: str = "background",
    scope: Mapping[str, Any],
    capabilities: Sequence[str],
    max_calls: int = 1,
    max_runtime_seconds: int = 300,
    max_cost_units: float | None = None,
) -> str:
    body: dict[str, Any] = {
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
    if dispatch_mode != "background":
        body["dispatch_mode"] = dispatch_mode
    return payload_hash(body)

_PLAN_STEP_TOKEN = object()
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
_COMPLETION_CONDITION_KEYS: frozenset[str] = frozenset(
    {"summary", "completion_criteria", "required_inputs", "out_of_scope"}
)


@dataclass(frozen=True)
class _PlanStepRef:
    """Private token authorizing atomic plan-step binding inside ``submit_task``."""

    plan_row_id: int
    step_row_id: int
    replaces_binding_id: int | None = None
    bound_at: datetime | None = None
    _token: object = field(default=None, repr=False, compare=False)


def _make_plan_step_ref(
    *,
    plan_row_id: int,
    step_row_id: int,
    replaces_binding_id: int | None = None,
    bound_at: datetime | None = None,
) -> _PlanStepRef:
    return _PlanStepRef(
        plan_row_id=plan_row_id,
        step_row_id=step_row_id,
        replaces_binding_id=replaces_binding_id,
        bound_at=bound_at,
        _token=_PLAN_STEP_TOKEN,
    )


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_step_completion_condition(
    step_row: Any,
    normalized_goal: Mapping[str, Any],
) -> None:
    """Ensure caller ``goal`` matches the frozen ``PlanStep.completion_condition``."""
    cond = getattr(step_row, "completion_condition", None)
    if not isinstance(cond, Mapping) or "completion_criteria" not in cond:
        raise TaskError(
            "task_completion_criteria_missing",
            "plan step completion_condition must define frozen completion_criteria",
            context={"reason": "plan_completion_condition_invalid"},
        )
    if set(cond.keys()) - _COMPLETION_CONDITION_KEYS:
        raise TaskError(
            "task_idempotency_conflict",
            "plan step completion_condition contains unsupported fields",
            context={"reason": "plan_completion_condition_invalid"},
        )
    cond_goal: dict[str, Any] = {
        "summary": normalized_goal.get("summary")
        or cond.get("summary")
        or step_row.action_id,
        **{
            key: cond[key]
            for key in ("completion_criteria", "required_inputs", "out_of_scope")
            if key in cond
        },
    }
    validated_cond = verification.validate_goal(cond_goal)
    if payload_hash(
        {"completion_criteria": normalized_goal["completion_criteria"]}
    ) != payload_hash({"completion_criteria": validated_cond["completion_criteria"]}):
        raise TaskError(
            "task_idempotency_conflict",
            "goal completion_criteria does not match frozen plan step completion_condition",
            context={"reason": "plan_completion_condition_mismatch"},
        )
    for opt_key in ("required_inputs", "out_of_scope"):
        if opt_key in validated_cond and normalized_goal.get(
            opt_key
        ) != validated_cond.get(opt_key):
            raise TaskError(
                "task_idempotency_conflict",
                f"goal.{opt_key} does not match frozen plan step completion_condition",
                context={"reason": "plan_completion_condition_mismatch"},
            )


def _validate_plan_step_submission(
    session: Session,
    *,
    plan_step_ref: _PlanStepRef | None,
    company_id: int,
    request_record_id: int | None,
    business_operation_id: int | None,
    locked_operation: Any | None,
    effective_call_role: str | None,
    execution_mode: str,
    dispatch_mode: str,
    sla_value: Mapping[str, Any],
    auth_source: Mapping[str, Any] | None,
    capabilities: tuple[str, ...],
    scope: Mapping[str, Any],
    payload: Mapping[str, Any] | None,
    business_content: Mapping[str, Any] | None,
    normalized_goal: Mapping[str, Any],
) -> tuple[Any | None, Any | None]:
    """Validate plan-bound envelope strictly on the internal plan path."""
    if plan_step_ref is None:
        return None, None

    if (
        type(plan_step_ref) is not _PlanStepRef
        or plan_step_ref._token is not _PLAN_STEP_TOKEN
    ):
        raise TaskError(
            "task_unauthorized_actor",
            "direct _plan_step_ref submission is forbidden; use plan step dispatch",
            context={"reason": "plan_step_ref_untrusted"},
        )
    if (
        not _is_positive_int(plan_step_ref.plan_row_id)
        or not _is_positive_int(plan_step_ref.step_row_id)
        or (
            plan_step_ref.replaces_binding_id is not None
            and not _is_positive_int(plan_step_ref.replaces_binding_id)
        )
    ):
        raise TaskError(
            "required_input_missing",
            "plan step binding reference must contain positive integer IDs",
            context={"field": "_plan_step_ref"},
        )
    if execution_mode != "governed_resource_access":
        raise TaskError(
            "unsupported_execution_mode",
            "plan-bound tasks require governed_resource_access execution_mode",
            context={
                "reason": "plan_advisory_downgrade_forbidden",
                "execution_mode": execution_mode,
            },
        )
    if dispatch_mode != "background":
        raise TaskError(
            "unsupported_execution_mode",
            "online handoff steps cannot be created via plan background submission",
            context={"reason": "online_handoff_duplicate_task_forbidden"},
        )
    if sla_value.get("confirmation_channel") != "web":
        raise TaskError(
            "task_confirmation_channel_mismatch",
            "plan-bound tasks require confirmation_channel='web'",
            context={"reason": "plan_requires_web_decision_channel"},
        )
    if sla_value.get("decision_auth_source") != "hub":
        raise TaskError(
            "task_confirmation_channel_mismatch",
            "plan-bound tasks require decision_auth_source='hub'",
            context={"reason": "plan_requires_hub_decision_auth_source"},
        )
    if auth_source is None:
        raise TaskError(
            "identity_unverified",
            "plan-bound tasks require a verified Hub authorization source",
            context={"reason": "auth_source_required"},
        )
    if request_record_id is None or business_operation_id is None or locked_operation is None:
        raise TaskError(
            "required_input_missing",
            "plan-bound task submission requires request_record_id and business_operation_id",
            context={"reason": "plan_binding_context_missing"},
        )
    if not isinstance(payload, Mapping) or set(payload.keys()) != {
        "business_content",
        "plan_context",
    }:
        raise TaskError(
            "task_idempotency_conflict",
            "plan-bound payload must contain exactly business_content and plan_context",
            context={"reason": "plan_payload_invalid_envelope"},
        )
    nested_content = payload["business_content"]
    plan_ctx = payload["plan_context"]
    if not isinstance(nested_content, Mapping):
        raise TaskError(
            "required_input_missing",
            "payload.business_content must be a mapping",
            context={"field": "payload.business_content"},
        )
    if (
        not isinstance(plan_ctx, Mapping)
        or set(plan_ctx.keys())
        not in {_PLAN_CONTEXT_KEYS, _PLAN_CONTEXT_KEYS | {"step_outputs"}}
        or (
            "step_outputs" in plan_ctx
            and (
                not isinstance(plan_ctx["step_outputs"], list)
                or any(
                    not isinstance(item, Mapping)
                    for item in plan_ctx["step_outputs"]
                )
            )
        )
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "payload.plan_context must match the exact plan context schema",
            context={"reason": "plan_context_invalid_schema"},
        )

    from app.plans.errors import PlanError
    from app.plans.keys import canonical_operation_fingerprint
    from app.plans.models import Plan, PlanStep

    plan_row_id = plan_step_ref.plan_row_id
    step_row_id = plan_step_ref.step_row_id
    with session.no_autoflush:
        plan_row = session.scalar(
            select(Plan)
            .where(Plan.id == plan_row_id)
            .execution_options(populate_existing=True)
        )
        step_row = session.scalar(
            select(PlanStep)
            .where(PlanStep.id == step_row_id)
            .execution_options(populate_existing=True)
        )
    if plan_row is None or step_row is None or step_row.plan_row_id != plan_row.id:
        raise TaskError(
            "required_input_missing",
            "plan step binding target not found",
            context={"reason": "plan_step_not_found"},
        )
    if plan_row.company_id != company_id or step_row.company_id != company_id:
        raise TaskError(
            "identity_unverified",
            "plan step binding belongs to a different company",
            context={"reason": "plan_company_mismatch"},
        )
    if plan_row.request_id != request_record_id or step_row.request_id != request_record_id:
        raise TaskError(
            "task_idempotency_conflict",
            "plan step binding does not match request_record_id",
            context={"reason": "plan_request_mismatch"},
        )
    if plan_row.revision_state != "active":
        raise TaskError(
            "task_idempotency_conflict",
            "plan revision is not active",
            context={
                "reason": "plan_revision_not_active",
                "revision_state": plan_row.revision_state,
            },
        )
    if effective_call_role != step_row.call_role:
        raise TaskError(
            "task_idempotency_conflict",
            "call_role does not match plan step call_role",
            context={"reason": "plan_call_role_mismatch"},
        )
    if locked_operation.company_id != company_id:
        raise TaskError(
            "identity_unverified",
            "business operation belongs to a different company",
            context={"reason": "business_operation_company_mismatch"},
        )
    if locked_operation.service_id != step_row.service_id:
        raise TaskError(
            "capability_not_granted",
            "business operation service does not match plan step service",
            context={"reason": "business_operation_service_mismatch"},
        )
    if step_row.operation_id is not None and locked_operation.id != step_row.operation_id:
        raise TaskError(
            "task_idempotency_conflict",
            "business operation does not match plan step operation_id",
            context={"reason": "plan_operation_mismatch"},
        )
    if (
        step_row.operation_key is not None
        and not (
            step_row.operation_id is None
            and step_row.call_role == "verify_readback"
        )
        and (
            locked_operation.operation_key != step_row.operation_key
            or locked_operation.operation_fingerprint
            != step_row.operation_fingerprint
        )
    ):
        from app.plans.dag import extract_step_input_refs
        from app.plans.service import SIDE_EFFECT_CALL_ROLES

        # A deferred step row freezes the digest of its declared inputs
        # (template with the unresolved reference declarations), while its
        # registered business operation carries the digest of the resolved
        # envelope that is actually dispatched.  For those steps pin the key
        # equality and recompute the template digest to bind the frozen row;
        # the resolved-content binding is enforced by the envelope checks
        # below.  Every other step keeps the exact fingerprint equality.
        deferred_step = bool(
            step_row.call_role in SIDE_EFFECT_CALL_ROLES
            and extract_step_input_refs(step_row.argument_template or {})
        )
        template_fp = None
        if deferred_step:
            _cleaned_template, template_fp = canonical_operation_fingerprint(
                dict(step_row.argument_template)
            )
        if not (
            deferred_step
            and locked_operation.operation_key == step_row.operation_key
            and template_fp == step_row.operation_fingerprint
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "business operation does not match plan step operation key/fingerprint",
                context={"reason": "plan_operation_key_mismatch"},
            )
    expected_capability = f"{step_row.tool_contract_id}@{step_row.tool_contract_version}"
    if capabilities != (expected_capability,):
        raise TaskError(
            "capability_not_granted",
            "requested capabilities must match the single bound plan step contract",
            context={"reason": "plan_capability_mismatch"},
        )
    if payload_hash(dict(scope)) != payload_hash(dict(step_row.resource_scope)):
        raise TaskError(
            "resource_scope_denied",
            "resource_scope does not match plan step resource_scope",
            context={"reason": "plan_resource_scope_mismatch"},
        )
    from app.plans.execution import _resolve_plan_step_envelope

    _resolved_content, resolved_step_outputs, expected_envelope = (
        _resolve_plan_step_envelope(session, plan=plan_row, step=step_row)
    )
    expected_plan_context = expected_envelope["plan_context"]
    expected_content = expected_envelope["business_content"]
    expected_ctx_keys = (
        _PLAN_CONTEXT_KEYS | {"step_outputs"}
        if resolved_step_outputs
        else _PLAN_CONTEXT_KEYS
    )
    if set(plan_ctx.keys()) != expected_ctx_keys:
        raise TaskError(
            "task_idempotency_conflict",
            "payload.plan_context must match the exact plan context schema",
            context={"reason": "plan_context_invalid_schema"},
        )
    if payload_hash(dict(plan_ctx)) != payload_hash(expected_plan_context):
        raise TaskError(
            "task_idempotency_conflict",
            "payload.plan_context does not match the bound plan step",
            context={"reason": "plan_context_mismatch"},
        )
    if payload_hash(dict(nested_content)) != payload_hash(expected_content):
        raise TaskError(
            "task_idempotency_conflict",
            "payload.business_content does not match the bound plan step inputs",
            context={"reason": "plan_business_content_mismatch"},
        )
    _validate_step_completion_condition(step_row, normalized_goal)
    try:
        _cleaned_nested, nested_fp = canonical_operation_fingerprint(nested_content)
    except PlanError as exc:
        raise TaskError(
            "required_input_missing",
            str(exc),
            context={"reason": exc.reason_code, **exc.context},
        ) from exc
    if business_content is not None:
        try:
            _cleaned_arg, arg_fp = canonical_operation_fingerprint(business_content)
        except PlanError as exc:
            raise TaskError(
                "required_input_missing",
                str(exc),
                context={"reason": exc.reason_code, **exc.context},
            ) from exc
        if arg_fp != nested_fp:
            raise TaskError(
                "task_idempotency_conflict",
                "business_content conflicts with payload.business_content",
                context={"reason": "business_content_payload_mismatch"},
            )
    return plan_row, step_row


def _assert_plan_idempotency_task_allowed(
    session: Session,
    *,
    existing_task: Task,
    company_id: int,
    plan_row: Any,
    plan_step: Any,
) -> None:
    """Prevent plan-bound idempotency hits from reusing any other task."""
    from app.plans.models import PlanStepTask

    binding = session.scalar(
        select(PlanStepTask)
        .where(PlanStepTask.task_id == existing_task.task_id)
        .execution_options(populate_existing=True)
    )
    if (
        binding is None
        or binding.company_id != company_id
        or binding.step_row_id != plan_step.id
        or binding.plan_id != plan_row.plan_id
        or binding.revision != plan_row.revision
        or binding.step_id != plan_step.step_id
        or binding.binding_status != "active"
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "idempotency key matched an existing task outside this active plan step",
            context={
                "existing_task_id": existing_task.task_id,
                "reason": "plan_task_idempotency_reuse_forbidden",
            },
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
    dispatch_mode: str = "background",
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
    return _submit_task_impl(
        session,
        requester=requester,
        idempotency_key=idempotency_key,
        goal=goal,
        owner=owner,
        executor=executor,
        assignee=assignee,
        approver=approver,
        summary=summary,
        priority=priority,
        priority_authorized_by=priority_authorized_by,
        priority_rationale=priority_rationale,
        due_at=due_at,
        sla=sla,
        execution_mode=execution_mode,
        dispatch_mode=dispatch_mode,
        resource_scope=resource_scope,
        requested_capabilities=requested_capabilities,
        policy_set_id=policy_set_id,
        policy_version=policy_version,
        payload=payload,
        confirmation_ref=confirmation_ref,
        approval_ref=approval_ref,
        provided_inputs=provided_inputs,
        max_attempts=max_attempts,
        retry_budget=retry_budget,
        retry_safe=retry_safe,
        max_calls=max_calls,
        max_runtime_seconds=max_runtime_seconds,
        max_cost_units=max_cost_units,
        client_task_ref=client_task_ref,
        correlation_id=correlation_id,
        runtime_capabilities_verified=runtime_capabilities_verified,
        auth_source=auth_source,
        required_auth_scopes=required_auth_scopes,
        request_record_id=request_record_id,
        business_operation_id=business_operation_id,
        business_content=business_content,
        call_role=call_role,
        target_object_version=target_object_version,
        verification_target=verification_target,
        verification_round=verification_round,
        now=now,
    )


def _submit_task_impl(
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
    dispatch_mode: str = "background",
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
    _plan_step_ref: _PlanStepRef | None = None,
) -> Task:
    """Create, evaluate and (when admissible) queue one task.

    The submission idempotency key is scoped to the verified requester: the same
    key with the same canonical request returns the existing task without a
    second side effect; the same key with a different request is a conflict.
    """
    timestamp = now or _utcnow()
    _require_actor(requester)
    if dispatch_mode not in TASK_DISPATCH_MODES:
        raise TaskError(
            "required_input_missing",
            f"dispatch_mode must be one of {TASK_DISPATCH_MODES}",
            context={"field": "dispatch_mode", "dispatch_mode": dispatch_mode},
        )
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

        if _plan_step_ref is not None:
            plan_row, plan_step = _validate_plan_step_submission(
                session,
                plan_step_ref=_plan_step_ref,
                company_id=company_id,
                request_record_id=request_record_id,
                business_operation_id=business_operation_id,
                locked_operation=locked_operation,
                effective_call_role=effective_call_role,
                execution_mode=execution_mode,
                dispatch_mode=dispatch_mode,
                sla_value=sla_value,
                auth_source=auth_source,
                capabilities=capabilities,
                scope=scope,
                payload=payload,
                business_content=business_content,
                normalized_goal=normalized_goal,
            )
        else:
            plan_row, plan_step = None, None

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
                if plan_step is not None:
                    payload_source: Mapping[str, Any] = derived_execution_payload[
                        "business_content"
                    ]
                elif "business_content" in derived_execution_payload:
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
                    payload_source = nested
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
    else:
        plan_row, plan_step = _validate_plan_step_submission(
            session,
            plan_step_ref=_plan_step_ref,
            company_id=company_id,
            request_record_id=request_record_id,
            business_operation_id=business_operation_id,
            locked_operation=None,
            effective_call_role=call_role,
            execution_mode=execution_mode,
            dispatch_mode=dispatch_mode,
            sla_value=sla_value,
            auth_source=auth_source,
            capabilities=capabilities,
            scope=scope,
            payload=payload,
            business_content=business_content,
            normalized_goal=normalized_goal,
        )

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
        dispatch_mode=dispatch_mode,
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
        if plan_step is not None:
            _assert_plan_idempotency_task_allowed(
                session,
                existing_task=existing,
                company_id=company_id,
                plan_row=plan_row,
                plan_step=plan_step,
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
    if plan_step is not None and (
        contract.service_key != plan_step.service_key
        or contract.tool_contract_id != plan_step.tool_contract_id
        or contract.tool_contract_version != plan_step.tool_contract_version
        or not tool_contract_hash_matches(
            contract.tool_contract_hash, plan_step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "resolved catalog contract does not match the bound plan step",
            context={"reason": "plan_step_contract_mismatch"},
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
        dispatch_mode=dispatch_mode,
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
            if plan_step is not None:
                _assert_plan_idempotency_task_allowed(
                    session,
                    existing_task=existing,
                    company_id=company_id,
                    plan_row=plan_row,
                    plan_step=plan_step,
                )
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

    if plan_step is not None and plan_row is not None:
        from app.plans.models import PlanStepTask

        assert _plan_step_ref is not None
        bound_at = _plan_step_ref.bound_at or timestamp
        new_binding = PlanStepTask(
            company_id=company_id,
            request_id=plan_row.request_id,
            plan_row_id=plan_row.id,
            plan_id=plan_row.plan_id,
            revision=plan_row.revision,
            step_row_id=plan_step.id,
            step_id=plan_step.step_id,
            task_id=task.task_id,
            call_role=plan_step.call_role,
            binding_status="active",
            replaces_binding_id=_plan_step_ref.replaces_binding_id,
            bound_at=bound_at,
            created_at=bound_at,
            updated_at=bound_at,
        )
        try:
            with session.begin_nested():
                session.add(new_binding)
                session.flush()
        except IntegrityError as exc:
            raise TaskError(
                "task_duplicate",
                "plan step already has an active bound task",
                context={
                    "plan_id": plan_row.plan_id,
                    "revision": plan_row.revision,
                    "step_id": plan_step.step_id,
                    "reason": "plan_step_binding_conflict",
                },
            ) from exc

    ctx = _base_context(session, task, requester, now=timestamp)
    _run_transition(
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
