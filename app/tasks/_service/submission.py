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
