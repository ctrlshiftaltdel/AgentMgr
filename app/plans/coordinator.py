"""Static DAG plan coordinator (Phase 4 · P4-1 / Issue #198).

Manages the internal lifecycle of immutable static DAG plan revisions stored in
``plans``, ``plan_steps``, ``plan_step_tasks`` and ``plan_budget_ledger``
(migration ``0026_static_dag``):

* submit a trusted server-side static plan definition as a ``pending`` revision;
* activate the latest ``pending`` revision while atomically superseding the
  prior ``active`` revision (no restoration of old revisions);
* freeze unexecuted steps of an older revision and revoke their unused
  authorizations and pending todos (grants, unconsumed confirmations,
  pre-dispatch leases, pending workflows/approvals and pending clarifications);
* block conflicting writes while any overlapping operation or step is executing,
  cancelling, verifying, ``unknown``, already succeeded, or conflicts across
  revisions/services on a natural business key;
* revoke/close a plan revision when no conflicting in-flight/unknown work
  remains;
* compute fact-based §5.1 plan status summaries incorporating cross-revision
  cumulative budgets and cross-revision side effects (including escalating
  ``unknown`` results to ``needs_human`` when reconciliation budget is
  exhausted).

Cross-table lock ordering (strictly ascending primary keys within each layer):

    pg_advisory_xact_lock(plan_coord)
    -> HubRequest (FOR KEY SHARE)
    -> Plan (ORDER BY id)
    -> PlanStep (ORDER BY id) -> PlanStepTask (ORDER BY id)
    -> sorted pg_advisory_xact_lock(bizop)
    -> BusinessOperation (ORDER BY id)
    -> AuthorizationSource (sorted (source_kind, id))
    -> Task (ORDER BY id)
    -> TaskLease (ORDER BY id)
    -> Task sub-entities (TaskAttempt, TaskConfirmation, ExecutionGrant,
       WorkflowInstance, ApprovalStep)
    -> ClarificationQuestion (ORDER BY id)

None of the functions call ``session.commit()``; callers own the transaction
boundary.  All mutations execute inside a nested savepoint so any failure
leaves zero partial commits.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import check_dispatch_gate
from app.dispatch.registry import ConnectorRegistry
from app.governance.errors import GovernanceError
from app.governance.grants import revoke_grant
from app.governance.models import ExecutionGrant
from app.governance.principal import (
    GovernancePrincipal,
    audit_actor_id,
    is_system_recovery_principal,
    principal_ref,
    verified_service_identity,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.dag import (
    CanonicalPlanDag,
    DagValidationError,
    PlanDagSpec,
    PlanStepSpec,
    validate_and_normalize_plan_dag,
)
from app.plans.errors import PlanError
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
from app.plans.service import release_operation_writer
from app.tasks.auth_source import (
    auth_source_identity,
    extract_task_auth_source,
    is_task_auth_source_live,
    lock_auth_source_row,
)
from app.tasks.errors import TaskError
from app.tasks.models import (
    Task,
    TaskAttempt,
    TaskConfirmation,
    TaskLease,
)
from app.tasks.service import confirm_stop, request_cancel
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
)
from app.workflow.models import ApprovalStep, WorkflowInstance

__all__ = [
    "AUDIT_PLAN_REVISION_ACTIVATED",
    "AUDIT_PLAN_REVISION_CLOSED",
    "AUDIT_PLAN_REVISION_SUBMITTED",
    "AUDIT_PLAN_REVISION_SUPERSEDED",
    "AUDIT_PLAN_STATUS_UPDATED",
    "COORDINATOR_REASON_CODES",
    "PLAN_STATUS_SUMMARY_SCHEMA_VERSION",
    "FrozenRevisionEffects",
    "PlanActivationResult",
    "PlanCloseResult",
    "PlanCoordinatorError",
    "PlanStatusSummary",
    "PlanSubmissionResult",
    "activate_plan_revision",
    "revoke_plan_revision",
    "submit_plan_revision",
    "summarize_plan_status",
]

PLAN_STATUS_SUMMARY_SCHEMA_VERSION = "plan-status-summary-v1"

AUDIT_PLAN_REVISION_SUBMITTED = "plan.revision.submitted"
AUDIT_PLAN_REVISION_ACTIVATED = "plan.revision.activated"
AUDIT_PLAN_REVISION_SUPERSEDED = "plan.revision.superseded"
AUDIT_PLAN_REVISION_CLOSED = "plan.revision.closed"
AUDIT_PLAN_STATUS_UPDATED = "plan.status.updated"

COORDINATOR_REASON_CODES: frozenset[str] = frozenset(
    {
        "plan_untrusted_definition",
        "plan_actor_unauthorized",
        "plan_company_mismatch",
        "plan_request_not_found",
        "plan_request_mismatch",
        "plan_input_revision_invalid",
        "plan_not_found",
        "plan_id_mismatch",
        "plan_revision_conflict",
        "plan_revision_immutable",
        "plan_revision_not_activatable",
        "plan_catalog_unavailable",
        "plan_business_operation_invalid",
        "plan_business_operation_conflict",
        "plan_natural_key_conflict",
        "plan_conflict_in_flight",
        "plan_conflict_unknown",
        "plan_write_already_succeeded",
        "plan_budget_exceeded",
        "plan_state_conflict",
        "plan_close_blocked",
    }
)

_SIDE_EFFECT_CALL_ROLES: frozenset[str] = frozenset({"primary_write", "compensation"})
_FREEZABLE_TASK_STATES: frozenset[str] = frozenset(
    {
        "draft",
        "evaluated",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
        "queued",
    }
)
_BLOCKING_IN_FLIGHT_STATES: frozenset[str] = frozenset(
    {"dispatched", "running", "verifying", "cancel_requested"}
)
_SUCCEEDED_TASK_STATES: frozenset[str] = frozenset({"succeeded", "partial_success"})
_TERMINAL_REQUEST_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled"}
)
_FORBIDDEN_DYNAMIC_KEYS: frozenset[str] = frozenset(
    {
        "branch",
        "branches",
        "condition",
        "conditions",
        "loop",
        "for_each",
        "foreach",
        "while",
        "script",
        "code",
        "expression",
        "eval",
        "exec",
        "dynamic",
    }
)
_IN_FLIGHT_RESULT_MARKERS: tuple[str, ...] = (
    "committed_call_id",
    "in_flight_call_id",
    "dispatch_in_flight",
)
_EVIDENCE_PLAN_FROZEN_BEFORE_EXEC = "evidence:plan_frozen_before_exec"


class PlanCoordinatorError(Exception):
    """Deterministic rejection from the static DAG plan coordinator."""

    def __init__(
        self,
        reason_code: str,
        message: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        if reason_code not in COORDINATOR_REASON_CODES:
            raise ValueError(f"unknown plan coordinator reason code: {reason_code!r}")
        self.reason_code = reason_code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(message or f"plan coordinator rejected: {reason_code}")

    def to_dict(self) -> dict[str, Any]:
        return {"reason_code": self.reason_code, **self.context}


@dataclass(frozen=True)
class FrozenRevisionEffects:
    """Artifacts frozen or revoked while superseding/closing plan steps."""

    frozen_step_ids: tuple[str, ...] = ()
    deactivated_binding_ids: tuple[int, ...] = ()
    revoked_grant_ids: tuple[str, ...] = ()
    expired_confirmation_ids: tuple[str, ...] = ()
    cancelled_workflow_ids: tuple[int, ...] = ()
    cancelled_clarification_ids: tuple[str, ...] = ()
    released_lease_ids: tuple[int, ...] = ()
    cancelled_task_ids: tuple[str, ...] = ()
    released_operation_ids: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (
            self.frozen_step_ids
            or self.deactivated_binding_ids
            or self.revoked_grant_ids
            or self.expired_confirmation_ids
            or self.cancelled_workflow_ids
            or self.cancelled_clarification_ids
            or self.released_lease_ids
            or self.cancelled_task_ids
            or self.released_operation_ids
        )


@dataclass(frozen=True)
class PlanStatusSummary:
    """Fact-based §5.1 plan status aggregation."""

    plan_id: str
    revision: int
    revision_state: str
    status: str
    reason_code: str | None
    budget_max_steps: int
    budget_max_calls: int
    used_calls: int
    remaining_calls: int
    budget_max_cost_units: Decimal | None
    used_cost_units: Decimal
    remaining_cost_units: Decimal | None
    budget_max_runtime_seconds: int
    budget_calls_exhausted: bool
    budget_cost_exhausted: bool
    budget_exhausted: bool
    has_side_effects: bool
    cross_revision_side_effects: bool
    retained_results: tuple[dict[str, Any], ...]
    incomplete_steps: tuple[dict[str, Any], ...]
    unknown_steps: tuple[dict[str, Any], ...]
    needs_human_steps: tuple[dict[str, Any], ...]
    pending_clarifications: tuple[str, ...]
    steps: tuple[dict[str, Any], ...]
    delivery_status: str
    computed_at: datetime
    budget_deadline_exceeded: bool = False
    budget_runtime_exhausted: bool = False
    elapsed_runtime_seconds: int = 0
    deadline_at: datetime | None = None
    earliest_activated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PLAN_STATUS_SUMMARY_SCHEMA_VERSION,
            "plan_id": self.plan_id,
            "revision": self.revision,
            "revision_state": self.revision_state,
            "status": self.status,
            "reason_code": self.reason_code,
            "budget": {
                "max_steps": self.budget_max_steps,
                "max_calls": self.budget_max_calls,
                "used_calls": self.used_calls,
                "remaining_calls": self.remaining_calls,
                "max_cost_units": _format_decimal_or_none(self.budget_max_cost_units),
                "used_cost_units": _format_decimal(self.used_cost_units),
                "remaining_cost_units": _format_decimal_or_none(
                    self.remaining_cost_units
                ),
                "max_runtime_seconds": self.budget_max_runtime_seconds,
                "elapsed_runtime_seconds": self.elapsed_runtime_seconds,
                "deadline_at": (
                    _rfc3339(self.deadline_at)
                    if self.deadline_at is not None
                    else None
                ),
                "earliest_activated_at": (
                    _rfc3339(self.earliest_activated_at)
                    if self.earliest_activated_at is not None
                    else None
                ),
                "exhausted": self.budget_exhausted,
                "calls_exhausted": self.budget_calls_exhausted,
                "cost_exhausted": self.budget_cost_exhausted,
                "deadline_exceeded": self.budget_deadline_exceeded,
                "runtime_exhausted": self.budget_runtime_exhausted,
            },
            "has_side_effects": self.has_side_effects,
            "cross_revision_side_effects": self.cross_revision_side_effects,
            "retained_results": [dict(item) for item in self.retained_results],
            "incomplete_steps": [dict(item) for item in self.incomplete_steps],
            "unknown_steps": [dict(item) for item in self.unknown_steps],
            "needs_human_steps": [dict(item) for item in self.needs_human_steps],
            "pending_clarifications": list(self.pending_clarifications),
            "steps": [dict(item) for item in self.steps],
            "delivery_status": self.delivery_status,
            "computed_at": _rfc3339(self.computed_at),
        }


@dataclass(frozen=True)
class PlanSubmissionResult:
    """Result of submitting a new ``pending`` static DAG plan revision."""

    plan: Plan
    steps: tuple[PlanStep, ...]
    plan_hash: str
    canonical_plan: dict[str, Any]
    frozen_effects: FrozenRevisionEffects
    superseded_pending_revisions: tuple[int, ...]


@dataclass(frozen=True)
class PlanActivationResult:
    """Result of activating the latest ``pending`` revision."""

    plan: Plan
    superseded_revisions: tuple[int, ...]
    frozen_effects: FrozenRevisionEffects
    summary: PlanStatusSummary


@dataclass(frozen=True)
class PlanCloseResult:
    """Result of revoking/closing a plan revision."""

    plan: Plan
    frozen_effects: FrozenRevisionEffects
    summary: PlanStatusSummary


@dataclass(frozen=True)
class _ResolvedStepCatalog:
    service_id: int
    capability_id: int
    service_key: str
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str


@dataclass
class _LockedPlanContext:
    req: HubRequest
    plans: list[Plan]
    steps: list[PlanStep]
    bindings: list[PlanStepTask]
    operations: dict[int, BusinessOperation]
    ops_by_service_key: dict[tuple[int, str], BusinessOperation]
    ops_by_key: dict[str, list[BusinessOperation]]
    ops_by_natural_key: dict[str, list[BusinessOperation]]
    tasks: dict[str, Task]
    leases_by_task: dict[str, list[TaskLease]]
    attempts_by_task: dict[str, list[TaskAttempt]]
    confirmations_by_task: dict[str, list[TaskConfirmation]]
    workflows_by_id: dict[int, WorkflowInstance]
    approval_steps_by_wf: dict[int, list[ApprovalStep]]
    clarifications: list[ClarificationQuestion]
    grants_by_id: dict[str, ExecutionGrant]
    auth_sources: dict[tuple[str, int], HubToken | EmployeeChannelBinding]
    steps_by_plan_row: dict[int, list[PlanStep]]
    bindings_by_step_row: dict[int, list[PlanStepTask]]


# ---------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _rfc3339(value: datetime) -> str:
    utc_value = _to_utc(value)
    spec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=spec).replace("+00:00", "Z")


def _parse_rfc3339_utc(value: str | None) -> datetime | None:
    if value is None:
        return None
    return _to_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _format_decimal(value: Decimal) -> str:
    normalized = value.normalize()
    if normalized == 0:
        return "0"
    rendered = format(normalized, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered or "0"


def _format_decimal_or_none(value: Decimal | None) -> str | None:
    return _format_decimal(value) if value is not None else None


def _natural_key_from_op_key(operation_key: str | None) -> str | None:
    if isinstance(operation_key, str) and ":" in operation_key:
        return operation_key
    return None


def _lock_key_for_op(operation_key: str, natural_key: str | None) -> str:
    return natural_key or operation_key


def _acquire_advisory_lock(session: Session, lock_key: str) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": lock_key},
    )


def _acquire_bizop_locks(
    session: Session,
    *,
    company_id: int,
    bizop_keys: Iterable[str],
) -> None:
    for key in sorted({k for k in bizop_keys if k}):
        _acquire_advisory_lock(session, f"bizop:{company_id}:{key}")


def _reject_dynamic_constructs(value: Any, *, step_id: str, field: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            lowered = str(key).lower()
            if lowered in _FORBIDDEN_DYNAMIC_KEYS:
                raise PlanCoordinatorError(
                    "plan_untrusted_definition",
                    "dynamic branching, loops, and scripts are forbidden in static plan DAGs",
                    context={"step_id": step_id, "field": field, "key": lowered},
                )
            _reject_dynamic_constructs(item, step_id=step_id, field=field)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_dynamic_constructs(item, step_id=step_id, field=field)


def _audit(
    session: Session,
    *,
    actor: GovernancePrincipal,
    action: str,
    plan_id: str,
    request_ref: str,
    details: Mapping[str, Any],
) -> None:
    record_event(
        session,
        actor_id=audit_actor_id(actor),
        action=action,
        resource_type="plan",
        resource_id=plan_id,
        request_id=request_ref,
        details=dict(details),
    )


# ---------------------------------------------------------------------------
# Principal, organization & request verification
# ---------------------------------------------------------------------------


def _require_verified_actor(
    session: Session,
    actor: GovernancePrincipal,
    *,
    company_id: int,
    allow_system_recovery: bool = False,
) -> None:
    if not _is_int(company_id) or company_id <= 0:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "company_id must be a positive integer",
            context={"field": "company_id"},
        )
    if actor is None or not isinstance(actor, GovernancePrincipal):
        raise PlanCoordinatorError(
            "plan_actor_unauthorized",
            "verified GovernancePrincipal is required",
        )
    try:
        actor.require_active()
    except GovernanceError as exc:
        raise PlanCoordinatorError(
            "plan_actor_unauthorized",
            "actor principal is not active",
            context={"reason": exc.reason_code},
        ) from exc
    if actor.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "actor belongs to a different company",
        )
    company = session.scalar(
        select(Company)
        .where(Company.id == company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "company is missing or inactive",
        )
    if actor.principal_type == "person":
        if not _is_int(actor.employee_id) or actor.employee_id is None:
            raise PlanCoordinatorError(
                "plan_actor_unauthorized",
                "person actor requires a valid employee_id",
            )
        if actor.principal_id != principal_ref("prin", actor.employee_id):
            raise PlanCoordinatorError(
                "plan_actor_unauthorized",
                "person principal_id does not match employee_id",
            )
        employee = session.scalar(
            select(Employee)
            .where(Employee.id == actor.employee_id)
            .execution_options(populate_existing=True)
        )
        if (
            employee is None
            or employee.status != "active"
            or employee.company_id != company_id
        ):
            raise PlanCoordinatorError(
                "plan_actor_unauthorized",
                "actor employee is missing, inactive, or cross-company",
            )
        return
    if actor.principal_type == "service":
        if allow_system_recovery and is_system_recovery_principal(
            actor, company_id=company_id
        ):
            return
        if is_system_recovery_principal(actor, company_id=company_id):
            raise PlanCoordinatorError(
                "plan_actor_unauthorized",
                "system recovery principal cannot mutate plan revisions",
            )
        identity = verified_service_identity(session, actor)
        if identity is None or identity.company_id != company_id:
            raise PlanCoordinatorError(
                "plan_actor_unauthorized",
                "service actor failed active identity verification",
            )
        return
    raise PlanCoordinatorError(
        "plan_actor_unauthorized",
        "unsupported actor principal type for plan coordination",
        context={"principal_type": actor.principal_type},
    )


def _actor_is_request_requester(
    actor: GovernancePrincipal,
    req: HubRequest,
) -> bool:
    if actor.company_id != req.company_id:
        return False
    if actor.principal_id != req.requester_principal_id:
        return False
    if actor.principal_type == "person":
        if (
            req.requester_employee_id is not None
            and actor.employee_id != req.requester_employee_id
        ):
            return False
        return True
    if actor.principal_type == "service":
        return True
    return False


def _actor_is_persisted_plan_owner(
    actor: GovernancePrincipal,
    req: HubRequest,
    plan: Plan,
) -> bool:
    if actor.principal_type != "person":
        return False
    if plan.company_id != req.company_id or actor.company_id != plan.company_id:
        return False
    if not plan.owner_principal_id.startswith("prin_"):
        return False
    if actor.principal_id != plan.owner_principal_id:
        return False
    if plan.owner_employee_id is None or actor.employee_id != plan.owner_employee_id:
        return False
    return actor.principal_id == principal_ref("prin", plan.owner_employee_id)


def _authorize_request_actor(
    actor: GovernancePrincipal,
    req: HubRequest,
    *,
    owner_plans: Sequence[Plan] = (),
) -> None:
    if _actor_is_request_requester(actor, req):
        return
    if any(
        _actor_is_persisted_plan_owner(actor, req, plan) for plan in owner_plans
    ):
        return
    raise PlanCoordinatorError(
        "plan_actor_unauthorized",
        "actor is not authorized to coordinate plans for this request",
        context={"request_id": req.request_id},
    )


def _is_active_pending_clarification(
    question: ClarificationQuestion,
    *,
    req: HubRequest,
    timestamp: datetime,
) -> bool:
    return (
        question.company_id == req.company_id
        and question.status == "pending"
        and question.plan_revision == req.plan_revision
        and _to_utc(question.expires_at) > timestamp
    )


def _validate_owner_employee(
    session: Session,
    *,
    company_id: int,
    owner_principal_id: str,
    owner_employee_id: int | None,
) -> int:
    if not owner_principal_id.startswith("prin_"):
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            "unsupported owner_principal_id; only person owners are supported",
            context={"field": "owner_principal_id"},
        )
    if (
        not _is_int(owner_employee_id)
        or owner_employee_id is None
        or owner_employee_id <= 0
    ):
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            "person owner_principal_id requires owner_employee_id",
            context={"field": "owner_employee_id"},
        )
    if owner_principal_id != principal_ref("prin", owner_employee_id):
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            "owner_principal_id does not match owner_employee_id",
            context={"field": "owner_employee_id"},
        )
    emp = session.scalar(
        select(Employee)
        .where(Employee.id == owner_employee_id)
        .execution_options(populate_existing=True)
    )
    if emp is None or emp.status != "active" or emp.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "owner employee is missing, inactive, or cross-company",
            context={"field": "owner_employee_id"},
        )
    return owner_employee_id


def _validate_step_catalog(
    session: Session,
    *,
    company_id: int,
    steps: Sequence[PlanStepSpec | PlanStep],
    registry: ConnectorRegistry | None,
) -> dict[str, _ResolvedStepCatalog]:
    resolved: dict[str, _ResolvedStepCatalog] = {}
    for step in steps:
        service = session.scalar(
            select(DispatchService)
            .where(DispatchService.service_key == step.service_key)
            .execution_options(populate_existing=True)
        )
        if service is None:
            raise PlanCoordinatorError(
                "plan_catalog_unavailable",
                "referenced dispatch service does not exist",
                context={"step_id": step.step_id, "service_key": step.service_key},
            )
        cap = session.scalar(
            select(DispatchCapability)
            .where(
                DispatchCapability.service_id == service.id,
                DispatchCapability.tool_contract_id == step.tool_contract_id,
                DispatchCapability.tool_contract_version == step.tool_contract_version,
            )
            .execution_options(populate_existing=True)
        )
        if cap is None:
            raise PlanCoordinatorError(
                "plan_catalog_unavailable",
                "referenced dispatch capability contract does not exist",
                context={
                    "step_id": step.step_id,
                    "service_key": step.service_key,
                    "tool_contract_id": step.tool_contract_id,
                    "tool_contract_version": step.tool_contract_version,
                },
            )
        svc_link = session.scalar(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service.id,
                DispatchServiceCompany.company_id == company_id,
            )
        )
        cap_link = session.scalar(
            select(DispatchCapabilityCompany.company_id).where(
                DispatchCapabilityCompany.capability_id == cap.id,
                DispatchCapabilityCompany.company_id == company_id,
            )
        )
        if svc_link is None or cap_link is None:
            raise PlanCoordinatorError(
                "plan_catalog_unavailable",
                "service or capability is not applicable to this company",
                context={
                    "step_id": step.step_id,
                    "service_key": step.service_key,
                    "reason": "company_not_applicable",
                },
            )
        decision = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=step.service_key,
            tool_contract_id=step.tool_contract_id,
            tool_contract_version=step.tool_contract_version,
            tool_contract_hash=step.tool_contract_hash,
            registry=registry,
        )
        if not decision.allowed:
            raise PlanCoordinatorError(
                "plan_catalog_unavailable",
                "dispatch catalog gate rejected plan step contract",
                context={
                    "step_id": step.step_id,
                    "service_key": step.service_key,
                    "tool_contract_id": step.tool_contract_id,
                    "reason": decision.reason_code or "catalog_rejected",
                },
            )
        resolved[step.step_id] = _ResolvedStepCatalog(
            service_id=service.id,
            capability_id=cap.id,
            service_key=service.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=step.tool_contract_hash,
        )
    return resolved


# ---------------------------------------------------------------------------
# Deadlock-free locking in global DAG order
# ---------------------------------------------------------------------------


def _lock_plan_scope(
    session: Session,
    *,
    company_id: int,
    request_id: int,
    extra_op_ids: Iterable[int] = (),
    extra_op_keys: Iterable[str] = (),
) -> _LockedPlanContext:
    """Lock the full plan graph strictly in global DAG order.

    Order:
        advisory(plan_coord)
        -> HubRequest (FOR KEY SHARE)
        -> Plan (ORDER BY id)
        -> PlanStep (ORDER BY id) -> PlanStepTask (ORDER BY id)
        -> sorted advisory(bizop)
        -> BusinessOperation (ORDER BY id)
        -> AuthorizationSource (sorted (source_kind, id))
        -> Task (ORDER BY id) -> TaskLease (ORDER BY id)
        -> Task sub-entities (ORDER BY id)
        -> ClarificationQuestion (ORDER BY id)

    ``FOR KEY SHARE`` on ``HubRequest`` is compatible with ``FOR NO KEY UPDATE``
    from ``hub_service._sync_linked_requests`` (avoiding AB-BA deadlocks with
    ``execute_hub_task`` / ``cancel_hub_task``) while still serializing against
    ``FOR UPDATE`` callers (``clarifications.py``, ``register_or_get_request``)
    that lock ``HubRequest`` before ``bizop`` / ``BusinessOperation`` / ``Task``.
    ``bizop:`` advisory locks are acquired only after ``Plan -> PlanStep ->
    PlanStepTask`` row locks so concurrent execution paths cannot deadlock.
    """
    _acquire_advisory_lock(session, f"plan_coord:{company_id}:{request_id}")

    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == request_id)
        .with_for_update(read=True, key_share=True)
        .execution_options(populate_existing=True)
    )
    if req is None:
        raise PlanCoordinatorError(
            "plan_request_not_found",
            "request record not found",
            context={"request_id": request_id},
        )
    if req.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "request record belongs to a different company",
            context={"request_id": req.request_id},
        )

    plans = list(
        session.scalars(
            select(Plan)
            .where(Plan.request_id == request_id)
            .order_by(Plan.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    plan_row_ids = [p.id for p in plans]

    steps: list[PlanStep] = []
    bindings: list[PlanStepTask] = []
    if plan_row_ids:
        steps = list(
            session.scalars(
                select(PlanStep)
                .where(PlanStep.plan_row_id.in_(plan_row_ids))
                .order_by(PlanStep.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        bindings = list(
            session.scalars(
                select(PlanStepTask)
                .where(PlanStepTask.plan_row_id.in_(plan_row_ids))
                .order_by(PlanStepTask.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )

    # Collect real BusinessOperation references from locked PlanStep /
    # PlanStepTask rows (plus caller extras for a not-yet-inserted revision).
    all_op_ids: set[int] = {oid for oid in extra_op_ids if _is_int(oid) and oid > 0}
    all_op_keys: set[str] = {k for k in extra_op_keys if isinstance(k, str) and k}
    for s in steps:
        if s.operation_id is not None:
            all_op_ids.add(s.operation_id)
        if s.operation_key is not None:
            all_op_keys.add(s.operation_key)
    if bindings:
        bound_task_ids = sorted({b.task_id for b in bindings})
        with session.no_autoflush:
            for linked_op_id in session.scalars(
                select(BusinessOperationTask.operation_id).where(
                    BusinessOperationTask.company_id == company_id,
                    BusinessOperationTask.task_id.in_(bound_task_ids),
                )
            ):
                all_op_ids.add(int(linked_op_id))

    all_nat_keys: set[str] = {
        nat for k in all_op_keys if (nat := _natural_key_from_op_key(k)) is not None
    }

    # Re-read real (operation_key, natural_business_key) metadata from DB
    # before acquiring sorted bizop: advisory locks.
    seed_clauses = []
    if all_op_ids:
        seed_clauses.append(BusinessOperation.id.in_(sorted(all_op_ids)))
    if all_op_keys:
        seed_clauses.append(BusinessOperation.operation_key.in_(sorted(all_op_keys)))
    if all_nat_keys:
        seed_clauses.append(
            BusinessOperation.natural_business_key.in_(sorted(all_nat_keys))
        )

    bizop_lock_keys: set[str] = {
        _lock_key_for_op(k, _natural_key_from_op_key(k)) for k in all_op_keys
    }
    if seed_clauses:
        with session.no_autoflush:
            for op_key, nat_key in session.execute(
                select(
                    BusinessOperation.operation_key,
                    BusinessOperation.natural_business_key,
                ).where(
                    BusinessOperation.company_id == company_id,
                    or_(*seed_clauses),
                )
            ):
                all_op_keys.add(op_key)
                if nat_key is not None:
                    all_nat_keys.add(nat_key)
                bizop_lock_keys.add(_lock_key_for_op(op_key, nat_key))

    _acquire_bizop_locks(
        session,
        company_id=company_id,
        bizop_keys=bizop_lock_keys,
    )

    operations: dict[int, BusinessOperation] = {}
    if seed_clauses:
        lock_clauses = []
        if all_op_ids:
            lock_clauses.append(BusinessOperation.id.in_(sorted(all_op_ids)))
        if all_op_keys:
            lock_clauses.append(
                BusinessOperation.operation_key.in_(sorted(all_op_keys))
            )
        if all_nat_keys:
            lock_clauses.append(
                BusinessOperation.natural_business_key.in_(sorted(all_nat_keys))
            )
        locked_ops = list(
            session.scalars(
                select(BusinessOperation)
                .where(or_(*lock_clauses))
                .order_by(BusinessOperation.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for op in locked_ops:
            if op.company_id == company_id:
                op_lock_key = _lock_key_for_op(
                    op.operation_key, op.natural_business_key
                )
                if op_lock_key not in bizop_lock_keys:
                    raise PlanCoordinatorError(
                        "plan_state_conflict",
                        "business operation key changed concurrently; retry transaction",
                        context={"operation_id": op.operation_id},
                    )
            operations[op.id] = op

    # Gather every Task ID referenced by bindings, operations, or request links.
    task_ids: set[str] = {b.task_id for b in bindings}
    for op in operations.values():
        if op.company_id == company_id and op.active_writer_task_id:
            task_ids.add(op.active_writer_task_id)
    if operations:
        same_co_op_ids = sorted(
            op_id for op_id, op in operations.items() if op.company_id == company_id
        )
        if same_co_op_ids:
            with session.no_autoflush:
                for linked_tid in session.scalars(
                    select(BusinessOperationTask.task_id).where(
                        BusinessOperationTask.company_id == company_id,
                        BusinessOperationTask.operation_id.in_(same_co_op_ids),
                    )
                ):
                    task_ids.add(linked_tid)

    # Peek authorization sources unlocked and lock them strictly before Task rows.
    auth_identities: dict[tuple[str, int], dict[str, Any]] = {}
    if task_ids:
        with session.no_autoflush:
            for tid, result_doc in session.execute(
                select(Task.task_id, Task.result)
                .where(Task.task_id.in_(sorted(task_ids)))
                .execution_options(populate_existing=True)
            ):
                del tid
                auth_doc = extract_task_auth_source(result_doc)
                ident = auth_source_identity(auth_doc)
                if ident is not None and auth_doc is not None:
                    auth_identities.setdefault(ident, auth_doc)

    auth_sources: dict[tuple[str, int], HubToken | EmployeeChannelBinding] = {}
    for ident in sorted(auth_identities):
        locked_auth = lock_auth_source_row(session, auth_identities[ident])
        if locked_auth is not None:
            auth_sources[ident] = locked_auth

    tasks: dict[str, Task] = {}
    if task_ids:
        locked_tasks = list(
            session.scalars(
                select(Task)
                .where(Task.task_id.in_(sorted(task_ids)))
                .order_by(Task.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for task in locked_tasks:
            # Verify auth source identity did not change between peek and lock.
            live_ident = auth_source_identity(extract_task_auth_source(task.result))
            if live_ident is not None and live_ident not in auth_identities:
                raise PlanCoordinatorError(
                    "plan_state_conflict",
                    "task authorization source changed concurrently; retry transaction",
                    context={"task_id": task.task_id},
                )
            tasks[task.task_id] = task

    leases_by_task: dict[str, list[TaskLease]] = {}
    attempts_by_task: dict[str, list[TaskAttempt]] = {}
    confirmations_by_task: dict[str, list[TaskConfirmation]] = {}
    grants_by_id: dict[str, ExecutionGrant] = {}
    workflows_by_id: dict[int, WorkflowInstance] = {}
    approval_steps_by_wf: dict[int, list[ApprovalStep]] = {}

    if tasks:
        locked_task_ids = sorted(tasks)
        for lease in session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id.in_(locked_task_ids))
            .order_by(TaskLease.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            leases_by_task.setdefault(lease.task_id, []).append(lease)

        for attempt in session.scalars(
            select(TaskAttempt)
            .where(TaskAttempt.task_id.in_(locked_task_ids))
            .order_by(TaskAttempt.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            attempts_by_task.setdefault(attempt.task_id, []).append(attempt)

        for conf in session.scalars(
            select(TaskConfirmation)
            .where(TaskConfirmation.task_id.in_(locked_task_ids))
            .order_by(TaskConfirmation.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            confirmations_by_task.setdefault(conf.task_id, []).append(conf)

        grant_ids = sorted(
            {t.grant_id for t in tasks.values() if t.grant_id is not None}
        )
        if grant_ids:
            for grant in session.scalars(
                select(ExecutionGrant)
                .where(ExecutionGrant.grant_id.in_(grant_ids))
                .order_by(ExecutionGrant.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ):
                grants_by_id[grant.grant_id] = grant

        wf_ids = sorted(
            {
                t.workflow_instance_id
                for t in tasks.values()
                if t.workflow_instance_id is not None
            }
        )
        if wf_ids:
            for wf in session.scalars(
                select(WorkflowInstance)
                .where(WorkflowInstance.id.in_(wf_ids))
                .order_by(WorkflowInstance.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ):
                workflows_by_id[wf.id] = wf
            for ap_step in session.scalars(
                select(ApprovalStep)
                .where(ApprovalStep.instance_id.in_(wf_ids))
                .order_by(ApprovalStep.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ):
                approval_steps_by_wf.setdefault(ap_step.instance_id, []).append(
                    ap_step
                )

    clarifications = list(
        session.scalars(
            select(ClarificationQuestion)
            .where(ClarificationQuestion.request_id == request_id)
            .order_by(ClarificationQuestion.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )

    ops_by_service_key: dict[tuple[int, str], BusinessOperation] = {}
    ops_by_key: dict[str, list[BusinessOperation]] = {}
    ops_by_natural_key: dict[str, list[BusinessOperation]] = {}
    for op in operations.values():
        if op.company_id != company_id:
            continue
        ops_by_service_key[(op.service_id, op.operation_key)] = op
        ops_by_key.setdefault(op.operation_key, []).append(op)
        if op.natural_business_key is not None:
            ops_by_natural_key.setdefault(op.natural_business_key, []).append(op)

    steps_by_plan_row: dict[int, list[PlanStep]] = {}
    for s in steps:
        steps_by_plan_row.setdefault(s.plan_row_id, []).append(s)
    bindings_by_step_row: dict[int, list[PlanStepTask]] = {}
    for b in bindings:
        bindings_by_step_row.setdefault(b.step_row_id, []).append(b)

    return _LockedPlanContext(
        req=req,
        plans=plans,
        steps=steps,
        bindings=bindings,
        operations=operations,
        ops_by_service_key=ops_by_service_key,
        ops_by_key=ops_by_key,
        ops_by_natural_key=ops_by_natural_key,
        tasks=tasks,
        leases_by_task=leases_by_task,
        attempts_by_task=attempts_by_task,
        confirmations_by_task=confirmations_by_task,
        workflows_by_id=workflows_by_id,
        approval_steps_by_wf=approval_steps_by_wf,
        clarifications=clarifications,
        grants_by_id=grants_by_id,
        auth_sources=auth_sources,
        steps_by_plan_row=steps_by_plan_row,
        bindings_by_step_row=bindings_by_step_row,
    )


# ---------------------------------------------------------------------------
# Task / Operation fact classification helpers
# ---------------------------------------------------------------------------


def _has_in_flight_attempt(attempts: Sequence[TaskAttempt]) -> bool:
    return any(
        att.ended_at is None
        or att.state in {"dispatched", "running", "verifying", "unknown"}
        for att in attempts
    )


def _has_consumed_confirmation(
    task: Task, confirmations: Sequence[TaskConfirmation]
) -> bool:
    if any(
        conf.status == "consumed"
        or conf.consumed_at is not None
        or conf.consumed_by_call_id is not None
        for conf in confirmations
    ):
        return True
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if any(bool(result_doc.get(key)) for key in _IN_FLIGHT_RESULT_MARKERS):
        return True
    attempt_calls = result_doc.get("attempt_call_ids")
    return isinstance(attempt_calls, Mapping) and any(
        bool(v) for v in attempt_calls.values()
    )


def _grant_has_call_usage(grant: ExecutionGrant | None) -> bool:
    if grant is None:
        return False
    usage = grant.usage if isinstance(grant.usage, Mapping) else {}
    return (
        grant.status == "consumed"
        or grant.consumed_by_call_id is not None
        or int(usage.get("calls_consumed") or 0) > 0
        or int(usage.get("concurrent_calls") or 0) > 0
    )


def _has_sufficient_no_side_effect_evidence(
    task: Task,
    attempts: Sequence[TaskAttempt],
    confirmations: Sequence[TaskConfirmation],
    grant: ExecutionGrant | None,
    task_ops: Sequence[BusinessOperation],
) -> bool:
    """Return True only when a freezable task is provably unexecuted with zero side effects."""
    if task.attempt != 0 or attempts:
        return False
    if _has_consumed_confirmation(task, confirmations):
        return False
    if _grant_has_call_usage(grant):
        return False
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if result_doc.get("side_effect_conclusion") in {
        SIDE_EFFECT_PRESENT,
        SIDE_EFFECT_UNKNOWN,
    }:
        return False
    if result_doc.get("no_side_effects") is False:
        return False
    if any(op.status in {"unknown", "succeeded", "compensated"} for op in task_ops):
        return False
    return True


def _step_cost_affordable(
    step: PlanStep, *, used_cost: Decimal, max_cost: Decimal | None
) -> bool:
    if max_cost is None:
        return True
    return used_cost + Decimal(str(step.estimated_cost_units)) <= max_cost


def _has_side_effect_evidence(
    task: Task | None,
    attempts: Sequence[TaskAttempt],
    op: BusinessOperation | None,
) -> bool:
    if task is not None and task.state in _SUCCEEDED_TASK_STATES:
        return True
    if any(att.side_effect_conclusion == SIDE_EFFECT_PRESENT for att in attempts):
        return True
    if op is not None and op.status in {"succeeded", "compensated"}:
        return True
    return False


def _task_has_unknown_state(
    task: Task, attempts: Sequence[TaskAttempt]
) -> bool:
    if task.state == "unknown":
        return True
    if task.state == "failed" and not task.stop_confirmed:
        return True
    if task.state == "failed" and any(
        att.side_effect_conclusion not in {SIDE_EFFECT_NONE, SIDE_EFFECT_PRESENT}
        and att.attempt_number == task.attempt
        for att in attempts
    ):
        return True
    return any(att.state == "unknown" for att in attempts)


def _task_blocking_kind(
    task: Task,
    attempts: Sequence[TaskAttempt],
    confirmations: Sequence[TaskConfirmation],
    grant: ExecutionGrant | None,
) -> str | None:
    """Return ``'succeeded'``, ``'unknown'``, ``'in_flight'``, or ``None``."""
    if task.state in _SUCCEEDED_TASK_STATES:
        return "succeeded"
    if _task_has_unknown_state(task, attempts):
        return "unknown"
    if task.state in _BLOCKING_IN_FLIGHT_STATES:
        return "in_flight"
    if _has_in_flight_attempt(attempts):
        return "in_flight"
    if any(att.attempt_number > task.attempt for att in attempts):
        return "in_flight"
    if _has_consumed_confirmation(task, confirmations):
        # A terminal/failed stop-confirmed task with a consumed confirmation and
        # explicit side_effect_conclusion == 'NONE' is no longer in flight.
        if task.state in {"denied", "cancelled", "timed_out"} and task.stop_confirmed:
            return None
        if task.state == "failed" and task.stop_confirmed:
            latest = max(attempts, key=lambda a: a.attempt_number, default=None)
            if latest is not None and latest.side_effect_conclusion == SIDE_EFFECT_PRESENT:
                return "succeeded"
            if latest is not None and latest.side_effect_conclusion == SIDE_EFFECT_NONE:
                return None
            return "unknown"
        return "in_flight"
    if _grant_has_call_usage(grant):
        if task.state in {"denied", "cancelled", "timed_out"} and task.stop_confirmed:
            return None
        if task.state == "failed" and task.stop_confirmed:
            latest = max(attempts, key=lambda a: a.attempt_number, default=None)
            if latest is not None and latest.side_effect_conclusion == SIDE_EFFECT_PRESENT:
                return "succeeded"
            if latest is not None and latest.side_effect_conclusion == SIDE_EFFECT_NONE:
                return None
            return "unknown"
        return "in_flight"
    if task.state == "failed":
        latest = max(attempts, key=lambda a: a.attempt_number, default=None)
        if latest is not None and latest.side_effect_conclusion == SIDE_EFFECT_PRESENT:
            return "succeeded"
    if task.state == "queued" and task.attempt >= 1:
        # Prior attempt must be stop-confirmed with explicit NONE side effects
        # before a requeued task may be frozen safely.
        if any(att.side_effect_conclusion == SIDE_EFFECT_PRESENT for att in attempts):
            return "succeeded"
        if not task.stop_confirmed or any(
            att.side_effect_conclusion != SIDE_EFFECT_NONE for att in attempts
        ):
            return "unknown"
    return None


def _raise_for_blocking_kind(
    kind: str,
    *,
    step_id: str,
    message_suffix: str,
    context: Mapping[str, Any],
) -> None:
    if kind == "succeeded":
        raise PlanCoordinatorError(
            "plan_write_already_succeeded",
            f"cannot redo already succeeded write ({message_suffix})",
            context={"step_id": step_id, **context},
        )
    if kind == "unknown":
        raise PlanCoordinatorError(
            "plan_conflict_unknown",
            f"operation has unknown side effects ({message_suffix})",
            context={"step_id": step_id, **context},
        )
    raise PlanCoordinatorError(
        "plan_conflict_in_flight",
        f"conflicting operation is executing, verifying, or cancelling ({message_suffix})",
        context={"step_id": step_id, **context},
    )


def _matching_ops_for_step(
    ctx: _LockedPlanContext,
    *,
    operation_key: str | None,
    bound_op_id: int | None,
) -> list[BusinessOperation]:
    matched: dict[int, BusinessOperation] = {}
    nat_keys: set[str] = set()
    if bound_op_id is not None and bound_op_id in ctx.operations:
        op = ctx.operations[bound_op_id]
        matched[op.id] = op
        if op.natural_business_key is not None:
            nat_keys.add(op.natural_business_key)
    if operation_key is not None:
        for op in ctx.ops_by_key.get(operation_key, ()):
            matched[op.id] = op
            if op.natural_business_key is not None:
                nat_keys.add(op.natural_business_key)
        derived_nat = _natural_key_from_op_key(operation_key)
        if derived_nat is not None:
            nat_keys.add(derived_nat)
    for nat in nat_keys:
        for op in ctx.ops_by_natural_key.get(nat, ()):
            matched[op.id] = op
    return [matched[oid] for oid in sorted(matched)]


def _validate_and_bind_operations(
    session: Session,
    ctx: _LockedPlanContext,
    *,
    company_id: int,
    steps: Sequence[PlanStepSpec],
    catalog: Mapping[str, _ResolvedStepCatalog],
    operation_bindings: Mapping[str, int] | None,
) -> dict[str, int | None]:
    """Validate business keys, fingerprints, and cross-revision/service conflicts."""
    explicit = dict(operation_bindings or {})
    unknown_step_keys = sorted(set(explicit) - {s.step_id for s in steps})
    if unknown_step_keys:
        raise PlanCoordinatorError(
            "plan_business_operation_invalid",
            "operation_bindings references unknown step_id",
            context={"step_ids": unknown_step_keys},
        )

    # Historical steps across ALL revisions of this company sharing any op key
    # (for fingerprint and cross-service mapping validation only; in-flight /
    # unknown / succeeded conflicts block activation, not saving a pending rev).
    step_op_keys = sorted({s.operation_key for s in steps if s.operation_key is not None})
    external_steps_by_key: dict[str, list[PlanStep]] = {}
    if step_op_keys:
        for ext_s in session.scalars(
            select(PlanStep)
            .where(
                PlanStep.company_id == company_id,
                PlanStep.operation_key.in_(step_op_keys),
            )
            .order_by(PlanStep.id.asc())
        ):
            external_steps_by_key.setdefault(ext_s.operation_key or "", []).append(
                ext_s
            )

    bound_ids: dict[str, int | None] = {}
    seen_op_fingerprints: dict[str, tuple[str, int, str]] = {}

    for step in steps:
        svc_id = catalog[step.step_id].service_id
        explicit_op_id = explicit.get(step.step_id)
        if explicit_op_id is not None:
            if not _is_int(explicit_op_id) or explicit_op_id <= 0:
                raise PlanCoordinatorError(
                    "plan_business_operation_invalid",
                    "operation_id binding must be a positive integer",
                    context={"step_id": step.step_id},
                )
            if step.operation_key is None or step.operation_fingerprint is None:
                raise PlanCoordinatorError(
                    "plan_business_operation_invalid",
                    "operation_id binding requires step operation_key and operation_fingerprint",
                    context={"step_id": step.step_id},
                )
            op = ctx.operations.get(explicit_op_id)
            if op is None:
                raise PlanCoordinatorError(
                    "plan_business_operation_invalid",
                    "bound business operation not found",
                    context={"step_id": step.step_id, "operation_id": explicit_op_id},
                )
            if op.company_id != company_id:
                raise PlanCoordinatorError(
                    "plan_company_mismatch",
                    "bound business operation belongs to a different company",
                    context={"step_id": step.step_id, "operation_id": op.operation_id},
                )
            if op.service_id != svc_id:
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "bound business operation service does not match step service",
                    context={"step_id": step.step_id, "operation_id": op.operation_id},
                )
            if op.operation_key != step.operation_key:
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "bound business operation key does not match step operation_key",
                    context={"step_id": step.step_id, "operation_id": op.operation_id},
                )
            if op.operation_fingerprint != step.operation_fingerprint:
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "bound business operation fingerprint mismatch",
                    context={"step_id": step.step_id, "operation_id": op.operation_id},
                )
            resolved_op_id: int | None = op.id
        elif step.operation_key is not None:
            matched_exact = ctx.ops_by_service_key.get((svc_id, step.operation_key))
            if matched_exact is not None:
                if matched_exact.operation_fingerprint != step.operation_fingerprint:
                    raise PlanCoordinatorError(
                        "plan_business_operation_conflict",
                        "step operation_fingerprint conflicts with registered business operation",
                        context={
                            "step_id": step.step_id,
                            "operation_id": matched_exact.operation_id,
                        },
                    )
                resolved_op_id = matched_exact.id
            else:
                resolved_op_id = None
        else:
            resolved_op_id = None

        bound_ids[step.step_id] = resolved_op_id

        # Within-revision natural-key consistency check.
        if step.operation_key is not None and step.operation_fingerprint is not None:
            canon_key = _natural_key_from_op_key(step.operation_key) or step.operation_key
            prev_in_plan = seen_op_fingerprints.get(canon_key)
            if prev_in_plan is not None:
                prev_fp, prev_svc, prev_sid = prev_in_plan
                if prev_fp != step.operation_fingerprint:
                    raise PlanCoordinatorError(
                        "plan_business_operation_conflict",
                        "steps in the same plan revision disagree on operation_fingerprint",
                        context={"step_id": step.step_id, "conflict_step_id": prev_sid},
                    )
                if prev_svc != svc_id:
                    raise PlanCoordinatorError(
                        "plan_natural_key_conflict",
                        "natural business key maps to multiple services within one plan revision",
                        context={"step_id": step.step_id, "conflict_step_id": prev_sid},
                    )
            else:
                seen_op_fingerprints[canon_key] = (
                    step.operation_fingerprint,
                    svc_id,
                    step.step_id,
                )

        # Cross-service / cross-revision BusinessOperation conflict checks.
        if step.operation_key is not None:
            matched_ops = _matching_ops_for_step(
                ctx,
                operation_key=step.operation_key,
                bound_op_id=resolved_op_id,
            )
            for op in matched_ops:
                if op.operation_fingerprint != step.operation_fingerprint:
                    raise PlanCoordinatorError(
                        "plan_business_operation_conflict",
                        "business operation key or natural key already registered with different content",
                        context={
                            "step_id": step.step_id,
                            "operation_id": op.operation_id,
                            "service_id": op.service_id,
                        },
                    )
                if op.service_id != svc_id and step.call_role in _SIDE_EFFECT_CALL_ROLES:
                    if op.status in {"succeeded", "compensated"}:
                        raise PlanCoordinatorError(
                            "plan_write_already_succeeded",
                            "natural business key already succeeded on another service",
                            context={
                                "step_id": step.step_id,
                                "operation_id": op.operation_id,
                                "service_id": op.service_id,
                            },
                        )
                    if op.status == "in_flight":
                        raise PlanCoordinatorError(
                            "plan_conflict_in_flight",
                            "natural business key has an in-flight write on another service",
                            context={
                                "step_id": step.step_id,
                                "operation_id": op.operation_id,
                                "service_id": op.service_id,
                            },
                        )
                    if op.status == "unknown":
                        raise PlanCoordinatorError(
                            "plan_conflict_unknown",
                            "natural business key has unknown side effects on another service",
                            context={
                                "step_id": step.step_id,
                                "operation_id": op.operation_id,
                                "service_id": op.service_id,
                            },
                        )
                    raise PlanCoordinatorError(
                        "plan_natural_key_conflict",
                        "natural business key is already bound to a different service",
                        context={
                            "step_id": step.step_id,
                            "operation_id": op.operation_id,
                            "existing_service_id": op.service_id,
                            "requested_service_id": svc_id,
                        },
                    )
                if (
                    step.call_role in _SIDE_EFFECT_CALL_ROLES
                    and op.status == "superseded"
                ):
                    raise PlanCoordinatorError(
                        "plan_business_operation_conflict",
                        "superseded business operation cannot be reused for writes",
                        context={
                            "step_id": step.step_id,
                            "operation_id": op.operation_id,
                        },
                    )

            # Check cross-revision / cross-request PlanStep rows for business
            # rule violations (fingerprint mismatch, cross-service mapping).
            # In-flight / unknown / succeeded blocking is enforced on activation.
            for ext_s in external_steps_by_key.get(step.operation_key, ()):
                if ext_s.operation_fingerprint != step.operation_fingerprint:
                    raise PlanCoordinatorError(
                        "plan_business_operation_conflict",
                        "operation key conflicts with another plan revision's fingerprint",
                        context={
                            "step_id": step.step_id,
                            "conflict_plan_id": ext_s.plan_id,
                            "conflict_revision": ext_s.revision,
                            "conflict_step_id": ext_s.step_id,
                        },
                    )
                if ext_s.service_id != svc_id and step.call_role in _SIDE_EFFECT_CALL_ROLES:
                    raise PlanCoordinatorError(
                        "plan_natural_key_conflict",
                        "operation key already mapped to a different service in another plan revision",
                        context={
                            "step_id": step.step_id,
                            "conflict_plan_id": ext_s.plan_id,
                            "conflict_revision": ext_s.revision,
                            "conflict_step_id": ext_s.step_id,
                        },
                    )

    return bound_ids


_DEFERRED_OPERATION_REASON_MAP = {
    "business_operation_conflict": "plan_business_operation_conflict",
    "business_operation_in_flight": "plan_conflict_in_flight",
    "business_operation_unknown": "plan_conflict_unknown",
    "business_operation_already_succeeded": "plan_write_already_succeeded",
    "business_operation_writer_conflict": "plan_business_operation_conflict",
    "business_operation_company_mismatch": "plan_company_mismatch",
    "business_operation_not_found": "plan_business_operation_invalid",
    "invalid_business_operation": "plan_business_operation_invalid",
    "invalid_request": "plan_request_mismatch",
}


def register_deferred_plan_step_operation(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    now: datetime | None = None,
) -> int:
    """Register the business operation of a reference-carrying plan step.

    Steps whose frozen argument_template still contains unresolved cross-step
    output references cannot be fingerprinted at plan submission: registering
    the raw template digest would overwrite the identity of the content that
    is actually dispatched.  The deferred registration runs at dispatch time
    inside the established lock order - after the Plan/PlanStep/PlanStepTask
    locks and immediately before the BusinessOperation lock - and resolves
    the step envelope (which replaces every declared reference with the
    verified upstream StepOutput value) before registering through the same
    audited register-or-resolve path used everywhere else.  Same-key,
    unknown-result, in-flight, and already-succeeded conflict semantics are
    therefore identical to eager registration; nothing is skipped and no
    check is weakened.  The operation is resolved idempotently by its
    server-derived operation key on any later dispatch of the same revision.
    """
    from app.plans.execution import _resolve_plan_step_envelope
    from app.plans.dag import extract_step_input_refs
    from app.plans.service import (
        SIDE_EFFECT_CALL_ROLES,
        register_or_resolve_business_operation,
    )

    if (
        step.operation_key is None
        or step.call_role not in SIDE_EFFECT_CALL_ROLES
        or not extract_step_input_refs(step.argument_template or {})
    ):
        raise PlanCoordinatorError(
            "plan_business_operation_invalid",
            "deferred registration is only valid for a side-effect step with "
            "declared cross-step StepOutput references and a server-derived "
            "operation key",
            context={"step_id": step.step_id, "call_role": step.call_role},
        )
    resolved_content, _resolved_outputs, _payload = _resolve_plan_step_envelope(
        session,
        plan=plan,
        step=step,
    )
    try:
        key_service = session.get(DispatchService, int(step.service_id))
        key_capability = session.get(DispatchCapability, int(step.capability_id))
        if key_service is None or key_capability is None:
            raise PlanError(
                "invalid_business_operation",
                "deferred registration service/capability rows are missing",
                context={"step_id": step.step_id},
            )
        resolution = register_or_resolve_business_operation(
            session,
            company_id=plan.company_id,
            service_id=int(step.service_id),
            business_domain=str(key_service.service_key),
            action=str(key_capability.internal_operation),
            business_content=dict(resolved_content),
            explicit_operation_key=step.operation_key,
            first_request_id=int(plan.request_id),
            now=now,
        )
    except PlanError as exc:
        raise PlanCoordinatorError(
            _DEFERRED_OPERATION_REASON_MAP.get(
                exc.reason_code, "plan_business_operation_conflict"
            ),
            str(exc),
            context={"step_id": step.step_id, **exc.context},
        ) from exc
    return int(resolution.operation.id)


def _check_prior_plan_step_conflicts(
    ctx: _LockedPlanContext,
    *,
    session: Session | None = None,
    company_id: int | None = None,
    target_steps: Sequence[PlanStepSpec | PlanStep],
    exclude_plan_row_id: int | None = None,
) -> None:
    """Block activating a revision that conflicts with live/unknown/succeeded steps."""
    target_write_step_ids = {
        s.step_id for s in target_steps if s.call_role in _SIDE_EFFECT_CALL_ROLES
    }
    target_write_op_keys = {
        s.operation_key
        for s in target_steps
        if s.call_role in _SIDE_EFFECT_CALL_ROLES and s.operation_key is not None
    }
    target_write_nat_keys = {
        nat
        for op_key in target_write_op_keys
        if (nat := _natural_key_from_op_key(op_key)) is not None
    }

    for plan in ctx.plans:
        if exclude_plan_row_id is not None and plan.id == exclude_plan_row_id:
            continue
        for old_step in ctx.steps_by_plan_row.get(plan.id, ()):
            if old_step.call_role not in _SIDE_EFFECT_CALL_ROLES:
                continue
            old_op = (
                ctx.operations.get(old_step.operation_id)
                if old_step.operation_id is not None
                else None
            )
            old_nat = (
                old_op.natural_business_key
                if old_op is not None and old_op.natural_business_key is not None
                else _natural_key_from_op_key(old_step.operation_key)
            )
            same_step_id = old_step.step_id in target_write_step_ids
            same_op_key = (
                old_step.operation_key is not None
                and old_step.operation_key in target_write_op_keys
            )
            same_nat_key = old_nat is not None and old_nat in target_write_nat_keys
            if not (same_step_id or same_op_key or same_nat_key):
                continue

            for binding in ctx.bindings_by_step_row.get(old_step.id, ()):
                task = ctx.tasks.get(binding.task_id)
                if task is None:
                    continue
                attempts = ctx.attempts_by_task.get(task.task_id, ())
                confs = ctx.confirmations_by_task.get(task.task_id, ())
                grant = (
                    ctx.grants_by_id.get(task.grant_id)
                    if task.grant_id is not None
                    else None
                )
                kind = _task_blocking_kind(task, attempts, confs, grant)
                if kind is not None:
                    # Only block 'succeeded' when the write targets the same
                    # operation/natural key (a replacement step_id with a brand
                    # new operation key is still blocked if old op succeeded
                    # under the same key/natural key; if same_step_id with a
                    # completely different op key, only block in_flight/unknown).
                    if kind == "succeeded" and not (same_op_key or same_nat_key):
                        continue
                    _raise_for_blocking_kind(
                        kind,
                        step_id=old_step.step_id,
                        message_suffix=f"rev {plan.revision} step {old_step.step_id}",
                        context={
                            "conflict_revision": plan.revision,
                            "conflict_step_id": old_step.step_id,
                            "conflict_task_id": task.task_id,
                        },
                    )

    # Also verify no BusinessOperation referenced by the target steps is
    # conflicting, cross-service, in_flight, unknown, or already succeeded.
    for step in target_steps:
        if step.call_role not in _SIDE_EFFECT_CALL_ROLES:
            continue
        bound_op_id = getattr(step, "operation_id", None)
        step_service_id = getattr(step, "service_id", None)
        for op in _matching_ops_for_step(
            ctx,
            operation_key=step.operation_key,
            bound_op_id=bound_op_id,
        ):
            if op.operation_fingerprint != step.operation_fingerprint:
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "business operation key or natural key conflicts with step fingerprint",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                        "service_id": op.service_id,
                    },
                )
            if op.status in {"succeeded", "compensated"}:
                raise PlanCoordinatorError(
                    "plan_write_already_succeeded",
                    "cannot activate conflicting write for an already succeeded operation",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                        "service_id": op.service_id,
                    },
                )
            if op.status == "in_flight":
                raise PlanCoordinatorError(
                    "plan_conflict_in_flight",
                    "cannot activate conflicting write while business operation is in flight",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                        "service_id": op.service_id,
                    },
                )
            if op.status == "unknown":
                raise PlanCoordinatorError(
                    "plan_conflict_unknown",
                    "cannot activate conflicting write while business operation is unknown",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                        "service_id": op.service_id,
                    },
                )
            if op.status == "superseded":
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "cannot activate write bound to a superseded business operation",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                    },
                )
            if step_service_id is not None and op.service_id != step_service_id:
                raise PlanCoordinatorError(
                    "plan_natural_key_conflict",
                    "natural business key is already bound to a different service",
                    context={
                        "step_id": step.step_id,
                        "operation_id": op.operation_id,
                        "existing_service_id": op.service_id,
                        "requested_service_id": step_service_id,
                    },
                )
            if op.active_writer_task_id and op.active_writer_task_id in ctx.tasks:
                writer_task = ctx.tasks[op.active_writer_task_id]
                kind = _task_blocking_kind(
                    writer_task,
                    ctx.attempts_by_task.get(writer_task.task_id, ()),
                    ctx.confirmations_by_task.get(writer_task.task_id, ()),
                    (
                        ctx.grants_by_id.get(writer_task.grant_id)
                        if writer_task.grant_id is not None
                        else None
                    ),
                )
                if kind is not None:
                    _raise_for_blocking_kind(
                        kind,
                        step_id=step.step_id,
                        message_suffix=f"operation {op.operation_id}",
                        context={
                            "operation_id": op.operation_id,
                            "conflict_task_id": writer_task.task_id,
                        },
                    )

    # Check cross-request PlanStep rows in the same company sharing any write
    # operation_key (unlocked reads to avoid cross-request row-lock cycles).
    if session is not None and company_id is not None and target_write_op_keys:
        ext_steps = list(
            session.scalars(
                select(PlanStep)
                .where(
                    PlanStep.company_id == company_id,
                    PlanStep.request_id != ctx.req.id,
                    PlanStep.operation_key.in_(sorted(target_write_op_keys)),
                )
                .order_by(PlanStep.id.asc())
            )
        )
        ext_step_ids = [s.id for s in ext_steps]
        ext_bindings_map: dict[int, list[PlanStepTask]] = {}
        if ext_step_ids:
            for b in session.scalars(
                select(PlanStepTask)
                .where(PlanStepTask.step_row_id.in_(ext_step_ids))
                .order_by(PlanStepTask.id.asc())
            ):
                ext_bindings_map.setdefault(b.step_row_id, []).append(b)
        target_by_op_key = {
            s.operation_key: s
            for s in target_steps
            if s.call_role in _SIDE_EFFECT_CALL_ROLES and s.operation_key is not None
        }
        for ext_s in ext_steps:
            target_step = target_by_op_key.get(ext_s.operation_key or "")
            if target_step is None:
                continue
            if ext_s.operation_fingerprint != target_step.operation_fingerprint:
                raise PlanCoordinatorError(
                    "plan_business_operation_conflict",
                    "operation key conflicts with another plan revision's fingerprint",
                    context={
                        "step_id": target_step.step_id,
                        "conflict_plan_id": ext_s.plan_id,
                        "conflict_revision": ext_s.revision,
                        "conflict_step_id": ext_s.step_id,
                    },
                )
            target_svc_id = getattr(target_step, "service_id", None)
            if target_svc_id is not None and ext_s.service_id != target_svc_id:
                raise PlanCoordinatorError(
                    "plan_natural_key_conflict",
                    "operation key already mapped to a different service in another plan revision",
                    context={
                        "step_id": target_step.step_id,
                        "conflict_plan_id": ext_s.plan_id,
                        "conflict_revision": ext_s.revision,
                        "conflict_step_id": ext_s.step_id,
                    },
                )
            for b in ext_bindings_map.get(ext_s.id, ()):
                t = ctx.tasks.get(b.task_id)
                if t is None:
                    t = session.scalar(
                        select(Task)
                        .where(Task.task_id == b.task_id)
                        .execution_options(populate_existing=True)
                    )
                if t is None:
                    continue
                atts = ctx.attempts_by_task.get(t.task_id)
                if atts is None:
                    atts = list(
                        session.scalars(
                            select(TaskAttempt).where(TaskAttempt.task_id == t.task_id)
                        )
                    )
                confs = ctx.confirmations_by_task.get(t.task_id)
                if confs is None:
                    confs = list(
                        session.scalars(
                            select(TaskConfirmation).where(
                                TaskConfirmation.task_id == t.task_id
                            )
                        )
                    )
                grant = (
                    ctx.grants_by_id.get(t.grant_id)
                    if t.grant_id is not None
                    else None
                )
                if grant is None and t.grant_id is not None:
                    grant = session.scalar(
                        select(ExecutionGrant).where(
                            ExecutionGrant.grant_id == t.grant_id
                        )
                    )
                kind = _task_blocking_kind(t, atts, confs, grant)
                if kind is not None:
                    _raise_for_blocking_kind(
                        kind,
                        step_id=target_step.step_id,
                        message_suffix=(
                            f"plan {ext_s.plan_id} rev {ext_s.revision} "
                            f"step {ext_s.step_id}"
                        ),
                        context={
                            "conflict_plan_id": ext_s.plan_id,
                            "conflict_revision": ext_s.revision,
                            "conflict_step_id": ext_s.step_id,
                            "conflict_task_id": t.task_id,
                        },
                    )


# ---------------------------------------------------------------------------
# Freezing unexecuted steps & revoking authorizations / pending todos
# ---------------------------------------------------------------------------


def _freeze_plan_unexecuted_steps(
    session: Session,
    ctx: _LockedPlanContext,
    *,
    plan: Plan,
    actor: GovernancePrincipal,
    binding_target_status: str,
    reason: str,
    grant_reason_code: str,
    strict_all_freezable: bool,
    timestamp: datetime,
) -> FrozenRevisionEffects:
    """Freeze unexecuted steps, revoke authorizations, cancel unexecuted tasks & release writers.

    Only cancels task-level ``ClarificationQuestion`` rows bound to tasks
    actually frozen here; never compares 0024 ``ClarificationQuestion.plan_revision``
    (which tracks request input version) against ``Plan.revision``.
    """
    frozen_step_ids: list[str] = []
    deactivated_binding_ids: list[int] = []
    revoked_grant_ids: list[str] = []
    expired_confirmation_ids: list[str] = []
    cancelled_workflow_ids: list[int] = []
    cancelled_clarification_ids: list[str] = []
    released_lease_ids: list[int] = []
    cancelled_task_ids: list[str] = []
    released_operation_ids: list[str] = []
    frozen_task_ids: set[str] = set()

    for step in ctx.steps_by_plan_row.get(plan.id, ()):
        active_bindings = [
            b
            for b in ctx.bindings_by_step_row.get(step.id, ())
            if b.binding_status == "active"
        ]
        if not active_bindings:
            continue
        for binding in active_bindings:
            task = ctx.tasks.get(binding.task_id)
            if task is None:
                continue
            attempts = ctx.attempts_by_task.get(task.task_id, ())
            confs = ctx.confirmations_by_task.get(task.task_id, ())
            grant = (
                ctx.grants_by_id.get(task.grant_id)
                if task.grant_id is not None
                else None
            )
            blocking_kind = _task_blocking_kind(task, attempts, confs, grant)
            if blocking_kind == "succeeded":
                # Preserve completed write history untouched.
                continue
            if blocking_kind in {"in_flight", "unknown"}:
                if strict_all_freezable:
                    _raise_for_blocking_kind(
                        blocking_kind,
                        step_id=step.step_id,
                        message_suffix=f"rev {plan.revision} step {step.step_id}",
                        context={
                            "plan_id": plan.plan_id,
                            "revision": plan.revision,
                            "task_id": task.task_id,
                        },
                    )
                continue
            if task.state not in _FREEZABLE_TASK_STATES:
                # Terminal or stopped task: preserve untouched; block close on needs_human.
                if strict_all_freezable and task.state == "needs_human":
                    raise PlanCoordinatorError(
                        "plan_close_blocked",
                        "cannot close plan revision while a step requires human resolution",
                        context={
                            "plan_id": plan.plan_id,
                            "revision": plan.revision,
                            "step_id": step.step_id,
                            "task_id": task.task_id,
                        },
                    )
                continue

            task_ops = sorted(
                (
                    op
                    for op in ctx.operations.values()
                    if op.company_id == plan.company_id
                    and op.active_writer_task_id == task.task_id
                ),
                key=lambda row: row.id,
            )
            can_cancel_and_release = _has_sufficient_no_side_effect_evidence(
                task, attempts, confs, grant, task_ops
            )
            if not can_cancel_and_release:
                if strict_all_freezable:
                    if any(
                        op.status in {"succeeded", "compensated"}
                        for op in task_ops
                    ):
                        kind = "succeeded"
                    elif any(op.status == "in_flight" for op in task_ops):
                        kind = "in_flight"
                    else:
                        kind = "unknown"
                    _raise_for_blocking_kind(
                        kind,
                        step_id=step.step_id,
                        message_suffix=f"rev {plan.revision} step {step.step_id}",
                        context={
                            "plan_id": plan.plan_id,
                            "revision": plan.revision,
                            "task_id": task.task_id,
                        },
                    )
                continue

            # Freeze this unexecuted step task: revoke unused authorizations & todos.
            if grant is not None:
                if grant.status == "active":
                    try:
                        revoke_grant(
                            session,
                            grant_id=grant.grant_id,
                            reason_code=grant_reason_code,
                            principal=actor,
                            now=timestamp,
                        )
                    except GovernanceError as exc:
                        raise PlanCoordinatorError(
                            "plan_actor_unauthorized",
                            "actor cannot revoke execution grant for frozen step",
                            context={
                                "grant_id": grant.grant_id,
                                "reason": exc.reason_code,
                            },
                        ) from exc
                    task.grant_status = "revoked"
                    revoked_grant_ids.append(grant.grant_id)
                elif grant.status == "expired" and task.grant_status != "expired":
                    task.grant_status = "expired"
                elif grant.status == "revoked" and task.grant_status != "revoked":
                    task.grant_status = "revoked"
            elif task.grant_status == "active":
                task.grant_status = "revoked"

            for conf in confs:
                if conf.status in {"pending", "satisfied"}:
                    conf.status = "expired"
                    expired_confirmation_ids.append(conf.confirmation_id)

            # Release unreleased leases while preserving monotonic fencing_token history.
            for lease in ctx.leases_by_task.get(task.task_id, ()):
                if lease.released_at is None:
                    lease.released_at = max(timestamp, _to_utc(lease.acquired_at))
                    released_lease_ids.append(lease.id)
            session.flush()

            if task.workflow_instance_id is not None:
                wf = ctx.workflows_by_id.get(task.workflow_instance_id)
                if wf is not None and wf.status in {"pending", "in_progress"}:
                    wf.status = "canceled"
                    wf.updated_at = timestamp
                    cancelled_workflow_ids.append(wf.id)
                    for ap_step in ctx.approval_steps_by_wf.get(wf.id, ()):
                        if ap_step.status == "pending":
                            ap_step.status = "skipped"
                            ap_step.acted_at = timestamp
                            ap_step.updated_at = timestamp

            # Transition provably unexecuted tasks through request_cancel/confirm_stop
            # (never mutate Task.state directly) and release locked in-flight writer slots.
            try:
                task = request_cancel(
                    session,
                    task_id=task.task_id,
                    actor=actor,
                    cancel_id=f"plan_freeze:{plan.plan_id}:r{plan.revision}",
                    now=timestamp,
                )
                if task.state == "cancel_requested" and task.attempt == 0:
                    task = confirm_stop(
                        session,
                        task_id=task.task_id,
                        actor=actor,
                        evidence_refs=(_EVIDENCE_PLAN_FROZEN_BEFORE_EXEC,),
                        stop_confirmed=True,
                        side_effects_reconciled=True,
                        now=timestamp,
                    )
            except (TaskError, GovernanceError) as exc:
                err_code = getattr(exc, "reason_code", str(exc))
                raise PlanCoordinatorError(
                    "plan_actor_unauthorized"
                    if err_code == "task_unauthorized_actor"
                    else "plan_state_conflict",
                    "cannot cancel unexecuted plan step task",
                    context={
                        "plan_id": plan.plan_id,
                        "revision": plan.revision,
                        "step_id": step.step_id,
                        "task_id": task.task_id,
                        "reason": err_code,
                    },
                ) from exc
            if task.state == "cancelled":
                cancelled_task_ids.append(task.task_id)
            if task.state == "cancelled" and task.attempt == 0:
                for op in task_ops:
                    if op.status == "in_flight":
                        try:
                            release_operation_writer(
                                session,
                                company_id=plan.company_id,
                                operation_id=op.id,
                                task_id=task.task_id,
                                outcome_status="failed_no_side_effects",
                                now=timestamp,
                            )
                        except PlanError as exc:
                            raise PlanCoordinatorError(
                                "plan_state_conflict",
                                "failed to release business operation writer for cancelled step",
                                context={
                                    "operation_id": op.operation_id,
                                    "task_id": task.task_id,
                                    "reason": exc.reason_code,
                                },
                            ) from exc
                        released_operation_ids.append(op.operation_id)

            binding.binding_status = binding_target_status
            binding.deactivation_reason = reason
            binding.deactivated_at = timestamp
            binding.updated_at = timestamp
            deactivated_binding_ids.append(binding.id)
            if step.step_id not in frozen_step_ids:
                frozen_step_ids.append(step.step_id)
            frozen_task_ids.add(task.task_id)

    for q in ctx.clarifications:
        if q.status != "pending":
            continue
        if (
            q.scope == "task"
            and q.task_id is not None
            and q.task_id in frozen_task_ids
        ):
            q.status = "cancelled"
            q.updated_at = timestamp
            cancelled_clarification_ids.append(q.question_id)

    return FrozenRevisionEffects(
        frozen_step_ids=tuple(frozen_step_ids),
        deactivated_binding_ids=tuple(deactivated_binding_ids),
        revoked_grant_ids=tuple(revoked_grant_ids),
        expired_confirmation_ids=tuple(expired_confirmation_ids),
        cancelled_workflow_ids=tuple(cancelled_workflow_ids),
        cancelled_clarification_ids=tuple(cancelled_clarification_ids),
        released_lease_ids=tuple(released_lease_ids),
        cancelled_task_ids=tuple(cancelled_task_ids),
        released_operation_ids=tuple(released_operation_ids),
    )


def _merge_effects(*items: FrozenRevisionEffects) -> FrozenRevisionEffects:
    return FrozenRevisionEffects(
        frozen_step_ids=tuple(
            dict.fromkeys(sid for item in items for sid in item.frozen_step_ids)
        ),
        deactivated_binding_ids=tuple(
            dict.fromkeys(bid for item in items for bid in item.deactivated_binding_ids)
        ),
        revoked_grant_ids=tuple(
            dict.fromkeys(gid for item in items for gid in item.revoked_grant_ids)
        ),
        expired_confirmation_ids=tuple(
            dict.fromkeys(cid for item in items for cid in item.expired_confirmation_ids)
        ),
        cancelled_workflow_ids=tuple(
            dict.fromkeys(wid for item in items for wid in item.cancelled_workflow_ids)
        ),
        cancelled_clarification_ids=tuple(
            dict.fromkeys(
                qid for item in items for qid in item.cancelled_clarification_ids
            )
        ),
        released_lease_ids=tuple(
            dict.fromkeys(lid for item in items for lid in item.released_lease_ids)
        ),
        cancelled_task_ids=tuple(
            dict.fromkeys(tid for item in items for tid in item.cancelled_task_ids)
        ),
        released_operation_ids=tuple(
            dict.fromkeys(oid for item in items for oid in item.released_operation_ids)
        ),
    )


# ---------------------------------------------------------------------------
# §5.1 Fact-based status aggregation & cumulative budget check
# ---------------------------------------------------------------------------


def _ledger_usage(session: Session, *, request_id: int) -> tuple[int, Decimal]:
    row = session.execute(
        select(
            func.count(PlanBudgetLedger.id),
            func.coalesce(func.sum(PlanBudgetLedger.cost_units), 0),
        ).where(PlanBudgetLedger.request_id == request_id)
    ).one()
    used_calls = int(row[0] or 0)
    used_cost = Decimal(str(row[1] or 0))
    return used_calls, used_cost


def _compute_status_summary(
    session: Session,
    ctx: _LockedPlanContext,
    *,
    plan: Plan,
    cancel_requested: bool,
    timestamp: datetime,
) -> PlanStatusSummary:
    used_calls, used_cost = _ledger_usage(session, request_id=plan.request_id)
    remaining_calls = max(0, plan.budget_max_calls - used_calls)
    budget_calls_exhausted = used_calls >= plan.budget_max_calls
    if plan.budget_max_cost_units is not None:
        max_cost = Decimal(str(plan.budget_max_cost_units))
        remaining_cost: Decimal | None = max(Decimal("0"), max_cost - used_cost)
    else:
        max_cost = None
        remaining_cost = None

    plan_deadline = _to_utc(plan.deadline_at) if plan.deadline_at is not None else None
    budget_deadline_exceeded = plan_deadline is not None and timestamp >= plan_deadline
    earliest_activated = min(
        (_to_utc(p.activated_at) for p in ctx.plans if p.activated_at is not None),
        default=None,
    )
    if earliest_activated is not None:
        elapsed = timestamp - earliest_activated
        elapsed_runtime_seconds = max(0, int(elapsed.total_seconds()))
        budget_runtime_exhausted = elapsed >= timedelta(
            seconds=int(plan.budget_max_runtime_seconds)
        )
    else:
        elapsed_runtime_seconds = 0
        budget_runtime_exhausted = False

    cost_over_limit = max_cost is not None and used_cost > max_cost
    global_budget_exhausted = (
        budget_calls_exhausted
        or budget_deadline_exceeded
        or budget_runtime_exhausted
        or cost_over_limit
    )
    global_budget_reason = (
        "deadline_exceeded"
        if budget_deadline_exceeded
        else "runtime_exhausted"
        if budget_runtime_exhausted
        else "budget_exhausted"
        if (budget_calls_exhausted or cost_over_limit)
        else None
    )

    # Collect cross-revision side effects & retained results from all revisions.
    retained_results: list[dict[str, Any]] = []
    cross_revision_side_effects = False
    any_side_effects = False
    seen_retained_keys: set[tuple[int, str, str | None]] = set()

    for hist_plan in ctx.plans:
        for hist_step in ctx.steps_by_plan_row.get(hist_plan.id, ()):
            hist_op = (
                ctx.operations.get(hist_step.operation_id)
                if hist_step.operation_id is not None
                else None
            )
            hist_bindings = ctx.bindings_by_step_row.get(hist_step.id, ())
            matched_effect = False
            for hb in hist_bindings:
                ht = ctx.tasks.get(hb.task_id)
                hatts = ctx.attempts_by_task.get(hb.task_id, ())
                if _has_side_effect_evidence(ht, hatts, hist_op):
                    matched_effect = True
                    any_side_effects = True
                    if hist_plan.revision != plan.revision:
                        cross_revision_side_effects = True
                    rkey = (hist_plan.revision, hist_step.step_id, ht.task_id if ht else None)
                    if rkey not in seen_retained_keys:
                        seen_retained_keys.add(rkey)
                        res_doc = ht.result if (ht is not None and isinstance(ht.result, Mapping)) else {}
                        retained_results.append(
                            {
                                "revision": hist_plan.revision,
                                "step_id": hist_step.step_id,
                                "operation_key": hist_step.operation_key,
                                "task_id": ht.task_id if ht else None,
                                "state": ht.state if ht else (hist_op.status if hist_op else None),
                                "result_ref": res_doc.get("result_ref"),
                            }
                        )
            if not matched_effect and hist_op is not None and hist_op.status in {"succeeded", "compensated"}:
                any_side_effects = True
                if hist_plan.revision != plan.revision:
                    cross_revision_side_effects = True
                rkey = (hist_plan.revision, hist_step.step_id, None)
                if rkey not in seen_retained_keys:
                    seen_retained_keys.add(rkey)
                    retained_results.append(
                        {
                            "revision": hist_plan.revision,
                            "step_id": hist_step.step_id,
                            "operation_key": hist_step.operation_key,
                            "task_id": hist_op.active_writer_task_id,
                            "state": hist_op.status,
                            "result_ref": None,
                        }
                    )

    current_steps = ctx.steps_by_plan_row.get(plan.id, ())
    active_plan_task_ids = {
        b.task_id
        for step in current_steps
        for b in ctx.bindings_by_step_row.get(step.id, ())
        if b.binding_status == "active"
    }
    pending_clarifications = tuple(
        q.question_id
        for q in ctx.clarifications
        if _is_active_pending_clarification(q, req=ctx.req, timestamp=timestamp)
        and (
            q.scope == "plan"
            or (q.scope == "task" and q.task_id in active_plan_task_ids)
        )
    )

    step_views: list[dict[str, Any]] = []
    unknown_steps: list[dict[str, Any]] = []
    unknown_step_rows: list[PlanStep] = []
    needs_human_steps: list[dict[str, Any]] = []
    incomplete_steps: list[dict[str, Any]] = []
    succeeded_step_ids: set[str] = set()
    runnable_step_rows: list[PlanStep] = []
    queued_runnable_indices: list[tuple[int, PlanStep]] = []

    has_in_flight = False
    has_awaiting_input = bool(pending_clarifications)
    has_awaiting_auth = False
    has_awaiting_approval = False
    has_awaiting_confirmation = False
    has_cancelled = False
    has_failed = False
    has_unstarted = False
    all_succeeded = bool(current_steps)

    for step in current_steps:
        step_op = (
            ctx.operations.get(step.operation_id)
            if step.operation_id is not None
            else None
        )
        bindings = ctx.bindings_by_step_row.get(step.id, ())
        latest_binding = bindings[-1] if bindings else None
        task = ctx.tasks.get(latest_binding.task_id) if latest_binding else None
        attempts = ctx.attempts_by_task.get(task.task_id, ()) if task else ()
        grant = (
            ctx.grants_by_id.get(task.grant_id)
            if (task is not None and task.grant_id is not None)
            else None
        )
        step_state = "unstarted"
        step_reason: str | None = None
        step_affordable = _step_cost_affordable(
            step, used_cost=used_cost, max_cost=max_cost
        )
        step_budget_reason = global_budget_reason or (
            "budget_exhausted" if not step_affordable else None
        )

        if task is None:
            if step_op is not None and step_op.status == "unknown":
                step_state = "unknown"
                step_reason = "operation_unknown"
                unknown_step_rows.append(step)
                unknown_steps.append(
                    {
                        "step_id": step.step_id,
                        "task_id": step_op.active_writer_task_id,
                        "operation_key": step.operation_key,
                    }
                )
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": (
                            "budget_exhausted_reconciliation_required"
                            if step_budget_reason is not None
                            else step_reason
                        ),
                    }
                )
                all_succeeded = False
            elif step_op is not None and step_op.status == "in_flight":
                step_state = "running"
                step_reason = "operation_in_flight"
                has_in_flight = True
                all_succeeded = False
            elif step_op is not None and step_op.status in {"succeeded", "compensated"}:
                step_state = "succeeded"
                succeeded_step_ids.add(step.step_id)
            else:
                has_unstarted = True
                all_succeeded = False
                runnable_step_rows.append(step)
                step_reason = "not_dispatched"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_budget_reason or step_reason,
                    }
                )
        else:
            step_state = task.state
            if task.state == "succeeded":
                succeeded_step_ids.add(step.step_id)
            elif _task_has_unknown_state(task, attempts) or (
                step_op is not None and step_op.status == "unknown"
            ):
                all_succeeded = False
                step_state = "unknown"
                step_reason = "unknown_outcome"
                unknown_step_rows.append(step)
                unknown_steps.append(
                    {
                        "step_id": step.step_id,
                        "task_id": task.task_id,
                        "operation_key": step.operation_key,
                    }
                )
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": (
                            "budget_exhausted_reconciliation_required"
                            if step_budget_reason is not None
                            else step_reason
                        ),
                    }
                )
            elif task.state == "needs_human":
                all_succeeded = False
                step_reason = "needs_human"
                needs_human_steps.append(
                    {
                        "step_id": step.step_id,
                        "task_id": task.task_id,
                        "reason_code": task.needs_human_origin or "needs_human",
                    }
                )
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )
            elif task.state in _BLOCKING_IN_FLIGHT_STATES or _has_in_flight_attempt(
                attempts
            ):
                all_succeeded = False
                has_in_flight = True
                step_reason = task.state
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )
            elif task.state == "partial_success":
                all_succeeded = False
                any_side_effects = True
                step_reason = "partial_success"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )
            elif task.state == "awaiting_clarification":
                all_succeeded = False
                has_awaiting_input = True
                runnable_step_rows.append(step)
                step_reason = "awaiting_clarification"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_budget_reason or step_reason,
                    }
                )
            elif task.state == "awaiting_approval":
                all_succeeded = False
                has_awaiting_approval = True
                runnable_step_rows.append(step)
                step_reason = "awaiting_approval"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_budget_reason or step_reason,
                    }
                )
            elif task.state == "awaiting_confirmation":
                all_succeeded = False
                has_awaiting_confirmation = True
                runnable_step_rows.append(step)
                step_reason = "awaiting_confirmation"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_budget_reason or step_reason,
                    }
                )
            elif task.state == "queued":
                all_succeeded = False
                runnable_step_rows.append(step)
                auth_live, _auth_reason = is_task_auth_source_live(
                    session, task, now=timestamp
                )
                grant_inactive = (
                    task.grant_status in {"revoked", "expired"}
                    or grant is None
                    or grant.status in {"revoked", "expired"}
                )
                if not auth_live or grant_inactive:
                    has_awaiting_auth = True
                    step_reason = (
                        "authorization_revoked"
                        if not auth_live
                        else "grant_revoked_or_expired"
                    )
                elif step_budget_reason is not None:
                    has_unstarted = True
                    step_reason = step_budget_reason
                else:
                    step_reason = "queued"
                    queued_runnable_indices.append((len(step_views), step))
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )
            elif task.state in {"draft", "evaluated"}:
                all_succeeded = False
                has_awaiting_auth = True
                runnable_step_rows.append(step)
                step_reason = task.state
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_budget_reason or step_reason,
                    }
                )
            elif task.state == "cancelled":
                all_succeeded = False
                has_cancelled = True
                step_reason = "cancelled"
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )
            elif task.state in {"failed", "denied", "timed_out"}:
                all_succeeded = False
                if _has_side_effect_evidence(task, attempts, step_op):
                    any_side_effects = True
                    step_reason = "side_effects_present_after_stop"
                    needs_human_steps.append(
                        {
                            "step_id": step.step_id,
                            "task_id": task.task_id,
                            "reason_code": step_reason,
                        }
                    )
                else:
                    has_failed = True
                    step_reason = task.state
                incomplete_steps.append(
                    {
                        "step_id": step.step_id,
                        "step_status": step_state,
                        "reason_code": step_reason,
                    }
                )

        step_views.append(
            {
                "step_id": step.step_id,
                "step_order": step.step_order,
                "call_role": step.call_role,
                "operation_key": step.operation_key,
                "task_id": task.task_id if task else None,
                "binding_status": latest_binding.binding_status if latest_binding else None,
                "state": step_state,
                "reason_code": step_reason,
            }
        )

    # Check affordability across ready steps and unknown steps using execution.py's
    # exact rule (used_cost + step_cost > max_cost), so 0-cost calls remain allowed
    # when remaining cost is 0 and calls/deadline/runtime still permit execution.
    ready_runnable_steps = [
        s
        for s in runnable_step_rows
        if all(dep_id in succeeded_step_ids for dep_id in (s.depends_on or ()))
    ]
    unknown_cost_exhausted = any(
        not _step_cost_affordable(s, used_cost=used_cost, max_cost=max_cost)
        for s in unknown_step_rows
    )
    ready_cost_exhausted = bool(ready_runnable_steps) and all(
        not _step_cost_affordable(s, used_cost=used_cost, max_cost=max_cost)
        for s in ready_runnable_steps
    )
    pending_all_unaffordable = (
        not ready_runnable_steps
        and not has_in_flight
        and not unknown_step_rows
        and not needs_human_steps
        and bool(runnable_step_rows)
        and all(
            not _step_cost_affordable(s, used_cost=used_cost, max_cost=max_cost)
            for s in runnable_step_rows
        )
    )
    budget_cost_exhausted = (
        cost_over_limit
        or unknown_cost_exhausted
        or ready_cost_exhausted
        or pending_all_unaffordable
    )
    budget_exhausted = global_budget_exhausted or budget_cost_exhausted
    unknown_budget_exhausted = global_budget_exhausted or unknown_cost_exhausted

    if queued_runnable_indices:
        if budget_exhausted:
            has_unstarted = True
            stop_reason = global_budget_reason or "budget_exhausted"
            for view_idx, _q_step in queued_runnable_indices:
                step_views[view_idx]["reason_code"] = stop_reason
        else:
            has_in_flight = True

    # Deterministic §5.1 priority rollup.
    reason_code: str | None = None
    if unknown_steps:
        if unknown_budget_exhausted:
            status = "needs_human"
            reason_code = "budget_exhausted_reconciliation_required"
        else:
            status = "reconciling"
            reason_code = "unknown_outcome"
    elif needs_human_steps:
        status = "needs_human"
        reason_code = str(needs_human_steps[0].get("reason_code") or "needs_human")
    elif has_in_flight:
        status = "running"
        reason_code = "in_flight"
    elif all_succeeded:
        status = "succeeded"
        reason_code = "all_steps_verified"
    elif budget_exhausted and (
        has_unstarted
        or has_awaiting_input
        or has_awaiting_auth
        or has_awaiting_approval
        or has_awaiting_confirmation
    ):
        if any_side_effects:
            status = "partially_succeeded"
            reason_code = "budget_exhausted_with_side_effects"
        elif cancel_requested or has_cancelled:
            status = "cancelled"
            reason_code = "budget_exhausted_cancelled"
        else:
            status = "failed"
            reason_code = "budget_exhausted"
    elif cancel_requested and not (
        has_in_flight or unknown_steps or needs_human_steps
    ):
        if any_side_effects:
            status = "partially_succeeded"
            reason_code = "cancelled_with_side_effects"
        else:
            status = "cancelled"
            reason_code = "plan_cancelled"
    elif has_awaiting_input:
        status = "awaiting_input"
        reason_code = "awaiting_input"
    elif has_awaiting_auth:
        status = "awaiting_authorization"
        reason_code = "awaiting_authorization"
    elif has_awaiting_approval:
        status = "awaiting_approval"
        reason_code = "awaiting_approval"
    elif has_awaiting_confirmation:
        status = "awaiting_confirmation"
        reason_code = "awaiting_confirmation"
    elif has_unstarted:
        status = "awaiting_authorization"
        reason_code = "pending_step_authorization"
    elif any_side_effects:
        status = "partially_succeeded"
        reason_code = "partial_side_effects_stopped"
    elif has_cancelled and not has_failed:
        status = "cancelled"
        reason_code = "plan_cancelled"
    else:
        status = "failed"
        reason_code = "all_steps_stopped_no_side_effects"

    return PlanStatusSummary(
        plan_id=plan.plan_id,
        revision=plan.revision,
        revision_state=plan.revision_state,
        status=status,
        reason_code=reason_code,
        budget_max_steps=plan.budget_max_steps,
        budget_max_calls=plan.budget_max_calls,
        used_calls=used_calls,
        remaining_calls=remaining_calls,
        budget_max_cost_units=max_cost,
        used_cost_units=used_cost,
        remaining_cost_units=remaining_cost,
        budget_max_runtime_seconds=plan.budget_max_runtime_seconds,
        budget_calls_exhausted=budget_calls_exhausted,
        budget_cost_exhausted=budget_cost_exhausted,
        budget_exhausted=budget_exhausted,
        has_side_effects=any_side_effects,
        cross_revision_side_effects=cross_revision_side_effects,
        retained_results=tuple(retained_results),
        incomplete_steps=tuple(incomplete_steps),
        unknown_steps=tuple(unknown_steps),
        needs_human_steps=tuple(needs_human_steps),
        pending_clarifications=pending_clarifications,
        steps=tuple(step_views),
        delivery_status="independent",
        computed_at=timestamp,
        budget_deadline_exceeded=budget_deadline_exceeded,
        budget_runtime_exhausted=budget_runtime_exhausted,
        elapsed_runtime_seconds=elapsed_runtime_seconds,
        deadline_at=plan_deadline,
        earliest_activated_at=earliest_activated,
    )


# ---------------------------------------------------------------------------
# Public internal coordinator API
# ---------------------------------------------------------------------------


def submit_plan_revision(
    session: Session,
    *,
    actor: GovernancePrincipal,
    definition: PlanDagSpec,
    request_id: int,
    requester_employee_id: int | None = None,
    owner_employee_id: int | None = None,
    operation_bindings: Mapping[str, int] | None = None,
    expected_current_revision: int | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> PlanSubmissionResult:
    """Validate and persist a trusted static DAG plan revision as ``pending``.

    Freezes unexecuted steps of the current active revision and revokes their
    unused authorizations and pending todos atomically inside one savepoint.
    Allows saving a ``pending`` revision while conflicting operations are
    executing, verifying, cancelling, ``unknown``, or already succeeded (those
    conflicts block :func:`activate_plan_revision`, not saving).  Business
    violations such as same-key different-content fingerprints or cross-service
    natural-key conflicts are still rejected immediately.
    """
    if not isinstance(definition, PlanDagSpec):
        raise PlanCoordinatorError(
            "plan_untrusted_definition",
            "only trusted server-side PlanDagSpec definitions are accepted",
        )
    if not _is_int(request_id) or request_id <= 0:
        raise PlanCoordinatorError(
            "plan_request_not_found",
            "request_id must be a positive integer",
        )
    if not all(isinstance(step, PlanStepSpec) for step in definition.steps):
        raise PlanCoordinatorError(
            "plan_untrusted_definition",
            "every step must be a PlanStepSpec instance",
        )

    for step in definition.steps:
        _reject_dynamic_constructs(
            step.argument_template, step_id=step.step_id, field="argument_template"
        )
        _reject_dynamic_constructs(
            step.completion_condition,
            step_id=step.step_id,
            field="completion_condition",
        )

    try:
        canonical: CanonicalPlanDag = validate_and_normalize_plan_dag(definition)
    except DagValidationError as exc:
        reason = (
            "plan_budget_exceeded"
            if exc.reason_code == "plan_budget_exceeded"
            else "plan_untrusted_definition"
        )
        raise PlanCoordinatorError(
            reason,
            str(exc),
            context=exc.to_dict(),
        ) from exc

    company_id = definition.company_id
    _require_verified_actor(session, actor, company_id=company_id)

    timestamp = _to_utc(now) if now is not None else _utcnow()
    extra_op_ids = list((operation_bindings or {}).values())
    extra_op_keys = [
        s.operation_key for s in canonical.ordered_steps if s.operation_key is not None
    ]

    ctx = _lock_plan_scope(
        session,
        company_id=company_id,
        request_id=request_id,
        extra_op_ids=extra_op_ids,
        extra_op_keys=extra_op_keys,
    )
    req = ctx.req
    persisted_owner_plans = tuple(
        p for p in ctx.plans if p.revision_state in {"active", "pending"}
    )
    _authorize_request_actor(actor, req, owner_plans=persisted_owner_plans)

    if req.status in _TERMINAL_REQUEST_STATUSES:
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            f"cannot submit plan revision for terminal request status {req.status!r}",
            context={"request_id": req.request_id, "status": req.status},
        )
    if definition.requester_principal_id != req.requester_principal_id:
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            "plan requester_principal_id does not match request",
            context={"request_id": req.request_id},
        )
    if requester_employee_id is None:
        resolved_requester_emp_id = req.requester_employee_id
    elif requester_employee_id != req.requester_employee_id:
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            "plan requester_employee_id does not match request",
            context={"request_id": req.request_id},
        )
    else:
        resolved_requester_emp_id = requester_employee_id

    if definition.input_revision != req.input_revision:
        raise PlanCoordinatorError(
            "plan_input_revision_invalid",
            "plan input_revision must match current request input_revision",
            context={
                "plan_input_revision": definition.input_revision,
                "request_input_revision": req.input_revision,
            },
        )

    resolved_owner_emp_id = _validate_owner_employee(
        session,
        company_id=company_id,
        owner_principal_id=definition.owner_principal_id,
        owner_employee_id=owner_employee_id,
    )

    # Verify plan_id <-> request_id 1:1 binding and strict monotonic revision.
    existing_for_plan_id = session.scalar(
        select(Plan.request_id)
        .where(Plan.plan_id == definition.plan_id)
        .limit(1)
    )
    if existing_for_plan_id is not None and existing_for_plan_id != request_id:
        raise PlanCoordinatorError(
            "plan_id_mismatch",
            "plan_id is already bound to a different request",
            context={"plan_id": definition.plan_id},
        )
    if ctx.plans:
        existing_plan_id = ctx.plans[0].plan_id
        if existing_plan_id != definition.plan_id:
            raise PlanCoordinatorError(
                "plan_id_mismatch",
                "request is already bound to a different plan_id",
                context={
                    "existing_plan_id": existing_plan_id,
                    "requested_plan_id": definition.plan_id,
                },
            )

    current_max_rev = max((p.revision for p in ctx.plans), default=0)
    if (
        expected_current_revision is not None
        and expected_current_revision != current_max_rev
    ):
        raise PlanCoordinatorError(
            "plan_revision_conflict",
            "stale expected_current_revision",
            context={
                "expected_current_revision": expected_current_revision,
                "current_revision": current_max_rev,
            },
        )
    if definition.revision != current_max_rev + 1:
        raise PlanCoordinatorError(
            "plan_revision_conflict",
            "new plan revision must equal current_max_revision + 1",
            context={
                "requested_revision": definition.revision,
                "expected_next_revision": current_max_rev + 1,
            },
        )

    # Cumulative budget cannot be lowered below already consumed ledger usage.
    used_calls, used_cost = _ledger_usage(session, request_id=request_id)
    if definition.budget.max_calls < used_calls:
        raise PlanCoordinatorError(
            "plan_budget_exceeded",
            "plan budget_max_calls cannot be lower than already consumed calls",
            context={
                "budget_max_calls": definition.budget.max_calls,
                "used_calls": used_calls,
            },
        )
    if (
        definition.budget.max_cost_units is not None
        and definition.budget.max_cost_units < used_cost
    ):
        raise PlanCoordinatorError(
            "plan_budget_exceeded",
            "plan budget_max_cost_units cannot be lower than already consumed cost",
            context={
                "budget_max_cost_units": _format_decimal(
                    definition.budget.max_cost_units
                ),
                "used_cost_units": _format_decimal(used_cost),
            },
        )

    catalog_map = _validate_step_catalog(
        session,
        company_id=company_id,
        steps=canonical.ordered_steps,
        registry=registry,
    )
    from app.plans.outputs import validate_output_edges

    try:
        validate_output_edges(
            session,
            company_id=company_id,
            steps=canonical.ordered_steps,
        )
    except TaskError as exc:
        raise PlanCoordinatorError(
            "plan_untrusted_definition",
            str(exc),
            context={"reason": exc.reason_code, **exc.context},
        ) from exc
    bound_op_ids = _validate_and_bind_operations(
        session,
        ctx,
        company_id=company_id,
        steps=canonical.ordered_steps,
        catalog=catalog_map,
        operation_bindings=operation_bindings,
    )

    with session.begin_nested():
        new_plan = Plan(
            plan_id=definition.plan_id,
            company_id=company_id,
            request_id=request_id,
            revision=definition.revision,
            input_revision=definition.input_revision,
            plan_hash=canonical.plan_hash,
            canonical_plan=canonical.canonical_document,
            requester_principal_id=definition.requester_principal_id,
            requester_employee_id=resolved_requester_emp_id,
            owner_principal_id=definition.owner_principal_id,
            owner_employee_id=resolved_owner_emp_id,
            deadline_at=_parse_rfc3339_utc(
                canonical.canonical_document["deadline_at"]
            ),
            budget_max_steps=definition.budget.max_steps,
            budget_max_calls=definition.budget.max_calls,
            budget_max_cost_units=definition.budget.max_cost_units,
            budget_max_runtime_seconds=definition.budget.max_runtime_seconds,
            step_count=len(canonical.ordered_steps),
            revision_state="pending",
            status="awaiting_authorization",
            created_at=timestamp,
            updated_at=timestamp,
        )
        session.add(new_plan)
        session.flush()

        new_steps: list[PlanStep] = []
        for step in canonical.ordered_steps:
            cat = catalog_map[step.step_id]
            step_row = PlanStep(
                plan_row_id=new_plan.id,
                company_id=company_id,
                request_id=request_id,
                plan_id=new_plan.plan_id,
                revision=new_plan.revision,
                step_id=step.step_id,
                step_order=canonical.step_order_map[step.step_id],
                action_id=step.action_id,
                call_role=step.call_role,
                service_id=cat.service_id,
                capability_id=cat.capability_id,
                service_key=cat.service_key,
                tool_contract_id=cat.tool_contract_id,
                tool_contract_version=cat.tool_contract_version,
                tool_contract_hash=cat.tool_contract_hash,
                operation_id=bound_op_ids[step.step_id],
                operation_key=step.operation_key,
                operation_fingerprint=step.operation_fingerprint,
                depends_on=list(step.depends_on),
                resource_scope=dict(step.resource_scope),
                argument_template=dict(step.argument_template),
                allowed_input_fields=list(step.allowed_input_fields),
                allowed_output_fields=list(step.allowed_output_fields),
                completion_condition=dict(step.completion_condition),
                estimated_calls=step.estimated_calls,
                estimated_cost_units=step.estimated_cost_units,
                timeout_seconds=step.timeout_seconds,
                created_at=timestamp,
            )
            session.add(step_row)
            new_steps.append(step_row)
        session.flush()

        effects_list: list[FrozenRevisionEffects] = []
        superseded_pending: list[int] = []

        # Supersede any prior pending revisions (old pending revisions cannot be restored).
        for old_plan in ctx.plans:
            if old_plan.revision_state == "pending":
                eff = _freeze_plan_unexecuted_steps(
                    session,
                    ctx,
                    plan=old_plan,
                    actor=actor,
                    binding_target_status="superseded",
                    reason=f"superseded_by_revision_{new_plan.revision}",
                    grant_reason_code="policy_changed",
                    strict_all_freezable=False,
                    timestamp=timestamp,
                )
                effects_list.append(eff)
                old_plan.revision_state = "superseded"
                old_plan.superseded_by_revision = new_plan.revision
                old_plan.superseded_at = timestamp
                old_plan.updated_at = timestamp
                superseded_pending.append(old_plan.revision)
                _audit(
                    session,
                    actor=actor,
                    action=AUDIT_PLAN_REVISION_SUPERSEDED,
                    plan_id=old_plan.plan_id,
                    request_ref=req.request_id,
                    details={
                        "revision": old_plan.revision,
                        "superseded_by_revision": new_plan.revision,
                        "previous_state": "pending",
                        "frozen_steps": list(eff.frozen_step_ids),
                    },
                )
            elif old_plan.revision_state == "active":
                eff = _freeze_plan_unexecuted_steps(
                    session,
                    ctx,
                    plan=old_plan,
                    actor=actor,
                    binding_target_status="superseded",
                    reason=f"frozen_for_pending_revision_{new_plan.revision}",
                    grant_reason_code="policy_changed",
                    strict_all_freezable=False,
                    timestamp=timestamp,
                )
                effects_list.append(eff)
                old_summary = _compute_status_summary(
                    session,
                    ctx,
                    plan=old_plan,
                    cancel_requested=False,
                    timestamp=timestamp,
                )
                old_plan.status = old_summary.status
                old_plan.status_summary = old_summary.to_dict()
                old_plan.updated_at = timestamp

        session.flush()
        merged_effects = _merge_effects(*effects_list)
        _audit(
            session,
            actor=actor,
            action=AUDIT_PLAN_REVISION_SUBMITTED,
            plan_id=new_plan.plan_id,
            request_ref=req.request_id,
            details={
                "revision": new_plan.revision,
                "input_revision": new_plan.input_revision,
                "plan_hash": new_plan.plan_hash,
                "step_count": new_plan.step_count,
                "superseded_pending_revisions": superseded_pending,
                "frozen_step_count": len(merged_effects.frozen_step_ids),
                "revoked_grant_count": len(merged_effects.revoked_grant_ids),
                "expired_confirmation_count": len(
                    merged_effects.expired_confirmation_ids
                ),
                "cancelled_workflow_count": len(merged_effects.cancelled_workflow_ids),
                "cancelled_clarification_count": len(
                    merged_effects.cancelled_clarification_ids
                ),
                "released_lease_count": len(merged_effects.released_lease_ids),
                "cancelled_task_count": len(merged_effects.cancelled_task_ids),
                "released_operation_count": len(
                    merged_effects.released_operation_ids
                ),
            },
        )

    return PlanSubmissionResult(
        plan=new_plan,
        steps=tuple(new_steps),
        plan_hash=new_plan.plan_hash,
        canonical_plan=dict(new_plan.canonical_plan),
        frozen_effects=merged_effects,
        superseded_pending_revisions=tuple(superseded_pending),
    )


def activate_plan_revision(
    session: Session,
    *,
    actor: GovernancePrincipal,
    company_id: int,
    request_id: int,
    revision: int,
    expected_active_revision: int | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> PlanActivationResult:
    """Activate the latest ``pending`` revision and supersede prior active/pending ones."""
    if not _is_int(request_id) or request_id <= 0:
        raise PlanCoordinatorError(
            "plan_request_not_found",
            "request_id must be a positive integer",
        )
    if not _is_int(revision) or revision < 1:
        raise PlanCoordinatorError(
            "plan_not_found",
            "revision must be a positive integer",
        )

    _require_verified_actor(session, actor, company_id=company_id)
    timestamp = _to_utc(now) if now is not None else _utcnow()

    ctx = _lock_plan_scope(session, company_id=company_id, request_id=request_id)
    req = ctx.req
    target = next((p for p in ctx.plans if p.revision == revision), None)
    if target is None:
        raise PlanCoordinatorError(
            "plan_not_found",
            "plan revision not found",
            context={"request_id": req.request_id, "revision": revision},
        )
    if target.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "plan revision belongs to a different company",
        )
    _authorize_request_actor(actor, req, owner_plans=(target,))

    if req.status in _TERMINAL_REQUEST_STATUSES:
        raise PlanCoordinatorError(
            "plan_request_mismatch",
            f"cannot activate plan revision for terminal request status {req.status!r}",
            context={"request_id": req.request_id, "status": req.status},
        )
    if target.revision_state in {"superseded", "closed"}:
        raise PlanCoordinatorError(
            "plan_revision_immutable",
            f"cannot restore or activate plan revision in state {target.revision_state!r}",
            context={"plan_id": target.plan_id, "revision": target.revision},
        )
    if target.revision_state == "active":
        raise PlanCoordinatorError(
            "plan_revision_conflict",
            "plan revision is already active",
            context={"plan_id": target.plan_id, "revision": target.revision},
        )
    max_rev = max(p.revision for p in ctx.plans)
    if target.revision != max_rev:
        raise PlanCoordinatorError(
            "plan_revision_not_activatable",
            "older pending revision cannot be activated once a newer revision exists",
            context={
                "plan_id": target.plan_id,
                "revision": target.revision,
                "latest_revision": max_rev,
            },
        )
    if target.input_revision != req.input_revision:
        raise PlanCoordinatorError(
            "plan_input_revision_invalid",
            "plan input_revision must match current request input_revision",
            context={
                "plan_input_revision": target.input_revision,
                "request_input_revision": req.input_revision,
            },
        )
    pending_plan_clarifications = [
        q.question_id
        for q in ctx.clarifications
        if q.scope == "plan"
        and _is_active_pending_clarification(q, req=req, timestamp=timestamp)
    ]
    if pending_plan_clarifications:
        raise PlanCoordinatorError(
            "plan_state_conflict",
            "unresolved plan-level clarification blocks plan activation",
            context={
                "plan_id": target.plan_id,
                "revision": target.revision,
                "pending_clarification_ids": pending_plan_clarifications,
            },
        )

    current_active = next(
        (p for p in ctx.plans if p.revision_state == "active"), None
    )
    current_active_rev = current_active.revision if current_active is not None else 0
    if (
        expected_active_revision is not None
        and expected_active_revision != current_active_rev
    ):
        raise PlanCoordinatorError(
            "plan_revision_conflict",
            "stale expected_active_revision",
            context={
                "expected_active_revision": expected_active_revision,
                "active_revision": current_active_rev,
            },
        )

    target_steps = ctx.steps_by_plan_row.get(target.id, ())
    _validate_step_catalog(
        session,
        company_id=company_id,
        steps=target_steps,
        registry=registry,
    )
    _check_prior_plan_step_conflicts(
        ctx,
        session=session,
        company_id=company_id,
        target_steps=target_steps,
        exclude_plan_row_id=target.id,
    )

    with session.begin_nested():
        effects_list: list[FrozenRevisionEffects] = []
        superseded_revs: list[int] = []

        for old_plan in ctx.plans:
            if old_plan.id == target.id:
                continue
            if old_plan.revision_state not in {"active", "pending"}:
                continue
            eff = _freeze_plan_unexecuted_steps(
                session,
                ctx,
                plan=old_plan,
                actor=actor,
                binding_target_status="superseded",
                reason=f"superseded_by_revision_{target.revision}",
                grant_reason_code="policy_changed",
                strict_all_freezable=False,
                timestamp=timestamp,
            )
            effects_list.append(eff)
            old_plan.revision_state = "superseded"
            old_plan.superseded_by_revision = target.revision
            old_plan.superseded_at = timestamp
            old_plan.updated_at = timestamp
            superseded_revs.append(old_plan.revision)
            _audit(
                session,
                actor=actor,
                action=AUDIT_PLAN_REVISION_SUPERSEDED,
                plan_id=old_plan.plan_id,
                request_ref=req.request_id,
                details={
                    "revision": old_plan.revision,
                    "superseded_by_revision": target.revision,
                    "frozen_steps": list(eff.frozen_step_ids),
                },
            )

        # Flush superseded rows first so uq_plans_active_request allows activation.
        session.flush()

        target.revision_state = "active"
        target.activated_at = timestamp
        summary = _compute_status_summary(
            session,
            ctx,
            plan=target,
            cancel_requested=False,
            timestamp=timestamp,
        )
        target.status = summary.status
        target.status_summary = summary.to_dict()
        target.updated_at = timestamp
        session.flush()

        merged_effects = _merge_effects(*effects_list)
        _audit(
            session,
            actor=actor,
            action=AUDIT_PLAN_REVISION_ACTIVATED,
            plan_id=target.plan_id,
            request_ref=req.request_id,
            details={
                "revision": target.revision,
                "plan_hash": target.plan_hash,
                "status": summary.status,
                "superseded_revisions": superseded_revs,
                "budget_exhausted": summary.budget_exhausted,
                "cross_revision_side_effects": summary.cross_revision_side_effects,
            },
        )

    return PlanActivationResult(
        plan=target,
        superseded_revisions=tuple(superseded_revs),
        frozen_effects=merged_effects,
        summary=summary,
    )


def revoke_plan_revision(
    session: Session,
    *,
    actor: GovernancePrincipal,
    company_id: int,
    request_id: int,
    revision: int,
    reason: str = "plan_cancelled",
    now: datetime | None = None,
) -> PlanCloseResult:
    """Revoke and permanently close an active or pending plan revision.

    Refuses to close while any step is executing, verifying, cancelling,
    ``unknown``, or awaiting human resolution.  Freezes all unexecuted steps,
    revokes unused authorizations and pending todos, and records terminal
    status (``partially_succeeded`` if any side effects occurred across
    revisions, otherwise ``cancelled``).
    """
    if not _is_int(request_id) or request_id <= 0:
        raise PlanCoordinatorError(
            "plan_request_not_found",
            "request_id must be a positive integer",
        )
    if not _is_int(revision) or revision < 1:
        raise PlanCoordinatorError(
            "plan_not_found",
            "revision must be a positive integer",
        )
    cleaned_reason = reason.strip() if isinstance(reason, str) else ""
    if not cleaned_reason:
        raise PlanCoordinatorError(
            "plan_untrusted_definition",
            "revocation reason must be a non-empty string",
        )

    _require_verified_actor(session, actor, company_id=company_id)
    timestamp = _to_utc(now) if now is not None else _utcnow()

    ctx = _lock_plan_scope(session, company_id=company_id, request_id=request_id)
    req = ctx.req
    target = next((p for p in ctx.plans if p.revision == revision), None)
    if target is None:
        raise PlanCoordinatorError(
            "plan_not_found",
            "plan revision not found",
            context={"request_id": req.request_id, "revision": revision},
        )
    if target.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "plan revision belongs to a different company",
        )
    _authorize_request_actor(actor, req, owner_plans=(target,))

    if target.revision_state in {"superseded", "closed"}:
        raise PlanCoordinatorError(
            "plan_revision_immutable",
            f"plan revision in state {target.revision_state!r} cannot be revoked",
            context={"plan_id": target.plan_id, "revision": target.revision},
        )

    with session.begin_nested():
        effects = _freeze_plan_unexecuted_steps(
            session,
            ctx,
            plan=target,
            actor=actor,
            binding_target_status="closed",
            reason=cleaned_reason,
            grant_reason_code="task_cancelled",
            strict_all_freezable=True,
            timestamp=timestamp,
        )
        summary = _compute_status_summary(
            session,
            ctx,
            plan=target,
            cancel_requested=True,
            timestamp=timestamp,
        )
        if summary.status not in PLAN_TERMINAL_STATUSES:
            raise PlanCoordinatorError(
                "plan_close_blocked",
                f"plan revision cannot close in non-terminal status {summary.status!r}",
                context={
                    "plan_id": target.plan_id,
                    "revision": target.revision,
                    "status": summary.status,
                },
            )
        target.revision_state = "closed"
        final_summary = PlanStatusSummary(
            **{
                **summary.__dict__,
                "revision_state": target.revision_state,
            }
        )
        target.status = final_summary.status
        target.status_summary = final_summary.to_dict()
        target.closed_at = timestamp
        target.updated_at = timestamp
        session.flush()

        _audit(
            session,
            actor=actor,
            action=AUDIT_PLAN_REVISION_CLOSED,
            plan_id=target.plan_id,
            request_ref=req.request_id,
            details={
                "revision": target.revision,
                "status": final_summary.status,
                "reason": cleaned_reason,
                "has_side_effects": final_summary.has_side_effects,
                "cross_revision_side_effects": final_summary.cross_revision_side_effects,
                "revoked_grant_count": len(effects.revoked_grant_ids),
                "expired_confirmation_count": len(effects.expired_confirmation_ids),
                "cancelled_workflow_count": len(effects.cancelled_workflow_ids),
                "cancelled_clarification_count": len(
                    effects.cancelled_clarification_ids
                ),
                "released_lease_count": len(effects.released_lease_ids),
                "cancelled_task_count": len(effects.cancelled_task_ids),
                "released_operation_count": len(effects.released_operation_ids),
            },
        )

    return PlanCloseResult(
        plan=target,
        frozen_effects=effects,
        summary=final_summary,
    )


def summarize_plan_status(
    session: Session,
    *,
    actor: GovernancePrincipal,
    company_id: int,
    request_id: int,
    revision: int | None = None,
    cancel_requested: bool = False,
    persist: bool = False,
    now: datetime | None = None,
) -> PlanStatusSummary:
    """Compute a fact-based §5.1 status summary for a plan revision.

    When ``persist=True``, caches ``status`` and ``status_summary`` on the
    ``Plan`` row inside the same transaction while holding the ``Plan`` row
    lock.  Immutable revisions (``superseded`` / ``closed``) are never mutated.
    """
    if not _is_int(request_id) or request_id <= 0:
        raise PlanCoordinatorError(
            "plan_request_not_found",
            "request_id must be a positive integer",
        )
    if revision is not None and (not _is_int(revision) or revision < 1):
        raise PlanCoordinatorError(
            "plan_not_found",
            "revision must be a positive integer",
        )

    _require_verified_actor(
        session, actor, company_id=company_id, allow_system_recovery=True
    )
    timestamp = _to_utc(now) if now is not None else _utcnow()

    ctx = _lock_plan_scope(session, company_id=company_id, request_id=request_id)
    req = ctx.req
    if revision is None:
        target = next(
            (p for p in ctx.plans if p.revision_state == "active"),
            ctx.plans[-1] if ctx.plans else None,
        )
    else:
        target = next((p for p in ctx.plans if p.revision == revision), None)
    if target is None:
        raise PlanCoordinatorError(
            "plan_not_found",
            "plan revision not found",
            context={"request_id": req.request_id, "revision": revision},
        )
    if target.company_id != company_id:
        raise PlanCoordinatorError(
            "plan_company_mismatch",
            "plan revision belongs to a different company",
        )
    if not is_system_recovery_principal(actor, company_id=company_id):
        _authorize_request_actor(actor, req, owner_plans=(target,))

    summary = _compute_status_summary(
        session,
        ctx,
        plan=target,
        cancel_requested=cancel_requested,
        timestamp=timestamp,
    )
    if persist and target.revision_state in {"pending", "active"}:
        with session.begin_nested():
            changed = target.status != summary.status
            target.status = summary.status
            target.status_summary = summary.to_dict()
            target.updated_at = timestamp
            session.flush()
            if changed:
                _audit(
                    session,
                    actor=actor,
                    action=AUDIT_PLAN_STATUS_UPDATED,
                    plan_id=target.plan_id,
                    request_ref=req.request_id,
                    details={
                        "revision": target.revision,
                        "status": summary.status,
                        "reason_code": summary.reason_code,
                        "budget_exhausted": summary.budget_exhausted,
                    },
                )
    return summary
