"""Plan step dispatch: validate readiness, create single-step Task, and bind atomically.

Issue #198 / P4-1. Enforces the repository-wide cross-table lock ordering:

    HubRequest (FOR KEY SHARE) -> Plan -> all PlanStep rows of revision (ORDER BY id)
    -> BusinessOperation -> AuthorizationSource(s) (sorted)
    -> Task -> TaskLease (ORDER BY id)

Reuses:
* :func:`app.plans.execution.assert_plan_ready`
* :func:`app.plans.execution.plan_task_payload`
* :func:`app.plans.service.lock_business_operation_scope`
* :func:`app.plans.service.release_operation_writer`
* :func:`app.tasks.service.submit_task`
* :func:`app.tasks.side_effects.evaluate_current_attempt_no_side_effects`

No public HTTP/MCP endpoint is added here. Online handoff (B2) steps are
explicitly refused so Hub never creates a duplicate Task for them.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.hub_auth import HubActor
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.registry import (
    ConnectorRegistry,
    default_connector_registry,
    scoped_connector_registry,
)
from app.governance.errors import GovernanceError
from app.governance.models import ExecutionGrant
from app.governance.pdp import DEFAULT_POLICY_SET_ID
from app.governance.principal import (
    GovernancePrincipal,
    resolve_principal,
)
from app.plans.coordinator import register_deferred_plan_step_operation
from app.plans.errors import PlanError
from app.plans.execution import _resolve_plan_step_envelope, assert_plan_ready
from app.plans.dag import extract_step_input_refs
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    HubRequest,
    Plan,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import (
    SIDE_EFFECT_CALL_ROLES,
    lock_business_operation_scope,
    release_operation_writer,
)
from app.governance.policies import payload_hash
from app.tasks import verification
from app.tasks._service.submission import (
    _make_plan_step_ref,
    _submit_task_impl,
    _validate_step_completion_condition,
)
from app.tasks.auth_source import (
    auth_source_identity,
    lock_auth_source_row,
    normalize_task_auth_source,
    peek_task_auth_source_unlocked,
    resolve_required_auth_scopes,
    verify_locked_auth_source,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskLease
from app.tasks.side_effects import (
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
    evaluate_current_attempt_no_side_effects,
)

__all__ = [
    "PlanStepDispatchResult",
    "dispatch_step_task",
]

_REPLACEABLE_TASK_STATES: frozenset[str] = frozenset(
    {"failed", "cancelled", "denied", "timed_out"}
)
_ONLINE_INVOCATION_MODES: frozenset[str] = frozenset(
    {"online", "online_resource_authorization", "request_driven"}
)
_ALLOWED_EXECUTION_MODES: frozenset[str] = frozenset(
    {"governed_resource_access"}
)
_DEFAULT_REPLACEMENT_REASON = "eligibility_closed_replaced"


@dataclass(frozen=True)
class PlanStepDispatchResult:
    """Outcome of atomically validating, creating, and binding one step Task."""

    plan_id: str
    revision: int
    step_id: str
    task: Task
    binding: PlanStepTask
    operation: BusinessOperation
    replaced_binding_id: int | None = None
    replaced_task_id: str | None = None


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _translate_plan_error(exc: PlanError) -> TaskError:
    code = exc.reason_code
    if code == "business_operation_already_succeeded":
        mapped = "task_already_satisfied"
    elif code == "business_operation_company_mismatch":
        mapped = "identity_unverified"
    elif code in {
        "business_operation_conflict",
        "business_operation_writer_conflict",
        "request_idempotency_conflict",
    }:
        mapped = "task_idempotency_conflict"
    elif code in {"business_operation_in_flight", "business_operation_unknown"}:
        mapped = "task_duplicate"
    elif code == "business_operation_not_found":
        mapped = "task_not_found"
    else:
        mapped = "required_input_missing"
    return TaskError(mapped, str(exc), context={"reason": code, **exc.context})


def _derive_step_idempotency_key(
    *,
    company_id: int,
    plan_id: str,
    revision: int,
    step_id: str,
    replaces_binding_id: int | None,
) -> str:
    seed = (
        f"plan_step:{company_id}:{plan_id}:{revision}:{step_id}:"
        f"replaces={replaces_binding_id if replaces_binding_id is not None else 0}"
    )
    return f"idem_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:32]}"


def _reject_online_handoff_step(
    service: DispatchService,
    capability: DispatchCapability,
    *,
    step_id: str,
    dispatch_mode: str,
) -> None:
    if dispatch_mode != "background":
        raise TaskError(
            "unsupported_execution_mode",
            "online handoff steps must bind the Task created by B2 instead of creating a duplicate task",
            context={
                "reason": "online_handoff_duplicate_task_forbidden",
                "dispatch_mode": dispatch_mode,
                "step_id": step_id,
            },
        )
    svc_decl = service.declaration if isinstance(service.declaration, Mapping) else {}
    cap_decl = (
        capability.declaration if isinstance(capability.declaration, Mapping) else {}
    )
    hub_tool = capability.hub_tool_name or ""
    is_online = (
        service.service_key == "nextcloud"
        or service.service_key.startswith("nextcloud.")
        or hub_tool.startswith("nextcloud.")
        or cap_decl.get("dispatch_mode") == "online"
        or svc_decl.get("dispatch_mode") == "online"
        or cap_decl.get("execution_mode") == "online"
        or cap_decl.get("invocation_mode") in _ONLINE_INVOCATION_MODES
        or svc_decl.get("invocation_mode") in _ONLINE_INVOCATION_MODES
        or cap_decl.get("online_handoff") is True
        or svc_decl.get("online_handoff") is True
    )
    if is_online:
        raise TaskError(
            "unsupported_execution_mode",
            "online handoff B2 steps cannot create duplicate tasks via plan dispatch",
            context={
                "reason": "online_handoff_duplicate_task_forbidden",
                "service_key": service.service_key,
                "step_id": step_id,
            },
        )


def _resolve_hub_actor_auth_source(
    actor: HubActor,
    *,
    explicit_auth_source: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], tuple[str, int]]:
    """Require a real person HubActor and its own verified authorization source."""
    if not isinstance(actor, HubActor):
        raise TaskError(
            "task_unauthorized_actor",
            "plan step dispatch requires an authenticated HubActor",
            context={"reason": "untrusted_plan_dispatch_caller"},
        )
    try:
        actor.governance.require_active()
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            str(exc),
            context=exc.context,
        ) from exc
    if actor.governance.principal_type != "person":
        raise TaskError(
            "task_unauthorized_actor",
            "plan step dispatch requires a person HubActor",
            context={"reason": "untrusted_plan_dispatch_caller"},
        )
    if (
        actor.governance.company_id != actor.company_id
        or actor.governance.employee_id != actor.employee_id
        or actor.auth_source.company_id != actor.company_id
        or actor.auth_source.employee_id != actor.employee_id
    ):
        raise TaskError(
            "identity_unverified",
            "HubActor identity fields are inconsistent with its authorization source",
            context={"reason": "actor_identity_mismatch"},
        )
    actor_binding = normalize_task_auth_source(actor.auth_source.to_task_binding())
    hint = auth_source_identity(actor_binding)
    if hint is None:
        raise TaskError(
            "identity_unverified",
            "HubActor is missing a valid authorization source identity",
            context={"reason": "invalid_auth_source"},
        )
    if explicit_auth_source is not None:
        explicit_norm = normalize_task_auth_source(explicit_auth_source)
        if (
            auth_source_identity(explicit_norm) != hint
            or explicit_norm.get("company_id") != actor_binding.get("company_id")
            or explicit_norm.get("employee_id") != actor_binding.get("employee_id")
            or explicit_norm.get("audience") != actor_binding.get("audience")
            or explicit_norm.get("channel_type") != actor_binding.get("channel_type")
            or explicit_norm.get("expires_at") != actor_binding.get("expires_at")
            or set(explicit_norm.get("scopes") or ())
            != set(actor_binding.get("scopes") or ())
            or explicit_norm.get("required_scopes") is not None
            or (
                explicit_norm.get("scope_ceiling") is not None
                and set(explicit_norm.get("scope_ceiling") or ())
                != set(actor_binding.get("scopes") or ())
            )
        ):
            raise TaskError(
                "identity_unverified",
                "explicit auth_source does not match authenticated HubActor",
                context={"reason": "auth_source_actor_mismatch"},
            )
    return actor_binding, hint


def _assert_actor_matches_request(
    actor: HubActor,
    auth_hint: tuple[str, int],
    hub_request: HubRequest,
) -> None:
    """Bind HubActor identity, company, and auth source strictly to HubRequest."""
    if actor.company_id != hub_request.company_id:
        raise TaskError(
            "identity_unverified",
            "HubActor company does not match request company",
            context={"reason": "company_scope_mismatch"},
        )
    if actor.principal_id != hub_request.requester_principal_id:
        raise TaskError(
            "identity_unverified",
            "HubActor does not match original request requester",
            context={"reason": "request_actor_mismatch"},
        )
    if (
        hub_request.requester_employee_id is not None
        and actor.employee_id != hub_request.requester_employee_id
    ):
        raise TaskError(
            "identity_unverified",
            "HubActor employee does not match original request requester",
            context={"reason": "request_employee_mismatch"},
        )
    req_token_id = hub_request.source_token_id
    req_binding_id = hub_request.source_channel_binding_id
    if req_token_id is None and req_binding_id is None:
        raise TaskError(
            "identity_unverified",
            "original request has no bound authorization source",
            context={"reason": "request_auth_source_missing"},
        )
    if req_token_id is not None and req_binding_id is not None:
        raise TaskError(
            "identity_unverified",
            "original request has ambiguous authorization source bindings",
            context={"reason": "request_auth_source_ambiguous"},
        )
    expected_hint = (
        ("hub_token", int(req_token_id))
        if req_token_id is not None
        else ("channel_binding", int(req_binding_id))
    )
    if auth_hint != expected_hint:
        raise TaskError(
            "identity_unverified",
            "HubActor authorization source does not match original request",
            context={"reason": "request_auth_source_mismatch"},
        )


def _assert_actor_matches_plan(actor: HubActor, plan: Plan) -> None:
    if actor.company_id != plan.company_id:
        raise TaskError(
            "identity_unverified",
            "HubActor company does not match plan company",
            context={"reason": "company_scope_mismatch"},
        )
    if actor.principal_id != plan.requester_principal_id:
        raise TaskError(
            "task_unauthorized_actor",
            "HubActor is not the requester of this plan",
            context={"reason": "plan_actor_unauthorized"},
        )
    if (
        plan.requester_employee_id is not None
        and actor.employee_id != plan.requester_employee_id
    ):
        raise TaskError(
            "identity_unverified",
            "HubActor employee does not match plan requester",
            context={"reason": "plan_employee_mismatch"},
        )


def _assert_replaceable_binding(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    old_binding: PlanStepTask,
    old_task: Task,
    old_leases: Sequence[TaskLease],
    locked_operation: BusinessOperation,
    siblings: Sequence[BusinessOperation],
    now: datetime,
) -> list[TaskLease]:
    """Verify old task eligibility is fully closed with sufficient no-effect evidence."""
    if (
        old_binding.company_id != plan.company_id
        or old_binding.plan_row_id != plan.id
        or old_binding.plan_id != plan.plan_id
        or old_binding.revision != plan.revision
        or old_binding.step_row_id != step.id
        or old_binding.step_id != step.step_id
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "existing binding does not belong to the target plan step",
            context={"reason": "plan_binding_scope_mismatch"},
        )
    if old_task.company_id != plan.company_id:
        raise TaskError(
            "identity_unverified",
            "existing bound task belongs to a different company",
            context={"reason": "company_scope_mismatch"},
        )
    if old_task.state in {"succeeded", "partial_success"}:
        raise TaskError(
            "task_already_satisfied",
            "cannot replace a step task that already succeeded or partially succeeded",
            context={
                "existing_task_id": old_task.task_id,
                "state": old_task.state,
                "reason": "replace_succeeded_forbidden",
            },
        )
    if old_task.state == "unknown":
        raise TaskError(
            "task_unsafe_retry_forbidden",
            "cannot replace a step task with unknown side effects",
            context={
                "existing_task_id": old_task.task_id,
                "state": old_task.state,
                "reason": "replace_unknown_forbidden",
            },
        )
    if old_task.state not in _REPLACEABLE_TASK_STATES:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "existing step task execution eligibility is not closed",
            context={
                "existing_task_id": old_task.task_id,
                "state": old_task.state,
                "reason": "replace_task_still_active",
            },
        )

    if old_task.grant_status == "active":
        raise TaskError(
            "task_active_attempt_unreconciled",
            "existing step task still holds an active grant status",
            context={
                "existing_task_id": old_task.task_id,
                "reason": "replace_grant_still_active",
            },
        )
    if old_task.grant_id:
        grant = session.scalar(
            select(ExecutionGrant)
            .where(ExecutionGrant.grant_id == old_task.grant_id)
            .execution_options(populate_existing=True)
        )
        if grant is not None and grant.status == "active":
            raise TaskError(
                "task_active_attempt_unreconciled",
                "existing step task grant row is still active",
                context={
                    "existing_task_id": old_task.task_id,
                    "grant_id": grant.grant_id,
                    "reason": "replace_grant_still_active",
                },
            )

    expired_open_leases: list[TaskLease] = []
    for lease in old_leases:
        if lease.released_at is None:
            if _aware(lease.lease_expires_at) > now:
                raise TaskError(
                    "task_lease_active",
                    "existing step task still holds a live lease",
                    context={
                        "existing_task_id": old_task.task_id,
                        "lease_id": lease.id,
                        "reason": "replace_lease_still_active",
                    },
                )
            expired_open_leases.append(lease)

    result_doc = old_task.result if isinstance(old_task.result, Mapping) else {}
    if result_doc.get("reconcile_outcome") == "completed":
        raise TaskError(
            "task_unsafe_retry_forbidden",
            "existing step task recorded external completion",
            context={
                "existing_task_id": old_task.task_id,
                "reason": "replace_external_completion_forbidden",
            },
        )
    doc_conclusion = result_doc.get("side_effect_conclusion")
    if isinstance(doc_conclusion, str):
        norm_doc = doc_conclusion.strip().upper()
        if norm_doc == SIDE_EFFECT_PRESENT:
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "existing step task has PRESENT side effects",
                context={
                    "existing_task_id": old_task.task_id,
                    "reason": "replace_side_effects_present",
                },
            )
        if norm_doc == SIDE_EFFECT_UNKNOWN and (
            old_task.attempt >= 1 or step.call_role in SIDE_EFFECT_CALL_ROLES
        ):
            raise TaskError(
                "task_reconcile_evidence_missing",
                "existing step task side effects remain UNKNOWN",
                context={
                    "existing_task_id": old_task.task_id,
                    "reason": "replace_side_effects_unknown",
                },
            )

    attempts = list(
        session.scalars(
            select(TaskAttempt)
            .where(TaskAttempt.task_id == old_task.task_id)
            .order_by(TaskAttempt.attempt_number.asc())
            .execution_options(populate_existing=True)
        )
    )
    for att in attempts:
        if att.ended_at is None:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "existing step task still has an open attempt",
                context={
                    "existing_task_id": old_task.task_id,
                    "attempt_number": att.attempt_number,
                    "reason": "replace_open_attempt",
                },
            )
        if att.side_effect_conclusion == SIDE_EFFECT_PRESENT:
            raise TaskError(
                "task_unsafe_retry_forbidden",
                "existing step task attempt has PRESENT side effects",
                context={
                    "existing_task_id": old_task.task_id,
                    "attempt_number": att.attempt_number,
                    "reason": "replace_side_effects_present",
                },
            )

    if old_task.attempt == 0:
        non_abandoned = [att for att in attempts if att.state != "abandoned"]
        if non_abandoned:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "existing step task has non-abandoned attempt rows while attempt=0",
                context={
                    "existing_task_id": old_task.task_id,
                    "reason": "replace_attempt_inconsistent",
                },
            )
        for att in attempts:
            if (
                step.call_role in SIDE_EFFECT_CALL_ROLES
                and att.side_effect_conclusion != SIDE_EFFECT_NONE
            ):
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "abandoned attempt lacks proven NONE side-effect conclusion",
                    context={
                        "existing_task_id": old_task.task_id,
                        "attempt_number": att.attempt_number,
                        "reason": "replace_side_effects_unknown",
                    },
                )
    else:
        current_attempt = next(
            (att for att in attempts if att.attempt_number == old_task.attempt),
            None,
        )
        if current_attempt is None or current_attempt.state == "abandoned":
            raise TaskError(
                "task_reconcile_evidence_missing",
                "existing step task is missing a closed current attempt row",
                context={
                    "existing_task_id": old_task.task_id,
                    "reason": "replace_attempt_missing",
                },
            )
        for att in attempts:
            if att.state == "abandoned":
                continue
            if not att.stop_confirmed:
                raise TaskError(
                    "stop_not_confirmed",
                    "existing step task attempt lacks stop confirmation",
                    context={
                        "existing_task_id": old_task.task_id,
                        "attempt_number": att.attempt_number,
                        "reason": "replace_stop_not_confirmed",
                    },
                )
            if (
                step.call_role in SIDE_EFFECT_CALL_ROLES
                and att.side_effect_conclusion != SIDE_EFFECT_NONE
            ):
                raise TaskError(
                    "task_reconcile_evidence_missing",
                    "existing step task attempt side effects are not proven NONE",
                    context={
                        "existing_task_id": old_task.task_id,
                        "attempt_number": att.attempt_number,
                        "reason": "replace_side_effects_unknown",
                    },
                )
        if step.call_role in SIDE_EFFECT_CALL_ROLES:
            attempt_calls_map = (
                result_doc.get("attempt_call_ids")
                if isinstance(result_doc.get("attempt_call_ids"), Mapping)
                else None
            )
            recorded_call_ids = (
                attempt_calls_map.get(str(old_task.attempt))
                if attempt_calls_map is not None
                else None
            )
            proven, conclusion, failure_reason = (
                evaluate_current_attempt_no_side_effects(
                    task_attempt_number=old_task.attempt,
                    attempt_row=current_attempt,
                    result_doc=result_doc,
                    expected_operation_key=locked_operation.operation_key,
                    expected_operation_fingerprint=locked_operation.operation_fingerprint,
                    recorded_call_ids=(
                        recorded_call_ids
                        if isinstance(recorded_call_ids, Sequence)
                        and not isinstance(recorded_call_ids, (str, bytes))
                        else None
                    ),
                )
            )
            if not proven:
                raise TaskError(
                    (
                        "task_unsafe_retry_forbidden"
                        if conclusion == SIDE_EFFECT_PRESENT
                        else "task_reconcile_evidence_missing"
                    ),
                    "existing step task lacks sufficient no-side-effect evidence for replacement",
                    context={
                        "existing_task_id": old_task.task_id,
                        "side_effect_conclusion": conclusion,
                        "reason": failure_reason or "replace_evidence_insufficient",
                    },
                )

    if step.call_role in SIDE_EFFECT_CALL_ROLES:
        if locked_operation.status == "succeeded":
            raise TaskError(
                "task_already_satisfied",
                "cannot replace a step task for a succeeded business operation",
                context={
                    "operation_id": locked_operation.operation_id,
                    "reason": "replace_operation_succeeded",
                },
            )
        if locked_operation.status in {"unknown", "superseded", "compensated"}:
            raise TaskError(
                "task_unsafe_retry_forbidden",
                f"cannot replace a step task while business operation is {locked_operation.status}",
                context={
                    "operation_id": locked_operation.operation_id,
                    "status": locked_operation.status,
                    "reason": f"replace_operation_{locked_operation.status}",
                },
            )
        if locked_operation.active_writer_task_id not in {None, old_task.task_id}:
            raise TaskError(
                "task_duplicate",
                "another task holds the active writer slot on this business operation",
                context={
                    "operation_id": locked_operation.operation_id,
                    "existing_task_id": locked_operation.active_writer_task_id,
                    "reason": "replace_operation_writer_conflict",
                },
            )
        for sib in siblings:
            if sib.id == locked_operation.id:
                continue
            if sib.status in {
                "succeeded",
                "unknown",
                "in_flight",
                "superseded",
                "compensated",
            } or sib.active_writer_task_id not in {None, old_task.task_id}:
                raise TaskError(
                    "task_idempotency_conflict",
                    "conflicting sibling business operation prevents replacement",
                    context={
                        "operation_id": sib.operation_id,
                        "status": sib.status,
                        "reason": "replace_sibling_operation_conflict",
                    },
                )
    return expired_open_leases


def _resolve_readback_operation_id(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
) -> int:
    """Resolve and LOCK the business-key operation a read-only step dispatches under.

    A background verify_readback step has no operation row of its own: its
    template digest is not a business identity.  Authorization comes from the
    primary_write sibling it reads back, identified by the frozen natural
    business key of that sibling.  The sibling must match uniquely, the
    creating request's principal must match the plan, the operation row is
    locked FOR UPDATE, and every readback query argument must be bound to the
    locked operation's canonical business content so a client-proposed read
    argument can never point at another business object.
    """
    depends_on = set(step.depends_on or ())
    siblings = session.scalars(
        select(PlanStep).where(
            PlanStep.plan_row_id == plan.id,
            PlanStep.company_id == plan.company_id,
            PlanStep.request_id == plan.request_id,
            PlanStep.plan_id == plan.plan_id,
            PlanStep.revision == plan.revision,
            PlanStep.call_role == "primary_write",
            PlanStep.service_key == step.service_key,
            PlanStep.step_id.in_(depends_on),
        )
    ).all()
    if len(siblings) != 1:
        raise TaskError(
            "task_dependency_blocked",
            "readback step must depend on exactly one same-service write sibling",
            context={
                "reason": "readback_write_sibling_ambiguous"
                if len(siblings) > 1
                else "readback_write_sibling_missing",
                "step_id": step.step_id,
                "sibling_count": len(siblings),
            },
        )
    sibling = siblings[0]
    if not sibling.operation_key or sibling.service_id != step.service_id:
        raise TaskError(
            "task_dependency_blocked",
            "readback step has no primary_write sibling to authorize against",
            context={
                "reason": "readback_write_sibling_missing",
                "step_id": step.step_id,
            },
        )

    from app.plans.service import lock_business_operation_scope

    candidate_id = session.scalar(
        select(BusinessOperation.id).where(
            BusinessOperation.company_id == plan.company_id,
            BusinessOperation.operation_key == sibling.operation_key,
        )
    )
    if candidate_id is None:
        raise TaskError(
            "task_dependency_blocked",
            "readback sibling business operation is not registered yet",
            context={
                "reason": "readback_operation_not_registered",
                "step_id": step.step_id,
                "operation_key": sibling.operation_key,
            },
        )
    locked_operation, _siblings, _parent = lock_business_operation_scope(
        session,
        company_id=plan.company_id,
        operation_id=int(candidate_id),
        include_parent=True,
    )
    if locked_operation.service_id != step.service_id:
        raise TaskError(
            "task_dependency_blocked",
            "readback sibling operation belongs to a different service",
            context={
                "reason": "readback_operation_service_mismatch",
                "step_id": step.step_id,
                "operation_key": locked_operation.operation_key,
            },
        )
    creator_request_id = locked_operation.first_request_id
    if creator_request_id is not None:
        creator = session.scalar(
            select(HubRequest).where(HubRequest.id == creator_request_id)
        )
        if (
            creator is None
            or creator.company_id != plan.company_id
            or creator.requester_principal_id != plan.requester_principal_id
        ):
            raise TaskError(
                "task_dependency_blocked",
                "readback sibling operation belongs to a different principal",
                context={
                    "reason": "readback_operation_principal_mismatch",
                    "step_id": step.step_id,
                    "operation_key": locked_operation.operation_key,
                },
            )
    elif step.operation_id is not None:
        raise TaskError(
            "task_dependency_blocked",
            "readback sibling operation is missing its creating request binding",
            context={
                "reason": "readback_operation_creator_missing",
                "step_id": step.step_id,
            },
        )
    canonical = locked_operation.canonical_content
    if not isinstance(canonical, Mapping):
        raise TaskError(
            "task_dependency_blocked",
            "readback sibling operation has no canonical business content",
            context={
                "reason": "readback_operation_content_missing",
                "step_id": step.step_id,
            },
        )
    for query_field, query_value in dict(step.argument_template or {}).items():
        if (
            query_field not in canonical
            or payload_hash({"v": canonical[query_field]})
            != payload_hash({"v": query_value})
        ):
            raise TaskError(
                "task_dependency_blocked",
                "readback query argument is not bound to the sibling business key",
                context={
                    "reason": "readback_query_not_bound",
                    "step_id": step.step_id,
                    "field": query_field,
                },
            )
    if (
        step.operation_id is not None
        and int(step.operation_id) != int(locked_operation.id)
    ):
        raise TaskError(
            "task_dependency_blocked",
            "readback step operation binding does not match its write sibling",
            context={
                "reason": "readback_operation_binding_mismatch",
                "step_id": step.step_id,
            },
        )
    return int(locked_operation.id)


def dispatch_step_task(
    session: Session,
    *,
    plan_id: str,
    revision: int,
    step_id: str,
    actor: HubActor,
    goal: Mapping[str, Any],
    summary: str | None = None,
    executor: GovernancePrincipal | None = None,
    assignee: GovernancePrincipal | None = None,
    approver: GovernancePrincipal | None = None,
    business_operation_id: int | None = None,
    operation_key: str | None = None,
    business_content: Mapping[str, Any] | None = None,
    idempotency_key: str | None = None,
    policy_set_id: str = DEFAULT_POLICY_SET_ID,
    policy_version: str | None = None,
    priority: str = "normal",
    priority_authorized_by: str | None = None,
    priority_rationale: str | None = None,
    due_at: datetime | None = None,
    sla: Mapping[str, Any] | None = None,
    execution_mode: str = "governed_resource_access",
    dispatch_mode: str = "background",
    provided_inputs: Sequence[str] | None = None,
    max_attempts: int = 3,
    retry_budget: int | None = None,
    retry_safe: bool = True,
    max_calls: int | None = None,
    max_runtime_seconds: int | None = None,
    max_cost_units: float | None = None,
    target_object_version: str | None = None,
    verification_target: str | None = None,
    verification_round: int | None = None,
    correlation_id: str | None = None,
    replaces_binding_id: int | None = None,
    replacement_reason: str | None = None,
    auth_source: Mapping[str, Any] | None = None,
    registry: ConnectorRegistry | None = None,
    now: datetime | None = None,
) -> PlanStepDispatchResult:
    """Validate plan readiness, create one step Task, and bind it atomically."""
    timestamp = _utcnow(now)
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise TaskError(
            "required_input_missing",
            "plan_id is required",
            context={"field": "plan_id"},
        )
    if not _is_positive_int(revision):
        raise TaskError(
            "required_input_missing",
            "revision must be a positive integer",
            context={"field": "revision"},
        )
    if not isinstance(step_id, str) or not step_id.strip():
        raise TaskError(
            "required_input_missing",
            "step_id is required",
            context={"field": "step_id"},
        )
    if dispatch_mode != "background":
        raise TaskError(
            "unsupported_execution_mode",
            "online handoff steps must bind the Task created by B2 instead of creating a duplicate task",
            context={
                "reason": "online_handoff_duplicate_task_forbidden",
                "dispatch_mode": dispatch_mode,
            },
        )
    if execution_mode not in _ALLOWED_EXECUTION_MODES:
        raise TaskError(
            "unsupported_execution_mode",
            "plan step dispatch supports only governed_resource_access internal Hub tasks",
            context={"execution_mode": execution_mode},
        )
    effective_sla: dict[str, Any]
    if sla is None:
        effective_sla = {
            "confirmation_channel": "web",
            "decision_auth_source": "hub",
        }
    else:
        effective_sla = dict(sla)
        channel = effective_sla.get("confirmation_channel", "web")
        if channel != "web":
            raise TaskError(
                "task_confirmation_channel_mismatch",
                "plan step dispatch requires confirmation_channel='web'",
                context={
                    "reason": "plan_requires_web_decision_channel",
                    "confirmation_channel": channel,
                },
            )
        auth_domain = effective_sla.get("decision_auth_source", "hub")
        if auth_domain != "hub":
            raise TaskError(
                "task_confirmation_channel_mismatch",
                "plan step dispatch requires decision_auth_source='hub'",
                context={
                    "reason": "plan_requires_hub_decision_auth_source",
                    "decision_auth_source": auth_domain,
                },
            )
        effective_sla["confirmation_channel"] = "web"
        effective_sla["decision_auth_source"] = "hub"
    if replaces_binding_id is not None and not _is_positive_int(replaces_binding_id):
        raise TaskError(
            "required_input_missing",
            "replaces_binding_id must be a positive integer",
            context={"field": "replaces_binding_id"},
        )
    clean_replacement_reason: str | None = None
    if replaces_binding_id is not None:
        if replacement_reason is None:
            clean_replacement_reason = _DEFAULT_REPLACEMENT_REASON
        elif isinstance(replacement_reason, str) and replacement_reason.strip():
            clean_replacement_reason = replacement_reason.strip()
        else:
            raise TaskError(
                "required_input_missing",
                "replacement_reason must be non-empty",
                context={"field": "replacement_reason"},
            )
    if idempotency_key is not None and (
        not isinstance(idempotency_key, str)
        or not idempotency_key.startswith("idem_")
        or len(idempotency_key) < 9
    ):
        raise TaskError(
            "required_input_missing",
            "idempotency_key must match idem_*",
            context={"field": "idempotency_key"},
        )

    actor_auth_source, caller_auth_hint = _resolve_hub_actor_auth_source(
        actor,
        explicit_auth_source=auth_source,
    )

    # 1. Unlocked pre-read to discover stable lock keys without reverse locking.
    with session.no_autoflush:
        plan_meta = session.execute(
            select(
                Plan.id,
                Plan.company_id,
                Plan.request_id,
                Plan.plan_id,
                Plan.revision,
            )
            .where(Plan.plan_id == plan_id.strip(), Plan.revision == revision)
            .execution_options(populate_existing=True)
        ).one_or_none()
        if plan_meta is None:
            raise TaskError(
                "task_not_found",
                "plan revision not found",
                context={"plan_id": plan_id.strip(), "revision": revision},
            )
        plan_row_id, company_id, request_id, _p_id, _p_rev = plan_meta

        step_meta = session.execute(
            select(
                PlanStep.id,
                PlanStep.service_id,
                PlanStep.operation_id,
                PlanStep.operation_key,
            )
            .where(
                PlanStep.plan_row_id == plan_row_id,
                PlanStep.step_id == step_id.strip(),
            )
            .execution_options(populate_existing=True)
        ).one_or_none()
        if step_meta is None:
            raise TaskError(
                "task_not_found",
                "plan step not found",
                context={
                    "plan_id": plan_id.strip(),
                    "revision": revision,
                    "step_id": step_id.strip(),
                },
            )
        step_row_id, step_service_id, step_op_id, step_op_key = step_meta

        peeked_binding = session.execute(
            select(PlanStepTask.id, PlanStepTask.task_id)
            .where(
                PlanStepTask.step_row_id == step_row_id,
                PlanStepTask.binding_status == "active",
            )
            .execution_options(populate_existing=True)
        ).one_or_none()
        peeked_binding_id = peeked_binding[0] if peeked_binding is not None else None
        peeked_old_task_id = peeked_binding[1] if peeked_binding is not None else None

        old_op_id: int | None = None
        old_auth_hint: tuple[str, int] | None = None
        if peeked_old_task_id is not None:
            old_op_id = session.scalar(
                select(BusinessOperationTask.operation_id)
                .where(BusinessOperationTask.task_id == peeked_old_task_id)
                .order_by(BusinessOperationTask.id.desc())
                .limit(1)
                .execution_options(populate_existing=True)
            )
            old_auth_hint = auth_source_identity(
                peek_task_auth_source_unlocked(session, peeked_old_task_id)
            )

        op_candidates = {
            cid
            for cid in (step_op_id, business_operation_id, old_op_id)
            if cid is not None
        }
        if len(op_candidates) > 1:
            raise TaskError(
                "task_idempotency_conflict",
                "business operation id disagrees across plan step, existing task, and caller",
                context={"reason": "plan_operation_mismatch"},
            )
        effective_op_id: int | None = next(iter(op_candidates), None)
        if effective_op_id is None and step_op_key is not None:
            effective_op_id = session.scalar(
                select(BusinessOperation.id)
                .where(
                    BusinessOperation.company_id == company_id,
                    BusinessOperation.service_id == step_service_id,
                    BusinessOperation.operation_key == step_op_key,
                )
                .execution_options(populate_existing=True)
            )
        # Steps whose frozen argument_template carries unresolved cross-step
        # output references cannot have an operation registered at plan
        # submission (the template digest would not match the dispatched
        # content).  Their operation is registered at dispatch time, in the
        # BusinessOperation position of the lock order, from the resolved
        # envelope content; see register_deferred_plan_step_operation.
        deferred_candidate = effective_op_id is None
        if effective_op_id is None:
            if step_op_key is None:
                raise TaskError(
                    "required_input_missing",
                    "plan step dispatch requires an existing registered business operation",
                    context={"reason": "plan_operation_missing"},
                )

    # 2. Lock HubRequest (FOR KEY SHARE) BEFORE Plan (matches coordinator.py).
    # Compatible with FOR NO KEY UPDATE from hub_service._sync_linked_requests
    # (prevents AB-BA deadlock with execute_hub_task / cancel_hub_task), while
    # still serializing against FOR UPDATE callers (clarifications._lock_request_then_task,
    # register_or_get_request) that bump request input/plan revisions.
    hub_request = session.scalar(
        select(HubRequest)
        .where(HubRequest.id == request_id)
        .with_for_update(read=True, key_share=True)
        .execution_options(populate_existing=True)
    )
    if hub_request is None or hub_request.company_id != company_id:
        raise TaskError(
            "identity_unverified",
            "plan request record is missing or belongs to another company",
            context={"reason": "plan_request_company_mismatch"},
        )

    _assert_actor_matches_request(actor, caller_auth_hint, hub_request)

    # 3. Lock Plan.
    plan = session.scalar(
        select(Plan)
        .where(Plan.id == plan_row_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if plan is None:
        raise TaskError(
            "task_not_found",
            "plan revision not found",
            context={"plan_id": plan_id.strip(), "revision": revision},
        )
    if plan.company_id != company_id:
        raise TaskError(
            "identity_unverified",
            "plan company changed concurrently",
            context={"reason": "company_scope_mismatch"},
        )
    if plan.request_id != hub_request.id:
        raise TaskError(
            "identity_unverified",
            "plan request changed concurrently",
            context={"reason": "plan_request_mismatch"},
        )
    _assert_actor_matches_plan(actor, plan)
    if plan.input_revision != hub_request.input_revision:
        raise TaskError(
            "decision_revision_stale",
            "plan input_revision does not match current request input_revision",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "plan_input_revision": plan.input_revision,
                "request_input_revision": hub_request.input_revision,
                "reason": "input_revision_mismatch",
            },
        )

    # 4. Lock ALL PlanStep rows of this revision ordered by id ASC.
    locked_steps = list(
        session.scalars(
            select(PlanStep)
            .where(PlanStep.plan_row_id == plan.id)
            .order_by(PlanStep.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    step = next((row for row in locked_steps if row.id == step_row_id), None)
    if step is None:
        raise TaskError(
            "task_not_found",
            "plan step not found",
            context={"step_id": step_id.strip()},
        )

    step_bindings = list(
        session.scalars(
            select(PlanStepTask)
            .where(PlanStepTask.step_row_id == step.id)
            .order_by(PlanStepTask.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    active_bindings = [row for row in step_bindings if row.binding_status == "active"]
    old_binding = active_bindings[0] if active_bindings else None
    current_binding_id = old_binding.id if old_binding is not None else None
    current_old_task_id = old_binding.task_id if old_binding is not None else None
    if (
        current_binding_id != peeked_binding_id
        or current_old_task_id != peeked_old_task_id
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "active step binding changed concurrently; retry dispatch",
            context={"reason": "plan_binding_changed_concurrently"},
        )
    if old_binding is not None:
        if replaces_binding_id is None:
            raise TaskError(
                "task_duplicate",
                "plan step already has an active bound task",
                context={
                    "plan_id": plan.plan_id,
                    "revision": plan.revision,
                    "step_id": step.step_id,
                    "binding_id": old_binding.id,
                    "existing_task_id": old_binding.task_id,
                },
            )
        if replaces_binding_id != old_binding.id:
            raise TaskError(
                "task_idempotency_conflict",
                "replaces_binding_id does not match the active step binding",
                context={
                    "expected_binding_id": old_binding.id,
                    "provided_binding_id": replaces_binding_id,
                    "reason": "replaces_binding_mismatch",
                },
            )
    elif replaces_binding_id is not None:
        raise TaskError(
            "task_idempotency_conflict",
            "no active step binding exists for replaces_binding_id",
            context={
                "provided_binding_id": replaces_binding_id,
                "reason": "replaces_binding_not_active",
            },
        )

    # Deferred registration is only legitimate for a side-effect step whose
    # frozen template declares cross-step StepOutput references: those refs
    # resolve to verified upstream outputs at exactly this point.  Any other
    # step without a registered operation still fails hard.
    deferred_registration = deferred_candidate and (
        step.call_role in SIDE_EFFECT_CALL_ROLES
        and bool(extract_step_input_refs(step.argument_template or {}))
    )
    if deferred_candidate and not deferred_registration:
        if step.call_role != "verify_readback":
            raise TaskError(
                "required_input_missing",
                "plan step dispatch requires an existing registered business operation",
                context={"reason": "plan_operation_missing"},
            )
        # Background plan readbacks are not blanket-exempt from operation
        # authorization: they dispatch under the SAME business-key operation
        # as their primary_write sibling, so every company/service/key scope
        # check below applies to the read-only call as well.  Foreground B2
        # reads keep their own single-step authorization path untouched.
        effective_op_id = _resolve_readback_operation_id(
            session, plan=plan, step=step
        )
    if deferred_registration:
        effective_op_id = register_deferred_plan_step_operation(
            session,
            plan=plan,
            step=step,
            now=timestamp,
        )

    # 5. Lock BusinessOperation scope (advisory lock + ORDER BY id FOR UPDATE).
    try:
        locked_operation, siblings, _parent = lock_business_operation_scope(
            session,
            company_id=plan.company_id,
            operation_id=effective_op_id,
            include_parent=True,
        )
    except PlanError as exc:
        raise _translate_plan_error(exc) from exc

    if locked_operation.company_id != plan.company_id:
        raise TaskError(
            "identity_unverified",
            "business operation belongs to a different company",
            context={"reason": "business_operation_company_mismatch"},
        )
    if locked_operation.service_id != step.service_id:
        raise TaskError(
            "capability_not_granted",
            "business operation service does not match plan step service",
            context={"reason": "business_operation_service_mismatch"},
        )
    if step.operation_id is not None and locked_operation.id != step.operation_id:
        raise TaskError(
            "task_idempotency_conflict",
            "business operation does not match plan step operation_id",
            context={"reason": "plan_operation_mismatch"},
        )
    if (
        operation_key is not None
        and locked_operation.operation_key != operation_key.strip()
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "operation_key does not match registered business operation",
            context={"reason": "plan_operation_key_mismatch"},
        )
    if deferred_registration and step.operation_key is not None:
        # A deferred step row freezes the digest of its declared inputs
        # (template with the unresolved reference declarations), while its
        # registered business operation carries the digest of the resolved
        # envelope that is actually dispatched.  Pin both sides explicitly:
        # recompute the template digest to bind the frozen step row, and let
        # the side-effect fingerprint check below bind the operation to the
        # resolved content.  Neither binding is skipped.
        try:
            _cleaned_template, template_fp = canonical_operation_fingerprint(
                dict(step.argument_template)
            )
        except PlanError as exc:
            raise _translate_plan_error(exc) from exc
        if (
            locked_operation.operation_key != step.operation_key
            or template_fp != step.operation_fingerprint
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "business operation does not match plan step operation key",
                context={"reason": "plan_operation_key_mismatch"},
            )
    elif step.operation_key is not None and (
        locked_operation.operation_key != step.operation_key
        or locked_operation.operation_fingerprint != step.operation_fingerprint
    ) and not (
        step.operation_id is None and step.call_role == "verify_readback"
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "business operation does not match plan step operation key/fingerprint",
            context={"reason": "plan_operation_key_mismatch"},
        )

    # 6. Lock AuthorizationSource row(s) in deterministic sorted order.
    auth_keys_to_lock = sorted(
        {key for key in (caller_auth_hint, old_auth_hint) if key is not None}
    )
    locked_auth_rows: dict[tuple[str, int], Any] = {}
    for kind, source_id in auth_keys_to_lock:
        if kind == "hub_token":
            spec: dict[str, Any] = {"source_kind": "hub_token", "token_id": source_id}
        else:
            spec = {"source_kind": "channel_binding", "channel_binding_id": source_id}
        locked_auth_rows[(kind, source_id)] = lock_auth_source_row(session, spec)

    # 7. Lock old Task (if replacing) and 8. lock its TaskLease rows ordered by id.
    old_task: Task | None = None
    old_leases: list[TaskLease] = []
    if old_binding is not None:
        old_task = session.scalar(
            select(Task)
            .where(Task.task_id == old_binding.task_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if old_task is None:
            raise TaskError(
                "task_not_found",
                "existing step task row not found",
                context={"existing_task_id": old_binding.task_id},
            )
        old_leases = list(
            session.scalars(
                select(TaskLease)
                .where(TaskLease.task_id == old_task.task_id)
                .order_by(TaskLease.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )

    # 9. Validate catalog service/capability & reject online/B2 handoff steps.
    service = session.scalar(
        select(DispatchService)
        .where(DispatchService.id == step.service_id)
        .execution_options(populate_existing=True)
    )
    capability = session.scalar(
        select(DispatchCapability)
        .where(DispatchCapability.id == step.capability_id)
        .execution_options(populate_existing=True)
    )
    if (
        service is None
        or capability is None
        or capability.service_id != service.id
        or service.service_key != step.service_key
        or capability.tool_contract_id != step.tool_contract_id
        or capability.tool_contract_version != step.tool_contract_version
        or capability.tool_contract_hash != step.tool_contract_hash
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "plan step catalog service or capability contract does not match",
            context={"reason": "plan_step_contract_mismatch"},
        )
    if (
        service.lifecycle_status != "PUBLISHED"
        or capability.lifecycle_status != "PUBLISHED"
        or capability.approved_contract_hash != capability.tool_contract_hash
    ):
        raise TaskError(
            "capability_not_granted",
            "plan step service or capability is not published",
            context={"reason": "plan_step_capability_unpublished"},
        )
    if (
        session.scalar(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service.id,
                DispatchServiceCompany.company_id == plan.company_id,
            )
        )
        is None
        or session.scalar(
            select(DispatchCapabilityCompany.company_id).where(
                DispatchCapabilityCompany.capability_id == capability.id,
                DispatchCapabilityCompany.company_id == plan.company_id,
            )
        )
        is None
    ):
        raise TaskError(
            "capability_not_granted",
            "plan step service or capability is not applicable to plan company",
            context={"reason": "plan_step_company_not_applicable"},
        )
    _reject_online_handoff_step(
        service,
        capability,
        step_id=step.step_id,
        dispatch_mode=dispatch_mode,
    )
    if service.driver_kind != "internal_in_process":
        raise TaskError(
            "unsupported_execution_mode",
            "plan step dispatch supports only internal_in_process Hub services",
            context={
                "reason": "driver_not_supported",
                "driver_kind": service.driver_kind,
                "step_id": step.step_id,
            },
        )
    if (
        not service.internal_adapter_id
        or not service.internal_adapter_version
        or not capability.internal_operation
    ):
        raise TaskError(
            "unsupported_execution_mode",
            "plan step internal adapter or operation metadata is missing",
            context={
                "reason": "adapter_not_configured",
                "service_key": service.service_key,
                "step_id": step.step_id,
            },
        )
    effective_registry = (
        registry if registry is not None else default_connector_registry()
    )
    if not effective_registry.has_operation(
        service.internal_adapter_id,
        service.internal_adapter_version,
        capability.internal_operation,
    ):
        raise TaskError(
            "unsupported_execution_mode",
            "plan step internal adapter operation is not registered",
            context={
                "reason": "internal_adapter_unregistered",
                "internal_adapter_id": service.internal_adapter_id,
                "internal_adapter_version": service.internal_adapter_version,
                "internal_operation": capability.internal_operation,
            },
        )

    capability_ref = f"{step.tool_contract_id}@{step.tool_contract_version}"

    # Verify locked HubActor auth source against plan/request and required scopes.
    with scoped_connector_registry(effective_registry):
        required_scopes = resolve_required_auth_scopes(
            session,
            company_id=plan.company_id,
            capabilities=(capability_ref,),
        )
    verified_auth_source_doc = normalize_task_auth_source(
        actor_auth_source,
        required_scopes=required_scopes,
        scope_ceiling=actor_auth_source.get("scopes"),
    )
    verify_locked_auth_source(
        session,
        task_company_id=plan.company_id,
        task_requester_employee_id=actor.employee_id,
        auth_source=verified_auth_source_doc,
        locked_row=locked_auth_rows.get(caller_auth_hint),
        required_scopes=required_scopes,
        now=timestamp,
    )

    # 10. Reuse shared plan readiness check (active revision, deps, budget, deadline).
    assert_plan_ready(session, plan=plan, step=step, now=timestamp)

    # Resolve cross-step inputs (or original template with empty metadata) and
    # validate fingerprints / caller business_content against final inputs.
    resolved_content, _resolved_step_outputs, execution_payload = (
        _resolve_plan_step_envelope(session, plan=plan, step=step)
    )
    try:
        cleaned_content, content_fp = canonical_operation_fingerprint(
            resolved_content
        )
    except PlanError as exc:
        raise _translate_plan_error(exc) from exc
    if business_content is not None:
        try:
            _cleaned_arg, arg_fp = canonical_operation_fingerprint(business_content)
        except PlanError as exc:
            raise _translate_plan_error(exc) from exc
        if arg_fp != content_fp:
            raise TaskError(
                "task_idempotency_conflict",
                "supplied business_content does not match resolved plan step inputs",
                context={"reason": "plan_business_content_mismatch"},
            )
    if (
        step.call_role in SIDE_EFFECT_CALL_ROLES
        and content_fp != locked_operation.operation_fingerprint
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "resolved plan step fingerprint does not match registered business operation",
            context={"reason": "business_operation_fingerprint_mismatch"},
        )

    normalized_goal = verification.validate_goal(goal)
    _validate_step_completion_condition(step, normalized_goal)

    # Resolve requester/owner from the locked plan record.
    try:
        requester = resolve_principal(session, plan.requester_principal_id)
        owner = resolve_principal(session, plan.owner_principal_id)
    except GovernanceError as exc:
        raise TaskError(exc.reason_code, str(exc), context=exc.context) from exc
    effective_executor = executor or requester
    effective_assignee = assignee or effective_executor

    task_idem_key = idempotency_key or _derive_step_idempotency_key(
        company_id=plan.company_id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=step.step_id,
        replaces_binding_id=(old_binding.id if old_binding is not None else None),
    )

    # Clamp per-task budget to both step estimate and plan budget ceiling.
    effective_max_calls = min(step.estimated_calls, plan.budget_max_calls)
    if max_calls is not None:
        if isinstance(max_calls, bool) or not isinstance(max_calls, int) or max_calls < 1:
            raise TaskError(
                "required_input_missing",
                "max_calls must be a positive integer",
                context={"field": "max_calls"},
            )
        effective_max_calls = min(effective_max_calls, max_calls)
    effective_max_runtime = min(step.timeout_seconds, plan.budget_max_runtime_seconds)
    if max_runtime_seconds is not None:
        if (
            isinstance(max_runtime_seconds, bool)
            or not isinstance(max_runtime_seconds, int)
            or max_runtime_seconds < 1
        ):
            raise TaskError(
                "required_input_missing",
                "max_runtime_seconds must be a positive integer",
                context={"field": "max_runtime_seconds"},
            )
        effective_max_runtime = min(effective_max_runtime, max_runtime_seconds)
    effective_max_cost: float | None = (
        float(plan.budget_max_cost_units)
        if plan.budget_max_cost_units is not None
        else None
    )
    if max_cost_units is not None:
        if isinstance(max_cost_units, bool) or float(max_cost_units) < 0:
            raise TaskError(
                "required_input_missing",
                "max_cost_units must be non-negative",
                context={"field": "max_cost_units"},
            )
        effective_max_cost = (
            float(max_cost_units)
            if effective_max_cost is None
            else min(effective_max_cost, float(max_cost_units))
        )

    # 11. Atomic savepoint: replacement deactivation + Task submit + binding insert.
    replaced_binding_id: int | None = None
    replaced_task_id: str | None = None
    with session.begin_nested():
        if old_binding is not None:
            assert old_task is not None
            expired_leases = _assert_replaceable_binding(
                session,
                plan=plan,
                step=step,
                old_binding=old_binding,
                old_task=old_task,
                old_leases=old_leases,
                locked_operation=locked_operation,
                siblings=siblings,
                now=timestamp,
            )
            for lease in expired_leases:
                lease.released_at = max(timestamp, _aware(lease.acquired_at))
            if (
                step.call_role in SIDE_EFFECT_CALL_ROLES
                and locked_operation.status == "in_flight"
                and locked_operation.active_writer_task_id == old_task.task_id
            ):
                try:
                    release_operation_writer(
                        session,
                        company_id=plan.company_id,
                        operation_id=locked_operation.id,
                        task_id=old_task.task_id,
                        outcome_status="failed_no_side_effects",
                        reconciled=(old_task.attempt >= 1),
                        now=timestamp,
                    )
                except PlanError as exc:
                    raise _translate_plan_error(exc) from exc
            old_binding.binding_status = "superseded"
            old_binding.deactivation_reason = clean_replacement_reason
            old_binding.deactivated_at = timestamp
            old_binding.updated_at = timestamp
            session.flush()
            replaced_binding_id = old_binding.id
            replaced_task_id = old_task.task_id

        # Reject any idempotency key collision with an existing Task (old,
        # non-plan, cross-company, cross-step, or cross-revision).
        colliding_task_id = session.scalar(
            select(Task.task_id).where(
                Task.requester_principal_id == requester.principal_id,
                Task.idempotency_key == task_idem_key,
            )
        )
        if colliding_task_id is not None:
            raise TaskError(
                "task_idempotency_conflict",
                "idempotency key already belongs to an existing task",
                context={
                    "existing_task_id": colliding_task_id,
                    "reason": "plan_task_idempotency_reuse_forbidden",
                },
            )

        with scoped_connector_registry(effective_registry):
            task = _submit_task_impl(
                session,
                requester=requester,
                idempotency_key=task_idem_key,
                goal=normalized_goal,
                owner=owner,
                executor=effective_executor,
                assignee=effective_assignee,
                approver=approver,
                summary=summary,
                priority=priority,
                priority_authorized_by=priority_authorized_by,
                priority_rationale=priority_rationale,
                due_at=due_at,
                sla=effective_sla,
                execution_mode=execution_mode,
                dispatch_mode="background",
                resource_scope=dict(step.resource_scope),
                requested_capabilities=(capability_ref,),
                policy_set_id=policy_set_id,
                policy_version=policy_version,
                payload=execution_payload,
                provided_inputs=provided_inputs,
                max_attempts=max_attempts,
                retry_budget=retry_budget,
                retry_safe=retry_safe,
                max_calls=effective_max_calls,
                max_runtime_seconds=effective_max_runtime,
                max_cost_units=effective_max_cost,
                correlation_id=correlation_id,
                auth_source=verified_auth_source_doc,
                request_record_id=plan.request_id,
                business_operation_id=locked_operation.id,
                business_content=cleaned_content,
                call_role=step.call_role,
                target_object_version=target_object_version,
                verification_target=verification_target,
                verification_round=verification_round,
                now=timestamp,
                _plan_step_ref=_make_plan_step_ref(
                    plan_row_id=plan.id,
                    step_row_id=step.id,
                    replaces_binding_id=replaced_binding_id,
                    bound_at=timestamp,
                ),
            )

        # Defense-in-depth: submit_task must have persisted the exact active binding.
        new_binding = session.scalar(
            select(PlanStepTask)
            .where(PlanStepTask.task_id == task.task_id)
            .execution_options(populate_existing=True)
        )
        if (
            new_binding is None
            or new_binding.step_row_id != step.id
            or new_binding.binding_status != "active"
            or new_binding.replaces_binding_id != replaced_binding_id
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "submitted task is missing its active plan step binding",
                context={
                    "existing_task_id": task.task_id,
                    "reason": "plan_task_binding_missing",
                },
            )

        if (
            task.state == "denied"
            and task.attempt == 0
            and step.call_role in SIDE_EFFECT_CALL_ROLES
        ):
            try:
                release_operation_writer(
                    session,
                    company_id=plan.company_id,
                    operation_id=locked_operation.id,
                    task_id=task.task_id,
                    outcome_status="failed_no_side_effects",
                    now=timestamp,
                )
            except PlanError as exc:
                raise _translate_plan_error(exc) from exc

    return PlanStepDispatchResult(
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=step.step_id,
        task=task,
        binding=new_binding,
        operation=locked_operation,
        replaced_binding_id=replaced_binding_id,
        replaced_task_id=replaced_task_id,
    )
