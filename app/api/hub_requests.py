"""Unified Hub request service core (P4-4).

Single source of truth for the four hub.requests operations shared by the
MCP and REST transports.  Single-step submissions delegate to the existing
hub_service implementation; plan submissions are handled here with
server-side key derivation, published-catalog expansion, live RBAC/scope
precheck, and explicit (no auto-degrade) precheck clarifications whose
closure runs through the audited clarification answer path.  Task-level
clarifications are delegated to app.api.hub_request_input (T11).

Cancellation is durable: cancelling a request with in-flight work persists
the cancelled status, revokes or cancels everything that has not started,
and keeps in-flight or unknown results as pending reconciliation items
instead of failing with a conflict.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Mapping
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor, has_required_scopes
from app.api.hub_mcp import (
    _rbac_allows,
    _reverify_hub_actor as _live_rbac_window,
)
from app.api.hub_request_input import (
    _reverify_hub_actor,
    pending_question_projection,
    provide_task_input,
    translate_clarification_error,
)
from app.plans.clarifications import (
    ClarificationError,
    answer_clarification_question,
    create_clarification_question,
    get_clarification_question,
)
from app.plans.coordinator import (
    PlanCoordinatorError,
    PlanCloseResult,
    PlanSubmissionResult,
    activate_plan_revision,
    revoke_plan_revision,
    submit_plan_revision,
)
from app.plans.dag import extract_step_input_refs
from app.plans.keys import canonical_request_input_hash
from app.plans.models import (
    ClarificationQuestion,
    HubRequest,
    Plan,
    PlanStep,
    PlanStepTask,
    StepOutput,
)
from app.plans.service import SIDE_EFFECT_CALL_ROLES
from app.plans.proposals import (
    _CLARIFY_FIELD_RE,
    PlanProposalError,
    build_plan_dag_spec,
    expand_plan_proposal,
    find_proposal_field_gaps,
    generate_plan_id,
    NormalizedProposalStep,
    parse_plan_proposal,
)
from app.tasks.auth_source import derive_required_auth_scopes
from app.tasks.models import Task

__all__ = [
    "cancel_request",
    "get_request",
    "provide_input",
    "submit_request",
]

_ALLOWED_BODY_KEYS = frozenset(
    {
        "idempotency_key",
        "payload",
        "hub_tool_name",
        "tool_contract_id",
        "tool_contract_version",
        "summary",
        "operation_key",
        "natural_id",
        "action",
        "plan",
    }
)
_FREE_TEXT_KEYS = frozenset(
    {"text", "natural_text", "prompt", "message", "instruction"}
)
_TERMINAL_REQUEST_STATUSES = frozenset({"completed", "cancelled", "failed"})
_FALLBACK_SOURCES = frozenset({"hub_api", "hub_mcp"})
_DECISION_PROMPT = (
    "Plan precheck found unavailable steps. Continue with the executable "
    "subset, or abort the request?"
)
_CLARIFY_PROMPT = (
    "The submitted plan defers required argument values. Provide the "
    "missing fields to continue."
)
# ``decision`` is a forbidden clarification field name (clarifications must
# never carry authority decisions).  Persist the audited question under a
# neutral internal field and project/map the public contract at the API seam.
_DECISION_INTERNAL_FIELD = "plan_choice"
_DECISION_PUBLIC_FIELD = "decision"
_DECISION_SCHEMA: dict[str, Any] = {
    _DECISION_INTERNAL_FIELD: {
        "label": "Continue with the executable subset or abort?",
        "type": "enum",
        "required": True,
        "allowed_values": ["continue_subset", "abort"],
    },
}
_DEFAULT_TTL_SECONDS = 3600

#: Task states that still hold the line: results are unknown or the call is
#: already out; they become reconciliation items on cancel, never 409s.
_IN_FLIGHT_TASK_STATES = frozenset(
    {"dispatched", "running", "verifying", "unknown", "cancel_requested"}
)
#: Task states that have not started an attempt and can be cancelled.
_PRE_EXECUTION_TASK_STATES = frozenset(
    {
        "draft",
        "evaluated",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
        "queued",
    }
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _new_request_id() -> str:
    return "req_" + uuid4().hex


def _translate_proposal_error(exc: PlanProposalError) -> ApiError:
    if exc.reason_code == "free_text_rejected":
        return ApiError(422, "free_text_rejected", exc.message)
    return ApiError(422, "plan_untrusted_definition", exc.message)


def _translate_coordinator_error(exc: PlanCoordinatorError) -> ApiError:
    reason = getattr(exc, "reason_code", "") or ""
    if reason in {"plan_not_found", "plan_request_not_found"}:
        return ApiError(404, "plan_not_found", "plan revision not found")
    if reason in {
        "plan_untrusted_definition",
        "plan_budget_exceeded",
        "invalid_business_operation",
    }:
        return ApiError(422, "plan_untrusted_definition", str(exc))
    if reason == "plan_request_mismatch":
        return ApiError(409, "plan_request_mismatch", str(exc))
    if reason == "plan_business_operation_conflict":
        return ApiError(409, "business_operation_conflict", str(exc))
    return ApiError(409, "plan_conflict", str(exc))


def _is_plan_request(req: HubRequest) -> bool:
    normalized = (
        req.normalized_input if isinstance(req.normalized_input, Mapping) else None
    )
    return bool(normalized and normalized.get("mode") == "plan")


def _load_request(
    session: Session, *, actor: HubActor, request_id: str
) -> HubRequest:
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.request_id == request_id)
        .execution_options(populate_existing=True)
    )
    if req is None or req.company_id != actor.company_id:
        raise ApiError(404, "request_not_found", "request not found")
    if req.requester_principal_id == actor.governance.principal_id:
        return req
    if req.requester_employee_id == actor.employee_id and actor.employee_id:
        return req
    # Participant access: requester of any linked plan revision.
    participant = session.scalar(
        select(Plan.id).where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
            Plan.requester_principal_id == actor.governance.principal_id,
        )
    )
    if participant is None:
        raise ApiError(403, "forbidden", "actor cannot access this request")
    return req


def _allowed_sources() -> frozenset[str]:
    from app.api import hub_service

    sources = getattr(hub_service, "_ALLOWED_SOURCES", None)
    if isinstance(sources, frozenset):
        return sources
    return _FALLBACK_SOURCES


def _validate_body_envelope(body: Mapping[str, Any]) -> None:
    if not isinstance(body, Mapping):
        raise ApiError(400, "invalid_request", "body must be an object")
    for key in body.keys():
        if isinstance(key, str) and key.strip().lower() in _FREE_TEXT_KEYS:
            raise ApiError(
                422,
                "free_text_rejected",
                "free-form request text is not accepted; use structured actions or plans",
            )
    unknown = set(body.keys()) - _ALLOWED_BODY_KEYS
    if unknown:
        raise ApiError(
            422,
            "invalid_request",
            f"unknown body fields: {sorted(str(k) for k in unknown)}",
        )


def _precheck_step_permissions(
    session: Session,
    *,
    actor: HubActor,
    expansion: Any,
    now: datetime | None,
) -> list[dict[str, str]]:
    """Live RBAC and scope precheck against the resolved catalog entries."""

    live_permissions, live_scopes = _live_rbac_window(session, actor, now=now)
    findings: list[dict[str, str]] = []
    for resolved in expansion.resolutions:
        required = tuple(resolved["required_permissions"])
        if not _rbac_allows(required, live_permissions):
            findings.append(
                {
                    "step_id": resolved["step_id"],
                    "reason_code": "permission_denied",
                    "detail": "live RBAC does not grant the required permissions",
                }
            )
            continue
        capability_name = resolved["capability_name"]
        needed_scopes = derive_required_auth_scopes(
            [capability_name],
            contract_declarations={capability_name: resolved["declaration"]},
            driver_kinds={capability_name: resolved["driver_kind"]},
        )
        if not has_required_scopes(live_scopes, needed_scopes):
            findings.append(
                {
                    "step_id": resolved["step_id"],
                    "reason_code": "scope_denied",
                    "detail": "token scopes do not cover the capability",
                }
            )
    return findings


# ---------------------------------------------------------------------------
# Plan views
# ---------------------------------------------------------------------------


def _plan_steps_view(
    session: Session,
    *,
    req: HubRequest,
    plan: Plan,
) -> list[dict[str, Any]]:
    step_rows = session.scalars(
        select(PlanStep)
        .where(
            PlanStep.company_id == req.company_id,
            PlanStep.request_id == req.id,
            PlanStep.plan_id == plan.plan_id,
            PlanStep.revision == plan.revision,
        )
        .order_by(PlanStep.step_order.asc())
    ).all()
    view: list[dict[str, Any]] = []
    for step in step_rows:
        link = session.scalar(
            select(PlanStepTask.task_id).where(
                PlanStepTask.company_id == req.company_id,
                PlanStepTask.request_id == req.id,
                PlanStepTask.plan_id == plan.plan_id,
                PlanStepTask.revision == plan.revision,
                PlanStepTask.step_id == step.step_id,
                PlanStepTask.binding_status == "active",
            )
            .order_by(PlanStepTask.id.desc())
            .limit(1)
        )
        task = None
        if link is not None:
            task = session.scalar(
                select(Task).where(
                    Task.company_id == req.company_id, Task.task_id == link
                )
            )
        output = session.scalar(
            select(StepOutput.id).where(
                StepOutput.company_id == req.company_id,
                StepOutput.request_id == req.id,
                StepOutput.plan_id == plan.plan_id,
                StepOutput.revision == plan.revision,
                StepOutput.step_id == step.step_id,
            )
        )
        if output is not None:
            step_status = "succeeded"
        elif task is not None:
            step_status = task.state
        else:
            step_status = "pending"
        entry: dict[str, Any] = {
            "step_id": step.step_id,
            "action_id": step.action_id,
            "call_role": step.call_role,
            "status": step_status,
            "depends_on": list(step.depends_on or ()),
        }
        if link is not None:
            entry["task_id"] = link
            entry["task_state"] = task.state if task is not None else None
        allowed_fields = tuple(step.allowed_output_fields or ())
        if allowed_fields:
            outputs = session.scalars(
                select(StepOutput).where(
                    StepOutput.company_id == req.company_id,
                    StepOutput.request_id == req.id,
                    StepOutput.plan_id == plan.plan_id,
                    StepOutput.revision == plan.revision,
                    StepOutput.step_id == step.step_id,
                )
            ).all()
            evidence = []
            for out in outputs:
                values = out.values_json or {}
                evidence.append(
                    {
                        "file_ref": out.result_ref,
                        "values": {
                            k: v for k, v in values.items() if k in allowed_fields
                        },
                    }
                )
            entry["outputs"] = evidence
        view.append(entry)
    return view


def _pending_questions_view(
    session: Session, *, req: HubRequest
) -> list[dict[str, Any]]:
    questions = session.scalars(
        select(ClarificationQuestion)
        .where(
            ClarificationQuestion.company_id == req.company_id,
            ClarificationQuestion.request_id == req.id,
            ClarificationQuestion.status == "pending",
        )
        .order_by(ClarificationQuestion.id.asc())
    ).all()
    projected: list[dict[str, Any]] = []
    for question in questions:
        entry = pending_question_projection(question)
        if _schema_is_decision_question(question.field_schema or {}):
            entry["field_schema"] = {
                _DECISION_PUBLIC_FIELD: {
                    "label": "Continue with the executable subset or abort?",
                    "type": "enum",
                    "required": True,
                    "allowed_values": ["continue_subset", "abort"],
                }
            }
            entry["allowed_fields"] = [_DECISION_PUBLIC_FIELD]
        projected.append(entry)
    return projected


def _plan_request_view(session: Session, *, req: HubRequest) -> dict[str, Any]:
    plans = session.scalars(
        select(Plan)
        .where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
        )
        .order_by(Plan.revision.desc())
    ).all()
    view: dict[str, Any] = {
        "request_id": req.request_id,
        "status": req.status,
        "source": req.source,
        "idempotency_key": req.idempotency_key,
        "created_at": _iso(req.created_at),
        "updated_at": _iso(req.updated_at),
        "input_revision": req.input_revision,
        "plan_revision": req.plan_revision,
    }
    if plans:
        active = next(
            (p for p in plans if p.revision_state == "active"),
            None,
        )
        target = active or plans[0]
        view["plan_id"] = target.plan_id
        view["revision"] = target.revision
        view["revision_state"] = target.revision_state
        view["steps"] = _plan_steps_view(session, req=req, plan=target)
    view["pending_clarifications"] = _pending_questions_view(session, req=req)
    return view


# ---------------------------------------------------------------------------
# submit
# ---------------------------------------------------------------------------


def submit_request(
    session: Session,
    *,
    actor: HubActor,
    body: Mapping[str, Any],
    source: str = "hub_api",
    registry: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Submit a structured single-step action or a static DAG plan proposal."""

    _reverify_hub_actor(session, actor, now=now)
    if source not in _allowed_sources():
        raise ApiError(400, "invalid_request", "unsupported request source")
    _validate_body_envelope(body)

    idempotency_key = body.get("idempotency_key")
    if (
        not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key.strip()) > 128
    ):
        raise ApiError(
            400, "invalid_request", "idempotency_key must be 1..128 characters"
        )
    clean_idem = idempotency_key.strip()

    plan_body = body.get("plan")
    action_body = body.get("action")
    if action_body is not None and not isinstance(action_body, Mapping):
        raise ApiError(422, "invalid_request", "action must be an object")
    if plan_body is not None and action_body is not None:
        raise ApiError(
            422, "invalid_request", "provide either action or plan, not both"
        )
    if plan_body is not None:
        return _submit_plan_request(
            session,
            actor=actor,
            body=body,
            plan_body=plan_body,
            idempotency_key=clean_idem,
            source=source,
            registry=registry,
            now=now,
        )
    return _submit_single_step(
        session,
        actor=actor,
        body=body,
        action_body=action_body if isinstance(action_body, Mapping) else None,
        idempotency_key=clean_idem,
        source=source,
        registry=registry,
        now=now,
    )


def _submit_single_step(
    session: Session,
    *,
    actor: HubActor,
    body: Mapping[str, Any],
    action_body: Mapping[str, Any] | None,
    idempotency_key: str,
    source: str,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    from app.api import hub_service

    payload = body.get("payload")
    if isinstance(action_body, Mapping):
        if payload is None:
            payload = action_body.get("payload")
        hub_tool_name = (
            body.get("hub_tool_name") or action_body.get("hub_tool_name")
        )
        tool_contract_id = (
            body.get("tool_contract_id") or action_body.get("tool_contract_id")
        )
        tool_contract_version = (
            body.get("tool_contract_version")
            or action_body.get("tool_contract_version")
        )
        summary = body.get("summary") or action_body.get("summary")
    else:
        hub_tool_name = body.get("hub_tool_name")
        tool_contract_id = body.get("tool_contract_id")
        tool_contract_version = body.get("tool_contract_version")
        summary = body.get("summary")
    if payload is None:
        payload = {}
    if not isinstance(payload, Mapping):
        raise ApiError(400, "invalid_request", "payload must be an object")

    return hub_service.submit_hub_request(
        session,
        actor=actor,
        idempotency_key=idempotency_key,
        payload=dict(payload),
        hub_tool_name=hub_tool_name,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        summary=summary,
        operation_key=body.get("operation_key"),
        natural_id=body.get("natural_id"),
        source=source,
        registry=registry,
        now=now,
    )


def _gap_field_schema(gaps: Mapping[str, Mapping[str, str]]) -> dict[str, Any]:
    """Build the persisted fill-question whitelist from server-derived gaps."""

    return {
        field: {
            "label": f"Provide {field}"[:120],
            "type": "string",
            "required": True,
        }
        for field in sorted(gaps)
    }


def _clarification_view_entry(question: Any) -> dict[str, Any]:
    return {
        "question_id": question.question_id,
        "scope": "plan",
        "status": question.status,
        "plan_revision": question.plan_revision,
    }


def _create_gap_question(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    gaps: Mapping[str, Mapping[str, str]],
    now: datetime | None,
) -> Any:
    """Persist one plan-level fill question for the server-derived gaps.

    'requests.normalized_input' is insert-only (frozen by the
    requests_guard trigger), so the proposal is never rewritten.  The
    field whitelist lives on the immutable clarification question and the
    server re-derives which still-unfilled proposal argument each answer
    may populate at answer time; client input can never redirect an
    answer into a different step or field.
    """

    try:
        question = create_clarification_question(
            session,
            actor=actor.governance,
            request_id=req.request_id,
            scope="plan",
            prompt=_CLARIFY_PROMPT,
            field_schema=_gap_field_schema(gaps),
            plan_revision=req.plan_revision,
            ttl_seconds=_DEFAULT_TTL_SECONDS,
            now=now,
        )
    except ClarificationError as exc:
        raise translate_clarification_error(exc) from exc
    # create_clarification_question persists awaiting_input status.
    return question


def _submit_plan_request(
    session: Session,
    *,
    actor: HubActor,
    body: Mapping[str, Any],
    plan_body: Mapping[str, Any],
    idempotency_key: str,
    source: str,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    assert actor.company_id is not None
    try:
        steps = parse_plan_proposal(plan_body)
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc

    normalized_input: dict[str, Any] = {
        "mode": "plan",
        "plan": {
            "proposed_steps": [
                {
                    "step_id": s.step_id,
                    "action_id": s.action_id,
                    "depends_on": list(s.depends_on),
                    "arguments": s.arguments,
                }
                for s in steps
            ]
        },
    }
    input_hash = canonical_request_input_hash(normalized_input)

    existing = session.scalar(
        select(HubRequest).where(
            HubRequest.company_id == actor.company_id,
            HubRequest.requester_principal_id == actor.governance.principal_id,
            HubRequest.source == source,
            HubRequest.idempotency_key == idempotency_key,
        )
    )
    if existing is not None:
        if existing.input_hash == input_hash:
            return _plan_request_view(session, req=existing)
        raise ApiError(
            409,
            "idempotency_conflict",
            "idempotency key was already used with different input",
        )

    # Content-level replay guard: the same requester resubmitting identical
    # server-derived content under a fresh idempotency key must receive the
    # original request back instead of minting duplicate business work.
    replay = session.scalar(
        select(HubRequest)
        .where(
            HubRequest.company_id == actor.company_id,
            HubRequest.requester_principal_id == actor.governance.principal_id,
            HubRequest.input_hash == input_hash,
        )
        .order_by(HubRequest.id.asc())
        .limit(1)
    )
    if replay is not None:
        return _plan_request_view(session, req=replay)

    try:
        gaps = find_proposal_field_gaps(steps)
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc

    expansion = expand_plan_proposal(
        session,
        company_id=actor.company_id,
        steps=steps,
        registry=registry,
    )
    findings = list(expansion.findings) + _precheck_step_permissions(
        session, actor=actor, expansion=expansion, now=now
    )
    if findings:
        normalized_input["plan_precheck"] = {
            "blocked_step_ids": sorted({f["step_id"] for f in findings}),
            "findings": findings,
        }

        blocked_ids = {f["step_id"] for f in findings}
        executable = [
            spec for spec in expansion.specs if spec.step_id not in blocked_ids
        ]
        if not executable:
            raise ApiError(
                422,
                "plan_precheck_failed",
                "no proposed step is currently executable",
            )

    req = HubRequest(
        request_id=_new_request_id(),
        company_id=actor.company_id,
        requester_principal_id=actor.governance.principal_id,
        requester_employee_id=actor.employee_id,
        source=source,
        source_channel_binding_id=actor.auth_source.channel_binding_id,
        source_token_id=actor.auth_source.token_id,
        idempotency_key=idempotency_key,
        input_hash=input_hash,
        normalized_input=normalized_input,
        status="awaiting_input" if findings else "accepted",
    )
    session.add(req)
    session.flush()

    if findings:
        # Explicit user decision; never auto-degrade to a subset.
        try:
            question = create_clarification_question(
                session,
                actor=actor.governance,
                request_id=req.request_id,
                scope="plan",
                prompt=_DECISION_PROMPT,
                field_schema=_DECISION_SCHEMA,
                plan_revision=1,
                ttl_seconds=_DEFAULT_TTL_SECONDS,
                now=now,
            )
        except ClarificationError as exc:
            raise translate_clarification_error(exc) from exc
        session.flush()
        view = _plan_request_view(session, req=req)
        view["clarifications"] = [
            {
                "question_id": question.question_id,
                "scope": "plan",
                "status": question.status,
                "plan_revision": question.plan_revision,
            }
        ]
        view["next"] = "provide_input"
        return view

    if gaps:
        question = _create_gap_question(
            session,
            actor=actor,
            req=req,
            gaps=gaps,
            now=now,
        )
        view = _plan_request_view(session, req=req)
        view["clarifications"] = [_clarification_view_entry(question)]
        view["next"] = "provide_input"
        return view

    return _activate_plan(
        session,
        actor=actor,
        req=req,
        steps=steps,
        registry=registry,
        now=now,
    )


def _activate_plan(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    steps: list,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    expansion = expand_plan_proposal(
        session,
        company_id=req.company_id,
        steps=steps,
        registry=registry,
    )
    merged_findings = list(expansion.findings) + _precheck_step_permissions(
        session, actor=actor, expansion=expansion, now=now
    )
    if merged_findings:
        raise ApiError(
            409,
            "plan_still_blocked",
            "remaining steps are not executable: "
            + ";".join(
                f"{f['step_id']}:{f['reason_code']}" for f in merged_findings
            ),
        )
    operation_bindings = _register_plan_operations(
        session,
        req=req,
        expansion=expansion,
        now=now,
    )
    plans = session.scalars(
        select(Plan).where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
        )
    ).all()
    if plans:
        plan_id = plans[0].plan_id
        next_revision = max(p.revision for p in plans) + 1
    else:
        plan_id = generate_plan_id()
        next_revision = 1
    definition = build_plan_dag_spec(
        company_id=req.company_id,
        plan_id=plan_id,
        revision=next_revision,
        input_revision=req.input_revision,
        requester_principal_id=req.requester_principal_id,
        owner_principal_id=req.requester_principal_id,
        specs=expansion.specs,
    )
    try:
        submitted: PlanSubmissionResult = submit_plan_revision(
            session,
            actor=actor.governance,
            definition=definition,
            request_id=req.id,
            requester_employee_id=actor.employee_id,
            owner_employee_id=actor.employee_id,
            operation_bindings=operation_bindings,
            registry=registry,
            now=now,
        )
        activate_plan_revision(
            session,
            actor=actor.governance,
            company_id=req.company_id,
            request_id=req.id,
            revision=submitted.plan.revision,
            registry=registry,
            now=now,
        )
    except PlanCoordinatorError as exc:
        session.rollback()
        raise _translate_coordinator_error(exc) from exc
    req.status = "in_progress"
    session.flush()
    return _plan_request_view(session, req=req)


def _translate_operation_error(exc: Any) -> ApiError:
    code = getattr(exc, "reason_code", None) or "business_operation_conflict"
    if code in {
        "request_idempotency_conflict",
        "business_operation_conflict",
        "business_operation_in_flight",
        "business_operation_unknown",
        "business_operation_already_succeeded",
        "business_operation_writer_conflict",
        "business_operation_clarification_required",
    }:
        return ApiError(409, code, str(exc))
    if code == "business_operation_not_found":
        return ApiError(404, code, str(exc))
    if code == "business_operation_company_mismatch":
        return ApiError(403, code, str(exc))
    return ApiError(400, code, str(exc))


def _register_plan_operations(
    session: Session,
    *,
    req: HubRequest,
    expansion: Any,
    now: datetime | None,
) -> dict[str, int]:
    """Register one business operation per step identity and bind steps.

    Activation happens only for fully executable expansions, and every
    expanded step already carries a server-derived operation key and the
    fingerprint of its frozen business arguments.  Registering through the
    same audited path the single-step flow uses keeps same-key conflicts,
    unknown-result blocking, and writer-slot semantics identical for plan
    submissions; a paired preview step shares the write sibling's key, so
    the persisted triplet binds one operation_id.  Registration and plan
    submission share the caller's transaction: any coordinator rejection
    rolls the fresh operations back with the pending revision.
    """

    from app.plans.errors import PlanError
    from app.plans.service import register_or_resolve_business_operation

    resolutions = {
        entry["step_id"]: entry for entry in expansion.resolutions
    }
    specs_by_id = {spec.step_id: spec for spec in expansion.specs}
    # A B2 verify_readback step that hangs directly off the write step of
    # the same service belongs to that write's triplet but verifies it with
    # different arguments, so it must stay unbound: the coordinator forbids
    # one operation key carrying two fingerprints inside a revision, and the
    # handoff triplet validator accepts a readback operation_id of None.
    triplet_readback_ids: set[str] = set()
    for spec in expansion.specs:
        if spec.call_role != "verify_readback":
            continue
        for dep_id in spec.depends_on:
            dep = specs_by_id.get(dep_id)
            if (
                dep is not None
                and dep.call_role == "primary_write"
                and dep.service_key == spec.service_key
            ):
                triplet_readback_ids.add(spec.step_id)
                break
    # Steps whose frozen argument_template still declares unresolved cross-step
    # output references have no dispatchable content yet: their template digest
    # must never cover the content that is actually dispatched.  Those side
    # effects register their business operation at dispatch time through the
    # coordinator's deferred registration path instead.
    deferred_registration_ids: set[str] = set()
    for spec in expansion.specs:
        if (
            spec.call_role in SIDE_EFFECT_CALL_ROLES
            and extract_step_input_refs(spec.argument_template)
        ):
            deferred_registration_ids.add(spec.step_id)
    op_ids_by_key: dict[str, int] = {}
    bindings: dict[str, int] = {}
    for spec in expansion.specs:
        if (
            spec.step_id in triplet_readback_ids
            or spec.step_id in deferred_registration_ids
        ):
            continue
        if spec.operation_key is None or spec.operation_fingerprint is None:
            continue
        entry = resolutions.get(spec.step_id)
        if entry is None:
            continue
        op_row_id = op_ids_by_key.get(spec.operation_key)
        if op_row_id is None:
            try:
                resolution = register_or_resolve_business_operation(
                    session,
                    company_id=req.company_id,
                    service_id=int(entry["service_id"]),
                    business_domain=str(entry["operation_domain"]),
                    action=str(entry["operation_action"]),
                    business_content=dict(spec.argument_template),
                    explicit_operation_key=spec.operation_key,
                    first_request_id=req.id,
                    now=now,
                )
            except PlanError as exc:
                session.rollback()
                raise _translate_operation_error(exc) from exc
            op_row_id = int(resolution.operation.id)
            op_ids_by_key[spec.operation_key] = op_row_id
        bindings[spec.step_id] = op_row_id
    return bindings


# ---------------------------------------------------------------------------
# get
# ---------------------------------------------------------------------------


def get_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    req = _load_request(session, actor=actor, request_id=request_id)
    plan_rows = session.scalars(
        select(Plan.id).where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
        )
    ).all()
    if not plan_rows and not _is_plan_request(req):
        from app.api import hub_service

        return hub_service.get_hub_request(
            session, actor=actor, request_id=request_id, now=now
        )
    return _plan_request_view(session, req=req)


# ---------------------------------------------------------------------------
# provide_input
# ---------------------------------------------------------------------------


def provide_input(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    answers: Mapping[str, Any],
    question_id: str,
    expected_revision: int,
    expected_task_revision: int | None = None,
    expected_task_payload_hash: str | None = None,
    coerce_strings: bool = False,
    now: datetime | None = None,
    registry: Any | None = None,
) -> dict[str, Any]:
    """Answer one ClarificationQuestion (plan scope here, task scope via T11).

    Channel and identity are resolved server-side; there are intentionally no
    client-controlled channel parameters on this entrypoint.
    """

    if not isinstance(question_id, str) or not question_id.strip():
        raise ApiError(400, "invalid_request", "question_id is required")
    if not isinstance(expected_revision, int) or expected_revision < 1:
        raise ApiError(400, "invalid_request", "expected_revision is required")
    if not isinstance(answers, Mapping):
        raise ApiError(400, "invalid_request", "answers must be an object")
    _reverify_hub_actor(session, actor, now=now)
    req = _load_request(session, actor=actor, request_id=request_id)
    question = get_clarification_question(session, question_id=question_id)
    if (
        question is None
        or question.request_id != req.id
        or question.company_id != req.company_id
    ):
        raise ApiError(404, "clarification_not_found", "question not found")
    if question.scope == "task":
        return provide_task_input(
            session,
            actor=actor,
            request_id=request_id,
            answers=answers,
            question_id=question_id,
            expected_revision=expected_revision,
            expected_task_revision=expected_task_revision,
            expected_task_payload_hash=expected_task_payload_hash,
            coerce_strings=coerce_strings,
            now=now,
        )
    return _provide_plan_level_input(
        session,
        actor=actor,
        req=req,
        question=question,
        answers=answers,
        expected_revision=expected_revision,
        coerce_strings=coerce_strings,
        registry=registry,
        now=now,
    )


def _schema_is_decision_question(field_schema: Mapping[str, Any]) -> bool:
    if not isinstance(field_schema, Mapping):
        return False
    spec = field_schema.get(_DECISION_INTERNAL_FIELD)
    if not isinstance(spec, Mapping) or spec.get("type") != "enum":
        return False
    allowed = spec.get("allowed_values")
    return (
        isinstance(allowed, (list, tuple))
        and "continue_subset" in allowed
        and "abort" in allowed
    )


def _input_envelope(
    *,
    result: Any,
    next_action: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "request_id": result.request.request_id,
        "status": result.request.status,
        "question_id": result.question.question_id,
        "scope": result.question.scope,
        "task": None,
        "plan_revision": result.plan_revision,
        "input_revision": result.input_revision,
        "next": next_action,
    }


def _provide_plan_level_input(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    question: ClarificationQuestion,
    answers: Mapping[str, Any],
    expected_revision: int,
    coerce_strings: bool,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    if question.status != "pending":
        raise ApiError(409, "clarification_not_pending", "question is not pending")
    if req.requester_principal_id != actor.governance.principal_id:
        raise ApiError(403, "forbidden", "only the requester may answer")

    decision_answer: str | None = None
    if _schema_is_decision_question(question.field_schema or {}):
        if set(answers.keys()) != {_DECISION_PUBLIC_FIELD}:
            raise ApiError(
                422,
                "clarification_invalid_schema",
                "decision question accepts exactly the decision field",
            )
        decision_answer = answers.get(_DECISION_PUBLIC_FIELD)
        if decision_answer not in {"continue_subset", "abort"}:
            raise ApiError(
                422,
                "clarification_invalid_schema",
                "decision must be continue_subset or abort",
            )
        answer_payload: Mapping[str, Any] = {
            _DECISION_INTERNAL_FIELD: decision_answer,
        }
    else:
        answer_payload = answers

    # Real audited closure: the clarification answer path enforces lock order,
    # replay protection, TTL, requester binding, and writes the audit event;
    # it also bumps input_revision/plan_revision for the follow-up activation.
    try:
        result = answer_clarification_question(
            session,
            question_id=question.question_id,
            actor=actor.governance,
            answers=answer_payload,
            expected_revision=expected_revision,
            coerce_strings=coerce_strings,
            now=now,
        )
    except ClarificationError as exc:
        raise translate_clarification_error(exc) from exc

    if decision_answer == "abort":
        req.status = "cancelled"
        session.flush()
        return _input_envelope(result=result, next_action="request_cancelled")
    if decision_answer == "continue_subset":
        view = _continue_subset(
            session,
            actor=actor,
            req=req,
            registry=registry,
            now=now,
        )
        view["question_id"] = result.question.question_id
        view["scope"] = "plan"
        view["input_revision"] = result.input_revision
        view["plan_revision"] = result.plan_revision
        # _continue_subset may have produced a follow-up fill question; keep
        # its provide_input guidance and only default to the query view.
        view.setdefault("next", "get_request")
        return view

    if decision_answer is None and result.question.scope == "plan":
        return _activate_after_clarification(
            session,
            actor=actor,
            req=req,
            result=result,
            registry=registry,
            now=now,
        )

    return _input_envelope(
        result=result,
        next_action="get_request",
    )


def _activate_after_clarification(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    result: Any,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    """Merge validated gap answers into the proposal and run real gates.

    The persisted proposal is insert-only, so the merged steps live only
    for this activation attempt.  Each answer populates every still-
    unfilled argument declared under the answered field name: a shared
    business input such as a deferred archive target fills the preview
    and write steps of one capability family together, as the online-
    handoff triplet contract requires.  An answer with no unfilled
    declaration fails closed.  Activation re-runs the full expand/live-
    precheck/coordinator path against the current catalog, so an answer
    can never skip a gate and never merely bumps a version without
    effect.  A persisted audited continue_subset decision re-derives the
    executable subset at answer time; without it, blocked steps still
    fail the request.
    """

    raw_steps = [
        {
            "step_id": raw.get("step_id"),
            "action_id": raw.get("action_id"),
            "depends_on": list(raw.get("depends_on") or ()),
            "arguments": dict(raw.get("arguments") or {}),
        }
        for raw in ((req.normalized_input or {}).get("plan") or {}).get(
            "proposed_steps"
        )
        or []
        if isinstance(raw, Mapping)
    ]
    answers_by_question = _persisted_plan_gap_answers(session, req=req)
    if not raw_steps or not any(answers_by_question.values()):
        return _input_envelope(result=result, next_action="get_request")

    for answers in answers_by_question.values():
        for field in sorted(answers):
            if not isinstance(field, str) or not _CLARIFY_FIELD_RE.fullmatch(
                field
            ):
                raise ApiError(
                    409,
                    "plan_request_mismatch",
                    "clarification answer does not match the persisted proposal",
                )
            targets = [
                raw["arguments"]
                for raw in raw_steps
                if field in raw["arguments"]
                and (
                    raw["arguments"][field] is None
                    or (
                        isinstance(raw["arguments"][field], str)
                        and not raw["arguments"][field].strip()
                    )
                )
            ]
            if not targets:
                raise ApiError(
                    409,
                    "plan_request_mismatch",
                    "clarification answer has no unfilled proposal argument",
                )
            for arguments in targets:
                arguments[field] = answers[field]

    try:
        steps = parse_plan_proposal({"proposed_steps": raw_steps})
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc

    expansion = expand_plan_proposal(
        session,
        company_id=req.company_id,
        steps=steps,
        registry=registry,
    )
    findings = list(expansion.findings) + _precheck_step_permissions(
        session, actor=actor, expansion=expansion, now=now
    )
    blocked = {f["step_id"] for f in findings}
    if blocked:
        if not _request_continue_subset_decided(session, req=req):
            raise ApiError(
                409,
                "plan_still_blocked",
                "remaining steps are not executable: "
                + ";".join(
                    f"{f['step_id']}:{f['reason_code']}" for f in findings
                ),
            )
        steps = [
            NormalizedProposalStep(
                step_id=step.step_id,
                action_id=step.action_id,
                depends_on=tuple(
                    d for d in step.depends_on if d not in blocked
                ),
                arguments=dict(step.arguments),
            )
            for step in steps
            if step.step_id not in blocked
        ]
        if not steps:
            raise ApiError(409, "plan_still_blocked", "no executable step remains")

    try:
        gaps = find_proposal_field_gaps(steps)
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc
    if gaps:
        # Multi-round fill: keep the request pending with the next question.
        question = _create_gap_question(
            session,
            actor=actor,
            req=req,
            gaps=gaps,
            now=now,
        )
        view = _plan_request_view(session, req=req)
        view["clarifications"] = [_clarification_view_entry(question)]
        view["question_id"] = question.question_id
        view["scope"] = "plan"
        view["input_revision"] = req.input_revision
        view["plan_revision"] = req.plan_revision
        view["next"] = "provide_input"
        return view

    view = _activate_plan(
        session,
        actor=actor,
        req=req,
        steps=steps,
        registry=registry,
        now=now,
    )
    view["question_id"] = result.question.question_id
    view["scope"] = "plan"
    view["input_revision"] = result.input_revision
    view["plan_revision"] = result.plan_revision
    view["next"] = "get_request"
    return view


def _persisted_plan_gap_answers(
    session: Session,
    *,
    req: HubRequest,
) -> dict[str, dict[str, Any]]:
    """Collect validated plan-fill answers from the append-only history.

    'input_versions' entries are written once by the audited plan-level
    clarification answer path and are immutable per index afterwards, so
    they are the durable source of what the requester answered.  Only
    plan-scope, non-decision questions contribute; task-level answers
    never append history entries.  The current question's entry is
    already flushed by answer_clarification_question.
    """

    entries: list[tuple[str, dict[str, Any]]] = []
    for entry in req.input_versions or []:
        if not isinstance(entry, Mapping):
            continue
        question_id = entry.get("question_id")
        answers = entry.get("answers")
        if isinstance(question_id, str) and isinstance(answers, Mapping):
            entries.append((question_id, dict(answers)))
    if not entries:
        return {}
    rows = session.scalars(
        select(ClarificationQuestion).where(
            ClarificationQuestion.company_id == req.company_id,
            ClarificationQuestion.request_id == req.id,
            ClarificationQuestion.question_id.in_(
                [question_id for question_id, _ in entries]
            ),
            ClarificationQuestion.scope == "plan",
        )
    ).all()
    fill_question_ids = {
        row.question_id
        for row in rows
        if not _schema_is_decision_question(row.field_schema or {})
    }
    merged: dict[str, dict[str, Any]] = {}
    for question_id, answers in entries:
        if question_id not in fill_question_ids:
            continue
        merged[question_id] = {
            key: value
            for key, value in answers.items()
            if key != _DECISION_INTERNAL_FIELD
        }
    return merged


def _request_continue_subset_decided(
    session: Session,
    *,
    req: HubRequest,
) -> bool:
    """Whether an audited plan-level continue_subset decision exists.

    The decision answer lives in the append-only 'input_versions' history
    and only counts when its question is a persisted plan-scope decision
    question.  Frozen request input is never consulted.
    """

    for entry in req.input_versions or []:
        if not isinstance(entry, Mapping):
            continue
        question_id = entry.get("question_id")
        answers = entry.get("answers")
        if not (
            isinstance(question_id, str)
            and isinstance(answers, Mapping)
            and answers.get(_DECISION_INTERNAL_FIELD) == "continue_subset"
        ):
            continue
        row = session.scalar(
            select(ClarificationQuestion).where(
                ClarificationQuestion.company_id == req.company_id,
                ClarificationQuestion.request_id == req.id,
                ClarificationQuestion.question_id == question_id,
                ClarificationQuestion.scope == "plan",
            )
        )
        if row is not None and _schema_is_decision_question(row.field_schema or {}):
            return True
    return False


def _continue_subset(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    from app.plans.proposals import NormalizedProposalStep

    precheck = (req.normalized_input or {}).get("plan_precheck") or {}
    blocked = set(precheck.get("blocked_step_ids") or ())
    raw_steps = ((req.normalized_input or {}).get("plan") or {}).get(
        "proposed_steps"
    ) or []
    kept: list[NormalizedProposalStep] = []
    for raw in raw_steps:
        if raw.get("step_id") in blocked:
            continue
        kept.append(
            NormalizedProposalStep(
                step_id=raw["step_id"],
                action_id=raw["action_id"],
                depends_on=tuple(
                    d for d in raw.get("depends_on", []) if d not in blocked
                ),
                arguments=dict(raw.get("arguments", {})),
            )
        )
    if not kept:
        raise ApiError(409, "plan_still_blocked", "no executable step remains")
    try:
        gaps = find_proposal_field_gaps(kept)
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc
    if gaps:
        # The subset is executable only after its deferred fields are filled;
        # activation (and every gate it re-runs) happens on the answer path.
        question = _create_gap_question(
            session,
            actor=actor,
            req=req,
            gaps=gaps,
            now=now,
        )
        view = _plan_request_view(session, req=req)
        view["clarifications"] = [_clarification_view_entry(question)]
        view["question_id"] = question.question_id
        view["scope"] = "plan"
        view["next"] = "provide_input"
        return view
    return _activate_plan(
        session,
        actor=actor,
        req=req,
        steps=kept,
        registry=registry,
        now=now,
    )


# ---------------------------------------------------------------------------
# cancel
# ---------------------------------------------------------------------------


def cancel_request(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Cancel a request durably.

    Clean plans are revoked via the coordinator (unused grants and todos go
    with it).  If steps are already executing or their results are unknown,
    the cancellation is still persisted, every not-yet-started task is
    cancelled so no new scheduling happens, and in-flight or unknown calls
    are reported as pending reconciliation instead of failing the request.
    """

    _reverify_hub_actor(session, actor, now=now)
    req = _load_request(session, actor=actor, request_id=request_id)
    if req.status in _TERMINAL_REQUEST_STATUSES:
        view = _plan_request_view(session, req=req)
        view["cancelled"] = req.status == "cancelled"
        return view

    plans = session.scalars(
        select(Plan)
        .where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
            Plan.revision_state.in_(["active", "pending"]),
        )
        .order_by(Plan.revision.desc())
    ).all()
    if not plans:
        if _is_plan_request(req):
            # A plan proposal that has not activated yet has no linked task,
            # so the single-step cancel path does not apply.  Cancellation
            # must still be durable: persist the terminal status, retire the
            # pending plan clarifications so no later answer can activate a
            # cancelled proposal, and report no side effects.
            pending_questions = session.scalars(
                select(ClarificationQuestion)
                .where(
                    ClarificationQuestion.company_id == req.company_id,
                    ClarificationQuestion.request_id == req.id,
                    ClarificationQuestion.status == "pending",
                )
                .order_by(ClarificationQuestion.id.asc())
            ).all()
            for question in pending_questions:
                question.status = "cancelled"
                question.updated_at = now or question.updated_at
            _persist_cancel_marker(session, req=req)
            view = _plan_request_view(session, req=req)
            view.update(
                {
                    "cancelled": True,
                    "side_effects": False,
                    "pending_reconciliation": [],
                }
            )
            return view
        from app.api import hub_service

        result = hub_service.cancel_hub_request(
            session, actor=actor, request_id=request_id, now=now
        )
        result.setdefault("cancelled", True)
        return result

    target = plans[0]
    completed_steps = _completed_step_ids(session, req=req, target=target)

    try:
        closed: PlanCloseResult = revoke_plan_revision(
            session,
            actor=actor.governance,
            company_id=req.company_id,
            request_id=req.id,
            revision=target.revision,
            reason="request_cancelled",
            now=now,
        )
    except PlanCoordinatorError:
        pending = _cancel_linked_tasks(session, actor=actor, req=req, now=now)
        _persist_cancel_marker(session, req=req)
        view = _plan_request_view(session, req=req)
        view.update(
            {
                "cancelled": True,
                "plan_id": target.plan_id,
                "revision": target.revision,
                "completed_steps": completed_steps,
                "side_effects": bool(completed_steps),
                "pending_reconciliation": pending,
            }
        )
        return view

    summary = closed.summary
    req.status = "cancelled"
    session.flush()
    view = _plan_request_view(session, req=req)
    view.update(
        {
            "cancelled": True,
            "plan_id": summary.plan_id,
            "revision": summary.revision,
            "completed_steps": completed_steps
            or [
                item.get("step_id")
                for item in (summary.retained_results or ())
                if isinstance(item, Mapping)
            ],
            "side_effects": bool(summary.has_side_effects)
            or bool(completed_steps),
            "pending_reconciliation": list(summary.unknown_steps or ())
            + list(summary.needs_human_steps or ()),
        }
    )
    return view


def _completed_step_ids(
    session: Session, *, req: HubRequest, target: Plan
) -> list[str]:
    """Steps with a succeeded active task binding or an issued StepOutput."""

    ordered_steps = session.scalars(
        select(PlanStep)
        .where(
            PlanStep.company_id == req.company_id,
            PlanStep.request_id == req.id,
            PlanStep.plan_id == target.plan_id,
            PlanStep.revision == target.revision,
        )
        .order_by(PlanStep.step_order.asc())
    ).all()
    succeeded = set(
        session.scalars(
            select(PlanStepTask.step_id)
            .join(
                Task,
                (Task.task_id == PlanStepTask.task_id)
                & (Task.company_id == PlanStepTask.company_id),
            )
            .where(
                PlanStepTask.company_id == req.company_id,
                PlanStepTask.request_id == req.id,
                PlanStepTask.plan_id == target.plan_id,
                PlanStepTask.revision == target.revision,
                PlanStepTask.binding_status == "active",
                Task.state == "succeeded",
            )
        ).all()
    )
    succeeded.update(
        session.scalars(
            select(StepOutput.step_id).where(
                StepOutput.company_id == req.company_id,
                StepOutput.request_id == req.id,
                StepOutput.plan_id == target.plan_id,
                StepOutput.revision == target.revision,
            )
        ).all()
    )
    return [step.step_id for step in ordered_steps if step.step_id in succeeded]


def _cancel_linked_tasks(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    now: datetime | None,
) -> list[str]:
    """Cancel every not-yet-started linked task; report the rest.

    Cancellation must not roll back: in-flight and unknown results become
    pending reconciliation entries and the caller persists the cancelled
    request either way.
    """

    from app.api import hub_service

    pending: list[str] = []
    links = session.scalars(
        select(PlanStepTask.task_id)
        .where(
            PlanStepTask.company_id == req.company_id,
            PlanStepTask.request_id == req.id,
        )
        .order_by(PlanStepTask.task_id.asc())
    ).all()
    seen: set[str] = set()
    for task_id in links:
        if task_id in seen:
            continue
        seen.add(task_id)
        task = session.scalar(
            select(Task).where(
                Task.company_id == req.company_id, Task.task_id == task_id
            )
        )
        if task is None:
            continue
        state = task.state
        if state in _IN_FLIGHT_TASK_STATES:
            pending.append(f"{task_id}:{state}")
            continue
        if state in _PRE_EXECUTION_TASK_STATES:
            try:
                hub_service.cancel_hub_task(
                    session, actor=actor, task_id=task_id, now=now
                )
            except ApiError as exc:
                pending.append(f"{task_id}:{state}:cancel_refused:{exc.code}")
            except Exception:
                pending.append(f"{task_id}:{state}:cancel_refused")
    return pending


def _persist_cancel_marker(
    session: Session,
    *,
    req: HubRequest,
) -> None:
    """Persist the cancellation on the request.

    'requests.normalized_input' is insert-only, so cancellation is
    durable through the cancelled request status; pending reconciliation
    items are reported in the API response and remain visible on the
    tasks and plan revision instead of being written into frozen
    request input.
    """

    req.status = "cancelled"
    session.flush()
