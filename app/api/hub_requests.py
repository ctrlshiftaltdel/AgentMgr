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

import asyncio
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit
from uuid import uuid4

import httpx2
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor, has_required_scopes
from app.api.hub_mcp import (
    _rbac_allows,
    _reverify_hub_actor as _live_rbac_window,
    resolve_callable_hub_capability,
)
from app.api.hub_request_input import (
    _reverify_hub_actor,
    pending_question_projection,
    provide_task_input,
    translate_clarification_error,
)
from app.db.models.organization import Company, Employee
from app.governance.nextcloud_arguments import scoped_argument_names
from app.governance.nextcloud_link_gate import link_delivery_refusal
from app.governance.nextcloud_text_release_gate import (
    DELIVERY_UPSTREAM_TOOLS,
    direct_read_enabled_from_env,
    is_dedicated_readonly_token,
    is_sole_verified_nextcloud_binding,
    normalize_https_origin,
    text_release_gate_from_env,
)
from app.governance.tool_contract import per_tool_row_matches
from app.identity.models import EmployeeChannelBinding, HubToken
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
from app.plans import handoffs, nextcloud_requests, read_deliveries, read_handoffs
from app.plans import upstream_connections as uc
from app.plans.keys import canonical_request_input_hash
from app.plans.models import (
    ClarificationQuestion,
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    OnlineHandoff,
    Plan,
    PlanStep,
    PlanStepTask,
    StepOutput,
    UpstreamOAuthConnectHandoff,
    UpstreamOAuthConnection,
)
from app.plans.errors import PlanError, ReadHandoffPersistenceError
from app.plans.service import SIDE_EFFECT_CALL_ROLES, register_or_get_request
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
from app.tasks.auth_source import (
    contract_declaration_is_read_only,
    derive_required_auth_scopes,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = [
    "NextcloudDirectReadConfig",
    "cancel_request",
    "configure_nextcloud_direct_read",
    "get_request",
    "provide_input",
    "submit_request",
]

logger = logging.getLogger(__name__)

_CONNECT_PATH = "/aweb/nextcloud/connect/"
_INTERNAL_DIRECT_READ_PATH = "/internal/nextcloud/direct-read"
_INTERNAL_AUTH_HEADER = "X-AgentMgr-Internal-Auth"
_MAX_INTERNAL_RESPONSE_BYTES = 131_072
_MAX_CANONICAL_PAYLOAD_BYTES = 65_536
_CONNECT_HANDOFF_TTL_SECONDS = 600
_CONNECT_REUSE_MIN_REMAINING_SECONDS = 60
_ENV_DIRECT_READ_URL = "AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL"
_ENV_INTERNAL_SECRET = "AJAIMGR_INTERNAL_DIRECT_READ_SECRET"
_ENV_OAUTH_CLIENT_ID = "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID"
_RETRY_MODES = frozenset(
    {
        "same_key_or_new_key",
        "new_idempotency_key_required",
        "check_request_status",
        "none",
    }
)
_D9_REASON_CODES = frozenset(
    {
        "connection_required",
        "connection_revoked",
        "connection_expired",
        "upstream_unauthorized",
    }
)
_READ_HANDOFF_ID_RE = re.compile(r"^rdh_[0-9a-f]{32}$")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")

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
# Mirrors aweb_read_path() of the B2 A-Web router.
_READ_PATH = "/aweb/nextcloud/reads/"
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
            return _with_relays(
                session,
                actor=actor,
                req=existing,
                view=_plan_request_view(session, req=existing),
                now=now,
            )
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
        return _with_relays(
            session,
            actor=actor,
            req=replay,
            view=_plan_request_view(session, req=replay),
            now=now,
        )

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

    if _check_online_plan(session, actor=actor, expansion=expansion, now=now):
        gaps = _without_targets(gaps, _declared_empty_arguments(steps, expansion))
        # Marks the request as needing its originating authorization and the
        # dual-name check. Added after input_hash, so replays are unaffected.
        normalized_input["nextcloud_relay"] = {"origin": "plan"}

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
    _check_online_plan(session, actor=actor, expansion=expansion, now=now)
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
    view = _with_relays(
        session,
        actor=actor,
        req=req,
        view=_plan_request_view(session, req=req),
        now=now,
    )
    # A plan whose handoff cannot be created would never finish: undo it all.
    for relay in view.get("relays", ()):
        if relay["status"] == "UNAVAILABLE":
            session.rollback()
            raise ApiError(
                409,
                "nextcloud_plan_unsupported",
                f"online handoff cannot be created: {relay['reason_code']}",
            )
    return view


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
    include_authorized_delivery: bool = False,
) -> dict[str, Any]:
    _reverify_hub_actor(session, actor, now=now)
    req = _load_request(session, actor=actor, request_id=request_id)
    if _is_read_request(req):
        return _read_request_view(
            session,
            actor=actor,
            req=req,
            now=now,
            include_authorized_delivery=include_authorized_delivery,
        )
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
    # Transports never commit a read, so a query must not create handoffs.
    return _with_relays(
        session,
        actor=actor,
        req=req,
        view=_plan_request_view(session, req=req),
        now=now,
        create=False,
    )


# ---------------------------------------------------------------------------
# Nextcloud online relay (#171)
# ---------------------------------------------------------------------------


def _declared_empty_arguments(
    steps: Any, expansion: Any
) -> frozenset[tuple[str, str]]:
    """``(step_id, field)`` of nulls and blanks an online contract declares."""

    resolved = {entry["step_id"]: entry for entry in expansion.resolutions}
    found: set[tuple[str, str]] = set()
    for step in steps:
        entry = resolved.get(step.step_id)
        if entry is None or not nextcloud_requests.is_online_nextcloud_capability(
            entry["driver_kind"], entry["identity"].tool_contract_id
        ):
            continue
        schema = (entry["declaration"] or {}).get("input_schema") or {}
        properties = schema.get("properties") or {}
        found.update(
            (step.step_id, field)
            for field, value in step.arguments.items()
            if nextcloud_requests.is_explicit_empty(value, properties.get(field))
        )
    return frozenset(found)


def _without_targets(
    gaps: Mapping[str, list[dict[str, str]]], explicit: frozenset[tuple[str, str]]
) -> dict[str, list[dict[str, str]]]:
    remaining: dict[str, list[dict[str, str]]] = {}
    for field, targets in gaps.items():
        kept = [t for t in targets if (t["step_id"], field) not in explicit]
        if kept:
            remaining[field] = kept
    return remaining


def _check_online_plan(
    session: Session,
    *,
    actor: HubActor,
    expansion: Any,
    now: datetime | None,
) -> bool:
    """Refuse online plans that could never finish; report whether it has any."""

    spec_ids = {spec.step_id for spec in expansion.specs}
    online = {
        entry["step_id"]
        for entry in expansion.resolutions
        if entry["step_id"] in spec_ids
        and nextcloud_requests.is_online_nextcloud_capability(
            entry["driver_kind"], entry["identity"].tool_contract_id
        )
    }
    if not online:
        return False
    if not nextcloud_requests.get_nextcloud_relay_config().enabled:
        raise ApiError(
            403, "driver_not_supported", "online Nextcloud relay is not enabled"
        )
    # The preview is a read and the write a write, both under this origin.
    _permissions, live_scopes = _live_rbac_window(session, actor, now=now)
    if not has_required_scopes(live_scopes, ("hub.read", "hub.write")):
        raise ApiError(403, "forbidden", "insufficient token scopes")
    reason = nextcloud_requests.unsupported_online_plan(expansion.specs, online)
    if reason is not None:
        raise ApiError(422, "nextcloud_plan_unsupported", reason)
    resolved = {entry["step_id"]: entry for entry in expansion.resolutions}
    for spec in expansion.specs:
        entry = resolved[spec.step_id]
        if spec.step_id in online:
            refusal = link_delivery_refusal(
                session,
                tool_contract_id=entry["identity"].tool_contract_id,
                employee_id=actor.employee_id,
            )
            if refusal is not None:
                raise ApiError(403, refusal, "transfer link delivery is not available")
        _check_relay_arguments(
            spec.argument_template,
            entry["declaration"],
            capability=entry["capability_name"],
        )
    return True


def _check_relay_arguments(
    arguments: Any, declaration: Any, *, capability: str = ""
) -> None:
    """Check arguments for a row that already passed ``per_tool_row_matches``."""

    schema = (declaration or {}).get("input_schema")
    reason = nextcloud_requests.find_schema_violation(dict(arguments), schema)
    if reason is not None:
        raise ApiError(422, "invalid_request", reason)
    # A catalog schema may declare these names; callers still cannot set them.
    from app.api import hub_service

    hub_service._reject_server_owned_keys(
        arguments, allowed=scoped_argument_names(capability, schema)
    )
    forbidden = nextcloud_requests.find_forbidden_relay_key(arguments)
    if forbidden is not None:
        raise ApiError(
            400, "invalid_request", f"payload must not include {forbidden!r}"
        )


def _relay_applies(req: HubRequest) -> bool:
    """Leave every other request untouched while the switch is off."""

    return nextcloud_requests.get_nextcloud_relay_config().enabled or bool(
        (req.normalized_input or {}).get("nextcloud_relay")
    )


def _is_requester(actor: HubActor, plan: Plan) -> bool:
    return (
        plan.company_id == actor.company_id
        and plan.requester_principal_id == actor.governance.principal_id
        and plan.requester_employee_id == actor.employee_id
    )


def _with_relays(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    view: dict[str, Any],
    now: datetime | None,
    create: bool = True,
) -> dict[str, Any]:
    """Attach handoff state to a plan view; submit paths also create them."""

    if not _relay_applies(req) or view.get("revision") is None:
        return view
    plan = session.scalar(
        select(Plan).where(
            Plan.company_id == req.company_id,
            Plan.request_id == req.id,
            Plan.revision == view["revision"],
        )
    )
    if plan is None:
        return view
    pairs = nextcloud_requests.find_relay_steps(session, plan=plan)
    if not pairs:
        return view
    config = nextcloud_requests.get_nextcloud_relay_config()
    current = now or _utcnow()
    _permissions, live_scopes = _live_rbac_window(session, actor, now=now)
    is_requester = _is_requester(actor, plan)
    open_plan = (
        plan.revision_state == "active"
        and req.status not in _TERMINAL_REQUEST_STATUSES
    )
    may_create = (
        create
        and config.enabled
        and is_requester
        and open_plan
        and has_required_scopes(live_scopes, ("hub.write",))
    )
    relays: list[dict[str, Any]] = []
    completed_handoff_id: str | None = None
    for write_step, preview_step in pairs:
        # A replay or query must not create or show a relay the gate refuses.
        link_refusal = link_delivery_refusal(
            session,
            tool_contract_id=write_step.tool_contract_id,
            employee_id=actor.employee_id,
        )
        try:
            handoff = nextcloud_requests.ensure_relay_handoff(
                session,
                actor=actor.governance,
                plan=plan,
                write_step=write_step,
                preview_step=preview_step,
                may_create=may_create and link_refusal is None,
                now=current,
            )
        except (TaskError, PlanError) as exc:
            relays.append(
                {
                    "step_id": write_step.step_id,
                    "status": "UNAVAILABLE",
                    "reason_code": exc.reason_code,
                }
            )
            continue
        if handoff is None:
            continue
        if handoff.status == "COMPLETED":
            completed_handoff_id = handoff.handoff_id
        link_allowed = (
            config.enabled and is_requester and open_plan and link_refusal is None
        )
        reason_code = link_refusal if is_requester else None
        if link_allowed and handoff.status in {"PENDING", "BOUND"}:
            # A revoked originating token or binding must not yield a link.
            try:
                handoffs.require_live_origin(
                    session,
                    actor=actor.governance,
                    handoff_id=handoff.handoff_id,
                    now=current,
                )
            except TaskError as exc:
                link_allowed = False
                reason_code = exc.reason_code
        entry = nextcloud_requests.project_relay(
            config=config,
            step_id=write_step.step_id,
            handoff=handoff,
            is_requester=is_requester,
            link_allowed=link_allowed,
            now=current,
        )
        if reason_code is not None:
            entry["reason_code"] = reason_code
        relays.append(entry)
    view["relays"] = relays
    view["direct_access_bypass_possible"] = True
    # The B2 callback normally completes the request; a resubmission repairs a
    # missed callback.  Queries stay read-only.
    if (
        create
        and completed_handoff_id is not None
        and nextcloud_requests.complete_relay_request(
            session, handoff_id=completed_handoff_id, now=current
        )
    ):
        view["status"] = req.status
    return view


def _close_relays(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    plan: Plan,
    now: datetime | None,
) -> list[str]:
    """Close open handoffs of a revoked plan; report those that must stay open."""

    if not _relay_applies(req):
        return []
    rows = session.scalars(
        select(OnlineHandoff.handoff_id)
        .where(
            OnlineHandoff.company_id == req.company_id,
            OnlineHandoff.request_id == req.id,
            OnlineHandoff.plan_row_id == plan.id,
            OnlineHandoff.status.in_(("PENDING", "BOUND")),
        )
        .order_by(OnlineHandoff.id.asc())
    ).all()
    return _close_handoffs(session, actor=actor, handoff_ids=rows, now=now)


def _reclaim_rejected_relays(
    session: Session, *, actor: HubActor, req: HubRequest, now: datetime | None
) -> list[str] | None:
    """Close the unsent sibling relays of a request terminated by a rejection.

    Runs under the requester's own cancel authority.  close_handoff refuses
    anything sent, in flight or unknown, which keeps its writer slot.  The
    rejected handoffs stay as the record of the decision.  Returns None when
    there is nothing this caller may reclaim.
    """
    if (
        req.requester_principal_id != actor.governance.principal_id
        or req.requester_employee_id != actor.employee_id
    ):
        return None
    # HubRequest comes first in the lock order.  NO KEY UPDATE serializes with
    # decisions and other cancels without blocking foreign-key checks made while
    # a sibling call settles.
    session.execute(
        select(HubRequest.id)
        .where(HubRequest.id == req.id, HubRequest.company_id == req.company_id)
        .with_for_update(key_share=True)
    )
    rejected = handoffs.rejected_relay_handoff_ids(
        session, request_id=req.id, company_id=req.company_id
    )
    if not rejected:
        return None
    rows = session.scalars(
        select(OnlineHandoff.handoff_id)
        .where(
            OnlineHandoff.company_id == req.company_id,
            OnlineHandoff.request_id == req.id,
            OnlineHandoff.status.in_(("PENDING", "BOUND")),
            OnlineHandoff.handoff_id.not_in(rejected),
        )
        .order_by(OnlineHandoff.id.asc())
    ).all()
    return _close_handoffs(session, actor=actor, handoff_ids=rows, now=now)


def _close_handoffs(
    session: Session,
    *,
    actor: HubActor,
    handoff_ids: Sequence[str],
    now: datetime | None,
) -> list[str]:
    pending: list[str] = []
    for handoff_id in handoff_ids:
        try:
            handoffs.close_handoff(
                session, actor=actor.governance, handoff_id=handoff_id, now=now
            )
        except (TaskError, PlanError) as exc:
            pending.append(f"{handoff_id}:close_refused:{exc.reason_code}")
    return pending



# ---------------------------------------------------------------------------
# Nextcloud one-time read (#229)
# ---------------------------------------------------------------------------


def _is_read_request(req: HubRequest) -> bool:
    return (req.normalized_input or {}).get("mode") == read_handoffs.REQUEST_MODE


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _is_direct_read_request(req: HubRequest | None) -> bool:
    raw = req.normalized_input if req is not None else None
    return isinstance(raw, dict) and raw.get("direct_read") is True


def _with_retry_mode(message: str, retry_mode: str) -> str:
    safe_mode = retry_mode if retry_mode in _RETRY_MODES else "check_request_status"
    return f"{message} [retry_mode={safe_mode}]"


def _canonical_delivery_json(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


@dataclass(frozen=True)
class NextcloudDirectReadConfig:
    """Loopback relay configuration for Hub Track 3 synchronous direct read."""

    url: str
    secret: str
    client_id: str
    transport: httpx2.AsyncBaseTransport | None = None
    total_budget_seconds: float = 40.0
    read_timeout_seconds: float = 35.0


_injected_direct_read: NextcloudDirectReadConfig | None = None


def configure_nextcloud_direct_read(
    config: NextcloudDirectReadConfig | None,
) -> None:
    """Inject direct-read relay settings (tests); ``None`` uses env."""
    global _injected_direct_read
    _injected_direct_read = config


def _is_valid_loopback_direct_read_url(raw: str) -> bool:
    if not raw or "<" in raw or ">" in raw:
        return False
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "http"
        and parts.hostname in ("127.0.0.1", "::1")
        and port is not None
        and 1 <= port <= 65535
        and parts.username is None
        and parts.password is None
        and parts.path == _INTERNAL_DIRECT_READ_PATH
        and not parts.query
        and not parts.fragment
    )


def _is_valid_internal_secret(raw: str) -> bool:
    return (
        len(raw) >= 32
        and "<" not in raw
        and ">" not in raw
        and all(33 <= ord(ch) <= 126 for ch in raw)
    )


def _is_valid_client_id(raw: str) -> bool:
    return bool(raw) and "<" not in raw and ">" not in raw


def _get_direct_read_config() -> NextcloudDirectReadConfig | None:
    if _injected_direct_read is not None:
        cfg = _injected_direct_read
        if (
            _is_valid_loopback_direct_read_url(cfg.url)
            and _is_valid_internal_secret(cfg.secret)
            and _is_valid_client_id(cfg.client_id)
        ):
            return cfg
        return None
    url = os.environ.get(_ENV_DIRECT_READ_URL, "").strip()
    secret = os.environ.get(_ENV_INTERNAL_SECRET, "").strip()
    client_id = os.environ.get(_ENV_OAUTH_CLIENT_ID, "").strip()
    if (
        _is_valid_loopback_direct_read_url(url)
        and _is_valid_internal_secret(secret)
        and _is_valid_client_id(client_id)
    ):
        return NextcloudDirectReadConfig(url=url, secret=secret, client_id=client_id)
    return None


def _is_direct_read_eligible(
    session: Session,
    *,
    actor: HubActor,
    cap_row: Any,
    source: str,
    now: datetime,
) -> bool:
    if source != "hub_mcp" or not direct_read_enabled_from_env():
        return False
    gate = text_release_gate_from_env()
    if gate is None or _get_direct_read_config() is None:
        return False
    if (
        cap_row.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
        or actor.company_id != gate.company_id
        or actor.employee_id != gate.employee_id
        or actor.auth_source.source_kind != "hub_token"
        or actor.auth_source.token_id != gate.token_id
        or actor.auth_source.channel_binding_id is not None
    ):
        return False
    if not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=actor.auth_source.token_id,
        source_channel_binding_id=None,
        now=now,
    ):
        return False
    return (
        is_sole_verified_nextcloud_binding(
            session,
            employee_id=actor.employee_id,
            test_uid=gate.test_uid,
        )
        is not None
    )


def _invoke_b2_direct_read(
    handoff_id: str,
    *,
    cfg: NextcloudDirectReadConfig,
    req_public_id: str,
) -> tuple[int, dict[str, Any]]:
    """Call B2 loopback direct-read endpoint with streaming cap & total deadline."""
    deadline = time.monotonic() + cfg.total_budget_seconds

    async def _run() -> tuple[int, bytes]:
        timeout = httpx2.Timeout(
            connect=3.0,
            write=5.0,
            pool=3.0,
            read=cfg.read_timeout_seconds,
        )
        async with httpx2.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
            transport=cfg.transport,
        ) as client:
            async with client.stream(
                "POST",
                cfg.url,
                json={"handoff_id": handoff_id},
                headers={_INTERNAL_AUTH_HEADER: cfg.secret},
            ) as resp:
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    if time.monotonic() >= deadline:
                        raise TimeoutError("direct_read_timeout")
                    total += len(chunk)
                    if total > _MAX_INTERNAL_RESPONSE_BYTES:
                        raise ValueError("response_too_large")
                    chunks.append(chunk)
                return resp.status_code, b"".join(chunks)

    remaining = max(0.1, deadline - time.monotonic())
    try:
        status_code, raw_bytes = asyncio.run(asyncio.wait_for(_run(), timeout=remaining))
    except (httpx2.ConnectError, httpx2.ConnectTimeout):
        raise ApiError(
            503,
            "service_unavailable",
            _with_retry_mode("direct read relay unreachable", "same_key_or_new_key"),
        ) from None
    except (TimeoutError, httpx2.TimeoutException):
        raise ApiError(
            504,
            "direct_read_timeout",
            _with_retry_mode(
                f"direct read timed out for request_id={req_public_id}",
                "check_request_status",
            ),
        ) from None
    except ValueError as exc:
        if str(exc) == "response_too_large":
            raise ApiError(
                502,
                "direct_read_response_too_large",
                _with_retry_mode(
                    "direct read response exceeded limit", "check_request_status"
                ),
            ) from None
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "invalid direct read relay response", "check_request_status"
            ),
        ) from None
    except httpx2.HTTPError:
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "direct read relay transport error", "check_request_status"
            ),
        ) from None

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "invalid direct read relay response", "check_request_status"
            ),
        ) from None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("kind"), str):
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "invalid direct read relay response", "check_request_status"
            ),
        ) from None
    return status_code, parsed


def _transition_connection_detached_hub(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    connection_id: str,
    target_status: str,
    reason: str,
    now: datetime,
) -> None:
    """Cleanup EXPIRED/REVOKED connection in a separate FOR UPDATE txn after rollback."""
    try:
        session.scalar(
            select(Company)
            .where(Company.id == company_id)
            .with_for_update(read=True, key_share=True)
            .execution_options(populate_existing=True)
        )
        session.scalar(
            select(Employee)
            .where(Employee.id == employee_id, Employee.company_id == company_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        session.scalars(
            select(EmployeeChannelBinding.id)
            .where(
                EmployeeChannelBinding.employee_id == employee_id,
                EmployeeChannelBinding.channel_type == uc.NEXTCLOUD_SERVICE_KEY,
            )
            .order_by(EmployeeChannelBinding.id)
            .with_for_update()
        ).all()
        conn = session.scalar(
            select(UpstreamOAuthConnection)
            .where(
                UpstreamOAuthConnection.connection_id == connection_id,
                UpstreamOAuthConnection.company_id == company_id,
                UpstreamOAuthConnection.employee_id == employee_id,
                UpstreamOAuthConnection.status.in_(("ACTIVE", "REFRESH_UNCERTAIN")),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if conn is not None:
            eff_now = max(_aware(now), _aware(conn.updated_at), _aware(conn.authorized_at))
            uc.transition_to_terminal(
                session,
                connection_id=connection_id,
                expected_status=conn.status,  # type: ignore[arg-type]
                expected_rotation_version=conn.rotation_version,
                target_status=target_status,  # type: ignore[arg-type]
                reason=reason,
                now=eff_now,
            )
        session.commit()
    except Exception as exc:  # noqa: BLE001 - best-effort cleanup
        session.rollback()
        logger.warning(
            "hub detached connection cleanup skipped: %s", type(exc).__name__
        )


def _handle_direct_read_b2_response(
    session: Session,
    *,
    actor: HubActor,
    req_row_id: int,
    req_public_id: str,
    company_id: int,
    employee_id: int,
    sent_handoff_id: str,
    replayed: bool,
    b2_status: int,
    b2_body: dict[str, Any],
    dr_cfg: NextcloudDirectReadConfig,
    registry: Any | None,
    now: datetime | None,
) -> dict[str, Any]:
    """Execute Hub Txn 2 with split per-``kind`` lock sets (Plan v19 §6.5)."""
    kind = b2_body["kind"]
    txn2_now = _aware(now) if now is not None else datetime.now(UTC)

    if kind == "refresh_in_progress":
        retry_mode = b2_body.get("retry_mode")
        if retry_mode not in _RETRY_MODES:
            retry_mode = "same_key_or_new_key"
        raise ApiError(
            503,
            "refresh_in_progress",
            _with_retry_mode("upstream authorization refresh in progress", retry_mode),
        )

    if kind == "error":
        raw_status = b2_body.get("status_code")
        raw_reason = b2_body.get("reason_code")
        raw_retry = b2_body.get("retry_mode")
        if (
            type(raw_status) is int
            and 400 <= raw_status <= 599
            and isinstance(raw_reason, str)
            and _REASON_CODE_RE.fullmatch(raw_reason)
            and raw_retry in _RETRY_MODES
        ):
            raise ApiError(
                raw_status,
                raw_reason,
                _with_retry_mode("direct read failed", raw_retry),
            )
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "invalid direct read relay response", "check_request_status"
            ),
        )

    if kind == "cancelled":
        req_row = session.scalar(
            select(HubRequest)
            .where(HubRequest.id == req_row_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if (
            req_row is None
            or req_row.requester_principal_id != actor.governance.principal_id
            or req_row.requester_employee_id != actor.employee_id
        ):
            session.rollback()
            raise ApiError(403, "forbidden", "actor cannot access this request")
        session.rollback()
        return {
            "request_id": req_public_id,
            "status": "cancelled",
            "replayed": replayed,
        }

    if kind == "connection_required":
        handoff_failed = b2_body.get("handoff_failed")
        retry_mode = b2_body.get("retry_mode")
        if type(handoff_failed) is not bool or retry_mode not in _RETRY_MODES:
            raise ApiError(
                502,
                "direct_read_outcome_uncertain",
                _with_retry_mode(
                    "invalid direct read relay response", "check_request_status"
                ),
            )
        # 8-level global order: Company -> Employee (FOR UPDATE serializes
        # empty-table ncc_ creation across concurrent callers) -> HubRequest
        # -> ReadHandoff -> ConnectHandoff (FOR UPDATE) -> HubToken -> Binding.
        session.scalar(
            select(Company)
            .where(Company.id == company_id)
            .with_for_update(read=True, key_share=True)
            .execution_options(populate_existing=True)
        )
        session.scalar(
            select(Employee)
            .where(Employee.id == employee_id, Employee.company_id == company_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        req_row = session.scalar(
            select(HubRequest)
            .where(HubRequest.id == req_row_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        handoff_row = session.scalar(
            select(NextcloudReadHandoff)
            .where(NextcloudReadHandoff.handoff_id == sent_handoff_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if (
            req_row is None
            or handoff_row is None
            or req_row.requester_principal_id != actor.governance.principal_id
            or req_row.requester_employee_id != actor.employee_id
            or handoff_row.employee_id != actor.employee_id
            or handoff_row.request_id != req_row.id
        ):
            session.rollback()
            raise ApiError(403, "forbidden", "actor cannot access this request")

        # Lock existing pending connect handoffs BEFORE HubToken / Binding.
        candidate_connects = list(
            session.scalars(
                select(UpstreamOAuthConnectHandoff)
                .where(
                    UpstreamOAuthConnectHandoff.company_id == company_id,
                    UpstreamOAuthConnectHandoff.employee_id == employee_id,
                    UpstreamOAuthConnectHandoff.service_key == uc.NEXTCLOUD_SERVICE_KEY,
                    UpstreamOAuthConnectHandoff.status == "PENDING",
                )
                .order_by(UpstreamOAuthConnectHandoff.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )
        if req_row.source_token_id is not None:
            session.scalar(
                select(HubToken)
                .where(HubToken.token_id == req_row.source_token_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        session.scalars(
            select(EmployeeChannelBinding)
            .where(
                EmployeeChannelBinding.employee_id == employee_id,
                EmployeeChannelBinding.channel_type == uc.NEXTCLOUD_SERVICE_KEY,
            )
            .order_by(EmployeeChannelBinding.id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        ).all()

        # 1. Cancel priority FIRST (D13): zero ncc_, zero connect_url.
        if req_row.status == "cancelled" or handoff_row.status == "CANCELLED":
            session.rollback()
            return {
                "request_id": req_public_id,
                "status": "cancelled",
                "replayed": replayed,
            }

        # 2. D1 vs D9 exact state consistency.
        if not handoff_failed and retry_mode == "same_key_or_new_key":
            state_ok = (
                req_row.status == "in_progress"
                and handoff_row.status == "PENDING"
                and not read_handoffs.is_expired(handoff_row, txn2_now)
            )
        elif handoff_failed and retry_mode == "new_idempotency_key_required":
            state_ok = (
                req_row.status == "failed"
                and handoff_row.status == "FAILED"
                and handoff_row.reason_code in _D9_REASON_CODES
            )
        else:
            state_ok = False
        if not state_ok:
            session.rollback()
            raise ApiError(
                409,
                "direct_read_state_changed",
                _with_retry_mode("direct read state changed", "check_request_status"),
            )

        # 3. Re-verify actor, origin, 6-var gate, dedicated token, sole binding.
        try:
            _reverify_hub_actor(session, actor, now=txn2_now)
            read_handoffs.require_live_origin(
                session,
                handoff_id=handoff_row.handoff_id,
                actor=actor.governance,
                now=txn2_now,
            )
            gate = text_release_gate_from_env()
            relay_cfg = nextcloud_requests.get_nextcloud_relay_config()
            if (
                gate is None
                or not direct_read_enabled_from_env()
                or not relay_cfg.base_url
                or actor.auth_source.source_kind != "hub_token"
                or actor.auth_source.token_id != req_row.source_token_id
                or actor.auth_source.token_id != gate.token_id
                or req_row.source_channel_binding_id is not None
                or handoff_row.company_id != gate.company_id
                or handoff_row.employee_id != gate.employee_id
                or not is_dedicated_readonly_token(
                    session,
                    gate=gate,
                    token_id=req_row.source_token_id,
                    source_channel_binding_id=None,
                    now=txn2_now,
                )
            ):
                session.rollback()
                raise ApiError(
                    403,
                    "direct_read_not_eligible",
                    _with_retry_mode("direct read is not eligible", "none"),
                )
            binding = is_sole_verified_nextcloud_binding(
                session, employee_id=employee_id, test_uid=gate.test_uid
            )
            if binding is None or binding.verified_at is None:
                session.rollback()
                raise ApiError(
                    403,
                    "direct_read_not_eligible",
                    _with_retry_mode("direct read binding unavailable", "none"),
                )
        except (ReadHandoffPersistenceError, SQLAlchemyError):
            session.rollback()
            raise ApiError(
                503,
                "service_unavailable",
                _with_retry_mode(
                    "authorization state temporarily unavailable",
                    "check_request_status",
                ),
            ) from None
        except (ApiError, TaskError, PlanError):
            session.rollback()
            raise ApiError(
                403,
                "direct_read_not_eligible",
                _with_retry_mode("direct read is not eligible", "none"),
            ) from None

        # 4. Exact 7-field reuse of unexpired ncc_, else mint new (10 min TTL).
        reuse_cutoff = txn2_now + timedelta(seconds=_CONNECT_REUSE_MIN_REMAINING_SECONDS)
        b_verified = _aware(binding.verified_at)
        chosen: UpstreamOAuthConnectHandoff | None = None
        for row in candidate_connects:
            if (
                row.status == "PENDING"
                and _aware(row.expires_at) > reuse_cutoff
                and row.company_id == company_id
                and row.employee_id == employee_id
                and row.service_key == uc.NEXTCLOUD_SERVICE_KEY
                and row.source_token_id == req_row.source_token_id
                and row.source_channel_binding_id == req_row.source_channel_binding_id
                and row.binding_id == binding.id
                and _aware(row.binding_verified_at) == b_verified
            ):
                chosen = row
                break
        if chosen is None:
            chosen = UpstreamOAuthConnectHandoff(
                handoff_id=uc.new_connect_handoff_id(),
                company_id=company_id,
                employee_id=employee_id,
                requester_principal_id=actor.governance.principal_id,
                service_key=uc.NEXTCLOUD_SERVICE_KEY,
                source_token_id=req_row.source_token_id,
                source_channel_binding_id=req_row.source_channel_binding_id,
                binding_id=binding.id,
                binding_verified_at=b_verified,
                status="PENDING",
                expires_at=txn2_now + timedelta(seconds=_CONNECT_HANDOFF_TTL_SECONDS),
                created_at=txn2_now,
            )
            session.add(chosen)
            session.flush()
        connect_id = chosen.handoff_id
        connect_expires = _aware(chosen.expires_at).isoformat()
        connect_url = relay_cfg.base_url.rstrip("/") + _CONNECT_PATH + connect_id
        session.commit()
        return {
            "request_id": req_public_id,
            "status": "connection_required",
            "connection_required": True,
            "handoff_failed": handoff_failed,
            "retry_mode": retry_mode,
            "connect_url": connect_url,
            "connect_handoff_id": connect_id,
            "connect_expires_at": connect_expires,
            "replayed": replayed,
        }

    if kind == "refused":
        b2_hid = b2_body.get("handoff_id")
        b2_kind = b2_body.get("payload_kind")
        b2_reason = b2_body.get("reason_code")
        if (
            not isinstance(b2_hid, str)
            or not _READ_HANDOFF_ID_RE.fullmatch(b2_hid)
            or not isinstance(b2_kind, str)
            or not isinstance(b2_reason, str)
        ):
            raise ApiError(
                502,
                "direct_read_ledger_mismatch",
                _with_retry_mode(
                    "direct read refusal ledger mismatch", "check_request_status"
                ),
            )
        # 8-level read-only order: Company -> Employee -> HubRequest -> ReadHandoff
        # -> HubToken -> EmployeeChannelBinding.
        session.scalar(
            select(Company)
            .where(Company.id == company_id)
            .with_for_update(read=True, key_share=True)
            .execution_options(populate_existing=True)
        )
        session.scalar(
            select(Employee)
            .where(Employee.id == employee_id, Employee.company_id == company_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        req_row = session.scalar(
            select(HubRequest)
            .where(HubRequest.id == req_row_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        handoff_row = session.scalar(
            select(NextcloudReadHandoff)
            .where(NextcloudReadHandoff.handoff_id == sent_handoff_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if req_row is not None and req_row.source_token_id is not None:
            session.scalar(
                select(HubToken)
                .where(HubToken.token_id == req_row.source_token_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        if handoff_row is not None and handoff_row.read_binding_id is not None:
            session.scalar(
                select(EmployeeChannelBinding)
                .where(EmployeeChannelBinding.id == handoff_row.read_binding_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        if (
            req_row is None
            or handoff_row is None
            or req_row.requester_principal_id != actor.governance.principal_id
            or req_row.requester_employee_id != actor.employee_id
            or handoff_row.employee_id != actor.employee_id
            or handoff_row.request_id != req_row.id
        ):
            session.rollback()
            raise ApiError(403, "forbidden", "actor cannot access this request")
        try:
            _reverify_hub_actor(session, actor, now=txn2_now)
            read_handoffs.require_live_origin(
                session,
                handoff_id=handoff_row.handoff_id,
                actor=actor.governance,
                now=txn2_now,
            )
            resolve_callable_hub_capability(
                session,
                actor=actor,
                tool_contract_id=handoff_row.tool_contract_id,
                tool_contract_version=handoff_row.tool_contract_version,
                registry=registry,
                now=txn2_now,
            )
            outcome = session.scalar(
                select(NextcloudDirectReadOutcome)
                .where(NextcloudDirectReadOutcome.handoff_id == sent_handoff_id)
                .execution_options(populate_existing=True)
            )
        except (ReadHandoffPersistenceError, SQLAlchemyError):
            session.rollback()
            raise ApiError(
                503,
                "direct_read_outcome_uncertain",
                _with_retry_mode(
                    "authorization state temporarily unavailable",
                    "check_request_status",
                ),
            ) from None
        except (ApiError, TaskError, PlanError):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            ) from None
        if (
            req_row.status != "completed"
            or handoff_row.status != "COMPLETED"
            or outcome is None
            or b2_hid != sent_handoff_id
            or sent_handoff_id != handoff_row.handoff_id
            or handoff_row.handoff_id != outcome.handoff_id
            or outcome.outcome_status != "REFUSED"
            or b2_kind != outcome.payload_kind
            or outcome.payload_kind != handoff_row.upstream_tool_name
            or b2_reason != outcome.reason_code
        ):
            session.rollback()
            raise ApiError(
                502,
                "direct_read_ledger_mismatch",
                _with_retry_mode(
                    "direct read refusal ledger mismatch", "check_request_status"
                ),
            )
        result_view = {
            "request_id": req_row.request_id,
            "status": req_row.status,
            "source": req_row.source,
            "idempotency_key": req_row.idempotency_key,
            "created_at": _aware(req_row.created_at).isoformat(),
            "updated_at": _aware(req_row.updated_at).isoformat(),
            "direct_access_bypass_possible": True,
            "read": {
                "status": handoff_row.status,
                "handoff_id": handoff_row.handoff_id,
                "expires_at": _aware(handoff_row.expires_at).isoformat(),
            },
            "authorized_delivery": {
                "status": "REFUSED",
                "payload_kind": outcome.payload_kind,
                "reason_code": outcome.reason_code,
            },
            "replayed": replayed,
        }
        session.rollback()
        return result_view

    if kind != "release_candidate":
        raise ApiError(
            502,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "invalid direct read relay response", "check_request_status"
            ),
        )

    # ---------------- release_candidate: strict 7-check read-only txn --------
    b2_hid = b2_body.get("handoff_id")
    b2_cid = b2_body.get("connection_id")
    b2_kind = b2_body.get("payload_kind")
    b2_bytes = b2_body.get("content_bytes")
    b2_payload = b2_body.get("payload")
    if (
        b2_status != 200
        or not isinstance(b2_hid, str)
        or not isinstance(b2_cid, str)
        or not isinstance(b2_kind, str)
        or type(b2_bytes) is not int
        or not isinstance(b2_payload, dict)
    ):
        raise ApiError(
            403,
            "authorization_revoked_before_delivery",
            _with_retry_mode("authorization revoked before delivery", "none"),
        )

    cleanup: tuple[str, str] | None = None
    try:
        # 8-level read-only order: Company -> Employee -> HubRequest -> ReadHandoff
        # -> HubToken -> EmployeeChannelBinding -> UpstreamOAuthConnection.
        session.scalar(
            select(Company)
            .where(Company.id == company_id)
            .with_for_update(read=True, key_share=True)
            .execution_options(populate_existing=True)
        )
        session.scalar(
            select(Employee)
            .where(Employee.id == employee_id, Employee.company_id == company_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        req_row = session.scalar(
            select(HubRequest)
            .where(HubRequest.id == req_row_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        handoff_row = session.scalar(
            select(NextcloudReadHandoff)
            .where(NextcloudReadHandoff.handoff_id == sent_handoff_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if req_row is not None and req_row.source_token_id is not None:
            session.scalar(
                select(HubToken)
                .where(HubToken.token_id == req_row.source_token_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        if handoff_row is not None and handoff_row.read_binding_id is not None:
            session.scalar(
                select(EmployeeChannelBinding)
                .where(EmployeeChannelBinding.id == handoff_row.read_binding_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        conn_row = session.scalar(
            select(UpstreamOAuthConnection)
            .where(
                UpstreamOAuthConnection.connection_id == b2_cid,
                UpstreamOAuthConnection.company_id == company_id,
                UpstreamOAuthConnection.employee_id == employee_id,
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )

        # Check 1: live actor & token origin match.
        _reverify_hub_actor(session, actor, now=txn2_now)
        if (
            req_row is None
            or handoff_row is None
            or req_row.requester_principal_id != actor.governance.principal_id
            or req_row.requester_employee_id != actor.employee_id
            or handoff_row.employee_id != actor.employee_id
            or handoff_row.request_id != req_row.id
            or actor.auth_source.source_kind != "hub_token"
            or actor.auth_source.token_id != req_row.source_token_id
            or req_row.source_channel_binding_id is not None
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )

        # Check 2: live origin.
        read_handoffs.require_live_origin(
            session,
            handoff_id=handoff_row.handoff_id,
            actor=actor.governance,
            now=txn2_now,
        )

        # Check 3: binding snapshot, policy & task classifications (DB fault -> 503).
        if (
            read_handoffs.result_access_refusal(
                session,
                handoff_id=handoff_row.handoff_id,
                actor=actor.governance,
                task_id=handoff_row.task_id,
            )
            is not None
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )

        # Check 4: 6-var gate, direct-read switch, dedicated token, sole binding, capability.
        gate = text_release_gate_from_env()
        if (
            gate is None
            or not direct_read_enabled_from_env()
            or actor.auth_source.token_id != gate.token_id
            or handoff_row.company_id != gate.company_id
            or handoff_row.employee_id != gate.employee_id
            or handoff_row.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
            or not is_dedicated_readonly_token(
                session,
                gate=gate,
                token_id=actor.auth_source.token_id,
                source_channel_binding_id=req_row.source_channel_binding_id,
                now=txn2_now,
            )
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )
        sole_binding = is_sole_verified_nextcloud_binding(
            session, employee_id=handoff_row.employee_id, test_uid=gate.test_uid
        )
        if sole_binding is None or not read_handoffs.binding_matches_row(
            sole_binding, row=handoff_row
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )
        resolve_callable_hub_capability(
            session,
            actor=actor,
            tool_contract_id=handoff_row.tool_contract_id,
            tool_contract_version=handoff_row.tool_contract_version,
            registry=registry,
            now=txn2_now,
        )

        # Check 5 (M18-01): direct ORM Task query (NEVER read_deliveries.is_task_succeeded).
        if (
            req_row.status != "completed"
            or handoff_row.status != "COMPLETED"
            or handoff_row.task_id is None
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )
        task_row = session.scalar(
            select(Task)
            .where(Task.task_id == handoff_row.task_id)
            .execution_options(populate_existing=True)
        )
        if (
            task_row is None
            or task_row.company_id != handoff_row.company_id
            or task_row.requester_employee_id != handoff_row.employee_id
            or task_row.state != "succeeded"
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )

        # Check 6: RELEASE_COMMITTED ledger + canonical byte cross-check.
        outcome = session.scalar(
            select(NextcloudDirectReadOutcome)
            .where(NextcloudDirectReadOutcome.handoff_id == sent_handoff_id)
            .execution_options(populate_existing=True)
        )
        try:
            canonical_bytes = _canonical_delivery_json(b2_payload)
        except (TypeError, ValueError):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            ) from None
        actual_bytes = len(canonical_bytes)
        if (
            outcome is None
            or b2_hid != sent_handoff_id
            or sent_handoff_id != handoff_row.handoff_id
            or handoff_row.handoff_id != outcome.handoff_id
            or outcome.outcome_status != "RELEASE_COMMITTED"
            or outcome.connection_id != b2_cid
            or b2_kind != outcome.payload_kind
            or outcome.payload_kind != handoff_row.upstream_tool_name
            or actual_bytes > _MAX_CANONICAL_PAYLOAD_BYTES
            or b2_bytes != outcome.content_bytes
            or outcome.content_bytes != actual_bytes
        ):
            session.rollback()
            raise ApiError(
                403,
                "authorization_revoked_before_delivery",
                _with_retry_mode("authorization revoked before delivery", "none"),
            )

        # Check 7: final delivery connection authorization (same cid, ACTIVE).
        expected_origin = normalize_https_origin(gate.sandbox_url)
        conn_ev = uc.evaluate_final_delivery_authorization(
            session,
            conn_row,
            expected_connection_id=b2_cid,
            handoff_row=handoff_row,
            expected_origin=expected_origin or "",
            expected_client_id_hash=uc.client_id_hash(dr_cfg.client_id),
            gate=gate,
            now=txn2_now,
        )
        if not conn_ev.ok:
            if (
                conn_ev.should_transition_to in ("EXPIRED", "REVOKED")
                and conn_ev.transition_reason
            ):
                cleanup = (conn_ev.should_transition_to, conn_ev.transition_reason)
            session.rollback()
        else:
            delivered_view = {
                "request_id": req_row.request_id,
                "status": req_row.status,
                "source": req_row.source,
                "idempotency_key": req_row.idempotency_key,
                "created_at": _aware(req_row.created_at).isoformat(),
                "updated_at": _aware(req_row.updated_at).isoformat(),
                "direct_access_bypass_possible": True,
                "read": {
                    "status": handoff_row.status,
                    "handoff_id": handoff_row.handoff_id,
                    "expires_at": _aware(handoff_row.expires_at).isoformat(),
                },
                "authorized_delivery": {
                    "status": "DELIVERED_ONCE",
                    "payload_kind": b2_kind,
                    "content_bytes": actual_bytes,
                    "replayable": False,
                    "payload": b2_payload,
                },
                "replayed": replayed,
            }
            session.rollback()
            return delivered_view
    except ApiError:
        raise
    except (ReadHandoffPersistenceError, SQLAlchemyError):
        session.rollback()
        raise ApiError(
            503,
            "direct_read_outcome_uncertain",
            _with_retry_mode(
                "authorization state temporarily unavailable",
                "check_request_status",
            ),
        ) from None
    except (TaskError, PlanError):
        session.rollback()
        raise ApiError(
            403,
            "authorization_revoked_before_delivery",
            _with_retry_mode("authorization revoked before delivery", "none"),
        ) from None

    if cleanup is not None:
        _transition_connection_detached_hub(
            session,
            company_id=company_id,
            employee_id=employee_id,
            connection_id=b2_cid,
            target_status=cleanup[0],
            reason=cleanup[1],
            now=txn2_now,
        )
    raise ApiError(
        403,
        "authorization_revoked_before_delivery",
        _with_retry_mode("authorization revoked before delivery", "none"),
    )


def _submit_read_request(
    session: Session,
    *,
    actor: HubActor,
    cap_row: Any,
    idempotency_key: str,
    payload: Mapping[str, Any],
    source: str,
    registry: Any | None,
    now: datetime | None,
    normalized_extra: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Create or replay a one-time read.  Nothing is read here.

    Only the idempotency key deduplicates: the same content under a new key is
    a new read, because upstream data changes.
    """

    if not nextcloud_requests.get_nextcloud_relay_config().read_enabled:
        raise ApiError(
            409, "nextcloud_relay_unsupported", "online reads are not enabled"
        )
    capability_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    if not (
        cap_row.hub_tool_name
        and cap_row.upstream_tool_name
        and cap_row.mapping_version
        and per_tool_row_matches(capability_id, cap_row)
    ):
        raise ApiError(403, "tool_mapping_invalid", "tool name mapping is incomplete")
    _check_relay_arguments(payload, cap_row.declaration, capability=capability_id)
    # Arguments live on the handoff only; the request keeps their digest.
    base_normalized_input: dict[str, Any] = {
        "mode": read_handoffs.REQUEST_MODE,
        "tool_contract_id": cap_row.tool_contract_id,
        "tool_contract_version": cap_row.tool_contract_version,
        "arguments_hash": canonical_request_input_hash(dict(payload)),
    }
    if normalized_extra:
        base_normalized_input.update(dict(normalized_extra))
    current = now or datetime.now(UTC)
    direct_read_eligible = _is_direct_read_eligible(
        session, actor=actor, cap_row=cap_row, source=source, now=current
    )
    persisted_input = (
        {**base_normalized_input, "direct_read": True}
        if direct_read_eligible
        else None
    )
    try:
        registration = register_or_get_request(
            session,
            company_id=actor.company_id,
            requester_principal_id=actor.governance.principal_id,
            source=source,
            idempotency_key=idempotency_key,
            normalized_input=base_normalized_input,
            persisted_normalized_input=persisted_input,
            requester_employee_id=actor.employee_id,
            source_channel_binding_id=actor.auth_source.channel_binding_id,
            source_token_id=actor.auth_source.token_id,
            now=now,
        )
    except PlanError as exc:
        code = exc.reason_code
        raise ApiError(
            409 if code == "request_idempotency_conflict" else 400, code, str(exc)
        ) from exc
    req = registration.request
    create = registration.created
    if not create:
        latest = read_handoffs.latest_for_request(session, request_row_id=req.id)
        if (
            latest is not None
            and latest.status == "PENDING"
            and read_handoffs.is_expired(latest, current)
        ):
            # Waits if the idle sweeper holds the row.
            read_handoffs.cancel(
                session, handoff_id=latest.handoff_id, expired=True, now=current
            )
            latest = read_handoffs.load(session, latest.handoff_id)
        # Only an unused, expired handoff of an open request is renewed.
        create = (
            latest is not None
            and req.status == "in_progress"
            and latest.status == "EXPIRED"
        )
    # After any blocking handoff lock: the sweep keeps other requests' handoffs
    # locked, so waiting on one while holding them could deadlock.
    read_handoffs.expire_stale(session, company_id=actor.company_id, now=current)
    read_deliveries.purge_expired(session, now=current)
    if create:
        try:
            read_handoffs.create(
                session,
                request=req,
                capability=cap_row,
                arguments=payload,
                now=current,
            )
        except TaskError as exc:
            raise ApiError(409, exc.reason_code, str(exc)) from None
    if not _is_direct_read_request(req):
        view = _read_request_view(
            session, actor=actor, req=req, registry=registry, now=now
        )
        view["replayed"] = not registration.created
        return view

    latest = read_handoffs.latest_for_request(session, request_row_id=req.id)
    if (
        latest is None
        or latest.requester_principal_id != actor.governance.principal_id
        or latest.employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot access this request")
    if (
        req.status != "in_progress"
        or latest.status != "PENDING"
        or read_handoffs.is_expired(latest, current)
        or source != "hub_mcp"
    ):
        view = _read_request_view(
            session, actor=actor, req=req, registry=registry, now=now
        )
        view["replayed"] = not registration.created
        return view
    dr_cfg = _get_direct_read_config()
    if dr_cfg is None or not direct_read_enabled_from_env():
        raise ApiError(
            403,
            "direct_read_not_eligible",
            _with_retry_mode("direct read is not enabled", "none"),
        )
    sent_handoff_id = latest.handoff_id
    req_row_id = req.id
    req_public_id = req.request_id
    company_id = req.company_id
    employee_id = actor.employee_id
    replayed = not registration.created
    # End DB Txn 1 before loopback HTTP call (zero DB locks held in flight).
    session.commit()
    session.expire_all()
    b2_status, b2_body = _invoke_b2_direct_read(
        sent_handoff_id, cfg=dr_cfg, req_public_id=req_public_id
    )
    return _handle_direct_read_b2_response(
        session,
        actor=actor,
        req_row_id=req_row_id,
        req_public_id=req_public_id,
        company_id=company_id,
        employee_id=employee_id,
        sent_handoff_id=sent_handoff_id,
        replayed=replayed,
        b2_status=b2_status,
        b2_body=b2_body,
        dr_cfg=dr_cfg,
        registry=registry,
        now=now,
    )


def _resolve_authorized_delivery(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    handoff: read_handoffs.ReadHandoff,
    current: datetime,
) -> dict[str, Any] | None:
    """Resolve Stage 3-5 mutually exclusive ``authorized_delivery`` projection."""
    delivery = read_deliveries.load_by_handoff(session, handoff.handoff_id)
    gate = text_release_gate_from_env()
    gate_allowed = (
        gate is not None
        and handoff.company_id == gate.company_id
        and handoff.employee_id == gate.employee_id
        and handoff.upstream_tool_name in DELIVERY_UPSTREAM_TOOLS
        and actor.auth_source.source_kind == "hub_token"
        and actor.auth_source.token_id == req.source_token_id
        and actor.auth_source.token_id == gate.token_id
        and req.source_channel_binding_id is None
        and is_dedicated_readonly_token(
            session,
            gate=gate,
            token_id=actor.auth_source.token_id,
            source_channel_binding_id=req.source_channel_binding_id,
            now=current,
        )
        and is_sole_verified_nextcloud_binding(
            session,
            employee_id=handoff.employee_id,
            test_uid=gate.test_uid,
        )
        is not None
    )
    if delivery is not None:
        # A1: delivery row exists, current gate/token denies release.
        if not gate_allowed:
            return {"status": "WITHHELD", "reason_code": "text_release_disabled"}
        # A2 / A3: persisted AVAILABLE row checked strictly against expires_at.
        if delivery.status == "AVAILABLE":
            if delivery.expires_at is not None and current < delivery.expires_at:
                return {
                    "status": "AVAILABLE",
                    "payload_kind": delivery.payload_kind,
                    "expires_at": delivery.expires_at.astimezone(UTC).isoformat(),
                    "payload": delivery.payload,
                }
            return {"status": "EXPIRED"}
        # A4: swept terminal states.
        if delivery.status in ("EXPIRED", "PURGED"):
            return {"status": delivery.status}
        # A5: user declined.
        if delivery.status == "DECLINED":
            return {
                "status": "DECLINED",
                "reason_code": delivery.reason_code or "user_declined",
            }
        # A6: validation refused.
        return {"status": "REFUSED", "reason_code": delivery.reason_code}

    # B1: no delivery row and gate off / non-dedicated token -> omit field.
    if not gate_allowed:
        return None
    # B2 / B3: derived from settled_at + 120s.
    if handoff.settled_at is not None:
        deadline = read_deliveries.consent_expires_at(handoff.settled_at)
        if current < deadline:
            return {
                "status": "AWAITING_CONSENT",
                "derived": True,
                "consent_expires_at": deadline.astimezone(UTC).isoformat(),
            }
    return {"status": "CONSENT_EXPIRED", "derived": True}


def _read_request_view(
    session: Session,
    *,
    actor: HubActor,
    req: HubRequest,
    registry: Any | None = None,
    now: datetime | None,
    include_authorized_delivery: bool = False,
) -> dict[str, Any]:
    """Refuse the query unless the requester is still authorized for the tool."""

    view: dict[str, Any] = {
        "request_id": req.request_id,
        "status": req.status,
        "source": req.source,
        "idempotency_key": req.idempotency_key,
        "created_at": req.created_at.astimezone(UTC).isoformat(),
        "updated_at": req.updated_at.astimezone(UTC).isoformat(),
        "direct_access_bypass_possible": True,
    }
    handoff = read_handoffs.latest_for_request(session, request_row_id=req.id)
    if (
        handoff is None
        or handoff.requester_principal_id != actor.governance.principal_id
        or handoff.employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot access this request")
    # Revocation of the tool or of the originating authorization ends queries.
    resolve_callable_hub_capability(
        session,
        actor=actor,
        tool_contract_id=handoff.tool_contract_id,
        tool_contract_version=handoff.tool_contract_version,
        registry=registry,
        now=now,
    )
    current = now or datetime.now(UTC)
    try:
        read_handoffs.require_live_origin(
            session, handoff_id=handoff.handoff_id, now=current
        )
    except ReadHandoffPersistenceError:
        raise ApiError(
            503, "service_unavailable", "authorization state temporarily unavailable"
        ) from None
    except TaskError as exc:
        raise ApiError(403, exc.reason_code, "authorization is no longer valid") from exc
    expired = read_handoffs.is_expired(handoff, current)
    entry: dict[str, Any] = {
        "status": "EXPIRED" if expired else handoff.status,
        "handoff_id": handoff.handoff_id,
        "expires_at": handoff.expires_at.astimezone(UTC).isoformat(),
    }
    view["read"] = entry
    if handoff.reason_code is not None:
        entry["reason_code"] = handoff.reason_code
    if _is_direct_read_request(req):
        outcome = session.scalar(
            select(NextcloudDirectReadOutcome)
            .where(NextcloudDirectReadOutcome.handoff_id == handoff.handoff_id)
            .execution_options(populate_existing=True)
        )
        # 4-level cancel-first history priority (Plan v19 §6.2.3).
        # Never emits read.url or raw document body.
        if req.status == "cancelled":
            if (
                outcome is not None
                and outcome.outcome_status == "OUTCOME_UNKNOWN"
                and outcome.reason_code == "read_interrupted_after_cancel"
            ):
                view["authorized_delivery"] = {
                    "status": "OUTCOME_UNKNOWN",
                    "reason_code": "read_interrupted_after_cancel",
                }
            return view
        if outcome is not None:
            if handoff.status == "COMPLETED" and (
                handoff.result is not None or include_authorized_delivery
            ):
                try:
                    refusal = read_handoffs.result_access_refusal(
                        session,
                        handoff_id=handoff.handoff_id,
                        actor=actor.governance,
                        task_id=handoff.task_id,
                    )
                except ReadHandoffPersistenceError:
                    raise ApiError(
                        503,
                        "service_unavailable",
                        "authorization state temporarily unavailable",
                    ) from None
                if refusal is not None:
                    raise ApiError(403, refusal, "authorization is no longer valid")
                if handoff.result is not None:
                    entry["result"] = handoff.result
            if outcome.outcome_status == "RELEASE_COMMITTED":
                view["authorized_delivery"] = {
                    "status": "RELEASE_COMMITTED",
                    "payload_kind": outcome.payload_kind,
                    "content_bytes": outcome.content_bytes,
                    "replayable": False,
                    "client_receipt_confirmed": False,
                }
            elif outcome.outcome_status == "REFUSED":
                view["authorized_delivery"] = {
                    "status": "REFUSED",
                    "payload_kind": outcome.payload_kind,
                    "reason_code": outcome.reason_code,
                }
            else:
                view["authorized_delivery"] = {
                    "status": "OUTCOME_UNKNOWN",
                    "reason_code": outcome.reason_code,
                }
            return view
        # Level 4: req.status != 'cancelled' and no outcome row.
        if handoff.status == "COMPLETED":
            try:
                refusal = read_handoffs.result_access_refusal(
                    session,
                    handoff_id=handoff.handoff_id,
                    actor=actor.governance,
                    task_id=handoff.task_id,
                )
            except ReadHandoffPersistenceError:
                raise ApiError(
                    503,
                    "service_unavailable",
                    "authorization state temporarily unavailable",
                ) from None
            if refusal is not None:
                raise ApiError(403, refusal, "authorization is no longer valid")
            if handoff.result is not None:
                entry["result"] = handoff.result
            view["authorized_delivery"] = {
                "status": "OUTCOME_UNKNOWN",
                "reason_code": "direct_delivery_not_recorded",
            }
        return view
    if req.status == "cancelled":
        return view
    config = nextcloud_requests.get_nextcloud_relay_config()
    if (
        handoff.status == "PENDING"
        and not expired
        and config.enabled
        and config.read_enabled
    ):
        entry["url"] = config.base_url.rstrip("/") + _READ_PATH + handoff.handoff_id
    if handoff.status == "COMPLETED" and (
        handoff.result is not None or include_authorized_delivery
    ):
        try:
            refusal = read_handoffs.result_access_refusal(
                session,
                handoff_id=handoff.handoff_id,
                actor=actor.governance,
                task_id=handoff.task_id,
            )
        except ReadHandoffPersistenceError:
            raise ApiError(
                503,
                "service_unavailable",
                "authorization state temporarily unavailable",
            ) from None
        if refusal is not None:
            raise ApiError(403, refusal, "authorization is no longer valid")
        if handoff.result is not None:
            entry["result"] = handoff.result
        if include_authorized_delivery:
            if not read_deliveries.is_task_succeeded(
                session,
                task_id=handoff.task_id,
                company_id=handoff.company_id,
                employee_id=handoff.employee_id,
            ):
                raise ApiError(
                    403, "resource_scope_denied", "authorization is no longer valid"
                )
            authorized = _resolve_authorized_delivery(
                session,
                actor=actor,
                req=req,
                handoff=handoff,
                current=current,
            )
            if authorized is not None:
                view["authorized_delivery"] = authorized
    return view


def _cancel_read_request(
    session: Session, *, actor: HubActor, req: HubRequest, now: datetime | None
) -> dict[str, Any]:
    """Cancel without returning any link or result, even after revocation."""

    # Request first (the read_handoffs lock order), and before looking up the
    # handoff so that a concurrent replay cannot renew it behind this cancel.
    session.refresh(req, with_for_update=True)
    latest = read_handoffs.latest_for_request(session, request_row_id=req.id)
    if (
        latest is None
        or latest.requester_principal_id != actor.governance.principal_id
        or latest.employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot cancel this request")
    closed = read_handoffs.cancel(session, handoff_id=latest.handoff_id, now=now)
    pending: list[str] = []
    if req.status not in _TERMINAL_REQUEST_STATUSES:
        latest = read_handoffs.load(session, latest.handoff_id)
        # A claimed read may already be at Nextcloud; report it.
        if not closed and latest is not None and latest.status == "CLAIMED":
            pending.append(f"{latest.handoff_id}:read_in_flight")
        _persist_cancel_marker(session, req=req)
    latest = read_handoffs.latest_for_request(session, request_row_id=req.id)
    return {
        "request_id": req.request_id,
        "status": req.status,
        "read": {"status": latest.status},
        "cancelled": req.status == "cancelled",
        "side_effects": False,
        "pending_reconciliation": pending,
    }


def submit_nextcloud_relay_request(
    session: Session,
    *,
    actor: HubActor,
    svc_row: Any,
    cap_row: Any,
    idempotency_key: str,
    payload: Mapping[str, Any],
    summary: str | None,
    source: str,
    registry: Any | None,
    now: datetime | None,
    normalized_extra: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Turn one online Nextcloud call into a handoff.

    A write becomes a static plan plus handoff, a read a one-time read handoff.

    The caller has already resolved ``cap_row`` through the live publication,
    RBAC and catalog gates.  Nothing is executed here.
    """

    if contract_declaration_is_read_only(
        cap_row.declaration, driver_kind=svc_row.driver_kind
    ):
        # A preview is read-only too, but only exists as part of its write.
        if cap_row.tool_contract_id.endswith(".preview"):
            raise ApiError(
                409,
                "nextcloud_relay_unsupported",
                "a preview runs only as part of its write",
            )
        forbidden = nextcloud_requests.find_forbidden_relay_key(payload)
        if forbidden is not None:
            raise ApiError(
                400, "invalid_request", f"payload must not include {forbidden!r}"
            )
        return _submit_read_request(
            session,
            actor=actor,
            cap_row=cap_row,
            idempotency_key=idempotency_key,
            payload=payload,
            source=source,
            registry=registry,
            now=now,
            normalized_extra=normalized_extra,
        )
    _permissions, live_scopes = _live_rbac_window(session, actor, now=now)
    if not has_required_scopes(live_scopes, ("hub.read", "hub.write")):
        raise ApiError(403, "forbidden", "insufficient token scopes")
    forbidden = nextcloud_requests.find_forbidden_relay_key(payload)
    if forbidden is not None:
        raise ApiError(
            400, "invalid_request", f"payload must not include {forbidden!r}"
        )
    schema = (cap_row.declaration or {}).get("input_schema") or {}
    properties = schema.get("properties") or {}
    if any(
        (value is None or (isinstance(value, str) and not value.strip()))
        and not nextcloud_requests.is_explicit_empty(value, properties.get(key))
        for key, value in payload.items()
    ):
        raise ApiError(422, "invalid_request", "payload values must be filled")
    try:
        _preview_svc, preview_cap = resolve_callable_hub_capability(
            session,
            actor=actor,
            tool_contract_id=f"{cap_row.tool_contract_id}.preview",
            tool_contract_version=cap_row.tool_contract_version,
            registry=registry,
            now=now,
        )
    except ApiError as exc:
        if exc.status_code != 404:
            raise
        raise ApiError(
            409,
            "nextcloud_relay_unsupported",
            "no published preview capability for this tool",
        ) from exc
    if (
        preview_cap.service_id != cap_row.service_id
        or not cap_row.hub_tool_name
        or not preview_cap.hub_tool_name
        or not cap_row.upstream_tool_name
        or not cap_row.mapping_version
        or preview_cap.upstream_tool_name != cap_row.upstream_tool_name
        or preview_cap.mapping_version != cap_row.mapping_version
    ):
        raise ApiError(403, "tool_mapping_invalid", "tool name mapping is incomplete")
    for capability in (cap_row, preview_cap):
        capability_id = (
            f"{capability.tool_contract_id}@{capability.tool_contract_version}"
        )
        if not per_tool_row_matches(capability_id, capability):
            raise ApiError(
                403, "tool_mapping_invalid", "per-tool mapping does not match"
            )
    for capability in (cap_row, preview_cap):
        row_id = f"{capability.tool_contract_id}@{capability.tool_contract_version}"
        _check_relay_arguments(
            payload, capability.declaration, capability=row_id
        )

    steps = nextcloud_requests.static_relay_steps(
        write_hub_tool_name=cap_row.hub_tool_name,
        preview_hub_tool_name=preview_cap.hub_tool_name,
        arguments=payload,
    )
    try:
        # Same structural and credential-key screening as client-sent plans.
        steps = parse_plan_proposal(
            {
                "proposed_steps": [
                    {
                        "step_id": s.step_id,
                        "action_id": s.action_id,
                        "depends_on": list(s.depends_on),
                        "arguments": s.arguments,
                    }
                    for s in steps
                ]
            }
        )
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
        "nextcloud_relay": {
            "tool_contract_id": cap_row.tool_contract_id,
            "tool_contract_version": cap_row.tool_contract_version,
            "hub_tool_name": cap_row.hub_tool_name,
            "upstream_tool_name": cap_row.upstream_tool_name,
            "mapping_version": cap_row.mapping_version,
            "summary": (summary or "").strip()[:500],
        },
    }
    if normalized_extra:
        normalized_input.update(dict(normalized_extra))
    input_hash = canonical_request_input_hash(normalized_input)

    def replayed(existing: HubRequest) -> dict[str, Any]:
        view = _with_relays(
            session,
            actor=actor,
            req=existing,
            view=_plan_request_view(session, req=existing),
            now=now,
        )
        view["replayed"] = True
        return view

    same_requester = (
        HubRequest.company_id == actor.company_id,
        HubRequest.requester_principal_id == actor.governance.principal_id,
    )
    by_key = session.scalar(
        select(HubRequest).where(
            *same_requester,
            HubRequest.source == source,
            HubRequest.idempotency_key == idempotency_key,
        )
    )
    if by_key is None:
        # Same content under a new key returns the live original.
        by_content = session.scalar(
            select(HubRequest)
            .where(
                *same_requester,
                HubRequest.input_hash == input_hash,
                HubRequest.status.not_in(("cancelled", "failed")),
            )
            .order_by(HubRequest.id.asc())
            .limit(1)
        )
        if by_content is not None:
            return replayed(by_content)
    try:
        registration = register_or_get_request(
            session,
            company_id=actor.company_id,
            requester_principal_id=actor.governance.principal_id,
            source=source,
            idempotency_key=idempotency_key,
            normalized_input=normalized_input,
            requester_employee_id=actor.employee_id,
            # The originating authorization is frozen here and never replaced.
            source_channel_binding_id=actor.auth_source.channel_binding_id,
            source_token_id=actor.auth_source.token_id,
            now=now,
        )
    except PlanError as exc:
        code = exc.reason_code
        raise ApiError(
            409 if code == "request_idempotency_conflict" else 400, code, str(exc)
        ) from exc
    if not registration.created:
        return replayed(registration.request)
    view = _activate_plan(
        session,
        actor=actor,
        req=registration.request,
        steps=steps,
        registry=registry,
        now=now,
    )
    view["replayed"] = False
    return view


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

    # A declared null or blank is a value, so no answer may overwrite it.
    try:
        proposed = parse_plan_proposal({"proposed_steps": raw_steps})
    except PlanProposalError as exc:
        raise _translate_proposal_error(exc) from exc
    explicit = _declared_empty_arguments(
        proposed,
        expand_plan_proposal(
            session,
            company_id=req.company_id,
            steps=proposed,
            registry=registry,
        ),
    )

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
                and (raw["step_id"], field) not in explicit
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
    gaps = _without_targets(gaps, _declared_empty_arguments(steps, expansion))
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
        expansion = expand_plan_proposal(
            session,
            company_id=req.company_id,
            steps=kept,
            registry=registry,
        )
        gaps = _without_targets(gaps, _declared_empty_arguments(kept, expansion))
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
    if _is_read_request(req):
        return _cancel_read_request(session, actor=actor, req=req, now=now)
    if req.status in _TERMINAL_REQUEST_STATUSES:
        reclaimed = _reclaim_rejected_relays(session, actor=actor, req=req, now=now)
        view = _plan_request_view(session, req=req)
        view["cancelled"] = req.status == "cancelled"
        if reclaimed is not None:
            view["pending_reconciliation"] = reclaimed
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
        pending += _close_relays(
            session, actor=actor, req=req, plan=target, now=now
        )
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
    unclosed_relays = _close_relays(
        session, actor=actor, req=req, plan=closed.plan, now=now
    )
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
            + list(summary.needs_human_steps or ())
            + unclosed_relays,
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
