"""Hub task-level clarification input service for provide_input (P4-4).

Task-level (T11) half of the unified `provide_input` contract (svc core
v1): the request service (`app/api/hub_requests.py`, owned by the P4-4
core agent) dispatches plan-scope questions itself and delegates task-scope
questions to :func:`provide_task_input` here.  Both transports (MCP
`hub.requests.provide_input` and REST
`POST /api/v1/requests/{request_id}/input`) reach this module only
through the core service, never directly.

Semantics:

* The pending task-scope `ClarificationQuestion` is resolved under
  organization/requester boundaries and answered through
  `app.plans.clarifications.answer_clarification_question`, so answers
  only ever fill the missing `goal.required_inputs` of a task whose
  state is `awaiting_clarification` (fill-missing-only; never touching
  plan revisions, approvals, confirmations, or existing payload keys).
* `question_id` and `expected_revision` (the request plan revision
  bound into the question) are REQUIRED so every answer is pinned to an exact
  question and revision.
* Channel and channel identity are resolved SERVER-SIDE from the actor's
  authentication source; clients can never supply or spoof them.  A
  channel-bound question answered from a source without the bound channel
  fails closed with `clarification_channel_mismatch`.
* Responses never echo raw answer values, payload hashes, or credentials.
* No confirm/approve capability exists here; human decisions happen
  exclusively on `/decisions/...`.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor
from app.db.models.organization import Company, Employee
from app.governance.errors import GovernanceError, PrincipalResolutionError
from app.governance.principal import resolve_employee_principal
from app.identity.hub_tokens import AUDIENCE_HUB
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.clarifications import (
    MAX_CLARIFICATION_FIELDS,
    ClarificationAnswerResult,
    ClarificationError,
    answer_clarification_question,
    get_clarification_question,
)
from app.plans.models import ClarificationQuestion, HubRequest
from app.security.decisions.identity import hub_channel_identity_ref_for_binding
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = [
    "build_input_response",
    "next_guidance_for_task",
    "pending_question_projection",
    "provide_task_input",
    "translate_clarification_error",
    "translate_task_error",
]

# ---------------------------------------------------------------------------
# Error translation (stable HTTP mapping shared by both transports)
# ---------------------------------------------------------------------------

_CLARIFICATION_404: frozenset[str] = frozenset({"clarification_not_found"})
_CLARIFICATION_403: frozenset[str] = frozenset(
    {
        "clarification_company_mismatch",
        "clarification_actor_invalid",
        "clarification_channel_mismatch",
    }
)
_CLARIFICATION_409: frozenset[str] = frozenset(
    {
        "clarification_expired",
        "clarification_cancelled",
        "replay_detected",
        "clarification_revision_mismatch",
        "clarification_task_link_missing",
        "clarification_task_state_invalid",
        "clarification_task_already_exists",
        "clarification_payload_overwrite_forbidden",
        "clarification_request_terminal",
        "clarification_pending_exists",
    }
)

_TASK_401: frozenset[str] = frozenset({"identity_unverified"})
_TASK_404: frozenset[str] = frozenset({"task_not_found", "grant_missing"})
_TASK_403: frozenset[str] = frozenset(
    {
        "task_unauthorized_actor",
        "capability_not_granted",
        "policy_denied",
        "confirmation_missing",
        "approval_missing",
        "execution_mode_mismatch",
        "approver_unresolved",
        "task_approver_unresolved",
        "self_approval_forbidden",
        "separation_of_duties_violation",
        "cross_company_forbidden",
        "task_access_denied",
        "grant_revoked",
        "grant_expired",
        "authorization_denied",
        "managed_execution_downgrade_refused",
        "runtime_capability_unverified",
        "tool_contract_mismatch",
    }
)
_TASK_409: frozenset[str] = frozenset(
    {
        "task_invalid_transition",
        "task_revision_conflict",
        "task_state_revision_conflict",
        "revision_mismatch",
        "idempotency_conflict",
        "task_idempotency_conflict",
        "task_duplicate",
        "task_already_satisfied",
        "grant_consumed",
        "task_lease_active",
        "task_lease_conflict",
        "task_fencing_token_stale",
        "task_lease_expired",
        "task_terminal_state_immutable",
        "task_already_terminal",
        "task_confirmation_expired",
        "replay_detected",
        "payload_hash_mismatch",
    }
)


def translate_clarification_error(exc: ClarificationError) -> ApiError:
    """Map a clarification rejection to a stable HTTP error."""

    code = exc.reason_code
    if code in _CLARIFICATION_404:
        return ApiError(404, code, str(exc))
    if code in _CLARIFICATION_403:
        return ApiError(403, code, str(exc))
    if code in _CLARIFICATION_409:
        return ApiError(409, code, str(exc))
    return ApiError(400, code, str(exc))


def translate_task_error(
    exc: TaskError | GovernanceError,
) -> ApiError:
    """Map a task/governance rejection to a stable HTTP error."""

    code = getattr(exc, "reason_code", None) or "task_rejected"
    if code in _TASK_401:
        return ApiError(401, code, str(exc))
    if code in _TASK_404:
        return ApiError(404, code, str(exc))
    if code in _TASK_403:
        return ApiError(403, code, str(exc))
    if code in _TASK_409:
        return ApiError(409, code, str(exc))
    return ApiError(400, code, str(exc))


def _translate_service_error(
    exc: ClarificationError | TaskError | GovernanceError,
) -> ApiError:
    if isinstance(exc, ClarificationError):
        return translate_clarification_error(exc)
    return translate_task_error(exc)


# ---------------------------------------------------------------------------
# Shared response envelope
# ---------------------------------------------------------------------------


def next_guidance_for_task(task: Task) -> dict[str, Any]:
    """Deterministic next-step guidance derived from the task state."""

    state = task.state
    if state in {"awaiting_confirmation", "awaiting_approval"}:
        return {
            "action": "decision_required",
            "decision_state": state,
            "detail": (
                "complete the human decision via the /decisions link from "
                "hub.tasks.get; hub.requests endpoints never confirm or approve"
            ),
        }
    if state == "awaiting_clarification":
        return {
            "action": "clarification_required",
            "detail": (
                "a follow-up clarification question is pending; retrieve it "
                "via hub.requests.get / GET /api/v1/requests/{request_id}"
            ),
        }
    if state == "queued":
        return {
            "action": "await_execution",
            "detail": "the task is queued; poll hub.requests.get for progress",
        }
    if state in {"dispatched", "running", "verifying", "cancel_requested"}:
        return {
            "action": "in_progress",
            "detail": "the task is executing; poll hub.requests.get for progress",
        }
    if state in {"succeeded", "partial_success"}:
        return {
            "action": "completed",
            "detail": "read results via hub.results.get or the request view",
        }
    if state == "cancelled":
        return {"action": "cancelled", "detail": "the task was cancelled"}
    if state in {"denied", "failed", "expired", "unknown"}:
        return {
            "action": "failed",
            "detail": f"the task ended in state {state!r}; see hub.tasks.get",
        }
    return {
        "action": "accepted",
        "detail": "the task was accepted; poll hub.requests.get for progress",
    }


def build_input_response(
    *,
    request: HubRequest,
    question: ClarificationQuestion,
    task: Task | None = None,
    plan_revision: int | None = None,
    input_revision: int | None = None,
    next_action: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the standard provide_input response envelope.

    The task-level handler here and the plan-level handler in the core
    request service return exactly this shape so both transports stay
    symmetric.  Raw answer values are never included.
    """

    return {
        "request_id": request.request_id,
        "status": request.status,
        "question_id": question.question_id,
        "scope": question.scope,
        "task": (
            {
                "task_id": task.task_id,
                "state": task.state,
                "state_revision": task.state_revision,
            }
            if task is not None
            else None
        ),
        "plan_revision": plan_revision,
        "input_revision": input_revision,
        "next": dict(next_action) if next_action is not None else None,
    }


def pending_question_projection(
    question: ClarificationQuestion,
) -> dict[str, Any]:
    """Safe projection of a clarification question for request views.

    Exposes exactly the fields a client needs to answer (id, scope binding,
    prompt, schema whitelist, expiry) and never answer values or hashes.
    """

    return {
        "question_id": question.question_id,
        "scope": question.scope,
        "plan_revision": question.plan_revision,
        "step_id": question.step_id,
        "task_id": question.task_id,
        "prompt": question.prompt,
        "field_schema": dict(question.field_schema),
        "allowed_fields": list(question.allowed_fields),
        "status": question.status,
        "issued_at": _iso(question.issued_at),
        "expires_at": _iso(question.expires_at),
    }


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _aware(value).isoformat()


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


# ---------------------------------------------------------------------------
# Live actor re-verification (mirrors hub_service / hub_mcp semantics)
# ---------------------------------------------------------------------------


def _reverify_hub_actor(
    session: Session,
    actor: HubActor,
    *,
    now: datetime | None = None,
) -> None:
    """Re-read auth source, company, employee, and principal live."""

    current_time = _aware(now) if now is not None else datetime.now(UTC)
    company_id = actor.company_id
    if company_id is None:
        raise ApiError(403, "forbidden", "company scope missing")

    company = session.get(Company, company_id, populate_existing=True)
    if company is None or company.status != "active":
        raise ApiError(403, "forbidden", "company inactive")

    employee = session.get(Employee, actor.employee_id, populate_existing=True)
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != company_id
    ):
        raise ApiError(403, "forbidden", "employee inactive or moved")

    source = actor.auth_source
    if source.expires_at is not None and _aware(source.expires_at) <= current_time:
        raise ApiError(401, "unauthorized", "authorization expired")

    if source.source_kind == "hub_token":
        if source.token_id is None:
            raise ApiError(401, "unauthorized", "authorization token missing")
        token_row = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == source.token_id)
            .execution_options(populate_existing=True)
        )
        if (
            token_row is None
            or token_row.revoked_at is not None
            or _aware(token_row.expires_at) <= current_time
            or token_row.audience != AUDIENCE_HUB
            or token_row.employee_id != actor.employee_id
            or token_row.company_id != company_id
        ):
            raise ApiError(401, "unauthorized", "authorization token invalid")
    elif source.source_kind == "channel_binding":
        if source.channel_binding_id is None or not source.channel_type:
            raise ApiError(401, "unauthorized", "channel binding missing")
        binding_row = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == source.channel_binding_id)
            .execution_options(populate_existing=True)
        )
        if (
            binding_row is None
            or binding_row.status != "active"
            or binding_row.verified_at is None
            or binding_row.employee_id != actor.employee_id
            or binding_row.channel_type != source.channel_type
        ):
            raise ApiError(401, "unauthorized", "channel binding invalid")
    else:
        raise ApiError(401, "unauthorized", "invalid authorization source")

    try:
        resolve_employee_principal(session, employee_id=actor.employee_id)
    except PrincipalResolutionError as exc:
        raise ApiError(403, "forbidden", "principal unavailable") from exc


# ---------------------------------------------------------------------------
# Request & question resolution under organization/requester boundaries
# ---------------------------------------------------------------------------


def _load_request_for_actor(
    session: Session,
    *,
    actor: HubActor,
    request_id: str,
) -> HubRequest:
    req = session.scalar(
        select(HubRequest)
        .where(HubRequest.request_id == request_id)
        .execution_options(populate_existing=True)
    )
    if req is None or req.company_id != actor.company_id:
        raise ApiError(404, "request_not_found", "request not found")
    if (
        req.requester_principal_id != actor.governance.principal_id
        and req.requester_employee_id != actor.employee_id
    ):
        raise ApiError(403, "forbidden", "actor cannot access this request")
    return req


def _resolve_target_question(
    session: Session,
    *,
    req: HubRequest,
    question_id: str,
) -> ClarificationQuestion:
    question = get_clarification_question(session, question_id=question_id)
    if (
        question is None
        or question.request_id != req.id
        or question.company_id != req.company_id
    ):
        raise ApiError(404, "clarification_not_found", "question not found")
    return question


def _resolve_server_channel(
    session: Session,
    actor: HubActor,
) -> tuple[str | None, str | None]:
    """Resolve the answer channel server-side from the actor auth source.

    Hub tokens carry no channel binding: a channel-bound question then fails
    closed inside `answer_clarification_question`
    (`clarification_channel_mismatch`).  Channel-binding sources derive
    both values from the live binding row; clients can never supply them.
    """

    source = actor.auth_source
    if source.source_kind != "channel_binding":
        return None, None
    binding_id = source.channel_binding_id
    if binding_id is None or not source.channel_type:
        return None, None
    binding_row = session.scalar(
        select(EmployeeChannelBinding)
        .where(EmployeeChannelBinding.id == binding_id)
        .execution_options(populate_existing=True)
    )
    if binding_row is None:
        return None, None
    return source.channel_type, hub_channel_identity_ref_for_binding(binding_row.id)


# ---------------------------------------------------------------------------
# Public entrypoint (called by the core request service, task scope only)
# ---------------------------------------------------------------------------


def provide_task_input(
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
) -> dict[str, Any]:
    """Answer one task-scope clarification question in place (T11).

    `question_id` and `expected_revision` (the request plan
    revision bound into the question) are required.  Channel and channel
    identity are resolved server-side from the actor auth source.  Pure
    payload-shape validation happens BEFORE any database access so malformed
    requests never open a session side effect.
    """

    if not isinstance(answers, Mapping):
        raise ApiError(400, "invalid_request", "answers must be an object")
    if len(answers) > MAX_CLARIFICATION_FIELDS:
        raise ApiError(
            400,
            "clarification_invalid_schema",
            f"at most {MAX_CLARIFICATION_FIELDS} answer fields are allowed",
        )
    if (
        not isinstance(question_id, str)
        or not question_id.strip()
        or len(question_id) > 128
    ):
        raise ApiError(400, "invalid_request", "question_id must be 1..128 chars")
    if (
        isinstance(expected_revision, bool)
        or not isinstance(expected_revision, int)
        or expected_revision < 0
    ):
        raise ApiError(
            400,
            "invalid_request",
            "expected_revision must be a non-negative integer",
        )

    _reverify_hub_actor(session, actor, now=now)
    req = _load_request_for_actor(session, actor=actor, request_id=request_id)
    question = _resolve_target_question(session, req=req, question_id=question_id)
    if question.scope != "task":
        raise ApiError(
            409,
            "clarification_scope_mismatch",
            "plan-level questions are handled by the request service",
        )

    channel, expected_channel_identity_ref = _resolve_server_channel(session, actor)
    try:
        result: ClarificationAnswerResult = answer_clarification_question(
            session,
            question_id=question.question_id,
            actor=actor.governance,
            answers=answers,
            channel=channel,
            expected_channel_identity_ref=expected_channel_identity_ref,
            expected_revision=expected_revision,
            expected_task_revision=expected_task_revision,
            expected_task_payload_hash=expected_task_payload_hash,
            coerce_strings=coerce_strings,
            now=now,
        )
    except (ClarificationError, TaskError, GovernanceError) as exc:
        raise _translate_service_error(exc) from exc
    return build_input_response(
        request=result.request,
        question=result.question,
        task=result.task,
        plan_revision=result.plan_revision,
        input_revision=result.input_revision,
        next_action=(
            next_guidance_for_task(result.task) if result.task is not None else None
        ),
    )
