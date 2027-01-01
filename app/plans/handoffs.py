"""Two-phase B2 ``OnlineHandoff`` coordination for plan-bound online steps (P4-3 / #202).

Coordinates the plan-scoped B2 online handoff lifecycle without importing any
connector implementation (Q2) or persisting raw ``plan_state``, upstream
responses, or credentials:

1. :func:`create_handoff` freezes an intent digest over the plan revision,
   write/preview/optional-readback steps, organization, employee, business
   operation, exact B2 tool name, object version, and B2 scope (``PENDING``).
2. :func:`lock_handoff` acquires row locks in global DAG order:
   ``Plan -> PlanStep (id ASC) -> PlanStepTask (id ASC) -> OnlineHandoff
   -> BusinessOperation scope (with parent) -> AuthorizationSource``.
3. :func:`attach_read` binds a newly created, queued B2 preview or readback
   task (reusing P4-1 active binding and per-task uniqueness) before claiming.
4. :func:`finish_preview` verifies a real succeeded governed preview call and
   stores only ``preview_hash`` (SHA-256 of preview args + ``plan_state`` +
   object version) and ``preview_expires_at``.
5. :func:`bind_write` verifies the complete B2 write task payload hash and
   preview consistency, reserves the ``BusinessOperation`` writer slot, and
   atomically transitions ``PENDING -> BOUND``.
6. :func:`authorize_call` verifies readiness, gates, hashes, and expiry before
   task claim, records ``write_call_id`` for writes, and stores a
   transaction-scoped authorization proof in ``session.info``.
7. :func:`verify_online_execution` re-verifies the tx-scoped proof, complete
   B2 payload hash, bindings, expiry, write eligibility, and
   :func:`assert_plan_ready`, returning the clean business arguments.
8. :func:`settle_call` verifies genuine succeeded write/readback evidence after
   lease release (accepting late evidence) and completes the handoff once all
   required calls have settled.
9. :func:`close_handoff` safely expires/cancels only provably unexecuted
   handoffs, never closing or rewriting after write dispatch, checkout issuance,
   or ``unknown`` outcome.

No function calls ``session.commit()``; callers own the transaction boundary.
"""

from __future__ import annotations

import copy
import posixpath
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event, or_, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, SessionTransaction

from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.errors import GovernanceError, PolicyError
from app.governance.grants import revoke_grant
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    payload_hash,
    validate_resource_scope,
)
from app.governance.principal import (
    GovernancePrincipal,
    is_system_recovery_principal,
    principal_ref,
    resolve_employee_principal,
    system_recovery_principal,
)
from app.governance.tool_contract import (
    per_tool_row_matches,
    tool_contract_hash_matches,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.errors import PlanError
from app.plans.execution import (
    assert_plan_call_id_unused,
    assert_plan_ready,
    validate_plan_call_id,
)
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    HubRequest,
    OnlineHandoff,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import (
    claim_operation_writer,
    lock_business_operation_scope,
    release_operation_writer,
)
from app.tasks.auth_source import (
    auth_source_identity,
    extract_task_auth_source,
    lock_auth_source_row,
    verify_locked_auth_source,
)
from app.tasks.contracts import resolve_task_contract
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.sealed_payload import is_sealed, unseal_payload
from app.tasks.service import (
    _live_approval_ref,
    _live_confirmation_ref,
    _task_dual_gate_order,
    acquire_recovery_lease,
    confirm_stop,
    reconcile_task,
    record_attempt_result,
    request_cancel,
)
from app.tasks.side_effects import SIDE_EFFECT_NONE
from app.tasks.verification import validate_goal
from app.workflow.models import ApprovalStep, WorkflowInstance

__all__ = [
    "ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1",
    "ARCHIVE_VERIFICATION_CONTRACT_V1",
    "DEFAULT_HANDOFF_TTL_SECONDS",
    "HANDOFF_PHASES",
    "HANDOFF_STATUSES",
    "MAX_HANDOFF_TTL_SECONDS",
    "PREVIEW_TTL_SECONDS",
    "attach_read",
    "authorize_call",
    "bind_write",
    "close_handoff",
    "release_stale_handoff",
    "create_handoff",
    "finish_preview",
    "lock_handoff",
    "rejected_relay_handoff_ids",
    "record_archive_readback_fact",
    "record_verified_write_execution_facts",
    "RemoteReadbackOutcome",
    "bound_send_deadline",
    "is_unwritten_plan_change",
    "settle_call",
    "validate_archive_handoff_proof",
    "validate_archive_readback_fact",
    "verify_online_execution",
]

HANDOFF_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "BOUND", "COMPLETED", "EXPIRED", "CANCELLED"}
)
HANDOFF_PHASES: frozenset[str] = frozenset(
    {"preview", "bind", "write", "readback", "settle"}
)
DEFAULT_HANDOFF_TTL_SECONDS = 300
MAX_HANDOFF_TTL_SECONDS = 3600
PREVIEW_TTL_SECONDS = 300
# Mirrors the connector's stale-plan facts without importing it (parity tested).
_PLAN_CHANGED_CODE = "upstream_plan_changed"
_STOP_EVIDENCE_PREFIX = "evidence:nextcloud:stop:"

_B2_BOUNDARY = "b2_pep"
_B2_EXECUTION_MODE = "governed_resource_access"
_B2_CONNECTOR_ID = "conn_nextcloud_mcp"
_B2_POLICY_SET_ID = "polset_nextcloud"
_B2_VERIFIER_ID = "ver_nextcloud_b2"
_B2_VERIFIER_VERSION = "1.0.0"
_B2_READ_CRITERION_ID = "crit_nextcloud_read"
_B2_WRITE_CRITERION_ID = "crit_nextcloud_write"
_TEST_DOUBLE_EVIDENCE_PREFIX = "evidence:test_double:"
_EVIDENCE_HANDOFF_CLOSED = "evidence:handoff_closed_before_exec"
_EVIDENCE_ARCHIVE_READBACK_RECOVERY = "evidence:archive_readback_no_external_write"
_EVIDENCE_ARCHIVE_READBACK_LOST = "evidence:archive_readback_lease_expired_lost"
_ARCHIVE_READBACK_RESULT_KEY = "archive_output"
_ARCHIVE_READBACK_LOST_STATES = frozenset(
    {"dispatched", "running", "cancel_requested"}
)
_ARCHIVE_READBACK_RECOVERY_STATES = _ARCHIVE_READBACK_LOST_STATES | {"unknown"}

_HANDOFF_ID_RE = re.compile(r"^hof_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_READ_PAYLOAD_KEYS = frozenset(
    {"tool_name", "arguments", "capability", "call_id", "connector_id", "upstream_version"}
)
_WRITE_PAYLOAD_KEYS = frozenset(
    {
        "tool_name",
        "capability",
        "confirm",
        "plan_state",
        "arguments",
        "goal",
        "resource_scope",
        "requested_capabilities",
        "execution_mode",
        "attempt",
    }
)
_B2_SCOPE_KEYS = frozenset({"scope_type", "connector_ids", "data_classifications"})
_TASK_SCOPE_KEYS = frozenset(
    {
        "scope_type",
        "connector_ids",
        "data_classifications",
        "resource_ids",
        "exclude_resource_ids",
    }
)
_FORBIDDEN_KEY_FRAGMENTS: tuple[str, ...] = (
    "plaintext",
    "token_hash",
    "secret",
    "password",
    "bearer",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
)
_FREEZABLE_TASK_STATES = frozenset(
    {
        "draft",
        "evaluated",
        "awaiting_clarification",
        "awaiting_confirmation",
        "awaiting_approval",
        "queued",
    }
)
_ADVANCEABLE_WRITE_STATES = frozenset(
    {"awaiting_confirmation", "awaiting_approval", "queued"}
)
_UNCLOSEABLE_TASK_STATES = frozenset(
    {
        "dispatched",
        "running",
        "verifying",
        "cancel_requested",
        "succeeded",
        "partial_success",
        "unknown",
        "timed_out",
        "needs_human",
    }
)
_COMMITTED_RESULT_MARKERS = (
    "committed_call_id",
    "in_flight_call_id",
    "dispatch_in_flight",
    "checkout_issued",
    "checkout_token",
    "checkout_id",
    "upload_token",
)

_AUTH_TOKEN = object()
_AUTH_INFO_KEY = "_online_handoff_auth_grants"
_HOOK_KEY = "_online_handoff_rollback_hook"
_ROLLED_BACK_TX_IDS_KEY = "_online_handoff_rolled_back_tx_ids"


@dataclass(frozen=True)
class _HandoffCallGrant:
    """Private transaction-scoped authorization proof stored in ``session.info``."""

    handoff_id: str
    phase: str
    company_id: int
    request_id: int
    plan_row_id: int
    plan_id: str
    revision: int
    step_row_id: int
    step_id: str
    operation_id: int
    task_id: str
    call_id: str
    actor_principal_id: str
    actor_employee_id: int
    tool_name: str
    payload_hash: str
    arguments_hash: str
    _session: Session = field(repr=False)
    _transaction: SessionTransaction = field(repr=False)
    _connection: Connection = field(repr=False)
    _db_tx_key: tuple[int, Any] = field(repr=False)
    _nested_tx_ids: tuple[int, ...] = field(repr=False)
    _token: object = field(repr=False)
    plan_state: str | None = field(default=None, repr=False)


# ---------------------------------------------------------------------------
# Pure helpers & transaction-scoped proof management
# ---------------------------------------------------------------------------


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)


def _to_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _require_handoff_id(handoff_id: Any) -> str:
    if not isinstance(handoff_id, str) or not _HANDOFF_ID_RE.fullmatch(handoff_id):
        raise TaskError(
            "required_input_missing",
            "handoff_id format is invalid",
            context={"field": "handoff_id"},
        )
    return handoff_id


def _require_nonempty_str(value: Any, *, field_name: str, max_len: int = 255) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or len(value) > max_len
    ):
        raise TaskError(
            "required_input_missing",
            f"{field_name} must be a non-empty trimmed string",
            context={"field": field_name},
        )
    return value


def _reject_credential_keys(value: Any, *, field_name: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(frag in lowered for frag in _FORBIDDEN_KEY_FRAGMENTS):
                raise TaskError(
                    "policy_denied",
                    "credential material is forbidden in online handoff arguments",
                    context={"field": field_name, "reason": "forbidden_credential_field"},
                )
            _reject_credential_keys(item, field_name=field_name)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_credential_keys(item, field_name=field_name)


def _canonical_hash(value: Any, *, field_name: str) -> str:
    try:
        digest = payload_hash(value)
    except (TypeError, ValueError) as exc:
        raise TaskError(
            "payload_hash_mismatch",
            f"{field_name} is not canonically JSON-serializable",
            context={"field": field_name},
        ) from exc
    if not _SHA256_PREFIXED_RE.fullmatch(digest):
        raise TaskError(
            "payload_hash_mismatch",
            "computed digest format is invalid",
            context={"field": field_name},
        )
    return digest


def _read_db_tx_key(session: Session) -> tuple[int, Any]:
    row = session.execute(
        text("SELECT pg_backend_pid(), transaction_timestamp()")
    ).one()
    return (int(row[0]), row[1])


def _install_rollback_hook(session: Session) -> None:
    if session.info.get(_HOOK_KEY):
        return

    def _on_soft_rollback(sess: Session, previous_transaction: Any) -> None:
        rolled_back: set[int] = sess.info.setdefault(_ROLLED_BACK_TX_IDS_KEY, set())
        rolled_back.add(id(previous_transaction))

    def _on_transaction_end(sess: Session, transaction: Any) -> None:
        if getattr(transaction, "parent", None) is None:
            sess.info.pop(_AUTH_INFO_KEY, None)
            rolled_back = sess.info.get(_ROLLED_BACK_TX_IDS_KEY)
            if isinstance(rolled_back, set):
                rolled_back.clear()

    event.listen(session, "after_soft_rollback", _on_soft_rollback)
    event.listen(session, "after_transaction_end", _on_transaction_end)
    session.info[_HOOK_KEY] = True


def _nested_tx_ids(session: Session) -> tuple[int, ...]:
    ids: list[int] = []
    current = session.get_nested_transaction()
    while current is not None and getattr(current, "nested", False):
        ids.append(id(current))
        current = getattr(current, "parent", None)
    return tuple(ids)


def _clear_auth_grant(session: Session, task_ids: Iterable[str | None]) -> None:
    store = session.info.get(_AUTH_INFO_KEY)
    if isinstance(store, dict):
        for tid in task_ids:
            if tid:
                store.pop(tid, None)


def _store_auth_grant(session: Session, grant: _HandoffCallGrant) -> None:
    _install_rollback_hook(session)
    store = session.info.setdefault(_AUTH_INFO_KEY, {})
    store[grant.task_id] = grant


def _validate_auth_grant(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: Plan,
    step: PlanStep,
    task: Task,
    payload_hash_value: str | None,
) -> _HandoffCallGrant:
    store = session.info.get(_AUTH_INFO_KEY)
    grant = store.get(task.task_id) if isinstance(store, dict) else None
    if type(grant) is not _HandoffCallGrant or grant._token is not _AUTH_TOKEN:
        raise TaskError(
            "task_guard_rejected",
            "missing online handoff call authorization proof",
            context={"reason": "handoff_auth_missing", "task_id": task.task_id},
        )
    if grant._session is not session or not session.in_transaction():
        raise TaskError(
            "task_guard_rejected",
            "online handoff authorization proof does not belong to this active session",
            context={"reason": "handoff_auth_session_mismatch", "task_id": task.task_id},
        )
    current_tx = session.get_transaction()
    if (
        current_tx is None
        or current_tx is not grant._transaction
        or not current_tx.is_active
    ):
        raise TaskError(
            "task_guard_rejected",
            "online handoff authorization proof is not bound to the active transaction",
            context={"reason": "handoff_auth_tx_mismatch", "task_id": task.task_id},
        )
    rolled_back: set[int] = session.info.get(_ROLLED_BACK_TX_IDS_KEY) or set()
    if any(tx_id in rolled_back for tx_id in grant._nested_tx_ids):
        raise TaskError(
            "task_guard_rejected",
            "online handoff authorization savepoint was rolled back",
            context={"reason": "handoff_auth_rolled_back", "task_id": task.task_id},
        )
    if session.connection() is not grant._connection:
        raise TaskError(
            "task_guard_rejected",
            "online handoff authorization connection changed",
            context={"reason": "handoff_auth_conn_mismatch", "task_id": task.task_id},
        )
    if _read_db_tx_key(session) != grant._db_tx_key:
        raise TaskError(
            "task_guard_rejected",
            "online handoff authorization database transaction changed",
            context={"reason": "handoff_auth_db_tx_mismatch", "task_id": task.task_id},
        )
    if (
        grant.company_id != plan.company_id
        or grant.request_id != plan.request_id
        or grant.plan_row_id != plan.id
        or grant.plan_id != plan.plan_id
        or grant.revision != plan.revision
        or grant.step_row_id != step.id
        or grant.step_id != step.step_id
        or grant.task_id != task.task_id
        or grant.actor_principal_id != actor.principal_id
        or grant.actor_employee_id != actor.employee_id
        or grant.tool_name != step.action_id
        or grant.payload_hash != task.payload_hash
        or (payload_hash_value is not None and payload_hash_value != grant.payload_hash)
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff authorization proof does not match execution context",
            context={"reason": "handoff_auth_binding_mismatch", "task_id": task.task_id},
        )
    return grant


# ---------------------------------------------------------------------------
# Principal, scope, argument, catalog & digest helpers
# ---------------------------------------------------------------------------


def _require_actor(
    session: Session,
    actor: GovernancePrincipal,
    *,
    company_id: int,
    expected_employee_id: int | None = None,
    expected_principal_id: str | None = None,
    allow_system_recovery: bool = False,
) -> int | None:
    if actor is None or not isinstance(actor, GovernancePrincipal):
        raise TaskError(
            "identity_unverified",
            "verified GovernancePrincipal is required",
            context={"reason": "missing_actor"},
        )
    try:
        actor.require_active()
    except GovernanceError as exc:
        raise TaskError(
            "identity_unverified",
            "actor principal is not active",
            context={"reason": exc.reason_code},
        ) from exc
    if actor.company_id != company_id:
        raise TaskError(
            "task_unauthorized_actor",
            "actor belongs to a different company",
            context={"reason": "company_mismatch"},
        )
    company = session.scalar(
        select(Company)
        .where(Company.id == company_id)
        .execution_options(populate_existing=True)
    )
    if company is None or company.status != "active":
        raise TaskError(
            "task_unauthorized_actor",
            "company is missing or inactive",
            context={"reason": "company_inactive"},
        )
    if allow_system_recovery and is_system_recovery_principal(
        actor, company_id=company_id
    ):
        return expected_employee_id
    if actor.principal_type != "person":
        raise TaskError(
            "task_unauthorized_actor",
            "online handoff requires a verified human principal",
            context={"reason": "non_person_actor"},
        )
    if not _is_positive_int(actor.employee_id) or actor.employee_id is None:
        raise TaskError(
            "identity_unverified",
            "person actor requires a positive employee_id",
            context={"reason": "missing_employee_id"},
        )
    if actor.principal_id != principal_ref("prin", actor.employee_id):
        raise TaskError(
            "identity_unverified",
            "person principal_id does not match employee_id",
            context={"reason": "principal_employee_mismatch"},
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
        raise TaskError(
            "task_unauthorized_actor",
            "actor employee is missing, inactive, or cross-company",
            context={"reason": "employee_inactive_or_mismatch"},
        )
    if expected_employee_id is not None and actor.employee_id != expected_employee_id:
        raise TaskError(
            "task_unauthorized_actor",
            "actor employee does not match handoff owner",
            context={"reason": "employee_mismatch"},
        )
    if expected_principal_id is not None and actor.principal_id != expected_principal_id:
        raise TaskError(
            "task_unauthorized_actor",
            "actor principal does not match handoff requester",
            context={"reason": "principal_mismatch"},
        )
    return int(actor.employee_id)


def _canonical_b2_scope(
    scope: Any,
    *,
    expected_keys: frozenset[str] | None = None,
    field_name: str = "resource_scope",
) -> dict[str, Any]:
    if not isinstance(scope, Mapping):
        raise TaskError(
            "resource_scope_denied",
            f"{field_name} must be a mapping",
            context={"field": field_name},
        )
    actual_keys = set(scope.keys())
    if expected_keys is not None:
        if actual_keys != expected_keys:
            raise TaskError(
                "resource_scope_denied",
                f"{field_name} keys do not match contract",
                context={"field": field_name},
            )
    elif actual_keys not in {_B2_SCOPE_KEYS, _TASK_SCOPE_KEYS}:
        raise TaskError(
            "resource_scope_denied",
            f"{field_name} keys do not match contract",
            context={"field": field_name},
        )
    try:
        normalized = validate_resource_scope(scope, require_concrete=True)
    except PolicyError as exc:
        raise TaskError(
            "resource_scope_denied",
            str(exc),
            context={"field": field_name, "reason": exc.reason_code},
        ) from exc
    if (
        normalized["scope_type"] != "connector"
        or normalized["connector_ids"] != [_B2_CONNECTOR_ID]
        or normalized["resource_ids"]
        or normalized["exclude_resource_ids"]
        or not normalized["data_classifications"]
    ):
        raise TaskError(
            "resource_scope_denied",
            "online handoff requires the exact B2 connector-level resource scope",
            context={"field": field_name},
        )
    return {
        "scope_type": "connector",
        "connector_ids": [_B2_CONNECTOR_ID],
        "data_classifications": list(normalized["data_classifications"]),
    }


def _scope_compare_hash(scope: Mapping[str, Any], *, field_name: str) -> str:
    """Hash a validated B2 scope with set-normalized order for comparison only."""
    return _canonical_hash(
        {
            "scope_type": scope["scope_type"],
            "connector_ids": sorted(scope["connector_ids"]),
            "data_classifications": sorted(scope["data_classifications"]),
        },
        field_name=field_name,
    )


def _validate_clean_business_args(
    args: Any, *, field_name: str = "argument_template"
) -> dict[str, Any]:
    if not isinstance(args, Mapping) or not all(isinstance(k, str) for k in args):
        raise TaskError(
            "required_input_missing",
            f"{field_name} must be a string-keyed mapping",
            context={"field": field_name},
        )
    if "confirm" in args or "plan_state" in args:
        raise TaskError(
            "policy_denied",
            f"{field_name} must not contain confirm or plan_state",
            context={"field": field_name, "reason": "forbidden_control_arg"},
        )
    _reject_credential_keys(args, field_name=field_name)
    cleaned = copy.deepcopy(dict(args))
    _canonical_hash(cleaned, field_name=field_name)
    return cleaned


def _validate_plan_state(plan_state: Any) -> str | None:
    if plan_state is None:
        return None
    if not isinstance(plan_state, str) or not plan_state.strip():
        raise TaskError(
            "required_input_missing",
            "plan_state must be None or a non-empty string",
            context={"field": "plan_state"},
        )
    return plan_state


def _extract_and_check_args(
    raw_args: Any,
    *,
    expected_template: Mapping[str, Any],
    mode: str,
) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    """Validate call arguments and return ``(raw_copy, business_args, plan_state)``."""
    if not isinstance(raw_args, Mapping) or not all(isinstance(k, str) for k in raw_args):
        raise TaskError(
            "payload_hash_mismatch",
            "call arguments must be a string-keyed mapping",
            context={"field": "arguments"},
        )
    _reject_credential_keys(raw_args, field_name="arguments")
    actual = copy.deepcopy(dict(raw_args))
    _canonical_hash(actual, field_name="arguments")

    if mode == "write":
        if actual.get("confirm") is not True:
            raise TaskError(
                "payload_hash_mismatch",
                "B2 write arguments must explicitly include confirm=true",
                context={"field": "confirm"},
            )
        plan_state = _validate_plan_state(actual.get("plan_state"))
        business = {k: v for k, v in actual.items() if k not in {"confirm", "plan_state"}}
    elif mode == "preview":
        if "plan_state" in actual:
            raise TaskError(
                "payload_hash_mismatch",
                "preview arguments must not contain plan_state",
                context={"field": "plan_state"},
            )
        if "confirm" in actual and actual["confirm"] not in (False, None):
            raise TaskError(
                "payload_hash_mismatch",
                "preview arguments must not request confirm=true",
                context={"field": "confirm"},
            )
        plan_state = None
        business = {k: v for k, v in actual.items() if k != "confirm"}
    else:
        if "confirm" in actual or "plan_state" in actual:
            raise TaskError(
                "payload_hash_mismatch",
                "readback arguments must not contain confirm or plan_state",
                context={"field": "arguments"},
            )
        plan_state = None
        business = dict(actual)

    if _canonical_hash(business, field_name="arguments") != _canonical_hash(
        dict(expected_template), field_name="argument_template"
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "call business arguments do not match plan step argument_template",
            context={"mode": mode},
        )
    return actual, business, plan_state


def _verify_live_step_catalog(
    session: Session, *, plan: Plan, step: PlanStep
) -> None:
    svc = session.scalar(
        select(DispatchService)
        .where(DispatchService.id == step.service_id)
        .execution_options(populate_existing=True)
    )
    if (
        svc is None
        or svc.service_key != step.service_key
        or svc.lifecycle_status != "PUBLISHED"
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch service is unavailable or changed",
            context={"step_id": step.step_id, "service_key": step.service_key},
        )
    svc_co = session.scalar(
        select(DispatchServiceCompany.company_id).where(
            DispatchServiceCompany.service_id == svc.id,
            DispatchServiceCompany.company_id == plan.company_id,
        )
    )
    if svc_co is None:
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch service is not applicable to plan company",
            context={"step_id": step.step_id},
        )
    cap = session.scalar(
        select(DispatchCapability)
        .where(DispatchCapability.id == step.capability_id)
        .execution_options(populate_existing=True)
    )
    if (
        cap is None
        or cap.service_id != svc.id
        or cap.tool_contract_id != step.tool_contract_id
        or cap.tool_contract_version != step.tool_contract_version
        or cap.lifecycle_status != "PUBLISHED"
        or not tool_contract_hash_matches(
            cap.tool_contract_hash, step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch capability contract is unavailable or drifted",
            context={"step_id": step.step_id},
        )
    capability_id = f"{cap.tool_contract_id}@{cap.tool_contract_version}"
    if not per_tool_row_matches(capability_id, cap):
        raise TaskError(
            "tool_contract_mismatch",
            "per-tool contract does not match its pinned tool",
            context={"step_id": step.step_id},
        )
    if cap.upstream_tool_name is not None and cap.upstream_tool_name != step.action_id:
        raise TaskError(
            "tool_contract_mismatch",
            "capability upstream tool mapping does not match step action_id",
            context={"step_id": step.step_id},
        )
    cap_co = session.scalar(
        select(DispatchCapabilityCompany.company_id).where(
            DispatchCapabilityCompany.capability_id == cap.id,
            DispatchCapabilityCompany.company_id == plan.company_id,
        )
    )
    if cap_co is None:
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch capability is not applicable to plan company",
            context={"step_id": step.step_id},
        )


def _compute_intent_hash(
    *,
    plan: Plan,
    write_step: PlanStep,
    preview_step: PlanStep,
    readback_step: PlanStep | None,
    employee_id: int,
    operation_id: int,
    object_version: str,
) -> str:
    return _canonical_hash(
        {
            "company_id": plan.company_id,
            "request_id": plan.request_id,
            "plan_row_id": plan.id,
            "plan_id": plan.plan_id,
            "revision": plan.revision,
            "plan_hash": plan.plan_hash,
            "step_row_id": write_step.id,
            "step_id": write_step.step_id,
            "preview_step_row_id": preview_step.id,
            "preview_step_id": preview_step.step_id,
            "preview_tool_contract_id": preview_step.tool_contract_id,
            "preview_tool_contract_version": preview_step.tool_contract_version,
            "preview_tool_contract_hash": preview_step.tool_contract_hash,
            "readback_step_row_id": readback_step.id if readback_step is not None else None,
            "readback_step_id": readback_step.step_id if readback_step is not None else None,
            "readback_tool_contract_id": (
                readback_step.tool_contract_id if readback_step is not None else None
            ),
            "readback_tool_contract_version": (
                readback_step.tool_contract_version if readback_step is not None else None
            ),
            "readback_tool_contract_hash": (
                readback_step.tool_contract_hash if readback_step is not None else None
            ),
            "requester_principal_id": plan.requester_principal_id,
            "employee_id": employee_id,
            "service_id": write_step.service_id,
            "service_key": write_step.service_key,
            "tool_contract_id": write_step.tool_contract_id,
            "tool_contract_version": write_step.tool_contract_version,
            "tool_contract_hash": write_step.tool_contract_hash,
            "operation_id": operation_id,
            "operation_key": write_step.operation_key,
            "operation_fingerprint": write_step.operation_fingerprint,
            "tool_name": write_step.action_id,
            "object_version": object_version,
            "resource_scope": _canonical_b2_scope(write_step.resource_scope),
            "arguments": dict(write_step.argument_template),
        },
        field_name="intent_hash",
    )


def _compute_preview_hash(
    *,
    tool_name: str,
    preview_args: Mapping[str, Any],
    plan_state: str | None,
    object_version: str,
) -> str:
    return _canonical_hash(
        {
            "tool_name": tool_name,
            "arguments": dict(preview_args),
            "plan_state": plan_state,
            "object_version": object_version,
        },
        field_name="preview_hash",
    )


def _verify_handoff_intent_integrity(
    *,
    handoff: OnlineHandoff,
    plan: Plan,
    write_step: PlanStep,
    preview_step: PlanStep,
    readback_step: PlanStep | None,
) -> None:
    expected = _compute_intent_hash(
        plan=plan,
        write_step=write_step,
        preview_step=preview_step,
        readback_step=readback_step,
        employee_id=handoff.employee_id,
        operation_id=handoff.operation_id,
        object_version=handoff.object_version,
    )
    if (
        handoff.company_id != plan.company_id
        or handoff.request_id != plan.request_id
        or handoff.plan_row_id != plan.id
        or handoff.plan_id != plan.plan_id
        or handoff.revision != plan.revision
        or handoff.step_row_id != write_step.id
        or handoff.step_id != write_step.step_id
        or handoff.preview_step_row_id != preview_step.id
        or handoff.readback_step_row_id != (readback_step.id if readback_step is not None else None)
        or handoff.requester_principal_id != plan.requester_principal_id
        or handoff.tool_name != write_step.action_id
        or handoff.intent_hash != expected
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff identity or intent_hash does not match plan steps",
            context={"handoff_id": handoff.handoff_id},
        )


def _validate_step_triplet(
    *,
    write_step: PlanStep,
    preview_step: PlanStep,
    readback_step: PlanStep | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if write_step.call_role != "primary_write":
        raise TaskError(
            "task_guard_rejected",
            "write step must have call_role='primary_write'",
            context={"step_id": write_step.step_id},
        )
    if preview_step.call_role != "preview":
        raise TaskError(
            "task_guard_rejected",
            "preview step must have call_role='preview'",
            context={"step_id": preview_step.step_id},
        )
    if write_step.id == preview_step.id:
        raise TaskError(
            "task_guard_rejected",
            "write and preview steps must be distinct",
            context={"step_id": write_step.step_id},
        )
    if write_step.tool_contract_id.endswith(".preview"):
        raise TaskError(
            "tool_contract_mismatch",
            "write step tool_contract_id must not be a preview capability",
            context={"step_id": write_step.step_id},
        )
    if (
        preview_step.service_id != write_step.service_id
        or preview_step.service_key != write_step.service_key
        or preview_step.tool_contract_id != f"{write_step.tool_contract_id}.preview"
        or preview_step.tool_contract_version != write_step.tool_contract_version
        or preview_step.action_id != write_step.action_id
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "preview step does not match write step tool contract and action",
            context={"step_id": write_step.step_id, "preview_step_id": preview_step.step_id},
        )
    if preview_step.step_id not in (write_step.depends_on or ()):
        raise TaskError(
            "task_dependency_blocked",
            "write step must directly depend on preview step",
            context={"step_id": write_step.step_id, "preview_step_id": preview_step.step_id},
        )

    write_args = _validate_clean_business_args(
        write_step.argument_template, field_name="write.argument_template"
    )
    preview_args = _validate_clean_business_args(
        preview_step.argument_template, field_name="preview.argument_template"
    )
    if _canonical_hash(preview_args, field_name="preview.argument_template") != _canonical_hash(
        write_args, field_name="write.argument_template"
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "preview and write step argument templates must match",
            context={"step_id": write_step.step_id, "preview_step_id": preview_step.step_id},
        )

    write_scope = _canonical_b2_scope(write_step.resource_scope, field_name="write.resource_scope")
    preview_scope = _canonical_b2_scope(
        preview_step.resource_scope, field_name="preview.resource_scope"
    )
    if _scope_compare_hash(write_scope, field_name="write.resource_scope") != _scope_compare_hash(
        preview_scope, field_name="preview.resource_scope"
    ):
        raise TaskError(
            "resource_scope_denied",
            "preview and write step scopes must match exactly",
            context={"step_id": write_step.step_id},
        )

    if (
        write_step.operation_id is None
        or write_step.operation_key is None
        or write_step.operation_fingerprint is None
    ):
        raise TaskError(
            "task_guard_rejected",
            "write step must bind a business operation_id, key, and fingerprint",
            context={"step_id": write_step.step_id},
        )
    try:
        _cleaned, expected_fp = canonical_operation_fingerprint(write_args)
    except PlanError as exc:
        raise TaskError(
            "payload_hash_mismatch",
            str(exc),
            context={"step_id": write_step.step_id, "reason": exc.reason_code},
        ) from exc
    if expected_fp != write_step.operation_fingerprint:
        raise TaskError(
            "payload_hash_mismatch",
            "write step operation_fingerprint does not match business arguments",
            context={"step_id": write_step.step_id},
        )
    if preview_step.operation_id is not None and preview_step.operation_id != write_step.operation_id:
        raise TaskError(
            "grant_scope_mismatch",
            "preview step operation_id must match write step operation_id",
            context={"step_id": preview_step.step_id},
        )

    if readback_step is not None:
        if readback_step.id in {write_step.id, preview_step.id}:
            raise TaskError(
                "task_guard_rejected",
                "readback step must be distinct from preview and write steps",
                context={"step_id": readback_step.step_id},
            )
        if readback_step.call_role != "verify_readback":
            raise TaskError(
                "task_guard_rejected",
                "readback step must have call_role='verify_readback'",
                context={"step_id": readback_step.step_id},
            )
        if write_step.step_id not in (readback_step.depends_on or ()):
            raise TaskError(
                "task_dependency_blocked",
                "readback step must directly depend on write step",
                context={"step_id": readback_step.step_id, "write_step_id": write_step.step_id},
            )
        if readback_step.service_id != write_step.service_id or readback_step.service_key != write_step.service_key:
            raise TaskError(
                "tool_contract_mismatch",
                "readback step must belong to the same B2 service",
                context={"step_id": readback_step.step_id},
            )
        if readback_step.tool_contract_id.endswith(".preview"):
            raise TaskError(
                "tool_contract_mismatch",
                "readback step must be an independent read-only capability",
                context={"step_id": readback_step.step_id},
            )
        _validate_clean_business_args(
            readback_step.argument_template, field_name="readback.argument_template"
        )
        rb_scope = _canonical_b2_scope(
            readback_step.resource_scope, field_name="readback.resource_scope"
        )
        if _scope_compare_hash(rb_scope, field_name="readback.resource_scope") != _scope_compare_hash(
            write_scope, field_name="write.resource_scope"
        ):
            raise TaskError(
                "resource_scope_denied",
                "readback step scope must match write step B2 scope",
                context={"step_id": readback_step.step_id},
            )
        if readback_step.operation_id is not None and readback_step.operation_id != write_step.operation_id:
            raise TaskError(
                "grant_scope_mismatch",
                "readback step operation_id must match write step operation_id",
                context={"step_id": readback_step.step_id},
            )

    return write_args, write_scope


# ---------------------------------------------------------------------------
# B2 task identity & full payload hash verification (zero connector imports)
# ---------------------------------------------------------------------------


def _verify_task_base_identity(
    *,
    task: Task,
    handoff: OnlineHandoff,
    step: PlanStep,
) -> None:
    expected_cap = f"{step.tool_contract_id}@{step.tool_contract_version}"
    if (
        task.company_id != handoff.company_id
        or task.requester_principal_id != handoff.requester_principal_id
        or task.requester_employee_id != handoff.employee_id
        or task.owner_principal_id != handoff.requester_principal_id
        or task.owner_employee_id != handoff.employee_id
        or task.executor_principal_id != handoff.requester_principal_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "B2 task identity does not match online handoff",
            context={"task_id": task.task_id, "handoff_id": handoff.handoff_id},
        )
    if (
        task.execution_mode != _B2_EXECUTION_MODE
        or task.dispatch_mode != "online"
        or task.policy_set_id != _B2_POLICY_SET_ID
        or (task.result or {}).get("boundary") != _B2_BOUNDARY
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task is not a governed online B2 task",
            context={"task_id": task.task_id, "handoff_id": handoff.handoff_id},
        )
    if list(task.requested_capabilities or ()) != [expected_cap]:
        raise TaskError(
            "tool_contract_mismatch",
            "B2 task capability does not match plan step",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )


def _verify_b2_read_task(
    session: Session,
    *,
    task: Task,
    handoff: OnlineHandoff,
    step: PlanStep,
    call_id: str,
    mode: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Recompute and verify full B2 read/preview task payload and hash."""
    _verify_task_base_identity(task=task, handoff=handoff, step=step)
    contract = resolve_task_contract(session, task)
    if (
        contract.tool_contract_id != step.tool_contract_id
        or contract.tool_contract_version != step.tool_contract_version
        or not tool_contract_hash_matches(
            contract.tool_contract_hash, step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "B2 task contract binding does not match plan step",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    task_scope = _canonical_b2_scope(
        task.resource_scope,
        expected_keys=_TASK_SCOPE_KEYS,
        field_name="task.resource_scope",
    )
    step_scope = _canonical_b2_scope(
        step.resource_scope, field_name="step.resource_scope"
    )
    if _scope_compare_hash(task_scope, field_name="task.resource_scope") != _scope_compare_hash(
        step_scope, field_name="step.resource_scope"
    ):
        raise TaskError(
            "resource_scope_denied",
            "B2 task resource_scope does not match plan step scope",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    raw_payload = task.payload
    if not isinstance(raw_payload, Mapping) or set(raw_payload.keys()) != _READ_PAYLOAD_KEYS:
        raise TaskError(
            "payload_hash_mismatch",
            "B2 read task payload schema is invalid",
            context={"task_id": task.task_id},
        )
    expected_cap = f"{step.tool_contract_id}@{step.tool_contract_version}"
    upstream_version = raw_payload.get("upstream_version")
    if upstream_version is not None and (
        not isinstance(upstream_version, str) or not upstream_version.strip()
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 read task upstream_version is invalid",
            context={"task_id": task.task_id},
        )
    raw_args, business_args, _ps = _extract_and_check_args(
        raw_payload.get("arguments"),
        expected_template=step.argument_template,
        mode=mode,
    )
    if (
        raw_payload.get("tool_name") != step.action_id
        or raw_payload.get("capability") != expected_cap
        or raw_payload.get("call_id") != call_id
        or raw_payload.get("connector_id") != _B2_CONNECTOR_ID
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 read task payload fields do not match plan step or call_id",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    expected_payload = {
        "tool_name": step.action_id,
        "arguments": raw_args,
        "capability": expected_cap,
        "call_id": call_id,
        "connector_id": _B2_CONNECTOR_ID,
        "upstream_version": upstream_version,
    }
    expected_hash = _canonical_hash(expected_payload, field_name="payload_hash")
    actual_hash = _canonical_hash(dict(raw_payload), field_name="payload_hash")
    if actual_hash != expected_hash or task.payload_hash != expected_hash:
        raise TaskError(
            "payload_hash_mismatch",
            "B2 read task payload_hash mismatch",
            context={"task_id": task.task_id},
        )
    expected_evidence_ref = f"evidence:nextcloud:{call_id}"
    expected_goal = validate_goal(
        {
            "summary": f"Nextcloud read call {step.action_id} ({call_id})",
            "completion_criteria": [
                {
                    "criterion_id": _B2_READ_CRITERION_ID,
                    "type": "verifier_result",
                    "verifier": {
                        "verifier_id": _B2_VERIFIER_ID,
                        "version": _B2_VERIFIER_VERSION,
                    },
                    "expected": "passed",
                    "evidence_ref": expected_evidence_ref,
                }
            ],
            "out_of_scope": [
                "Direct upstream MCP access bypassing AgentMgr",
                "Write operations",
            ],
        }
    )
    if (
        _canonical_hash(dict(task.goal or {}), field_name="goal")
        != _canonical_hash(expected_goal, field_name="goal")
        or task.idempotency_key != f"idem_nc_{call_id}"
        or task.client_task_ref != call_id
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 read task goal or correlation identifiers do not match call_id",
            context={"task_id": task.task_id},
        )
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if (
        result_doc.get("call_id") != call_id
        or result_doc.get("tool_name") != step.action_id
        or result_doc.get("capability") != expected_cap
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "B2 read task metadata does not match bound call",
            context={"task_id": task.task_id},
        )
    return raw_args, business_args, expected_hash


def _verify_b2_write_task(
    session: Session,
    *,
    task: Task,
    handoff: OnlineHandoff,
    step: PlanStep,
    operation: BusinessOperation,
    plan_state: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str | None, str]:
    """Recompute and verify complete B2 write task payload and hash."""
    _verify_task_base_identity(task=task, handoff=handoff, step=step)
    contract = resolve_task_contract(session, task)
    if (
        contract.tool_contract_id != step.tool_contract_id
        or contract.tool_contract_version != step.tool_contract_version
        or not tool_contract_hash_matches(
            contract.tool_contract_hash, step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "B2 write task contract binding does not match plan step",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    task_scope = _canonical_b2_scope(
        task.resource_scope,
        expected_keys=_TASK_SCOPE_KEYS,
        field_name="task.resource_scope",
    )
    step_scope = _canonical_b2_scope(
        step.resource_scope, field_name="step.resource_scope"
    )
    if _scope_compare_hash(task_scope, field_name="task.resource_scope") != _scope_compare_hash(
        step_scope, field_name="step.resource_scope"
    ):
        raise TaskError(
            "resource_scope_denied",
            "B2 write task resource_scope does not match plan step scope",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )

    # A sealed row is rebuilt from the caller's in-memory plan_state, so every
    # check below runs against the complete payload.
    raw_payload = unseal_payload(task, plan_state) if is_sealed(task) else task.payload
    if raw_payload is None or set(raw_payload.keys()) != _WRITE_PAYLOAD_KEYS:
        raise TaskError(
            "payload_hash_mismatch",
            "B2 write task payload schema is invalid",
            context={"task_id": task.task_id},
        )
    payload_scope = _canonical_b2_scope(
        raw_payload.get("resource_scope"),
        expected_keys=_B2_SCOPE_KEYS,
        field_name="payload.resource_scope",
    )
    if _scope_compare_hash(
        payload_scope, field_name="payload.resource_scope"
    ) != _scope_compare_hash(task_scope, field_name="task.resource_scope"):
        raise TaskError(
            "resource_scope_denied",
            "B2 write payload resource_scope does not match task scope",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    attempt_num = raw_payload.get("attempt")
    if not _is_positive_int(attempt_num):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 write task payload attempt must be a positive integer",
            context={"task_id": task.task_id},
        )
    expected_cap = f"{step.tool_contract_id}@{step.tool_contract_version}"
    raw_args, business_args, plan_state = _extract_and_check_args(
        raw_payload.get("arguments"),
        expected_template=step.argument_template,
        mode="write",
    )
    if (
        raw_payload.get("tool_name") != step.action_id
        or raw_payload.get("tool_name") != handoff.tool_name
        or raw_payload.get("capability") != expected_cap
        or raw_payload.get("confirm") is not True
        or raw_payload.get("plan_state") != plan_state
        or list(raw_payload.get("requested_capabilities") or ()) != [expected_cap]
        or raw_payload.get("execution_mode") != _B2_EXECUTION_MODE
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 write task payload fields do not match plan step",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )

    try:
        _cleaned, live_fp = canonical_operation_fingerprint(business_args)
    except PlanError as exc:
        raise TaskError(
            "payload_hash_mismatch",
            str(exc),
            context={"task_id": task.task_id, "reason": exc.reason_code},
        ) from exc
    if live_fp != step.operation_fingerprint or live_fp != operation.operation_fingerprint:
        raise TaskError(
            "payload_hash_mismatch",
            "B2 write business arguments fingerprint does not match business operation",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )

    content_digest = _canonical_hash(
        {
            "tool_name": step.action_id,
            "arguments": raw_args,
            "capability": expected_cap,
            "resource_scope": payload_scope,
        },
        field_name="content_digest",
    ).split(":", 1)[1]
    evidence_ref = f"evidence:nextcloud:write:{content_digest[:32]}-{attempt_num}"
    result_ref = f"result_{content_digest[:32]}-{attempt_num}"
    expected_goal = validate_goal(
        {
            "summary": (
                f"Nextcloud write call {step.action_id} (attempt {attempt_num})"
                if attempt_num > 1
                else f"Nextcloud write call {step.action_id}"
            ),
            "completion_criteria": [
                {
                    "criterion_id": _B2_WRITE_CRITERION_ID,
                    "type": "verifier_result",
                    "verifier": {
                        "verifier_id": _B2_VERIFIER_ID,
                        "version": _B2_VERIFIER_VERSION,
                    },
                    "expected": "passed",
                    "evidence_ref": evidence_ref,
                }
            ],
            "out_of_scope": ["Direct upstream MCP access bypassing AgentMgr"],
        }
    )
    expected_payload = {
        "tool_name": step.action_id,
        "capability": expected_cap,
        "confirm": True,
        "plan_state": plan_state,
        "arguments": raw_args,
        "goal": expected_goal,
        "resource_scope": payload_scope,
        "requested_capabilities": [expected_cap],
        "execution_mode": _B2_EXECUTION_MODE,
        "attempt": attempt_num,
    }
    expected_hash = _canonical_hash(expected_payload, field_name="payload_hash")
    actual_hash = _canonical_hash(dict(raw_payload), field_name="payload_hash")
    if (
        actual_hash != expected_hash
        or task.payload_hash != expected_hash
        or _canonical_hash(dict(task.goal or {}), field_name="goal")
        != _canonical_hash(expected_goal, field_name="goal")
        or _canonical_hash(dict(raw_payload["resource_scope"]), field_name="resource_scope")
        != _canonical_hash(payload_scope, field_name="resource_scope")
        or task.idempotency_key != f"idem_nc_w_{content_digest[:44]}_{attempt_num}"
        or task.client_task_ref != f"ncw_{content_digest[:24]}"
        or task.correlation_id != f"corr_{content_digest[:24]}"
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "B2 write task payload, hash, goal, or keys do not match canonical B2 plan",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if (
        result_doc.get("tool_name") != step.action_id
        or result_doc.get("capability") != expected_cap
        or result_doc.get("evidence_ref") != evidence_ref
        or result_doc.get("result_ref") != result_ref
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "B2 write task metadata does not match canonical B2 plan",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    return raw_args, business_args, plan_state, expected_hash


def _verify_preview_consistency(
    session: Session,
    *,
    handoff: OnlineHandoff,
    plan_state: str | None,
) -> datetime:
    if (
        not handoff.preview_task_id
        or not handoff.preview_call_id
        or not handoff.preview_hash
        or handoff.preview_expires_at is None
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff has not completed governed preview",
            context={"handoff_id": handoff.handoff_id},
        )
    # Unlocked fresh read avoids AB-BA locks across sibling Task rows.
    with session.no_autoflush:
        preview_row = session.execute(
            select(
                Task.company_id,
                Task.requester_principal_id,
                Task.state,
                Task.payload,
                Task.completed_at,
            )
            .where(Task.task_id == handoff.preview_task_id)
            .execution_options(populate_existing=True)
        ).one_or_none()
    if (
        preview_row is None
        or preview_row.company_id != handoff.company_id
        or preview_row.requester_principal_id != handoff.requester_principal_id
        or preview_row.state != "succeeded"
        or preview_row.completed_at is None
        or not isinstance(preview_row.payload, Mapping)
        or not isinstance(preview_row.payload.get("arguments"), Mapping)
    ):
        raise TaskError(
            "evidence_missing",
            "governed preview task is missing or not succeeded",
            context={"handoff_id": handoff.handoff_id},
        )
    recomputed = _compute_preview_hash(
        tool_name=handoff.tool_name,
        preview_args=preview_row.payload["arguments"],
        plan_state=plan_state,
        object_version=handoff.object_version,
    )
    if recomputed != handoff.preview_hash:
        raise TaskError(
            "payload_hash_mismatch",
            "write plan_state or arguments do not match governed preview hash",
            context={"handoff_id": handoff.handoff_id},
        )
    return _to_utc(preview_row.completed_at)


def _assert_post_preview_gates(
    session: Session,
    *,
    handoff: OnlineHandoff,
    task: Task,
    preview_completed_at: datetime,
) -> None:
    """Reject execution grants, approvals, or confirmations predating handoff/preview."""
    floor = max(_to_utc(handoff.created_at), preview_completed_at)
    if task.grant_id:
        bound_grant = session.scalar(
            select(ExecutionGrant)
            .where(ExecutionGrant.grant_id == task.grant_id)
            .execution_options(populate_existing=True)
        )
        if bound_grant is None or _to_utc(bound_grant.issued_at) < floor:
            raise TaskError(
                "task_guard_rejected",
                "write task execution grant is missing or predates handoff preview completion",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            )
    if task.approval_ref:
        if not isinstance(task.approval_ref, Mapping):
            raise TaskError(
                "task_guard_rejected",
                "write task approval reference is invalid",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            )
        decided_raw = task.approval_ref.get("decided_at")
        if not isinstance(decided_raw, str):
            raise TaskError(
                "task_guard_rejected",
                "write task approval decided_at timestamp is missing or invalid",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            )
        try:
            decided_at = _to_utc(
                datetime.fromisoformat(decided_raw.replace("Z", "+00:00"))
            )
        except ValueError as exc:
            raise TaskError(
                "task_guard_rejected",
                "write task approval decided_at timestamp is unparseable",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            ) from exc
        if decided_at < floor:
            raise TaskError(
                "task_guard_rejected",
                "write task approval predates handoff preview completion",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            )
    early_conf = session.scalar(
        select(TaskConfirmation.id)
        .where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.satisfied_at.is_not(None),
            TaskConfirmation.satisfied_at < floor,
        )
        .limit(1)
    )
    if early_conf is not None:
        raise TaskError(
            "task_guard_rejected",
            "write task confirmation predates handoff preview completion",
            context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
        )


# ---------------------------------------------------------------------------
# Locking & shared DB verification helpers
# ---------------------------------------------------------------------------


def _lock_plan_graph(
    session: Session, *, plan_row_id: int
) -> tuple[Plan, dict[int, PlanStep], dict[str, PlanStep], list[PlanStepTask]]:
    plan = session.scalar(
        select(Plan)
        .where(Plan.id == plan_row_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if plan is None:
        raise TaskError(
            "task_guard_rejected",
            "plan revision not found",
            context={"plan_row_id": plan_row_id},
        )
    steps = list(
        session.scalars(
            select(PlanStep)
            .where(PlanStep.plan_row_id == plan.id)
            .order_by(PlanStep.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    if len(steps) != int(plan.step_count):
        raise TaskError(
            "task_guard_rejected",
            "locked plan step count does not match plan definition",
            context={"plan_id": plan.plan_id, "revision": plan.revision},
        )
    bindings = list(
        session.scalars(
            select(PlanStepTask)
            .where(PlanStepTask.plan_row_id == plan.id)
            .order_by(PlanStepTask.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    return plan, {s.id: s for s in steps}, {s.step_id: s for s in steps}, bindings


#: ``HubRequest.normalized_input`` key marking a Hub-submitted A-Web relay request.
_RELAY_MARKER_KEY = "nextcloud_relay"


def is_relay_request(session: Session, *, request_id: int) -> bool:
    """Whether the request was submitted for the Hub A-Web relay."""
    normalized = session.scalar(
        select(HubRequest.normalized_input).where(HubRequest.id == request_id)
    )
    return isinstance(normalized, Mapping) and _RELAY_MARKER_KEY in normalized


def origin_auth_source(
    session: Session, *, request_id: int, company_id: int, employee_id: int
) -> dict[str, Any] | None:
    """Rebuild the secret-free authorization binding of the original request.

    Returns ``None`` only for requests with no recorded source that are not
    relay requests (pre-existing non-Hub B2 flows).  Liveness is not decided
    here; a missing source row yields a binding that fails verification.
    """
    peek = session.execute(
        select(HubRequest.source_token_id, HubRequest.source_channel_binding_id).where(
            HubRequest.id == request_id, HubRequest.company_id == company_id
        )
    ).one_or_none()
    token_id, binding_id = peek if peek is not None else (None, None)
    if token_id is None and binding_id is None:
        if peek is not None and not is_relay_request(session, request_id=request_id):
            return None
        raise TaskError(
            "identity_unverified",
            "original request has no bound authorization source",
            context={"reason": "request_auth_source_missing"},
        )
    if token_id is not None and binding_id is not None:
        raise TaskError(
            "identity_unverified",
            "original request has ambiguous authorization sources",
            context={"reason": "request_auth_source_ambiguous"},
        )
    # The relay only ever carries governed writes, so it needs write scope.
    base: dict[str, Any] = {
        "company_id": company_id,
        "employee_id": employee_id,
        "required_scopes": ["hub.write"],
    }
    if token_id is not None:
        token = session.get(HubToken, token_id, populate_existing=True)
        return {
            **base,
            "source_kind": "hub_token",
            "token_id": int(token_id),
            "audience": "hub",
            "scopes": list(token.scopes) if token is not None else [],
        }
    binding = session.get(EmployeeChannelBinding, binding_id, populate_existing=True)
    return {
        **base,
        "source_kind": "channel_binding",
        "channel_binding_id": int(binding_id),
        "channel_type": binding.channel_type if binding is not None else "unknown",
        # Channel requests persist no scope snapshot; submission already
        # required write scope, and the binding itself is re-verified live.
        "scopes": ["hub.write"],
    }


def _verify_origin(
    session: Session,
    origin: Mapping[str, Any],
    *,
    company_id: int,
    employee_id: int,
    lock: bool,
    now: datetime | None,
) -> None:
    if lock:
        row = lock_auth_source_row(session, origin)
    elif origin["source_kind"] == "hub_token":
        row = session.get(HubToken, origin["token_id"], populate_existing=True)
    else:
        row = session.get(
            EmployeeChannelBinding,
            origin["channel_binding_id"],
            populate_existing=True,
        )
    verify_locked_auth_source(
        session,
        task_company_id=company_id,
        task_requester_employee_id=employee_id,
        auth_source=origin,
        locked_row=row,
        required_scopes=("hub.write",),
        now=now,
    )


def require_live_origin(
    session: Session,
    *,
    handoff_id: str,
    actor: GovernancePrincipal | None = None,
    now: datetime | None = None,
) -> None:
    """Relay gate: the handoff's original Hub authorization must still be live.

    Usable before an actor is known (preflight).  Takes no row locks, and
    raises :class:`TaskError` for a handoff without a recorded source.  It does
    not replace the locked recheck in :func:`lock_handoff`.
    """
    hid = _require_handoff_id(handoff_id)
    row = session.execute(
        select(
            OnlineHandoff.company_id,
            OnlineHandoff.request_id,
            OnlineHandoff.employee_id,
            OnlineHandoff.requester_principal_id,
        ).where(OnlineHandoff.handoff_id == hid)
    ).one_or_none()
    if row is None:
        raise TaskError(
            "task_not_found", "online handoff not found", context={"handoff_id": hid}
        )
    company_id, request_id, employee_id, requester = row
    if actor is not None:
        _require_actor(
            session,
            actor,
            company_id=company_id,
            expected_employee_id=employee_id,
            expected_principal_id=requester,
        )
    origin = origin_auth_source(
        session,
        request_id=request_id,
        company_id=company_id,
        employee_id=employee_id,
    )
    if origin is None:
        raise TaskError(
            "identity_unverified",
            "relay requires the original Hub authorization source",
            context={"reason": "request_auth_source_missing"},
        )
    _verify_origin(
        session,
        origin,
        company_id=company_id,
        employee_id=employee_id,
        lock=False,
        now=now,
    )


def _lock_auth_sources_for_tasks(
    session: Session,
    task_ids: Iterable[str | None],
    *,
    origin: Mapping[str, Any] | None = None,
) -> None:
    ids = sorted({tid for tid in task_ids if tid})
    if not ids and origin is None:
        return
    auth_docs: dict[tuple[str, int], dict[str, Any]] = {}
    origin_ident = auth_source_identity(origin)
    if origin_ident is not None and origin is not None:
        auth_docs[origin_ident] = dict(origin)
    with session.no_autoflush:
        for result_doc in session.scalars(
            select(Task.result)
            .where(Task.task_id.in_(ids))
            .execution_options(populate_existing=True)
        ):
            auth_doc = extract_task_auth_source(result_doc)
            ident = auth_source_identity(auth_doc)
            if ident is not None and auth_doc is not None:
                auth_docs.setdefault(ident, auth_doc)
    for ident in sorted(auth_docs):
        lock_auth_source_row(session, auth_docs[ident])


def _lock_handoff_graph(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff_id: str,
    allow_system_recovery: bool = False,
) -> tuple[
    OnlineHandoff,
    Plan,
    PlanStep,
    PlanStep,
    PlanStep | None,
    list[PlanStepTask],
    BusinessOperation,
    list[BusinessOperation],
]:
    hid = _require_handoff_id(handoff_id)
    with session.no_autoflush:
        peek = session.execute(
            select(
                OnlineHandoff.id,
                OnlineHandoff.company_id,
                OnlineHandoff.request_id,
                OnlineHandoff.plan_row_id,
                OnlineHandoff.plan_id,
                OnlineHandoff.revision,
                OnlineHandoff.step_row_id,
                OnlineHandoff.preview_step_row_id,
                OnlineHandoff.readback_step_row_id,
                OnlineHandoff.employee_id,
                OnlineHandoff.requester_principal_id,
                OnlineHandoff.operation_id,
            ).where(OnlineHandoff.handoff_id == hid)
        ).one_or_none()
    if peek is None:
        raise TaskError(
            "task_not_found",
            "online handoff not found",
            context={"handoff_id": hid},
        )
    (
        peek_id,
        peek_company_id,
        peek_request_id,
        peek_plan_row_id,
        peek_plan_id,
        peek_revision,
        peek_step_row_id,
        peek_preview_step_row_id,
        peek_readback_step_row_id,
        peek_employee_id,
        peek_requester,
        peek_operation_id,
    ) = peek

    # Lock order: Plan -> PlanStep (id ASC) -> PlanStepTask (id ASC) -> OnlineHandoff
    plan, steps_by_id, _steps_by_key, bindings = _lock_plan_graph(
        session, plan_row_id=peek_plan_row_id
    )
    handoff = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.handoff_id == hid)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if handoff is None:
        raise TaskError(
            "task_not_found",
            "online handoff disappeared",
            context={"handoff_id": hid},
        )
    # Re-check only immutable graph identity fields; mutable task pointers are
    # protected by the locks held above and evaluated fresh for idempotency.
    if (
        handoff.id != peek_id
        or handoff.company_id != peek_company_id
        or handoff.request_id != peek_request_id
        or handoff.plan_row_id != peek_plan_row_id
        or handoff.plan_id != peek_plan_id
        or handoff.revision != peek_revision
        or handoff.step_row_id != peek_step_row_id
        or handoff.preview_step_row_id != peek_preview_step_row_id
        or handoff.readback_step_row_id != peek_readback_step_row_id
        or handoff.employee_id != peek_employee_id
        or handoff.requester_principal_id != peek_requester
        or handoff.operation_id != peek_operation_id
    ):
        raise TaskError(
            "task_state_revision_conflict",
            "online handoff changed concurrently; retry transaction",
            context={"handoff_id": hid},
        )

    write_step = steps_by_id.get(handoff.step_row_id)
    preview_step = steps_by_id.get(handoff.preview_step_row_id)
    readback_step = (
        steps_by_id.get(handoff.readback_step_row_id)
        if handoff.readback_step_row_id is not None
        else None
    )
    if write_step is None or preview_step is None or (
        handoff.readback_step_row_id is not None and readback_step is None
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff steps missing from plan revision",
            context={"handoff_id": hid},
        )

    # Lock BusinessOperation scope (including parent).
    try:
        operation, siblings, _parent = lock_business_operation_scope(
            session,
            company_id=plan.company_id,
            operation_id=handoff.operation_id,
            include_parent=True,
        )
    except PlanError as exc:
        raise TaskError(
            "grant_scope_mismatch",
            str(exc),
            context={"handoff_id": hid, "reason": exc.reason_code},
        ) from exc

    # Lock AuthorizationSource rows before callers acquire Task/TaskLease locks.
    step_row_ids = {write_step.id, preview_step.id}
    if readback_step is not None:
        step_row_ids.add(readback_step.id)
    relevant_task_ids: list[str | None] = [
        handoff.preview_task_id,
        handoff.task_id,
        handoff.readback_task_id,
        *(b.task_id for b in bindings if b.step_row_id in step_row_ids and b.binding_status == "active"),
    ]
    try:
        origin = origin_auth_source(
            session,
            request_id=handoff.request_id,
            company_id=handoff.company_id,
            employee_id=handoff.employee_id,
        )
    except TaskError:
        # Late settlement and safe close must still work; ``lock_handoff``
        # raises the same error before any phase that can send.
        origin = None
    _lock_auth_sources_for_tasks(session, relevant_task_ids, origin=origin)

    _require_actor(
        session,
        actor,
        company_id=plan.company_id,
        expected_employee_id=handoff.employee_id,
        expected_principal_id=handoff.requester_principal_id,
        allow_system_recovery=allow_system_recovery,
    )
    _verify_handoff_intent_integrity(
        handoff=handoff,
        plan=plan,
        write_step=write_step,
        preview_step=preview_step,
        readback_step=readback_step,
    )
    return handoff, plan, write_step, preview_step, readback_step, bindings, operation, siblings


def _ensure_step_task_binding(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task_id: str,
    timestamp: datetime,
    replaces_binding_id: int | None = None,
) -> PlanStepTask:
    existing_for_task = session.scalar(
        select(PlanStepTask)
        .where(PlanStepTask.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    if existing_for_task is not None:
        if (
            existing_for_task.binding_status == "active"
            and existing_for_task.step_row_id == step.id
            and existing_for_task.plan_row_id == plan.id
            and existing_for_task.company_id == plan.company_id
            and existing_for_task.request_id == plan.request_id
            and existing_for_task.call_role == step.call_role
        ):
            return existing_for_task
        raise TaskError(
            "task_idempotency_conflict",
            "task is already bound to a different step or inactive binding",
            context={"task_id": task_id, "step_id": step.step_id},
        )
    active_for_step = session.scalar(
        select(PlanStepTask)
        .where(
            PlanStepTask.step_row_id == step.id,
            PlanStepTask.binding_status == "active",
        )
        .execution_options(populate_existing=True)
    )
    if active_for_step is not None:
        raise TaskError(
            "task_idempotency_conflict",
            "plan step already has an active bound task",
            context={"step_id": step.step_id, "existing_task_id": active_for_step.task_id},
        )
    binding = PlanStepTask(
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task_id,
        call_role=step.call_role,
        binding_status="active",
        replaces_binding_id=replaces_binding_id,
        bound_at=timestamp,
        created_at=timestamp,
        updated_at=timestamp,
    )
    session.add(binding)
    session.flush()
    return binding


def _assert_task_not_in_other_handoff(
    session: Session, *, task_id: str, handoff_id: str
) -> None:
    other = session.scalar(
        select(OnlineHandoff.handoff_id)
        .where(
            OnlineHandoff.handoff_id != handoff_id,
            or_(
                OnlineHandoff.preview_task_id == task_id,
                OnlineHandoff.task_id == task_id,
                OnlineHandoff.readback_task_id == task_id,
            ),
        )
        .limit(1)
    )
    if other is not None:
        raise TaskError(
            "task_idempotency_conflict",
            "task is already associated with another online handoff",
            context={"task_id": task_id, "other_handoff_id": other},
        )


def _check_grant_active(
    session: Session, *, task: Task, timestamp: datetime
) -> ExecutionGrant:
    if task.grant_status != "active" or not task.grant_id:
        raise TaskError(
            "grant_missing" if not task.grant_id else "grant_revoked",
            "task does not hold an active execution grant",
            context={"task_id": task.task_id, "grant_status": task.grant_status},
        )
    grant = session.scalar(
        select(ExecutionGrant)
        .where(ExecutionGrant.grant_id == task.grant_id)
        .execution_options(populate_existing=True)
    )
    if grant is None or grant.task_id != task.task_id or grant.company_id != task.company_id:
        raise TaskError(
            "grant_missing",
            "bound execution grant not found or mismatched",
            context={"task_id": task.task_id},
        )
    if grant.status != "active":
        raise TaskError(
            "grant_revoked" if grant.status == "revoked" else "grant_expired",
            "bound execution grant is not active",
            context={"task_id": task.task_id, "grant_status": grant.status},
        )
    if _to_utc(grant.expires_at) <= timestamp:
        raise TaskError(
            "grant_expired",
            "bound execution grant has expired",
            context={"task_id": task.task_id},
        )
    return grant


def _task_limit_decision(
    session: Session, *, handoff: OnlineHandoff, task: Task | None
) -> GovernanceDecisionRecord | None:
    """Return the decision if this write may outlive ``preview_expires_at``.

    Only approval-gated writes of requests marked for the Hub A-Web relay.
    Unmarked B2 handoffs and writes without approval keep the preview deadline.
    """
    if (
        task is None
        or not task.decision_id
        or not is_relay_request(session, request_id=handoff.request_id)
    ):
        return None
    record = session.scalar(
        select(GovernanceDecisionRecord)
        .where(GovernanceDecisionRecord.decision_id == task.decision_id)
        .execution_options(populate_existing=True)
    )
    if record is None or record.task_id != task.task_id:
        return None
    required = bool((record.constraints or {}).get("required_approval"))
    return record if required or task.approval_ref else None


def bound_send_deadline(session: Session, *, handoff: OnlineHandoff) -> datetime:
    """Latest time at which a ``BOUND`` handoff may still send its write.

    Normally ``preview_expires_at``.  Design 4.2: an approval-gated A-Web relay
    write waits by its task's own limits (plan runtime budget and deadline,
    task deadline, approval, grant and authorizing decision), with or without
    ``plan_state``: upstream documents no
    separate expiry for it, and a changed state is answered with a new plan.
    Every gate, hash and authorization check, including the confirmation's own
    expiry, still runs before the send.
    """
    if handoff.preview_expires_at is None:
        raise TaskError(
            "evidence_missing",
            "online handoff has not completed governed preview",
            context={"handoff_id": handoff.handoff_id},
        )
    task = session.scalar(select(Task).where(Task.task_id == handoff.task_id))
    record = _task_limit_decision(session, handoff=handoff, task=task)
    if record is None:
        return _to_utc(handoff.preview_expires_at)
    plan_deadline, runtime_budget = session.execute(
        select(Plan.deadline_at, Plan.budget_max_runtime_seconds).where(
            Plan.id == handoff.plan_row_id
        )
    ).one()
    # Same clock as assert_plan_ready: wall time since the first activation.
    activated_at = session.scalar(
        select(Plan.activated_at)
        .where(
            Plan.request_id == handoff.request_id,
            Plan.activated_at.is_not(None),
        )
        .order_by(Plan.activated_at)
        .limit(1)
    )
    if activated_at is None:
        return _to_utc(handoff.preview_expires_at)
    limits = [_to_utc(activated_at) + timedelta(seconds=int(runtime_budget))]
    # A needs_approval / needs_confirmation record authorizes nothing; its short
    # TTL does not limit the task.  The decision that queues the task does.
    if record.decision_type not in {"needs_approval", "needs_confirmation"}:
        limits.append(_to_utc(record.expires_at))
    limits.extend(_to_utc(v) for v in (task.due_at, plan_deadline) if v is not None)
    approval_expires = (task.approval_ref or {}).get("expires_at")
    if isinstance(approval_expires, str):
        limits.append(
            _to_utc(datetime.fromisoformat(approval_expires.replace("Z", "+00:00")))
        )
    if task.grant_id:
        grant_expires = session.scalar(
            select(ExecutionGrant.expires_at).where(
                ExecutionGrant.grant_id == task.grant_id
            )
        )
        if grant_expires is not None:
            limits.append(_to_utc(grant_expires))
    return min(limits)


def _check_write_gates(
    session: Session, *, task: Task, timestamp: datetime
) -> None:
    record = (
        session.scalar(
            select(GovernanceDecisionRecord)
            .where(GovernanceDecisionRecord.decision_id == task.decision_id)
            .execution_options(populate_existing=True)
        )
        if task.decision_id
        else None
    )
    if record is None or record.task_id != task.task_id:
        raise TaskError(
            "grant_missing",
            "write task is missing its governance decision record",
            context={"task_id": task.task_id},
        )
    if _to_utc(record.expires_at) <= timestamp:
        raise TaskError(
            "decision_revision_stale",
            "write task governance decision has expired",
            context={"task_id": task.task_id},
        )
    constraints = dict(record.constraints or {})
    approval_required = bool(constraints.get("required_approval")) or bool(task.approval_ref)
    confirmation_required = bool(constraints.get("required_confirmation")) or bool(
        task.confirmation_ref
    )

    live_approval: dict[str, Any] | None = None
    live_confirmation: dict[str, Any] | None = None
    if approval_required:
        live_approval = _live_approval_ref(task, now=timestamp)
        if live_approval is None:
            raise TaskError(
                "approval_missing",
                "BOUND write requires a valid, unexpired approval",
                context={"task_id": task.task_id},
            )
    if confirmation_required:
        live_confirmation = _live_confirmation_ref(session, task, now=timestamp)
        if live_confirmation is None:
            raise TaskError(
                "confirmation_missing",
                "BOUND write requires a valid, unexpired, unconsumed confirmation",
                context={"task_id": task.task_id},
            )
        ch_binding = live_confirmation.get("channel_binding")
        if isinstance(ch_binding, Mapping) and ch_binding.get("channel") is not None:
            actual_channel = (task.sla or {}).get("confirmation_channel")
            if actual_channel != ch_binding.get("channel"):
                raise TaskError(
                    "task_confirmation_channel_mismatch",
                    "confirmation channel binding does not match task SLA channel",
                    context={"task_id": task.task_id},
                )
    if live_approval is not None and live_confirmation is not None:
        gate_order = _task_dual_gate_order(session, task)
        if gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM:
            appr_raw = live_approval.get("decided_at")
            conf_raw = live_confirmation.get("satisfied_at")
            if not isinstance(appr_raw, str) or not isinstance(conf_raw, str):
                raise TaskError(
                    "confirmation_missing",
                    "dual-gate timestamps missing for approve_then_confirm",
                    context={"task_id": task.task_id},
                )
            appr_dt = _to_utc(datetime.fromisoformat(appr_raw.replace("Z", "+00:00")))
            conf_dt = _to_utc(datetime.fromisoformat(conf_raw.replace("Z", "+00:00")))
            if conf_dt < appr_dt:
                raise TaskError(
                    "confirmation_missing",
                    "pre-approval confirmation cannot authorize approve_then_confirm write",
                    context={"task_id": task.task_id},
                )


def _verify_succeeded_b2_call(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
    call_id: str,
) -> list[str]:
    if task.company_id != plan.company_id or task.requester_principal_id != plan.requester_principal_id:
        raise TaskError(
            "grant_scope_mismatch",
            "task identity does not match plan",
            context={"task_id": task.task_id},
        )
    if task.state != "succeeded" or task.attempt < 1:
        raise TaskError(
            "evidence_missing",
            "task has not succeeded with an executed attempt",
            context={"task_id": task.task_id, "state": task.state},
        )
    binding = session.scalar(
        select(PlanStepTask)
        .where(
            PlanStepTask.task_id == task.task_id,
            PlanStepTask.step_row_id == step.id,
        )
        .execution_options(populate_existing=True)
    )
    if (
        binding is None
        or binding.binding_status != "active"
        or binding.call_role != step.call_role
        or binding.company_id != plan.company_id
        or binding.request_id != plan.request_id
        or binding.plan_row_id != plan.id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task is not actively bound to the expected plan step",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )
    ledger = session.scalar(
        select(PlanBudgetLedger)
        .where(PlanBudgetLedger.call_id == call_id)
        .execution_options(populate_existing=True)
    )
    if (
        ledger is None
        or ledger.company_id != plan.company_id
        or ledger.request_id != plan.request_id
        or ledger.plan_row_id != plan.id
        or ledger.plan_id != plan.plan_id
        or ledger.revision != plan.revision
        or ledger.step_row_id != step.id
        or ledger.step_id != step.step_id
        or ledger.task_id != task.task_id
        or ledger.call_role != step.call_role
        or ledger.attempt != task.attempt
    ):
        raise TaskError(
            "evidence_missing",
            "call_id is missing or mismatched in plan_budget_ledger",
            context={"task_id": task.task_id, "call_id": call_id},
        )
    attempt = session.scalar(
        select(TaskAttempt)
        .where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == task.attempt,
        )
        .execution_options(populate_existing=True)
    )
    if (
        attempt is None
        or attempt.state != "succeeded"
        or attempt.ended_at is None
        or not attempt.stop_confirmed
        or attempt.call_id != call_id
        or not attempt.result_ref
    ):
        raise TaskError(
            "evidence_missing",
            "succeeded TaskAttempt matching call_id is missing",
            context={"task_id": task.task_id, "call_id": call_id},
        )
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    verification_doc = result_doc.get("verification")
    if (
        result_doc.get("boundary") != _B2_BOUNDARY
        or result_doc.get("outcome") != "passed"
        or result_doc.get("all_criteria_passed") is not True
        or result_doc.get("is_test_double") is True
        or result_doc.get("result_ref") != attempt.result_ref
        or not isinstance(verification_doc, Mapping)
        or verification_doc.get("result") != "passed"
        or verification_doc.get("verifier_id") != _B2_VERIFIER_ID
    ):
        raise TaskError(
            "evidence_missing",
            "task does not carry verified passed B2 evidence",
            context={"task_id": task.task_id, "call_id": call_id},
        )
    ver_refs = verification_doc.get("evidence_refs")
    att_refs = attempt.evidence_refs
    if (
        not isinstance(ver_refs, list)
        or not ver_refs
        or not isinstance(att_refs, list)
        or not att_refs
        or not all(isinstance(r, str) and r.strip() for r in ver_refs)
        or any(r.lower().startswith(_TEST_DOUBLE_EVIDENCE_PREFIX) for r in ver_refs)
        or any(r not in att_refs for r in ver_refs)
    ):
        raise TaskError(
            "evidence_missing",
            "verification evidence_refs missing or rejected",
            context={"task_id": task.task_id, "call_id": call_id},
        )
    return list(dict.fromkeys(ver_refs))


_ARCHIVE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_ARCHIVE_OBJECT_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+~=/-]{0,255}$")
_ARCHIVE_CONTENT_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ARCHIVE_WRITE_EVIDENCE_RE = re.compile(
    r"^evidence:nextcloud:write:(?P<digest>[0-9a-f]{32})-(?P<attempt>[1-9][0-9]*)$"
)

# Explicit versioned contracts for the synthetic archive independence boundary.
# Production Nextcloud MCP v1.4.0 has no strong read-back identity/version/digest
# capability, so archive-output handoffs fail closed unless the published
# capability and runtime connector explicitly opt into this versioned verifier.
ARCHIVE_VERIFICATION_CONTRACT_V1 = "agentmgr.nextcloud.archive-verification.v1"
ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1 = "synthetic_versioned_verifier_v1"
_ARCHIVE_WRITE_CONTRACT_ID = "nextcloud.files.create"
_ARCHIVE_WRITE_CONTRACT_VERSION = "1.4.0"
_ARCHIVE_UPLOAD_DOCUMENT_KEYS = frozenset(
    {
        "verification_contract",
        "evidence_source",
        "intent_hash",
        "directory",
        "file_path",
        "object_version",
        "content_sha256",
    }
)
_ARCHIVE_READBACK_PROOF_KEYS = frozenset(
    {
        "call_id",
        "contract",
        "source",
        "file_id",
        "file_path",
        "object_version",
        "content_sha256",
    }
)


@dataclass(frozen=True)
class RemoteReadbackOutcome:
    '''Structural remote read-back response at the app.plans boundary.

    The integration layer converts its normalized connector outcome into
    this trusted shape before calling the fact bridge; app.plans never
    imports connector modules (P4-3 / QA layering rule).
    '''

    is_error: bool
    content: tuple[Mapping[str, Any], ...] = ()
    structured_content: Mapping[str, Any] | None = None


def _canonical_archive_directory(value: Any) -> str:
    """Return one canonical absolute POSIX archive directory or fail closed."""
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or not value.startswith("/")
        or value.startswith("//")
        or len(value) > 1024
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise TaskError(
            "required_input_missing",
            "archive directory must be a canonical absolute path",
            context={"reason": "archive_directory_invalid"},
        )
    if value != "/" and value.endswith("/"):
        raise TaskError(
            "required_input_missing",
            "archive directory must not have a trailing separator",
            context={"reason": "archive_directory_invalid"},
        )
    parts = value.split("/")[1:]
    if any(part in {"", ".", ".."} for part in parts):
        raise TaskError(
            "required_input_missing",
            "archive directory must not contain traversal or empty segments",
            context={"reason": "archive_directory_invalid"},
        )
    normalized = posixpath.normpath(value)
    if normalized != value:
        raise TaskError(
            "required_input_missing",
            "archive directory is not normalized",
            context={"reason": "archive_directory_invalid"},
        )
    return normalized


def _canonical_archive_file_path(value: Any) -> str:
    """Return one canonical absolute POSIX file path or fail closed."""
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or not value.startswith("/")
        or value.startswith("//")
        or value.endswith("/")
        or len(value) > 2048
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise TaskError(
            "evidence_missing",
            "archive file path must be a canonical absolute path",
            context={"reason": "archive_file_path_invalid"},
        )
    parts = value.split("/")[1:]
    if len(parts) < 2 or any(
        not part or part in {".", ".."} or len(part.encode("utf-8")) > 255
        for part in parts
    ):
        raise TaskError(
            "evidence_missing",
            "archive file path must contain canonical non-empty segments",
            context={"reason": "archive_file_path_invalid"},
        )
    if posixpath.normpath(value) != value:
        raise TaskError(
            "evidence_missing",
            "archive file path is not normalized",
            context={"reason": "archive_file_path_invalid"},
        )
    return value


def _archive_locked_target(write_template: Mapping[str, Any]) -> tuple[str, str]:
    """Derive the expected directory and full file path from locked write args."""
    directory = _canonical_archive_directory(write_template.get("path"))
    filename = write_template.get("invoice_file")
    if (
        not isinstance(filename, str)
        or not filename
        or filename != filename.strip()
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or len(filename.encode("utf-8")) > 255
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in filename)
    ):
        raise TaskError(
            "required_input_missing",
            "archive write intent must lock a safe invoice filename",
            context={"field": "invoice_file", "reason": "archive_filename_invalid"},
        )
    file_path = f"/{filename}" if directory == "/" else f"{directory}/{filename}"
    return directory, _canonical_archive_file_path(file_path)


def _validate_archive_upload_evidence(
    raw: Any,
    *,
    write_template: Mapping[str, Any],
    intent_hash: str,
    object_version: str,
) -> dict[str, Any]:
    """Validate upload evidence locked before dispatch against the write intent."""
    if not isinstance(raw, Mapping) or set(raw.keys()) != _ARCHIVE_UPLOAD_DOCUMENT_KEYS:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence has an invalid shape",
            context={"reason": "archive_upload_evidence_invalid"},
        )
    directory, expected_file_path = _archive_locked_target(write_template)
    if (
        raw.get("verification_contract") != ARCHIVE_VERIFICATION_CONTRACT_V1
        or raw.get("evidence_source") != ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence lacks the exact synthetic verifier contract",
            context={"reason": "archive_upload_evidence_contract_invalid"},
        )
    if (
        not isinstance(intent_hash, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(intent_hash) is None
        or raw.get("intent_hash") != intent_hash
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence is not bound to the locked write intent",
            context={"reason": "archive_write_intent_mismatch"},
        )
    if raw.get("directory") != directory or raw.get("file_path") != expected_file_path:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence path does not match the locked write intent",
            context={"reason": "archive_file_path_mismatch"},
        )
    if (
        not isinstance(object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(object_version) is None
        or raw.get("object_version") != object_version
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence object version does not match the handoff",
            context={"reason": "archive_object_version_mismatch"},
        )
    content_sha256 = raw.get("content_sha256")
    if (
        not isinstance(content_sha256, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(content_sha256) is None
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence content digest is invalid",
            context={"reason": "archive_content_digest_invalid"},
        )
    return dict(raw)


def validate_archive_readback_fact(
    raw: Any,
    *,
    write_template: Mapping[str, Any],
    upload_document: Mapping[str, Any],
    intent_hash: str,
    object_version: str,
    readback_call_id: str,
) -> dict[str, Any]:
    """Verify read-back facts against the locked intent and upload evidence."""
    upload = _validate_archive_upload_evidence(
        upload_document,
        write_template=write_template,
        intent_hash=intent_hash,
        object_version=object_version,
    )
    if (
        not isinstance(raw, Mapping)
        or set(raw.keys()) != _ARCHIVE_READBACK_PROOF_KEYS
        or raw.get("call_id") != readback_call_id
        or raw.get("contract") != ARCHIVE_VERIFICATION_CONTRACT_V1
        or raw.get("source") != ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    ):
        raise TaskError(
            "evidence_missing",
            "archive read-back proof is missing or not bound to the synthetic verifier",
            context={"reason": "readback_proof_invalid"},
        )
    file_id = raw.get("file_id")
    if not isinstance(file_id, str) or _ARCHIVE_FILE_ID_RE.fullmatch(file_id) is None:
        raise TaskError(
            "evidence_missing",
            "archive read-back file identity is invalid",
            context={"reason": "readback_file_id_invalid"},
        )
    file_path = _canonical_archive_file_path(raw.get("file_path"))
    if file_path != upload["file_path"]:
        raise TaskError(
            "evidence_missing",
            "archive read-back file path does not match the upload evidence",
            context={"reason": "archive_file_path_mismatch"},
        )
    if raw.get("object_version") != upload["object_version"]:
        raise TaskError(
            "evidence_missing",
            "archive read-back object version does not match the upload evidence",
            context={"reason": "archive_object_version_mismatch"},
        )
    if raw.get("content_sha256") != upload["content_sha256"]:
        raise TaskError(
            "evidence_missing",
            "archive read-back content digest does not match the upload evidence",
            context={"reason": "archive_content_digest_mismatch"},
        )
    return dict(raw)


def _extract_archive_readback_proof(
    outcome: RemoteReadbackOutcome,
) -> Mapping[str, Any]:
    """Read the explicit strong-proof envelope; never parse files_list entries."""
    if not isinstance(outcome.is_error, bool):
        raise TaskError(
            "evidence_missing",
            "read-back outcome shape is invalid",
            context={"reason": "readback_response_invalid"},
        )
    if outcome.is_error:
        raise TaskError(
            "evidence_missing",
            "read-back outcome reported an upstream error",
            context={"reason": "readback_remote_error"},
        )
    structured = outcome.structured_content
    if not isinstance(structured, Mapping):
        raise TaskError(
            "evidence_missing",
            "read-back outcome carries no synthetic verifier proof",
            context={"reason": "readback_proof_missing"},
        )
    proof = structured.get("archive_verification")
    if not isinstance(proof, Mapping):
        raise TaskError(
            "evidence_missing",
            "read-back outcome carries no strong archive proof",
            context={"reason": "readback_proof_missing"},
        )
    return proof


def _is_archive_output_step(step: PlanStep) -> bool:
    """Return whether this write step produces the governed archive file_id."""
    return (
        step.call_role == "primary_write"
        and tuple(step.allowed_output_fields or ()) == ("file_id",)
        and step.tool_contract_id == _ARCHIVE_WRITE_CONTRACT_ID
        and step.tool_contract_version == _ARCHIVE_WRITE_CONTRACT_VERSION
    )


def _verify_archive_output_capability(
    session: Session,
    *,
    write_step: PlanStep,
    readback_step: PlanStep | None,
) -> None:
    """Fail closed before preview/write unless the catalog declares the proof contract."""
    if not _is_archive_output_step(write_step):
        return
    if readback_step is None:
        raise TaskError(
            "tool_contract_mismatch",
            "archive output requires a governed read-back step",
            context={"step_id": write_step.step_id},
        )
    cap = session.scalar(
        select(DispatchCapability)
        .where(DispatchCapability.id == write_step.capability_id)
        .execution_options(populate_existing=True)
    )
    hooks = cap.hooks if cap is not None and isinstance(cap.hooks, Mapping) else None
    verification = (
        hooks.get("verification")
        if hooks is not None and isinstance(hooks.get("verification"), Mapping)
        else None
    )
    if (
        verification is None
        or verification.get("contract") != ARCHIVE_VERIFICATION_CONTRACT_V1
        or verification.get("source") != ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "archive output capability lacks the versioned strong-evidence verifier contract",
            context={
                "step_id": write_step.step_id,
                "reason": "archive_verification_unsupported",
            },
        )


def validate_archive_handoff_proof(
    session: Session,
    *,
    handoff: OnlineHandoff,
) -> str:
    """Independently validate locked upload evidence against actual read-back DB facts.

    This pure DB verifier never trusts read-back content as its own authority.
    It reloads the immutable write/read-back step templates and task results,
    then requires the read-back full path, object version, and content digest
    to equal both the locked write intent and the pre-write upload evidence.
    """
    if (
        not isinstance(handoff.task_id, str)
        or not handoff.task_id
        or not isinstance(handoff.intent_hash, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(handoff.intent_hash) is None
        or not isinstance(handoff.object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(handoff.object_version) is None
        or not isinstance(handoff.write_call_id, str)
        or not handoff.write_call_id
        or not isinstance(handoff.readback_call_id, str)
        or not handoff.readback_call_id
        or not isinstance(handoff.readback_task_id, str)
        or not handoff.readback_task_id
    ):
        raise TaskError(
            "evidence_missing",
            "archive handoff lacks bound intent, version, or call identifiers",
            context={"reason": "archive_handoff_binding_invalid"},
        )
    write_step = session.scalar(
        select(PlanStep)
        .where(
            PlanStep.id == handoff.step_row_id,
            PlanStep.company_id == handoff.company_id,
            PlanStep.request_id == handoff.request_id,
            PlanStep.plan_row_id == handoff.plan_row_id,
            PlanStep.plan_id == handoff.plan_id,
            PlanStep.revision == handoff.revision,
        )
        .execution_options(populate_existing=True)
    )
    readback_step = session.scalar(
        select(PlanStep)
        .where(
            PlanStep.id == handoff.readback_step_row_id,
            PlanStep.company_id == handoff.company_id,
            PlanStep.request_id == handoff.request_id,
            PlanStep.plan_row_id == handoff.plan_row_id,
            PlanStep.plan_id == handoff.plan_id,
            PlanStep.revision == handoff.revision,
        )
        .execution_options(populate_existing=True)
    )
    if (
        write_step is None
        or not _is_archive_output_step(write_step)
        or not isinstance(write_step.argument_template, Mapping)
        or readback_step is None
        or readback_step.call_role != "verify_readback"
        or readback_step.service_id != write_step.service_id
        or not isinstance(readback_step.argument_template, Mapping)
    ):
        raise TaskError(
            "evidence_missing",
            "archive handoff steps are missing or not archive-output bound",
            context={"reason": "archive_step_binding_invalid"},
        )
    directory, _expected_file_path = _archive_locked_target(
        write_step.argument_template
    )
    if readback_step.argument_template.get("path") != directory:
        raise TaskError(
            "evidence_missing",
            "read-back step directory does not match the locked write intent",
            context={"reason": "archive_directory_mismatch"},
        )
    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == handoff.task_id)
        .execution_options(populate_existing=True)
    )
    readback_task = session.scalar(
        select(Task)
        .where(Task.task_id == handoff.readback_task_id)
        .execution_options(populate_existing=True)
    )
    if (
        write_task is None
        or write_task.company_id != handoff.company_id
        or write_task.requester_principal_id != handoff.requester_principal_id
        or write_task.state != "succeeded"
        or write_task.attempt < 1
        or not isinstance(write_task.result, Mapping)
        or readback_task is None
        or readback_task.company_id != handoff.company_id
        or readback_task.requester_principal_id != handoff.requester_principal_id
        or readback_task.state != "succeeded"
        or readback_task.attempt < 1
        or not isinstance(readback_task.result, Mapping)
    ):
        raise TaskError(
            "evidence_missing",
            "archive write/read-back tasks are not succeeded governed tasks",
            context={"reason": "archive_task_state_invalid"},
        )
    write_binding = session.scalar(
        select(PlanStepTask).where(
            PlanStepTask.task_id == write_task.task_id,
            PlanStepTask.company_id == handoff.company_id,
            PlanStepTask.request_id == handoff.request_id,
            PlanStepTask.plan_row_id == handoff.plan_row_id,
            PlanStepTask.plan_id == handoff.plan_id,
            PlanStepTask.revision == handoff.revision,
            PlanStepTask.step_row_id == write_step.id,
            PlanStepTask.step_id == write_step.step_id,
            PlanStepTask.call_role == "primary_write",
            PlanStepTask.binding_status == "active",
        )
    )
    readback_binding = session.scalar(
        select(PlanStepTask).where(
            PlanStepTask.task_id == readback_task.task_id,
            PlanStepTask.company_id == handoff.company_id,
            PlanStepTask.request_id == handoff.request_id,
            PlanStepTask.plan_row_id == handoff.plan_row_id,
            PlanStepTask.plan_id == handoff.plan_id,
            PlanStepTask.revision == handoff.revision,
            PlanStepTask.step_row_id == readback_step.id,
            PlanStepTask.step_id == readback_step.step_id,
            PlanStepTask.call_role == "verify_readback",
            PlanStepTask.binding_status == "active",
        )
    )
    if write_binding is None or readback_binding is None:
        raise TaskError(
            "evidence_missing",
            "archive write/read-back tasks are not actively bound to their plan steps",
            context={"reason": "archive_task_binding_invalid"},
        )
    readback_result = readback_task.result
    readback_verification = readback_result.get("verification")
    if (
        readback_result.get("outcome") != "passed"
        or readback_result.get("all_criteria_passed") is not True
        or readback_result.get("is_test_double") is not False
        or not isinstance(readback_verification, Mapping)
        or readback_verification.get("result") != "passed"
        or readback_verification.get("verifier_id") != _B2_VERIFIER_ID
        or readback_verification.get("verifier_version") != _B2_VERIFIER_VERSION
    ):
        raise TaskError(
            "evidence_missing",
            "archive read-back task lacks verified B2 evidence",
            context={"reason": "archive_readback_verification_invalid"},
        )
    upload_document = write_task.result.get("archive_write_intent")
    expected_directory, expected_file_path = _archive_locked_target(
        write_step.argument_template
    )
    upload = _validate_archive_upload_evidence(
        upload_document,
        write_template=write_step.argument_template,
        intent_hash=handoff.intent_hash,
        object_version=handoff.object_version,
    )
    if upload["directory"] != expected_directory or upload["file_path"] != expected_file_path:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence does not match the locked write intent",
            context={"reason": "archive_file_path_mismatch"},
        )
    readback_fact = readback_result.get("readback_file")
    validated = validate_archive_readback_fact(
        readback_fact,
        write_template=write_step.argument_template,
        upload_document=upload,
        intent_hash=handoff.intent_hash,
        object_version=handoff.object_version,
        readback_call_id=handoff.readback_call_id,
    )
    return str(validated["file_id"])


def _task_execution_boundary(session: Session, task: Task) -> str | None:
    '''Execution boundary fact from the append-only task event history.

    complete_task never mirrors the boundary into the persisted result
    document; the authoritative record is the governed transition
    payload.
    '''
    boundaries: set[str] = set()
    events = session.scalars(
        select(TaskEvent)
        .where(
            TaskEvent.task_id == task.task_id,
            TaskEvent.event_type.in_((
                'execution.started',
                'execution.completed',
            )),
        )
        .order_by(TaskEvent.sequence.asc())
    )
    for row in events:
        payload = row.payload
        if isinstance(payload, Mapping) and isinstance(payload.get('boundary'), str):
            boundaries.add(payload['boundary'])
    if len(boundaries) != 1:
        return None
    return next(iter(boundaries))


def _matched_write_evidence_ref(
    result_doc: Mapping[str, Any],
    task: Task,
) -> str | None:
    '''Write evidence ref bound to the succeeded attempt, from real refs.

    complete_task persists evidence refs as a list; the bound write ref
    is the list entry whose digest and attempt match this attempt.
    '''
    refs = result_doc.get('evidence_refs')
    if not isinstance(refs, list):
        return None
    for ref in refs:
        if not isinstance(ref, str):
            continue
        match = _ARCHIVE_WRITE_EVIDENCE_RE.fullmatch(ref)
        if match is not None and int(match.group('attempt')) == task.attempt:
            return ref
    return None




def record_archive_readback_fact(
    session: Session,
    *,
    task: Task,
    call_id: str,
    outcome: RemoteReadbackOutcome,
    path: str,
    now: datetime | None = None,
) -> Task:
    """Record strong synthetic-verifier evidence on a succeeded read-back task.

    The verifier envelope is treated as an explicit versioned contract, never
    as a fabricated ``files_list`` field.  This function independently reloads
    the locked write intent and pre-write upload evidence, compares full path,
    object version, and content digest, and persists only the allowlisted
    proof (never raw upstream output or credentials).
    """
    if task.state != "succeeded" or task.attempt < 1:
        raise TaskError(
            "evidence_missing",
            "connector facts require a succeeded task with an attempt",
            context={"reason": "task_not_succeeded"},
        )
    ledger = session.scalar(
        select(PlanBudgetLedger)
        .where(PlanBudgetLedger.call_id == call_id)
        .execution_options(populate_existing=True)
    )
    if (
        ledger is None
        or ledger.company_id != task.company_id
        or ledger.task_id != task.task_id
        or ledger.attempt != task.attempt
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "read-back call_id is not billed for this task attempt",
            context={"reason": "ledger_call_binding_mismatch"},
        )
    attempt = session.scalar(
        select(TaskAttempt)
        .where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == task.attempt,
        )
        .execution_options(populate_existing=True)
    )
    if (
        attempt is None
        or attempt.state != "succeeded"
        or attempt.ended_at is None
        or not attempt.stop_confirmed
        or (attempt.call_id is not None and attempt.call_id != call_id)
    ):
        raise TaskError(
            "evidence_missing",
            "succeeded read-back TaskAttempt matching call_id is missing",
            context={"reason": "attempt_binding_mismatch"},
        )
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    verification = result_doc.get("verification")
    boundary = _task_execution_boundary(session, task)
    if (
        result_doc.get("outcome") != "passed"
        or result_doc.get("all_criteria_passed") is not True
        or boundary != _B2_BOUNDARY
        or not isinstance(verification, Mapping)
        or verification.get("result") != "passed"
        or verification.get("verifier_id") != _B2_VERIFIER_ID
        or verification.get("verifier_version") != _B2_VERIFIER_VERSION
    ):
        raise TaskError(
            "evidence_missing",
            "read-back task lacks verified passed B2 verification evidence",
            context={"reason": "verification_missing"},
        )
    proof = _extract_archive_readback_proof(outcome)
    if proof.get("file_path") != path:
        raise TaskError(
            "evidence_missing",
            "read-back path does not match the verified proof full path",
            context={"reason": "archive_file_path_mismatch"},
        )
    handoff = session.scalar(
        select(OnlineHandoff)
        .where(
            OnlineHandoff.company_id == task.company_id,
            OnlineHandoff.readback_task_id == task.task_id,
            OnlineHandoff.readback_call_id == call_id,
        )
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if handoff is None:
        raise TaskError(
            "evidence_missing",
            "read-back task is not bound to an online handoff",
            context={"reason": "readback_handoff_missing"},
        )
    persisted_fact = {"call_id": call_id, **dict(proof)}
    existing_fact = result_doc.get("readback_file")
    if existing_fact is not None:
        if not isinstance(existing_fact, Mapping) or dict(existing_fact) != persisted_fact:
            raise TaskError(
                "task_idempotency_conflict",
                "conflicting read-back archive proof already recorded",
                context={"reason": "readback_fact_conflict"},
            )
        validate_archive_handoff_proof(session, handoff=handoff)
        return task
    updated = dict(result_doc)
    updated["boundary"] = _B2_BOUNDARY
    updated["connector_id"] = _B2_CONNECTOR_ID
    updated["is_test_double"] = False
    updated["evidence_provenance"] = "real_upstream"
    updated["outcome_category"] = "VERIFIED"
    updated["readback_file"] = persisted_fact
    task.result = updated
    session.flush()
    # Re-load and compare against the pre-write upload evidence and locked
    # plan step, so a read-back proof can never be self-authoritative.
    validate_archive_handoff_proof(session, handoff=handoff)
    return task


def record_verified_write_execution_facts(
    session: Session,
    *,
    task: Task,
    call_id: str,
    now: datetime | None = None,
) -> Task:
    """Project verified B2 connector facts onto a settled handoff write task.

    Real connector bridge over DB facts only: the write task must carry its
    verified passed B2 verification record, the billed ledger call, the
    bound write evidence ref, and a COMPLETED handoff whose verified
    read-back task recorded the explicit synthetic verifier proof bound to
    the locked write intent and pre-write upload evidence.
    """
    if task.state != "succeeded" or task.attempt < 1:
        raise TaskError(
            "evidence_missing",
            "connector facts require a succeeded task with an attempt",
            context={"reason": "task_not_succeeded"},
        )
    ledger = session.scalar(
        select(PlanBudgetLedger)
        .where(PlanBudgetLedger.call_id == call_id)
        .execution_options(populate_existing=True)
    )
    if (
        ledger is None
        or ledger.company_id != task.company_id
        or ledger.task_id != task.task_id
        or ledger.attempt != task.attempt
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "write call_id is not billed for this task attempt",
            context={"reason": "ledger_call_binding_mismatch"},
        )
    attempt = session.scalar(
        select(TaskAttempt)
        .where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == task.attempt,
        )
        .execution_options(populate_existing=True)
    )
    if (
        attempt is None
        or attempt.state != "succeeded"
        or attempt.ended_at is None
        or not attempt.stop_confirmed
        or (attempt.call_id is not None and attempt.call_id != call_id)
    ):
        raise TaskError(
            "evidence_missing",
            "succeeded write TaskAttempt matching call_id is missing",
            context={"reason": "attempt_binding_mismatch"},
        )
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    verification = result_doc.get("verification")
    evidence_ref = _matched_write_evidence_ref(result_doc, task)
    if (
        result_doc.get("outcome") != "passed"
        or result_doc.get("all_criteria_passed") is not True
        or _task_execution_boundary(session, task) != _B2_BOUNDARY
        or not isinstance(verification, Mapping)
        or verification.get("result") != "passed"
        or verification.get("verifier_id") != _B2_VERIFIER_ID
        or verification.get("verifier_version") != _B2_VERIFIER_VERSION
        or evidence_ref is None
    ):
        raise TaskError(
            "evidence_missing",
            "write task lacks verified passed B2 verification evidence",
            context={"reason": "verification_missing"},
        )
    handoff = session.scalar(
        select(OnlineHandoff)
        .where(
            OnlineHandoff.company_id == task.company_id,
            OnlineHandoff.task_id == task.task_id,
            OnlineHandoff.write_call_id == call_id,
            OnlineHandoff.status == "COMPLETED",
            OnlineHandoff.readback_task_id.is_not(None),
            OnlineHandoff.readback_call_id.is_not(None),
        )
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if handoff is None:
        raise TaskError(
            "evidence_missing",
            "write connector facts require a completed handoff with attached read-back",
            context={"reason": "readback_not_verified"},
        )
    validate_archive_handoff_proof(session, handoff=handoff)
    if (
        result_doc.get("is_test_double") is False
        and result_doc.get("evidence_provenance") == "real_upstream"
        and result_doc.get("outcome_category") == "VERIFIED"
    ):
        return task
    updated = dict(result_doc)
    updated["is_test_double"] = False
    updated["evidence_provenance"] = "real_upstream"
    updated["outcome_category"] = "VERIFIED"
    task.result = updated
    session.flush()
    return task


def _merge_evidence_refs(existing: Any, new_refs: Iterable[str]) -> list[str]:
    merged = [str(r) for r in (existing or ()) if isinstance(r, str)]
    for ref in new_refs:
        if ref not in merged:
            merged.append(ref)
    return merged


def _assert_no_live_lease(session: Session, *, task_id: str) -> None:
    live = session.scalar(
        select(TaskLease.id)
        .where(TaskLease.task_id == task_id, TaskLease.released_at.is_(None))
        .limit(1)
    )
    if live is not None:
        raise TaskError(
            "task_lease_active",
            "task lease must be released before settling online handoff call",
            context={"task_id": task_id},
        )


def _assert_task_closeable(
    session: Session,
    *,
    task: Task,
    is_write_task: bool,
    operation: BusinessOperation,
) -> None:
    if is_write_task:
        if task.state in _UNCLOSEABLE_TASK_STATES:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "cannot close handoff while write task is in flight, unknown, or succeeded",
                context={"task_id": task.task_id, "state": task.state},
            )
    elif task.state in {
        "dispatched",
        "running",
        "verifying",
        "cancel_requested",
        "unknown",
    }:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff while a read task is in flight or unknown",
            context={"task_id": task.task_id, "state": task.state},
        )
    attempts = list(
        session.scalars(
            select(TaskAttempt)
            .where(TaskAttempt.task_id == task.task_id)
            .order_by(TaskAttempt.id.asc())
            .execution_options(populate_existing=True)
        ).all()
    )
    if any(
        att.ended_at is None
        or att.state in {"dispatched", "running", "verifying", "unknown"}
        for att in attempts
    ):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff with an open or unknown attempt",
            context={"task_id": task.task_id},
        )
    if not is_write_task:
        return

    if task.attempt >= 1:
        if (
            not task.stop_confirmed
            or not attempts
            or any(att.side_effect_conclusion != SIDE_EFFECT_NONE for att in attempts)
        ):
            raise TaskError(
                "task_active_attempt_unreconciled",
                "attempted write task lacks stop and NONE side-effect evidence",
                context={"task_id": task.task_id, "state": task.state},
            )
    elif task.state == "failed":
        if not task.stop_confirmed:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "failed write task lacks stop confirmation",
                context={"task_id": task.task_id},
            )

    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if any(bool(result_doc.get(key)) for key in _COMMITTED_RESULT_MARKERS):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff after call intent or checkout was issued",
            context={"task_id": task.task_id},
        )
    attempt_calls = result_doc.get("attempt_call_ids")
    if isinstance(attempt_calls, Mapping) and any(bool(v) for v in attempt_calls.values()):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff after a write call id was recorded",
            context={"task_id": task.task_id},
        )
    consumed_conf = session.scalar(
        select(TaskConfirmation.id)
        .where(
            TaskConfirmation.task_id == task.task_id,
            or_(
                TaskConfirmation.status == "consumed",
                TaskConfirmation.consumed_at.is_not(None),
                TaskConfirmation.consumed_by_call_id.is_not(None),
            ),
        )
        .limit(1)
    )
    if consumed_conf is not None:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff after confirmation was consumed",
            context={"task_id": task.task_id},
        )
    if task.grant_id:
        grant = session.scalar(
            select(ExecutionGrant)
            .where(ExecutionGrant.grant_id == task.grant_id)
            .execution_options(populate_existing=True)
        )
        if grant is not None:
            usage = grant.usage if isinstance(grant.usage, Mapping) else {}
            if (
                grant.status == "consumed"
                or grant.consumed_by_call_id is not None
                or int(usage.get("calls_consumed") or 0) > 0
                or int(usage.get("concurrent_calls") or 0) > 0
            ):
                raise TaskError(
                    "task_active_attempt_unreconciled",
                    "cannot close handoff after execution grant was used",
                    context={"task_id": task.task_id},
                )
    ledger_row = session.scalar(
        select(PlanBudgetLedger.id)
        .where(PlanBudgetLedger.task_id == task.task_id)
        .limit(1)
    )
    if ledger_row is not None:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff after write budget ledger entry exists",
            context={"task_id": task.task_id},
        )
    if operation.status in {"succeeded", "unknown", "compensated"} or (
        operation.status == "in_flight" and operation.active_writer_task_id != task.task_id
    ):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "business operation state forbids closing handoff",
            context={"task_id": task.task_id, "operation_status": operation.status},
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def create_handoff(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan_id: str,
    revision: int,
    step_id: str,
    preview_step_id: str,
    object_version: str,
    readback_step_id: str | None = None,
    ttl_seconds: int = DEFAULT_HANDOFF_TTL_SECONDS,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Create a short-lived ``PENDING`` online handoff anchored to ``intent_hash``."""
    _require_nonempty_str(plan_id, field_name="plan_id", max_len=68)
    if not _is_positive_int(revision):
        raise TaskError(
            "required_input_missing",
            "revision must be a positive integer",
            context={"field": "revision"},
        )
    _require_nonempty_str(step_id, field_name="step_id", max_len=64)
    _require_nonempty_str(preview_step_id, field_name="preview_step_id", max_len=64)
    obj_ver = _require_nonempty_str(object_version, field_name="object_version", max_len=255)
    if readback_step_id is not None:
        _require_nonempty_str(readback_step_id, field_name="readback_step_id", max_len=64)
    if (
        type(ttl_seconds) is not int
        or ttl_seconds < 1
        or ttl_seconds > MAX_HANDOFF_TTL_SECONDS
    ):
        raise TaskError(
            "required_input_missing",
            f"ttl_seconds must be between 1 and {MAX_HANDOFF_TTL_SECONDS}",
            context={"field": "ttl_seconds"},
        )
    if preview_step_id == step_id or (
        readback_step_id is not None and readback_step_id in {step_id, preview_step_id}
    ):
        raise TaskError(
            "task_guard_rejected",
            "write, preview, and readback step_ids must be distinct",
            context={"step_id": step_id},
        )

    timestamp = _utcnow(now)
    with session.no_autoflush:
        peek = session.execute(
            select(Plan.id, Plan.company_id).where(
                Plan.plan_id == plan_id,
                Plan.revision == revision,
            )
        ).one_or_none()
    if peek is None:
        raise TaskError(
            "task_not_found",
            "plan revision not found",
            context={"plan_id": plan_id, "revision": revision},
        )
    plan_row_id, peek_company_id = peek
    if actor is None or actor.company_id != peek_company_id:
        raise TaskError(
            "task_unauthorized_actor",
            "actor does not belong to plan company",
            context={"plan_id": plan_id},
        )

    # Lock order: Plan -> PlanStep (id ASC) -> PlanStepTask (id ASC) -> BusinessOperation
    plan, _steps_by_id, steps_by_key, bindings = _lock_plan_graph(
        session, plan_row_id=plan_row_id
    )
    employee_id = _require_actor(
        session,
        actor,
        company_id=plan.company_id,
        expected_employee_id=plan.requester_employee_id,
        expected_principal_id=plan.requester_principal_id,
    )
    if employee_id is None:
        raise TaskError(
            "identity_unverified",
            "online handoff requires a verified employee_id",
            context={"plan_id": plan.plan_id},
        )

    write_step = steps_by_key.get(step_id)
    preview_step = steps_by_key.get(preview_step_id)
    readback_step = (
        steps_by_key.get(readback_step_id) if readback_step_id is not None else None
    )
    if write_step is None or preview_step is None or (
        readback_step_id is not None and readback_step is None
    ):
        raise TaskError(
            "task_not_found",
            "referenced plan step not found in plan revision",
            context={"plan_id": plan.plan_id, "revision": plan.revision},
        )

    _validate_step_triplet(
        write_step=write_step,
        preview_step=preview_step,
        readback_step=readback_step,
    )
    assert_plan_ready(session, plan=plan, step=preview_step, now=timestamp)
    _verify_live_step_catalog(session, plan=plan, step=preview_step)
    _verify_live_step_catalog(session, plan=plan, step=write_step)
    if readback_step is not None:
        _verify_live_step_catalog(session, plan=plan, step=readback_step)
    # Archive file_id output must be backed by the explicit versioned synthetic
    # verifier contract published on the write capability.  Fail before any
    # handoff/preview/write side effect when the catalog lacks that capability.
    _verify_archive_output_capability(
        session,
        write_step=write_step,
        readback_step=readback_step,
    )

    step_row_ids = {write_step.id, preview_step.id}
    if readback_step is not None:
        step_row_ids.add(readback_step.id)
    if any(
        b.step_row_id in step_row_ids and b.binding_status == "active"
        for b in bindings
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "one or more handoff steps already have an active bound task",
            context={"plan_id": plan.plan_id, "step_id": write_step.step_id},
        )

    try:
        operation, siblings, _parent = lock_business_operation_scope(
            session,
            company_id=plan.company_id,
            operation_id=int(write_step.operation_id),  # validated non-null above
            include_parent=True,
        )
    except PlanError as exc:
        raise TaskError(
            "grant_scope_mismatch",
            str(exc),
            context={"step_id": write_step.step_id, "reason": exc.reason_code},
        ) from exc

    origin = origin_auth_source(
        session,
        request_id=plan.request_id,
        company_id=plan.company_id,
        employee_id=employee_id,
    )
    if origin is not None:
        _verify_origin(
            session,
            origin,
            company_id=plan.company_id,
            employee_id=employee_id,
            lock=True,
            now=timestamp,
        )

    if (
        operation.service_id != write_step.service_id
        or operation.operation_key != write_step.operation_key
        or operation.operation_fingerprint != write_step.operation_fingerprint
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "business operation does not match write step definition",
            context={"step_id": write_step.step_id},
        )
    if (
        operation.status not in {"open", "failed_no_side_effects"}
        or operation.active_writer_task_id is not None
    ):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "business operation is not open for a new online handoff",
            context={"operation_status": operation.status},
        )
    for sib in siblings:
        if sib.operation_fingerprint != operation.operation_fingerprint or sib.status in {
            "in_flight",
            "succeeded",
            "unknown",
            "superseded",
            "compensated",
        }:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "conflicting business operation exists on another service",
                context={"operation_id": sib.operation_id, "status": sib.status},
            )

    existing_live = session.scalar(
        select(OnlineHandoff.handoff_id)
        .where(
            OnlineHandoff.company_id == plan.company_id,
            or_(
                OnlineHandoff.step_row_id == write_step.id,
                OnlineHandoff.operation_id == operation.id,
            ),
            OnlineHandoff.status.in_(("PENDING", "BOUND", "COMPLETED")),
        )
        .limit(1)
    )
    if existing_live is not None:
        raise TaskError(
            "task_idempotency_conflict",
            "an active or completed online handoff already exists for this step or operation",
            context={"existing_handoff_id": existing_live},
        )

    intent_hash = _compute_intent_hash(
        plan=plan,
        write_step=write_step,
        preview_step=preview_step,
        readback_step=readback_step,
        employee_id=employee_id,
        operation_id=operation.id,
        object_version=obj_ver,
    )
    handoff = OnlineHandoff(
        handoff_id="hof_" + uuid.uuid4().hex,
        status="PENDING",
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        step_row_id=write_step.id,
        preview_step_row_id=preview_step.id,
        readback_step_row_id=readback_step.id if readback_step is not None else None,
        employee_id=employee_id,
        operation_id=operation.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=write_step.step_id,
        requester_principal_id=plan.requester_principal_id,
        tool_name=write_step.action_id,
        object_version=obj_ver,
        intent_hash=intent_hash,
        evidence_refs=[],
        created_at=timestamp,
        expires_at=timestamp + timedelta(seconds=ttl_seconds),
        updated_at=timestamp,
    )
    with session.begin_nested():
        session.add(handoff)
        session.flush()
    return handoff


def rejected_relay_handoff_ids(
    session: Session, *, request_id: int, company_id: int
) -> frozenset[str]:
    """Handoffs whose rejection terminated this failed relay request.

    Empty unless the relay request is failed and one of its write tasks is
    denied.  Read-only.
    """
    request = session.execute(
        select(HubRequest.status, HubRequest.normalized_input).where(
            HubRequest.id == request_id, HubRequest.company_id == company_id
        )
    ).one_or_none()
    if (
        request is None
        or request.status != "failed"
        or _RELAY_MARKER_KEY not in (request.normalized_input or {})
    ):
        return frozenset()
    return frozenset(
        session.scalars(
            select(OnlineHandoff.handoff_id)
            .join(Task, Task.task_id == OnlineHandoff.task_id)
            .where(
                OnlineHandoff.request_id == request_id,
                OnlineHandoff.company_id == company_id,
                Task.company_id == company_id,
                Task.state == "denied",
            )
        )
    )


def _refuse_send_after_rejection(session: Session, *, handoff_id: str) -> None:
    """Refuse a preview, bind or write once a rejection has failed the request.

    Any other failed request stays dispatchable, as in assert_plan_ready.
    Locks the request row before the plan graph (HubRequest -> Plan), so a
    concurrent rejection either commits first and is seen here, or waits until
    this transaction has committed.
    """
    peek = session.execute(
        select(OnlineHandoff.request_id, OnlineHandoff.company_id).where(
            OnlineHandoff.handoff_id == handoff_id
        )
    ).one_or_none()
    if peek is None:
        return  # The graph lock reports the missing handoff.
    request_id, company_id = peek
    session.execute(
        select(HubRequest.id)
        .where(HubRequest.id == request_id, HubRequest.company_id == company_id)
        .with_for_update(read=True, key_share=True)
    )
    if rejected_relay_handoff_ids(
        session, request_id=request_id, company_id=company_id
    ):
        raise TaskError(
            "task_terminal_state_immutable",
            "the request was terminated by a rejection",
            context={"handoff_id": handoff_id, "reason": "request_rejected"},
        )


def lock_handoff(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff_id: str,
    phase: str,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Lock ``Plan -> Steps -> Bindings -> OnlineHandoff -> BusinessOperation -> AuthSource``."""
    if phase not in HANDOFF_PHASES:
        raise TaskError(
            "required_input_missing",
            "phase must be one of preview/bind/write/readback/settle",
            context={"field": "phase"},
        )
    timestamp = _utcnow(now)
    if phase in {"preview", "bind", "write"}:
        _refuse_send_after_rejection(session, handoff_id=handoff_id)
    handoff, _plan, _ws, _ps, _rs, _bindings, _op, _sibs = _lock_handoff_graph(
        session,
        actor=actor,
        handoff_id=handoff_id,
        allow_system_recovery=(phase == "settle"),
    )
    if phase != "settle":
        # Late evidence is always accepted; every phase that precedes an
        # upstream send requires the original authorization to be live.
        origin = origin_auth_source(
            session,
            request_id=handoff.request_id,
            company_id=handoff.company_id,
            employee_id=handoff.employee_id,
        )
        if origin is not None:
            _verify_origin(
                session,
                origin,
                company_id=handoff.company_id,
                employee_id=handoff.employee_id,
                lock=True,
                now=timestamp,
            )
    if phase == "preview":
        if handoff.status != "PENDING":
            raise TaskError(
                "task_invalid_transition",
                "preview phase requires a PENDING online handoff",
                context={"handoff_id": handoff.handoff_id, "status": handoff.status},
            )
        if timestamp >= _to_utc(handoff.expires_at):
            raise TaskError(
                "grant_expired",
                "online handoff expired before preview completed",
                context={"handoff_id": handoff.handoff_id},
            )
    elif phase == "bind":
        if handoff.status not in {"PENDING", "BOUND"}:
            raise TaskError(
                "task_invalid_transition",
                "bind phase requires a PENDING or BOUND online handoff",
                context={"handoff_id": handoff.handoff_id, "status": handoff.status},
            )
        if handoff.status == "PENDING" and timestamp >= _to_utc(handoff.expires_at):
            raise TaskError(
                "grant_expired",
                "online handoff intent expired before binding",
                context={"handoff_id": handoff.handoff_id},
            )
    elif phase == "write":
        if (
            handoff.status != "BOUND"
            or not handoff.task_id
            or not handoff.payload_hash
            or not handoff.preview_hash
            or handoff.preview_expires_at is None
        ):
            raise TaskError(
                "task_invalid_transition",
                "write phase requires a BOUND online handoff with completed preview",
                context={"handoff_id": handoff.handoff_id, "status": handoff.status},
            )
        if timestamp >= bound_send_deadline(session, handoff=handoff):
            raise TaskError(
                "grant_expired",
                "online handoff preview has expired",
                context={"handoff_id": handoff.handoff_id},
            )
    elif phase == "readback":
        if (
            handoff.status != "BOUND"
            or handoff.readback_step_row_id is None
            or not handoff.task_id
            or not handoff.write_call_id
        ):
            raise TaskError(
                "task_invalid_transition",
                "readback phase requires a BOUND handoff with readback step and write call",
                context={"handoff_id": handoff.handoff_id, "status": handoff.status},
            )
    # phase == "settle": accepts late evidence regardless of expiry/status.
    return handoff


def _archive_readback_marked(task: Task) -> bool:
    result = task.result if isinstance(task.result, Mapping) else {}
    return result.get(_ARCHIVE_READBACK_RESULT_KEY) is True


def _recover_archive_readback_task(
    session: Session,
    *,
    handoff: OnlineHandoff,
    write_step: PlanStep,
    prior_task: Task,
    now: datetime,
) -> Task:
    """Close an abandoned archive readback attempt under a recovery lease.

    Archive readback has no external write side effect.  It is safe to settle
    an expired/lost attempt as failed only when both the governed archive write
    step and the flag persisted at preparation are present.  Legacy B2
    readbacks never carry that flag and keep their existing contract.
    """
    if (
        not _archive_readback_marked(prior_task)
        or not _is_archive_output_step(write_step)
    ):
        raise TaskError(
            "task_idempotency_conflict",
            "prior readback task is not eligible for archive recovery",
            context={
                "handoff_id": handoff.handoff_id,
                "prior_readback_task_id": prior_task.task_id,
            },
        )
    if prior_task.state not in _ARCHIVE_READBACK_RECOVERY_STATES:
        raise TaskError(
            "task_idempotency_conflict",
            "prior archive readback task is not in a recoverable state",
            context={
                "handoff_id": handoff.handoff_id,
                "prior_readback_task_id": prior_task.task_id,
                "state": prior_task.state,
            },
        )
    if prior_task.attempt < 1:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "archive readback recovery requires an opened attempt",
            context={"task_id": prior_task.task_id},
        )

    # Task is already locked by attach_read.  Lock its lease and attempt only
    # after the full Plan -> Step -> BusinessOperation -> AuthSource -> Task
    # chain held by _lock_handoff_graph.
    current_lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == prior_task.task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if current_lease is not None and _to_utc(current_lease.lease_expires_at) > now:
        raise TaskError(
            "task_idempotency_conflict",
            "prior readback task still holds a live lease",
            context={
                "handoff_id": handoff.handoff_id,
                "prior_readback_task_id": prior_task.task_id,
            },
        )
    open_attempts = list(
        session.scalars(
            select(TaskAttempt)
            .where(
                TaskAttempt.task_id == prior_task.task_id,
                TaskAttempt.ended_at.is_(None),
            )
            .order_by(TaskAttempt.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    if (
        len(open_attempts) != 1
        or open_attempts[0].attempt_number != prior_task.attempt
    ):
        raise TaskError(
            "task_active_attempt_unreconciled",
            "archive readback recovery requires the current open attempt",
            context={
                "task_id": prior_task.task_id,
                "attempt": prior_task.attempt,
            },
        )

    recovery_actor = system_recovery_principal(handoff.company_id)
    recovery_lease = acquire_recovery_lease(
        session,
        task_id=prior_task.task_id,
        actor=recovery_actor,
        now=now,
    )
    current = session.scalar(
        select(Task)
        .where(Task.task_id == prior_task.task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if current is None:
        raise TaskError(
            "task_not_found",
            "prior archive readback task disappeared during recovery",
            context={"task_id": prior_task.task_id},
        )
    if current.state not in _ARCHIVE_READBACK_RECOVERY_STATES:
        raise TaskError(
            "task_idempotency_conflict",
            "prior archive readback task changed to an unrecoverable state",
            context={
                "handoff_id": handoff.handoff_id,
                "prior_readback_task_id": prior_task.task_id,
                "state": current.state,
            },
        )
    if current.state in _ARCHIVE_READBACK_LOST_STATES:
        record_attempt_result(
            session,
            task_id=current.task_id,
            actor=recovery_actor,
            outcome="lost",
            evidence_refs=(_EVIDENCE_ARCHIVE_READBACK_LOST,),
            worker_id=recovery_lease.worker_id,
            fencing_token=recovery_lease.fencing_token,
            now=now,
        )
        current = session.scalar(
            select(Task)
            .where(Task.task_id == prior_task.task_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if current is None:
            raise TaskError(
                "task_not_found",
                "prior archive readback task disappeared during reconciliation",
                context={"task_id": prior_task.task_id},
            )

    attempt = open_attempts[0]
    reconciled = reconcile_task(
        session,
        task_id=current.task_id,
        actor=recovery_actor,
        outcome="failed",
        evidence_refs=(_EVIDENCE_ARCHIVE_READBACK_RECOVERY,),
        stop_confirmed=True,
        side_effect_conclusion=SIDE_EFFECT_NONE,
        side_effect_evidence_refs=(_EVIDENCE_ARCHIVE_READBACK_RECOVERY,),
        call_id=attempt.call_id,
        attempt_number=attempt.attempt_number,
        operation_key=write_step.operation_key,
        operation_fingerprint=write_step.operation_fingerprint,
        worker_id=recovery_lease.worker_id,
        fencing_token=recovery_lease.fencing_token,
        now=now,
    )
    # Import lazily to keep the plans -> tasks.service dependency acyclic.
    from app.tasks import worker as task_worker

    task_worker.release_lease(
        session,
        task_id=reconciled.task_id,
        worker_id=recovery_lease.worker_id,
        fencing_token=recovery_lease.fencing_token,
        expected_revision=reconciled.state_revision,
        now=now,
    )
    return reconciled


def attach_read(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff: OnlineHandoff,
    phase: str,
    task: Task,
    call_id: str,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Bind a newly created, queued B2 preview or readback task before claiming."""
    if phase not in {"preview", "readback"}:
        raise TaskError(
            "required_input_missing",
            "attach_read phase must be 'preview' or 'readback'",
            context={"field": "phase"},
        )
    validate_plan_call_id(call_id)
    timestamp = _utcnow(now)
    locked, plan, write_step, preview_step, readback_step, _bindings, _op, _sibs = (
        _lock_handoff_graph(session, actor=actor, handoff_id=handoff.handoff_id)
    )

    if phase == "preview":
        if locked.status != "PENDING":
            raise TaskError(
                "task_invalid_transition",
                "preview task can only be attached to a PENDING handoff",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
        if timestamp >= _to_utc(locked.expires_at):
            raise TaskError(
                "grant_expired",
                "online handoff intent has expired",
                context={"handoff_id": locked.handoff_id},
            )
        if locked.preview_hash is not None:
            raise TaskError(
                "task_idempotency_conflict",
                "preview has already completed for this handoff",
                context={"handoff_id": locked.handoff_id},
            )
        existing_tid, existing_cid = locked.preview_task_id, locked.preview_call_id
        target_step = preview_step
    else:
        if locked.status != "BOUND" or readback_step is None:
            raise TaskError(
                "task_invalid_transition",
                "readback task requires a BOUND handoff with a readback step",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
        if not locked.task_id or not locked.write_call_id:
            raise TaskError(
                "task_guard_rejected",
                "readback cannot attach before write call is recorded",
                context={"handoff_id": locked.handoff_id},
            )
        existing_tid, existing_cid = locked.readback_task_id, locked.readback_call_id
        target_step = readback_step

    prior_readback_binding: PlanStepTask | None = None
    if existing_tid is not None or existing_cid is not None:
        if existing_tid == task.task_id and existing_cid == call_id:
            return locked
        if phase != "readback" or existing_tid is None or existing_cid is None:
            raise TaskError(
                "task_idempotency_conflict",
                f"{phase} task or call_id is already bound to a different record",
                context={"handoff_id": locked.handoff_id, "phase": phase},
            )
        if existing_tid == task.task_id or existing_cid == call_id:
            raise TaskError(
                "task_idempotency_conflict",
                "readback retry requires both a new task_id and a new call_id",
                context={"handoff_id": locked.handoff_id, "phase": phase},
            )
        prior_task = session.scalar(
            select(Task)
            .where(Task.task_id == existing_tid)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        has_unreleased_lease = (
            prior_task is not None
            and session.scalar(
                select(TaskLease.id)
                .where(
                    TaskLease.task_id == existing_tid,
                    TaskLease.released_at.is_(None),
                )
                .limit(1)
            )
            is not None
        )
        has_open_attempt = (
            prior_task is not None
            and session.scalar(
                select(TaskAttempt.id)
                .where(
                    TaskAttempt.task_id == existing_tid,
                    TaskAttempt.ended_at.is_(None),
                )
                .limit(1)
            )
            is not None
        )
        prior_clean = (
            prior_task is not None
            and prior_task.state in {"failed", "timed_out", "cancelled"}
            and not has_unreleased_lease
            and not has_open_attempt
        )
        if (
            not prior_clean
            and prior_task is not None
            and _is_archive_output_step(write_step)
            and _archive_readback_marked(prior_task)
        ):
            prior_task = _recover_archive_readback_task(
                session,
                handoff=locked,
                write_step=write_step,
                prior_task=prior_task,
                now=timestamp,
            )
            has_unreleased_lease = (
                session.scalar(
                    select(TaskLease.id)
                    .where(
                        TaskLease.task_id == existing_tid,
                        TaskLease.released_at.is_(None),
                    )
                    .limit(1)
                )
                is not None
            )
            has_open_attempt = (
                session.scalar(
                    select(TaskAttempt.id)
                    .where(
                        TaskAttempt.task_id == existing_tid,
                        TaskAttempt.ended_at.is_(None),
                    )
                    .limit(1)
                )
                is not None
            )
        if (
            prior_task is None
            or prior_task.state not in {"failed", "timed_out", "cancelled"}
            or has_unreleased_lease
            or has_open_attempt
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "prior readback task is still active or succeeded; cannot retry",
                context={
                    "handoff_id": locked.handoff_id,
                    "prior_readback_task_id": existing_tid,
                },
            )
        prior_readback_binding = session.scalar(
            select(PlanStepTask)
            .where(
                PlanStepTask.step_row_id == target_step.id,
                PlanStepTask.binding_status == "active",
            )
            .execution_options(populate_existing=True)
        )
        if prior_readback_binding is None or prior_readback_binding.task_id != existing_tid:
            raise TaskError(
                "task_idempotency_conflict",
                "active readback step binding does not match prior readback task",
                context={"handoff_id": locked.handoff_id, "step_id": target_step.step_id},
            )

    _assert_task_not_in_other_handoff(
        session, task_id=task.task_id, handoff_id=locked.handoff_id
    )
    if task.state != "queued" or task.attempt != 0:
        raise TaskError(
            "task_invalid_transition",
            "attach_read requires a queued, unattempted task before claiming",
            context={"task_id": task.task_id, "state": task.state},
        )
    _verify_b2_read_task(
        session,
        task=task,
        handoff=locked,
        step=target_step,
        call_id=call_id,
        mode=phase,
    )
    _verify_live_step_catalog(session, plan=plan, step=target_step)
    _check_grant_active(session, task=task, timestamp=timestamp)
    assert_plan_ready(session, plan=plan, step=target_step, now=timestamp)
    assert_plan_call_id_unused(session, call_id=call_id)

    with session.begin_nested():
        replaces_id: int | None = None
        if prior_readback_binding is not None:
            prior_readback_binding.binding_status = "superseded"
            prior_readback_binding.deactivation_reason = "readback_retry"
            prior_readback_binding.deactivated_at = timestamp
            prior_readback_binding.updated_at = timestamp
            session.flush()
            replaces_id = prior_readback_binding.id
        _ensure_step_task_binding(
            session,
            plan=plan,
            step=target_step,
            task_id=task.task_id,
            timestamp=timestamp,
            replaces_binding_id=replaces_id,
        )
        try:
            claim_operation_writer(
                session,
                company_id=plan.company_id,
                operation_id=locked.operation_id,
                task_id=task.task_id,
                call_role=target_step.call_role,
                request_id=plan.request_id,
                target_object_version=locked.object_version,
                now=timestamp,
            )
        except PlanError as exc:
            raise TaskError(
                "grant_scope_mismatch",
                str(exc),
                context={"handoff_id": locked.handoff_id, "reason": exc.reason_code},
            ) from exc
        if phase == "preview":
            locked.preview_task_id = task.task_id
            locked.preview_call_id = call_id
        else:
            locked.readback_task_id = task.task_id
            locked.readback_call_id = call_id
        locked.updated_at = timestamp
        session.flush()
    del write_step
    return locked


def finish_preview(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff: OnlineHandoff,
    task: Task,
    plan_state: str | None,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Record ``preview_hash`` after a real succeeded governed preview (no plaintext)."""
    normalized_plan_state = _validate_plan_state(plan_state)
    timestamp = _utcnow(now)
    locked, plan, _ws, preview_step, _rs, _bindings, _op, _sibs = _lock_handoff_graph(
        session, actor=actor, handoff_id=handoff.handoff_id
    )
    if locked.status != "PENDING":
        raise TaskError(
            "task_invalid_transition",
            "finish_preview requires a PENDING online handoff",
            context={"handoff_id": locked.handoff_id, "status": locked.status},
        )
    if timestamp >= _to_utc(locked.expires_at):
        raise TaskError(
            "grant_expired",
            "online handoff intent expired before preview finished",
            context={"handoff_id": locked.handoff_id},
        )
    if (
        not locked.preview_task_id
        or not locked.preview_call_id
        or locked.preview_task_id != task.task_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task does not match the attached preview task",
            context={"handoff_id": locked.handoff_id, "task_id": task.task_id},
        )
    preview_args, _business_args, _payload_hash = _verify_b2_read_task(
        session,
        task=task,
        handoff=locked,
        step=preview_step,
        call_id=locked.preview_call_id,
        mode="preview",
    )
    ev_refs = _verify_succeeded_b2_call(
        session,
        plan=plan,
        step=preview_step,
        task=task,
        call_id=locked.preview_call_id,
    )
    preview_digest = _compute_preview_hash(
        tool_name=locked.tool_name,
        preview_args=preview_args,
        plan_state=normalized_plan_state,
        object_version=locked.object_version,
    )
    if locked.preview_hash is not None:
        if locked.preview_hash != preview_digest:
            raise TaskError(
                "payload_hash_mismatch",
                "preview_hash already recorded with a different digest",
                context={"handoff_id": locked.handoff_id},
            )
        return locked

    preview_expires = timestamp + timedelta(seconds=PREVIEW_TTL_SECONDS)
    if plan.deadline_at is not None:
        deadline = _to_utc(plan.deadline_at)
        if timestamp >= deadline:
            raise TaskError(
                "budget_exceeded",
                "plan deadline has passed",
                context={"plan_id": plan.plan_id},
            )
        preview_expires = min(preview_expires, deadline)

    with session.begin_nested():
        locked.preview_hash = preview_digest
        locked.preview_expires_at = preview_expires
        locked.evidence_refs = _merge_evidence_refs(locked.evidence_refs, ev_refs)
        locked.updated_at = timestamp
        session.flush()
    return locked


def bind_write(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff: OnlineHandoff,
    task: Task,
    plan_state: str | None = None,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Verify full B2 write payload/hash and preview consistency, then bind ``BOUND``."""
    timestamp = _utcnow(now)
    locked, plan, write_step, _ps, _rs, _bindings, operation, _sibs = (
        _lock_handoff_graph(session, actor=actor, handoff_id=handoff.handoff_id)
    )
    if locked.status in {"COMPLETED", "EXPIRED", "CANCELLED"}:
        raise TaskError(
            "task_terminal_state_immutable",
            "cannot bind write task to a closed or completed handoff",
            context={"handoff_id": locked.handoff_id, "status": locked.status},
        )

    # Lock order: Task is acquired after Plan -> Step -> Binding -> OnlineHandoff
    # -> BusinessOperation -> AuthSource so verification never reads stale rows.
    locked_task = session.scalar(
        select(Task)
        .where(Task.task_id == task.task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if locked_task is None:
        raise TaskError(
            "task_not_found",
            "B2 write task not found",
            context={"task_id": task.task_id},
        )
    task = locked_task

    _raw_args, _business_args, plan_state, computed_hash = _verify_b2_write_task(
        session,
        task=task,
        handoff=locked,
        step=write_step,
        operation=operation,
        plan_state=plan_state,
    )
    preview_completed_at = _verify_preview_consistency(
        session, handoff=locked, plan_state=plan_state
    )

    if locked.status == "BOUND":
        # Strict idempotent replay: only exact same task + payload_hash + active binding.
        if (
            locked.task_id != task.task_id
            or locked.payload_hash != computed_hash
            or operation.active_writer_task_id != task.task_id
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "online handoff is already bound to a different write task or payload",
                context={"handoff_id": locked.handoff_id},
            )
        existing_binding = session.scalar(
            select(PlanStepTask)
            .where(
                PlanStepTask.task_id == task.task_id,
                PlanStepTask.step_row_id == write_step.id,
                PlanStepTask.binding_status == "active",
            )
            .execution_options(populate_existing=True)
        )
        if existing_binding is None:
            raise TaskError(
                "grant_scope_mismatch",
                "bound write task is missing its active plan step binding",
                context={"handoff_id": locked.handoff_id, "task_id": task.task_id},
            )
        return locked

    # PENDING -> BOUND checks.
    if timestamp >= _to_utc(locked.expires_at):
        raise TaskError(
            "grant_expired",
            "online handoff intent expired before binding write task",
            context={"handoff_id": locked.handoff_id},
        )
    if locked.preview_expires_at is None or timestamp >= _to_utc(
        locked.preview_expires_at
    ):
        raise TaskError(
            "grant_expired",
            "online handoff preview expired before binding write task",
            context={"handoff_id": locked.handoff_id},
        )
    if task.due_at is not None and timestamp >= _to_utc(task.due_at):
        raise TaskError(
            "grant_expired",
            "B2 write task deadline has already passed",
            context={"task_id": task.task_id},
        )
    if task.state not in _ADVANCEABLE_WRITE_STATES or task.attempt != 0:
        raise TaskError(
            "task_invalid_transition",
            "B2 write task must be in an unexecuted advanceable state to bind",
            context={"task_id": task.task_id, "state": task.state},
        )
    # Reject pre-existing standalone write tasks or gates created before handoff/preview.
    if (
        _to_utc(task.created_at) < _to_utc(locked.created_at)
        or _to_utc(task.created_at) < preview_completed_at
    ):
        raise TaskError(
            "task_guard_rejected",
            "pre-existing write task cannot be bound to a newer online handoff",
            context={"handoff_id": locked.handoff_id, "task_id": task.task_id},
        )
    _assert_post_preview_gates(
        session,
        handoff=locked,
        task=task,
        preview_completed_at=preview_completed_at,
    )
    _assert_task_not_in_other_handoff(
        session, task_id=task.task_id, handoff_id=locked.handoff_id
    )
    _verify_live_step_catalog(session, plan=plan, step=write_step)
    assert_plan_ready(session, plan=plan, step=write_step, now=timestamp)

    with session.begin_nested():
        _ensure_step_task_binding(
            session,
            plan=plan,
            step=write_step,
            task_id=task.task_id,
            timestamp=timestamp,
        )
        try:
            claim_operation_writer(
                session,
                company_id=plan.company_id,
                operation_id=locked.operation_id,
                task_id=task.task_id,
                call_role="primary_write",
                request_id=plan.request_id,
                target_object_version=locked.object_version,
                now=timestamp,
            )
        except PlanError as exc:
            raise TaskError(
                "task_active_attempt_unreconciled",
                str(exc),
                context={"handoff_id": locked.handoff_id, "reason": exc.reason_code},
            ) from exc
        locked.status = "BOUND"
        locked.task_id = task.task_id
        locked.payload_hash = computed_hash
        locked.bound_at = timestamp
        locked.updated_at = timestamp
        session.flush()
    return locked


def authorize_call(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff: OnlineHandoff,
    phase: str,
    task: Task,
    call_id: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    now: datetime | None = None,
) -> OnlineHandoff:
    """Verify call authorization before claiming, record write call_id, and mint tx proof."""
    if phase not in {"preview", "write", "readback"}:
        raise TaskError(
            "required_input_missing",
            "authorize_call phase must be 'preview', 'write', or 'readback'",
            context={"field": "phase"},
        )
    validate_plan_call_id(call_id)
    _require_nonempty_str(tool_name, field_name="tool_name", max_len=128)
    if not isinstance(arguments, Mapping) or not all(
        isinstance(k, str) for k in arguments
    ):
        raise TaskError(
            "required_input_missing",
            "arguments must be a string-keyed mapping",
            context={"field": "arguments"},
        )
    _reject_credential_keys(arguments, field_name="arguments")
    timestamp = _utcnow(now)

    locked, plan, write_step, preview_step, readback_step, _bindings, operation, _sibs = (
        _lock_handoff_graph(session, actor=actor, handoff_id=handoff.handoff_id)
    )

    # The original Hub authorization is an extra revocation source only. It is
    # deliberately not stored on the B2 task, whose confirmation channel stays
    # the requester's Nextcloud identity binding.
    origin = origin_auth_source(
        session,
        request_id=locked.request_id,
        company_id=locked.company_id,
        employee_id=locked.employee_id,
    )
    if origin is not None:
        _verify_origin(
            session,
            origin,
            company_id=locked.company_id,
            employee_id=locked.employee_id,
            lock=True,
            now=timestamp,
        )

    if task.state != "queued":
        raise TaskError(
            "task_invalid_transition",
            "authorize_call must run while the task is queued before claim",
            context={"task_id": task.task_id, "state": task.state},
        )
    if phase == "preview":
        if locked.status != "PENDING":
            raise TaskError(
                "task_invalid_transition",
                "preview authorization requires a PENDING handoff",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
        if timestamp >= _to_utc(locked.expires_at):
            raise TaskError(
                "grant_expired",
                "online handoff intent expired before preview claim",
                context={"handoff_id": locked.handoff_id},
            )
        if locked.preview_task_id != task.task_id or locked.preview_call_id != call_id:
            raise TaskError(
                "grant_scope_mismatch",
                "preview task or call_id does not match attached preview",
                context={"handoff_id": locked.handoff_id},
            )
        target_step = preview_step
        if tool_name != target_step.action_id:
            raise TaskError(
                "tool_contract_mismatch",
                "tool_name does not match preview step action_id",
                context={"step_id": target_step.step_id},
            )
        raw_args, _biz, p_hash = _verify_b2_read_task(
            session,
            task=task,
            handoff=locked,
            step=target_step,
            call_id=call_id,
            mode="preview",
        )
    elif phase == "readback":
        if (
            locked.status != "BOUND"
            or readback_step is None
            or not locked.task_id
            or not locked.write_call_id
        ):
            raise TaskError(
                "task_invalid_transition",
                "readback authorization requires a BOUND handoff after write call",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
        if locked.readback_task_id != task.task_id or locked.readback_call_id != call_id:
            raise TaskError(
                "grant_scope_mismatch",
                "readback task or call_id does not match attached readback",
                context={"handoff_id": locked.handoff_id},
            )
        target_step = readback_step
        if tool_name != target_step.action_id:
            raise TaskError(
                "tool_contract_mismatch",
                "tool_name does not match readback step action_id",
                context={"step_id": target_step.step_id},
            )
        raw_args, _biz, p_hash = _verify_b2_read_task(
            session,
            task=task,
            handoff=locked,
            step=target_step,
            call_id=call_id,
            mode="readback",
        )
    else:
        if locked.status != "BOUND":
            raise TaskError(
                "task_invalid_transition",
                "write authorization requires a BOUND handoff",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
        if locked.task_id != task.task_id or not locked.payload_hash:
            raise TaskError(
                "grant_scope_mismatch",
                "write task does not match bound handoff task",
                context={"handoff_id": locked.handoff_id},
            )
        if locked.write_call_id is not None and locked.write_call_id != call_id:
            raise TaskError(
                "replay_detected",
                "write call_id has already been issued for this handoff",
                context={"handoff_id": locked.handoff_id},
            )
        if locked.preview_expires_at is None or timestamp >= bound_send_deadline(
            session, handoff=locked
        ):
            raise TaskError(
                "grant_expired",
                "online handoff preview has expired",
                context={"handoff_id": locked.handoff_id},
            )
        if task.due_at is not None and timestamp >= _to_utc(task.due_at):
            raise TaskError(
                "grant_expired",
                "B2 write task deadline has passed",
                context={"task_id": task.task_id},
            )
        target_step = write_step
        if tool_name != target_step.action_id:
            raise TaskError(
                "tool_contract_mismatch",
                "tool_name does not match write step action_id",
                context={"step_id": target_step.step_id},
            )
        raw_args, _biz, plan_state, p_hash = _verify_b2_write_task(
            session,
            task=task,
            handoff=locked,
            step=target_step,
            operation=operation,
            plan_state=arguments.get("plan_state"),
        )
        if p_hash != locked.payload_hash:
            raise TaskError(
                "payload_hash_mismatch",
                "write task payload hash differs from bound handoff payload_hash",
                context={"handoff_id": locked.handoff_id},
            )
        preview_completed_at = _verify_preview_consistency(
            session, handoff=locked, plan_state=plan_state
        )
        if (
            operation.status != "in_flight"
            or operation.active_writer_task_id != task.task_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "write task does not hold the active in-flight writer slot",
                context={"handoff_id": locked.handoff_id, "task_id": task.task_id},
            )
        _assert_post_preview_gates(
            session,
            handoff=locked,
            task=task,
            preview_completed_at=preview_completed_at,
        )
        _check_write_gates(session, task=task, timestamp=timestamp)

    args_hash = _canonical_hash(dict(arguments), field_name="arguments")
    if args_hash != _canonical_hash(raw_args, field_name="arguments"):
        raise TaskError(
            "payload_hash_mismatch",
            "caller arguments do not match verified B2 task payload arguments",
            context={"handoff_id": locked.handoff_id, "phase": phase},
        )

    binding = session.scalar(
        select(PlanStepTask).where(
            PlanStepTask.task_id == task.task_id,
            PlanStepTask.step_row_id == target_step.id,
            PlanStepTask.binding_status == "active",
        )
    )
    if binding is None:
        raise TaskError(
            "grant_revoked",
            "active plan step task binding is missing",
            context={"task_id": task.task_id, "step_id": target_step.step_id},
        )

    _verify_live_step_catalog(session, plan=plan, step=target_step)
    _check_grant_active(session, task=task, timestamp=timestamp)
    assert_plan_ready(session, plan=plan, step=target_step, now=timestamp)
    assert_plan_call_id_unused(session, call_id=call_id)

    current_tx = session.get_transaction()
    if current_tx is None or not current_tx.is_active:
        raise TaskError(
            "task_guard_rejected",
            "authorize_call requires an active transaction",
            context={"task_id": task.task_id},
        )

    if phase == "write" and locked.write_call_id is None:
        with session.begin_nested():
            locked.write_call_id = call_id
            locked.updated_at = timestamp
            session.flush()

    grant = _HandoffCallGrant(
        handoff_id=locked.handoff_id,
        phase=phase,
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=target_step.id,
        step_id=target_step.step_id,
        operation_id=locked.operation_id,
        task_id=task.task_id,
        call_id=call_id,
        actor_principal_id=actor.principal_id,
        actor_employee_id=int(actor.employee_id),  # validated person above
        tool_name=tool_name,
        payload_hash=p_hash,
        arguments_hash=args_hash,
        plan_state=arguments.get("plan_state") if phase == "write" else None,
        _session=session,
        _transaction=current_tx,
        _connection=session.connection(),
        _db_tx_key=_read_db_tx_key(session),
        _nested_tx_ids=_nested_tx_ids(session),
        _token=_AUTH_TOKEN,
    )
    _store_auth_grant(session, grant)
    return locked


def verify_online_execution(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: Plan,
    step: PlanStep,
    task: Task,
    payload_hash_value: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Re-verify tx-scoped proof, B2 payload hash, gates, expiry, and plan readiness."""
    timestamp = _utcnow(now)
    _require_actor(
        session,
        actor,
        company_id=plan.company_id,
        expected_employee_id=plan.requester_employee_id,
        expected_principal_id=plan.requester_principal_id,
    )
    proof = _validate_auth_grant(
        session,
        actor=actor,
        plan=plan,
        step=step,
        task=task,
        payload_hash_value=payload_hash_value,
    )
    if task.state not in {"queued", "dispatched", "running"}:
        raise TaskError(
            "task_invalid_transition",
            "online execution verification requires queued, dispatched, or running task",
            context={"task_id": task.task_id, "state": task.state},
        )

    handoff = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.handoff_id == proof.handoff_id)
        .execution_options(populate_existing=True)
    )
    if handoff is None:
        raise TaskError(
            "task_not_found",
            "online handoff referenced by authorization proof not found",
            context={"handoff_id": proof.handoff_id},
        )
    if (
        handoff.company_id != plan.company_id
        or handoff.request_id != plan.request_id
        or handoff.plan_row_id != plan.id
        or handoff.plan_id != plan.plan_id
        or handoff.revision != plan.revision
        or handoff.operation_id != proof.operation_id
        or handoff.employee_id != actor.employee_id
        or handoff.requester_principal_id != plan.requester_principal_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff does not match execution plan or actor",
            context={"handoff_id": handoff.handoff_id},
        )

    step_rows = {
        row.id: row
        for row in session.scalars(
            select(PlanStep)
            .where(PlanStep.plan_row_id == plan.id)
            .execution_options(populate_existing=True)
        ).all()
    }
    write_step = step_rows.get(handoff.step_row_id)
    preview_step = step_rows.get(handoff.preview_step_row_id)
    readback_step = (
        step_rows.get(handoff.readback_step_row_id)
        if handoff.readback_step_row_id is not None
        else None
    )
    if write_step is None or preview_step is None or (
        handoff.readback_step_row_id is not None and readback_step is None
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "online handoff steps missing from plan revision",
            context={"handoff_id": handoff.handoff_id},
        )
    _verify_handoff_intent_integrity(
        handoff=handoff,
        plan=plan,
        write_step=write_step,
        preview_step=preview_step,
        readback_step=readback_step,
    )

    active_binding = session.scalar(
        select(PlanStepTask)
        .where(
            PlanStepTask.task_id == task.task_id,
            PlanStepTask.step_row_id == step.id,
            PlanStepTask.binding_status == "active",
        )
        .execution_options(populate_existing=True)
    )
    if active_binding is None or active_binding.call_role != step.call_role:
        raise TaskError(
            "grant_revoked",
            "active plan step task binding is missing",
            context={"task_id": task.task_id, "step_id": step.step_id},
        )

    _verify_live_step_catalog(session, plan=plan, step=step)
    _check_grant_active(session, task=task, timestamp=timestamp)

    if proof.phase == "preview":
        if step.id != preview_step.id or step.call_role != "preview":
            raise TaskError(
                "grant_scope_mismatch",
                "preview authorization proof used on a non-preview step",
                context={"step_id": step.step_id},
            )
        if handoff.status != "PENDING" or timestamp >= _to_utc(handoff.expires_at):
            raise TaskError(
                "grant_expired",
                "online handoff is no longer valid for preview execution",
                context={"handoff_id": handoff.handoff_id, "status": handoff.status},
            )
        if handoff.preview_task_id != task.task_id or handoff.preview_call_id != proof.call_id:
            raise TaskError(
                "grant_scope_mismatch",
                "preview task or call_id no longer matches online handoff",
                context={"handoff_id": handoff.handoff_id},
            )
        raw_args, business_args, p_hash = _verify_b2_read_task(
            session,
            task=task,
            handoff=handoff,
            step=step,
            call_id=proof.call_id,
            mode="preview",
        )
    elif proof.phase == "readback":
        if (
            readback_step is None
            or step.id != readback_step.id
            or step.call_role != "verify_readback"
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "readback authorization proof used on a non-readback step",
                context={"step_id": step.step_id},
            )
        if (
            handoff.status != "BOUND"
            or not handoff.task_id
            or not handoff.write_call_id
            or handoff.readback_task_id != task.task_id
            or handoff.readback_call_id != proof.call_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "readback task or call_id no longer matches online handoff",
                context={"handoff_id": handoff.handoff_id},
            )
        raw_args, business_args, p_hash = _verify_b2_read_task(
            session,
            task=task,
            handoff=handoff,
            step=step,
            call_id=proof.call_id,
            mode="readback",
        )
    elif proof.phase == "write":
        if step.id != write_step.id or step.call_role != "primary_write":
            raise TaskError(
                "grant_scope_mismatch",
                "write authorization proof used on a non-write step",
                context={"step_id": step.step_id},
            )
        if (
            handoff.status != "BOUND"
            or handoff.task_id != task.task_id
            or handoff.write_call_id != proof.call_id
            or not handoff.payload_hash
            or not handoff.preview_hash
            or handoff.preview_expires_at is None
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "write binding or call_id does not match online handoff",
                context={"handoff_id": handoff.handoff_id},
            )
        if timestamp >= bound_send_deadline(session, handoff=handoff):
            raise TaskError(
                "grant_expired",
                "online handoff preview has expired",
                context={"handoff_id": handoff.handoff_id},
            )
        if task.due_at is not None and timestamp >= _to_utc(task.due_at):
            raise TaskError(
                "grant_expired",
                "B2 write task deadline has passed",
                context={"task_id": task.task_id},
            )
        operation = session.scalar(
            select(BusinessOperation)
            .where(BusinessOperation.id == handoff.operation_id)
            .execution_options(populate_existing=True)
        )
        if (
            operation is None
            or operation.company_id != plan.company_id
            or operation.status != "in_flight"
            or operation.active_writer_task_id != task.task_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task does not hold the active in-flight business operation writer slot",
                context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
            )
        raw_args, business_args, plan_state, p_hash = _verify_b2_write_task(
            session,
            task=task,
            handoff=handoff,
            step=step,
            operation=operation,
            plan_state=proof.plan_state,
        )
        if p_hash != handoff.payload_hash:
            raise TaskError(
                "payload_hash_mismatch",
                "recomputed B2 payload hash differs from bound handoff payload_hash",
                context={"handoff_id": handoff.handoff_id},
            )
        preview_completed_at = _verify_preview_consistency(
            session, handoff=handoff, plan_state=plan_state
        )
        _assert_post_preview_gates(
            session,
            handoff=handoff,
            task=task,
            preview_completed_at=preview_completed_at,
        )
        _check_write_gates(session, task=task, timestamp=timestamp)
    else:
        raise TaskError(
            "task_guard_rejected",
            "invalid online handoff authorization phase",
            context={"phase": proof.phase},
        )

    if p_hash != proof.payload_hash or _canonical_hash(
        raw_args, field_name="arguments"
    ) != proof.arguments_hash:
        raise TaskError(
            "payload_hash_mismatch",
            "task payload changed after authorize_call",
            context={"handoff_id": handoff.handoff_id, "task_id": task.task_id},
        )
    assert_plan_ready(session, plan=plan, step=step, now=timestamp)
    return copy.deepcopy(business_args)


def settle_call(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff: OnlineHandoff,
    phase: str,
    task: Task,
    call_id: str,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Settle a verified succeeded write or readback call after lease release."""
    if phase not in {"write", "readback"}:
        raise TaskError(
            "required_input_missing",
            "settle_call phase must be 'write' or 'readback'",
            context={"field": "phase"},
        )
    validate_plan_call_id(call_id)
    timestamp = _utcnow(now)
    locked, plan, write_step, _ps, readback_step, _bindings, operation, _sibs = (
        _lock_handoff_graph(
            session,
            actor=actor,
            handoff_id=handoff.handoff_id,
            allow_system_recovery=True,
        )
    )
    if locked.status in {"PENDING", "EXPIRED", "CANCELLED"}:
        raise TaskError(
            "task_invalid_transition",
            "cannot settle call on an unbound or closed handoff",
            context={"handoff_id": locked.handoff_id, "status": locked.status},
        )
    _assert_no_live_lease(session, task_id=task.task_id)

    if phase == "write":
        if (
            locked.task_id != task.task_id
            or locked.write_call_id != call_id
            or locked.payload_hash != task.payload_hash
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "write task or call_id does not match bound handoff",
                context={"handoff_id": locked.handoff_id},
            )
        ev_refs = _verify_succeeded_b2_call(
            session, plan=plan, step=write_step, task=task, call_id=call_id
        )
        if locked.status == "COMPLETED":
            if operation.status != "succeeded" or (
                operation.active_writer_task_id is not None
                and operation.active_writer_task_id != task.task_id
            ):
                raise TaskError(
                    "grant_scope_mismatch",
                    "business operation writer slot does not match settled write task",
                    context={"handoff_id": locked.handoff_id},
                )
            existing_refs = locked.evidence_refs or ()
            if any(ref not in existing_refs for ref in ev_refs):
                raise TaskError(
                    "evidence_missing",
                    "completed handoff is missing verified write evidence_refs",
                    context={"handoff_id": locked.handoff_id, "call_id": call_id},
                )
            _clear_auth_grant(session, (task.task_id,))
            return locked
        with session.begin_nested():
            if operation.active_writer_task_id == task.task_id:
                try:
                    release_operation_writer(
                        session,
                        company_id=plan.company_id,
                        operation_id=operation.id,
                        task_id=task.task_id,
                        outcome_status="succeeded",
                        now=timestamp,
                    )
                except PlanError as exc:
                    raise TaskError(
                        "task_active_attempt_unreconciled",
                        str(exc),
                        context={"handoff_id": locked.handoff_id, "reason": exc.reason_code},
                    ) from exc
            elif operation.status != "succeeded":
                raise TaskError(
                    "grant_scope_mismatch",
                    "business operation writer slot does not match settled write task",
                    context={"handoff_id": locked.handoff_id},
                )
            locked.evidence_refs = _merge_evidence_refs(locked.evidence_refs, ev_refs)
            if readback_step is None:
                locked.status = "COMPLETED"
                locked.completed_at = timestamp
            locked.updated_at = timestamp
            session.flush()
    else:
        if (
            readback_step is None
            or not locked.task_id
            or not locked.write_call_id
            or locked.readback_task_id != task.task_id
            or locked.readback_call_id != call_id
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "readback task or call_id does not match bound handoff",
                context={"handoff_id": locked.handoff_id},
            )
        with session.no_autoflush:
            write_state = session.scalar(
                select(Task.state)
                .where(Task.task_id == locked.task_id)
                .execution_options(populate_existing=True)
            )
        if write_state != "succeeded" or operation.status != "succeeded":
            raise TaskError(
                "evidence_missing",
                "write step must be settled succeeded before readback can complete handoff",
                context={"handoff_id": locked.handoff_id},
            )
        ev_refs = _verify_succeeded_b2_call(
            session, plan=plan, step=readback_step, task=task, call_id=call_id
        )
        if locked.status == "COMPLETED":
            existing_refs = locked.evidence_refs or ()
            if any(ref not in existing_refs for ref in ev_refs):
                raise TaskError(
                    "evidence_missing",
                    "completed handoff is missing verified readback evidence_refs",
                    context={"handoff_id": locked.handoff_id, "call_id": call_id},
                )
            _clear_auth_grant(session, (task.task_id,))
            return locked
        with session.begin_nested():
            locked.evidence_refs = _merge_evidence_refs(locked.evidence_refs, ev_refs)
            locked.status = "COMPLETED"
            locked.completed_at = timestamp
            locked.updated_at = timestamp
            session.flush()

    _clear_auth_grant(session, (task.task_id,))
    return locked


def close_handoff(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff_id: str,
    expired: bool = False,
    reason: str | None = None,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Safely expire or cancel an online handoff only when zero writes were dispatched."""
    target_status = "EXPIRED" if expired else "CANCELLED"
    close_reason = "handoff_expired" if expired else "handoff_cancelled"
    timestamp = _utcnow(now)

    locked, plan, write_step, preview_step, readback_step, bindings, operation, _sibs = (
        _lock_handoff_graph(
            session,
            actor=actor,
            handoff_id=handoff_id,
            allow_system_recovery=expired,
        )
    )
    is_recovery = is_system_recovery_principal(actor, company_id=plan.company_id)
    if locked.status == "COMPLETED":
        raise TaskError(
            "task_terminal_state_immutable",
            "cannot close an already completed online handoff",
            context={"handoff_id": locked.handoff_id},
        )
    if locked.status in {"EXPIRED", "CANCELLED"}:
        if locked.status == target_status:
            return locked
        raise TaskError(
            "task_terminal_state_immutable",
            "online handoff is already closed with a different terminal status",
            context={"handoff_id": locked.handoff_id, "status": locked.status},
        )
    if is_recovery:
        is_genuinely_expired = (
            (locked.status == "PENDING" and timestamp >= _to_utc(locked.expires_at))
            or (
                locked.status == "BOUND"
                and locked.preview_expires_at is not None
                and timestamp >= bound_send_deadline(session, handoff=locked)
            )
        )
        if not expired or not is_genuinely_expired:
            raise TaskError(
                "task_unauthorized_actor",
                "system recovery principal may only close genuinely expired handoffs",
                context={"handoff_id": locked.handoff_id, "status": locked.status},
            )
    if locked.write_call_id is not None:
        raise TaskError(
            "task_active_attempt_unreconciled",
            "cannot close handoff after a write call_id was registered",
            context={"handoff_id": locked.handoff_id},
        )

    task_ids = sorted(
        {
            tid
            for tid in (locked.preview_task_id, locked.task_id, locked.readback_task_id)
            if tid
        }
    )
    tasks_by_id: dict[str, Task] = {}
    if task_ids:
        for t in session.scalars(
            select(Task)
            .where(Task.task_id.in_(task_ids))
            .order_by(Task.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all():
            tasks_by_id[t.task_id] = t
    for tid, t in tasks_by_id.items():
        _assert_task_closeable(
            session,
            task=t,
            is_write_task=(tid == locked.task_id),
            operation=operation,
        )

    task_actor = actor
    if is_recovery and any(
        tasks_by_id.get(tid) is not None
        and tasks_by_id[tid].state in _FREEZABLE_TASK_STATES
        for tid in task_ids
    ):
        try:
            task_actor = resolve_employee_principal(session, locked.employee_id)
        except GovernanceError as exc:
            raise TaskError(
                "task_unauthorized_actor",
                "cannot resolve active handoff owner to cancel unexecuted tasks during expiry cleanup",
                context={"handoff_id": locked.handoff_id, "reason": exc.reason_code},
            ) from exc

    step_row_ids = {write_step.id, preview_step.id}
    if readback_step is not None:
        step_row_ids.add(readback_step.id)

    with session.begin_nested():
        for tid in task_ids:
            t = tasks_by_id.get(tid)
            if t is None or t.state not in _FREEZABLE_TASK_STATES:
                continue
            if t.grant_id:
                grant = session.scalar(
                    select(ExecutionGrant)
                    .where(ExecutionGrant.grant_id == t.grant_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if grant is not None and grant.status == "active":
                    try:
                        revoke_grant(
                            session,
                            grant_id=grant.grant_id,
                            reason_code="task_cancelled",
                            principal=task_actor,
                            now=timestamp,
                        )
                    except GovernanceError as exc:
                        raise TaskError(
                            exc.reason_code,
                            f"failed to revoke grant while closing handoff: {exc.reason_code}",
                            context={"handoff_id": locked.handoff_id, "task_id": t.task_id},
                        ) from exc
                    t.grant_status = "revoked"
            for conf in session.scalars(
                select(TaskConfirmation)
                .where(
                    TaskConfirmation.task_id == t.task_id,
                    TaskConfirmation.status.in_(("pending", "satisfied")),
                )
                .order_by(TaskConfirmation.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all():
                conf.status = "expired"
            for lease in session.scalars(
                select(TaskLease)
                .where(TaskLease.task_id == t.task_id, TaskLease.released_at.is_(None))
                .order_by(TaskLease.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all():
                lease.released_at = max(timestamp, _to_utc(lease.acquired_at))
            session.flush()
            if t.workflow_instance_id is not None:
                wf = session.scalar(
                    select(WorkflowInstance)
                    .where(WorkflowInstance.id == t.workflow_instance_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if wf is not None and wf.status in {"pending", "in_progress"}:
                    wf.status = "canceled"
                    wf.updated_at = timestamp
                    for ap_step in session.scalars(
                        select(ApprovalStep)
                        .where(
                            ApprovalStep.instance_id == wf.id,
                            ApprovalStep.status == "pending",
                        )
                        .order_by(ApprovalStep.id.asc())
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    ).all():
                        ap_step.status = "skipped"
                        ap_step.acted_at = timestamp
                        ap_step.updated_at = timestamp
            t = request_cancel(
                session,
                task_id=t.task_id,
                actor=task_actor,
                cancel_id=f"handoff_close:{locked.handoff_id}",
                now=timestamp,
            )
            if t.state == "cancel_requested" and t.attempt == 0:
                confirm_stop(
                    session,
                    task_id=t.task_id,
                    actor=task_actor,
                    evidence_refs=(_EVIDENCE_HANDOFF_CLOSED,),
                    stop_confirmed=True,
                    side_effects_reconciled=True,
                    now=timestamp,
                )

        if (
            locked.task_id is not None
            and operation.status == "in_flight"
            and operation.active_writer_task_id == locked.task_id
        ):
            try:
                release_operation_writer(
                    session,
                    company_id=plan.company_id,
                    operation_id=operation.id,
                    task_id=locked.task_id,
                    outcome_status="failed_no_side_effects",
                    now=timestamp,
                )
            except PlanError as exc:
                raise TaskError(
                    "task_active_attempt_unreconciled",
                    str(exc),
                    context={"handoff_id": locked.handoff_id, "reason": exc.reason_code},
                ) from exc

        for b in bindings:
            if (
                b.step_row_id in step_row_ids
                and b.binding_status == "active"
                and b.task_id in task_ids
            ):
                b.binding_status = "closed"
                b.deactivation_reason = close_reason
                b.deactivated_at = timestamp
                b.updated_at = timestamp

        locked.status = target_status
        locked.closed_at = timestamp
        locked.close_reason = reason or close_reason
        locked.updated_at = timestamp
        session.flush()

    _clear_auth_grant(session, task_ids)
    return locked


def release_stale_handoff(
    session: Session,
    *,
    actor: GovernancePrincipal,
    handoff_id: str,
    preview_state_lost: bool = False,
    now: datetime | None = None,
) -> OnlineHandoff:
    """Expire a handoff that can no longer be executed and was never sent.

    Stale means past its own deadline (for ``BOUND``,
    :func:`bound_send_deadline`), or, for a ``BOUND`` handoff, that the
    B2 process reports it no longer holds the preview's ``plan_state``
    (``preview_state_lost``, requester only; ignored for a write that waits by
    task limits and has no ``plan_state`` to lose).  The write task must still be
    waiting (confirmation, approval or queue): a rejected, failed or cancelled
    write is left for a human and never re-asked here.  ``close_handoff`` then
    refuses anything sent, in flight or unknown, cancels the old task and voids
    its grant and gates.  Nothing is replayed: a new handoff needs a new preview
    and new confirmation or approval.  Sends nothing upstream.
    """
    timestamp = _utcnow(now)
    locked = _lock_handoff_graph(
        session,
        actor=actor,
        handoff_id=handoff_id,
        allow_system_recovery=not preview_state_lost,
    )[0]
    if locked.status == "EXPIRED":
        return locked
    if locked.status == "PENDING":
        stale = not preview_state_lost and timestamp >= _to_utc(locked.expires_at)
    elif locked.status == "BOUND":
        state_lost = preview_state_lost
        if state_lost:
            bound_task = session.scalar(
                select(Task).where(Task.task_id == locked.task_id)
            )
            state_lost = (
                bound_task is None
                or (bound_task.payload or {}).get("plan_state") is not None
                or _task_limit_decision(session, handoff=locked, task=bound_task)
                is None
            )
        stale = state_lost or (
            locked.preview_expires_at is not None
            and timestamp >= bound_send_deadline(session, handoff=locked)
        )
    else:
        stale = False
    if not stale:
        raise TaskError(
            "task_invalid_transition",
            "online handoff is not stale",
            context={"handoff_id": locked.handoff_id, "status": locked.status},
        )
    if locked.status == "BOUND":
        state = session.scalar(
            select(Task.state).where(Task.task_id == locked.task_id).with_for_update()
        )
        if state not in _ADVANCEABLE_WRITE_STATES:
            raise TaskError(
                "task_active_attempt_unreconciled",
                "only a waiting write task may be released",
                context={"handoff_id": locked.handoff_id, "state": state},
            )
    return close_handoff(
        session,
        actor=actor,
        handoff_id=handoff_id,
        expired=True,
        reason="preview_state_lost" if preview_state_lost else None,
        now=timestamp,
    )


# ---------------------------------------------------------------------------
# Read-only evidence of a stale-plan answer to a sent write
# ---------------------------------------------------------------------------


def _unwritten_plan_change_attempt(
    session: Session,
    *,
    handoff: OnlineHandoff,
    task: Task | None,
    operation: BusinessOperation | None,
) -> TaskAttempt | None:
    """Return the sole stopped attempt only if every recorded fact agrees."""
    if (
        handoff.status != "BOUND"
        or not handoff.write_call_id
        or handoff.readback_task_id is not None
        or task is None
        or task.task_id != handoff.task_id
        or task.company_id != handoff.company_id
        or task.state != "failed"
        or not task.stop_confirmed
        or task.attempt != 1
        or operation is None
        or operation.company_id != handoff.company_id
        or operation.status != "in_flight"
        or operation.active_writer_task_id != task.task_id
    ):
        return None
    result = task.result or {}
    if (
        result.get("plan_changed") is not True
        or result.get("error_code") != _PLAN_CHANGED_CODE
        or result.get("side_effect_conclusion") == "PRESENT"
    ):
        return None
    attempts = session.scalars(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == task.task_id)
        .execution_options(populate_existing=True)
    ).all()
    if len(attempts) != 1:
        return None
    attempt = attempts[0]
    if (
        attempt.attempt_number != task.attempt
        or attempt.state != "failed"
        or attempt.ended_at is None
        or not attempt.stop_confirmed
        or attempt.call_id not in (None, handoff.write_call_id)
        or f"{_STOP_EVIDENCE_PREFIX}{handoff.write_call_id}"
        not in (attempt.evidence_refs or ())
        or attempt.side_effect_conclusion == "PRESENT"
    ):
        return None
    live_lease = session.scalar(
        select(TaskLease.id)
        .where(TaskLease.task_id == task.task_id, TaskLease.released_at.is_(None))
        .limit(1)
    )
    return None if live_lease is not None else attempt


def is_unwritten_plan_change(session: Session, handoff: OnlineHandoff) -> bool:
    """Read-only: recorded facts show the sent write answered with a new plan.

    True only while ``BOUND``.  It changes no conclusion and releases nothing:
    the handoff stays blocked until authorized reconciliation (design 5.2).
    """
    task = session.scalar(
        select(Task)
        .where(Task.task_id == handoff.task_id)
        .execution_options(populate_existing=True)
    )
    operation = session.scalar(
        select(BusinessOperation)
        .where(BusinessOperation.id == handoff.operation_id)
        .execution_options(populate_existing=True)
    )
    return (
        _unwritten_plan_change_attempt(
            session, handoff=handoff, task=task, operation=operation
        )
        is not None
    )
