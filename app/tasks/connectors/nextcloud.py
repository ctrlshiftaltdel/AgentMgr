"""B2 Nextcloud governed-resource connector executor (Issues #112/#113, ADR-011 §3.4).

This module is the B2 PEP's execution half for the governed tool surface.  One
upstream call is exactly one short-lived ``governed_resource_access`` task
(ADR-011 §3.4 item 1): the per-call task buys the standard PDP decision, a
single-use Grant, the lease/fencing protocol, ``recheck_execution`` and the
task-event/audit trail without introducing a second mechanism.

Read and preview calls (Issue #112)
-----------------------------------

One upstream read call (or a write tool's preview form, called without
``confirm``) follows the read shape: ``submit_task`` with the matched policy
rule's explicit budget -> ``claim_specific_task`` -> ``start_attempt`` /
``mark_running`` / ``recheck_execution`` (all ``boundary="b2_pep"``) -> commit
-> forward with the request's original credential -> record the outcome.

Write confirm calls (Issue #113, ADR-011 §3.5/§3.6/§3.8)
--------------------------------------------------------

A call carrying ``confirm: true`` is a governed write:

1. **Plan**: the full upstream call (tool name, every argument including
   ``confirm`` and ``plan_state``) plus the task execution payload (goal,
   connector-level ``resource_scope``, requested capabilities, execution mode)
   is canonicalised with JCS and hashed.  The hash determines the task's
   idempotency key, evidence/result refs and the task ``payload_hash``, so a
   repeated identical call addresses the same task and any changed argument
   addresses a different one.
2. **Gate**: the task runs through the published ``polset_nextcloud`` policy
   (never the upstream ``confirm`` attribute, TH-35).  When the PDP opens a
   confirmation or approval gate the call is **not** forwarded; the gate
   document (task id, gate type, ``confirmation_id``, payload hash, trusted
   decision page link, TTL) is returned in-band and the gate event is written
   to the Outbox (``governance.confirmation_required`` /
   ``governance.approval_required``).  Confirmation rows minted for a
   web-channel task carry
   ``{"channel": "web", "channel_identity_ref": "chan_nc_<binding_id>"}``
   (契约 §6.1); only the trusted decision page can satisfy them
   (``channel="web"``).  Approval-gated capabilities resolve the independent
   approver from the directory through the shared
   :mod:`app.identity.approver_resolution` (fail closed when unresolved).
3. **Execution**: once the gates are satisfied the same call finds its
   ``queued`` task, claims it, dispatches it, ``recheck_execution`` verifies
   the Grant, payload hash, TTL, separation of duties and budget and consumes
   the bound confirmation once (``channel="web"``), commits, and only then
   forwards with ``readonly=False`` (write calls never retry automatically).
4. **Stale plan**: when the upstream answers a confirm call with a new plan
   envelope (``structuredContent.requiresConfirmation is True``; nothing was
   written) the attempt is recorded as failed with ``upstream_plan_changed``
   and a fresh governed task is opened for the returned ``plan_state``; the
   new plan and its new confirmation gate are returned in-band.  The old
   confirmation is consumed and its task is terminal, so it can never be
   replayed.
5. **Outcome**: success completes the task through ``verifying``; business
   errors, JSON-RPC errors and transport failures map to the existing stable
   codes.  The audit event is metadata only (tool name, capability, decision,
   grant, confirmation / approval references, upstream outcome class,
   consumed ``grantAnyOf`` keys, salted argument hash) and never contains
   arguments, credentials or content.

Rejections before any upstream call (unpublished/unmatched capability, policy
denial, gate rejection, lease/recheck refusal) roll the submission
transaction back or withdraw the queued authority (T25), append a
metadata-only denial audit event in its own transaction and raise either
:class:`ConnectorRejected` or the original domain error so the gateway can map
it to a stable MCP error code.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.session import SessionLocal
from app.dispatch.contracts import (
    ConnectorExecutionResult,
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    SanitizedEvidence,
    SideEffectDisposition,
)
from app.governance import nextcloud_tool_map as tool_map
from app.governance.errors import GovernanceError
from app.governance.models import GovernanceDecisionRecord
from app.governance.nextcloud_catalog import (
    NEXTCLOUD_CONNECTOR_ID,
    NextcloudCatalogError,
    resolve_consumed_grant_keys,
)
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.nextcloud_targets import decision_targets
from app.governance.policies import (
    PolicyDocument,
    PolicyRule,
    canonical_json,
    payload_hash,
)
from app.governance.principal import (
    GovernancePrincipal,
    system_recovery_principal,
)
from app.governance.read_release import (
    active_policy,
    rule_refusal,
    tool_identity_refusal,
)
from app.identity.approver_resolution import resolve_approver
from app.identity.channel_routing import hash_channel_identity
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.plans.models import (
    HubRequest,
    NextcloudReadHandoff,
    OnlineHandoff,
    PlanStepTask,
)
from app.security.approval.links import trusted_decision_path
from app.tasks import worker
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.connectors.nextcloud_poll_receipts import POLL_DONE_STATUS, Verdict
from app.tasks.connectors.nextcloud_receipts import judge_write_receipt
from app.tasks.errors import TaskError
from app.tasks.models import (
    TASK_TERMINAL_STATES,
    Task,
    TaskConfirmation,
    TaskEvent,
    TaskLease,
)
from app.tasks.sealed_payload import STORED_PAYLOAD_HASH_KEY, seal_payload
from app.tasks.service import (
    APPROVAL_TTL_SECONDS,
    complete_task,
    create_confirmation,
    deny_task,
    mark_running,
    recheck_execution,
    record_attempt_result,
    start_attempt,
    submit_task,
    web_channel_binding_for_task,
)
from app.tasks.verification import EvidenceRecord, validate_goal
from app.workflow.service import enqueue_event

__all__ = [
    "B2_BOUNDARY",
    "B2_CONNECTOR_ID",
    "B2_CRITERION_ID",
    "B2_EXECUTION_MODE",
    "B2_VERIFIER_ID",
    "B2_VERIFIER_VERSION",
    "B2_WRITE_CRITERION_ID",
    "B2ConnectorConfig",
    "ConnectorLocalAbort",
    "ConnectorOutcome",
    "ConnectorPreparationUncertain",
    "ConnectorRejected",
    "EVENT_APPROVAL_REQUIRED",
    "EVENT_CONFIRMATION_REQUIRED",
    "EVENT_GATE_DECIDED",
    "GATE_APPROVAL",
    "GATE_CONFIRMATION",
    "PreparedReadCall",
    "WriteCallOutcome",
    "WriteCallPlan",
    "WriteGate",
    "build_write_call_plan",
    "connector_outcome_to_execution_result",
    "describe_write_gate",
    "execute_read_call",
    "execute_write_call",
    "new_call_id",
    "open_write_task",
    "recover_b2_expired_read_leases",
]

logger = logging.getLogger(__name__)
_CONNECTOR_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_DIRECT_READ_LEASE_TOOLS: tuple[str, ...] = ("files_list", "files_search", "files_read")
if not all(tool_map.is_read_tool(t) for t in _DIRECT_READ_LEASE_TOOLS):
    raise RuntimeError("direct-read lease tool whitelist contains non-read tool")

#: Event producer marker stamped on every B2 execution fact (ADR-011 §3.4).
B2_BOUNDARY = "b2_pep"
B2_EXECUTION_MODE = "governed_resource_access"
B2_CONNECTOR_ID = NEXTCLOUD_CONNECTOR_ID

#: Connector evidence identity (frozen patterns: ``ver_*`` / semver / ``crit_*``).
B2_VERIFIER_ID = "ver_nextcloud_b2"
B2_VERIFIER_VERSION = "1.0.0"
B2_CRITERION_ID = "crit_nextcloud_read"


#: Default connector-level data classifications (ADR-011 §3.2 item 5).
DEFAULT_DATA_CLASSIFICATIONS: tuple[str, ...] = (
    "public",
    "internal",
    "confidential",
)

#: Audit action names (metadata only; see module docstring).
AUDIT_CALL = "nextcloud.tool_call"
AUDIT_DENIED = "nextcloud.tool_call.denied"

#: Completion criterion of a governed write call's task goal.
B2_WRITE_CRITERION_ID = "crit_nextcloud_write"

#: Gate kinds surfaced in-band and recorded on gate Outbox events.
GATE_CONFIRMATION = "confirmation"
GATE_APPROVAL = "approval"

#: Gate Outbox event types (ADR-011 §3.8 第 2 条; delivered by #115).
EVENT_CONFIRMATION_REQUIRED = "governance.confirmation_required"
EVENT_APPROVAL_REQUIRED = "governance.approval_required"
EVENT_GATE_DECIDED = "governance.gate_decided"

#: Upstream new-plan envelope on a confirm call (ADR-011 §3.4 第 2 条 /
#: §3.5 第 1 条: nothing was written, a fresh plan was returned).
PLAN_CHANGED_CODE = "upstream_plan_changed"

#: Writes that only the Hub's per-tool relay may run (#233).  The direct B2
#: entry refuses them.
HUB_RELAY_ONLY_TOOLS = frozenset({"polls_create_poll"})
#: A confirmed write whose effect cannot be proven either way.
WRITE_UNVERIFIED_CODE = "upstream_write_unverified"
#: The upstream answered without an error flag but wrote nothing.
WRITE_REFUSED_CODE = "upstream_write_refused"
#: Errors after dispatch that still prove the write did not happen.
_NOT_SENT_ERROR_CODES = frozenset(
    {"upstream_unauthorized", "upstream_forbidden", "upstream_config_invalid"}
)
#: Direct-upload tools hand out transfer links.  Their successful answers are
#: judged by the link check; errors follow the ordinary write rules.
_DIRECT_UPLOAD_TOOLS = frozenset({"files_upload", "files_checkout"})
#: Ended attempts with these codes are proven to have written nothing.
_NO_WRITE_ERROR_CODES = _NOT_SENT_ERROR_CODES | {WRITE_REFUSED_CODE, PLAN_CHANGED_CODE}
#: Task result flag for a receipt that proves nothing was written.  Needed where
#: the refusal keeps a generic error code that may also follow a write.
_NOT_WRITTEN_RESULT_KEY = "write_not_applied"


@dataclass(frozen=True)
class B2ConnectorConfig:
    """Non-secret deployment settings relevant to one B2 call."""

    data_classifications: tuple[str, ...] = DEFAULT_DATA_CLASSIFICATIONS
    governed_bypass_possible: bool = True


class ConnectorRejected(Exception):
    """Stable B2 connector refusal before any upstream call.

    ``code`` is a stable machine-readable error code; ``__str__``/``__repr__``
    never include the arguments or any credential.
    """

    def __init__(self, code: str, *, message: str = "request rejected") -> None:
        self.code = code
        self.message = message
        super().__init__(code)


class ConnectorLocalAbort(Exception):
    """Local pre-send abort raised by a caller hook inside ``forward()``."""

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        upstream_status: int | None = None,
    ) -> None:
        if not isinstance(code, str) or not _CONNECTOR_ERROR_CODE_RE.fullmatch(code):
            raise ValueError(f"invalid connector abort code: {code!r}")
        self.code = code
        self.message = message or code
        self.upstream_status = upstream_status
        super().__init__(self.code)


class ConnectorPreparationUncertain(Exception):
    """Raised when ``prepare_read_call()`` commit outcome is unknown."""

    def __init__(self, code: str = "prepare_commit_uncertain") -> None:
        if not isinstance(code, str) or not _CONNECTOR_ERROR_CODE_RE.fullmatch(code):
            raise ValueError(f"invalid preparation uncertainty code: {code!r}")
        self.code = code
        super().__init__(code)

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        return f"ConnectorRejected({self.code!r})"


@dataclass(frozen=True)
class PreparedReadCall:
    """Identifiers of a task that was dispatched and committed for forwarding."""

    task_id: str
    decision_id: str
    grant_id: str
    call_id: str
    worker_id: str
    fencing_token: int
    execution_ref: str
    capability: str
    tool_name: str
    policy_set_id: str
    policy_version: str | None
    #: Evidence/result identity and completion criterion: read calls use the
    #: ``call_id``-derived refs and ``crit_nextcloud_read``; write calls use
    #: deterministic refs from the call plan and ``crit_nextcloud_write``.
    criterion_id: str = B2_CRITERION_ID
    evidence_ref: str = ""
    result_ref: str = ""
    #: Gate references that authorised this call (audit metadata only).
    confirmation_id: str | None = None
    approval_id: str | None = None
    #: Task ``state_revision`` committed after prepare/dispatch.
    state_revision: int | None = None


@dataclass(frozen=True)
class WriteCallPlan:
    """Deterministic server-built inputs of one governed write call.

    ``execution_payload`` is the task payload: the complete upstream call
    (tool name, every argument including ``confirm``/``plan_state``) plus the
    task execution payload (goal, connector-level scope, capabilities, mode
    and the 1-based ``attempt``).  ``payload_hash`` is its JCS SHA-256; the
    confirmation/approval gates and the PEP bind to exactly this value.
    ``content_digest`` is the attempt-independent identity of the call itself
    (tool, arguments, capability, scope): every attempt of the same call
    shares ``client_task_ref`` / ``correlation_id`` through it.
    """

    tool_name: str
    capability: str
    arguments: dict[str, Any]
    attempt: int
    goal: dict[str, Any]
    resource_scope: dict[str, Any]
    execution_payload: dict[str, Any]
    payload_hash: str
    content_digest: str
    idempotency_key: str
    client_task_ref: str
    correlation_id: str
    evidence_ref: str
    result_ref: str


@dataclass(frozen=True)
class WriteGate:
    """In-band description of a pending confirmation / approval gate."""

    gate: str
    status: str
    task_id: str
    capability: str
    tool_name: str
    payload_hash: str
    confirmation_id: str | None
    expires_at: datetime
    ttl_seconds: int
    decision_path: str
    decision_url: str | None
    #: Most recent terminal predecessor of the same call, as
    #: ``(task_id, state)`` — so a person is not asked to blind-repeat a write
    #: that already succeeded or failed once (Issue #113 M1 optional hint).
    previous_attempt: tuple[str, str] | None = None

    def as_document(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "status": self.status,
            "gate": self.gate,
            "task_id": self.task_id,
            "capability": self.capability,
            "tool_name": self.tool_name,
            "payload_hash": self.payload_hash,
            "confirmation_id": self.confirmation_id,
            "decision_path": self.decision_path,
            "ttl_seconds": self.ttl_seconds,
            "expires_at": _rfc3339(self.expires_at),
            "next_step": (
                "Nothing was forwarded. Open the trusted AgentMgr decision page, "
                "verify your Nextcloud identity, "
                + (
                    "confirm this exact call"
                    if self.gate == GATE_CONFIRMATION
                    else "record the independent approval"
                )
                + ", then repeat the same call."
            ),
        }
        if self.decision_url is not None:
            document["decision_url"] = self.decision_url
        if self.previous_attempt is not None:
            document["previous_attempt"] = {
                "task_id": self.previous_attempt[0],
                "state": self.previous_attempt[1],
            }
        return document


@dataclass(frozen=True)
class WriteCallOutcome:
    """Result of one governed write call attempt.

    * ``gate``: the call is waiting on a confirmation / approval gate; nothing
      was forwarded.  ``gate`` describes the pending gate.
    * ``plan_changed``: the upstream answered with a fresh plan instead of
      writing; ``new_plan`` is that envelope and ``gate`` is the pending gate
      of the fresh governed task opened for the returned ``plan_state``.
    * ``terminal``: the call was forwarded (or failed before forwarding) and
      ``connector`` carries the recorded outcome.
    """

    kind: str  # gate | plan_changed | terminal
    gate: WriteGate | None = None
    connector: ConnectorOutcome | None = None
    new_plan: ToolCallOutcome | None = None
    new_plan_state: str | None = None
    task_id: str = ""
    payload_hash: str = ""


@dataclass(frozen=True)
class ConnectorOutcome:
    """Result of one governed read call after the task facts were recorded."""

    kind: str  # completed | tool_error | jsonrpc_error | failed | timed_out | unknown
    error_code: str | None
    outcome: ToolCallOutcome | None
    upstream_status: int | None = None
    www_authenticate: str | None = None
    task_id: str = ""
    task_state: str = ""
    call_id: str = ""
    decision_id: str = ""
    grant_id: str = ""


def new_call_id() -> str:
    """Return a fresh ``call_*`` identifier (matches the PEP's frozen pattern)."""
    return "call_" + uuid.uuid4().hex


def _evidence_ref(call_id: str) -> str:
    return f"evidence:nextcloud:{call_id}"


def _start_evidence_ref(call_id: str) -> str:
    return f"evidence:nextcloud:start:{call_id}"


def _stop_evidence_ref(call_id: str) -> str:
    return f"evidence:nextcloud:stop:{call_id}"


def _result_ref(call_id: str) -> str:
    # ``call_`` prefix + 32 hex -> ``result_`` + 32 hex (frozen ``result_*`` pattern).
    return "result_" + call_id[len("call_") :]


def _idempotency_key(call_id: str) -> str:
    return "idem_nc_" + call_id


def _arguments_hash(arguments: Mapping[str, Any]) -> str | None:
    """Salted HMAC of the canonical arguments (never the values themselves)."""
    try:
        canonical = canonical_json(arguments)
    except (TypeError, ValueError):
        return None
    return hash_channel_identity("nextcloud_tool_arguments", canonical)


def _active_policy(session: Session, *, company_id: int | None) -> PolicyDocument | None:
    return active_policy(
        session, policy_set_id=NEXTCLOUD_POLICY_SET_ID, company_id=company_id
    )


def _audit_details(
    *,
    config: B2ConnectorConfig,
    actor: GovernancePrincipal,
    call_id: str,
    tool_name: str,
    capability: str,
    outcome_code: str,
    task_id: str | None = None,
    decision_id: str | None = None,
    grant_id: str | None = None,
    policy_version: str | None = None,
    confirmation_id: str | None = None,
    approval_id: str | None = None,
    consumed_grant_keys: tuple[str, ...] = (),
    arguments_hash: str | None = None,
    response_bytes: int | None = None,
    content_blocks: int | None = None,
    upstream_version: str | None = None,
) -> dict[str, Any]:
    """Whitelisted metadata for one audit event (no arguments/content/credentials)."""
    details: dict[str, Any] = {
        "boundary": B2_BOUNDARY,
        "connector_id": B2_CONNECTOR_ID,
        "capability": capability,
        "tool_name": tool_name,
        "call_id": call_id,
        "outcome_code": outcome_code,
        "policy_set_id": NEXTCLOUD_POLICY_SET_ID,
        "governed_bypass_possible": bool(config.governed_bypass_possible),
    }
    if task_id is not None:
        details["task_id"] = task_id
    if decision_id is not None:
        details["decision_id"] = decision_id
    if grant_id is not None:
        details["grant_id"] = grant_id
    if policy_version is not None:
        details["policy_version"] = policy_version
    if confirmation_id is not None:
        details["confirmation_id"] = confirmation_id
    if approval_id is not None:
        details["approval_id"] = approval_id
    if upstream_version is not None:
        details["upstream_version"] = upstream_version
    if arguments_hash is not None:
        details["arguments_hash"] = arguments_hash
    if consumed_grant_keys:
        details["consumed_grant_keys"] = sorted(consumed_grant_keys)
    if response_bytes is not None:
        details["response_bytes"] = int(response_bytes)
    if content_blocks is not None:
        details["content_blocks"] = int(content_blocks)
    return details


def _record_audit(
    session: Session,
    *,
    actor: GovernancePrincipal,
    action: str,
    call_id: str,
    details: Mapping[str, Any],
) -> None:
    record_event(
        session,
        actor_id=actor.employee_id,
        action=action,
        resource_type="nextcloud_tool_call",
        resource_id=call_id,
        details=dict(details),
    )


def _consume_keys(tool_name: str, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    try:
        return resolve_consumed_grant_keys(tool_name, arguments)
    except NextcloudCatalogError:
        return ()


def _open_gate_code(task: Task, session: Session) -> str:
    """Return the stable denial code for a task that did not queue."""
    record = (
        session.get(GovernanceDecisionRecord, task.decision_id)
        if task.decision_id
        else None
    )
    if record is not None and record.reason_codes:
        return str(record.reason_codes[0])
    if task.decision_type in {"needs_confirmation", "needs_approval"}:
        return (
            "confirmation_missing"
            if task.decision_type == "needs_confirmation"
            else "approval_missing"
        )
    return "policy_denied"


def _matched_rule(
    policy: PolicyDocument | None,
    capability: str,
    config: B2ConnectorConfig,
    *,
    tool_name: str,
) -> PolicyRule:
    refusal = rule_refusal(
        policy,
        capability,
        tool_name=tool_name,
        execution_mode=B2_EXECUTION_MODE,
        connector_id=B2_CONNECTOR_ID,
        data_classifications=config.data_classifications,
    )
    if refusal is not None:
        raise ConnectorRejected(refusal)
    return policy.rule_for(capability)


def _check_tool_identity(
    policy: PolicyDocument, rule: PolicyRule, capability: str, tool_name: str
) -> None:
    refusal = tool_identity_refusal(policy, rule, capability, tool_name)
    if refusal is not None:
        raise ConnectorRejected(refusal)


def _create_read_task(
    session: Session,
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: B2ConnectorConfig,
    upstream_version: str | None = None,
    now: datetime | None = None,
    seal_arguments: bool = False,
    direct_read_handoff_id: str | None = None,
) -> Task:
    """Create and PDP-gate one governed read/preview task (must be queued)."""
    policy = _active_policy(session, company_id=actor.company_id)
    rule = _matched_rule(policy, capability, config, tool_name=tool_name)
    max_calls = int(rule.max_calls)
    max_runtime_seconds = int(rule.max_runtime_seconds or 60)
    scope = {
        "scope_type": "connector",
        "connector_ids": [B2_CONNECTOR_ID],
        "data_classifications": list(config.data_classifications),
    }
    payload = {
        "tool_name": tool_name,
        "arguments": arguments,
        "capability": capability,
        "call_id": call_id,
        "connector_id": B2_CONNECTOR_ID,
        "upstream_version": upstream_version,
    }
    evidence_ref = _evidence_ref(call_id)
    goal = {
        "summary": f"Nextcloud read call {tool_name} ({call_id})",
        "completion_criteria": [
            {
                "criterion_id": B2_CRITERION_ID,
                "type": "verifier_result",
                "verifier": {
                    "verifier_id": B2_VERIFIER_ID,
                    "version": B2_VERIFIER_VERSION,
                },
                "expected": "passed",
                "evidence_ref": evidence_ref,
            }
        ],
        "out_of_scope": [
            "Direct upstream MCP access bypassing AgentMgr",
            "Write operations",
        ],
    }
    def _seal_before_insert(pending: Session, *_: object) -> None:
        # Swap before the INSERT so the arguments never reach the database.
        # payload_hash keeps covering the complete payload.
        stored = {
            **payload,
            "arguments": {"sealed": _arguments_hash(arguments)},
        }
        for obj in pending.new:
            if (
                isinstance(obj, Task)
                and obj.idempotency_key == _idempotency_key(call_id)
            ):
                obj.payload = stored
                obj.result = {
                    **dict(obj.result or {}),
                    STORED_PAYLOAD_HASH_KEY: payload_hash(stored),
                }

    if seal_arguments:
        event.listen(session, "before_flush", _seal_before_insert)
    try:
        task = submit_task(
            session,
            requester=actor,
            idempotency_key=_idempotency_key(call_id),
            goal=goal,
            owner=actor,
            executor=actor,
            assignee=actor,
            approver=None,
            summary=goal["summary"],
            priority="normal",
            execution_mode=B2_EXECUTION_MODE,
            dispatch_mode="online",
            resource_scope=scope,
            requested_capabilities=(capability,),
            policy_set_id=NEXTCLOUD_POLICY_SET_ID,
            payload=payload,
            max_attempts=1,
            retry_budget=0,
            retry_safe=True,
            max_calls=max_calls,
            max_runtime_seconds=max_runtime_seconds,
            client_task_ref=call_id,
            correlation_id="corr_" + uuid.uuid4().hex[:24],
            now=now,
        )
    finally:
        if seal_arguments:
            event.remove(session, "before_flush", _seal_before_insert)
    if task.state != "queued":
        raise ConnectorRejected(_open_gate_code(task, session))
    if not task.grant_id or not task.decision_id:
        raise ConnectorRejected("grant_missing")
    # Remaining-risk marker on the task row itself (ADR-011 §3.11 item 1):
    # persisted while the bypass is unproven; ``record_attempt_result`` and
    # ``complete_task`` merge into ``task.result`` without dropping it.
    result_meta: dict[str, Any] = {
        **dict(task.result or {}),
        "governed_bypass_possible": bool(config.governed_bypass_possible),
        "boundary": B2_BOUNDARY,
        "call_id": call_id,
        "tool_name": tool_name,
        "capability": capability,
    }
    if direct_read_handoff_id is not None:
        result_meta["read_kind"] = "nextcloud_direct_read"
        result_meta["direct_read_handoff_id"] = direct_read_handoff_id
    task.result = result_meta
    session.flush()
    return task


def _dispatch_read_task(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    call_id: str,
    now: datetime | None = None,
    plan_lock: Any = None,
    plan_op_lock: Any = None,
) -> PreparedReadCall:
    """Claim, dispatch, mark running and PEP-recheck one queued read task."""
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    fencing_token = int(claim.lease.fencing_token)
    execution_ref = "exec_" + call_id[len("call_") :]
    if plan_lock is not None:
        task = _start_attempt_impl(
            session,
            task_id=task.task_id,
            actor=actor,
            worker_id=worker_id,
            fencing_token=fencing_token,
            execution_ref=execution_ref,
            expected_revision=task.state_revision,
            boundary=B2_BOUNDARY,
            now=now,
            _plan_lock=plan_lock,
            _plan_op_lock=plan_op_lock,
        )
    else:
        task = start_attempt(
            session,
            task_id=task.task_id,
            actor=actor,
            worker_id=worker_id,
            fencing_token=fencing_token,
            execution_ref=execution_ref,
            expected_revision=task.state_revision,
            boundary=B2_BOUNDARY,
            now=now,
        )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=_start_evidence_ref(call_id),
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    if plan_lock is not None:
        recheck = _recheck_execution_impl(
            session,
            task_id=task.task_id,
            actor=actor,
            capability=capability,
            call_id=call_id,
            payload_hash_value=task.payload_hash,
            worker_id=worker_id,
            fencing_token=fencing_token,
            expected_revision=task.state_revision,
            now=now,
            _plan_lock=plan_lock,
            _plan_op_lock=plan_op_lock,
        )
    else:
        recheck = recheck_execution(
            session,
            task_id=task.task_id,
            actor=actor,
            capability=capability,
            call_id=call_id,
            payload_hash_value=task.payload_hash,
            worker_id=worker_id,
            fencing_token=fencing_token,
            expected_revision=task.state_revision,
            now=now,
        )
    return PreparedReadCall(
        task_id=task.task_id,
        decision_id=str(task.decision_id),
        grant_id=str(task.grant_id),
        call_id=call_id,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        capability=capability,
        tool_name=tool_name,
        policy_set_id=str(task.policy_set_id or NEXTCLOUD_POLICY_SET_ID),
        policy_version=recheck.policy_version or task.policy_version,
        state_revision=task.state_revision,
    )


def prepare_read_call(
    session: Session,
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: B2ConnectorConfig,
    upstream_version: str | None = None,
    now: datetime | None = None,
    seal_arguments: bool = False,
    direct_read_handoff_id: str | None = None,
) -> PreparedReadCall:
    """Create, gate, claim, dispatch and recheck one governed read task.

    Runs in the caller's transaction; the caller commits before forwarding.
    The task budget is taken explicitly from the matched published
    ``polset_nextcloud`` rule (never from a client-supplied value).
    """
    task = _create_read_task(
        session,
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        now=now,
        seal_arguments=seal_arguments,
        direct_read_handoff_id=direct_read_handoff_id,
    )
    return _dispatch_read_task(
        session,
        task=task,
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        call_id=call_id,
        now=now,
    )


async def execute_read_call(
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    settlement_session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
    seal_arguments: bool = False,
    direct_read_handoff_id: str | None = None,
) -> ConnectorOutcome:
    """Run one governed read call through the full B2 PEP pipeline.

    ``seal_arguments`` keeps a digest in the task row in place of the
    arguments.  Only callers that never rebuild the call from the task may set it.
    """
    factory = session_factory or SessionLocal
    settle_factory = settlement_session_factory or factory
    prepared: PreparedReadCall | None = None
    rejection: ConnectorRejected | None = None
    if tool_name in HUB_RELAY_ONLY_TOOLS:
        raise ConnectorRejected("policy_denied")
    protocol_error: Exception | None = None
    entering_commit = False
    with factory() as session:
        try:
            prepared = prepare_read_call(
                session,
                actor=actor,
                capability=capability,
                tool_name=tool_name,
                arguments=arguments,
                call_id=call_id,
                config=config,
                upstream_version=upstream_version,
                now=now,
                seal_arguments=seal_arguments,
                direct_read_handoff_id=direct_read_handoff_id,
            )
            entering_commit = True
            session.commit()
        except ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc
        except (OperationalError, TimeoutError, DBAPIError):
            if entering_commit:
                raise ConnectorPreparationUncertain(
                    "prepare_commit_uncertain"
                ) from None
            session.rollback()
            raise
    if rejection is not None or protocol_error is not None:
        code = (
            rejection.code
            if rejection is not None
            else getattr(protocol_error, "reason_code", "task_rejected")
        )
        await _record_denial(
            factory,
            actor=actor,
            config=config,
            call_id=call_id,
            tool_name=tool_name,
            capability=capability,
            arguments=arguments,
            reason=str(code),
            upstream_version=upstream_version,
        )
        if rejection is not None:
            raise rejection
        assert protocol_error is not None
        raise protocol_error
    assert prepared is not None

    settlement_started = False
    try:
        outcome = await forward()
        settlement_started = True
        return _record_tool_outcome(
            settle_factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    except asyncio.CancelledError:
        if not settlement_started:
            settlement_started = True
            await asyncio.shield(
                asyncio.to_thread(
                    _record_upstream_error,
                    settle_factory,
                    prepared,
                    actor=actor,
                    config=config,
                    arguments=arguments,
                    error_code="read_cancelled_in_flight",
                    upstream_status=None,
                    www_authenticate=None,
                    timed_out=False,
                    upstream_version=upstream_version,
                    now=now,
                )
            )
        raise
    except NextcloudUpstreamError as exc:
        if settlement_started:
            raise
        settlement_started = True
        return _record_upstream_error(
            settle_factory,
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
    except ConnectorLocalAbort as exc:
        if settlement_started:
            raise
        settlement_started = True
        return _record_upstream_error(
            settle_factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code=exc.code,
            upstream_status=exc.upstream_status,
            www_authenticate=None,
            timed_out=exc.code == "direct_read_deadline_exceeded",
            upstream_version=upstream_version,
            now=now,
        )
    except NextcloudConfigError:
        if settlement_started:
            raise
        settlement_started = True
        return _record_upstream_error(
            settle_factory,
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
    except TimeoutError:
        if settlement_started:
            raise
        settlement_started = True
        return _record_upstream_error(
            settle_factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code="direct_read_deadline_exceeded",
            upstream_status=None,
            www_authenticate=None,
            timed_out=True,
            upstream_version=upstream_version,
            now=now,
        )
    except Exception:
        if settlement_started:
            raise
        settlement_started = True
        return _record_upstream_error(
            settle_factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code="connector_internal_error",
            upstream_status=None,
            www_authenticate=None,
            timed_out=False,
            upstream_version=upstream_version,
            now=now,
        )


async def _record_denial(
    factory: Callable[[], Session],
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    call_id: str,
    tool_name: str,
    capability: str,
    arguments: Mapping[str, Any],
    reason: str,
    upstream_version: str | None,
) -> None:
    """Append the denial audit in its own transaction (never the rolled-back one)."""
    with factory() as session:
        _record_audit(
            session,
            actor=actor,
            action=AUDIT_DENIED,
            call_id=call_id,
            details=_audit_details(
                config=config,
                actor=actor,
                call_id=call_id,
                tool_name=tool_name,
                capability=capability,
                outcome_code=reason,
                arguments_hash=_arguments_hash(arguments),
                upstream_version=upstream_version,
            ),
        )
        session.commit()


def _record_upstream_error(
    factory: Callable[[], Session],
    prepared: PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    arguments: Mapping[str, Any],
    error_code: str,
    upstream_status: int | None,
    www_authenticate: str | None,
    timed_out: bool,
    upstream_version: str | None,
    now: datetime | None = None,
) -> ConnectorOutcome:
    """Record ``execution.timed_out`` / ``execution.failed`` and release the lease."""
    kind = "timed_out" if timed_out else "failed"
    # Only a refusal that proves nothing was created may stay a failure.
    unknown = (
        _is_confirmed_write(prepared)
        and error_code not in _NOT_SENT_ERROR_CODES
    )
    if unknown:
        kind, error_code = "unknown", WRITE_UNVERIFIED_CODE
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="lost" if unknown else kind,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(_stop_evidence_ref(prepared.call_id),),
            stop_confirmed=not unknown,
            error_code=error_code,
            reason=error_code,
            expected_revision=prepared.state_revision,
            boundary=B2_BOUNDARY,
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
        _record_audit(
            session,
            actor=actor,
            action=AUDIT_CALL,
            call_id=prepared.call_id,
            details=_audit_details(
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=error_code,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=_consume_keys(prepared.tool_name, arguments),
                arguments_hash=_arguments_hash(arguments),
                upstream_version=upstream_version,
            ),
        )
        session.flush()
        task_state = str(updated.state or "")
        session.commit()
    return ConnectorOutcome(
        kind=kind,
        error_code=error_code,
        outcome=None,
        upstream_status=upstream_status,
        www_authenticate=www_authenticate,
        task_id=prepared.task_id,
        task_state=str(task_state or ""),
        call_id=prepared.call_id,
        decision_id=prepared.decision_id,
        grant_id=prepared.grant_id,
    )


def _record_tool_outcome_in_session(
    session: Session,
    prepared: PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    arguments: Mapping[str, Any],
    outcome: ToolCallOutcome,
    upstream_version: str | None,
    now: datetime | None = None,
) -> tuple[ConnectorOutcome, Task]:
    """Record the upstream result inside ``session`` (caller owns commit/locks)."""
    evidence_ref = prepared.evidence_ref or _evidence_ref(prepared.call_id)
    result_ref = prepared.result_ref or _result_ref(prepared.call_id)
    content_bytes = len(
        json.dumps(
            {
                "content": list(outcome.content),
                "structured_content": outcome.structured_content,
            },
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    )
    is_tool_error = bool(outcome.is_error)
    error_code = None
    kind = "completed"
    if is_tool_error:
        if outcome.error_kind == "jsonrpc_error":
            error_code = "upstream_jsonrpc_error"
            kind = "jsonrpc_error"
        else:
            error_code = "upstream_tool_error"
            kind = "tool_error"
    verdict = _write_verdict(prepared, outcome)
    unknown = verdict == "uncertain"
    if unknown:
        kind, error_code = "unknown", WRITE_UNVERIFIED_CODE
    elif verdict == "refused" and not is_tool_error:
        kind, error_code = "tool_error", WRITE_REFUSED_CODE
    # A reply passed back to the client must not look like success.  Poll
    # replies stay exactly as the upstream sent them.
    if verdict in ("refused", "uncertain") and prepared.tool_name not in POLL_DONE_STATUS:
        outcome = replace(outcome, is_error=True)
    if kind != "completed":
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="lost" if unknown else "failed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(_stop_evidence_ref(prepared.call_id),),
            stop_confirmed=not unknown,
            error_code=error_code,
            reason=error_code,
            expected_revision=prepared.state_revision,
            boundary=B2_BOUNDARY,
            now=now,
        )
        if verdict == "refused":
            updated.result = {
                **dict(updated.result or {}),
                _NOT_WRITTEN_RESULT_KEY: True,
            }
            # Production sessions do not autoflush, and releasing the lease
            # reloads the task.
            session.flush()
    else:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="completed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            result_ref=result_ref,
            evidence_refs=(evidence_ref,),
            expected_revision=prepared.state_revision,
            boundary=B2_BOUNDARY,
            now=now,
        )
        updated = complete_task(
            session,
            task_id=prepared.task_id,
            actor=actor,
            result_ref=result_ref,
            evidence_refs=(evidence_ref,),
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            expected_revision=updated.state_revision,
            evidence=[
                EvidenceRecord(
                    criterion_id=prepared.criterion_id,
                    verifier_id=B2_VERIFIER_ID,
                    verifier_version=B2_VERIFIER_VERSION,
                    evidence_ref=evidence_ref,
                    observed="passed",
                    source="connector",
                )
            ],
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
    _record_audit(
        session,
        actor=actor,
        action=AUDIT_CALL,
        call_id=prepared.call_id,
        details=_audit_details(
            config=config,
            actor=actor,
            call_id=prepared.call_id,
            tool_name=prepared.tool_name,
            capability=prepared.capability,
            outcome_code=error_code or "ok",
            task_id=prepared.task_id,
            decision_id=prepared.decision_id,
            grant_id=prepared.grant_id,
            policy_version=prepared.policy_version,
            confirmation_id=prepared.confirmation_id,
            approval_id=prepared.approval_id,
            consumed_grant_keys=_consume_keys(prepared.tool_name, arguments),
            arguments_hash=_arguments_hash(arguments),
            response_bytes=content_bytes,
            content_blocks=len(outcome.content),
            upstream_version=upstream_version,
        ),
    )
    return (
        ConnectorOutcome(
            kind=kind,
            error_code=error_code,
            outcome=outcome,
            task_id=prepared.task_id,
            task_state=str(updated.state or ""),
            call_id=prepared.call_id,
            decision_id=prepared.decision_id,
            grant_id=prepared.grant_id,
        ),
        updated,
    )


def _record_tool_outcome(
    factory: Callable[[], Session],
    prepared: PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    arguments: Mapping[str, Any],
    outcome: ToolCallOutcome,
    upstream_version: str | None,
    now: datetime | None = None,
) -> ConnectorOutcome:
    """Record the upstream result: success completes; business errors fail."""
    with factory() as session:
        result, _task = _record_tool_outcome_in_session(
            session,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
        session.commit()
    return result


# ---------------------------------------------------------------------------
# Write confirm calls (Issue #113, ADR-011 §3.5/§3.6/§3.8)
# ---------------------------------------------------------------------------


def _rfc3339(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _join_decision_url(base_url: str | None, path: str) -> str | None:
    if not base_url:
        return None
    return base_url.rstrip("/") + path


def _decision_record(session: Session, task: Task) -> GovernanceDecisionRecord | None:
    if not task.decision_id:
        return None
    return session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )


def build_write_call_plan(
    *,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: B2ConnectorConfig,
    attempt: int = 1,
) -> WriteCallPlan:
    """Build the deterministic payload/hash/key of one governed write call.

    The JCS SHA-256 covers the complete upstream call (tool name, every
    argument, the ``confirm`` flag and the ``plan_state`` value) *and* the
    task execution payload (goal, connector-level scope, requested
    capabilities, execution mode).  No random identifier enters the hash: any
    changed argument (including ``plan_state``) addresses a different call.

    ``attempt`` (1-based) is part of the goal summary and therefore of the
    payload hash, but the *call identity* (``client_task_ref`` /
    ``correlation_id``, derived from the attempt-independent ``content_digest``)
    is shared by every attempt of the same call: a terminal predecessor never
    blocks a fresh governed attempt (M1), while an in-flight one is reused.
    """
    args = dict(arguments)
    scope = {
        "scope_type": "connector",
        "connector_ids": [B2_CONNECTOR_ID],
        "data_classifications": list(config.data_classifications),
    }
    targets = decision_targets(
        capability=capability, tool_name=tool_name, arguments=args
    )
    if targets.verified and not targets.presentable:
        # No values in the message: it reaches MCP clients and logs.
        raise ConnectorRejected(
            "invalid_arguments",
            message="send targets cannot be shown in full for a decision",
        )
    try:
        content_digest = payload_hash(
            {
                "tool_name": tool_name,
                "arguments": args,
                "capability": capability,
                "resource_scope": scope,
            }
        ).split(":", 1)[1]
    except (TypeError, ValueError):
        raise ConnectorRejected(
            "invalid_arguments", message="arguments are not canonical JSON"
        ) from None
    evidence_ref = f"evidence:nextcloud:write:{content_digest[:32]}-{attempt}"
    result_ref = f"result_{content_digest[:32]}-{attempt}"
    goal = validate_goal(
        {
            "summary": (
                f"Nextcloud write call {tool_name} (attempt {attempt})"
                if attempt > 1
                else f"Nextcloud write call {tool_name}"
            ),
            "completion_criteria": [
                {
                    "criterion_id": B2_WRITE_CRITERION_ID,
                    "type": "verifier_result",
                    "verifier": {
                        "verifier_id": B2_VERIFIER_ID,
                        "version": B2_VERIFIER_VERSION,
                    },
                    "expected": "passed",
                    "evidence_ref": evidence_ref,
                }
            ],
            "out_of_scope": ["Direct upstream MCP access bypassing AgentMgr"],
        }
    )
    execution_payload = {
        "tool_name": tool_name,
        "capability": capability,
        "confirm": True,
        "plan_state": args.get("plan_state"),
        "arguments": args,
        "goal": goal,
        "resource_scope": scope,
        "requested_capabilities": [capability],
        "execution_mode": B2_EXECUTION_MODE,
        "attempt": attempt,
    }
    try:
        payload_hash_value = payload_hash(execution_payload)
    except (TypeError, ValueError):
        raise ConnectorRejected(
            "invalid_arguments", message="arguments are not canonical JSON"
        ) from None
    return WriteCallPlan(
        tool_name=tool_name,
        capability=capability,
        arguments=args,
        attempt=attempt,
        goal=goal,
        resource_scope=scope,
        execution_payload=execution_payload,
        payload_hash=payload_hash_value,
        content_digest=content_digest,
        idempotency_key=f"idem_nc_w_{content_digest[:44]}_{attempt}",
        client_task_ref=f"ncw_{content_digest[:24]}",
        correlation_id=f"corr_{content_digest[:24]}",
        evidence_ref=evidence_ref,
        result_ref=result_ref,
    )


#: States of the most recent same-call task that the call can still advance
#: (reuse); anything dispatched/running/verifying is in flight and refused;
#: every terminal state opens a fresh governed attempt (Issue #113 M1).
_B2_ADVANCEABLE_STATES = frozenset(
    {"awaiting_confirmation", "awaiting_approval", "queued"}
)
_B2_IN_FLIGHT_STATES = frozenset({"dispatched", "running", "verifying"})
_B2_PROTECTED_PLAN_STATES = (
    _B2_ADVANCEABLE_STATES
    | _B2_IN_FLIGHT_STATES
    | frozenset({"unknown", "needs_human", "cancel_requested"})
)


def _is_plan_bound_task(session: Session, task_id: str) -> bool:
    """Whether ``task_id`` is bound to a plan/online-handoff step."""
    return (
        session.scalar(
            select(PlanStepTask.id)
            .where(PlanStepTask.task_id == task_id)
            .limit(1)
        )
        is not None
    )


def _has_bound_online_handoff(session: Session, task_ids: list[str]) -> bool:
    """Whether any of ``task_ids`` has an ``OnlineHandoff`` still in ``BOUND``."""
    if not task_ids:
        return False
    return (
        session.scalar(
            select(OnlineHandoff.id)
            .where(
                OnlineHandoff.task_id.in_(task_ids),
                OnlineHandoff.status == "BOUND",
            )
            .limit(1)
        )
        is not None
    )


def _latest_call_task(
    session: Session, *, actor: GovernancePrincipal, plan: WriteCallPlan
) -> Task | None:
    """Most recent B2 write task of this requester's identical confirm call.

    Only tasks created by this connector count (``_is_b2_write_task``): a B1
    task whose client-chosen ``client_task_ref`` happens to collide must never
    be treated as this call's governed attempt (Issue #113 N5).  If any
    matching B2 write task is linked to a ``BOUND`` :class:`OnlineHandoff`
    (even when the task itself is terminal or shadowed by a newer standalone
    task), a standalone headerless call must be refused with
    ``handoff_task_bound`` (P4-3 / #202).
    """
    rows = session.scalars(
        select(Task)
        .where(
            Task.requester_principal_id == actor.principal_id,
            Task.client_task_ref == plan.client_task_ref,
        )
        .order_by(Task.id.desc())
    )
    b2_tasks = [task for task in rows if _is_b2_write_task(task)]
    if not b2_tasks:
        return None
    if _has_bound_online_handoff(session, [task.task_id for task in b2_tasks]):
        raise ConnectorRejected(
            "handoff_task_bound",
            message="this call is bound to an online handoff task",
        )
    for task in b2_tasks:
        if _is_plan_bound_task(session, task.task_id):
            if task.state in _B2_PROTECTED_PLAN_STATES:
                raise ConnectorRejected(
                    "handoff_task_bound",
                    message="this call is bound to an online handoff task",
                )
            continue
        return task
    return None


def _call_attempt_count(
    session: Session, *, actor: GovernancePrincipal, plan: WriteCallPlan
) -> int:
    """How many B2 write tasks this requester already has for this call."""
    rows = session.scalars(
        select(Task).where(
            Task.requester_principal_id == actor.principal_id,
            Task.client_task_ref == plan.client_task_ref,
        )
    )
    return sum(1 for task in rows if _is_b2_write_task(task))


def _business_call_key(tool_name: str, arguments: Mapping[str, Any]) -> str:
    """Digest of what a write does, used only to detect duplicates.

    ``plan_state`` and the capability id are left out, so a new preview or
    another entry point cannot hide an earlier write.  Authorization and
    idempotency stay bound to the full :class:`WriteCallPlan`.
    """
    business = {k: v for k, v in arguments.items() if k != "plan_state"}
    return payload_hash({"tool_name": tool_name, "arguments": business})


def _lock_write_call(
    session: Session, *, actor: GovernancePrincipal, plan: WriteCallPlan
) -> None:
    """Serialize entry points on one business call until the transaction ends."""
    key = _business_call_key(plan.tool_name, plan.arguments)
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"ncwrite:{actor.principal_id}:{key}"},
    )


def _business_call_tasks(
    session: Session, *, actor: GovernancePrincipal, plan: WriteCallPlan
) -> list[Task]:
    """This requester's write tasks doing the same thing, from any entry point."""
    key = _business_call_key(plan.tool_name, plan.arguments)
    rows = session.scalars(
        select(Task)
        .where(
            Task.requester_principal_id == actor.principal_id,
            Task.policy_set_id == NEXTCLOUD_POLICY_SET_ID,
            Task.payload["tool_name"].as_string() == plan.tool_name,
        )
        .order_by(Task.id.desc())
        .execution_options(populate_existing=True)
    )
    matches: list[Task] = []
    for task in rows:
        payload = task.payload if isinstance(task.payload, Mapping) else {}
        arguments = payload.get("arguments")
        if (
            _is_b2_write_task(task)
            and payload.get("confirm") is True
            and isinstance(arguments, Mapping)
            and _business_call_key(plan.tool_name, arguments) == key
        ):
            matches.append(task)
    return matches


def _unsettled_code(task: Task) -> str | None:
    """Why ``task`` forbids another write of the same call, if it does."""
    if task.state in _B2_IN_FLIGHT_STATES or task.state == "cancel_requested":
        return "task_in_flight"
    if task.state in {"unknown", "needs_human"}:
        return WRITE_UNVERIFIED_CODE
    result = task.result if isinstance(task.result, Mapping) else {}
    if (
        task.state in {"failed", "timed_out", "cancelled", "denied"}
        and task.attempt >= 1
        and not _proven_not_written(result)
    ):
        return WRITE_UNVERIFIED_CODE
    return None


def _proven_not_written(result: Mapping[str, Any]) -> bool:
    """Whether an ended attempt carries proof that nothing was written.

    A human decision may end a task without any conclusion, which proves nothing.
    """
    conclusion = result.get("side_effect_conclusion")
    if conclusion == "PRESENT":
        return False
    return (
        conclusion == "NONE"
        or result.get("error_code") in _NO_WRITE_ERROR_CODES
        or result.get(_NOT_WRITTEN_RESULT_KEY) is True
        or bool(result.get("plan_changed"))
    )


def _refuse_duplicate_write(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    standalone: bool,
    own_task_id: str | None = None,
) -> None:
    """Refuse a write while the same business call is bound or unsettled.

    ``standalone`` is the direct entry, which also yields to any open handoff.
    A handoff may bind beside a waiting standalone task: from then on the
    standalone entry is refused, so that task cannot run.
    """
    for task in _business_call_tasks(session, actor=actor, plan=plan):
        if task.task_id == own_task_id:
            continue
        bound = _has_bound_online_handoff(session, [task.task_id])
        code = _unsettled_code(task)
        waiting = task.state in _B2_ADVANCEABLE_STATES
        if standalone and (
            bound
            or (
                (waiting or code is not None)
                and _is_plan_bound_task(session, task.task_id)
            )
        ):
            code = "handoff_task_bound"
        elif waiting and bound:
            code = "task_in_flight"
        if code is not None:
            raise ConnectorRejected(
                code, message="an earlier write of this call is not settled"
            )


def _written_since(
    session: Session, *, actor: GovernancePrincipal, plan: WriteCallPlan, task: Task
) -> bool:
    """Whether the same call was written after ``task`` opened its gate."""
    return any(
        other.task_id != task.task_id
        and other.state in {"succeeded", "partial_success"}
        and _as_utc(other.updated_at) >= _as_utc(task.created_at)
        for other in _business_call_tasks(session, actor=actor, plan=plan)
    )


def _plan_for_task(
    task: Task, *, config: B2ConnectorConfig
) -> WriteCallPlan:
    """Rebuild the exact plan a governed task was created under."""
    payload = dict(task.payload or {})
    attempt = payload.get("attempt")
    tool_name = str(payload.get("tool_name") or "")
    capability = str(payload.get("capability") or "")
    arguments = payload.get("arguments")
    if (
        not isinstance(attempt, int)
        or attempt < 1
        or not tool_name
        or not capability
        or not isinstance(arguments, Mapping)
    ):
        raise ConnectorRejected(
            "payload_hash_mismatch",
            message="the governed task payload is not a write call plan",
        )
    return build_write_call_plan(
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        config=config,
        attempt=attempt,
    )


def _validate_reused_write_task(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    config: B2ConnectorConfig,
) -> tuple[Task, WriteCallPlan, bool]:
    """Re-verify a standalone task returned idempotently by ``submit_task``.

    Never mutates ``task.result`` and rejects any plan-bound task.
    """
    with session.no_autoflush:
        fresh = session.scalar(
            select(Task)
            .where(Task.task_id == task.task_id)
            .execution_options(populate_existing=True)
        )
        is_plan_bound = (
            fresh is not None and _is_plan_bound_task(session, fresh.task_id)
        )
    if fresh is None:
        raise ConnectorRejected(
            "task_create_conflict",
            message="the governed call could not be recorded; retry",
        )
    if is_plan_bound:
        raise ConnectorRejected(
            "handoff_task_bound",
            message="this call is bound to an online handoff task",
        )
    if (
        fresh.company_id != actor.company_id
        or fresh.requester_principal_id != actor.principal_id
        or not _is_b2_write_task(fresh)
    ):
        raise ConnectorRejected(
            "task_create_conflict",
            message="the governed call conflicted with an existing task",
        )
    reused_plan = _plan_for_task(fresh, config=config)
    if (
        reused_plan.payload_hash != fresh.payload_hash
        or reused_plan.client_task_ref != plan.client_task_ref
    ):
        raise ConnectorRejected(
            "payload_hash_mismatch",
            message="the call payload does not match the governed task",
        )
    if fresh.state in _B2_IN_FLIGHT_STATES:
        raise ConnectorRejected(
            "task_in_flight",
            message="an attempt of this call is already executing; retry later",
        )
    if fresh.state not in _B2_ADVANCEABLE_STATES:
        raise ConnectorRejected(
            "task_create_conflict",
            message="the governed call could not be recorded; retry",
        )
    return fresh, reused_plan, False


def _open_write_task_impl(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    config: B2ConnectorConfig,
    now: datetime | None = None,
    base_url: str | None = None,
    reuse_existing: bool = True,
    seal_plan_state: bool = False,
) -> tuple[Task, WriteCallPlan, bool]:
    """Open (or, when ``reuse_existing`` is true, reuse) a governed write task."""
    timestamp = now or datetime.now(UTC)
    if reuse_existing:
        _refuse_duplicate_write(session, actor=actor, plan=plan, standalone=True)
        latest = _latest_call_task(session, actor=actor, plan=plan)
        if latest is not None:
            effective = _plan_for_task(latest, config=config)
            if effective.payload_hash != latest.payload_hash:
                raise ConnectorRejected(
                    "payload_hash_mismatch",
                    message="the call payload does not match the governed task",
                )
            if latest.state in _B2_ADVANCEABLE_STATES:
                # A gate opened before a later write of this call is stale.
                if not _written_since(session, actor=actor, plan=plan, task=latest):
                    return latest, effective, False
            if latest.state in {"unknown", "needs_human"}:
                # The earlier send may have taken effect: a person reconciles it.
                raise ConnectorRejected(
                    WRITE_UNVERIFIED_CODE,
                    message="an earlier attempt has an unverified result",
                )
            if latest.state in _B2_IN_FLIGHT_STATES:
                raise ConnectorRejected(
                    "task_in_flight",
                    message="an attempt of this call is already executing; retry later",
                )
            if latest.state == "failed" and bool(
                (latest.result or {}).get("plan_changed")
            ):
                # The upstream answered this confirm call with a fresh plan: the
                # stale plan can never be applied, so the retry surfaces the
                # recorded new plan's gate (never a re-confirmation of stale data).
                reopened = _reopen_for_new_plan(
                    session,
                    actor=actor,
                    plan=effective,
                    new_plan_state=(latest.result or {}).get("new_plan_state"),
                    config=config,
                    base_url=base_url,
                    now=timestamp,
                )
                if reopened is not None:
                    new_task, _new_gate, new_plan = reopened
                    return new_task, new_plan, True
                raise ConnectorRejected(
                    PLAN_CHANGED_CODE,
                    message="the upstream plan changed; this call was not applied",
                )
            if latest.state == "denied":
                # Make the recorded refusal visible once more (idempotent) before
                # the fresh attempt opens its own gates.
                _enqueue_gate_rejected(
                    session,
                    task=latest,
                    reason_code=_denied_code(session, latest),
                    base_url=base_url,
                )
            # Any other terminal state: fall through to a fresh attempt.

    attempt = _call_attempt_count(session, actor=actor, plan=plan) + 1
    for _remaining in (2, 1, 0):
        effective = (
            plan
            if attempt == plan.attempt
            else build_write_call_plan(
                capability=plan.capability,
                tool_name=plan.tool_name,
                arguments=plan.arguments,
                config=config,
                attempt=attempt,
            )
        )
        policy = _active_policy(session, company_id=actor.company_id)
        rule = _matched_rule(
            policy, effective.capability, config, tool_name=effective.tool_name
        )
        approver: GovernancePrincipal | None = None
        if rule.required_approval:
            approver = resolve_approver(
                session,
                employee_id=actor.employee_id,
                company_id=actor.company_id,
                capability=effective.capability,
                policy_context={
                    "capability": effective.capability,
                    "rule": rule,
                    "policy": policy,
                },
            )
            if approver is None:
                # Frozen task error code (app/tasks/errors.py): the independent
                # approver could not be resolved from the directory -- fail closed.
                raise ConnectorRejected(
                    "task_approver_unresolved",
                    message="an independent approver could not be resolved",
                )
        # A confirmation bound to the trusted page requires the task SLA to
        # name the web channel (app/tasks/service.py::_base_context; 契约 §6.1).
        sla = {"confirmation_channel": "web"} if rule.required_confirmation else {}
        try:
            created_tasks: list[Task] = []
            pre_pending = tuple(
                obj for obj in session.new if isinstance(obj, Task)
            )

            def _on_pending_to_persistent(
                _session: Session, instance: object
            ) -> None:
                if isinstance(instance, Task) and not any(
                    obj is instance for obj in pre_pending
                ):
                    created_tasks.append(instance)

            sealed = (
                seal_payload(effective.execution_payload) if seal_plan_state else None
            )

            def _seal_before_insert(pending: Session, *_: object) -> None:
                # Swap before the INSERT so plan_state never reaches the
                # database. payload_hash keeps covering the complete payload.
                for obj in pending.new:
                    if (
                        isinstance(obj, Task)
                        and obj.idempotency_key == effective.idempotency_key
                        and obj.payload_hash == effective.payload_hash
                    ):
                        obj.payload = sealed
                        obj.result = {
                            **dict(obj.result or {}),
                            STORED_PAYLOAD_HASH_KEY: payload_hash(sealed),
                        }

            event.listen(
                session, "pending_to_persistent", _on_pending_to_persistent
            )
            if sealed is not None:
                event.listen(session, "before_flush", _seal_before_insert)
            try:
                with session.begin_nested():
                    task = submit_task(
                        session,
                        requester=actor,
                        idempotency_key=effective.idempotency_key,
                        goal=effective.goal,
                        owner=actor,
                        executor=actor,
                        assignee=actor,
                        approver=approver,
                        summary=effective.goal["summary"],
                        priority="normal",
                        sla=sla,
                        execution_mode=B2_EXECUTION_MODE,
                        dispatch_mode="online",
                        resource_scope=effective.resource_scope,
                        requested_capabilities=(effective.capability,),
                        policy_set_id=NEXTCLOUD_POLICY_SET_ID,
                        payload=effective.execution_payload,
                        max_attempts=1,
                        retry_budget=0,
                        retry_safe=False,
                        max_calls=int(rule.max_calls),
                        max_runtime_seconds=int(rule.max_runtime_seconds or 300),
                        client_task_ref=effective.client_task_ref,
                        correlation_id=effective.correlation_id,
                        now=timestamp,
                    )
                    was_created = any(obj is task for obj in created_tasks)
                    if not was_created:
                        if not reuse_existing:
                            raise ConnectorRejected(
                                "task_create_conflict",
                                message="handoff binding requires a newly created task",
                            )
                        return _validate_reused_write_task(
                            session,
                            task=task,
                            actor=actor,
                            plan=plan,
                            config=config,
                        )
            finally:
                event.remove(
                    session, "pending_to_persistent", _on_pending_to_persistent
                )
                if sealed is not None:
                    event.remove(session, "before_flush", _seal_before_insert)
        except IntegrityError:
            # Concurrent identical first call: on the standalone path return
            # the winner's advanceable task; handoff binding never reuses one.
            if reuse_existing:
                winner = _latest_call_task(session, actor=actor, plan=plan)
                if winner is not None and winner.state in _B2_ADVANCEABLE_STATES:
                    return _validate_reused_write_task(
                        session,
                        task=winner,
                        actor=actor,
                        plan=plan,
                        config=config,
                    )
            if _remaining:
                attempt = _call_attempt_count(
                    session, actor=actor, plan=plan
                ) + 1
                continue
            raise ConnectorRejected(
                "task_create_conflict",
                message="the governed call could not be recorded; retry",
            ) from None
        task.result = {
            **dict(task.result or {}),
            "governed_bypass_possible": bool(config.governed_bypass_possible),
            "boundary": B2_BOUNDARY,
            "tool_name": effective.tool_name,
            "capability": effective.capability,
            "evidence_ref": effective.evidence_ref,
            "result_ref": effective.result_ref,
        }
        session.flush()
        return task, effective, True
    raise ConnectorRejected(
        "task_create_conflict",
        message="the governed call could not be recorded; retry",
    )


def open_write_task(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    config: B2ConnectorConfig,
    now: datetime | None = None,
    base_url: str | None = None,
) -> tuple[Task, WriteCallPlan, bool]:
    """Return the governed write task to act on for ``plan`` and its plan.

    Lifecycle rules (Issue #113 M1: a terminal attempt never blocks the same
    call again, and nothing is ever forwarded without a fresh, unconsumed,
    web-bound decision matching the exact payload hash):

    * the **most recent** task of this requester's identical call (same
      ``client_task_ref``, i.e. same tool/arguments/capability/scope) is
      **reused** while it can still advance (``awaiting_confirmation`` /
      ``awaiting_approval`` / ``queued``);
    * an in-flight attempt (``dispatched`` / ``running`` / ``verifying``)
      refuses the duplicate call (``task_in_flight``) instead of opening a
      second task;
    * any **terminal** state (``succeeded`` / ``failed`` / ``denied`` /
      ``cancelled`` / ``timed_out`` / ``partial_success``) opens a **fresh**
      governed task with a new unique idempotency key and runs the full gates
      again -- except a ``failed`` task that recorded ``plan_changed``, whose
      recorded new plan is reopened instead;
    * on creation the task runs through ``submit_task`` / the PDP against the
      published ``polset_nextcloud`` policy only: the matched rule's explicit
      budget and gates decide what happens (no gate -> queued, confirmation ->
      bound confirmation + ``awaiting_confirmation``, approval -> resolved
      independent approver + ``awaiting_approval``, deny -> ``denied``).

    The returned plan always reproduces the returned task's payload hash
    (rebuild from the stored payload when the latest task is not attempt 1).
    A concurrent identical first call loses the unique-key race gracefully:
    the constraint violation is caught and the winner's advanceable task is
    returned (never an unhandled error).
    """
    return _open_write_task_impl(
        session,
        actor=actor,
        plan=plan,
        config=config,
        now=now,
        base_url=base_url,
        reuse_existing=True,
    )


def _latest_pending_confirmation(
    session: Session, task: Task
) -> TaskConfirmation | None:
    return session.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.status == "pending",
            TaskConfirmation.payload_hash == task.payload_hash,
        )
        .order_by(TaskConfirmation.id.desc())
        .limit(1)
    )


def _ensure_gate_confirmation(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    now: datetime,
) -> TaskConfirmation:
    """Return a usable pending web-bound confirmation, minting a fresh one if needed.

    The auto-minted confirmation of :func:`app.tasks.service._open_confirmation`
    already carries the web binding; when it has expired (or predates the
    binding) a new bound confirmation for the same payload is minted through
    ``create_confirmation(channel_binding=...)``.  Nothing is satisfied here.
    """
    binding = web_channel_binding_for_task(session, task)
    row = _latest_pending_confirmation(session, task)
    if (
        row is not None
        and _as_utc(row.expires_at) > now
        and (binding is None or row.channel_binding == binding)
    ):
        return row
    if binding is None:
        raise ConnectorRejected(
            "confirmation_missing",
            message="the confirmation gate is not bound to the trusted web page",
        )
    return create_confirmation(
        session,
        task_id=task.task_id,
        actor=actor,
        payload=task.payload,
        channel_binding=binding,
        now=now,
    )


def _task_write_facts(task: Task) -> tuple[str, str]:
    capability = (task.requested_capabilities or [""])[0]
    payload = dict(task.payload or {})
    tool_name = payload.get("tool_name") or (task.result or {}).get("tool_name") or ""
    return str(capability), str(tool_name)


def _is_b2_write_task(task: Task) -> bool:
    """Whether ``task`` is a governed write task of THIS connector (Issue #113 N2).

    Only such tasks carry a Nextcloud trusted-page gate: the connector marker
    stamped at creation (``result.boundary == "b2_pep"``), the governed
    execution mode and the Nextcloud policy set.  B1 tasks waiting on a gate
    (or any other connector's tasks) report no ``pending_gate`` through B2.
    """
    if task.execution_mode != B2_EXECUTION_MODE:
        return False
    if task.policy_set_id != NEXTCLOUD_POLICY_SET_ID:
        return False
    result = task.result if isinstance(task.result, Mapping) else {}
    return result.get("boundary") == B2_BOUNDARY


def _previous_terminal_attempt(
    session: Session, *, task: Task
) -> tuple[str, str] | None:
    """Most recent terminal B2 write predecessor of this call's attempt family (M1 hint).

    Only tasks created by this connector count (``_is_b2_write_task``), matching
    ``_latest_call_task`` / ``_call_attempt_count`` (Issue #113 N5, Issue #142
    optional 1): a B1 task whose client-chosen ``client_task_ref`` collides must
    never appear as the previous attempt of a governed write gate.
    """
    rows = session.scalars(
        select(Task)
        .where(
            Task.requester_principal_id == task.requester_principal_id,
            Task.client_task_ref == task.client_task_ref,
            Task.task_id != task.task_id,
            Task.state.in_(TASK_TERMINAL_STATES | {"failed"}),
        )
        .order_by(Task.id.desc())
    )
    for predecessor in rows:
        if _is_b2_write_task(predecessor) and not _is_plan_bound_task(
            session, predecessor.task_id
        ):
            return predecessor.task_id, predecessor.state
    return None


def _gate_for_task(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal | None,
    now: datetime,
    base_url: str | None,
    mint: bool,
) -> WriteGate | None:
    """Describe the pending gate of ``task`` (or ``None`` when it has none)."""
    if not _is_b2_write_task(task):
        return None
    capability, tool_name = _task_write_facts(task)
    previous = _previous_terminal_attempt(session, task=task)
    if task.state == "awaiting_confirmation":
        if mint:
            if actor is None:
                raise ConnectorRejected("confirmation_missing", message="no actor")
            confirmation = _ensure_gate_confirmation(
                session, task=task, actor=actor, now=now
            )
        else:
            confirmation = _latest_pending_confirmation(session, task)
        if confirmation is None:
            return None
        path = trusted_decision_path(
            task.task_id, confirmation_id=confirmation.confirmation_id
        )
        expires = _as_utc(confirmation.expires_at)
        return WriteGate(
            gate=GATE_CONFIRMATION,
            status="awaiting_confirmation",
            task_id=task.task_id,
            capability=capability,
            tool_name=tool_name,
            payload_hash=str(task.payload_hash or ""),
            confirmation_id=confirmation.confirmation_id,
            expires_at=expires,
            ttl_seconds=max(0, int((expires - now).total_seconds())),
            decision_path=path,
            decision_url=_join_decision_url(base_url, path),
            previous_attempt=previous,
        )
    if task.state == "awaiting_approval":
        record = _decision_record(session, task)
        expires = (
            _as_utc(record.expires_at)
            if record is not None
            else now + timedelta(seconds=APPROVAL_TTL_SECONDS)
        )
        path = trusted_decision_path(task.task_id)
        return WriteGate(
            gate=GATE_APPROVAL,
            status="awaiting_approval",
            task_id=task.task_id,
            capability=capability,
            tool_name=tool_name,
            payload_hash=str(task.payload_hash or ""),
            confirmation_id=None,
            expires_at=expires,
            ttl_seconds=max(0, int((expires - now).total_seconds())),
            decision_path=path,
            decision_url=_join_decision_url(base_url, path),
            previous_attempt=previous,
        )
    return None


def describe_write_gate(
    task: Task,
    *,
    session: Session | None = None,
    now: datetime | None = None,
    base_url: str | None = None,
) -> dict[str, Any] | None:
    """Read-only pending-gate document for B2 ``governance.get_task/get_result``.

    Never mints, satisfies or consumes anything; returns ``None`` for a task
    that is not waiting on a gate or that is not a B2 Nextcloud write task
    (a B1 task awaiting a decision never gains a Nextcloud gate here).
    """
    timestamp = now or datetime.now(UTC)
    if task.state not in {"awaiting_confirmation", "awaiting_approval"}:
        return None
    if not _is_b2_write_task(task):
        return None
    if session is not None:
        gate = _gate_for_task(
            session,
            task=task,
            actor=None,
            now=timestamp,
            base_url=base_url,
            mint=False,
        )
        return gate.as_document() if gate is not None else None
    with SessionLocal() as own:
        loaded = own.scalar(select(Task).where(Task.task_id == task.task_id))
        if loaded is None:
            return None
        gate = _gate_for_task(
            own,
            task=loaded,
            actor=None,
            now=timestamp,
            base_url=base_url,
            mint=False,
        )
        return gate.as_document() if gate is not None else None


def _gate_event_fields(gate: WriteGate) -> dict[str, Any]:
    """Whitelisted notification payload of one gate (no arguments/credentials)."""
    fields: dict[str, Any] = {
        "task_id": gate.task_id,
        "gate": gate.gate,
        "status": gate.status,
        "capability": gate.capability,
        "tool_name": gate.tool_name,
        "summary": f"Nextcloud write call {gate.tool_name}",
        "payload_hash": gate.payload_hash,
        "confirmation_id": gate.confirmation_id,
        "decision_path": gate.decision_path,
        "ttl_seconds": gate.ttl_seconds,
        "expires_at": _rfc3339(gate.expires_at),
    }
    if gate.decision_url is not None:
        fields["decision_url"] = gate.decision_url
    return fields


def _enqueue_gate_event(
    session: Session,
    *,
    event_type: str,
    task: Task,
    payload: Mapping[str, Any],
    idempotency_key: str,
) -> None:
    """Enqueue one gate Outbox event (Issue #113, ADR-011 §3.8 第 2 条).

    The Outbox ``idempotency_key`` column is globally unique, so the Issue's
    dedup key ``f"{event_type}:{idempotency_key}"`` is what is stored there:
    the same gate occurrence may legitimately surface as
    ``governance.confirmation_required`` *and* later as
    ``governance.gate_decided`` without one swallowing the other.
    """
    enqueue_event(
        session,
        event_type=event_type,
        aggregate_type="task",
        aggregate_id=task.task_id,
        idempotency_key=f"{event_type}:{idempotency_key}",
        payload=dict(payload),
    )


def _enqueue_gate_surfaced(
    session: Session, *, task: Task, gate: WriteGate
) -> None:
    if gate.gate == GATE_CONFIRMATION:
        event_type = EVENT_CONFIRMATION_REQUIRED
        key = f"{task.task_id}:confirmation:{gate.confirmation_id}"
    else:
        event_type = EVENT_APPROVAL_REQUIRED
        key = f"{task.task_id}:approval:{task.state_revision}"
    _enqueue_gate_event(
        session,
        event_type=event_type,
        task=task,
        payload=_gate_event_fields(gate),
        idempotency_key=key,
    )


def _enqueue_gate_decided(
    session: Session,
    *,
    task: Task,
    prepared: PreparedReadCall,
    base_url: str | None,
) -> None:
    capability, _tool_name = _task_write_facts(task)
    summary = task.summary or ""
    for gate, ref in (
        (GATE_CONFIRMATION, prepared.confirmation_id),
        (GATE_APPROVAL, prepared.approval_id),
    ):
        if not ref:
            continue
        if gate == GATE_CONFIRMATION:
            path = trusted_decision_path(task.task_id, confirmation_id=ref)
        else:
            path = trusted_decision_path(task.task_id)
        payload: dict[str, Any] = {
            "task_id": task.task_id,
            "gate": gate,
            "result": "decided",
            "capability": capability,
            "tool_name": prepared.tool_name,
            "summary": summary,
            "payload_hash": str(task.payload_hash or ""),
            "confirmation_id": ref if gate == GATE_CONFIRMATION else None,
            "approval_id": ref if gate == GATE_APPROVAL else None,
            "decision_path": path,
        }
        url = _join_decision_url(base_url, path)
        if url is not None:
            payload["decision_url"] = url
        _enqueue_gate_event(
            session,
            event_type=EVENT_GATE_DECIDED,
            task=task,
            payload=payload,
            idempotency_key=f"{task.task_id}:{gate}:{ref}",
        )


_CONFIRMATION_REASONS = frozenset(
    {
        "confirmation_missing",
        "confirmation_required",
        "task_confirmation_expired",
        "task_confirmation_channel_mismatch",
        "task_confirmation_identity_ref_mismatch",
        "task_confirmation_actor_invalid",
        "task_confirmation_not_found",
        "payload_hash_mismatch",
        "replay_detected",
    }
)
_APPROVAL_REASONS = frozenset(
    {
        "approval_missing",
        "approval_required",
        "approval_rejected",
        "self_approval_forbidden",
        "separation_of_duties_violation",
        "task_approval_not_found",
        "task_approval_actor_invalid",
        "task_approver_unresolved",
    }
)


def _rejected_gate(reason_code: str) -> str:
    if reason_code in _CONFIRMATION_REASONS:
        return GATE_CONFIRMATION
    if reason_code in _APPROVAL_REASONS:
        return GATE_APPROVAL
    return "execution"


def _enqueue_gate_rejected(
    session: Session,
    *,
    task: Task,
    reason_code: str,
    base_url: str | None,
) -> None:
    capability, tool_name = _task_write_facts(task)
    path = trusted_decision_path(task.task_id)
    payload: dict[str, Any] = {
        "task_id": task.task_id,
        "gate": _rejected_gate(reason_code),
        "result": "rejected",
        "reason_code": reason_code,
        "capability": capability,
        "tool_name": tool_name,
        "summary": task.summary or "",
        "payload_hash": str(task.payload_hash or ""),
        "confirmation_id": (
            (task.confirmation_ref or {}).get("confirmation_id")
            if isinstance(task.confirmation_ref, Mapping)
            else None
        ),
        "decision_path": path,
    }
    url = _join_decision_url(base_url, path)
    if url is not None:
        payload["decision_url"] = url
    _enqueue_gate_event(
        session,
        event_type=EVENT_GATE_DECIDED,
        task=task,
        payload=payload,
        idempotency_key=f"{task.task_id}:rejected:{task.state_revision}",
    )


def _dispatch_queued_write(
    session: Session,
    *,
    task: Task,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    call_id: str,
    now: datetime | None = None,
) -> PreparedReadCall:
    """Claim, dispatch and PEP-recheck one queued write task (same transaction)."""
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=B2_EXECUTION_MODE,
        now=now,
    )
    fencing_token = int(claim.lease.fencing_token)
    execution_ref = "exec_" + call_id[len("call_") :]
    task = start_attempt(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=_start_evidence_ref(call_id),
        expected_revision=task.state_revision,
        boundary=B2_BOUNDARY,
        now=now,
    )
    # The executor's consume step always names the decision channel ("web"):
    # a web-bound confirmation is consumed only by an execution that follows
    # the trusted-page decision (ADR-011 §3.6 第 3 条).
    recheck = recheck_execution(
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
    )
    confirmation_ref = task.confirmation_ref if isinstance(task.confirmation_ref, Mapping) else {}
    approval_ref = task.approval_ref if isinstance(task.approval_ref, Mapping) else {}
    return PreparedReadCall(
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
        criterion_id=B2_WRITE_CRITERION_ID,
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


def _denied_code(session: Session, task: Task) -> str:
    event = session.scalar(
        select(TaskEvent)
        .where(
            TaskEvent.task_id == task.task_id,
            TaskEvent.event_type.in_(
                (
                    "confirmation.rejected",
                    "approval.rejected",
                    "governance.denied",
                    "human.authorization_revoked",
                )
            ),
        )
        .order_by(TaskEvent.id.desc())
        .limit(1)
    )
    if event is not None:
        reason = (event.payload or {}).get("reason_code")
        if isinstance(reason, str) and reason:
            return reason
    record = _decision_record(session, task)
    if record is not None and record.reason_codes:
        return str(record.reason_codes[0])
    return "policy_denied"


def _state_error_code(task: Task) -> str:
    result = dict(task.result or {})
    if (
        task.state in {"unknown", "needs_human"}
        and result.get("error_code") == WRITE_UNVERIFIED_CODE
    ):
        return WRITE_UNVERIFIED_CODE
    if task.state in {"failed", "timed_out"}:
        code = result.get("error_code")
        if isinstance(code, str) and code:
            return code
        return "upstream_timeout" if task.state == "timed_out" else "task_failed"
    if task.state == "cancelled":
        return "task_cancelled"
    if task.state == "denied":
        return "policy_denied"
    return "task_invalid_transition"


def _reopen_for_new_plan(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: WriteCallPlan,
    new_plan_state: Any,
    config: B2ConnectorConfig,
    base_url: str | None,
    now: datetime,
) -> tuple[Task, WriteGate, WriteCallPlan] | None:
    """Open (or return) the governed task for a stale confirm call's new plan."""
    if not isinstance(new_plan_state, str) or not new_plan_state.strip():
        return None
    new_args = dict(plan.arguments)
    new_args["plan_state"] = new_plan_state
    if new_args == dict(plan.arguments):
        return None
    new_plan = build_write_call_plan(
        capability=plan.capability,
        tool_name=plan.tool_name,
        arguments=new_args,
        config=config,
    )
    _lock_write_call(session, actor=actor, plan=new_plan)
    task, effective, _created = open_write_task(
        session, actor=actor, plan=new_plan, config=config, now=now
    )
    if task.state != "awaiting_confirmation":
        return None
    gate = _gate_for_task(
        session,
        task=task,
        actor=actor,
        now=now,
        base_url=base_url,
        mint=True,
    )
    if gate is None:
        return None
    _enqueue_gate_surfaced(session, task=task, gate=gate)
    return task, gate, effective


def _is_new_plan_outcome(outcome: ToolCallOutcome) -> bool:
    """Whether an upstream confirm result is a fresh plan envelope (no write).

    Observed upstream fact (W3-38 §3.8): a preview plan envelope always carries
    ``structuredContent.requiresConfirmation = true``; a confirm call whose
    state went stale writes nothing and returns such a plan instead
    (``PlanChanged``).  A successful write result never carries that flag.
    """
    if outcome.is_error:
        return False
    structured = outcome.structured_content
    return isinstance(structured, Mapping) and structured.get("requiresConfirmation") is True


def _is_confirmed_write(prepared: PreparedReadCall) -> bool:
    """A confirmed (non-preview) write whose result this module judges."""
    name = prepared.tool_name
    return (
        name in tool_map.tool_map()
        and not tool_map.is_read_tool(name)
        and not prepared.capability.split("@", 1)[0].endswith(".preview")
    )


def _write_verdict(
    prepared: PreparedReadCall, outcome: ToolCallOutcome
) -> Verdict | None:
    """The receipt verdict of a confirmed write; ``None`` for any other call."""
    if not _is_confirmed_write(prepared):
        return None
    if prepared.tool_name in _DIRECT_UPLOAD_TOOLS and not outcome.is_error:
        return None
    return judge_write_receipt(prepared.tool_name, outcome)


def _new_plan_state(outcome: ToolCallOutcome) -> str | None:
    structured = outcome.structured_content
    if not isinstance(structured, Mapping):
        return None
    value = structured.get("plan_state")
    return value if isinstance(value, str) and value.strip() else None


def _record_plan_changed(
    factory: Callable[[], Session],
    prepared: PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    plan: WriteCallPlan,
    outcome: ToolCallOutcome,
    upstream_version: str | None,
    base_url: str | None,
    now: datetime | None = None,
) -> WriteCallOutcome:
    """Record a stale-plan answer: fail the attempt, open the fresh plan's task."""
    new_plan_state = _new_plan_state(outcome)
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="failed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(_stop_evidence_ref(prepared.call_id),),
            stop_confirmed=True,
            error_code=PLAN_CHANGED_CODE,
            reason=PLAN_CHANGED_CODE,
            expected_revision=prepared.state_revision,
            boundary=B2_BOUNDARY,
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
                "new_plan_state": new_plan_state,
            }
        _record_audit(
            session,
            actor=actor,
            action=AUDIT_CALL,
            call_id=prepared.call_id,
            details=_audit_details(
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=PLAN_CHANGED_CODE,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=_consume_keys(prepared.tool_name, plan.arguments),
                arguments_hash=_arguments_hash(plan.arguments),
                upstream_version=upstream_version,
            ),
        )
        session.commit()

    with factory() as session:
        try:
            reopened = _reopen_for_new_plan(
                session,
                actor=actor,
                plan=plan,
                new_plan_state=new_plan_state,
                config=config,
                base_url=base_url,
                now=now or datetime.now(UTC),
            )
            if reopened is not None:
                session.commit()
        except (ConnectorRejected, TaskError, GovernanceError):
            reopened = None
        if reopened is None:
            return WriteCallOutcome(
                kind="terminal",
                connector=ConnectorOutcome(
                    kind="failed",
                    error_code=PLAN_CHANGED_CODE,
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
        new_task, new_gate, new_plan = reopened
    return WriteCallOutcome(
        kind="plan_changed",
        gate=new_gate,
        new_plan=outcome,
        new_plan_state=new_plan_state,
        task_id=new_task.task_id,
        payload_hash=new_plan.payload_hash,
    )


def _withdraw_queued_task(
    factory: Callable[[], Session],
    *,
    actor: GovernancePrincipal,
    task_id: str,
    reason_code: str,
    base_url: str | None,
    now: datetime,
) -> None:
    """Withdraw a queued task whose PEP recheck refused execution (T25).

    The refusal is made durable as ``governance.denied`` with the stable reason
    code (the grant is revoked in the same transaction), so later retries see
    the same stable error instead of a task that can never execute.  Failures
    here never mask the original rejection.
    """
    try:
        with factory() as session:
            task = session.scalar(
                select(Task).where(Task.task_id == task_id).with_for_update()
            )
            if task is None or task.state != "queued":
                return
            if _is_plan_bound_task(session, task_id):
                return
            deny_task(
                session,
                task_id=task_id,
                actor=actor,
                reason_code=reason_code,
                now=now,
            )
            session.flush()
            _enqueue_gate_rejected(
                session,
                task=task,
                reason_code=reason_code,
                base_url=base_url,
            )
            session.commit()
    except Exception:  # noqa: BLE001 - the original refusal is reported as-is
        pass


async def execute_write_call(
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    base_url: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> WriteCallOutcome:
    """Run one governed write confirm call (ADR-011 §3.5/§3.6/§3.8).

    Gate not satisfied -> nothing is forwarded and the pending gate document
    is returned.  Gate satisfied -> the queued task is claimed, dispatched and
    PEP-rechecked (consuming the bound confirmation once), the transaction is
    committed, then the upstream call is forwarded once with ``readonly=False``
    and its outcome recorded.  Every refusal before forwarding is audited in
    its own transaction and raised with a stable code.
    """
    if tool_name in HUB_RELAY_ONLY_TOOLS:
        raise ConnectorRejected("policy_denied")
    factory = session_factory or SessionLocal
    timestamp = now or datetime.now(UTC)
    plan = build_write_call_plan(
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        config=config,
    )
    prepared: PreparedReadCall | None = None
    protocol_error: TaskError | GovernanceError | None = None
    current_task_id: str | None = None
    current_call_id: str | None = None
    gate_outcome: WriteCallOutcome | None = None

    try:
        with factory() as session:
            _lock_write_call(session, actor=actor, plan=plan)
            task, effective, _created = open_write_task(
                session,
                actor=actor,
                plan=plan,
                config=config,
                now=timestamp,
                base_url=base_url,
            )
            current_task_id = task.task_id
            state = task.state
            if state == "awaiting_confirmation":
                gate = _gate_for_task(
                    session,
                    task=task,
                    actor=actor,
                    now=timestamp,
                    base_url=base_url,
                    mint=True,
                )
                if gate is None:
                    raise ConnectorRejected(
                        "confirmation_missing",
                        message="the confirmation gate is missing",
                    )
                _enqueue_gate_surfaced(session, task=task, gate=gate)
                session.commit()
                gate_outcome = WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective.payload_hash,
                )
            elif state == "awaiting_approval":
                gate = _gate_for_task(
                    session,
                    task=task,
                    actor=actor,
                    now=timestamp,
                    base_url=base_url,
                    mint=False,
                )
                if gate is None:
                    raise ConnectorRejected(
                        "approval_missing",
                        message="the approval gate is missing",
                    )
                _enqueue_gate_surfaced(session, task=task, gate=gate)
                session.commit()
                gate_outcome = WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective.payload_hash,
                )
            elif state == "queued":
                call_id = new_call_id()
                current_call_id = call_id
                prepared = _dispatch_queued_write(
                    session,
                    task=task,
                    actor=actor,
                    plan=effective,
                    call_id=call_id,
                    now=now,
                )
                _enqueue_gate_decided(
                    session,
                    task=task,
                    prepared=prepared,
                    base_url=base_url,
                )
                session.commit()
            elif state == "denied":
                code = _denied_code(session, task)
                _enqueue_gate_rejected(
                    session,
                    task=task,
                    reason_code=code,
                    base_url=base_url,
                )
                session.commit()
                raise ConnectorRejected(code, message="the governed gate rejected this call")
            else:
                raise ConnectorRejected(
                    _state_error_code(task),
                    message="the governed task cannot execute in its current state",
                )
    except ConnectorRejected as exc:
        await _record_denial(
            factory,
            actor=actor,
            config=config,
            call_id=current_call_id or new_call_id(),
            tool_name=tool_name,
            capability=capability,
            arguments=plan.arguments,
            reason=exc.code,
            upstream_version=upstream_version,
        )
        raise
    except (TaskError, GovernanceError) as exc:
        protocol_error = exc

    if gate_outcome is not None:
        return gate_outcome

    if protocol_error is not None:
        code = str(getattr(protocol_error, "reason_code", "task_rejected"))
        call_id = current_call_id or new_call_id()
        if current_task_id is not None:
            _withdraw_queued_task(
                factory,
                actor=actor,
                task_id=current_task_id,
                reason_code=code,
                base_url=base_url,
                now=timestamp,
            )
        await _record_denial(
            factory,
            actor=actor,
            config=config,
            call_id=call_id,
            tool_name=tool_name,
            capability=capability,
            arguments=plan.arguments,
            reason=code,
            upstream_version=upstream_version,
        )
        raise protocol_error

    assert prepared is not None
    try:
        outcome = await forward()
    except NextcloudUpstreamError as exc:
        return WriteCallOutcome(
            kind="terminal",
            connector=_record_upstream_error(
                factory,
                prepared,
                actor=actor,
                config=config,
                arguments=plan.arguments,
                error_code=exc.code,
                upstream_status=exc.status,
                www_authenticate=exc.www_authenticate,
                timed_out=exc.code == "upstream_timeout",
                upstream_version=upstream_version,
                now=now,
            ),
            task_id=prepared.task_id,
            payload_hash=plan.payload_hash,
        )
    except NextcloudConfigError:
        return WriteCallOutcome(
            kind="terminal",
            connector=_record_upstream_error(
                factory,
                prepared,
                actor=actor,
                config=config,
                arguments=plan.arguments,
                error_code="upstream_config_invalid",
                upstream_status=None,
                www_authenticate=None,
                timed_out=False,
                upstream_version=upstream_version,
                now=now,
            ),
            task_id=prepared.task_id,
            payload_hash=plan.payload_hash,
        )
    if _is_new_plan_outcome(outcome):
        return _record_plan_changed(
            factory,
            prepared,
            actor=actor,
            config=config,
            plan=plan,
            outcome=outcome,
            upstream_version=upstream_version,
            base_url=base_url,
            now=now,
        )
    return WriteCallOutcome(
        kind="terminal",
        connector=_record_tool_outcome(
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=plan.arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        ),
        task_id=prepared.task_id,
        payload_hash=plan.payload_hash,
    )


# ---------------------------------------------------------------------------
# P2-1 unified execution contract projection (read-only view over B2 baseline)
# ---------------------------------------------------------------------------


def connector_outcome_to_execution_result(
    outcome: ConnectorOutcome,
    *,
    tool_contract_id: str,
    tool_contract_version: str,
    tool_contract_hash: str,
    config: B2ConnectorConfig | None = None,
    read_only: bool = True,
    operation_key: str | None = None,
    evidence_ref: str | None = None,
    result_ref: str | None = None,
) -> ConnectorExecutionResult:
    """Project an existing Nextcloud B2 :class:`ConnectorOutcome` into the P2-1 contract.

    Pure, side-effect-free view that reuses the B2 baseline verbatim while
    tagging evidence as ``EvidenceProvenance.REAL_UPSTREAM``
    (``is_test_double=False``) so real Nextcloud evidence remains strictly
    separated from test-double evidence.
    """
    effective_config = config if config is not None else B2ConnectorConfig()
    if outcome.kind == "completed":
        category = ConnectorOutcomeCategory.VERIFIED
        disposition = (
            SideEffectDisposition.NONE if read_only else SideEffectDisposition.PRESENT
        )
        reason_code = "ok"
    elif outcome.kind in {"timed_out", "unknown"}:
        category = ConnectorOutcomeCategory.UNKNOWN
        disposition = (
            SideEffectDisposition.NONE if read_only else SideEffectDisposition.UNKNOWN
        )
        reason_code = outcome.error_code or "upstream_timeout"
    else:
        category = ConnectorOutcomeCategory.FAILED
        if read_only or outcome.error_code in {PLAN_CHANGED_CODE, WRITE_REFUSED_CODE}:
            disposition = SideEffectDisposition.NONE
        else:
            # Non-read-only failures without explicit pre-write proof (e.g.
            # upstream_502 or response disconnect) must not claim NONE.
            disposition = SideEffectDisposition.UNKNOWN
        reason_code = outcome.error_code or outcome.kind or "upstream_failed"

    call_id = outcome.call_id or "call_nextcloud_b2"
    resolved_evidence_ref = evidence_ref or (
        _evidence_ref(call_id)
        if outcome.kind == "completed"
        else _stop_evidence_ref(call_id)
    )
    if result_ref is not None:
        resolved_result_ref: str | None = result_ref
    elif outcome.kind == "completed":
        resolved_result_ref = (
            _result_ref(call_id)
            if call_id.startswith("call_")
            else f"result_{call_id}"
        )
    else:
        resolved_result_ref = None

    live_eligible = category is ConnectorOutcomeCategory.VERIFIED
    evidence_entry = SanitizedEvidence(
        evidence_ref=resolved_evidence_ref,
        provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=live_eligible,
        source_adapter_id="external.nextcloud",
        source_adapter_version=B2_VERIFIER_VERSION,
        summary={
            "boundary": B2_BOUNDARY,
            "connector_id": B2_CONNECTOR_ID,
            "task_id": outcome.task_id,
            "task_state": outcome.task_state,
            "kind": outcome.kind,
            "upstream_status": outcome.upstream_status,
        },
    )
    return ConnectorExecutionResult(
        call_id=call_id,
        operation_key=operation_key,
        outcome_category=category,
        reason_code=reason_code,
        side_effect_disposition=disposition,
        evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=live_eligible,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        tool_contract_hash=tool_contract_hash,
        driver_kind="mcp_streamable_http",
        result_ref=resolved_result_ref,
        evidence=(evidence_entry,),
        business_state=outcome.task_state or outcome.kind,
        governed_bypass_possible=bool(effective_config.governed_bypass_possible),
    )


def recover_b2_expired_read_leases(
    session_factory: Callable[[], Session],
    *,
    limit: int = 50,
    after_lease_id: int = 0,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Recover ONLY expired leases belonging to Track 3 direct-read tasks.

    Never touches B2 write tasks or Track 1/2 browser read tasks: both the
    candidate scan and the post-lock recheck enforce ``retry_safe=True``,
    ``read_kind='nextcloud_direct_read'``, ``tool_map.is_read_tool()`` and a
    matching persisted ``NextcloudReadHandoff`` + ``HubRequest(direct_read=True)``.
    """
    current = _as_utc(now) if now is not None else datetime.now(UTC)
    with session_factory() as scan_session:
        candidates = scan_session.execute(
            select(TaskLease.id, Task.task_id, Task.company_id)
            .join(Task, Task.task_id == TaskLease.task_id)
            .where(
                TaskLease.released_at.is_(None),
                TaskLease.lease_expires_at <= current,
                TaskLease.id > after_lease_id,
                Task.execution_mode == B2_EXECUTION_MODE,
                Task.policy_set_id == NEXTCLOUD_POLICY_SET_ID,
                Task.retry_safe.is_(True),
                Task.result["boundary"].astext == B2_BOUNDARY,
                Task.result["read_kind"].astext == "nextcloud_direct_read",
                Task.result["tool_name"].astext.in_(_DIRECT_READ_LEASE_TOOLS),
                text(
                    "EXISTS ("
                    "  SELECT 1 FROM public.nextcloud_read_handoffs h "
                    "  JOIN public.requests r ON r.id = h.request_id "
                    "  WHERE h.handoff_id = (tasks.result ->> 'direct_read_handoff_id') "
                    "    AND h.company_id = tasks.company_id "
                    "    AND h.employee_id = tasks.requester_employee_id "
                    "    AND h.upstream_tool_name = (tasks.result ->> 'tool_name') "
                    "    AND r.source = 'hub_mcp' "
                    "    AND COALESCE("
                    "      jsonb_typeof(r.normalized_input -> 'direct_read') = 'boolean' "
                    "      AND (r.normalized_input -> 'direct_read') = 'true'::jsonb, "
                    "      false"
                    "    ) IS TRUE"
                    ")"
                ),
            )
            .order_by(TaskLease.id.asc())
            .limit(limit)
        ).all()
        scan_session.rollback()

    if not candidates:
        return 0, 0
    next_cursor = max(row[0] for row in candidates) if len(candidates) == limit else 0
    recovered = 0
    for lease_id, task_id, _company_id in candidates:
        with session_factory() as session:
            try:
                task = session.scalar(
                    select(Task)
                    .where(Task.task_id == task_id)
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
                if task is None or task.company_id is None:
                    session.rollback()
                    continue
                res = task.result if isinstance(task.result, Mapping) else {}
                tool_name = res.get("tool_name")
                handoff_id = res.get("direct_read_handoff_id")
                if (
                    task.execution_mode != B2_EXECUTION_MODE
                    or task.policy_set_id != NEXTCLOUD_POLICY_SET_ID
                    or task.retry_safe is not True
                    or res.get("boundary") != B2_BOUNDARY
                    or res.get("read_kind") != "nextcloud_direct_read"
                    or not isinstance(tool_name, str)
                    or tool_map.is_read_tool(tool_name) is not True
                    or not isinstance(handoff_id, str)
                    or not handoff_id
                ):
                    session.rollback()
                    continue
                # Lock-free provenance check keeps worker's Task -> TaskLease lock order.
                row = session.execute(
                    select(NextcloudReadHandoff, HubRequest)
                    .join(HubRequest, HubRequest.id == NextcloudReadHandoff.request_id)
                    .where(NextcloudReadHandoff.handoff_id == handoff_id)
                    .execution_options(populate_existing=True)
                ).one_or_none()
                if row is None:
                    session.rollback()
                    continue
                h_row, r_row = row
                raw_input = r_row.normalized_input
                if (
                    h_row.company_id != task.company_id
                    or h_row.employee_id != task.requester_employee_id
                    or h_row.upstream_tool_name != tool_name
                    or r_row.source != "hub_mcp"
                    or not (isinstance(raw_input, Mapping) and raw_input.get("direct_read") is True)
                ):
                    session.rollback()
                    continue
                recovered_rows = worker.recover_expired_leases(
                    session,
                    actor=system_recovery_principal(task.company_id),
                    execution_mode=B2_EXECUTION_MODE,
                    candidates=((lease_id, task.task_id),),
                    now=current,
                )
                session.commit()
                recovered += len(recovered_rows)
            except Exception as exc:  # noqa: BLE001 - isolate bad rows, never stall cursor
                session.rollback()
                logger.warning(
                    "recover_b2_expired_read_leases skipped row: %s",
                    type(exc).__name__,
                )
    return recovered, next_cursor

