"""B2 Nextcloud governed-resource connector executor (Issue #112, ADR-011 §3.4).

This module is the B2 PEP's execution half for the read-only tool surface.  One
upstream read call is exactly one short-lived ``governed_resource_access`` task
(ADR-011 §3.4 item 1): the per-call task buys the standard PDP decision, a
single-use Grant, the lease/fencing protocol, ``recheck_execution`` and the
task-event/audit trail without introducing a second mechanism.

Lifecycle of one call
---------------------

1. **submit** ``submit_task`` with server-constructed inputs only: requester =
   accountable owner = assignee = executor = the verified principal,
   ``execution_mode="governed_resource_access"``, connector-level
   ``resource_scope`` (``scope_type="connector"``,
   ``connector_ids=["conn_nextcloud_mcp"]``, deployment-configured data
   classifications), the matched policy rule's explicit budget (``max_calls``,
   ``max_runtime_seconds``) and the call payload.  The payload carries the
   upstream tool name and arguments; credentials never enter the payload, any
   task row, any event or any audit event.
2. **claim** the task by id with :func:`app.tasks.worker.claim_specific_task`
   (concurrency semantics: ADR-011 §3.4 item 5) and record the deployment's
   ``governed_bypass_possible`` remaining-risk marker on the task row.
3. **dispatch** ``start_attempt`` (``dispatch.accepted``), ``mark_running``
   (``execution.started``) and ``recheck_execution`` all with
   ``boundary="b2_pep"`` and the held fencing token; the transaction commits
   **before** any upstream request is sent (never "execute then account").
4. **forward** through a caller-supplied coroutine (the gateway uses the #109
   adapter ``call_tool`` with the request's original credential; no retry).
5. **record** the outcome in a fresh transaction: ``execution.completed`` ->
   ``verifying`` -> ``complete_task`` with connector evidence, or
   ``execution.failed`` / ``execution.timed_out`` for upstream business
   errors and transport failures, then release the lease and append one
   metadata-only audit event (tool name, capability, call id, task / grant /
   decision ids, connector id, salted argument hash, outcome code, byte and
   content-block counts, ``governed_bypass_possible``).  Audit details never
   contain credentials, file names, file content or user data values.

Rejections before any upstream call (unpublished/unmatched capability, policy
denial, gate opened unexpectedly, lease/recheck refusal) roll the submission
transaction back, append a metadata-only denial audit event in its own
transaction and raise either :class:`ConnectorRejected` or the original domain
error so the gateway can map it to a stable MCP error code.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.session import SessionLocal
from app.governance.errors import GovernanceError
from app.governance.models import GovernanceDecisionRecord
from app.governance.nextcloud_catalog import (
    NEXTCLOUD_CONNECTOR_ID,
    NextcloudCatalogError,
    resolve_consumed_grant_keys,
)
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.policies import (
    PolicyDocument,
    PolicyRule,
    canonical_json,
    get_active,
    parse_policy_document,
)
from app.governance.principal import GovernancePrincipal
from app.identity.channel_routing import hash_channel_identity
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.tasks import worker
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.service import (
    complete_task,
    mark_running,
    recheck_execution,
    record_attempt_result,
    start_attempt,
    submit_task,
)
from app.tasks.verification import EvidenceRecord

__all__ = [
    "B2_BOUNDARY",
    "B2_CONNECTOR_ID",
    "B2_CRITERION_ID",
    "B2_EXECUTION_MODE",
    "B2_VERIFIER_ID",
    "B2_VERIFIER_VERSION",
    "B2ConnectorConfig",
    "ConnectorOutcome",
    "ConnectorRejected",
    "PreparedReadCall",
    "execute_read_call",
    "new_call_id",
]

#: Event producer marker stamped on every B2 execution fact (ADR-011 §3.4).
B2_BOUNDARY = "b2_pep"
B2_EXECUTION_MODE = "governed_resource_access"
B2_CONNECTOR_ID = NEXTCLOUD_CONNECTOR_ID

#: Connector evidence identity (frozen patterns: ``ver_*`` / semver / ``crit_*``).
B2_VERIFIER_ID = "ver_nextcloud_b2"
B2_VERIFIER_VERSION = "1.0.0"
B2_CRITERION_ID = "crit_nextcloud_read"

#: Grant ``tool_contract_version`` used by the PEP for the pinned adapter.
B2_TOOL_CONTRACT_VERSION = "1.0.0"

#: Default connector-level data classifications (ADR-011 §3.2 item 5).
DEFAULT_DATA_CLASSIFICATIONS: tuple[str, ...] = (
    "public",
    "internal",
    "confidential",
)

#: Audit action names (metadata only; see module docstring).
AUDIT_CALL = "nextcloud.tool_call"
AUDIT_DENIED = "nextcloud.tool_call.denied"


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


@dataclass(frozen=True)
class ConnectorOutcome:
    """Result of one governed read call after the task facts were recorded."""

    kind: str  # completed | tool_error | jsonrpc_error | failed | timed_out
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


def _active_policy(session: Session) -> PolicyDocument | None:
    try:
        row = get_active(session, NEXTCLOUD_POLICY_SET_ID)
        if row is None:
            return None
        return parse_policy_document(row.document)
    except GovernanceError:
        return None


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
    policy: PolicyDocument | None, capability: str, config: B2ConnectorConfig
) -> PolicyRule:
    if policy is None:
        raise ConnectorRejected("policy_unavailable")
    rule = policy.rule_for(capability)
    if rule is None:
        raise ConnectorRejected("capability_not_granted")
    if rule.effect == "deny":
        raise ConnectorRejected(rule.reason_code or "policy_denied")
    if B2_EXECUTION_MODE not in rule.allowed_execution_modes:
        raise ConnectorRejected("policy_denied")
    # The scope is constructed server-side; it must still stay inside what the
    # matched policy rule allows (connector-level scope, ADR-011 §3.2 item 5).
    if "connector" not in rule.allowed_scope_types:
        raise ConnectorRejected("resource_scope_denied")
    if (
        rule.allowed_connector_ids is not None
        and B2_CONNECTOR_ID not in rule.allowed_connector_ids
    ):
        raise ConnectorRejected("resource_scope_denied")
    if not set(config.data_classifications).issubset(
        rule.allowed_data_classifications
    ):
        raise ConnectorRejected("resource_scope_denied")
    return rule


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
) -> PreparedReadCall:
    """Create, gate, claim, dispatch and recheck one governed read task.

    Runs in the caller's transaction; the caller commits before forwarding.
    The task budget is taken explicitly from the matched published
    ``polset_nextcloud`` rule (never from a client-supplied value).
    """
    timestamp = now or datetime.now(UTC)
    policy = _active_policy(session)
    rule = _matched_rule(policy, capability, config)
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
        now=timestamp,
    )
    if task.state != "queued":
        raise ConnectorRejected(_open_gate_code(task, session))
    if not task.grant_id or not task.decision_id:
        raise ConnectorRejected("grant_missing")
    # Remaining-risk marker on the task row itself (ADR-011 §3.11 item 1):
    # persisted while the bypass is unproven; ``record_attempt_result`` and
    # ``complete_task`` merge into ``task.result`` without dropping it.
    task.result = {
        **dict(task.result or {}),
        "governed_bypass_possible": bool(config.governed_bypass_possible),
        "boundary": B2_BOUNDARY,
        "call_id": call_id,
        "tool_name": tool_name,
        "capability": capability,
    }
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=B2_EXECUTION_MODE,
        now=timestamp,
    )
    fencing_token = int(claim.lease.fencing_token)
    execution_ref = "exec_" + call_id[len("call_") :]
    start_attempt(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        boundary=B2_BOUNDARY,
        now=timestamp,
    )
    mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=_start_evidence_ref(call_id),
        boundary=B2_BOUNDARY,
        now=timestamp,
    )
    recheck = recheck_execution(
        session,
        task_id=task.task_id,
        actor=actor,
        capability=capability,
        call_id=call_id,
        payload_hash_value=task.payload_hash,
        tool_contract_version=B2_TOOL_CONTRACT_VERSION,
        now=timestamp,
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
    now: datetime | None = None,
) -> ConnectorOutcome:
    """Run one governed read call through the full B2 PEP pipeline."""
    factory = session_factory or SessionLocal
    prepared: PreparedReadCall | None = None
    rejection: ConnectorRejected | None = None
    protocol_error: Exception | None = None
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
            )
            session.commit()
        except ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc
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

    try:
        outcome = await forward()
    except NextcloudUpstreamError as exc:
        return _record_upstream_error(
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code=exc.code,
            upstream_status=exc.status,
            www_authenticate=exc.www_authenticate,
            timed_out=exc.code == "upstream_timeout",
            upstream_version=upstream_version,
        )
    except NextcloudConfigError as exc:
        return _record_upstream_error(
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code="upstream_config_invalid",
            upstream_status=None,
            www_authenticate=None,
            timed_out=False,
            upstream_version=upstream_version,
        )
    return _record_tool_outcome(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=arguments,
        outcome=outcome,
        upstream_version=upstream_version,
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
) -> ConnectorOutcome:
    """Record ``execution.timed_out`` / ``execution.failed`` and release the lease."""
    kind = "timed_out" if timed_out else "failed"
    with factory() as session:
        record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome=kind,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(_stop_evidence_ref(prepared.call_id),),
            stop_confirmed=True,
            error_code=error_code,
            reason=error_code,
            boundary=B2_BOUNDARY,
        )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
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
                consumed_grant_keys=_consume_keys(prepared.tool_name, arguments),
                arguments_hash=_arguments_hash(arguments),
                upstream_version=upstream_version,
            ),
        )
        session.commit()
        task_state = session.scalar(
            select(Task.state).where(Task.task_id == prepared.task_id)
        )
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


def _record_tool_outcome(
    factory: Callable[[], Session],
    prepared: PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: B2ConnectorConfig,
    arguments: Mapping[str, Any],
    outcome: ToolCallOutcome,
    upstream_version: str | None,
) -> ConnectorOutcome:
    """Record the upstream result: success completes; business errors fail."""
    evidence_ref = _evidence_ref(prepared.call_id)
    result_ref = _result_ref(prepared.call_id)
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
    with factory() as session:
        if is_tool_error:
            record_attempt_result(
                session,
                task_id=prepared.task_id,
                actor=actor,
                outcome="failed",
                worker_id=prepared.worker_id,
                fencing_token=prepared.fencing_token,
                evidence_refs=(_stop_evidence_ref(prepared.call_id),),
                stop_confirmed=True,
                error_code=error_code,
                reason=error_code,
                boundary=B2_BOUNDARY,
            )
        else:
            record_attempt_result(
                session,
                task_id=prepared.task_id,
                actor=actor,
                outcome="completed",
                worker_id=prepared.worker_id,
                fencing_token=prepared.fencing_token,
                result_ref=result_ref,
                evidence_refs=(evidence_ref,),
                boundary=B2_BOUNDARY,
            )
            complete_task(
                session,
                task_id=prepared.task_id,
                actor=actor,
                result_ref=result_ref,
                evidence_refs=(evidence_ref,),
                evidence=[
                    EvidenceRecord(
                        criterion_id=B2_CRITERION_ID,
                        verifier_id=B2_VERIFIER_ID,
                        verifier_version=B2_VERIFIER_VERSION,
                        evidence_ref=evidence_ref,
                        observed="passed",
                        source="connector",
                    )
                ],
            )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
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
                consumed_grant_keys=_consume_keys(prepared.tool_name, arguments),
                arguments_hash=_arguments_hash(arguments),
                response_bytes=content_bytes,
                content_blocks=len(outcome.content),
                upstream_version=upstream_version,
            ),
        )
        session.commit()
        task_state = session.scalar(
            select(Task.state).where(Task.task_id == prepared.task_id)
        )
    return ConnectorOutcome(
        kind=kind,
        error_code=error_code,
        outcome=outcome,
        task_id=prepared.task_id,
        task_state=str(task_state or ""),
        call_id=prepared.call_id,
        decision_id=prepared.decision_id,
        grant_id=prepared.grant_id,
    )
