"""Isolated B2 execution service behind the A-Web Nextcloud relay routes (#171).

Implements the ``AWebHandoffService`` protocol of
:mod:`app.integrations.nextcloud_b2.aweb`.  Every upstream call goes through the
existing governed handoff entry points in
:mod:`app.tasks.connectors.nextcloud_handoff` (policy, grant, plan binding,
lease and pre-send recheck); this module adds no other execution path.

Credentials exist only as arguments of one ``run_online`` call.  The raw
upstream ``plan_state`` is never persisted, so it is held in process memory
from the preview until the bound send deadline: the B2 process must run as a
single worker, and a restart in between requires a new handoff.  A preview without
``plan_state`` holds nothing and survives both.
"""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError, AuthError, ServiceUnavailableError
from app.api.mcp import nextcloud_gateway as b2
from app.api.rest.principal import TrustedActor, resolve_actor_from_nextcloud
from app.db.session import SessionLocal
from app.governance.errors import GovernanceError
from app.governance.nextcloud_catalog import NextcloudCatalogError
from app.governance.nextcloud_arguments import scoped_value_names
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.integrations.nextcloud_b2.aweb import (
    AWebOutcome,
    AWebRejected,
    aweb_handoff_path,
)
from app.integrations.nextcloud_b2.link_delivery import (
    LINK_TOOLS,
    LinkDeliveryPolicy,
    TransferLinks,
)
from app.plans import handoffs
from app.plans.errors import PlanError
from app.plans.models import OnlineHandoff, PlanStep
from app.plans.nextcloud_requests import complete_relay_request
from app.tasks.connectors import nextcloud as connector
from app.tasks.connectors import nextcloud_handoff
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = ["NextcloudRelayService"]

logger = logging.getLogger(__name__)

_OPEN_STATUSES = frozenset({"PENDING", "BOUND"})
_EXECUTABLE_TASK_STATES = frozenset(
    {"queued", "awaiting_confirmation", "awaiting_approval"}
)
_GATE_TASK_STATES = frozenset({"awaiting_confirmation", "awaiting_approval"})
#: Upper bound of previews waiting for their write request in this process.
_MAX_PENDING_PLAN_STATES = 1024


@dataclass(frozen=True)
class _Step:
    tool_name: str
    capability: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class _Handoff:
    status: str
    company_id: int
    employee_id: int
    requester_principal_id: str
    task_id: str | None
    write_call_id: str | None
    expires_at: datetime
    preview_expires_at: datetime | None
    #: BOUND only: latest time the write may still be sent.
    send_deadline: datetime | None
    #: BOUND only: the preview returned no ``plan_state``.
    stateless: bool
    preview: _Step
    write: _Step


def _screened_arguments(step: _Step) -> dict[str, Any]:
    """Rename the exact per-tool business name before the identity key scan.

    Only that top-level name is exempt; its value is still scanned.  The caller
    has already checked the step identity with ``_require_published``.
    """

    allowed = scoped_value_names(step.capability, step.arguments)
    return {
        (f"scoped:{name}" if name in allowed else name): value
        for name, value in step.arguments.items()
    }


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _step(row: PlanStep) -> _Step:
    return _Step(
        tool_name=row.action_id,
        capability=f"{row.tool_contract_id}@{row.tool_contract_version}",
        arguments=dict(row.argument_template),
    )


_DISABLED_SUBJECT_REASONS = frozenset(
    {"company_inactive", "employee_inactive", "employee_inactive_or_mismatch"}
)


def _accepted_ids(shared: str, tool_name: str, *, preview: bool) -> set[str]:
    """The shared capability plus this tool's own per-tool capability."""
    spec = per_tool_spec_for_tool(tool_name, preview=preview)
    if spec is None or spec.base_capability != shared:
        return {shared}
    return {shared, spec.capability}


def _rejected(exc: Exception) -> AWebRejected:
    """Map a governed refusal to its stable code (no message, no context)."""
    # A disabled subject gets the same code whichever layer notices it first.
    context = getattr(exc, "context", None) or {}
    if context.get("reason") in _DISABLED_SUBJECT_REASONS:
        return AWebRejected("identity_unverified", status_code=403)
    if isinstance(exc, connector.ConnectorRejected):
        code = exc.code
    else:
        code = str(getattr(exc, "reason_code", "") or "request_rejected")
    return AWebRejected(code, status_code=410 if code == "grant_expired" else 409)


class NextcloudRelayService:
    """Run the next governed phase of one Hub-created online handoff."""

    def __init__(
        self,
        gateway: b2.NextcloudGateway,
        *,
        session_factory: Callable[[], Session] | None = None,
        clock: Callable[[], float] = time.monotonic,
        link_delivery: LinkDeliveryPolicy | None = None,
    ) -> None:
        self._gateway = gateway
        self._session_factory = session_factory
        self._clock = clock
        #: None keeps the link tools refused.
        self._link_delivery = link_delivery
        #: handoff_id -> (monotonic deadline, upstream plan_state or None)
        self._plan_states: dict[str, tuple[float, str | None]] = {}

    def _factory(self) -> Session:
        return (self._session_factory or SessionLocal)()

    # -- protocol ------------------------------------------------------------

    async def preflight(self, *, handoff_id: str) -> None:
        """Refuse unknown, closed, expired or revoked handoffs (no identity)."""
        handoff = self._load(handoff_id)
        # Checked first: an expired origin must not turn a sent write into a
        # refusal that invites resubmission.
        sent = handoff.status == "BOUND" and handoff.write_call_id is not None
        if sent and self._unwritten_plan_change(handoff_id):
            # Confirmed failure; the handoff stays BOUND for reconciliation.
            raise AWebRejected("plan_changed", status_code=409)
        if sent and self._task_state(handoff.task_id) != "succeeded":
            raise AWebRejected(
                "task_not_executable", status_code=409, write_outcome_unknown=True
            )
        if handoff.status == "PENDING" and datetime.now(UTC) >= handoff.expires_at:
            raise AWebRejected("grant_expired", status_code=410)
        try:
            self._require_live_origin(handoff_id, actor=None)
        except AWebRejected as exc:
            exc.write_outcome_unknown = sent
            raise

    async def run_online(
        self,
        *,
        handoff_id: str,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome:
        try:
            # Same proxy-chain sanitising as the B2 MCP entry: only a chain
            # sent by a trusted proxy is kept, reduced to the effective client.
            peer_addr, _effective, trusted_client = (
                self._gateway._resolve_peer_and_client(  # noqa: SLF001
                    {
                        "type": "http",
                        "client": (client_addr, 0) if client_addr else None,
                        "headers": [
                            (b"x-forwarded-for", forwarded_for.encode("latin-1"))
                        ]
                        if forwarded_for
                        else [],
                    }
                )
            )
            return await self._run(
                handoff_id=handoff_id,
                credentials=credentials,
                client_addr=peer_addr,
                forwarded_for=trusted_client,
            )
        except AWebRejected:
            raise
        except (
            connector.ConnectorRejected,
            TaskError,
            GovernanceError,
            PlanError,
        ) as exc:
            raise _rejected(exc) from None
        except AuthError:
            raise AWebRejected("identity_unverified", status_code=403) from None
        except (
            ApiError,
            ServiceUnavailableError,
            NextcloudConfigError,
            NextcloudUpstreamError,
            NextcloudCatalogError,
        ) as exc:
            logger.warning("nextcloud relay unavailable: %s", type(exc).__name__)
            raise AWebRejected("service_unavailable", status_code=503) from None

    # -- database facts ------------------------------------------------------

    def _load(self, handoff_id: str) -> _Handoff:
        with self._factory() as session:
            row = session.scalar(
                select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff_id)
            )
            if row is None:
                raise AWebRejected("handoff_not_found", status_code=404)
            write = session.get(PlanStep, row.step_row_id)
            # Before the completion compensation below: a refused or earlier
            # record of the link tools must not advance the Hub request.
            if write is not None and write.action_id in LINK_TOOLS:
                refusal = None
                if self._link_delivery is None:
                    refusal = "link_delivery_not_authorized"
                elif not self._link_delivery.allows(session, row.employee_id):
                    refusal = "link_delivery_account_denied"
                if refusal is not None:
                    raise AWebRejected(
                        refusal,
                        status_code=403,
                        write_outcome_unknown=row.write_call_id is not None,
                    )
                if row.status not in _OPEN_STATUSES:
                    raise AWebRejected("handoff_closed", status_code=410)
            if row.status not in _OPEN_STATUSES:
                if row.status == "COMPLETED":
                    # Compensates a completion callback lost after the write.
                    self._complete_request(handoff_id)
                    raise AWebRejected("handoff_completed", status_code=410)
                if row.status == "CANCELLED":
                    # Only an expired handoff is renewed by resubmission.
                    raise AWebRejected("handoff_cancelled", status_code=410)
                raise AWebRejected("handoff_closed", status_code=410)
            preview = session.get(PlanStep, row.preview_step_row_id)
            if preview is None or write is None:
                raise AWebRejected("handoff_not_found", status_code=404)
            send_deadline = None
            stateless = False
            if row.status == "BOUND":
                send_deadline = handoffs.bound_send_deadline(session, handoff=row)
                task = session.scalar(select(Task).where(Task.task_id == row.task_id))
                # The stored payload keeps plan_state (a digest when sealed).
                stateless = (
                    task is not None
                    and (task.payload or {}).get("plan_state") is None
                )
            return _Handoff(
                status=row.status,
                company_id=row.company_id,
                employee_id=row.employee_id,
                requester_principal_id=row.requester_principal_id,
                task_id=row.task_id,
                write_call_id=row.write_call_id,
                expires_at=_aware(row.expires_at),
                preview_expires_at=(
                    _aware(row.preview_expires_at)
                    if row.preview_expires_at is not None
                    else None
                ),
                send_deadline=send_deadline,
                stateless=stateless,
                preview=_step(preview),
                write=_step(write),
            )

    def _write_dispatched(self, handoff_id: str) -> bool:
        with self._factory() as session:
            call_id = session.scalar(
                select(OnlineHandoff.write_call_id).where(
                    OnlineHandoff.handoff_id == handoff_id
                )
            )
        return call_id is not None

    def _unwritten_plan_change(self, handoff_id: str) -> bool:
        """Whether the records prove that the sent write changed nothing."""
        with self._factory() as session:
            row = session.scalar(
                select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff_id)
            )
            return row is not None and handoffs.is_unwritten_plan_change(session, row)

    def _complete_request(self, handoff_id: str) -> None:
        """Advance the Hub request in its own transaction, after settlement.

        Idempotent and database only.  A failure is logged and swallowed: it
        must never turn a finished write into something the user retries.
        """
        try:
            with self._factory() as session:
                complete_relay_request(session, handoff_id=handoff_id)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - the write already happened
            logger.warning(
                "nextcloud relay completion callback failed: %s", type(exc).__name__
            )

    def _require_live_origin(
        self, handoff_id: str, *, actor: TrustedActor | None
    ) -> None:
        """Recheck the originating Hub authorization in its own transaction."""
        with self._factory() as session:
            try:
                handoffs.require_live_origin(
                    session,
                    handoff_id=handoff_id,
                    actor=actor.governance if actor is not None else None,
                )
            except (TaskError, GovernanceError, PlanError) as exc:
                raise _rejected(exc) from None
            finally:
                session.rollback()

    def _task_state(self, task_id: str | None) -> str:
        with self._factory() as session:
            state = session.scalar(select(Task.state).where(Task.task_id == task_id))
        if state is None:
            raise AWebRejected("task_not_found", status_code=404)
        return state

    async def _verify_identity(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> TrustedActor:
        adapter = self._gateway._require_adapter()  # noqa: SLF001
        with self._factory() as session:
            try:
                actor = await resolve_actor_from_nextcloud(
                    session,
                    authorization=credentials.secret,
                    adapter=adapter,
                    client_addr=client_addr,
                    forwarded_for=forwarded_for,
                )
                session.commit()
            except Exception:
                session.rollback()
                raise
        return actor

    # -- plan_state (process memory only) ------------------------------------

    def _prune_plan_states(self) -> None:
        now = self._clock()
        for key, (end, plan_state) in list(self._plan_states.items()):
            if end > now:
                continue
            # The deadline can move after binding: ask again before dropping.
            remaining = self._send_window_seconds(key)
            if remaining > 0:
                self._plan_states[key] = (now + remaining, plan_state)
            else:
                del self._plan_states[key]

    def _send_window_seconds(self, handoff_id: str) -> float:
        """Seconds an unsent BOUND handoff may still send; 0 when it cannot."""
        with self._factory() as session:
            row = session.scalar(
                select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff_id)
            )
            if row is None or row.status != "BOUND" or row.write_call_id is not None:
                return 0.0
            try:
                deadline = handoffs.bound_send_deadline(session, handoff=row)
            except TaskError:
                return 0.0
            return max(0.0, (deadline - datetime.now(UTC)).total_seconds())

    # -- execution -----------------------------------------------------------

    def _release_stale(
        self, handoff_id: str, *, actor: TrustedActor, preview_state_lost: bool
    ) -> None:
        """Expire an unexecutable, never-sent handoff so the Hub can renew it.

        Call only after the identity and origin checks.  A ``TaskError`` means
        it must not be released; the caller then keeps its original refusal.
        """
        with self._factory() as session:
            try:
                handoffs.release_stale_handoff(
                    session,
                    actor=actor.governance,
                    handoff_id=handoff_id,
                    preview_state_lost=preview_state_lost,
                )
                session.commit()
            except TaskError as exc:
                session.rollback()
                logger.info("nextcloud relay handoff not released: %s", exc.reason_code)
                return
        self._plan_states.pop(handoff_id, None)

    async def _run(
        self,
        *,
        handoff_id: str,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome:
        config = b2.gateway_config_from_env()
        actor = await self._verify_identity(
            credentials, client_addr=client_addr, forwarded_for=forwarded_for
        )
        handoff = self._load(handoff_id)
        governance = actor.governance
        # A foreign handoff is indistinguishable from a missing one.
        if (
            handoff.company_id != governance.company_id
            or handoff.employee_id != actor.employee_id
            or handoff.requester_principal_id != governance.principal_id
        ):
            raise AWebRejected("handoff_not_found", status_code=404)
        # Only for the owner: any failure once a write is registered, by this
        # request or a concurrent one, leaves its result to be reconciled.
        try:
            return await self._run_owned(
                handoff_id=handoff_id,
                handoff=handoff,
                actor=actor,
                config=config,
                credentials=credentials,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )
        except Exception as exc:
            if not self._write_dispatched(handoff_id) or (
                isinstance(exc, AWebRejected)
                and exc.code == "plan_changed"
                and self._unwritten_plan_change(handoff_id)
            ):
                raise
            if isinstance(exc, AWebRejected):
                exc.write_outcome_unknown = True
                raise
            logger.warning(
                "nextcloud relay write result unknown: %s", type(exc).__name__
            )
            raise AWebRejected(
                "write_result_unknown", status_code=409, write_outcome_unknown=True
            ) from None

    async def _run_owned(
        self,
        *,
        handoff_id: str,
        handoff: _Handoff,
        actor: TrustedActor,
        config: Any,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome:
        governance = actor.governance
        self._require_live_origin(handoff_id, actor=actor)

        self._prune_plan_states()
        if handoff.status == "BOUND":
            state = self._task_state(handoff.task_id)
            if state == "succeeded":
                self._plan_states.pop(handoff_id, None)
                return AWebOutcome(code="completed")
            if handoff.write_call_id is not None:
                if self._unwritten_plan_change(handoff_id):
                    raise AWebRejected("plan_changed", status_code=409)
                # Sent once: never release, preview or send again.
                raise AWebRejected("task_not_executable", status_code=409)
            expired = (
                handoff.send_deadline is not None
                and datetime.now(UTC) >= handoff.send_deadline
            )
            lost = not handoff.stateless and handoff_id not in self._plan_states
            if expired or lost:
                # Release only; this request never previews or writes after it.
                # A Hub query is read-only; only resubmitting the original request
                # yields a new link.  "Lost" relies on the single-worker deployment.
                self._release_stale(
                    handoff_id, actor=actor, preview_state_lost=not expired
                )
            if state not in _EXECUTABLE_TASK_STATES:
                raise AWebRejected("task_not_executable", status_code=409)
            if expired:
                raise AWebRejected("grant_expired", status_code=410)
            if lost:
                raise AWebRejected("preview_state_lost", status_code=409)
        elif datetime.now(UTC) >= handoff.expires_at:
            raise AWebRejected("grant_expired", status_code=410)
        elif len(self._plan_states) >= _MAX_PENDING_PLAN_STATES:
            raise AWebRejected("service_unavailable", status_code=503)

        if (
            self._gateway._call_quota.reserve(  # noqa: SLF001
                governance.principal_id,
                limit=config.rate_limit_calls,
                window_seconds=config.rate_limit_window_seconds,
            )
            > 0
        ):
            raise AWebRejected("rate_limited", status_code=503)

        # Same upstream-catalog intersect active-policy view as an MCP session.
        view = await self._gateway._build_session(  # noqa: SLF001
            actor=actor,
            authorization=credentials.secret,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
        )
        self._require_published(view, handoff)
        # The MCP entry refuses client-asserted identity / scope keys; the
        # stored step arguments get the same check before any forward.
        found: set[str] = set()
        b2._find_keys(  # noqa: SLF001
            [
                _screened_arguments(handoff.preview),
                _screened_arguments(handoff.write),
            ],
            b2._FORBIDDEN_IDENTITY_ARGUMENT_KEYS  # noqa: SLF001
            | b2._FORBIDDEN_SCOPE_ARGUMENT_KEYS,  # noqa: SLF001
            found,
        )
        if found:
            raise AWebRejected("resource_scope_denied", status_code=403)
        adapter = self._gateway._require_adapter()  # noqa: SLF001
        connector_config = connector.B2ConnectorConfig(
            data_classifications=config.data_classifications,
            governed_bypass_possible=config.governed_bypass_possible,
        )
        seen: list[ToolCallOutcome] = []

        async def call(tool_name: str, arguments: Mapping[str, Any]) -> ToolCallOutcome:
            outcome = await adapter.call_tool(
                tool_name,
                arguments,
                credentials,
                readonly=False,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )
            seen.append(outcome)
            return outcome

        if handoff.status == "PENDING":
            preview_args = dict(handoff.preview.arguments)
            result = await nextcloud_handoff.execute_handoff_preview(
                handoff_id=handoff_id,
                actor=governance,
                capability=handoff.preview.capability,
                write_capability=handoff.write.capability,
                tool_name=handoff.preview.tool_name,
                arguments=preview_args,
                call_id=connector.new_call_id(),
                config=connector_config,
                forward=lambda: call(handoff.preview.tool_name, preview_args),
                upstream_version=view.upstream_version,
                base_url=b2._trusted_page_base_url(),  # noqa: SLF001
                session_factory=self._session_factory,
            )
            if result.kind != "completed" or not seen:
                raise AWebRejected("preview_failed", status_code=409)
            structured = seen[-1].structured_content
            plan_state = (
                structured.get("plan_state")
                if isinstance(structured, Mapping)
                else None
            )
            bound = self._load(handoff_id)
            self._plan_states[handoff_id] = (
                self._clock() + self._send_window_seconds(handoff_id),
                plan_state,
            )
            if self._task_state(bound.task_id) not in _GATE_TASK_STATES:
                # Never write in the same request as the preview: the user
                # comes back with a fresh authorization to execute.
                return AWebOutcome(
                    code="preview_ready",
                    next_url=aweb_handoff_path(handoff_id),
                )
            handoff = bound

        entry = self._plan_states.get(handoff_id)
        if entry is None and not handoff.stateless:
            # Pruned or consumed while this request was awaiting.
            raise AWebRejected("preview_state_lost", status_code=409)
        plan_state = None if entry is None else entry[1]
        write_args = dict(handoff.write.arguments)
        write_args["confirm"] = True
        if plan_state is not None:
            write_args["plan_state"] = plan_state
        links: list[TransferLinks] = []
        link_check = None
        policy = self._link_delivery
        tool_name = handoff.write.tool_name
        if tool_name in LINK_TOOLS and policy is not None:

            def link_check(outcome: ToolCallOutcome) -> bool:
                parsed = policy.parse(tool_name, outcome)
                if parsed is not None:
                    links.append(parsed)
                return parsed is not None

        written = await nextcloud_handoff.execute_handoff_write(
            handoff_id=handoff_id,
            link_check=link_check,
            actor=governance,
            capability=handoff.write.capability,
            tool_name=handoff.write.tool_name,
            arguments=write_args,
            config=connector_config,
            forward=lambda: call(handoff.write.tool_name, write_args),
            upstream_version=view.upstream_version,
            base_url=b2._trusted_page_base_url(),  # noqa: SLF001
            session_factory=self._session_factory,
        )
        if written.kind == "gate" and written.gate is not None:
            # After deciding on the trusted page the user reopens the handoff
            # link to authorize the actual write.
            return AWebOutcome(
                code=f"awaiting_{written.gate.gate}",
                next_url=written.gate.decision_url or written.gate.decision_path,
            )
        self._plan_states.pop(handoff_id, None)
        if written.connector is not None and written.connector.kind == "link_issued":
            # Revocation during the upstream call withholds the links.
            self._require_live_origin(handoff_id, actor=actor)
            # Not settled: the handoff stays BOUND until the transfer is verified.
            return AWebOutcome(code="link_issued_unverified", links=links[0])
        if (
            written.connector is not None
            and written.connector.error_code == connector.PLAN_CHANGED_CODE
        ):
            raise AWebRejected("plan_changed", status_code=409)
        if (
            written.kind == "terminal"
            and written.connector is not None
            and written.connector.kind == "completed"
        ):
            self._complete_request(handoff_id)
            return AWebOutcome(code="completed")
        if written.connector is not None and written.connector.kind == "unknown":
            raise AWebRejected(
                "write_result_unknown", status_code=409, write_outcome_unknown=True
            )
        # Includes changed plans: never retried here.
        raise AWebRejected(
            "plan_changed" if written.kind == "plan_changed" else "write_not_completed",
            status_code=409,
        )

    @staticmethod
    def _require_published(view: Any, handoff: _Handoff) -> None:
        """Both step identities must match the live catalog and active policy."""
        tool_name = handoff.write.tool_name
        write = view.catalog.capability_for_tool(tool_name)
        preview = b2._preview_capability(view.catalog, tool_name)  # noqa: SLF001
        if (
            handoff.preview.tool_name != tool_name
            or tool_name not in view.tools_by_name
            or write is None
            or preview is None
            or write.operation == "read"
            or handoff.write.capability
            not in _accepted_ids(write.capability, tool_name, preview=False)
            or handoff.preview.capability
            not in _accepted_ids(preview.capability, tool_name, preview=True)
        ):
            raise AWebRejected("tool_contract_mismatch", status_code=409)
        if not {write.capability, preview.capability} <= view.allowed_capabilities:
            raise AWebRejected("capability_not_granted", status_code=403)
