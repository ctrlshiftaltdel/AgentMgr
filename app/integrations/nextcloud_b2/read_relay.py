"""One-time governed Nextcloud reads behind the A-Web routes (#229).

A read handoff is its own one-time record (app.plans.read_handoffs), separate
from write handoffs.  The upstream call goes through the existing governed read
pipeline, connector.execute_read_call.  The handoff is claimed and committed
before the call and is never retried.  Full content is returned only to the
trusted page; the Hub receives the per-tool projection.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import ApiError, AuthError, ServiceUnavailableError
from app.api.hub_mcp import _rbac_allows
from app.api.mcp import nextcloud_gateway as b2
from app.api.rest.principal import TrustedActor, resolve_actor_from_nextcloud
from app.db.session import SessionLocal
from app.dispatch.catalog.models import DispatchCapability
from app.governance.errors import GovernanceError
from app.governance.nextcloud_arguments import scoped_value_names
from app.governance.nextcloud_catalog import NextcloudCatalogError
from app.governance.nextcloud_text_release_gate import (
    DELIVERY_UPSTREAM_TOOLS,
    TextReleaseGate,
    is_dedicated_readonly_token,
    is_sole_verified_nextcloud_binding,
    text_release_gate_from_env,
)
from app.governance.nextcloud_tool_map import (
    UPSTREAM_VERSION,
    NextcloudToolMapError,
    mapping_for_upstream_name,
)
from app.governance.principal import resolve_employee_principal
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.integrations.nextcloud_b2.aweb import (
    AWebOutcome,
    AWebRejected,
    aweb_read_consent_path,
)
from app.integrations.nextcloud_b2.read_projection import (
    READ_PROJECTIONS,
    project_read_result,
)
from app.integrations.nextcloud_b2.read_view import build_read_view
from app.integrations.nextcloud_b2.text_delivery import (
    PendingConsentEntry,
    PendingConsentStore,
    PendingConsentStoreFull,
    build_delivery_payload,
)
from app.plans import read_deliveries, read_handoffs
from app.plans.errors import PlanError
from app.plans.models import HubRequest, NextcloudReadHandoff
from app.tasks.connectors import nextcloud as connector
from app.tasks.errors import TaskError

__all__ = ["ConsentPersistOutcome", "NextcloudReadRelayService"]

logger = logging.getLogger(__name__)

_PER_TOOL_PREFIX = "nextcloud.tool."
_CONTROL_KEYS = frozenset({"confirm", "confirm_shared", "plan_state"})
_GOVERNED_ERRORS = (
    connector.ConnectorRejected,
    TaskError,
    GovernanceError,
    PlanError,
)


def _rejected(exc: Exception) -> AWebRejected:
    """Map a governed refusal to its stable code (no message, no context)."""
    if isinstance(exc, connector.ConnectorRejected):
        code = exc.code
    else:
        code = str(getattr(exc, "reason_code", "") or "request_rejected")
    # A foreign handoff is indistinguishable from a missing one.
    if code in {"task_not_found", "identity_mismatch"}:
        return AWebRejected("handoff_not_found", status_code=404)
    if code in {"handoff_expired", "handoff_closed", "grant_expired"}:
        return AWebRejected(code, status_code=410)
    return AWebRejected(code, status_code=409)


@dataclass(frozen=True)
class _SettleOutcome:
    kind: Literal["committed", "pre_commit_failed", "commit_uncertain"]
    handoff: read_handoffs.ReadHandoff | None = None


@dataclass(frozen=True)
class ConsentPersistOutcome:
    status_code: int
    code: str


class NextcloudReadRelayService:
    """Consume one Hub-created read handoff with the requester's live identity."""

    def __init__(
        self,
        gateway: b2.NextcloudGateway,
        *,
        session_factory: Callable[[], Session] | None = None,
        consent_store: PendingConsentStore | None = None,
        gate_loader: Callable[[], TextReleaseGate | None] = text_release_gate_from_env,
    ) -> None:
        self._gateway = gateway
        self._session_factory = session_factory
        self._consent_store = consent_store
        self._gate_loader = gate_loader

    def _factory(self) -> Session:
        return (self._session_factory or SessionLocal)()

    async def preflight(self, *, handoff_id: str) -> None:
        """Refuse unknown, used, expired or revoked handoffs (no identity)."""
        self._require_open(self._load(handoff_id))
        self._require_live_origin(handoff_id, actor=None)

    async def run_online(
        self,
        *,
        handoff_id: str,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome:
        try:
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
        except _GOVERNED_ERRORS as exc:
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
            logger.warning("nextcloud read relay unavailable: %s", type(exc).__name__)
            raise AWebRejected("service_unavailable", status_code=503) from None

    # -- database facts ------------------------------------------------------

    def _load(self, handoff_id: str) -> Any:
        with self._factory() as session:
            handoff = read_handoffs.load(session, handoff_id)
        if handoff is None:
            raise AWebRejected("handoff_not_found", status_code=404)
        return handoff

    @staticmethod
    def _require_open(handoff: Any) -> None:
        if handoff.status != "PENDING":
            raise AWebRejected("handoff_closed", status_code=410)
        expires_at = handoff.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if datetime.now(UTC) >= expires_at:
            raise AWebRejected("handoff_expired", status_code=410)

    def _require_live_origin(
        self, handoff_id: str, *, actor: TrustedActor | None
    ) -> None:
        with self._factory() as session:
            try:
                read_handoffs.require_live_origin(
                    session,
                    handoff_id=handoff_id,
                    actor=actor.governance if actor is not None else None,
                )
            except _GOVERNED_ERRORS as exc:
                raise _rejected(exc) from None
            finally:
                session.rollback()

    def _reload_actor(self, actor: TrustedActor) -> TrustedActor:
        """The same verified requester with roles and status as they are now."""
        with self._factory() as session:
            try:
                governance = resolve_employee_principal(
                    session,
                    employee_id=actor.employee_id,
                    identity_assurance=actor.governance.identity_assurance,
                )
            except _GOVERNED_ERRORS as exc:
                session.commit()  # keeps the resolution audit event
                raise _rejected(exc) from None
        return replace(actor, governance=governance)

    @staticmethod
    def _catalog_permits(session: Session, handoff: Any, actor: TrustedActor) -> bool:
        """The permissions the catalog row declares now, as Hub queries apply them."""
        capability = session.get(
            DispatchCapability, handoff.capability_row_id, populate_existing=True
        )
        return capability is not None and _rbac_allows(
            capability.required_permissions,
            actor.governance.effective_permissions,
        )

    def _require_catalog_access(
        self, handoff: Any, actor: TrustedActor
    ) -> TrustedActor:
        """Refuse before going upstream if the roles no longer grant the tool."""
        actor = self._reload_actor(actor)
        with self._factory() as session:
            permitted = self._catalog_permits(session, handoff, actor)
        if not permitted:
            raise AWebRejected("capability_not_granted", status_code=409)
        return actor

    def _require_result_access(
        self, handoff: Any, *, actor: TrustedActor, task_id: str | None
    ) -> None:
        with self._factory() as session:
            try:
                refusal = read_handoffs.result_access_refusal(
                    session,
                    handoff_id=handoff.handoff_id,
                    actor=actor.governance,
                    task_id=task_id,
                )
                if refusal is None and not self._catalog_permits(
                    session, handoff, actor
                ):
                    refusal = "capability_not_granted"
            except _GOVERNED_ERRORS as exc:
                raise _rejected(exc) from None
            finally:
                session.rollback()
        if refusal is not None:
            raise AWebRejected(refusal, status_code=409)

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

    def _claim(self, handoff_id: str, actor: TrustedActor) -> None:
        with self._factory() as session:
            read_handoffs.claim(
                session,
                handoff_id=handoff_id,
                actor=actor.governance,
                binding=actor.nextcloud_binding,
                now=datetime.now(UTC),
            )
            session.commit()

    def _is_delivery_eligible(
        self,
        handoff: Any,
        *,
        gate: TextReleaseGate | None,
        now: datetime,
    ) -> bool:
        """True only when this read matches all 6-var gate & dedicated-token rules."""
        if (
            self._consent_store is None
            or gate is None
            or handoff.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
            or handoff.company_id != gate.company_id
            or handoff.employee_id != gate.employee_id
        ):
            return False
        with self._factory() as session:
            try:
                row = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.handoff_id == handoff.handoff_id)
                    .execution_options(populate_existing=True)
                )
                if row is None or row.read_binding_id is None:
                    return False
                request = session.scalar(
                    select(HubRequest)
                    .where(HubRequest.id == row.request_id)
                    .execution_options(populate_existing=True)
                )
                if request is None:
                    return False
                if not is_dedicated_readonly_token(
                    session,
                    gate=gate,
                    token_id=request.source_token_id,
                    source_channel_binding_id=request.source_channel_binding_id,
                    now=now,
                ):
                    return False
                binding = is_sole_verified_nextcloud_binding(
                    session,
                    employee_id=row.employee_id,
                    test_uid=gate.test_uid,
                )
                if binding is None or not read_handoffs.binding_matches_row(
                    binding, row=row
                ):
                    return False
                return True
            finally:
                session.rollback()

    def _diagnostic_read_status(self, handoff_id: str) -> str:
        """Best-effort redacted diagnostic read after an uncertain commit."""
        try:
            with self._factory() as diag:
                row = read_handoffs.load(diag, handoff_id)
                delivery = read_deliveries.load_by_handoff(diag, handoff_id)
                diag.rollback()
                return (
                    f"handoff={row.status if row else 'missing'},"
                    f"delivery={delivery.status if delivery else 'none'}"
                )
        except Exception:  # noqa: BLE001 - diagnostic only
            return "diagnostic_unavailable"

    def _settle(
        self,
        handoff_id: str,
        *,
        status: str,
        task_id: str | None,
        result: dict[str, Any] | None,
        reason_code: str | None,
        refused_reason_code: str | None = None,
        refused_payload_kind: str | None = None,
    ) -> _SettleOutcome:
        """Record the end state; separates pre-commit failure from uncertain commit."""
        session = self._factory()
        try:
            try:
                settled = read_handoffs.settle(
                    session,
                    handoff_id=handoff_id,
                    status=status,
                    task_id=task_id,
                    result=result,
                    reason_code=reason_code,
                )
                if (
                    refused_reason_code is not None
                    and refused_payload_kind is not None
                    and not settled.request_cancelled
                ):
                    read_deliveries.record_refused(
                        session,
                        handoff_id=handoff_id,
                        payload_kind=refused_payload_kind,
                        reason_code=refused_reason_code,
                        now=settled.settled_at,
                    )
            except Exception as exc:  # noqa: BLE001 - pre-commit failure rolls back
                session.rollback()
                logger.warning(
                    "nextcloud read settle pre-commit failed: %s", type(exc).__name__
                )
                return _SettleOutcome("pre_commit_failed", None)
            try:
                session.commit()
            except Exception as exc:  # noqa: BLE001 - commit outcome is uncertain
                diag = self._diagnostic_read_status(handoff_id)
                logger.warning(
                    "nextcloud read settle commit uncertain: %s (%s)",
                    type(exc).__name__,
                    diag,
                )
                return _SettleOutcome("commit_uncertain", None)
            return _SettleOutcome("committed", settled)
        finally:
            session.close()

    def submit_consent_decision(
        self,
        *,
        entry: PendingConsentEntry,
        action: Literal["approve", "decline"],
    ) -> ConsentPersistOutcome:
        """Persist an explicit user consent decision (Matrix rows 5-9c)."""
        gate = self._gate_loader()
        now = datetime.now(UTC)
        session = self._factory()
        try:
            try:
                if action == "approve":
                    read_deliveries.record_approved(
                        session,
                        handoff_id=entry.handoff_id,
                        payload_kind=entry.payload_kind,
                        payload=entry.payload,
                        content_bytes=entry.content_bytes,
                        gate=gate,
                        now=now,
                    )
                    success_code = "consent_approved"
                else:
                    read_deliveries.record_declined(
                        session,
                        handoff_id=entry.handoff_id,
                        payload_kind=entry.payload_kind,
                        gate=gate,
                        now=now,
                    )
                    success_code = "consent_declined"
            except read_deliveries.DeliveryConsentError as exc:
                session.rollback()
                return ConsentPersistOutcome(exc.status_code, exc.code)
            except Exception as exc:  # noqa: BLE001 - Row 9b pre-commit failure
                session.rollback()
                logger.warning(
                    "nextcloud consent pre-commit failed: %s", type(exc).__name__
                )
                return ConsentPersistOutcome(503, "consent_unavailable")
            try:
                session.commit()
            except Exception as exc:  # noqa: BLE001 - Row 9c uncertain commit
                diag = self._diagnostic_read_status(entry.handoff_id)
                logger.warning(
                    "nextcloud consent commit uncertain: %s (%s)",
                    type(exc).__name__,
                    diag,
                )
                return ConsentPersistOutcome(503, "consent_outcome_unknown")
            return ConsentPersistOutcome(200, success_code)
        finally:
            session.close()

    def _request_cancelled(self, handoff_id: str) -> bool:
        with self._factory() as session:
            try:
                return read_handoffs.request_cancelled(session, handoff_id=handoff_id)
            finally:
                session.rollback()

    # -- checks --------------------------------------------------------------

    @staticmethod
    def _require_read_mapping(handoff: Any) -> Any:
        """The stored call must be a locked read tool without control keys."""
        try:
            mapping = mapping_for_upstream_name(
                handoff.upstream_tool_name,
                upstream_version=UPSTREAM_VERSION,
                mapping_version=handoff.mapping_version,
            )
        except NextcloudToolMapError:
            raise AWebRejected("tool_contract_mismatch", status_code=409) from None
        if (
            mapping.gate_class != "read"
            or mapping.hub_tool_name != handoff.hub_tool_name
            or handoff.upstream_tool_name not in READ_PROJECTIONS
        ):
            raise AWebRejected("tool_contract_mismatch", status_code=409)
        # The exact per-tool business name is renamed so that only its value is
        # scanned.  ``_require_published`` checks the row before the read.
        allowed = scoped_value_names(handoff.capability, handoff.arguments)
        found: set[str] = set()
        b2._find_keys(  # noqa: SLF001
            {
                (f"scoped:{name}" if name in allowed else name): value
                for name, value in handoff.arguments.items()
            },
            b2._FORBIDDEN_IDENTITY_ARGUMENT_KEYS  # noqa: SLF001
            | b2._FORBIDDEN_SCOPE_ARGUMENT_KEYS  # noqa: SLF001
            | _CONTROL_KEYS,
            found,
        )
        if found:
            raise AWebRejected("resource_scope_denied", status_code=403)
        return mapping

    def _require_published(
        self, view: Any, handoff: Any, mapping: Any, *, company_id: int
    ) -> None:
        """Live catalog, active policy and, if per-tool, the published contract."""
        tool = view.tools_by_name.get(handoff.upstream_tool_name)
        entry = view.catalog.capability_for_tool(handoff.upstream_tool_name)
        if (
            view.upstream_version != UPSTREAM_VERSION
            or tool is None
            or tool.has_confirm
            or entry is None
            or not entry.is_read
            or entry.capability != mapping.capability
        ):
            raise AWebRejected("tool_contract_mismatch", status_code=409)
        # The aggregate capability is the upper bound for per-tool contracts.
        if entry.capability not in view.allowed_capabilities:
            raise AWebRejected("capability_not_granted", status_code=403)
        if not handoff.capability.startswith(_PER_TOOL_PREFIX):
            if handoff.capability != entry.capability:
                raise AWebRejected("tool_contract_mismatch", status_code=409)
            return
        # Delivered by #230, which merges before this change.
        try:
            from app.governance import nextcloud_tool_contracts
        except ImportError:
            raise AWebRejected("tool_contract_mismatch", status_code=409) from None
        with self._factory() as session:
            contract = nextcloud_tool_contracts.resolve_nextcloud_tool_contract(
                session,
                company_id=company_id,
                upstream_tool_name=handoff.upstream_tool_name,
                upstream_version=view.upstream_version,
            )
            published = f"{contract.tool_contract_id}@{contract.tool_contract_version}"
        if published != handoff.capability:
            raise AWebRejected("tool_contract_mismatch", status_code=409)

    # -- execution -----------------------------------------------------------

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
        if (
            handoff.company_id != governance.company_id
            or handoff.employee_id != actor.employee_id
            or handoff.requester_principal_id != governance.principal_id
        ):
            raise AWebRejected("handoff_not_found", status_code=404)
        self._require_open(handoff)
        self._require_live_origin(handoff_id, actor=actor)
        mapping = self._require_read_mapping(handoff)
        # Before the catalog requests, so a revoked role sends none of them.
        actor = self._require_catalog_access(handoff, actor)
        governance = actor.governance
        if (
            self._gateway._call_quota.reserve(  # noqa: SLF001
                governance.principal_id,
                limit=config.rate_limit_calls,
                window_seconds=config.rate_limit_window_seconds,
            )
            > 0
        ):
            raise AWebRejected("rate_limited", status_code=503)
        view = await self._gateway._build_session(  # noqa: SLF001
            actor=actor,
            authorization=credentials.secret,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
        )
        self._require_published(
            view, handoff, mapping, company_id=governance.company_id
        )
        adapter = self._gateway._require_adapter()  # noqa: SLF001
        arguments = dict(handoff.arguments)

        async def forward() -> ToolCallOutcome:
            # readonly=False disables the adapter's automatic retry.
            return await adapter.call_tool(
                handoff.upstream_tool_name,
                arguments,
                credentials,
                readonly=False,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )

        # Again after the catalog requests, right before the read is claimed.
        actor = self._require_catalog_access(handoff, actor)
        governance = actor.governance
        self._claim(handoff_id, actor)
        task_id: str | None = None
        reason = "read_not_completed"
        settled = False
        try:
            executed = await connector.execute_read_call(
                actor=governance,
                seal_arguments=True,
                capability=handoff.capability,
                tool_name=handoff.upstream_tool_name,
                arguments=arguments,
                call_id=connector.new_call_id(),
                config=connector.B2ConnectorConfig(
                    data_classifications=config.data_classifications,
                    governed_bypass_possible=config.governed_bypass_possible,
                ),
                forward=forward,
                upstream_version=view.upstream_version,
                session_factory=self._session_factory,
            )
            task_id = executed.task_id
            if executed.kind != "completed" or executed.outcome is None:
                reason = executed.error_code or reason
                raise AWebRejected("read_not_completed", status_code=409)
            # Revocation during the upstream call withholds the content.
            actor = self._reload_actor(actor)
            self._require_live_origin(handoff_id, actor=actor)
            self._require_published(
                view, handoff, mapping, company_id=governance.company_id
            )
            self._require_result_access(handoff, actor=actor, task_id=task_id)
            projection = project_read_result(
                handoff.upstream_tool_name,
                executed.outcome.content,
                executed.outcome.structured_content,
            )
            page = build_read_view(executed.outcome)
            now = datetime.now(UTC)
            gate = self._gate_loader()
            delivery_eligible = self._is_delivery_eligible(
                handoff, gate=gate, now=now
            )
            built = (
                build_delivery_payload(
                    handoff.upstream_tool_name,
                    executed.outcome,
                    requested_arguments=arguments,
                    retrieved_at=now,
                )
                if delivery_eligible
                else None
            )
            refused_reason = (
                built.reason_code if built is not None and not built.ok else None
            )
            settle_outcome = self._settle(
                handoff_id,
                status="COMPLETED",
                task_id=task_id,
                result=projection,
                reason_code=None,
                refused_reason_code=refused_reason,
                refused_payload_kind=(
                    handoff.upstream_tool_name if refused_reason is not None else None
                ),
            )
            if settle_outcome.kind in ("committed", "commit_uncertain"):
                settled = True
        except AWebRejected as exc:
            if reason == "read_not_completed":
                reason = exc.code
            raise
        except _GOVERNED_ERRORS as exc:
            reason = _rejected(exc).code
            raise
        finally:
            # Also covers cancellation: the claim is already spent.
            if not settled:
                self._settle(
                    handoff_id,
                    status="FAILED",
                    task_id=task_id,
                    result=None,
                    reason_code=reason,
                )

        # Branch 5: commit outcome uncertain (never re-settle, never enqueue).
        if settle_outcome.kind == "commit_uncertain":
            return AWebOutcome(code="result_not_recorded", view=page)

        # Branch 4: pre-commit failure (finally ran single FAILED settle).
        if settle_outcome.kind == "pre_commit_failed" or settle_outcome.handoff is None:
            if self._request_cancelled(handoff_id):
                raise AWebRejected("request_cancelled", status_code=409)
            return AWebOutcome(code="result_not_recorded", view=page)

        recorded = settle_outcome.handoff
        # Branch 3: concurrent cancel won (no result, no REFUSED, no enqueue).
        if recorded.request_cancelled:
            raise AWebRejected("request_cancelled", status_code=409)

        # Branch 1: eligible and valid payload -> stage in memory & PRG 303.
        if (
            delivery_eligible
            and built is not None
            and built.ok
            and built.payload is not None
            and built.canonical_bytes is not None
            and built.canonical_sha256 is not None
            and recorded.settled_at is not None
            and self._consent_store is not None
        ):
            deadline = read_deliveries.consent_expires_at(recorded.settled_at)
            entry = PendingConsentEntry(
                handoff_id=handoff_id,
                payload_kind=built.payload_kind,
                payload=built.payload,
                content_bytes=len(built.canonical_bytes),
                canonical_sha256=built.canonical_sha256,
                settled_at=recorded.settled_at,
                consent_expires_at=deadline,
            )
            try:
                staged = self._consent_store.put(entry, expires_at_utc=deadline)
            except PendingConsentStoreFull:
                raise AWebRejected("consent_busy", status_code=503) from None
            if staged is None:
                raise AWebRejected("consent_expired", status_code=410)
            session_id, _csrf_token = staged
            return AWebOutcome(
                code="consent_pending",
                consent_redirect_path=aweb_read_consent_path(handoff_id),
                consent_session_id=session_id,
                consent_expires_at=deadline,
            )

        # Branch 2 (REFUSED committed with COMPLETED) or Track 1 non-eligible read.
        return AWebOutcome(code="completed", view=page)
