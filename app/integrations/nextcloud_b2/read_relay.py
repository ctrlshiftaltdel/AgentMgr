"""One-time governed Nextcloud reads behind the A-Web routes (#229).

A read handoff is its own one-time record (app.plans.read_handoffs), separate
from write handoffs.  The upstream call goes through the existing governed read
pipeline, connector.execute_read_call.  The handoff is claimed and committed
before the call and is never retried.  Full content is returned only to the
trusted page; the Hub receives the per-tool projection.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import event, select, text
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.errors import ApiError, AuthError, ServiceUnavailableError
from app.api.hub_mcp import _rbac_allows
from app.api.mcp import nextcloud_gateway as b2
from app.api.rest.principal import (
    TrustedActor,
    actor_from_nextcloud_identity,
    resolve_actor_from_nextcloud,
)
from app.db.models.organization import Company, Employee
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
from app.governance.principal import GovernancePrincipal, resolve_employee_principal
from app.identity.models import EmployeeChannelBinding, HubToken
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
from app.plans import upstream_connections as uc
from app.plans.errors import PlanError, ReadHandoffPersistenceError
from app.plans.models import HubRequest, NextcloudReadHandoff, UpstreamOAuthConnection
from app.tasks.connectors import nextcloud as connector
from app.tasks.errors import TaskError

__all__ = ["ConsentPersistOutcome", "DirectReadResult", "NextcloudReadRelayService"]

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
    if isinstance(exc, ReadHandoffPersistenceError):
        return AWebRejected("service_unavailable", status_code=503)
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


def _is_direct_read_flag(req: HubRequest | None) -> bool:
    raw = req.normalized_input if req is not None else None
    return isinstance(raw, dict) and raw.get("direct_read") is True


def _is_real_upstream_401(exc: NextcloudUpstreamError) -> bool:
    return exc.status == 401 or exc.code == "upstream_unauthorized"


def _map_post_exec_refusal_code(raw_code: str) -> str:
    if raw_code == "connection_revoked":
        return "connection_revoked"
    if raw_code == "connection_expired":
        return "connection_expired"
    if raw_code in {"direct_read_not_eligible", "text_release_disabled"}:
        return "direct_read_not_eligible"
    if raw_code == "capability_not_granted":
        return "capability_not_granted"
    if raw_code in {
        "identity_unverified",
        "identity_mismatch",
        "actor_mismatch",
        "principal_disabled",
        "principal_unbound",
    }:
        return "identity_unverified"
    return "authorization_revoked_before_delivery"


class _BudgetedSession:
    """Proxy around a SQLAlchemy Session enforcing per-statement & pre-commit timeouts."""

    def __init__(self, session: Session, deadline: float) -> None:
        self._session = session
        self._deadline = deadline
        self._conn: Any = None
        self._listener: Callable[..., Any] | None = None

    def _attach_listener(self) -> None:
        if self._listener is not None:
            return
        conn = self._session.connection()
        self._conn = conn

        def _before_exec(
            c: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: bool
        ) -> None:
            if c.info.get("_dr_budget_setting"):
                return
            rem_ms = int((self._deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                raise TimeoutError("direct_read_deadline_exceeded")
            lock_ms = max(50, min(2000, rem_ms))
            stmt_ms = max(50, min(3000, rem_ms))
            c.info["_dr_budget_setting"] = True
            try:
                cursor.execute(f"SET LOCAL lock_timeout = '{lock_ms}ms'")
                cursor.execute(f"SET LOCAL statement_timeout = '{stmt_ms}ms'")
            finally:
                c.info["_dr_budget_setting"] = False

        self._listener = _before_exec
        event.listen(conn, "before_cursor_execute", _before_exec)

    def _detach_listener(self) -> None:
        if self._conn is not None and self._listener is not None:
            try:
                event.remove(self._conn, "before_cursor_execute", self._listener)
            except Exception:  # noqa: BLE001
                pass
        self._conn = None
        self._listener = None

    def __enter__(self) -> Session:
        rem = self._deadline - time.monotonic()
        if rem <= 0.1:
            raise TimeoutError("direct_read_deadline_exceeded")
        self._session.__enter__()
        self._attach_listener()
        # Wrap commit on the underlying session so Dialect.do_commit is clamped too.
        raw_commit = self._session.commit

        def _clamped_commit() -> None:
            rem_ms = int((self._deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                self._session.rollback()
                raise TimeoutError("direct_read_deadline_exceeded")
            stmt_ms = max(50, min(3000, rem_ms))
            self._session.execute(text(f"SET LOCAL statement_timeout = '{stmt_ms}ms'"))
            raw_commit()

        self._session.commit = _clamped_commit  # type: ignore[method-assign]
        return self._session

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        self._detach_listener()
        return self._session.__exit__(exc_type, exc, tb)


def _budgeted_session_factory(
    base_factory: Callable[[], Session],
    deadline: float,
) -> Callable[[], Any]:
    def _open() -> _BudgetedSession:
        return _BudgetedSession(base_factory(), deadline)

    return _open


@dataclass(frozen=True)
class DirectReadResult:
    http_status: int
    body: dict[str, Any]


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

    def _require_not_direct_read(self, handoff_id: str) -> None:
        with self._factory() as session:
            req = session.scalar(
                select(HubRequest)
                .join(
                    NextcloudReadHandoff,
                    NextcloudReadHandoff.request_id == HubRequest.id,
                )
                .where(NextcloudReadHandoff.handoff_id == handoff_id)
                .execution_options(populate_existing=True)
            )
            if _is_direct_read_flag(req):
                raise AWebRejected("direct_read_only_handoff", status_code=403)

    async def preflight(self, *, handoff_id: str) -> None:
        """Refuse unknown, used, expired, direct-read or revoked handoffs."""
        self._require_open(self._load(handoff_id))
        self._require_not_direct_read(handoff_id)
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
    def _catalog_permits_principal(
        session: Session,
        handoff_row: NextcloudReadHandoff,
        governance: GovernancePrincipal,
    ) -> bool:
        capability = session.get(
            DispatchCapability, handoff_row.capability_row_id, populate_existing=True
        )
        return capability is not None and _rbac_allows(
            capability.required_permissions,
            governance.effective_permissions,
        )

    async def _verify_identity_direct(
        self,
        credentials: NextcloudCredentials,
        *,
        expected_company_id: int,
        session_factory: Callable[[], Any],
        deadline: float,
    ) -> TrustedActor:
        adapter = self._gateway._require_adapter()  # noqa: SLF001
        verification = await adapter.verify_identity(
            credentials,
            client_addr="127.0.0.1",
            forwarded_for=None,
            deadline=deadline,
        )
        with session_factory() as session:
            actor = actor_from_nextcloud_identity(
                session,
                uid=verification.uid,
                scheme="Bearer",
                expected_company_id=expected_company_id,
            )
            session.commit()
        return actor

    def _error_result(
        self,
        http_status: int,
        reason_code: str,
        *,
        handoff_failed: bool,
        retry_mode: str,
    ) -> DirectReadResult:
        return DirectReadResult(
            http_status=http_status,
            body={
                "kind": "error",
                "status_code": http_status,
                "reason_code": reason_code,
                "handoff_failed": handoff_failed,
                "retry_mode": retry_mode,
            },
        )

    def _transition_connection_detached(
        self,
        *,
        company_id: int,
        employee_id: int,
        connection_id: str,
        target_status: Literal["EXPIRED", "REVOKED"],
        reason: str,
        now: datetime,
    ) -> None:
        try:
            with self._factory() as session:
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
                    select(EmployeeChannelBinding)
                    .where(
                        EmployeeChannelBinding.employee_id == employee_id,
                        EmployeeChannelBinding.channel_type == "nextcloud",
                        EmployeeChannelBinding.status == "active",
                    )
                    .order_by(EmployeeChannelBinding.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
                conn = uc.load_live_connection(
                    session,
                    company_id=company_id,
                    employee_id=employee_id,
                    for_update=True,
                )
                if conn is None or conn.connection_id != connection_id:
                    session.rollback()
                    return
                eff_now = max(now, conn.updated_at, conn.authorized_at)
                if eff_now.tzinfo is None:
                    eff_now = eff_now.replace(tzinfo=UTC)
                ok = uc.transition_to_terminal(
                    session,
                    connection_id=conn.connection_id,
                    expected_status=conn.status,  # type: ignore[arg-type]
                    expected_rotation_version=conn.rotation_version,
                    target_status=target_status,
                    reason=reason,
                    now=eff_now,
                )
                if ok:
                    session.commit()
                else:
                    session.rollback()
        except Exception as exc:  # noqa: BLE001
            logger.warning("detached connection cleanup skipped: %s", type(exc).__name__)

    def _classify_unclaimed_handoff_state(
        self, handoff_id: str, now: datetime
    ) -> DirectReadResult:
        with self._factory() as session:
            row = session.scalar(
                select(NextcloudReadHandoff)
                .where(NextcloudReadHandoff.handoff_id == handoff_id)
                .execution_options(populate_existing=True)
            )
            if row is None:
                return self._error_result(
                    404, "handoff_not_found", handoff_failed=False, retry_mode="none"
                )
            req = session.get(HubRequest, row.request_id, populate_existing=True)
            if (req is not None and req.status == "cancelled") or row.status == "CANCELLED":
                return DirectReadResult(http_status=200, body={"kind": "cancelled"})
            if row.status == "EXPIRED" or (
                row.status == "PENDING" and read_handoffs.is_expired(row, now)
            ):
                return self._error_result(
                    410,
                    "handoff_expired",
                    handoff_failed=False,
                    retry_mode="same_key_or_new_key",
                )
            if row.status == "CLAIMED":
                return self._error_result(
                    409,
                    "handoff_closed",
                    handoff_failed=False,
                    retry_mode="check_request_status",
                )
            return self._error_result(
                409,
                "handoff_already_settled",
                handoff_failed=False,
                retry_mode="check_request_status",
            )

    def _settle_failed_checked(
        self,
        factory: Callable[[], Any],
        handoff_id: str,
        *,
        task_id: str | None,
        reason_code: str,
        now: datetime,
    ) -> tuple[Literal["committed", "cancelled", "uncertain"], read_handoffs.ReadHandoff | None]:
        entering_commit = False
        try:
            with factory() as session:
                settled = read_handoffs.settle(
                    session,
                    handoff_id=handoff_id,
                    status="FAILED",
                    task_id=task_id,
                    result=None,
                    reason_code=reason_code,
                    now=now,
                )
                entering_commit = True
                session.commit()
            if settled.request_cancelled:
                return "cancelled", settled
            return "committed", settled
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "direct read FAILED settle %s: %s",
                "uncertain" if entering_commit else "failed",
                type(exc).__name__,
            )
            return "uncertain", None

    def _evaluate_post_execution_auth(
        self,
        session: Session,
        *,
        handoff_row: NextcloudReadHandoff,
        task_id: str,
        actor: TrustedActor,
        view: Any,
        connection_id: str,
        connection_service: Any,
        gate: TextReleaseGate | None,
        now: datetime,
    ) -> tuple[str | None, Any]:
        """Authoritative in-txn (a)-(f) check inside the Final Release Txn.

        Raises ``ReadHandoffPersistenceError`` / ``SQLAlchemyError`` untouched
        so the caller routes DB faults to D15 (NEVER writes ``REFUSED``).
        Captures raw internal codes before ``_rejected()`` rewriting.
        """
        conn_ev: Any = None
        try:
            # (a) Active company, employee and roles.
            fresh_gov = resolve_employee_principal(
                session,
                employee_id=handoff_row.employee_id,
                identity_assurance=actor.governance.identity_assurance,
            )
            fresh_gov.require_active()

            # (b) Live HubToken origin.
            read_handoffs.require_live_origin(
                session,
                handoff_id=handoff_row.handoff_id,
                actor=fresh_gov,
                now=now,
            )

            # (c) Catalog RBAC + real ORM tool contract match (no .capability attr).
            if not self._catalog_permits_principal(session, handoff_row, fresh_gov):
                return "capability_not_granted", None
            expected_cap = (
                f"{handoff_row.tool_contract_id}@{handoff_row.tool_contract_version}"
            )
            entry = view.catalog.capability_for_tool(handoff_row.upstream_tool_name)
            if expected_cap.startswith(_PER_TOOL_PREFIX):
                from app.governance import nextcloud_tool_contracts

                contract = nextcloud_tool_contracts.resolve_nextcloud_tool_contract(
                    session,
                    company_id=handoff_row.company_id,
                    upstream_tool_name=handoff_row.upstream_tool_name,
                    upstream_version=view.upstream_version,
                )
                if (
                    contract.tool_contract_id,
                    contract.tool_contract_version,
                ) != (
                    handoff_row.tool_contract_id,
                    handoff_row.tool_contract_version,
                ):
                    return "authorization_revoked_before_delivery", None
            elif entry is None or expected_cap != entry.capability:
                return "authorization_revoked_before_delivery", None

            # (d) Binding snapshot, active polset_nextcloud & task classifications.
            refusal = read_handoffs.result_access_refusal(
                session,
                handoff_id=handoff_row.handoff_id,
                actor=fresh_gov,
                task_id=task_id,
            )
            if refusal is not None:
                return _map_post_exec_refusal_code(refusal), None

            # (e) Direct-read eligibility, 6-var gate, dedicated token, sole binding.
            req = session.get(HubRequest, handoff_row.request_id, populate_existing=True)
            if (
                req is None
                or req.source != "hub_mcp"
                or not _is_direct_read_flag(req)
                or req.source_channel_binding_id is not None
                or gate is None
                or handoff_row.company_id != gate.company_id
                or handoff_row.employee_id != gate.employee_id
                or handoff_row.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
            ):
                return "direct_read_not_eligible", None
            if not is_dedicated_readonly_token(
                session,
                gate=gate,
                token_id=req.source_token_id,
                source_channel_binding_id=req.source_channel_binding_id,
                now=now,
            ):
                return "direct_read_not_eligible", None
            sole = is_sole_verified_nextcloud_binding(
                session,
                employee_id=handoff_row.employee_id,
                test_uid=gate.test_uid,
            )
            if sole is None or not read_handoffs.binding_matches_row(
                sole, row=handoff_row
            ):
                return "identity_unverified", None

            # (f) Final delivery connection authorization (same cid, ACTIVE).
            conn = session.scalar(
                select(UpstreamOAuthConnection)
                .where(
                    UpstreamOAuthConnection.connection_id == connection_id,
                    UpstreamOAuthConnection.company_id == handoff_row.company_id,
                    UpstreamOAuthConnection.employee_id == handoff_row.employee_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            conn_ev = uc.evaluate_final_delivery_authorization(
                session,
                conn,
                expected_connection_id=connection_id,
                handoff_row=handoff_row,
                expected_origin=connection_service.expected_origin,
                expected_client_id_hash=connection_service.expected_client_id_hash,
                gate=gate,
                now=now,
            )
            if not conn_ev.ok:
                return (
                    _map_post_exec_refusal_code(
                        conn_ev.reason_code or "authorization_revoked_before_delivery"
                    ),
                    conn_ev,
                )
            return None, conn_ev
        except (ReadHandoffPersistenceError, SQLAlchemyError):
            # Must precede PlanError so DB failures route to D15, never REFUSED.
            raise
        except (GovernanceError, TaskError, PlanError, connector.ConnectorRejected) as exc:
            raw_code = (
                exc.code
                if isinstance(exc, connector.ConnectorRejected)
                else str(getattr(exc, "reason_code", "") or "authorization_revoked_before_delivery")
            )
            return _map_post_exec_refusal_code(raw_code), conn_ev

    async def execute_direct_read(
        self,
        handoff_id: str,
        *,
        connection_service: Any,
        work_budget_seconds: float = 25.0,
        settlement_budget_seconds: float = 5.0,
    ) -> DirectReadResult:
        """Execute one Track 3 synchronous direct read implementing D1-D15."""
        config = b2.gateway_config_from_env()
        work_deadline = time.monotonic() + work_budget_seconds
        total_deadline = work_deadline + settlement_budget_seconds
        work_factory = _budgeted_session_factory(self._factory, work_deadline)
        settle_factory = _budgeted_session_factory(self._factory, total_deadline)
        now = datetime.now(UTC)
        gate = self._gate_loader()

        # ---------------- Phase A: pre-claim (zero Task / terminal write) ----------------
        try:
            with work_factory() as session:
                h_row = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.handoff_id == handoff_id)
                    .execution_options(populate_existing=True)
                )
                if h_row is None:
                    return self._error_result(
                        404, "handoff_not_found", handoff_failed=False, retry_mode="none"
                    )
                req = session.get(HubRequest, h_row.request_id, populate_existing=True)
                if req is None:
                    return self._error_result(
                        404, "handoff_not_found", handoff_failed=False, retry_mode="none"
                    )
                if req.status == "cancelled" or h_row.status == "CANCELLED":
                    return DirectReadResult(http_status=200, body={"kind": "cancelled"})
                if h_row.status == "EXPIRED" or (
                    h_row.status == "PENDING" and read_handoffs.is_expired(h_row, now)
                ):
                    return self._error_result(
                        410,
                        "handoff_expired",
                        handoff_failed=False,
                        retry_mode="same_key_or_new_key",
                    )
                if h_row.status == "CLAIMED":
                    return self._error_result(
                        409,
                        "handoff_closed",
                        handoff_failed=False,
                        retry_mode="check_request_status",
                    )
                if h_row.status in ("COMPLETED", "FAILED"):
                    return self._error_result(
                        409,
                        "handoff_already_settled",
                        handoff_failed=False,
                        retry_mode="check_request_status",
                    )
                if (
                    req.source != "hub_mcp"
                    or not _is_direct_read_flag(req)
                    or req.source_channel_binding_id is not None
                    or gate is None
                    or h_row.company_id != gate.company_id
                    or h_row.employee_id != gate.employee_id
                    or h_row.upstream_tool_name not in DELIVERY_UPSTREAM_TOOLS
                ):
                    return self._error_result(
                        403,
                        "direct_read_not_eligible",
                        handoff_failed=False,
                        retry_mode="none",
                    )
                if not is_dedicated_readonly_token(
                    session,
                    gate=gate,
                    token_id=req.source_token_id,
                    source_channel_binding_id=req.source_channel_binding_id,
                    now=now,
                ):
                    return self._error_result(
                        403,
                        "direct_read_not_eligible",
                        handoff_failed=False,
                        retry_mode="none",
                    )
                if (
                    is_sole_verified_nextcloud_binding(
                        session,
                        employee_id=h_row.employee_id,
                        test_uid=gate.test_uid,
                    )
                    is None
                ):
                    return self._error_result(
                        403,
                        "direct_read_not_eligible",
                        handoff_failed=False,
                        retry_mode="none",
                    )
                try:
                    read_handoffs.require_live_origin(
                        session, handoff_id=handoff_id, actor=None, now=now
                    )
                    fresh_gov = resolve_employee_principal(
                        session,
                        employee_id=h_row.employee_id,
                        identity_assurance="verified_signed_token",
                    )
                    fresh_gov.require_active()
                    if not self._catalog_permits_principal(session, h_row, fresh_gov):
                        return self._error_result(
                            403,
                            "capability_not_granted",
                            handoff_failed=False,
                            retry_mode="none",
                        )
                except (ReadHandoffPersistenceError, SQLAlchemyError):
                    return self._error_result(
                        503,
                        "service_unavailable",
                        handoff_failed=False,
                        retry_mode="same_key_or_new_key",
                    )
                except (TaskError, GovernanceError, PlanError) as exc:
                    return self._error_result(
                        403,
                        str(getattr(exc, "reason_code", "") or "capability_not_granted"),
                        handoff_failed=False,
                        retry_mode="none",
                    )
                handoff = read_handoffs._snapshot(h_row)  # noqa: SLF001
                company_id = h_row.company_id
                employee_id = h_row.employee_id
                principal_id = h_row.requester_principal_id
                arguments = dict(h_row.arguments)
        except (TimeoutError, SQLAlchemyError):
            return self._error_result(
                503,
                "service_unavailable",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )

        try:
            mapping = self._require_read_mapping(handoff)
        except AWebRejected as exc:
            return self._error_result(
                exc.status_code, exc.code, handoff_failed=False, retry_mode="none"
            )

        if (
            self._gateway._call_quota.reserve(  # noqa: SLF001
                principal_id,
                limit=config.rate_limit_calls,
                window_seconds=config.rate_limit_window_seconds,
            )
            > 0
        ):
            return self._error_result(
                503,
                "rate_limited",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )
        if time.monotonic() >= work_deadline:
            return self._error_result(
                504,
                "direct_read_deadline_exceeded",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )

        refresh_attempts = 0
        tok = await connection_service.acquire_access_token(
            company_id=company_id,
            employee_id=employee_id,
            mode="business",
            deadline=work_deadline,
            now=now,
        )
        if tok.status == "connection_required":
            return DirectReadResult(
                http_status=200,
                body={
                    "kind": "connection_required",
                    "handoff_failed": False,
                    "retry_mode": "same_key_or_new_key",
                },
            )
        if tok.status == "refresh_in_progress":
            return DirectReadResult(
                http_status=503,
                body={
                    "kind": "refresh_in_progress",
                    "handoff_failed": False,
                    "retry_mode": "same_key_or_new_key",
                },
            )
        if tok.status != "ok" or not tok.access_token or not tok.connection_id:
            status_code = (
                504 if tok.reason_code == "direct_read_deadline_exceeded" else 503
            )
            return self._error_result(
                status_code,
                tok.reason_code or "service_unavailable",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )

        current_cid = tok.connection_id
        current_rv = int(tok.rotation_version or 1)
        current_rseq = int(tok.refresh_seq or 0)
        current_creds = NextcloudCredentials(f"Bearer {tok.access_token}")

        async def _verify_and_build() -> tuple[TrustedActor, Any]:
            verified_actor = await self._verify_identity_direct(
                current_creds,
                expected_company_id=company_id,
                session_factory=work_factory,
                deadline=work_deadline,
            )
            if (
                verified_actor.governance.company_id != company_id
                or verified_actor.employee_id != employee_id
                or verified_actor.governance.principal_id != principal_id
            ):
                raise AWebRejected("actor_mismatch", status_code=403)
            sess_view = await self._gateway._build_session(  # noqa: SLF001
                actor=verified_actor,
                authorization=current_creds.secret,
                client_addr="127.0.0.1",
                forwarded_for=None,
                session_factory=work_factory,
                deadline=work_deadline,
            )
            self._require_published(
                sess_view, handoff, mapping, company_id=company_id
            )
            return verified_actor, sess_view

        actor: TrustedActor | None = None
        view: Any = None
        while True:
            try:
                actor, view = await _verify_and_build()
                break
            except NextcloudUpstreamError as exc:
                if _is_real_upstream_401(exc):
                    if refresh_attempts == 0:
                        refresh_attempts = 1
                        rt = await connection_service.acquire_access_token(
                            company_id=company_id,
                            employee_id=employee_id,
                            mode="force_401",
                            expected_connection_id=current_cid,
                            expected_rotation_version=current_rv,
                            expected_refresh_seq=current_rseq,
                            deadline=work_deadline,
                            now=datetime.now(UTC),
                        )
                        if rt.status == "refresh_in_progress":
                            return DirectReadResult(
                                http_status=503,
                                body={
                                    "kind": "refresh_in_progress",
                                    "handoff_failed": False,
                                    "retry_mode": "same_key_or_new_key",
                                },
                            )
                        if rt.status == "service_unavailable":
                            sc = (
                                504
                                if rt.reason_code == "direct_read_deadline_exceeded"
                                else 503
                            )
                            return self._error_result(
                                sc,
                                rt.reason_code or "service_unavailable",
                                handoff_failed=False,
                                retry_mode="same_key_or_new_key",
                            )
                        if rt.status != "ok" or not rt.access_token or not rt.connection_id:
                            return DirectReadResult(
                                http_status=200,
                                body={
                                    "kind": "connection_required",
                                    "handoff_failed": False,
                                    "retry_mode": "same_key_or_new_key",
                                },
                            )
                        current_cid = rt.connection_id
                        current_rv = int(rt.rotation_version or 1)
                        current_rseq = int(rt.refresh_seq or 0)
                        current_creds = NextcloudCredentials(f"Bearer {rt.access_token}")
                        continue
                    connection_service.conditional_revoke_rejected_version(
                        company_id=company_id,
                        employee_id=employee_id,
                        connection_id=current_cid,
                        rotation_version=current_rv,
                    )
                    return DirectReadResult(
                        http_status=200,
                        body={
                            "kind": "connection_required",
                            "handoff_failed": False,
                            "retry_mode": "same_key_or_new_key",
                        },
                    )
                if exc.code in {
                    "upstream_timeout",
                    "upstream_connection_error",
                    "upstream_unavailable",
                }:
                    sc = 504 if exc.code == "upstream_timeout" else 503
                    return self._error_result(
                        sc,
                        exc.code,
                        handoff_failed=False,
                        retry_mode="same_key_or_new_key",
                    )
                sc = 403 if exc.status == 403 else 502
                return self._error_result(
                    sc, exc.code, handoff_failed=False, retry_mode="none"
                )
            except AuthError:
                return self._error_result(
                    403, "identity_unverified", handoff_failed=False, retry_mode="none"
                )
            except AWebRejected as exc:
                return self._error_result(
                    exc.status_code, exc.code, handoff_failed=False, retry_mode="none"
                )
            except NextcloudCatalogError:
                return self._error_result(
                    409,
                    "tool_contract_mismatch",
                    handoff_failed=False,
                    retry_mode="none",
                )
            except (TimeoutError, ServiceUnavailableError, NextcloudConfigError):
                return self._error_result(
                    503,
                    "service_unavailable",
                    handoff_failed=False,
                    retry_mode="same_key_or_new_key",
                )

        assert actor is not None and view is not None

        # ---------------- Phase B: closed read recheck + single claim ----------------
        b_now = datetime.now(UTC)
        detach_cleanup: tuple[Literal["EXPIRED", "REVOKED"], str] | None = None
        try:
            with work_factory() as session:
                h_row = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.handoff_id == handoff_id)
                    .execution_options(populate_existing=True)
                )
                req = (
                    session.get(HubRequest, h_row.request_id, populate_existing=True)
                    if h_row is not None
                    else None
                )
                if h_row is None or req is None:
                    return self._error_result(
                        404, "handoff_not_found", handoff_failed=False, retry_mode="none"
                    )
                if req.status == "cancelled" or h_row.status == "CANCELLED":
                    return DirectReadResult(http_status=200, body={"kind": "cancelled"})
                if h_row.status == "EXPIRED" or (
                    h_row.status == "PENDING" and read_handoffs.is_expired(h_row, b_now)
                ):
                    return self._error_result(
                        410,
                        "handoff_expired",
                        handoff_failed=False,
                        retry_mode="same_key_or_new_key",
                    )
                if not self._catalog_permits_principal(session, h_row, actor.governance):
                    return self._error_result(
                        403,
                        "capability_not_granted",
                        handoff_failed=False,
                        retry_mode="none",
                    )
                if time.monotonic() >= work_deadline:
                    return self._error_result(
                        504,
                        "direct_read_deadline_exceeded",
                        handoff_failed=False,
                        retry_mode="same_key_or_new_key",
                    )
                conn = uc.load_live_connection(
                    session, company_id=company_id, employee_id=employee_id
                )
                if conn is None or conn.connection_id != current_cid:
                    return DirectReadResult(
                        http_status=200,
                        body={
                            "kind": "connection_required",
                            "handoff_failed": False,
                            "retry_mode": "same_key_or_new_key",
                        },
                    )
                ev = uc.evaluate_connection_validity(
                    session,
                    conn,
                    expected_origin=connection_service.expected_origin,
                    expected_client_id_hash=connection_service.expected_client_id_hash,
                    gate=gate,
                    now=b_now,
                )
                if not ev.ok:
                    if ev.should_transition_to in ("EXPIRED", "REVOKED") and ev.transition_reason:
                        detach_cleanup = (ev.should_transition_to, ev.transition_reason)
                elif conn.status == "REFRESH_UNCERTAIN":
                    started = conn.refresh_started_at or b_now
                    if started.tzinfo is None:
                        started = started.replace(tzinfo=UTC)
                    if (b_now - started).total_seconds() < 60:
                        return DirectReadResult(
                            http_status=503,
                            body={
                                "kind": "refresh_in_progress",
                                "handoff_failed": False,
                                "retry_mode": "same_key_or_new_key",
                            },
                        )
                    detach_cleanup = ("REVOKED", "refresh_abandoned")
        except (TimeoutError, SQLAlchemyError):
            return self._error_result(
                503,
                "service_unavailable",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )

        if detach_cleanup is not None:
            self._transition_connection_detached(
                company_id=company_id,
                employee_id=employee_id,
                connection_id=current_cid,
                target_status=detach_cleanup[0],
                reason=detach_cleanup[1],
                now=b_now,
            )
            return DirectReadResult(
                http_status=200,
                body={
                    "kind": "connection_required",
                    "handoff_failed": False,
                    "retry_mode": "same_key_or_new_key",
                },
            )

        entering_commit = False
        try:
            with work_factory() as session:
                read_handoffs.claim(
                    session,
                    handoff_id=handoff_id,
                    actor=actor.governance,
                    binding=actor.nextcloud_binding,
                    now=b_now,
                )
                entering_commit = True
                session.commit()
        except ReadHandoffPersistenceError:
            return self._error_result(
                503,
                "service_unavailable",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )
        except PlanError:
            return self._classify_unclaimed_handoff_state(handoff_id, b_now)
        except TaskError as exc:
            return self._error_result(
                403,
                exc.reason_code or "identity_unverified",
                handoff_failed=False,
                retry_mode="none",
            )
        except (OperationalError, TimeoutError, DBAPIError):
            if entering_commit:
                return self._error_result(
                    503,
                    "claim_commit_uncertain",
                    handoff_failed=True,
                    retry_mode="check_request_status",
                )
            return self._error_result(
                503,
                "service_unavailable",
                handoff_failed=False,
                retry_mode="same_key_or_new_key",
            )

        # ---------------- Phase C: single execute_read_call + final txn ----------------
        adapter = self._gateway._require_adapter()  # noqa: SLF001

        async def _pre_send_check() -> None:
            if time.monotonic() >= work_deadline:
                raise connector.ConnectorLocalAbort("direct_read_deadline_exceeded")
            ps_now = datetime.now(UTC)
            cleanup: tuple[Literal["EXPIRED", "REVOKED"], str] | None = None
            abort_code: str | None = None
            with work_factory() as session:
                h_row = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.handoff_id == handoff_id)
                    .execution_options(populate_existing=True)
                )
                req = (
                    session.get(HubRequest, h_row.request_id, populate_existing=True)
                    if h_row is not None
                    else None
                )
                if h_row is None or req is None or req.status == "cancelled":
                    abort_code = "request_cancelled"
                else:
                    try:
                        read_handoffs.require_live_origin(
                            session,
                            handoff_id=handoff_id,
                            actor=actor.governance,
                            now=ps_now,
                        )
                    except (TaskError, PlanError, GovernanceError) as exc:
                        abort_code = str(getattr(exc, "reason_code", "") or "identity_unverified")
                    if abort_code is None:
                        conn = uc.load_live_connection(
                            session, company_id=company_id, employee_id=employee_id
                        )
                        ev = uc.evaluate_connection_pinned(
                            session,
                            conn,
                            expected_status="ACTIVE",
                            expected_connection_id=current_cid,
                            expected_rotation_version=current_rv,
                            expected_origin=connection_service.expected_origin,
                            expected_client_id_hash=connection_service.expected_client_id_hash,
                            gate=gate,
                            now=ps_now,
                        )
                        if not ev.ok:
                            abort_code = ev.reason_code or "connection_revoked"
                            if (
                                ev.should_transition_to in ("EXPIRED", "REVOKED")
                                and ev.transition_reason
                            ):
                                cleanup = (ev.should_transition_to, ev.transition_reason)
            if cleanup is not None:
                self._transition_connection_detached(
                    company_id=company_id,
                    employee_id=employee_id,
                    connection_id=current_cid,
                    target_status=cleanup[0],
                    reason=cleanup[1],
                    now=ps_now,
                )
            if abort_code is not None:
                raise connector.ConnectorLocalAbort(abort_code)

        async def forward() -> ToolCallOutcome:
            nonlocal refresh_attempts, current_cid, current_rv, current_rseq
            nonlocal current_creds, actor, view
            try:
                return await adapter.call_tool(
                    handoff.upstream_tool_name,
                    arguments,
                    current_creds,
                    readonly=False,
                    client_addr="127.0.0.1",
                    forwarded_for=None,
                    pre_send_check=_pre_send_check,
                    deadline=work_deadline,
                )
            except NextcloudUpstreamError as exc:
                if not _is_real_upstream_401(exc):
                    raise
                if refresh_attempts == 0:
                    refresh_attempts = 1
                    rt = await connection_service.acquire_access_token(
                        company_id=company_id,
                        employee_id=employee_id,
                        mode="force_401",
                        expected_connection_id=current_cid,
                        expected_rotation_version=current_rv,
                        expected_refresh_seq=current_rseq,
                        deadline=work_deadline,
                        now=datetime.now(UTC),
                    )
                    if rt.status != "ok" or not rt.access_token or not rt.connection_id:
                        raise connector.ConnectorLocalAbort(
                            rt.reason_code or rt.status
                        ) from None
                    current_cid = rt.connection_id
                    current_rv = int(rt.rotation_version or 1)
                    current_rseq = int(rt.refresh_seq or 0)
                    current_creds = NextcloudCredentials(f"Bearer {rt.access_token}")
                    try:
                        actor, view = await _verify_and_build()
                    except NextcloudUpstreamError as retry_exc:
                        if _is_real_upstream_401(retry_exc):
                            connection_service.conditional_revoke_rejected_version(
                                company_id=company_id,
                                employee_id=employee_id,
                                connection_id=current_cid,
                                rotation_version=current_rv,
                            )
                            raise NextcloudUpstreamError(
                                "upstream_unauthorized", status=401
                            ) from None
                        raise
                    except AWebRejected as rej:
                        raise connector.ConnectorLocalAbort(rej.code) from None
                    try:
                        return await adapter.call_tool(
                            handoff.upstream_tool_name,
                            arguments,
                            current_creds,
                            readonly=False,
                            client_addr="127.0.0.1",
                            forwarded_for=None,
                            pre_send_check=_pre_send_check,
                            deadline=work_deadline,
                        )
                    except NextcloudUpstreamError as retry_exc:
                        if _is_real_upstream_401(retry_exc):
                            connection_service.conditional_revoke_rejected_version(
                                company_id=company_id,
                                employee_id=employee_id,
                                connection_id=current_cid,
                                rotation_version=current_rv,
                            )
                            raise NextcloudUpstreamError(
                                "upstream_unauthorized", status=401
                            ) from None
                        raise
                # Phase A already exhausted refresh_attempts == 1.
                connection_service.conditional_revoke_rejected_version(
                    company_id=company_id,
                    employee_id=employee_id,
                    connection_id=current_cid,
                    rotation_version=current_rv,
                )
                raise NextcloudUpstreamError(
                    "upstream_unauthorized", status=401
                ) from None

        try:
            executed = await connector.execute_read_call(
                actor=actor.governance,
                seal_arguments=True,
                direct_read_handoff_id=handoff_id,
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
                session_factory=work_factory,
                settlement_session_factory=settle_factory,
            )
        except connector.ConnectorPreparationUncertain:
            return self._error_result(
                503,
                "prepare_commit_uncertain",
                handoff_failed=True,
                retry_mode="check_request_status",
            )
        except (connector.ConnectorRejected, TaskError, GovernanceError) as exc:
            err_code = (
                exc.code
                if isinstance(exc, connector.ConnectorRejected)
                else str(getattr(exc, "reason_code", "") or "read_not_completed")
            )
            st, _ = self._settle_failed_checked(
                settle_factory,
                handoff_id,
                task_id=None,
                reason_code=err_code,
                now=datetime.now(UTC),
            )
            if st == "cancelled":
                return DirectReadResult(http_status=200, body={"kind": "cancelled"})
            if st == "uncertain":
                return self._error_result(
                    503,
                    "direct_read_outcome_uncertain",
                    handoff_failed=True,
                    retry_mode="check_request_status",
                )
            return self._error_result(
                403,
                err_code,
                handoff_failed=True,
                retry_mode="new_idempotency_key_required",
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "direct read execution/settlement uncertain: %s", type(exc).__name__
            )
            return self._error_result(
                503,
                "direct_read_outcome_uncertain",
                handoff_failed=True,
                retry_mode="check_request_status",
            )

        if executed.kind != "completed" or executed.outcome is None:
            raw_reason = executed.error_code or "read_not_completed"
            if raw_reason in {
                "upstream_refresh_rejected",
                "refresh_outcome_uncertain",
                "refresh_abandoned",
            }:
                handoff_reason = "connection_required"
            else:
                handoff_reason = raw_reason
            st, _ = self._settle_failed_checked(
                settle_factory,
                handoff_id,
                task_id=executed.task_id,
                reason_code=handoff_reason,
                now=datetime.now(UTC),
            )
            if st == "cancelled":
                return DirectReadResult(http_status=200, body={"kind": "cancelled"})
            if st == "uncertain":
                return self._error_result(
                    503,
                    "direct_read_outcome_uncertain",
                    handoff_failed=True,
                    retry_mode="check_request_status",
                )
            if handoff_reason == "request_cancelled":
                return DirectReadResult(http_status=200, body={"kind": "cancelled"})
            if handoff_reason in {
                "connection_required",
                "connection_revoked",
                "connection_expired",
                "upstream_unauthorized",
            }:
                return DirectReadResult(
                    http_status=200,
                    body={
                        "kind": "connection_required",
                        "handoff_failed": True,
                        "retry_mode": "new_idempotency_key_required",
                    },
                )
            if handoff_reason == "refresh_in_progress":
                return DirectReadResult(
                    http_status=503,
                    body={
                        "kind": "refresh_in_progress",
                        "handoff_failed": True,
                        "retry_mode": "new_idempotency_key_required",
                    },
                )
            if handoff_reason == "service_unavailable":
                return self._error_result(
                    503,
                    "service_unavailable",
                    handoff_failed=True,
                    retry_mode="new_idempotency_key_required",
                )
            if handoff_reason in {
                "upstream_connection_error",
                "upstream_unavailable",
            }:
                sc = 503
            elif handoff_reason in {
                "upstream_timeout",
                "direct_read_deadline_exceeded",
            }:
                sc = 504
            elif handoff_reason in {
                "upstream_config_invalid",
                "connector_internal_error",
            }:
                sc = 500
            elif handoff_reason in {
                "capability_not_granted",
                "identity_unverified",
                "actor_mismatch",
                "upstream_forbidden",
            }:
                sc = 403
            elif handoff_reason in {"tool_contract_mismatch"}:
                sc = 409
            else:
                sc = 502
            return self._error_result(
                sc,
                handoff_reason,
                handoff_failed=True,
                retry_mode="new_idempotency_key_required",
            )

        # Pre-compute outside txn (NOT authoritative; re-checked in Final Release Txn).
        projection = project_read_result(
            handoff.upstream_tool_name,
            executed.outcome.content,
            executed.outcome.structured_content,
        )
        fin_now = datetime.now(UTC)
        built = build_delivery_payload(
            handoff.upstream_tool_name,
            executed.outcome,
            requested_arguments=arguments,
            retrieved_at=fin_now,
        )
        fresh_gate = self._gate_loader()
        detach_after: tuple[Literal["EXPIRED", "REVOKED"], str] | None = None
        entering_commit = False
        try:
            with settle_factory() as session:
                # 8-level lock order: Company -> Employee -> HubRequest -> ReadHandoff.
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
                settled = read_handoffs.settle(
                    session,
                    handoff_id=handoff_id,
                    status="COMPLETED",
                    task_id=executed.task_id,
                    result=projection,
                    reason_code=None,
                    now=fin_now,
                )
                # Priority 1: cancel won.
                if settled.request_cancelled:
                    entering_commit = True
                    session.commit()
                    return DirectReadResult(http_status=200, body={"kind": "cancelled"})

                handoff_row = session.scalar(
                    select(NextcloudReadHandoff)
                    .where(NextcloudReadHandoff.handoff_id == handoff_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                assert handoff_row is not None
                req = session.get(HubRequest, handoff_row.request_id, populate_existing=True)
                if req is not None and req.source_token_id is not None:
                    session.scalar(
                        select(HubToken)
                        .where(HubToken.token_id == req.source_token_id)
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    )
                if handoff_row.read_binding_id is not None:
                    session.scalar(
                        select(EmployeeChannelBinding)
                        .where(EmployeeChannelBinding.id == handoff_row.read_binding_id)
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    )

                # Priority 2: authoritative in-txn (a)-(g).
                auth_refusal, conn_ev = self._evaluate_post_execution_auth(
                    session,
                    handoff_row=handoff_row,
                    task_id=str(executed.task_id),
                    actor=actor,
                    view=view,
                    connection_id=current_cid,
                    connection_service=connection_service,
                    gate=fresh_gate,
                    now=fin_now,
                )
                if (
                    conn_ev is not None
                    and getattr(conn_ev, "should_transition_to", None)
                    in ("EXPIRED", "REVOKED")
                    and getattr(conn_ev, "transition_reason", None)
                ):
                    detach_after = (
                        conn_ev.should_transition_to,
                        conn_ev.transition_reason,
                    )

                if auth_refusal is not None or not built.ok or built.payload is None or built.canonical_bytes is None:
                    refused_reason = auth_refusal or built.reason_code or "unsupported_content_shape"
                    uc.record_direct_read_outcome(
                        session,
                        handoff_id=handoff_id,
                        company_id=company_id,
                        employee_id=employee_id,
                        outcome_status="REFUSED",
                        payload_kind=handoff_row.upstream_tool_name,
                        connection_id=current_cid,
                        reason_code=refused_reason,
                        content_bytes=None,
                        now=fin_now,
                    )
                    entering_commit = True
                    session.commit()
                    result = DirectReadResult(
                        http_status=200,
                        body={
                            "kind": "refused",
                            "handoff_id": handoff_id,
                            "payload_kind": handoff_row.upstream_tool_name,
                            "reason_code": refused_reason,
                        },
                    )
                else:
                    content_bytes = len(built.canonical_bytes)
                    uc.record_direct_read_outcome(
                        session,
                        handoff_id=handoff_id,
                        company_id=company_id,
                        employee_id=employee_id,
                        outcome_status="RELEASE_COMMITTED",
                        payload_kind=handoff_row.upstream_tool_name,
                        connection_id=current_cid,
                        reason_code=None,
                        content_bytes=content_bytes,
                        now=fin_now,
                    )
                    entering_commit = True
                    session.commit()
                    result = DirectReadResult(
                        http_status=200,
                        body={
                            "kind": "release_candidate",
                            "handoff_id": handoff_id,
                            "connection_id": current_cid,
                            "payload_kind": handoff_row.upstream_tool_name,
                            "content_bytes": content_bytes,
                            "payload": built.payload,
                        },
                    )
        except (ReadHandoffPersistenceError, SQLAlchemyError, TimeoutError):
            logger.warning(
                "final release txn %s",
                "commit_uncertain" if entering_commit else "db_error",
            )
            return self._error_result(
                503,
                "direct_read_outcome_uncertain",
                handoff_failed=True,
                retry_mode="check_request_status",
            )

        if detach_after is not None:
            self._transition_connection_detached(
                company_id=company_id,
                employee_id=employee_id,
                connection_id=current_cid,
                target_status=detach_after[0],
                reason=detach_after[1],
                now=fin_now,
            )
        return result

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
        self._require_not_direct_read(handoff_id)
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
