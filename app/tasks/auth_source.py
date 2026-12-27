"""Task authorization-source binding and deadlock-free locking (Issue #164).

Enforces the cross-table lock ordering required by ``docs/HUB_EVOLUTION_TASKS.md``
for Hub authorization revocation vs. dispatch serialization:

    Plan -> Step -> BusinessOperation -> AuthorizationSource -> Task -> TaskLease

Callers that acquire a ``Task`` lock for dispatch or execution recheck
(``start_attempt``, ``recheck_execution``) must **first** read the bound
``hub_authorization`` unlocked, lock the ``HubToken`` or
``EmployeeChannelBinding`` row ``FOR UPDATE``, and only **then** lock ``Task``.
``worker.claim_task`` follows the same ``AuthorizationSource -> Task`` lock
order using ``FOR UPDATE SKIP LOCKED`` and keyset-paginated refill so a busy
source or task never blocks unrelated candidates.  Callers that already hold a
``Task`` lock (``_issue_grant_and_queue``, ``_fresh_retry_decision``) perform
only an unlocked fresh read (``populate_existing=True``) to avoid reverse
lock-order deadlocks.

Plaintext tokens, token hashes and secrets are never persisted in tasks or
audits.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.governance.principal import (
    GovernancePrincipal,
    is_system_recovery_principal,
)
from app.identity.authorization import Principal, has_permission
from app.identity.hub_tokens import (
    AUDIENCE_HUB,
    HUB_TOKEN_PERMISSION,
    normalize_scopes,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.tasks.errors import TaskError
from app.tasks.models import TASK_TERMINAL_STATES, Task

__all__ = [
    "HUB_AUTH_RESULT_KEY",
    "AuthSourceLockAttempt",
    "AuthorizationHaltReport",
    "auth_source_identity",
    "contract_declaration_is_read_only",
    "derive_required_auth_scopes",
    "extract_task_auth_source",
    "halt_tasks_for_revoked_token",
    "halt_tasks_for_unbound_channel",
    "is_task_auth_source_live",
    "load_task_with_locked_auth_source",
    "lock_auth_source_row",
    "normalize_task_auth_source",
    "peek_task_auth_source_unlocked",
    "reauthorize_task_auth_source",
    "resolve_required_auth_scopes",
    "try_lock_auth_source_row",
    "verify_locked_auth_source",
]

HUB_AUTH_RESULT_KEY = "hub_authorization"

_PROVEN_READ_ONLY_SIDE_EFFECTS: frozenset[str] = frozenset({"read_only", "none"})

_FORBIDDEN_KEY_FRAGMENTS: tuple[str, ...] = (
    "plaintext",
    "token_hash",
    "secret",
    "password",
    "bearer",
)

_IN_FLIGHT_STATES: frozenset[str] = frozenset(
    {"dispatched", "running", "verifying", "cancel_requested"}
)

_HALT_SKIP_STATES: frozenset[str] = frozenset(
    set(TASK_TERMINAL_STATES) | {"unknown", "failed"}
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _source_identity(auth_source: Mapping[str, Any] | None) -> tuple[str, int] | None:
    if not isinstance(auth_source, Mapping):
        return None
    kind = auth_source.get("source_kind")
    if kind == "hub_token" and _is_int(auth_source.get("token_id")):
        return ("hub_token", int(auth_source["token_id"]))
    if kind == "channel_binding" and _is_int(auth_source.get("channel_binding_id")):
        return ("channel_binding", int(auth_source["channel_binding_id"]))
    return None


@dataclass(frozen=True)
class AuthorizationHaltReport:
    """Outcome of halting tasks bound to a revoked token or unbound channel."""

    halted_task_ids: tuple[str, ...]
    in_flight_task_ids: tuple[str, ...]
    skipped_terminal_task_ids: tuple[str, ...]


@dataclass(frozen=True)
class AuthSourceLockAttempt:
    """Outcome of a non-blocking ``FOR UPDATE SKIP LOCKED`` lock attempt."""

    status: Literal["locked", "busy", "missing"]
    row: HubToken | EmployeeChannelBinding | None


def auth_source_identity(
    auth_source: Mapping[str, Any] | None,
) -> tuple[str, int] | None:
    """Return canonical ``(source_kind, source_id)`` key for deterministic locking."""

    return _source_identity(auth_source)


def contract_declaration_is_read_only(
    declaration: Mapping[str, Any] | None,
    *,
    driver_kind: str | None = None,
) -> bool:
    """Return ``True`` only when a locked catalog declaration proves read-only.

    Fails closed (returns ``False``) whenever side effects are empty or contain
    anything outside ``{"read_only", "none"}``, when a confirmation/approval
    gate or compensation hook is declared, or when the request method is not
    safe for the declared driver.
    """

    if not isinstance(declaration, Mapping):
        return False
    risk = declaration.get("risk")
    if not isinstance(risk, Mapping):
        return False
    side_effects = risk.get("side_effects")
    if not isinstance(side_effects, (list, tuple)) or not side_effects:
        return False
    if not all(
        isinstance(item, str) and item in _PROVEN_READ_ONLY_SIDE_EFFECTS
        for item in side_effects
    ):
        return False
    if declaration.get("confirmation_policy") != "none":
        return False
    if declaration.get("compensation") is not None:
        return False
    if driver_kind == "internal_in_process":
        if declaration.get("request_template") is not None:
            return False
        internal_op = declaration.get("internal_operation")
        return isinstance(internal_op, str) and bool(internal_op.strip())
    request_template = declaration.get("request_template")
    if not isinstance(request_template, Mapping):
        return False
    method = request_template.get("method")
    if not isinstance(method, str):
        return False
    if driver_kind == "mcp_streamable_http":
        return method in {"GET", "POST"}
    return method == "GET"


def derive_required_auth_scopes(
    capabilities: Sequence[str],
    *,
    contract_declarations: Mapping[str, Mapping[str, Any]] | None = None,
    driver_kinds: Mapping[str, str | None] | None = None,
    explicit_required_scopes: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Derive the server-side minimum Hub scopes from locked catalog contracts.

    Never infers read-only access from capability names.  Unless every
    requested capability has a supplied catalog declaration proven read-only by
    :func:`contract_declaration_is_read_only`, this fails closed to
    ``("hub.write",)``.
    """

    caps = list(
        dict.fromkeys(
            str(item).strip() for item in capabilities if str(item).strip()
        )
    )
    if (
        caps
        and contract_declarations is not None
        and all(
            cap in contract_declarations
            and contract_declaration_is_read_only(
                contract_declarations[cap],
                driver_kind=(driver_kinds or {}).get(cap),
            )
            for cap in caps
        )
    ):
        base: set[str] = {"hub.read"}
    else:
        base = {"hub.write"}
    if explicit_required_scopes:
        try:
            base.update(normalize_scopes(explicit_required_scopes))
        except ValueError:
            raise TaskError(
                "identity_unverified",
                "required auth scopes are invalid",
                context={"reason": "invalid_auth_source_scopes"},
            ) from None
    return tuple(sorted(base))


def resolve_required_auth_scopes(
    session: Session,
    *,
    company_id: int | None,
    capabilities: Sequence[str],
    explicit_required_scopes: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Resolve minimum Hub scopes from published catalog contracts (fail closed)."""

    from app.dispatch.catalog.models import DispatchCapability, DispatchService
    from app.tasks.contracts import resolve_capability_contract

    caps = list(
        dict.fromkeys(
            str(item).strip() for item in capabilities if str(item).strip()
        )
    )
    if not _is_int(company_id) or not caps:
        return derive_required_auth_scopes(
            caps,
            contract_declarations=None,
            explicit_required_scopes=explicit_required_scopes,
        )

    contract_declarations: dict[str, Mapping[str, Any]] = {}
    driver_kinds: dict[str, str | None] = {}
    for cap in caps:
        try:
            contract = resolve_capability_contract(
                session, company_id=int(company_id), capability=cap
            )
        except TaskError:
            # Unresolved / suspended / ambiguous capability fails closed to hub.write.
            continue
        row = session.execute(
            select(DispatchCapability, DispatchService)
            .join(DispatchService, DispatchCapability.service_id == DispatchService.id)
            .where(
                DispatchService.service_key == contract.service_key,
                DispatchCapability.tool_contract_id == contract.tool_contract_id,
                DispatchCapability.tool_contract_version == contract.tool_contract_version,
                DispatchCapability.tool_contract_hash == contract.tool_contract_hash,
                DispatchCapability.lifecycle_status == "PUBLISHED",
                DispatchService.lifecycle_status == "PUBLISHED",
            )
            .execution_options(populate_existing=True)
        ).one_or_none()
        if row is not None:
            cap_row, svc_row = row
            contract_declarations[cap] = cap_row.declaration
            driver_kinds[cap] = svc_row.driver_kind
    return derive_required_auth_scopes(
        caps,
        contract_declarations=contract_declarations,
        driver_kinds=driver_kinds,
        explicit_required_scopes=explicit_required_scopes,
    )


def normalize_task_auth_source(
    auth_source: Mapping[str, Any],
    *,
    required_scopes: Sequence[str] | None = None,
    scope_ceiling: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate and return a sanitized task ``hub_authorization`` document."""

    if not isinstance(auth_source, Mapping):
        raise TaskError(
            "identity_unverified",
            "auth_source must be a mapping",
            context={"reason": "invalid_auth_source"},
        )
    for key in auth_source:
        lowered = str(key).lower()
        if any(fragment in lowered for fragment in _FORBIDDEN_KEY_FRAGMENTS):
            raise TaskError(
                "identity_unverified",
                "auth_source must not contain credential material",
                context={"reason": "forbidden_auth_source_field"},
            )

    kind = auth_source.get("source_kind")
    company_id = auth_source.get("company_id")
    employee_id = auth_source.get("employee_id")
    if not _is_int(company_id) or not _is_int(employee_id):
        raise TaskError(
            "identity_unverified",
            "auth_source requires integer company_id and employee_id",
            context={"reason": "invalid_auth_source"},
        )

    raw_scopes = auth_source.get("scopes") or ()
    if raw_scopes:
        try:
            scopes = list(normalize_scopes(raw_scopes))
        except ValueError:
            raise TaskError(
                "identity_unverified",
                "auth_source scopes are invalid",
                context={"reason": "invalid_auth_source_scopes"},
            ) from None
    else:
        scopes = []

    raw_required = (
        required_scopes
        if required_scopes is not None
        else auth_source.get("required_scopes")
    )
    normalized_required: list[str] | None = None
    if raw_required is not None:
        raw_req_seq = tuple(raw_required)
        if raw_req_seq:
            try:
                normalized_required = list(normalize_scopes(raw_req_seq))
            except ValueError:
                raise TaskError(
                    "identity_unverified",
                    "auth_source required_scopes are invalid",
                    context={"reason": "invalid_auth_source_scopes"},
                ) from None
        else:
            normalized_required = []

    raw_ceiling = (
        scope_ceiling
        if scope_ceiling is not None
        else auth_source.get("scope_ceiling")
    )
    normalized_ceiling: list[str] | None = None
    if raw_ceiling is not None:
        raw_ceil_seq = tuple(raw_ceiling)
        if raw_ceil_seq:
            try:
                normalized_ceiling = list(normalize_scopes(raw_ceil_seq))
            except ValueError:
                raise TaskError(
                    "identity_unverified",
                    "auth_source scope_ceiling is invalid",
                    context={"reason": "invalid_auth_source_scopes"},
                ) from None
        else:
            normalized_ceiling = []

    if kind == "hub_token":
        token_id = auth_source.get("token_id")
        audience = auth_source.get("audience")
        if not _is_int(token_id) or audience != AUDIENCE_HUB:
            raise TaskError(
                "identity_unverified",
                "hub_token auth_source requires token_id and audience='hub'",
                context={"reason": "invalid_auth_source"},
            )
        result: dict[str, Any] = {
            "source_kind": "hub_token",
            "company_id": int(company_id),
            "employee_id": int(employee_id),
            "token_id": int(token_id),
            "audience": AUDIENCE_HUB,
            "scopes": scopes,
        }
        if normalized_required is not None:
            result["required_scopes"] = normalized_required
        if normalized_ceiling is not None:
            result["scope_ceiling"] = normalized_ceiling
        expires_at = auth_source.get("expires_at")
        if expires_at is not None:
            if isinstance(expires_at, datetime):
                result["expires_at"] = _aware(expires_at).isoformat()
            elif isinstance(expires_at, str) and expires_at:
                result["expires_at"] = expires_at
            else:
                raise TaskError(
                    "identity_unverified",
                    "auth_source expires_at is invalid",
                    context={"reason": "invalid_auth_source"},
                )
        return result

    if kind == "channel_binding":
        channel_binding_id = auth_source.get("channel_binding_id")
        channel_type = auth_source.get("channel_type")
        if (
            not _is_int(channel_binding_id)
            or not isinstance(channel_type, str)
            or not channel_type.strip()
        ):
            raise TaskError(
                "identity_unverified",
                "channel_binding auth_source requires channel_binding_id and channel_type",
                context={"reason": "invalid_auth_source"},
            )
        chan_result: dict[str, Any] = {
            "source_kind": "channel_binding",
            "company_id": int(company_id),
            "employee_id": int(employee_id),
            "channel_type": channel_type.strip(),
            "channel_binding_id": int(channel_binding_id),
            "scopes": scopes,
        }
        if normalized_required is not None:
            chan_result["required_scopes"] = normalized_required
        if normalized_ceiling is not None:
            chan_result["scope_ceiling"] = normalized_ceiling
        return chan_result

    raise TaskError(
        "identity_unverified",
        "unsupported auth_source kind",
        context={"reason": "invalid_auth_source_kind"},
    )


def extract_task_auth_source(
    result: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Return the persisted ``hub_authorization`` binding if present."""

    if not isinstance(result, Mapping):
        return None
    raw = result.get(HUB_AUTH_RESULT_KEY)
    if not isinstance(raw, Mapping):
        return None
    return dict(raw)


def peek_task_auth_source_unlocked(
    session: Session, task_id: str
) -> dict[str, Any] | None:
    """Read ``task.result['hub_authorization']`` without locking ``tasks``."""

    with session.no_autoflush:
        result = session.scalar(
            select(Task.result)
            .where(Task.task_id == task_id)
            .execution_options(populate_existing=True)
        )
    return extract_task_auth_source(result)


def _fetch_auth_source_row(
    session: Session,
    auth_source: Mapping[str, Any],
    *,
    for_update: bool,
) -> HubToken | EmployeeChannelBinding | None:
    kind = auth_source.get("source_kind")
    if kind == "hub_token":
        token_id = auth_source.get("token_id")
        if not _is_int(token_id):
            return None
        stmt = (
            select(HubToken)
            .where(HubToken.token_id == int(token_id))
            .execution_options(populate_existing=True)
        )
        if for_update:
            stmt = stmt.with_for_update()
        row = session.scalar(stmt)
        if row is not None and for_update:
            session.refresh(row)
        return row
    if kind == "channel_binding":
        binding_id = auth_source.get("channel_binding_id")
        if not _is_int(binding_id):
            return None
        stmt = (
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == int(binding_id))
            .execution_options(populate_existing=True)
        )
        if for_update:
            stmt = stmt.with_for_update()
        row = session.scalar(stmt)
        if row is not None and for_update:
            session.refresh(row)
        return row
    return None


def lock_auth_source_row(
    session: Session, auth_source: Mapping[str, Any]
) -> HubToken | EmployeeChannelBinding | None:
    """Lock the bound ``HubToken`` or ``EmployeeChannelBinding`` row."""

    return _fetch_auth_source_row(session, auth_source, for_update=True)


def try_lock_auth_source_row(
    session: Session, auth_source: Mapping[str, Any]
) -> AuthSourceLockAttempt:
    """Try to lock an authorization source row without blocking.

    Distinguishes a row currently locked by another transaction (``busy``) from
    a row that does not exist (``missing``) so claimers can skip busy sources
    without falsely treating them as revoked or missing.
    """

    kind = auth_source.get("source_kind")
    if kind == "hub_token":
        token_id = auth_source.get("token_id")
        if not _is_int(token_id):
            return AuthSourceLockAttempt("missing", None)
        row = session.scalar(
            select(HubToken)
            .where(HubToken.token_id == int(token_id))
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if row is not None:
            session.refresh(row)
            return AuthSourceLockAttempt("locked", row)
        with session.no_autoflush:
            exists = session.scalar(
                select(HubToken.token_id).where(HubToken.token_id == int(token_id))
            )
        return AuthSourceLockAttempt("busy" if exists is not None else "missing", None)
    if kind == "channel_binding":
        binding_id = auth_source.get("channel_binding_id")
        if not _is_int(binding_id):
            return AuthSourceLockAttempt("missing", None)
        row = session.scalar(
            select(EmployeeChannelBinding)
            .where(EmployeeChannelBinding.id == int(binding_id))
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if row is not None:
            session.refresh(row)
            return AuthSourceLockAttempt("locked", row)
        with session.no_autoflush:
            exists = session.scalar(
                select(EmployeeChannelBinding.id).where(
                    EmployeeChannelBinding.id == int(binding_id)
                )
            )
        return AuthSourceLockAttempt("busy" if exists is not None else "missing", None)
    return AuthSourceLockAttempt("missing", None)


def verify_locked_auth_source(
    session: Session,
    *,
    task_company_id: int | None,
    task_requester_employee_id: int | None,
    auth_source: Mapping[str, Any],
    locked_row: HubToken | EmployeeChannelBinding | None,
    required_scopes: Sequence[str] = (),
    now: datetime | None = None,
) -> None:
    """Validate a freshly read/locked authorization source against the task."""

    timestamp = _aware(now or _utcnow())
    kind = auth_source.get("source_kind")
    bound_scopes = set(auth_source.get("scopes") or ())
    effective_required = set(required_scopes) | set(
        auth_source.get("required_scopes") or ()
    )
    ceiling_raw = auth_source.get("scope_ceiling")
    ceiling: set[str] | None = set(ceiling_raw) if ceiling_raw is not None else None

    if kind == "hub_token":
        token_id = auth_source.get("token_id")
        ctx_base: dict[str, Any] = {
            "source_kind": "hub_token",
            "token_id": token_id,
        }
        if not isinstance(locked_row, HubToken):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "token_not_found"},
            )
        if locked_row.audience != AUDIENCE_HUB:
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "audience_mismatch"},
            )
        if (
            task_company_id is None
            or locked_row.company_id != task_company_id
            or auth_source.get("company_id") != task_company_id
        ):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "company_mismatch"},
            )
        if (
            task_requester_employee_id is None
            or locked_row.employee_id != task_requester_employee_id
            or auth_source.get("employee_id") != task_requester_employee_id
        ):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "employee_mismatch"},
            )
        if locked_row.revoked_at is not None:
            reason = (
                "token_rotated"
                if locked_row.revocation_reason == "rotated"
                else "token_revoked"
            )
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": reason},
            )
        if timestamp >= _aware(locked_row.expires_at):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "token_expired"},
            )
        employee = session.scalar(
            select(Employee)
            .where(Employee.id == locked_row.employee_id)
            .execution_options(populate_existing=True)
        )
        if employee is None or employee.status != "active":
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "employee_inactive"},
            )
        if (
            employee.company_id != task_company_id
            or employee.company_id != locked_row.company_id
        ):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "employee_company_mismatch"},
            )
        company = session.scalar(
            select(Company)
            .where(Company.id == locked_row.company_id)
            .execution_options(populate_existing=True)
        )
        if company is None or company.status != "active":
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "company_inactive"},
            )
        live_scopes = set(locked_row.scopes or ())
        if ceiling is not None and not bound_scopes.issubset(ceiling):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "scope_exceeds_ceiling"},
            )
        if not bound_scopes.issubset(live_scopes):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "scope_narrowed"},
            )
        if effective_required and (
            not effective_required.issubset(bound_scopes)
            or not effective_required.issubset(live_scopes)
            or (ceiling is not None and not effective_required.issubset(ceiling))
        ):
            raise TaskError(
                "identity_unverified",
                "task authorization source is no longer valid",
                context={**ctx_base, "reason": "scope_denied"},
            )
        return

    if kind == "channel_binding":
        binding_id = auth_source.get("channel_binding_id")
        ctx_base = {
            "source_kind": "channel_binding",
            "channel_binding_id": binding_id,
        }
        if not isinstance(locked_row, EmployeeChannelBinding):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "channel_binding_not_found"},
            )
        if (
            locked_row.status != "active"
            or locked_row.verified_at is None
            or locked_row.channel_type != auth_source.get("channel_type")
        ):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "channel_unbound"},
            )
        if (
            task_requester_employee_id is None
            or locked_row.employee_id != task_requester_employee_id
            or auth_source.get("employee_id") != task_requester_employee_id
        ):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "employee_mismatch"},
            )
        employee = session.scalar(
            select(Employee)
            .where(Employee.id == locked_row.employee_id)
            .execution_options(populate_existing=True)
        )
        if employee is None or employee.status != "active":
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "employee_inactive"},
            )
        if (
            task_company_id is None
            or employee.company_id != task_company_id
            or auth_source.get("company_id") != task_company_id
        ):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "company_mismatch"},
            )
        company = session.scalar(
            select(Company)
            .where(Company.id == task_company_id)
            .execution_options(populate_existing=True)
        )
        if company is None or company.status != "active":
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "company_inactive"},
            )
        if ceiling is not None and not bound_scopes.issubset(ceiling):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "scope_exceeds_ceiling"},
            )
        if effective_required and (
            not effective_required.issubset(bound_scopes)
            or (ceiling is not None and not effective_required.issubset(ceiling))
        ):
            raise TaskError(
                "identity_unverified",
                "task channel authorization binding is no longer valid",
                context={**ctx_base, "reason": "scope_denied"},
            )
        return

    raise TaskError(
        "identity_unverified",
        "task authorization source is no longer valid",
        context={"reason": "invalid_auth_source_kind"},
    )


def is_task_auth_source_live(
    session: Session,
    task: Task,
    *,
    required_scopes: Sequence[str] = (),
    now: datetime | None = None,
) -> tuple[bool, str | None]:
    """Unlocked liveness check safe to call while already holding ``Task`` lock."""

    auth_source = extract_task_auth_source(task.result)
    if auth_source is None:
        return True, None
    row = _fetch_auth_source_row(session, auth_source, for_update=False)
    try:
        verify_locked_auth_source(
            session,
            task_company_id=task.company_id,
            task_requester_employee_id=task.requester_employee_id,
            auth_source=auth_source,
            locked_row=row,
            required_scopes=required_scopes,
            now=now,
        )
    except TaskError as exc:
        return False, str(exc.context.get("reason") or exc.reason_code)
    return True, None


def load_task_with_locked_auth_source(
    session: Session,
    *,
    task_id: str,
    required_scopes: Sequence[str] = (),
    now: datetime | None = None,
) -> Task:
    """Lock ``AuthorizationSource`` BEFORE ``Task``, then verify liveness."""

    from app.tasks.service import _load_task

    peeked = peek_task_auth_source_unlocked(session, task_id)
    locked_row: HubToken | EmployeeChannelBinding | None = None
    if peeked is not None:
        locked_row = lock_auth_source_row(session, peeked)

    task = _load_task(session, task_id, for_update=True)
    current = extract_task_auth_source(task.result)

    if _source_identity(peeked) != _source_identity(current):
        raise TaskError(
            "identity_unverified",
            "task authorization source changed concurrently",
            context={"reason": "auth_source_changed_concurrently"},
        )
    if current is not None:
        effective_now = _aware(now) if now is not None else _utcnow()
        verify_locked_auth_source(
            session,
            task_company_id=task.company_id,
            task_requester_employee_id=task.requester_employee_id,
            auth_source=current,
            locked_row=locked_row,
            required_scopes=required_scopes,
            now=effective_now,
        )
    return task


def _halt_tasks_for_source(
    session: Session,
    *,
    source_kind: str,
    id_field: str,
    source_id: int,
    company_id: int,
    revoked_reason: str,
    actor: GovernancePrincipal,
    now: datetime,
) -> AuthorizationHaltReport:
    from app.tasks.service import _ESCALATABLE_STATES, _has_open_attempt, escalate_task

    rows = list(
        session.scalars(
            select(Task)
            .where(
                Task.company_id == company_id,
                Task.result[HUB_AUTH_RESULT_KEY]["source_kind"].astext == source_kind,
                Task.result[HUB_AUTH_RESULT_KEY][id_field].astext == str(source_id),
            )
            .order_by(Task.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )

    halted: list[str] = []
    in_flight: list[str] = []
    skipped: list[str] = []
    for task in rows:
        if task.state in _HALT_SKIP_STATES:
            skipped.append(task.task_id)
            continue
        if task.state in _IN_FLIGHT_STATES or _has_open_attempt(session, task):
            task.result = {
                **dict(task.result or {}),
                "authorization_status": "reconcile_only",
                "authorization_revoked_reason": revoked_reason,
            }
            record_event(
                session,
                actor_id=actor.employee_id,
                action="task.authorization.in_flight_preserved",
                resource_type="task",
                resource_id=task.task_id,
                details={
                    "task_id": task.task_id,
                    "source_kind": source_kind,
                    id_field: source_id,
                    "revoked_reason": revoked_reason,
                    "state": task.state,
                },
            )
            in_flight.append(task.task_id)
            continue

        if task.state in _ESCALATABLE_STATES:
            if task.state == "queued":
                from app.tasks.models import TaskLease

                # AuthorizationSource -> Task locks are already held; release
                # any unreleased pre-attempt TaskLease (Task -> TaskLease) so
                # revocation deterministically halts the queued task and blocks
                # any in-flight claim -> start_attempt race.
                queued_leases = list(
                    session.scalars(
                        select(TaskLease)
                        .where(
                            TaskLease.task_id == task.task_id,
                            TaskLease.released_at.is_(None),
                        )
                        .order_by(TaskLease.id.desc())
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                )
                now_utc = _aware(now)
                for queued_lease in queued_leases:
                    queued_lease.released_at = max(
                        now_utc, _aware(queued_lease.acquired_at)
                    )
                if queued_leases:
                    session.flush()
            escalate_task(
                session,
                task_id=task.task_id,
                actor=actor,
                reason_code="identity_unverified",
                now=now,
            )
        task.result = {
            **dict(task.result or {}),
            "authorization_status": "awaiting_authorization",
            "authorization_revoked_reason": revoked_reason,
        }
        record_event(
            session,
            actor_id=actor.employee_id,
            action="task.authorization.halted",
            resource_type="task",
            resource_id=task.task_id,
            details={
                "task_id": task.task_id,
                "source_kind": source_kind,
                id_field: source_id,
                "revoked_reason": revoked_reason,
                "state": task.state,
            },
        )
        halted.append(task.task_id)

    session.flush()
    return AuthorizationHaltReport(
        halted_task_ids=tuple(halted),
        in_flight_task_ids=tuple(in_flight),
        skipped_terminal_task_ids=tuple(skipped),
    )


def _require_halt_authority(
    session: Session,
    *,
    actor: GovernancePrincipal,
    company_id: int,
    owner_employee_id: int,
) -> None:
    if is_system_recovery_principal(actor, company_id=company_id):
        return
    if actor.employee_id is not None and actor.employee_id == owner_employee_id:
        return
    if actor.employee_id is not None and has_permission(
        session,
        Principal(employee_id=actor.employee_id, company_id=company_id),
        *HUB_TOKEN_PERMISSION,
    ):
        return
    raise TaskError(
        "task_unauthorized_actor",
        "actor is not authorized to halt tasks for this authorization source",
        context={"reason": "halt_unauthorized_actor"},
    )


def halt_tasks_for_revoked_token(
    session: Session,
    *,
    token_id: int,
    actor: GovernancePrincipal,
    now: datetime | None = None,
) -> AuthorizationHaltReport:
    """Halt non-started tasks and preserve in-flight tasks for a revoked token."""

    if actor.company_id is None:
        raise TaskError(
            "identity_unverified",
            "actor has no company scope",
            context={"reason": "company_scope_missing"},
        )
    token = session.scalar(
        select(HubToken)
        .where(HubToken.token_id == token_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if token is None or token.company_id != actor.company_id:
        raise TaskError(
            "identity_unverified",
            "hub token not accessible for actor company",
            context={"reason": "token_not_found_or_cross_company", "token_id": token_id},
        )
    if token is not None:
        session.refresh(token)
    timestamp = _aware(now) if now is not None else _utcnow()
    _require_halt_authority(
        session,
        actor=actor,
        company_id=token.company_id,
        owner_employee_id=token.employee_id,
    )
    is_revoked = token.revoked_at is not None
    is_expired = timestamp >= _aware(token.expires_at)
    if not (is_revoked or is_expired):
        raise TaskError(
            "task_invalid_transition",
            "hub token is still active; revoke or expire it before halting tasks",
            context={"reason": "token_still_active", "token_id": token.token_id},
        )
    reason = token.revocation_reason or ("token_expired" if is_expired else "revoked")
    return _halt_tasks_for_source(
        session,
        source_kind="hub_token",
        id_field="token_id",
        source_id=token.token_id,
        company_id=token.company_id,
        revoked_reason=reason,
        actor=actor,
        now=timestamp,
    )


def halt_tasks_for_unbound_channel(
    session: Session,
    *,
    channel_binding_id: int,
    actor: GovernancePrincipal,
    now: datetime | None = None,
) -> AuthorizationHaltReport:
    """Halt non-started tasks and preserve in-flight tasks for an unbound channel."""

    if actor.company_id is None:
        raise TaskError(
            "identity_unverified",
            "actor has no company scope",
            context={"reason": "company_scope_missing"},
        )
    binding = session.scalar(
        select(EmployeeChannelBinding)
        .where(EmployeeChannelBinding.id == channel_binding_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if binding is None:
        raise TaskError(
            "identity_unverified",
            "channel binding not accessible for actor company",
            context={
                "reason": "channel_binding_not_found_or_cross_company",
                "channel_binding_id": channel_binding_id,
            },
        )
    session.refresh(binding)
    timestamp = _aware(now) if now is not None else _utcnow()
    employee = session.scalar(
        select(Employee)
        .where(Employee.id == binding.employee_id)
        .execution_options(populate_existing=True)
    )
    if employee is None or employee.company_id != actor.company_id:
        raise TaskError(
            "identity_unverified",
            "channel binding not accessible for actor company",
            context={
                "reason": "channel_binding_not_found_or_cross_company",
                "channel_binding_id": channel_binding_id,
            },
        )
    _require_halt_authority(
        session,
        actor=actor,
        company_id=employee.company_id,
        owner_employee_id=binding.employee_id,
    )
    if binding.status == "active" and binding.verified_at is not None:
        raise TaskError(
            "task_invalid_transition",
            "channel binding is still active; unbind it before halting tasks",
            context={
                "reason": "channel_binding_still_active",
                "channel_binding_id": binding.id,
            },
        )
    return _halt_tasks_for_source(
        session,
        source_kind="channel_binding",
        id_field="channel_binding_id",
        source_id=binding.id,
        company_id=employee.company_id,
        revoked_reason="channel_unbound",
        actor=actor,
        now=timestamp,
    )


def reauthorize_task_auth_source(
    session: Session,
    *,
    task_id: str,
    actor: GovernancePrincipal,
    new_auth_source: Mapping[str, Any],
    now: datetime | None = None,
) -> Task:
    """Explicitly re-bind a halted task to a live source of the same principal."""

    from app.tasks.service import _has_open_attempt, _load_task

    normalized = normalize_task_auth_source(new_auth_source)
    locked_row = lock_auth_source_row(session, normalized)
    task = _load_task(session, task_id, for_update=True)
    timestamp = _aware(now) if now is not None else _utcnow()

    if task.state != "needs_human" or task.attempt != 0 or _has_open_attempt(session, task):
        raise TaskError(
            "task_invalid_transition",
            "only a halted task that never started can be re-authorized",
            context={"state": task.state, "attempt": task.attempt},
        )
    if (
        actor.company_id is None
        or task.company_id is None
        or actor.company_id != task.company_id
        or actor.employee_id is None
        or task.requester_employee_id is None
        or actor.employee_id != task.requester_employee_id
    ):
        raise TaskError(
            "task_unauthorized_actor",
            "only the same-company requester may re-authorize the task",
            context={"reason": "reauthorize_principal_mismatch"},
        )
    if (
        normalized["company_id"] != task.company_id
        or normalized["employee_id"] != task.requester_employee_id
    ):
        raise TaskError(
            "identity_unverified",
            "new authorization source must belong to the same company and requester",
            context={"reason": "reauthorize_source_mismatch"},
        )

    old_source = extract_task_auth_source(task.result)
    original_ceiling = (
        tuple(old_source.get("scope_ceiling") or old_source.get("scopes") or ())
        if old_source is not None
        else tuple(normalized.get("scopes") or ())
    )
    live_required = resolve_required_auth_scopes(
        session,
        company_id=task.company_id,
        capabilities=task.requested_capabilities or (),
    )
    stored_required = (
        tuple(old_source.get("required_scopes") or ())
        if old_source is not None
        else ()
    )
    original_required = tuple(sorted(set(stored_required) | set(live_required)))
    if original_ceiling:
        narrowed_scopes = sorted(set(normalized.get("scopes") or ()) & set(original_ceiling))
    else:
        narrowed_scopes = list(normalized.get("scopes") or ())
    normalized = {
        **normalized,
        "scopes": narrowed_scopes,
        "required_scopes": sorted(set(original_required)),
        "scope_ceiling": sorted(set(original_ceiling)),
    }

    verify_locked_auth_source(
        session,
        task_company_id=task.company_id,
        task_requester_employee_id=task.requester_employee_id,
        auth_source=normalized,
        locked_row=locked_row,
        required_scopes=original_required,
        now=timestamp,
    )

    updated_result = dict(task.result or {})
    updated_result.pop("authorization_revoked_reason", None)
    updated_result[HUB_AUTH_RESULT_KEY] = normalized
    updated_result["authorization_status"] = "reauthorized"
    task.result = updated_result
    record_event(
        session,
        actor_id=actor.employee_id,
        action="task.authorization.reauthorized",
        resource_type="task",
        resource_id=task.task_id,
        details={
            "task_id": task.task_id,
            "old_source_kind": old_source.get("source_kind") if old_source else None,
            "old_token_id": old_source.get("token_id") if old_source else None,
            "old_channel_binding_id": (
                old_source.get("channel_binding_id") if old_source else None
            ),
            "new_source_kind": normalized.get("source_kind"),
            "new_token_id": normalized.get("token_id"),
            "new_channel_binding_id": normalized.get("channel_binding_id"),
        },
    )
    session.flush()
    return task
