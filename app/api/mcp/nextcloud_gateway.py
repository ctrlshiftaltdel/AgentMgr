"""B2 Nextcloud governed-resource surface (read/write gates, Issues #112/#113).

Trust boundary (ADR-011 §2, §3.1, §3.9)
--------------------------------------

This module is the **B2** client surface: arbitrary MCP clients reach an
AgentMgr path that keeps the client-visible address ``/apps/mcp/`` (same-origin
interception) and authenticate with their **own Nextcloud credential**
(``Authorization: Basic ...`` or ``: Bearer ...``).  It is an independent trust
boundary from B1: it never uses the internal token, ``_MCPBearerAuth`` or
``get_principal``; the shared internal token is just an invalid Nextcloud
credential on this face (401).  Transport security (Host allow-list / DNS
rebinding / Origin derivation) reuses B1's ``_transport_security_settings``
without re-implementing it.

Every HTTP request on this face is re-verified against the upstream through
#110's :func:`app.api.rest.principal.resolve_actor_from_nextcloud` using one
shared, long-lived #109 adapter (constructed lazily from ``AJAIMGR_*``
configuration; missing configuration fails closed with 503).  Credentials live
only on the call stack: they are not persisted, audited, logged or returned.

Request lifecycle
-----------------

* **Auth wrapper** (ASGI): per source + credential fingerprint failure counting,
  exponential backoff and temporary ban against brute-force relaying (TH-36);
  every identity failure answers 401 with the one synthetic challenge
  ``Bearer resource_metadata="<configured>", scope="mcp"`` (no ``error``
  parameter).  Upstream availability failures answer 503 ``service_unavailable``
  and never increment the identity-failure counter.
* **Session establishment** (``initialize``): after verification the directory
  is built from upstream ``tools/list`` + ``handshake_info`` through #111's
  :func:`build_catalog` and intersected with the capabilities allowed by the
  active ``polset_nextcloud`` document.  The catalog, upstream tool schemas and
  the resolved subject are bound to the MCP session id minted by the official
  SDK (stateful Streamable HTTP).  An unmapped upstream tool aborts catalog
  construction (fail closed).
* **Per-request session check**: every subsequent request re-verifies the
  credential; the resolved subject must equal the session's subject, otherwise
  the request is rejected (``session_identity_mismatch``) and the old catalog
  is not used.
* **``tools/list``**: the eight ``governance.*`` tools (registered through
  #110's injectable principal-resolver seam, reusing
  ``app.api.rest.operations`` unchanged) plus the session's published ∩
  policy-allowed upstream tools (upstream ``name`` and schemas preserved).
* **``tools/call``** (upstream tool): request-side rejects client-asserted
  identity/scope fields and unpublished capabilities; read tools (and the
  preview form of a write tool, called without ``confirm``) run as a
  per-call governed task with the per-identity call quota and no manual gate.
  A call carrying ``confirm: true`` is a governed write (Issue #113): the
  published ``polset_nextcloud`` policy alone decides its gates
  (``required_confirmation`` / ``required_approval``; the upstream ``confirm``
  attribute is only a catalog input, TH-35).  While a gate is pending nothing
  is forwarded: the in-band response carries ``awaiting_confirmation`` /
  ``awaiting_approval``, the task id, ``confirmation_id``, gate kind, payload
  hash, trusted decision page link and TTL, and the gate event is written to
  the Outbox.  Once the trusted page recorded the decision the same call
  claims the queued task, ``recheck_execution`` verifies Grant/payload/TTL/SoD
  and consumes the web-bound confirmation once, and only then forwards with
  ``readonly=False`` (never auto-retried).  Forwarding 401/403 preserves
  upstream's ``WWW-Authenticate`` challenge on the HTTP response;
  ``Set-Cookie`` is always stripped from responses.  ``governance.get_task`` /
  ``governance.get_result`` include the pending gate document for a task
  waiting on a gate.

Non-secret deployment configuration (``AJAIMGR_*``; documented in
``docs/integrations/resources/nextcloud.md``)
---------------------------------------------------------------

================================================  =========  ==========================================
Environment variable                              Required   Missing / invalid behaviour
================================================  =========  ==========================================
``AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL``     yes      503 fail closed (no synthetic challenge)
``AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN``    no (false) invalid → 503; false records marker
``AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS``      no         default public,internal,confidential
``AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS``          no (120)   invalid → 503
``AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS`` no (60)    invalid → 503
``AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD``    no (5)     invalid → 503
``AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS``      no (1)     invalid → 503
``AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS``          no (300)   invalid → 503
``AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL``     no         optional explicit ``<agentmgr-host>`` base for
                                                              in-band decision links; when unset it is derived
                                                              from ``AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI``
                                                              (the callback path stripped); when neither is
                                                              configured the gate document carries the relative
                                                              ``decision_path`` only (#113)
================================================  =========  ==========================================

The upstream URL/transport/timeout/recheck-cache settings belong to #109
(``AJAIMGR_NEXTCLOUD_*``); see ``app/integrations/nextcloud/__init__.py``.
Trusted-page OAuth/session settings belong to #114
(``AJAIMGR_TRUSTED_PAGE_*``); see ``app/security/approval/config.py``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlsplit

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import (
    CallToolResult,
    ContentBlock,
    ListToolsResult,
    TextContent,
    Tool as MCPTool,
    ToolAnnotations,
)
from pydantic import Field, TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from app.api.deps import _configured_token, _extract_bearer
from app.api.errors import (
    ApiError,
    AuthError,
    ServiceUnavailableError,
    error_body,
)
from app.api.mcp import server as b1_mcp
from app.api.rest import operations
from app.api.rest.errors import to_api_error
from app.api.rest.models import (
    CancelTaskRequest,
    ConfirmationRequest,
    EvaluateTaskRequest,
    Goal,
    ResourceScope,
    SubmitTaskRequest,
)
from app.api.entry_security import (
    EntrySecurityConfig,
    EntrySecurityMiddleware,
    load_entry_security_config,
    resolve_client_ip_from_trusted_proxy,
)
from app.api.rest.principal import (
    NEXTCLOUD_CHANNEL_TYPE,
    TrustedActor,
    resolve_actor_from_nextcloud,
)
from app.audit.service import record_event
from app.db.session import SessionLocal
from app.governance.errors import GovernanceError
from app.governance.nextcloud_catalog import (
    NextcloudCapability,
    NextcloudCatalog,
    NextcloudCatalogError,
    build_catalog,
)
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.policies import (
    DATA_CLASSIFICATIONS,
    PolicyDocument,
    get_active,
    parse_policy_document,
)
from app.governance.principal import (
    CLIENT_ASSERTED_IDENTITY_FIELDS,
    GovernancePrincipal,
)
from app.identity.channel_routing import record_rejection_audit
from app.identity.hub_tokens import hash_token
from app.identity.models import HubToken
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudMcpAdapter,
    NextcloudUpstreamError,
    NormalizedTool,
    ToolCallOutcome,
    config_from_env as nextcloud_config_from_env,
    recheck_cache_from_env,
)
from app.security.approval.links import trusted_callback_path
from app.tasks.connectors import nextcloud as connector
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = [
    "ENABLE_NEXTCLOUD_B2_ENV",
    "NEXTCLOUD_B2_PATH",
    "B2GatewayConfig",
    "NextcloudGateway",
    "b2_asgi_app",
    "build_nextcloud_gateway",
    "build_shared_adapter",
    "create_b2_app",
    "gateway_config_from_env",
    "is_b2_enabled",
    "mount_nextcloud_gateway",
]

logger = logging.getLogger(__name__)

#: Opt-in flag for launching the isolated B2 ASGI application (ADR-012).
ENABLE_NEXTCLOUD_B2_ENV = "AJAIMGR_ENABLE_NEXTCLOUD_B2"

#: Client-visible mount path (same-origin interception keeps ``/apps/mcp/``;
#: ADR-011 §3.9 item 2).
NEXTCLOUD_B2_PATH = "/apps/mcp"

# --- non-secret deployment configuration -----------------------------------

ENV_RESOURCE_METADATA_URL = "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL"
ENV_GOVERNED_BYPASS_PROVEN = "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN"
ENV_DATA_CLASSIFICATIONS = "AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS"
ENV_RATE_LIMIT_CALLS = "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS"
ENV_RATE_LIMIT_WINDOW = "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS"
ENV_AUTH_FAILURE_THRESHOLD = "AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD"
ENV_AUTH_BACKOFF = "AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS"
ENV_AUTH_BAN = "AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS"
#: Optional explicit ``<agentmgr-host>`` base for in-band decision links (#113).
ENV_TRUSTED_PAGE_BASE_URL = "AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL"
#: Trusted-page OAuth redirect URI (#114); its origin is the fallback base.
ENV_TRUSTED_PAGE_REDIRECT_URI = "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI"

DEFAULT_RATE_LIMIT_CALLS = 120
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0
DEFAULT_AUTH_FAILURE_THRESHOLD = 5
DEFAULT_AUTH_BACKOFF_SECONDS = 1.0
DEFAULT_AUTH_BAN_SECONDS = 300.0

#: In-process session registry bounds (catalog/session state only; no secrets).
SESSION_TTL_SECONDS = 1800.0
MAX_SESSIONS = 1024
MAX_FAILURE_ENTRIES = 4096

#: Stable gateway error codes that are not frozen governance reason codes.
CODE_SESSION_IDENTITY_MISMATCH = "session_identity_mismatch"
CODE_SESSION_NOT_FOUND = "session_not_found"
#: Legacy read-only surface code (#112); writes are gated on this surface since
#: #113, so it is no longer emitted.
CODE_READ_ONLY_SURFACE = "read_only_surface"
CODE_CONFIRM_FLAG_INVALID = "confirm_flag_invalid"
CODE_CAPABILITY_NOT_GRANTED = "capability_not_granted"
CODE_RESOURCE_SCOPE_DENIED = "resource_scope_denied"
CODE_IDENTITY_UNVERIFIED = "identity_unverified"
CODE_RATE_LIMITED = "rate_limited"
CODE_SERVICE_UNAVAILABLE = "service_unavailable"
CODE_UNAUTHORIZED = "unauthorized"
CODE_INVALID_HANDOFF_ID = "invalid_handoff_id"

#: Optional single-value header binding a B2 ``tools/call`` to an OnlineHandoff.
HANDOFF_ID_HEADER = b"x-agentmgr-handoff-id"
_HANDOFF_ID_RE = re.compile(r"^hof_[0-9a-f]{32}$")

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})

#: Read tools whose raw result must not reach an MCP client.  The poll link
#: listing returns participation links (#233).
_PAGE_ONLY_TOOLS = frozenset({"polls_list_links"})

#: Identity/authority field names that may never appear in client tool
#: arguments (ADR-011 §3.1/§3.4; reuses #110's frozen set plus responsible
#: role / mode / policy names the server always fixes itself).
_FORBIDDEN_IDENTITY_ARGUMENT_KEYS: frozenset[str] = frozenset(
    set(CLIENT_ASSERTED_IDENTITY_FIELDS)
    | {
        "owner",
        "owner_employee_id",
        "owner_principal_id",
        "approver",
        "approver_employee_id",
        "approver_principal_id",
        "assignee",
        "assignee_employee_id",
        "assignee_principal_id",
        "requester",
        "requester_employee_id",
        "requester_principal_id",
        "executor",
        "executor_employee_id",
        "executor_principal_id",
        "execution_mode",
        "policy_set_id",
        "policy_version",
        "principal",
        "delegation_ref",
    }
)

#: Resource-scope names are constructed server-side only (ADR-011 §3.2 item 5).
_FORBIDDEN_SCOPE_ARGUMENT_KEYS: frozenset[str] = frozenset(
    {
        "resource_scope",
        "scope_type",
        "connector_ids",
        "data_classifications",
        "resource_ids",
        "exclude_resource_ids",
    }
)

_BLOCK_LIST_ADAPTER = TypeAdapter(list[ContentBlock])

#: Upstream availability failures (503) per #110's classifier allow-list.
_AVAILABILITY_CODES = frozenset(
    {"upstream_timeout", "upstream_connection_error", "upstream_unavailable"}
)


@dataclass(frozen=True)
class B2GatewayConfig:
    """Validated non-secret B2 deployment configuration."""

    resource_metadata_url: str
    governed_bypass_possible: bool
    data_classifications: tuple[str, ...]
    rate_limit_calls: int
    rate_limit_window_seconds: float
    auth_failure_threshold: int
    auth_backoff_seconds: float
    auth_ban_seconds: float


def _parse_bool(raw: str | None, *, default: bool, code: str) -> bool:
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    raise NextcloudConfigError(code)


def _parse_int(raw: str | None, *, default: int, minimum: int, code: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip(), 10)
    except ValueError:
        raise NextcloudConfigError(code) from None
    if parsed < minimum:
        raise NextcloudConfigError(code)
    return parsed


def _parse_float(
    raw: str | None, *, default: float, minimum: float, code: str
) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw.strip())
    except ValueError:
        raise NextcloudConfigError(code) from None
    if not math.isfinite(parsed) or parsed < minimum:
        raise NextcloudConfigError(code)
    return parsed


def _parse_classifications(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return tuple(connector.DEFAULT_DATA_CLASSIFICATIONS)
    values = [part.strip() for part in raw.split(",") if part.strip()]
    if not values or len(set(values)) != len(values):
        raise NextcloudConfigError("b2_data_classifications_invalid")
    if not set(values).issubset(DATA_CLASSIFICATIONS):
        raise NextcloudConfigError("b2_data_classifications_invalid")
    return tuple(values)


def gateway_config_from_env(
    environ: Mapping[str, str] | None = None,
) -> B2GatewayConfig:
    """Read and validate the non-secret B2 configuration (fail closed)."""
    env = os.environ if environ is None else environ
    url = (env.get(ENV_RESOURCE_METADATA_URL) or "").strip()
    if not url:
        raise NextcloudConfigError("b2_resource_metadata_url_missing")
    proven = _parse_bool(
        env.get(ENV_GOVERNED_BYPASS_PROVEN),
        default=False,
        code="b2_governed_bypass_proven_invalid",
    )
    return B2GatewayConfig(
        resource_metadata_url=url,
        # Unproven bypass ⇒ the remaining-risk marker is recorded.
        governed_bypass_possible=not proven,
        data_classifications=_parse_classifications(env.get(ENV_DATA_CLASSIFICATIONS)),
        rate_limit_calls=_parse_int(
            env.get(ENV_RATE_LIMIT_CALLS),
            default=DEFAULT_RATE_LIMIT_CALLS,
            minimum=1,
            code="b2_rate_limit_calls_invalid",
        ),
        rate_limit_window_seconds=_parse_float(
            env.get(ENV_RATE_LIMIT_WINDOW),
            default=DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
            minimum=0.001,
            code="b2_rate_limit_window_invalid",
        ),
        auth_failure_threshold=_parse_int(
            env.get(ENV_AUTH_FAILURE_THRESHOLD),
            default=DEFAULT_AUTH_FAILURE_THRESHOLD,
            minimum=1,
            code="b2_auth_failure_threshold_invalid",
        ),
        auth_backoff_seconds=_parse_float(
            env.get(ENV_AUTH_BACKOFF),
            default=DEFAULT_AUTH_BACKOFF_SECONDS,
            minimum=0.0,
            code="b2_auth_backoff_invalid",
        ),
        auth_ban_seconds=_parse_float(
            env.get(ENV_AUTH_BAN),
            default=DEFAULT_AUTH_BAN_SECONDS,
            minimum=0.001,
            code="b2_auth_ban_invalid",
        ),
    )


def _trusted_page_base_url(environ: Mapping[str, str] | None = None) -> str | None:
    """Return the configured ``<agentmgr-host>`` base for decision links.

    Preference: ``AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL`` when set, else
    the origin of the trusted page's OAuth redirect URI
    (``AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI``, callback path stripped).
    Invalid or missing configuration yields ``None``: the gate document then
    carries only the relative ``decision_path`` (non-secret, no guess).
    """
    env = os.environ if environ is None else environ
    candidate = (env.get(ENV_TRUSTED_PAGE_BASE_URL) or "").strip()
    if not candidate:
        redirect = (env.get(ENV_TRUSTED_PAGE_REDIRECT_URI) or "").strip()
        if redirect:
            parts = urlsplit(redirect)
            callback = trusted_callback_path()
            if (
                parts.scheme in {"http", "https"}
                and parts.netloc
                and parts.username is None
                and parts.password is None
                and not parts.query
                and not parts.fragment
                and parts.path.endswith(callback)
            ):
                candidate = f"{parts.scheme}://{parts.netloc}"
    if not candidate:
        return None
    parts = urlsplit(candidate)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.netloc
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        return None
    return candidate.rstrip("/")


def _synthetic_challenge(config: B2GatewayConfig) -> str:
    """The single synthetic 401 challenge for B2 identity failures.

    No ``error`` parameter: the credential was not judged by the upstream (or
    the failure is an AgentMgr-side identity refusal), so the same discovery
    entry point is presented for every failure (Issue #112 design note).
    """
    return (
        f'Bearer resource_metadata="{config.resource_metadata_url}", scope="mcp"'
    )


def _error_envelope(code: str, message: str) -> str:
    return json.dumps(
        {"error": {"code": code, "message": message}},
        separators=(",", ":"),
        sort_keys=True,
    )


def _tool_error(code: str, message: str) -> ToolError:
    return ToolError(_error_envelope(code, message))


# ---------------------------------------------------------------------------
# Per-request rate limiting / failure guard
# ---------------------------------------------------------------------------


@dataclass
class _FailureState:
    failures: int = 0
    not_before: float = 0.0
    banned_until: float = 0.0


class AuthFailureGuard:
    """In-process failure count, exponential backoff and temporary ban.

    Keys are opaque strings derived by :class:`NextcloudGateway` (a per-source
    key and a per-source+credential-fingerprint key).  No credential or plaintext
    identity is stored: only counters and monotonic timestamps.
    """

    def __init__(
        self, clock: Callable[[], float], *, max_entries: int = MAX_FAILURE_ENTRIES
    ) -> None:
        self._clock = clock
        self._max_entries = max_entries
        self._states: dict[str, _FailureState] = {}
        self._lock = threading.Lock()

    def _expire(self, key: str, state: _FailureState, now: float) -> bool:
        """Drop a state whose ban has elapsed (return True if dropped)."""
        if state.banned_until and now >= state.banned_until:
            self._states.pop(key, None)
            return True
        return False

    def wait_seconds(
        self, keys: Sequence[str], config: B2GatewayConfig
    ) -> float:
        now = self._clock()
        wait = 0.0
        with self._lock:
            for key in keys:
                state = self._states.get(key)
                if state is None:
                    continue
                if self._expire(key, state, now):
                    continue
                until = max(state.banned_until, state.not_before)
                if until > now:
                    wait = max(wait, until - now)
            return wait

    def record_failure(
        self, keys: Sequence[str], config: B2GatewayConfig
    ) -> None:
        now = self._clock()
        with self._lock:
            if len(self._states) >= self._max_entries:
                # Bounded memory: drop expired/oldest entries first.
                for key in list(self._states)[: self._max_entries // 4]:
                    self._states.pop(key, None)
            for key in keys:
                state = self._states.setdefault(key, _FailureState())
                if self._expire(key, state, now):
                    state = self._states.setdefault(key, _FailureState())
                state.failures += 1
                if state.failures >= config.auth_failure_threshold:
                    state.banned_until = now + config.auth_ban_seconds
                    state.not_before = 0.0
                else:
                    delay = config.auth_backoff_seconds * (
                        2 ** (state.failures - 1)
                    )
                    state.not_before = now + delay

    def reset(self, keys: Sequence[str]) -> None:
        with self._lock:
            for key in keys:
                self._states.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._states.clear()


class CallQuota:
    """Sliding-window per-identity read-call quota (in-process)."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def reserve(self, key: str, *, limit: int, window_seconds: float) -> float:
        """Record one call or return the retry-after seconds when exhausted."""
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                return max(0.001, hits[0] + window_seconds - now)
            hits.append(now)
            return 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PendingSession:
    actor: TrustedActor
    catalog: NextcloudCatalog
    tools_by_name: dict[str, NormalizedTool]
    allowed_capabilities: frozenset[str]
    upstream_version: str


@dataclass
class _SessionEntry:
    session_id: str
    principal_id: str
    employee_id: int | None
    actor: TrustedActor
    catalog: NextcloudCatalog
    tools_by_name: dict[str, NormalizedTool]
    allowed_capabilities: frozenset[str]
    upstream_version: str
    created_at: float
    last_seen: float


class _SessionStore:
    """Bounded, in-process MCP-session -> verified subject + catalog registry.

    Nothing here is persisted; a process restart simply makes old session ids
    unknown (fail closed).  No credential is stored: forwarding always reads
    the credential from the current request.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = SESSION_TTL_SECONDS,
        max_entries: int = MAX_SESSIONS,
    ) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._entries: dict[str, _SessionEntry] = {}
        self._lock = threading.Lock()

    def register(
        self, session_id: str, pending: _PendingSession, *, now: float
    ) -> _SessionEntry:
        actor = pending.actor
        entry = _SessionEntry(
            session_id=session_id,
            principal_id=actor.principal_id,
            employee_id=actor.employee_id,
            actor=actor,
            catalog=pending.catalog,
            tools_by_name=dict(pending.tools_by_name),
            allowed_capabilities=pending.allowed_capabilities,
            upstream_version=pending.upstream_version,
            created_at=now,
            last_seen=now,
        )
        with self._lock:
            self._prune_locked(now)
            if len(self._entries) >= self._max:
                oldest = min(
                    self._entries.values(), key=lambda item: item.last_seen
                )
                self._entries.pop(oldest.session_id, None)
            self._entries[session_id] = entry
        return entry

    def get(self, session_id: str, *, now: float) -> _SessionEntry | None:
        with self._lock:
            entry = self._entries.get(session_id)
            if entry is None:
                return None
            if now - entry.last_seen > self._ttl:
                self._entries.pop(session_id, None)
                return None
            entry.last_seen = now
            return entry

    def _prune_locked(self, now: float) -> None:
        expired = [
            key
            for key, entry in self._entries.items()
            if now - entry.last_seen > self._ttl
        ]
        for key in expired:
            self._entries.pop(key, None)


@dataclass
class _RequestState:
    """Mutable per-HTTP-request state shared with the MCP handlers.

    ``actor``/``session`` are filled by the ASGI auth wrapper before the
    request reaches the SDK; handlers read them from ``scope["ajaimgr.b2"]``
    (the SDK attaches the same ASGI ``scope`` to each request context, which
    is what makes stateful streamed sessions safe without contextvars).
    """

    actor: TrustedActor | None = None
    session: _SessionEntry | None = None
    pending: _PendingSession | None = None
    session_bound: bool = False
    response_override: "_ResponseOverride | None" = None
    handoff_id: str | None = None


def _parse_handoff_id_header(raw_headers: Sequence[tuple[bytes, bytes]]) -> str | None:
    """Extract and strictly validate optional single-value ``X-AgentMgr-Handoff-Id``."""
    values = [
        value
        for name, value in raw_headers
        if isinstance(name, (bytes, bytearray))
        and name.lower() == HANDOFF_ID_HEADER
    ]
    if not values:
        return None
    if len(values) > 1:
        raise ValueError("duplicate handoff id header")
    try:
        decoded = bytes(values[0]).decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("invalid handoff id header encoding") from None
    if not _HANDOFF_ID_RE.fullmatch(decoded):
        raise ValueError("invalid handoff id header format")
    return decoded


@dataclass(frozen=True)
class _ResponseOverride:
    status: int
    code: str
    message: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""


# ---------------------------------------------------------------------------
# Adapter factory seam
# ---------------------------------------------------------------------------


def build_shared_adapter() -> NextcloudMcpAdapter:
    """Build the gateway's shared #109 adapter from environment configuration.

    Module-level function on purpose: tests substitute it with an adapter
    whose transport is the in-process fake upstream, so this surface never
    issues a real network request in tests.  The adapter is long-lived and
    shared across requests (ADR-011 §3.10: one process-internal recheck cache).
    """
    config = nextcloud_config_from_env()
    cache = recheck_cache_from_env()
    return NextcloudMcpAdapter(config, cache=cache)


# ---------------------------------------------------------------------------
# Argument / metadata helpers
# ---------------------------------------------------------------------------


def _find_keys(value: Any, keys: frozenset[str], found: set[str]) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key in keys:
                found.add(key)
            _find_keys(item, keys, found)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _find_keys(item, keys, found)


def _confirm_form(args: Mapping[str, Any]) -> bool | None:
    """Classify a non-read tool call: ``True`` = confirm, ``False`` = preview.

    Upstream ``confirm`` is a boolean, never required (W3-38 §3.3): absent,
    ``false`` or ``null`` is the preview form; only ``true`` is the confirm
    form; anything else is refused (``None``) rather than guessed.
    """
    if "confirm" not in args:
        return False
    value = args["confirm"]
    if value is None or value is False:
        return False
    if value is True:
        return True
    return None


def _preview_capability(
    catalog: NextcloudCatalog, tool_name: str
) -> NextcloudCapability | None:
    """Return the published ``*.preview`` capability of one write tool."""
    for entry in catalog.capabilities:
        if entry.tool_name == tool_name and entry.is_preview:
            return entry
    return None


def _gate_result(document: Mapping[str, Any]) -> CallToolResult:
    """In-band gate document as a successful MCP tool result (never an error)."""
    body = dict(document)
    text = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structured_content=body,
        is_error=False,
    )


def _outcome_document(outcome: ToolCallOutcome) -> dict[str, Any]:
    structured = outcome.structured_content
    return {
        "content": [dict(block) for block in outcome.content],
        "structured_content": (
            dict(structured) if isinstance(structured, Mapping) else structured
        ),
    }


def _client_addr_from_scope(scope: Scope) -> str | None:
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client and isinstance(client[0], str):
        return client[0] or None
    return None


def _active_policy(
    session, *, company_id: int | None
) -> PolicyDocument | None:
    if company_id is None:
        return None
    try:
        row = get_active(
            session, NEXTCLOUD_POLICY_SET_ID, company_id=company_id
        )
        if row is None:
            return None
        return parse_policy_document(row.document)
    except GovernanceError:
        return None


def _allowed_capabilities(
    catalog: NextcloudCatalog,
    *,
    company_id: int | None,
    session_factory: Callable[[], Session] | None = None,
) -> frozenset[str]:
    """Capabilities of the catalog that the company's active policy allows."""
    if company_id is None:
        return frozenset()
    factory = session_factory or SessionLocal
    with factory() as session:
        policy = _active_policy(session, company_id=company_id)
    if policy is None:
        return frozenset()
    allowed: set[str] = set()
    for entry in catalog.capabilities:
        rule = policy.rule_for(entry.capability)
        if rule is not None and rule.effect == "allow":
            allowed.add(entry.capability)
    return frozenset(allowed)


def _is_upstream_availability_failure(exc: NextcloudUpstreamError) -> bool:
    return exc.code in _AVAILABILITY_CODES or exc.code == "upstream_unexpected_status"


# ---------------------------------------------------------------------------
# MCP server subclass
# ---------------------------------------------------------------------------


class _B2MCPServer(b1_mcp.GovernanceMCPServer):
    """B2 MCP server: dynamic per-session tool list + governed upstream calls.

    ``governance.*`` tools registered on this instance run through the #110
    injectable-resolver seam (``_run(..., actor_resolver=...)``) and reuse the
    unchanged ``app.api.rest.operations`` functions.  Any other tool name is
    handled as an upstream Nextcloud tool through the gateway.
    """

    def __init__(self, gateway: "NextcloudGateway", **kwargs: Any) -> None:
        self._gateway = gateway
        super().__init__(**kwargs)

    async def _handle_list_tools(
        self, ctx: Any, params: Any = None
    ) -> ListToolsResult:
        governance_tools = await super().list_tools()
        upstream_tools = self._gateway.list_upstream_tools(ctx)
        return ListToolsResult(tools=[*governance_tools, *upstream_tools])

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Context | None = None
    ) -> Any:
        if self._tool_manager.get_tool(name) is not None:
            return await super().call_tool(name, arguments, context)
        if context is None:
            context = Context(mcp_server=self, subscriptions=self._subscriptions)
        return await self._gateway.handle_upstream_call(name, arguments or {}, context)


# ---------------------------------------------------------------------------
# B2 governance.* tool wrappers (injectable actor resolver seam)
# ---------------------------------------------------------------------------


def _actor_from_mcp_context(ctx: Context) -> TrustedActor:
    """Return the request's verified actor stashed by the ASGI auth wrapper."""
    try:
        request = ctx.request_context.request
        scope = getattr(request, "scope", None)
        state = scope.get("ajaimgr.b2") if isinstance(scope, Mapping) else None
        actor = getattr(state, "actor", None)
    except Exception:  # noqa: BLE001 - fail closed on any missing context
        actor = None
    # Duck-type the value contract instead of an ``isinstance`` check: the
    # identity module can legitimately be reloaded in-process (tests/tools),
    # which replaces the ``TrustedActor`` class object while the verified
    # value still carries the frozen ``identity``/``governance`` shape.
    if (
        actor is None
        or getattr(actor, "identity", None) is None
        or getattr(actor, "governance", None) is None
    ):
        raise _tool_error(CODE_UNAUTHORIZED, "authentication required")
    return actor


def _run_with_actor(ctx: Context, operation: str, call):
    actor = _actor_from_mcp_context(ctx)

    def _resolver(_session, _headers) -> TrustedActor:
        return actor

    return b1_mcp._run(ctx, operation, call, actor_resolver=_resolver)


def _attach_pending_gate(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Add the pending gate document to B2 ``governance.get_task/get_result``.

    In-band delivery is the one promised channel (ADR-011 §3.8 第 1 条): a task
    waiting on a confirmation / approval gate reports the gate kind, task id,
    ``confirmation_id``, payload hash, trusted-page link and TTL here even if
    any push notification is delayed or lost.  Read-only: never mints,
    satisfies or consumes anything.
    """
    document = dict(payload) if isinstance(payload, Mapping) else {}
    state = document.get("state")
    task_id = document.get("task_id")
    if state not in {"awaiting_confirmation", "awaiting_approval"} or not isinstance(
        task_id, str
    ):
        return document
    with SessionLocal() as session:
        task = session.scalar(select(Task).where(Task.task_id == task_id))
        if task is None:
            return document
        gate = connector.describe_write_gate(
            task,
            session=session,
            now=datetime.now(UTC),
            base_url=_trusted_page_base_url(),
        )
    if gate is not None:
        document["pending_gate"] = gate
    return document


def b2_evaluate_task(
    ctx: Context,
    capability: Annotated[str, Field(pattern=b1_mcp._CAPABILITY)],
    task_id: Annotated[str | None, Field(default=None, pattern=b1_mcp._TASK_ID)] = None,
    resource_scope: ResourceScope | None = None,
) -> dict[str, Any]:
    request = EvaluateTaskRequest(
        capability=capability,
        task_id=task_id,
        resource_scope=resource_scope,
    )
    return _run_with_actor(
        ctx,
        operations.OPERATION_EVALUATE,
        lambda session, actor: operations.evaluate_task(session, actor, request),
    )


def b2_submit_task(
    ctx: Context,
    idempotency_key: Annotated[str, Field(pattern=b1_mcp._IDEMPOTENCY_KEY)],
    goal: Goal,
    requested_capabilities: Annotated[
        list[Annotated[str, Field(pattern=b1_mcp._CAPABILITY)]],
        Field(min_length=1, max_length=1),
    ],
    resource_scope: ResourceScope,
    payload: dict[str, Any] | None = None,
    summary: str | None = None,
    client_task_ref: str | None = None,
    correlation_id: Annotated[
        str | None, Field(default=None, pattern=b1_mcp._CORRELATION_ID)
    ] = None,
    max_calls: Annotated[int, Field(default=1, ge=1, le=1000)] = 1,
    max_runtime_seconds: Annotated[int, Field(default=300, ge=1, le=86400)] = 300,
    max_cost_units: Annotated[float | None, Field(default=None, ge=0)] = None,
    max_attempts: Annotated[int, Field(default=3, ge=1, le=100)] = 3,
    retry_budget: Annotated[int | None, Field(default=None, ge=0, le=100)] = None,
    retry_safe: bool = True,
) -> dict[str, Any]:
    request = SubmitTaskRequest(
        idempotency_key=idempotency_key,
        goal=goal,
        requested_capabilities=requested_capabilities,
        resource_scope=resource_scope,
        payload=payload,
        summary=summary,
        client_task_ref=client_task_ref,
        correlation_id=correlation_id,
        max_calls=max_calls,
        max_runtime_seconds=max_runtime_seconds,
        max_cost_units=max_cost_units,
        max_attempts=max_attempts,
        retry_budget=retry_budget,
        retry_safe=retry_safe,
    )
    return _run_with_actor(
        ctx,
        operations.OPERATION_SUBMIT,
        lambda session, actor: operations.submit_task(session, actor, request),
    )


def b2_get_task(
    ctx: Context,
    task_id: Annotated[str, Field(pattern=b1_mcp._TASK_ID)],
) -> dict[str, Any]:
    return _attach_pending_gate(
        _run_with_actor(
            ctx,
            operations.OPERATION_GET,
            lambda session, actor: operations.get_task(session, actor, task_id),
        )
    )


def b2_list_my_tasks(
    ctx: Context,
    limit: Annotated[int, Field(default=50, ge=1, le=100)] = 50,
) -> dict[str, Any]:
    return _run_with_actor(
        ctx,
        operations.OPERATION_LIST,
        lambda session, actor: operations.list_my_tasks(session, actor, limit=limit),
    )


def b2_request_confirmation(
    ctx: Context,
    task_id: Annotated[str, Field(pattern=b1_mcp._TASK_ID)],
    ttl_seconds: Annotated[int, Field(default=900, ge=1, le=86400)] = 900,
) -> dict[str, Any]:
    request = ConfirmationRequest(ttl_seconds=ttl_seconds)
    return _run_with_actor(
        ctx,
        operations.OPERATION_REQUEST_CONFIRMATION,
        lambda session, actor: operations.request_confirmation(
            session, actor, task_id, request
        ),
    )


def b2_request_approval(
    ctx: Context,
    task_id: Annotated[str, Field(pattern=b1_mcp._TASK_ID)],
) -> dict[str, Any]:
    return _run_with_actor(
        ctx,
        operations.OPERATION_REQUEST_APPROVAL,
        lambda session, actor: operations.request_approval(session, actor, task_id),
    )


def b2_cancel_task(
    ctx: Context,
    task_id: Annotated[str, Field(pattern=b1_mcp._TASK_ID)],
    cancel_id: Annotated[
        str | None, Field(default=None, pattern=b1_mcp._CANCEL_ID)
    ] = None,
) -> dict[str, Any]:
    request = CancelTaskRequest(cancel_id=cancel_id)
    return _run_with_actor(
        ctx,
        operations.OPERATION_CANCEL,
        lambda session, actor: operations.cancel_task(session, actor, task_id, request),
    )


def b2_get_result(
    ctx: Context,
    task_id: Annotated[str, Field(pattern=b1_mcp._TASK_ID)],
) -> dict[str, Any]:
    return _attach_pending_gate(
        _run_with_actor(
            ctx,
            operations.OPERATION_RESULT,
            lambda session, actor: operations.get_result(session, actor, task_id),
        )
    )


def _register_governance_tools(server: _B2MCPServer) -> None:
    specs = (
        (b2_evaluate_task, "governance.evaluate_task", b1_mcp._EVALUATE_DESCRIPTION),
        (b2_submit_task, "governance.submit_task", b1_mcp._SUBMIT_DESCRIPTION),
        (b2_get_task, "governance.get_task", b1_mcp._GET_DESCRIPTION),
        (b2_list_my_tasks, "governance.list_my_tasks", b1_mcp._LIST_DESCRIPTION),
        (b2_request_confirmation, "governance.request_confirmation", b1_mcp._CONFIRMATION_DESCRIPTION),
        (b2_request_approval, "governance.request_approval", b1_mcp._APPROVAL_DESCRIPTION),
        (b2_cancel_task, "governance.cancel_task", b1_mcp._CANCEL_DESCRIPTION),
        (b2_get_result, "governance.get_result", b1_mcp._RESULT_DESCRIPTION),
    )
    for fn, name, description in specs:
        b1_mcp._register(server, fn, name=name, description=description)


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


class NextcloudGateway:
    """B2 governed resource gateway (ASGI auth wrapper + MCP server + state)."""

    def __init__(
        self,
        *,
        adapter: NextcloudMcpAdapter | None = None,
        clock: Callable[[], float] = time.monotonic,
        security_config: EntrySecurityConfig | None = None,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        self._adapter = adapter
        self._owns_adapter = adapter is None
        self._clock = clock
        self._security_config = security_config or load_entry_security_config("b2")
        self._session_factory = session_factory
        self._fingerprint_secret = secrets.token_bytes(32)
        self._auth_guard = AuthFailureGuard(clock)
        self._call_quota = CallQuota(clock)
        self._sessions = _SessionStore()
        self.server = _B2MCPServer(
            self,
            name="AgentMgr Nextcloud Governed Resource Access",
            version="0.1.0",
            instructions=(
                "Governed Nextcloud resource access. Every request carries the "
                "caller's own Nextcloud credential. tools/list is the upstream "
                "published tools intersect the active policy. Read tools and "
                "preview calls (a write tool without confirm) run without a "
                "manual gate; a write tool called with confirm=true requires "
                "the confirmation / independent approval decided on the "
                "trusted AgentMgr decision page."
            ),
        )
        _register_governance_tools(self.server)
        # B2 is stateful so a real MCP session id binds the verified subject and
        # the catalog built at session establishment (ADR-011 §3.1 item 2/3).
        self._b2_app = self.server.streamable_http_app(
            streamable_http_path="/",
            json_response=True,
            stateless_http=False,
            transport_security=self._security_config.to_mcp_transport_security(),
        )
        self.asgi = _B2AuthASGI(self)

    # -- lifecycle ---------------------------------------------------------

    @property
    def session_manager(self):
        return self.server.session_manager

    async def aclose(self) -> None:
        adapter = self._adapter
        self._adapter = None
        if adapter is not None and self._owns_adapter:
            aclose = getattr(adapter, "aclose", None)
            if aclose is not None:
                await aclose()

    def reset_limits(self) -> None:
        """Clear in-process limiter state (tests / operational reset)."""
        self._auth_guard.clear()
        self._call_quota.reset()

    # -- adapter -----------------------------------------------------------

    def _require_adapter(self) -> NextcloudMcpAdapter:
        if self._adapter is None:
            try:
                self._adapter = build_shared_adapter()
            except NextcloudConfigError:
                raise ServiceUnavailableError() from None
            except Exception as exc:  # noqa: BLE001 - fail closed, no details
                logger.error(
                    "nextcloud B2 adapter construction failed: %s",
                    type(exc).__name__,
                )
                raise ServiceUnavailableError() from None
        return self._adapter

    # -- request fingerprint ----------------------------------------------

    def _credential_fingerprint(self, authorization: str | None) -> str:
        value = (authorization or "").strip()
        return hmac.new(
            self._fingerprint_secret,
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:32]

    def _is_internal_token(self, authorization: str | None) -> bool:
        """Whether the header carries AgentMgr's own B1 shared token.

        The internal token is never a Nextcloud credential: it must not be
        forwarded to the third-party upstream as a credential (cross-boundary
        shared-secret leak, TH-15) and must not reach the catalog/execution
        path.  Comparing it here is purely a refusal check; B1 authentication
        itself is not reused.
        """
        configured = _configured_token()
        if not configured:
            return False
        candidate = _extract_bearer(authorization)
        if candidate is None:
            return False
        return hmac.compare_digest(
            candidate.encode("utf-8"), configured.encode("utf-8")
        )

    def _is_issued_hub_token(
        self, session: Session, authorization: str | None
    ) -> bool:
        """Whether the Bearer token matches any stored Hub token digest.

        Checks the stored ``hub_tokens.token_hash`` index without guessing by
        token shape, rejecting active, revoked and expired Hub tokens alike
        before any credential can reach the Nextcloud upstream (TH-37).
        """
        candidate = _extract_bearer(authorization)
        if candidate is None:
            return False
        digest = hash_token(candidate)
        matched = session.scalar(
            select(HubToken.token_id).where(HubToken.token_hash == digest).limit(1)
        )
        return matched is not None

    def _failure_keys(
        self, client_addr: str | None, authorization: str | None
    ) -> tuple[str, str]:
        source = client_addr or "unknown-source"
        return (
            f"src:{source}",
            f"srcid:{source}:{self._credential_fingerprint(authorization)}",
        )

    def _resolve_peer_and_client(
        self, scope: Scope
    ) -> tuple[str | None, str | None, str | None]:
        """Return ``(direct_peer, effective_client, upstream_forwarded_for)``.

        Preserves ``direct_peer`` for proxy-trust checks and upstream
        ``append_forwarded_for(..., direct_peer)``.  When ``direct_peer`` is a
        trusted proxy, peels the forwarded chain right-to-left so spoofed
        leftmost entries cannot collide or rotate another client's rate limit
        or upstream attribution.
        """
        peer_addr = _client_addr_from_scope(scope)
        raw_headers = list(scope.get("headers") or ())
        effective_client = resolve_client_ip_from_trusted_proxy(
            peer_addr, raw_headers, self._security_config
        )
        if (
            self._security_config.peer_is_trusted_proxy(peer_addr)
            and effective_client
            and effective_client != peer_addr
        ):
            return peer_addr, effective_client, effective_client
        return peer_addr, effective_client, None

    # -- ASGI entry --------------------------------------------------------

    async def handle_http(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self._b2_app(scope, receive, send)
            return
        state = _RequestState()
        scope["ajaimgr.b2"] = state
        try:
            config = gateway_config_from_env()
        except NextcloudConfigError:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                ),
            )
            return
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        client_addr, effective_client_addr, forwarded_for = self._resolve_peer_and_client(
            scope
        )
        source_keys = self._failure_keys(effective_client_addr, authorization)

        wait = self._auth_guard.wait_seconds(source_keys, config)
        if wait > 0:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    429,
                    CODE_RATE_LIMITED,
                    "rate limit exceeded",
                    headers=(("Retry-After", str(max(1, math.ceil(wait)))),),
                ),
            )
            return

        if not authorization or not authorization.strip():
            self._auth_guard.record_failure(source_keys, config)
            await _respond_unauthorized(scope, receive, send, config, CODE_UNAUTHORIZED)
            return

        if self._is_internal_token(authorization):
            # Refuse the B1 shared token without sending it to the upstream.
            self._auth_guard.record_failure(source_keys, config)
            self._record_identity_refusal()
            await _respond_unauthorized(scope, receive, send, config, CODE_UNAUTHORIZED)
            return

        session_factory = self._session_factory or SessionLocal
        try:
            with session_factory() as check_session:
                is_hub_token = self._is_issued_hub_token(check_session, authorization)
        except Exception as exc:  # noqa: BLE001 - fail closed without calling upstream
            logger.error("nextcloud B2 hub-token refusal check failed: %s", type(exc).__name__)
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(500, "internal_error", "internal server error"),
            )
            return
        if is_hub_token:
            # Refuse any issued Hub Opaque Token (active, revoked or expired)
            # locally by stored digest before touching the upstream adapter.
            self._auth_guard.record_failure(source_keys, config)
            self._record_identity_refusal()
            await _respond_unauthorized(scope, receive, send, config, CODE_UNAUTHORIZED)
            return

        try:
            adapter = self._require_adapter()
        except ServiceUnavailableError:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                ),
            )
            return

        try:
            with session_factory() as session:
                try:
                    actor = await resolve_actor_from_nextcloud(
                        session,
                        authorization=authorization,
                        adapter=adapter,
                        client_addr=client_addr,
                        forwarded_for=forwarded_for,
                    )
                    session.commit()
                except Exception:
                    session.rollback()
                    raise
        except AuthError:
            self._auth_guard.record_failure(source_keys, config)
            await _respond_unauthorized(scope, receive, send, config, CODE_UNAUTHORIZED)
            return
        except ServiceUnavailableError:
            # Upstream availability failure: 503 and no failure-counter bump
            # (an outage must not ban users for an identity decision never made).
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    503,
                    CODE_SERVICE_UNAVAILABLE,
                    "service unavailable",
                    headers=(("Retry-After", "1"),),
                ),
            )
            return
        except NextcloudConfigError:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                ),
            )
            return
        except Exception as exc:  # noqa: BLE001 - never leak details
            logger.error(
                "nextcloud B2 identity resolution failed: %s", type(exc).__name__
            )
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(500, "internal_error", "internal server error"),
            )
            return

        # Success: clear the per-credential failure counter; the source counter
        # stays until its ban/decay so one valid account cannot reset a
        # source's brute-force budget.
        self._auth_guard.reset((source_keys[1],))
        state.actor = actor

        try:
            state.handoff_id = _parse_handoff_id_header(scope.get("headers") or ())
        except ValueError:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    400, CODE_INVALID_HANDOFF_ID, "invalid handoff id header"
                ),
            )
            return

        session_id = headers.get("mcp-session-id")
        if session_id is None:
            pending: _PendingSession | None = None
            if scope.get("method") == "POST":
                try:
                    pending = await self._build_session(
                        actor=actor,
                        authorization=authorization,
                        client_addr=client_addr,
                        forwarded_for=forwarded_for,
                    )
                except ApiError as exc:
                    await self._respond_api_error(scope, receive, send, config, exc)
                    return
                except NextcloudUpstreamError as exc:
                    await self._respond_catalog_upstream_error(
                        scope, receive, send, config, exc
                    )
                    return
                except NextcloudCatalogError as exc:
                    logger.warning(
                        "nextcloud B2 catalog refused: %s", exc.code
                    )
                    await _respond(
                        scope,
                        receive,
                        send,
                        _ResponseOverride(
                            503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                        ),
                    )
                    return
                except NextcloudConfigError:
                    await _respond(
                        scope,
                        receive,
                        send,
                        _ResponseOverride(
                            503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                        ),
                    )
                    return
                except Exception as exc:  # noqa: BLE001 - fail closed, no details
                    logger.error(
                        "nextcloud B2 catalog build failed: %s", type(exc).__name__
                    )
                    await _respond(
                        scope,
                        receive,
                        send,
                        _ResponseOverride(
                            503, CODE_SERVICE_UNAVAILABLE, "service unavailable"
                        ),
                    )
                    return
            state.pending = pending
            await self._b2_app(
                scope,
                receive,
                self._send_wrapper(state, send, config=config, bind_session=True),
            )
            return

        entry = self._sessions.get(session_id, now=self._clock())
        if entry is None:
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(404, CODE_SESSION_NOT_FOUND, "session not found"),
            )
            return
        if (
            entry.principal_id != actor.principal_id
            or entry.employee_id != actor.employee_id
        ):
            # Never reuse the session's catalog across subjects.
            await _respond_unauthorized(
                scope,
                receive,
                send,
                config,
                CODE_SESSION_IDENTITY_MISMATCH,
            )
            return
        state.session = entry
        await self._b2_app(
            scope,
            receive,
            self._send_wrapper(state, send, config=config, bind_session=False),
        )

    # -- session establishment / catalog ----------------------------------

    async def _build_session(
        self,
        *,
        actor: TrustedActor,
        authorization: str,
        client_addr: str | None,
        forwarded_for: str | None,
        session_factory: Callable[[], Session] | None = None,
        deadline: float | None = None,
    ) -> _PendingSession:
        adapter = self._require_adapter()
        try:
            credentials = NextcloudCredentials.from_authorization_header(authorization)
        except ValueError:
            raise ApiError(401, CODE_UNAUTHORIZED, "authentication required") from None
        handshake = await adapter.handshake_info(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        tools = await adapter.list_tools(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        raw_version = (
            handshake.server_info.get("version")
            if isinstance(handshake.server_info, Mapping)
            else None
        )
        upstream_version = raw_version if isinstance(raw_version, str) else ""
        observed_at = (
            datetime.now(UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        catalog = build_catalog(
            tools,
            upstream_version,
            observed_at=observed_at,
        )
        allowed = _allowed_capabilities(
            catalog,
            company_id=actor.governance.company_id,
            session_factory=session_factory,
        )
        return _PendingSession(
            actor=actor,
            catalog=catalog,
            tools_by_name={tool.name: tool for tool in tools},
            allowed_capabilities=allowed,
            upstream_version=upstream_version,
        )

    async def _respond_api_error(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        config: B2GatewayConfig,
        exc: ApiError,
    ) -> None:
        if exc.status_code == 401:
            await _respond_unauthorized(scope, receive, send, config, exc.code)
            return
        await _respond(
            scope,
            receive,
            send,
            _ResponseOverride(exc.status_code, exc.code, exc.message),
        )

    async def _respond_catalog_upstream_error(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        config: B2GatewayConfig,
        exc: NextcloudUpstreamError,
    ) -> None:
        if _is_upstream_availability_failure(exc):
            await _respond(
                scope,
                receive,
                send,
                _ResponseOverride(
                    503,
                    CODE_SERVICE_UNAVAILABLE,
                    "service unavailable",
                    headers=(("Retry-After", "1"),),
                ),
            )
            return
        await _respond_unauthorized(scope, receive, send, config, CODE_UNAUTHORIZED)

    def _record_identity_refusal(self) -> None:
        """Audit a local credential refusal with the #110 rejection shape."""
        try:
            with SessionLocal() as session:
                record_rejection_audit(
                    session,
                    channel_type=NEXTCLOUD_CHANNEL_TYPE,
                    external_user_id="",
                    reason="credentials_invalid",
                )
        except Exception as exc:  # noqa: BLE001 - refusal stays fail closed
            logger.error(
                "nextcloud B2 refusal audit failed: %s", type(exc).__name__
            )

    def _send_wrapper(
        self,
        state: _RequestState,
        send: Send,
        *,
        config: B2GatewayConfig,
        bind_session: bool,
    ) -> Send:
        override_applied = False
        override_body_sent = False
        override_body = b""
        override_body_sent_flag = {"done": False}
        pending = state.pending

        async def send_wrapper(message: Any) -> None:
            nonlocal override_applied, override_body
            if message["type"] == "http.response.start":
                status = int(message.get("status", 200))
                raw_headers = list(message.get("headers") or [])
                # Never forward cookies on this face (ADR-011 §3.9 item 7).
                raw_headers = [
                    (key, value)
                    for key, value in raw_headers
                    if key.lower() != b"set-cookie"
                ]
                if bind_session and pending is not None and state.session_bound is False and status == 200:
                    session_id = None
                    for key, value in raw_headers:
                        if key.lower() == b"mcp-session-id":
                            session_id = value.decode("latin-1")
                            break
                    if session_id:
                        state.session = self._sessions.register(
                            session_id, pending, now=self._clock()
                        )
                        state.pending = None
                        state.session_bound = True
                override = state.response_override
                if override is not None:
                    state.response_override = None
                    override_applied = True
                    override_body = override.body or json.dumps(
                        error_body(override.code, override.message),
                        separators=(",", ":"),
                    ).encode("utf-8")
                    raw_headers = [
                        (key, value)
                        for key, value in raw_headers
                        if key.lower()
                        not in {b"content-length", b"content-type", b"set-cookie"}
                    ]
                    raw_headers.append((b"content-type", b"application/json"))
                    raw_headers.append(
                        (b"content-length", str(len(override_body)).encode("ascii"))
                    )
                    for name, value in override.headers:
                        raw_headers.append(
                            (name.lower().encode("latin-1"), value.encode("latin-1"))
                        )
                    status = override.status
                await send(
                    {**message, "status": status, "headers": raw_headers}
                )
                return
            if message["type"] == "http.response.body":
                if override_applied:
                    if not override_body_sent_flag["done"]:
                        override_body_sent_flag["done"] = True
                        await send(
                            {
                                "type": "http.response.body",
                                "body": override_body,
                                "more_body": False,
                            }
                        )
                    return
                await send(message)
                return
            await send(message)

        return send_wrapper

    # -- tools/list --------------------------------------------------------

    def _state_from_context(self, ctx: Any) -> _RequestState:
        try:
            request = ctx.request if hasattr(ctx, "request") else None
            if request is None and hasattr(ctx, "request_context"):
                request = ctx.request_context.request
            scope = getattr(request, "scope", None)
            state = scope.get("ajaimgr.b2") if isinstance(scope, Mapping) else None
        except Exception:  # noqa: BLE001 - fail closed
            state = None
        if not isinstance(state, _RequestState) or state.actor is None:
            raise RuntimeError("b2_request_context_missing")
        return state

    def list_upstream_tools(self, ctx: Any) -> list[MCPTool]:
        try:
            state = self._state_from_context(ctx)
            entry = state.session
        except RuntimeError:
            return []
        if entry is None:
            return []
        tools: list[MCPTool] = []
        for name in entry.catalog.tool_names:
            if name in _PAGE_ONLY_TOOLS or name in connector.HUB_RELAY_ONLY_TOOLS:
                continue
            capability = entry.catalog.capability_for_tool(name)
            if capability is None or capability.capability not in entry.allowed_capabilities:
                continue
            tool = entry.tools_by_name.get(name)
            if tool is None:
                continue
            annotations: ToolAnnotations | None = None
            if isinstance(tool.annotations, Mapping) and tool.annotations:
                try:
                    annotations = ToolAnnotations.model_validate(dict(tool.annotations))
                except Exception:  # noqa: BLE001 - annotations are only hints
                    annotations = None
            tools.append(
                MCPTool(
                    name=tool.name,
                    title=tool.title or None,
                    description=tool.description or None,
                    input_schema=dict(tool.input_schema),
                    annotations=annotations,
                )
            )
        return tools

    # -- tools/call (upstream tools) --------------------------------------

    def _denial_audit(
        self,
        *,
        actor: GovernancePrincipal,
        config: B2GatewayConfig,
        call_id: str,
        tool_name: str,
        capability: str | None,
        code: str,
    ) -> None:
        details: dict[str, Any] = {
            "boundary": connector.B2_BOUNDARY,
            "connector_id": connector.B2_CONNECTOR_ID,
            "call_id": call_id,
            "outcome_code": code,
            "governed_bypass_possible": bool(config.governed_bypass_possible),
            "policy_set_id": NEXTCLOUD_POLICY_SET_ID,
        }
        if capability is not None:
            details["capability"] = capability
        if tool_name:
            details["tool_name"] = tool_name
        try:
            with SessionLocal() as session:
                record_event(
                    session,
                    actor_id=actor.employee_id,
                    action=connector.AUDIT_DENIED,
                    resource_type="nextcloud_tool_call",
                    resource_id=call_id,
                    details=details,
                )
                session.commit()
        except Exception as exc:  # noqa: BLE001 - denial stays fail closed
            logger.error("nextcloud B2 denial audit failed: %s", type(exc).__name__)

    async def handle_upstream_call(
        self,
        name: str,
        arguments: Mapping[str, Any],
        context: Context,
    ) -> CallToolResult:
        state = self._state_from_context(context)
        actor = state.actor
        entry = state.session
        assert actor is not None  # guaranteed by _state_from_context
        if entry is None:
            raise _tool_error(CODE_SESSION_NOT_FOUND, "session not found")
        try:
            config = gateway_config_from_env()
        except NextcloudConfigError:
            raise _tool_error(CODE_SERVICE_UNAVAILABLE, "service unavailable") from None

        governance_actor = actor.governance
        call_id = connector.new_call_id()
        args = dict(arguments) if isinstance(arguments, Mapping) else {}
        capability: str | None = None

        def deny(code: str, message: str) -> ToolError:
            self._denial_audit(
                actor=governance_actor,
                config=config,
                call_id=call_id,
                tool_name=name,
                capability=capability,
                code=code,
            )
            return _tool_error(code, message)

        # 1. Client-asserted identity / scope fields are never accepted.
        found_identity: set[str] = set()
        _find_keys(args, _FORBIDDEN_IDENTITY_ARGUMENT_KEYS, found_identity)
        if found_identity:
            raise deny(CODE_IDENTITY_UNVERIFIED, "client asserted identity fields are rejected")
        found_scope: set[str] = set()
        _find_keys(args, _FORBIDDEN_SCOPE_ARGUMENT_KEYS, found_scope)
        if found_scope:
            raise deny(CODE_RESOURCE_SCOPE_DENIED, "resource scope is constructed server-side")

        # 2. Catalog lookup: only tools published upstream to this subject and
        #    policy-matched at session establishment are callable.
        catalog_capability: NextcloudCapability | None = entry.catalog.capability_for_tool(name)
        if catalog_capability is None or name not in entry.tools_by_name:
            capability = (
                catalog_capability.capability if catalog_capability is not None else None
            )
            raise deny(CODE_CAPABILITY_NOT_GRANTED, "capability is not granted")

        # 3. Call form (Issue #113, ADR-011 §3.4 第 2 条 / §3.5):
        #    * read tools -> read call (read-only retry policy);
        #    * non-read tools without `confirm: true` -> preview call, mapped
        #      to the published `*.preview` capability (read-shaped task, no
        #      manual gate, no side effects);
        #    * non-read tools with `confirm: true` -> governed write (gates
        #      come only from the published polset_nextcloud policy).
        is_read = catalog_capability.is_read
        confirm_call = False
        if name in _PAGE_ONLY_TOOLS or name in connector.HUB_RELAY_ONLY_TOOLS:
            raise deny(CODE_CAPABILITY_NOT_GRANTED, "capability is not granted")
        if is_read:
            capability = catalog_capability.capability
            if capability not in entry.allowed_capabilities:
                raise deny(CODE_CAPABILITY_NOT_GRANTED, "capability is not granted")
        else:
            form = _confirm_form(args)
            if form is None:
                capability = catalog_capability.capability
                raise deny(
                    CODE_CONFIRM_FLAG_INVALID,
                    "the confirm argument must be a boolean",
                )
            confirm_call = form
            if confirm_call:
                capability = catalog_capability.capability
            else:
                preview = _preview_capability(entry.catalog, name)
                if preview is None:
                    capability = catalog_capability.capability
                    raise deny(
                        CODE_CAPABILITY_NOT_GRANTED, "capability is not granted"
                    )
                capability = preview.capability
            if capability not in entry.allowed_capabilities:
                raise deny(CODE_CAPABILITY_NOT_GRANTED, "capability is not granted")

        # 4. Per-identity call quota ("session budget"; TH-36).
        retry_after = self._call_quota.reserve(
            governance_actor.principal_id,
            limit=config.rate_limit_calls,
            window_seconds=config.rate_limit_window_seconds,
        )
        if retry_after > 0:
            self._denial_audit(
                actor=governance_actor,
                config=config,
                call_id=call_id,
                tool_name=name,
                capability=capability,
                code=CODE_RATE_LIMITED,
            )
            raise _tool_error(CODE_RATE_LIMITED, "rate limit exceeded")

        # 5. Credentials (current request only) + shared adapter.
        headers = Headers(scope=context.request_context.request.scope)
        authorization = headers.get("authorization") or ""
        try:
            credentials = NextcloudCredentials.from_authorization_header(authorization)
        except ValueError:
            raise _tool_error(CODE_UNAUTHORIZED, "authentication required") from None
        try:
            adapter = self._require_adapter()
        except ServiceUnavailableError:
            raise _tool_error(CODE_SERVICE_UNAVAILABLE, "service unavailable") from None
        scope = context.request_context.request.scope
        client_addr, _effective_client_addr, forwarded_for = self._resolve_peer_and_client(
            scope
        )
        connector_config = connector.B2ConnectorConfig(
            data_classifications=config.data_classifications,
            governed_bypass_possible=config.governed_bypass_possible,
        )

        async def forward_read() -> ToolCallOutcome:
            return await adapter.call_tool(
                name,
                args,
                credentials,
                readonly=True,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )

        async def forward_write() -> ToolCallOutcome:
            # Write-tool calls (confirm or preview) are never auto-retried and
            # only run after the PEP recheck committed (ADR-011 §3.10 第 3 条).
            return await adapter.call_tool(
                name,
                args,
                credentials,
                readonly=False,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
            )

        handoff_id = state.handoff_id
        if handoff_id is not None and not is_read and not confirm_call:
            if catalog_capability.capability not in entry.allowed_capabilities:
                capability = catalog_capability.capability
                raise deny(CODE_CAPABILITY_NOT_GRANTED, "capability is not granted")

        if is_read or not confirm_call:
            try:
                if handoff_id is not None:
                    from app.tasks.connectors import nextcloud_handoff

                    if is_read:
                        result = await nextcloud_handoff.execute_handoff_readback(
                            handoff_id=handoff_id,
                            actor=governance_actor,
                            capability=capability,
                            tool_name=name,
                            arguments=args,
                            call_id=call_id,
                            config=connector_config,
                            forward=forward_read,
                            upstream_version=entry.upstream_version,
                        )
                    else:
                        result = await nextcloud_handoff.execute_handoff_preview(
                            handoff_id=handoff_id,
                            actor=governance_actor,
                            capability=capability,
                            write_capability=catalog_capability.capability,
                            tool_name=name,
                            arguments=args,
                            call_id=call_id,
                            config=connector_config,
                            forward=forward_write,
                            upstream_version=entry.upstream_version,
                            base_url=_trusted_page_base_url(),
                        )
                else:
                    result = await connector.execute_read_call(
                        actor=governance_actor,
                        capability=capability,
                        tool_name=name,
                        arguments=args,
                        call_id=call_id,
                        config=connector_config,
                        forward=forward_read if is_read else forward_write,
                        upstream_version=entry.upstream_version,
                    )
            except connector.ConnectorRejected as exc:
                raise _tool_error(exc.code, exc.message) from None
            except NextcloudConfigError:
                raise _tool_error(CODE_SERVICE_UNAVAILABLE, "service unavailable") from None
            except NextcloudUpstreamError as exc:
                raise _tool_error(exc.code, "upstream request failed") from None
            except (TaskError, GovernanceError) as exc:
                mapped = to_api_error(exc)
                raise _tool_error(mapped.code, mapped.message) from None
            except Exception as exc:  # noqa: BLE001 - never leak details
                logger.error(
                    "nextcloud B2 governed call failed: %s", type(exc).__name__
                )
                raise _tool_error("internal_error", "internal server error") from None

            return self._call_result(state, result)

        # 6. Governed write confirm call (Issue #113): gated, then forwarded
        #    once after recheck_execution consumed the bound confirmation.
        try:
            if handoff_id is not None:
                from app.tasks.connectors import nextcloud_handoff

                outcome = await nextcloud_handoff.execute_handoff_write(
                    handoff_id=handoff_id,
                    actor=governance_actor,
                    capability=capability,
                    tool_name=name,
                    arguments=args,
                    config=connector_config,
                    forward=forward_write,
                    upstream_version=entry.upstream_version,
                    base_url=_trusted_page_base_url(),
                )
            else:
                outcome = await connector.execute_write_call(
                    actor=governance_actor,
                    capability=capability,
                    tool_name=name,
                    arguments=args,
                    config=connector_config,
                    forward=forward_write,
                    upstream_version=entry.upstream_version,
                    base_url=_trusted_page_base_url(),
                )
        except connector.ConnectorRejected as exc:
            raise _tool_error(exc.code, exc.message) from None
        except NextcloudConfigError:
            raise _tool_error(CODE_SERVICE_UNAVAILABLE, "service unavailable") from None
        except NextcloudUpstreamError as exc:
            raise _tool_error(exc.code, "upstream request failed") from None
        except (TaskError, GovernanceError) as exc:
            mapped = to_api_error(exc)
            raise _tool_error(mapped.code, mapped.message) from None
        except Exception as exc:  # noqa: BLE001 - never leak details
            logger.error(
                "nextcloud B2 governed write call failed: %s", type(exc).__name__
            )
            raise _tool_error("internal_error", "internal server error") from None

        return self._write_call_result(state, outcome)

    def _write_call_result(
        self, state: _RequestState, outcome: connector.WriteCallOutcome
    ) -> CallToolResult:
        if outcome.kind == "terminal":
            connector_outcome = outcome.connector
            assert connector_outcome is not None
            return self._call_result(state, connector_outcome)
        if outcome.kind == "gate":
            gate = outcome.gate
            assert gate is not None
            return _gate_result(gate.as_document())
        if outcome.kind == "plan_changed":
            new_plan = outcome.new_plan
            assert new_plan is not None
            document: dict[str, Any]
            if outcome.gate is not None:
                document = outcome.gate.as_document()
            else:
                document = {
                    "status": "awaiting_confirmation",
                    "gate": connector.GATE_CONFIRMATION,
                }
            document["plan_changed"] = True
            document["plan_state"] = outcome.new_plan_state
            document["new_plan"] = _outcome_document(new_plan)
            document["note"] = (
                "The upstream state changed, so nothing was written and a new "
                "plan was returned. Confirm the new plan on the trusted "
                "decision page, then repeat the call with the new plan_state."
            )
            return _gate_result(document)
        raise _tool_error("internal_error", "internal server error")

    def _call_result(self, state: _RequestState, result: connector.ConnectorOutcome) -> CallToolResult:
        kind = result.kind
        # An unverified receipt still reaches the client with its content; the
        # connector has already set its error flag where success would mislead.
        if kind == "completed" or (
            kind == "unknown"
            and result.outcome is not None
            and result.outcome.error_kind != "jsonrpc_error"
        ):
            outcome = result.outcome
            assert outcome is not None
            blocks = _convert_content(outcome)
            return CallToolResult(
                content=blocks,
                structured_content=outcome.structured_content,
                is_error=outcome.is_error,
            )
        if kind == "tool_error":
            outcome = result.outcome
            assert outcome is not None
            try:
                blocks = _convert_content(outcome)
            except Exception:  # noqa: BLE001 - fail closed on unexpected blocks
                raise _tool_error(
                    "upstream_bad_response", "upstream returned an unsupported result"
                ) from None
            return CallToolResult(
                content=blocks,
                structured_content=outcome.structured_content,
                is_error=True,
            )
        if kind == "jsonrpc_error":
            raise _tool_error("upstream_jsonrpc_error", "upstream rejected the tool call")
        # failed / timed_out / unknown
        status = result.upstream_status
        if status == 401:
            challenge = result.www_authenticate
            headers = (("WWW-Authenticate", challenge),) if challenge else ()
            state.response_override = _ResponseOverride(
                401, CODE_UNAUTHORIZED, "authentication required", headers=headers
            )
            raise _tool_error(CODE_UNAUTHORIZED, "authentication required")
        if status == 403:
            challenge = result.www_authenticate
            headers = (("WWW-Authenticate", challenge),) if challenge else ()
            state.response_override = _ResponseOverride(
                403, "forbidden", "access denied", headers=headers
            )
            raise _tool_error("forbidden", "access denied")
        code = result.error_code or "upstream_error"
        raise _tool_error(code, "upstream request failed")


def _convert_content(outcome: ToolCallOutcome) -> list[ContentBlock]:
    if not outcome.content:
        return []
    return _BLOCK_LIST_ADAPTER.validate_python([dict(block) for block in outcome.content])


async def _respond(
    scope: Scope,
    receive: Receive,
    send: Send,
    override: _ResponseOverride,
) -> None:
    headers = {name: value for name, value in override.headers}
    response = JSONResponse(
        status_code=override.status,
        content=error_body(override.code, override.message),
        headers=headers or None,
    )
    await response(scope, receive, send)


async def _respond_unauthorized(
    scope: Scope,
    receive: Receive,
    send: Send,
    config: B2GatewayConfig,
    code: str,
) -> None:
    await _respond(
        scope,
        receive,
        send,
        _ResponseOverride(
            401,
            code,
            "authentication required",
            headers=(("WWW-Authenticate", _synthetic_challenge(config)),),
        ),
    )


class _B2AuthASGI:
    """ASGI entry for the mounted B2 path (delegates to the gateway)."""

    def __init__(self, gateway: NextcloudGateway) -> None:
        self._gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._gateway.handle_http(scope, receive, send)


def is_b2_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return ``True`` only when B2 is explicitly enabled via environment."""
    source = os.environ if env is None else env
    raw = source.get(ENABLE_NEXTCLOUD_B2_ENV, "")
    return raw.strip().lower() == "true"


def build_nextcloud_gateway(
    *,
    adapter: NextcloudMcpAdapter | None = None,
    clock: Callable[[], float] = time.monotonic,
    security_config: EntrySecurityConfig | None = None,
    session_factory: Callable[[], Session] | None = None,
) -> NextcloudGateway:
    """Build one gateway (one per application instance, like the B1 server)."""
    return NextcloudGateway(
        adapter=adapter,
        clock=clock,
        security_config=security_config,
        session_factory=session_factory,
    )


def mount_nextcloud_gateway(app: Any, gateway: NextcloudGateway) -> None:
    """Mount the B2 ASGI app at ``/apps/mcp`` and expose it on ``app.state``.

    The gateway's MCP session manager (stateful Streamable HTTP) must be run by
    the application lifespan alongside B1's; the gateway object is attached to
    ``app.state.nextcloud_gateway`` so the lifespan hook and tests can reach it.
    """
    app.mount(NEXTCLOUD_B2_PATH, gateway.asgi)
    app.state.nextcloud_gateway = gateway


def create_b2_app(
    *,
    adapter: NextcloudMcpAdapter | None = None,
    clock: Callable[[], float] = time.monotonic,
    security_config: EntrySecurityConfig | None = None,
    session_factory: Callable[[], Session] | None = None,
) -> Any:
    """Build the isolated B2 ASGI application (``/apps/mcp/`` + ``/health``)."""
    from contextlib import asynccontextmanager

    from fastapi import FastAPI

    config = security_config or load_entry_security_config("b2")
    gateway = build_nextcloud_gateway(
        adapter=adapter,
        clock=clock,
        security_config=config,
        session_factory=session_factory,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        async with gateway.session_manager.run():
            try:
                yield
            finally:
                await gateway.aclose()

    app = FastAPI(title="ajaimgr nextcloud b2", version="0.1.0", lifespan=lifespan)

    @app.get("/health")
    @app.get("/health/")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    mount_nextcloud_gateway(app, gateway)
    app.add_middleware(EntrySecurityMiddleware, config=config)
    return app


def b2_asgi_app() -> Any:
    """Opt-in ASGI factory; fails closed unless ``AJAIMGR_ENABLE_NEXTCLOUD_B2=true``."""
    if not is_b2_enabled():
        raise RuntimeError(
            f"Nextcloud B2 gateway is disabled; set {ENABLE_NEXTCLOUD_B2_ENV}=true to enable"
        )
    return create_b2_app()
