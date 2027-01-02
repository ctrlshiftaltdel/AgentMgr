"""Encrypted per-user Nextcloud OAuth connection custody & 2-phase refresh (#245).

Runs exclusively inside the isolated single-worker B2 process holding the
gateway flock.  The master KEK ``AJAIMGR_UPSTREAM_TOKEN_KEK`` is never stored
in PostgreSQL, Hub environment files, logs or audit events.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx2
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.errors import AuthError, ServiceUnavailableError
from app.api.rest.principal import TrustedActor, resolve_actor_from_nextcloud
from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.db.session import SessionLocal
from app.governance.nextcloud_text_release_gate import (
    DEFAULT_DIRECT_READ_MAX_DAYS,
    TextReleaseGate,
    direct_read_max_days_from_env,
    is_dedicated_readonly_token,
    is_sole_verified_nextcloud_binding,
    normalize_https_origin,
    text_release_gate_from_env,
)
from app.identity.models import EmployeeChannelBinding, HubToken
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudConfigError, NextcloudUpstreamError
from app.integrations.nextcloud_b2.aweb import AWebOutcome, AWebRejected
from app.plans import upstream_connections as uc
from app.plans.models import UpstreamOAuthConnectHandoff, UpstreamOAuthConnection
from app.security.approval.config import TrustedPageSettings
from app.security.approval.oauth import (
    AUTHORIZATION_SCOPE,
    MAX_ACCESS_TOKEN_LENGTH,
    MAX_TOKEN_RESPONSE_BYTES,
    TokenExchangeError,
)

__all__ = [
    "CONNECT_HANDOFF_TTL_SECONDS",
    "ENV_UPSTREAM_TOKEN_KEK",
    "KEEPALIVE_BACKOFF_SECONDS",
    "KEEPALIVE_WINDOW_SECONDS",
    "REFRESH_BUFFER_SECONDS",
    "REFRESH_TOKEN_TTL_SECONDS",
    "REFRESH_UNCERTAIN_TIMEOUT_SECONDS",
    "AcquiredAccessToken",
    "NextcloudConnectionService",
    "OAuthConnectionTokenClient",
    "OAuthTokenPair",
    "RefreshHttpResult",
    "TokenDecryptError",
    "TokenKekConfigError",
    "build_token_aad",
    "decrypt_token",
    "encrypt_token",
    "parse_token_kek",
    "token_kek_from_env",
]

logger = logging.getLogger(__name__)

ENV_UPSTREAM_TOKEN_KEK = "AJAIMGR_UPSTREAM_TOKEN_KEK"
_ENVELOPE_VERSION = 1
_NONCE_BYTES = 12
_MIN_ENVELOPE_BYTES = 1 + _NONCE_BYTES + 16  # 29 bytes
_ZERO_KEK = bytes(32)
_CONNECT_ID_RE = re.compile(r"^ncc_[0-9a-f]{32}$")

CONNECT_HANDOFF_TTL_SECONDS = 600
REFRESH_BUFFER_SECONDS = 60
REFRESH_UNCERTAIN_TIMEOUT_SECONDS = 60
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600
KEEPALIVE_WINDOW_SECONDS = 7 * 24 * 3600
KEEPALIVE_BACKOFF_SECONDS: tuple[int, ...] = (600, 1800, 3600)


class TokenKekConfigError(ValueError):
    """Invalid ``AJAIMGR_UPSTREAM_TOKEN_KEK`` (never echoes key material)."""


class TokenDecryptError(Exception):
    """Decryption/AAD verification failed (never echoes ciphertext or tokens)."""


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_token_kek(raw: str | None) -> bytes:
    """Decode and validate a 32-byte non-zero base64/base64url KEK."""
    if not isinstance(raw, str):
        raise TokenKekConfigError("kek_missing")
    cleaned = raw.strip()
    if not cleaned or "<" in cleaned or ">" in cleaned:
        raise TokenKekConfigError("kek_invalid")
    padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
    decoded: bytes | None = None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            candidate = decoder(padded, validate=True)
            decoded = candidate
            break
        except (binascii.Error, ValueError):
            continue
    if decoded is None:
        try:
            decoded = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError):
            raise TokenKekConfigError("kek_invalid") from None
    if len(decoded) != 32:
        raise TokenKekConfigError("kek_wrong_length")
    if decoded == _ZERO_KEK:
        raise TokenKekConfigError("kek_all_zero")
    return decoded


def token_kek_from_env(environ: Mapping[str, str] | None = None) -> bytes | None:
    env = os.environ if environ is None else environ
    raw = env.get(ENV_UPSTREAM_TOKEN_KEK)
    if raw is None or not raw.strip():
        return None
    return parse_token_kek(raw)


def build_token_aad(
    *,
    company_id: int,
    employee_id: int,
    service_key: str,
    connection_id: str,
    binding_id: int,
    kind: Literal["access", "refresh"],
) -> bytes:
    return (
        f"agentmgr:upstream_oauth:v1"
        f"|company={company_id}"
        f"|employee={employee_id}"
        f"|service={service_key}"
        f"|conn={connection_id}"
        f"|binding={binding_id}"
        f"|kind={kind}"
    ).encode("utf-8")


def encrypt_token(kek: bytes, plaintext: str, *, aad: bytes) -> bytes:
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(kek).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return bytes((_ENVELOPE_VERSION,)) + nonce + ciphertext


def decrypt_token(kek: bytes, blob: bytes, *, aad: bytes) -> str:
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise TokenDecryptError("invalid_envelope")
    data = bytes(blob)
    if len(data) < _MIN_ENVELOPE_BYTES or data[0] != _ENVELOPE_VERSION:
        raise TokenDecryptError("invalid_envelope")
    nonce = data[1 : 1 + _NONCE_BYTES]
    ciphertext = data[1 + _NONCE_BYTES :]
    try:
        return AESGCM(kek).decrypt(nonce, ciphertext, aad).decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError):
        raise TokenDecryptError("decrypt_failed") from None


@dataclass(frozen=True)
class OAuthTokenPair:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int
    scope: str


@dataclass(frozen=True)
class RefreshHttpResult:
    kind: Literal["ok", "unsent", "rejected", "uncertain"]
    pair: OAuthTokenPair | None = None


def _parse_token_pair(raw: bytes) -> OAuthTokenPair | None:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    token_type = data.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        return None
    access = data.get("access_token")
    refresh = data.get("refresh_token")
    if (
        not isinstance(access, str)
        or not access
        or len(access) > MAX_ACCESS_TOKEN_LENGTH
        or not isinstance(refresh, str)
        or not refresh
        or len(refresh) > MAX_ACCESS_TOKEN_LENGTH
    ):
        return None
    expires_in = data.get("expires_in")
    if (
        isinstance(expires_in, bool)
        or not isinstance(expires_in, int)
        or expires_in < 1
        or expires_in > 86400
    ):
        return None
    if "scope" in data:
        scope = data["scope"]
        if not isinstance(scope, str) or not scope.strip():
            return None
        scope = scope.strip()
    else:
        scope = AUTHORIZATION_SCOPE
    return OAuthTokenPair(
        access_token=access,
        refresh_token=refresh,
        expires_in=expires_in,
        scope=scope,
    )


async def _read_bounded_bytes(response: httpx2.Response, max_bytes: int) -> bytes | None:
    chunks: list[bytes] = []
    received = 0
    async for chunk in response.aiter_bytes():
        received += len(chunk)
        if received > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


class OAuthConnectionTokenClient:
    """Separate OAuth client that retains ``refresh_token`` for B2 encrypted custody.

    Leaves ``app.security.approval.oauth.OAuthTokenClient`` completely untouched.
    """

    def __init__(
        self,
        settings: TrustedPageSettings,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    async def exchange_code_with_refresh(
        self,
        *,
        code: str,
        code_verifier: str,
        timeout_seconds: float = 10.0,
    ) -> OAuthTokenPair:
        if (
            not isinstance(code, str)
            or not code
            or len(code) > 4096
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in code)
        ):
            raise TokenExchangeError("authorization_code_invalid")
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": self._settings.redirect_uri,
            "client_id": self._settings.client_id,
        }
        client_kwargs: dict[str, Any] = {
            "timeout": httpx2.Timeout(min(timeout_seconds, self._settings.token_timeout_seconds)),
            "follow_redirects": False,
            "trust_env": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        try:
            async with httpx2.AsyncClient(**client_kwargs) as client:
                async with client.stream("POST", self._settings.token_url, data=form) as resp:
                    if resp.status_code != 200:
                        raise TokenExchangeError("token_exchange_failed")
                    body = await _read_bounded_bytes(resp, MAX_TOKEN_RESPONSE_BYTES)
        except httpx2.TransportError:
            raise TokenExchangeError("token_endpoint_unreachable") from None
        if body is None:
            raise TokenExchangeError("token_exchange_failed")
        pair = _parse_token_pair(body)
        if pair is None:
            raise TokenExchangeError("token_exchange_failed")
        return pair

    async def refresh_access_token(
        self,
        *,
        refresh_token: str,
        timeout_seconds: float = 10.0,
    ) -> RefreshHttpResult:
        form = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": self._settings.client_id,
        }
        client_kwargs: dict[str, Any] = {
            "timeout": httpx2.Timeout(min(10.0, timeout_seconds)),
            "follow_redirects": False,
            "trust_env": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        try:
            async with httpx2.AsyncClient(**client_kwargs) as client:
                async with client.stream("POST", self._settings.token_url, data=form) as resp:
                    if resp.status_code in (400, 401):
                        return RefreshHttpResult("rejected")
                    if resp.status_code != 200:
                        return RefreshHttpResult("uncertain")
                    body = await _read_bounded_bytes(resp, MAX_TOKEN_RESPONSE_BYTES)
        except (httpx2.ConnectError, httpx2.ConnectTimeout):
            return RefreshHttpResult("unsent")
        except httpx2.TransportError:
            return RefreshHttpResult("uncertain")
        if body is None:
            return RefreshHttpResult("uncertain")
        pair = _parse_token_pair(body)
        if pair is None:
            return RefreshHttpResult("uncertain")
        return RefreshHttpResult("ok", pair)


@dataclass(frozen=True)
class AcquiredAccessToken:
    status: Literal[
        "ok",
        "connection_required",
        "refresh_in_progress",
        "service_unavailable",
    ]
    connection_id: str | None = None
    access_token: str | None = field(default=None, repr=False)
    rotation_version: int | None = None
    refresh_seq: int | None = None
    reason_code: str | None = None


class NextcloudConnectionService:
    """Manages one-time connect handoffs, encrypted custody & 2-phase refreshes."""

    def __init__(
        self,
        gateway: Any,
        *,
        settings: TrustedPageSettings,
        kek: bytes,
        session_factory: Callable[[], Session] | None = None,
        token_transport: httpx2.AsyncBaseTransport | None = None,
        gate_loader: Callable[[], TextReleaseGate | None] = text_release_gate_from_env,
        max_days_loader: Callable[[], int | None] = direct_read_max_days_from_env,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if len(kek) != 32 or kek == _ZERO_KEK:
            raise TokenKekConfigError("kek_invalid")
        expected_origin = normalize_https_origin(settings.authorize_url)
        if expected_origin is None:
            raise ValueError("invalid authorize_url origin")
        self._gateway = gateway
        self._settings = settings
        self._kek = kek
        self._factory = session_factory or SessionLocal
        self._token_transport = token_transport
        self._gate_loader = gate_loader
        self._max_days_loader = max_days_loader
        self._clock = clock
        self._expected_origin = expected_origin
        self._expected_client_id_hash = uc.client_id_hash(settings.client_id)
        self._subject_locks: dict[tuple[int, int, str], asyncio.Lock] = {}
        self._keepalive_failures: dict[str, tuple[int, float]] = {}

    @property
    def expected_origin(self) -> str:
        return self._expected_origin

    @property
    def expected_client_id_hash(self) -> str:
        return self._expected_client_id_hash

    def _subject_lock(self, company_id: int, employee_id: int) -> asyncio.Lock:
        key = (company_id, employee_id, uc.NEXTCLOUD_SERVICE_KEY)
        lock = self._subject_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._subject_locks[key] = lock
        return lock

    def _token_client(self) -> OAuthConnectionTokenClient:
        return OAuthConnectionTokenClient(
            self._settings, transport=self._token_transport
        )

    def _max_days(self) -> int:
        days = self._max_days_loader()
        if isinstance(days, int) and 1 <= days <= 90:
            return days
        return DEFAULT_DIRECT_READ_MAX_DAYS

    # -- connect handoff preflight & completion ------------------------------

    async def preflight(self, *, handoff_id: str) -> None:
        if not isinstance(handoff_id, str) or not _CONNECT_ID_RE.fullmatch(handoff_id):
            raise AWebRejected("invalid_handoff_id", status_code=400)
        gate = self._gate_loader()
        if gate is None:
            raise AWebRejected("direct_read_not_eligible", status_code=403)
        now = datetime.now(UTC)
        with self._factory() as session:
            row = session.scalar(
                select(UpstreamOAuthConnectHandoff)
                .where(UpstreamOAuthConnectHandoff.handoff_id == handoff_id)
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise AWebRejected("handoff_not_found", status_code=404)
            if row.status != "PENDING":
                raise AWebRejected("handoff_closed", status_code=410)
            if now >= _aware(row.expires_at):
                raise AWebRejected("handoff_expired", status_code=410)
            if (
                row.company_id != gate.company_id
                or row.employee_id != gate.employee_id
                or row.service_key != uc.NEXTCLOUD_SERVICE_KEY
            ):
                raise AWebRejected("direct_read_not_eligible", status_code=403)
            company = session.scalar(
                select(Company)
                .where(Company.id == row.company_id)
                .execution_options(populate_existing=True)
            )
            employee = session.scalar(
                select(Employee)
                .where(
                    Employee.id == row.employee_id,
                    Employee.company_id == row.company_id,
                )
                .execution_options(populate_existing=True)
            )
            if (
                company is None
                or company.status != "active"
                or employee is None
                or employee.status != "active"
            ):
                raise AWebRejected("identity_unverified", status_code=403)
            if row.source_channel_binding_id is not None or not is_dedicated_readonly_token(
                session,
                gate=gate,
                token_id=row.source_token_id,
                source_channel_binding_id=row.source_channel_binding_id,
                now=now,
            ):
                raise AWebRejected("identity_unverified", status_code=403)
            sole = is_sole_verified_nextcloud_binding(
                session,
                employee_id=row.employee_id,
                test_uid=gate.test_uid,
            )
            if (
                sole is None
                or sole.id != row.binding_id
                or sole.verified_at is None
                or _aware(sole.verified_at) != _aware(row.binding_verified_at)
            ):
                raise AWebRejected("identity_unverified", status_code=403)

    async def complete_connect(
        self,
        *,
        handoff_id: str,
        pair: OAuthTokenPair,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome:
        adapter = self._gateway._require_adapter()  # noqa: SLF001
        with self._factory() as session:
            try:
                actor: TrustedActor = await resolve_actor_from_nextcloud(
                    session,
                    authorization=f"Bearer {pair.access_token}",
                    adapter=adapter,
                    client_addr=client_addr,
                    forwarded_for=forwarded_for,
                )
                session.commit()
            except AuthError:
                session.rollback()
                raise AWebRejected("identity_unverified", status_code=403) from None
            except (ServiceUnavailableError, NextcloudConfigError, NextcloudUpstreamError):
                session.rollback()
                raise AWebRejected("service_unavailable", status_code=503) from None

        gate = self._gate_loader()
        max_days = self._max_days()
        for attempt in range(2):
            now = datetime.now(UTC)
            with self._factory() as session:
                try:
                    pre = session.execute(
                        select(
                            UpstreamOAuthConnectHandoff.company_id,
                            UpstreamOAuthConnectHandoff.employee_id,
                        )
                        .where(UpstreamOAuthConnectHandoff.handoff_id == handoff_id)
                        .execution_options(populate_existing=True)
                    ).one_or_none()
                    if pre is None:
                        raise AWebRejected("handoff_not_found", status_code=404)
                    company_id, employee_id = pre
                    # Strict 8-level global partial order.
                    company = session.scalar(
                        select(Company)
                        .where(Company.id == company_id)
                        .with_for_update(read=True, key_share=True)
                        .execution_options(populate_existing=True)
                    )
                    employee = session.scalar(
                        select(Employee)
                        .where(
                            Employee.id == employee_id,
                            Employee.company_id == company_id,
                        )
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    )
                    handoff = session.scalar(
                        select(UpstreamOAuthConnectHandoff)
                        .where(UpstreamOAuthConnectHandoff.handoff_id == handoff_id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    if handoff is None:
                        raise AWebRejected("handoff_not_found", status_code=404)
                    if handoff.status != "PENDING":
                        raise AWebRejected("handoff_closed", status_code=410)
                    if now >= _aware(handoff.expires_at):
                        handoff.status = "EXPIRED"
                        handoff.reason_code = "connect_handoff_expired"
                        handoff.settled_at = now
                        session.commit()
                        raise AWebRejected("handoff_expired", status_code=410)

                    locked_token: HubToken | None = None
                    if handoff.source_token_id is not None:
                        locked_token = session.scalar(
                            select(HubToken)
                            .where(HubToken.token_id == handoff.source_token_id)
                            .with_for_update(read=True)
                            .execution_options(populate_existing=True)
                        )
                    locked_binding = session.scalar(
                        select(EmployeeChannelBinding)
                        .where(EmployeeChannelBinding.id == handoff.binding_id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    live_conns = session.scalars(
                        select(UpstreamOAuthConnection)
                        .where(
                            UpstreamOAuthConnection.company_id == company_id,
                            UpstreamOAuthConnection.employee_id == employee_id,
                            UpstreamOAuthConnection.service_key == uc.NEXTCLOUD_SERVICE_KEY,
                            UpstreamOAuthConnection.status.in_(
                                ("ACTIVE", "REFRESH_UNCERTAIN")
                            ),
                        )
                        .order_by(UpstreamOAuthConnection.id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    ).all()

                    def _fail(reason: str, status_code: int = 403) -> None:
                        handoff.status = "FAILED"
                        handoff.reason_code = reason
                        handoff.settled_at = now
                        session.commit()
                        raise AWebRejected(reason, status_code=status_code)

                    if gate is None or (
                        company_id != gate.company_id or employee_id != gate.employee_id
                    ):
                        _fail("direct_read_not_eligible")
                    if (
                        company is None
                        or company.status != "active"
                        or employee is None
                        or employee.status != "active"
                    ):
                        _fail("identity_unverified")
                    if not is_dedicated_readonly_token(
                        session,
                        gate=gate,
                        token_id=handoff.source_token_id,
                        source_channel_binding_id=handoff.source_channel_binding_id,
                        now=now,
                        locked_row=locked_token,
                    ):
                        _fail("identity_unverified")
                    sole = is_sole_verified_nextcloud_binding(
                        session,
                        employee_id=employee_id,
                        test_uid=gate.test_uid,
                    )
                    if (
                        sole is None
                        or locked_binding is None
                        or sole.id != locked_binding.id
                        or locked_binding.verified_at is None
                        or _aware(locked_binding.verified_at)
                        != _aware(handoff.binding_verified_at)
                    ):
                        _fail("identity_unverified")
                    if (
                        actor.governance.company_id != company_id
                        or actor.employee_id != employee_id
                        or actor.nextcloud_binding is None
                        or actor.nextcloud_binding.binding_id != locked_binding.id
                        or _aware(actor.nextcloud_binding.verified_at)
                        != _aware(handoff.binding_verified_at)
                    ):
                        _fail("actor_mismatch")

                    for existing in live_conns:
                        eff_now = max(
                            now,
                            _aware(existing.updated_at),
                            _aware(existing.authorized_at),
                        )
                        uc.transition_to_terminal(
                            session,
                            connection_id=existing.connection_id,
                            expected_status=existing.status,  # type: ignore[arg-type]
                            expected_rotation_version=existing.rotation_version,
                            target_status="REVOKED",
                            reason="replaced_by_new_connection",
                            now=eff_now,
                        )

                    conn_id = uc.new_connection_id()
                    access_aad = build_token_aad(
                        company_id=company_id,
                        employee_id=employee_id,
                        service_key=uc.NEXTCLOUD_SERVICE_KEY,
                        connection_id=conn_id,
                        binding_id=locked_binding.id,
                        kind="access",
                    )
                    refresh_aad = build_token_aad(
                        company_id=company_id,
                        employee_id=employee_id,
                        service_key=uc.NEXTCLOUD_SERVICE_KEY,
                        connection_id=conn_id,
                        binding_id=locked_binding.id,
                        kind="refresh",
                    )
                    conn_row = UpstreamOAuthConnection(
                        connection_id=conn_id,
                        company_id=company_id,
                        employee_id=employee_id,
                        service_key=uc.NEXTCLOUD_SERVICE_KEY,
                        status="ACTIVE",
                        binding_id=locked_binding.id,
                        binding_verified_at=locked_binding.verified_at,
                        external_user_digest=uc.external_user_digest(
                            conn_id, locked_binding.external_user_id
                        ),
                        upstream_origin=self._expected_origin,
                        client_id_hash=self._expected_client_id_hash,
                        granted_scope=pair.scope,
                        key_version=1,
                        rotation_version=1,
                        refresh_seq=0,
                        access_token_enc=encrypt_token(
                            self._kek, pair.access_token, aad=access_aad
                        ),
                        refresh_token_enc=encrypt_token(
                            self._kek, pair.refresh_token, aad=refresh_aad
                        ),
                        access_expires_at=now + timedelta(seconds=pair.expires_in),
                        refresh_expires_at=now + timedelta(seconds=REFRESH_TOKEN_TTL_SECONDS),
                        refresh_started_at=None,
                        authorized_at=now,
                        authorized_until=now + timedelta(days=max_days),
                        last_refreshed_at=None,
                        last_used_at=None,
                        revoked_at=None,
                        revoked_reason=None,
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(conn_row)
                    session.flush()
                    handoff.status = "COMPLETED"
                    handoff.connection_id = conn_id
                    handoff.settled_at = now
                    record_event(
                        session,
                        actor_id=employee_id,
                        action="upstream_oauth_connected",
                        resource_type="upstream_oauth_connection",
                        resource_id=conn_id,
                        details={
                            "service_key": uc.NEXTCLOUD_SERVICE_KEY,
                            "binding_id": locked_binding.id,
                            "max_days": max_days,
                        },
                    )
                    session.commit()
                    return AWebOutcome(code="connection_established")
                except IntegrityError:
                    session.rollback()
                    if attempt == 0:
                        continue
                    raise AWebRejected("service_unavailable", status_code=503) from None
                except AWebRejected:
                    raise
                except SQLAlchemyError as exc:
                    session.rollback()
                    logger.warning(
                        "complete_connect db failure: %s", type(exc).__name__
                    )
                    raise AWebRejected("service_unavailable", status_code=503) from None
        raise AWebRejected("service_unavailable", status_code=503)

    # -- 5-step priority refresh pipeline & 2-phase write-ahead fence --------

    def _decrypt_pair(
        self, row: UpstreamOAuthConnection
    ) -> tuple[str, str]:
        if row.access_token_enc is None or row.refresh_token_enc is None:
            raise TokenDecryptError("missing_ciphertext")
        access_aad = build_token_aad(
            company_id=row.company_id,
            employee_id=row.employee_id,
            service_key=row.service_key,
            connection_id=row.connection_id,
            binding_id=row.binding_id,
            kind="access",
        )
        refresh_aad = build_token_aad(
            company_id=row.company_id,
            employee_id=row.employee_id,
            service_key=row.service_key,
            connection_id=row.connection_id,
            binding_id=row.binding_id,
            kind="refresh",
        )
        return (
            decrypt_token(self._kek, row.access_token_enc, aad=access_aad),
            decrypt_token(self._kek, row.refresh_token_enc, aad=refresh_aad),
        )

    def _lock_subject_and_live_connection(
        self,
        session: Session,
        *,
        company_id: int,
        employee_id: int,
    ) -> UpstreamOAuthConnection | None:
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
        return uc.load_live_connection(
            session,
            company_id=company_id,
            employee_id=employee_id,
            for_update=True,
        )

    def _phase1_reread_status(
        self,
        company_id: int,
        employee_id: int,
        connection_id: str,
    ) -> AcquiredAccessToken:
        with self._factory() as session:
            row = session.scalar(
                select(UpstreamOAuthConnection)
                .where(
                    UpstreamOAuthConnection.connection_id == connection_id,
                    UpstreamOAuthConnection.company_id == company_id,
                    UpstreamOAuthConnection.employee_id == employee_id,
                )
                .execution_options(populate_existing=True)
            )
            if row is not None and row.status == "REFRESH_UNCERTAIN":
                return AcquiredAccessToken(
                    status="refresh_in_progress", reason_code="refresh_in_progress"
                )
        return AcquiredAccessToken(
            status="connection_required", reason_code="connection_required"
        )

    def _phase1_fence_sync(
        self,
        *,
        company_id: int,
        employee_id: int,
        mode: Literal["business", "force_401", "keepalive"],
        expected_connection_id: str | None,
        expected_rotation_version: int | None,
        expected_refresh_seq: int | None,
        gate: TextReleaseGate | None,
        now: datetime,
    ) -> tuple[
        AcquiredAccessToken | None,
        tuple[str, int, int, int, str, str, str] | None,
    ]:
        with self._factory() as session:
            row = self._lock_subject_and_live_connection(
                session, company_id=company_id, employee_id=employee_id
            )
            # Step 1: existence & identity match.
            if row is None:
                session.rollback()
                return (
                    AcquiredAccessToken(
                        status="connection_required", reason_code="connection_required"
                    ),
                    None,
                )
            if (
                mode == "force_401"
                and expected_connection_id is not None
                and row.connection_id != expected_connection_id
            ):
                session.rollback()
                return (
                    AcquiredAccessToken(
                        status="connection_required", reason_code="connection_required"
                    ),
                    None,
                )
            # Step 2: version-agnostic validity (strictly BEFORE fence wait!).
            ev = uc.evaluate_connection_validity(
                session,
                row,
                expected_origin=self._expected_origin,
                expected_client_id_hash=self._expected_client_id_hash,
                gate=gate,
                now=now,
            )
            if not ev.ok:
                if ev.should_transition_to in ("EXPIRED", "REVOKED") and ev.transition_reason:
                    eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                    ok = uc.transition_to_terminal(
                        session,
                        connection_id=row.connection_id,
                        expected_status=row.status,  # type: ignore[arg-type]
                        expected_rotation_version=row.rotation_version,
                        target_status=ev.should_transition_to,
                        reason=ev.transition_reason,
                        now=eff_now,
                    )
                    if not ok:
                        session.rollback()
                        return (
                            self._phase1_reread_status(
                                company_id, employee_id, row.connection_id
                            ),
                            None,
                        )
                    session.commit()
                else:
                    session.rollback()
                return (
                    AcquiredAccessToken(
                        status="connection_required",
                        reason_code=ev.reason_code or "connection_required",
                    ),
                    None,
                )
            # Step 3: fence wait vs abandoned timeout.
            if row.status == "REFRESH_UNCERTAIN":
                started = _aware(row.refresh_started_at) if row.refresh_started_at else now
                if (now - started).total_seconds() < REFRESH_UNCERTAIN_TIMEOUT_SECONDS:
                    session.rollback()
                    return (
                        AcquiredAccessToken(
                            status="refresh_in_progress",
                            reason_code="refresh_in_progress",
                        ),
                        None,
                    )
                eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                ok = uc.transition_to_terminal(
                    session,
                    connection_id=row.connection_id,
                    expected_status="REFRESH_UNCERTAIN",
                    expected_rotation_version=row.rotation_version,
                    target_status="REVOKED",
                    reason="refresh_abandoned",
                    now=eff_now,
                )
                if not ok:
                    session.rollback()
                    return (
                        self._phase1_reread_status(
                            company_id, employee_id, row.connection_id
                        ),
                        None,
                    )
                session.commit()
                return (
                    AcquiredAccessToken(
                        status="connection_required", reason_code="connection_required"
                    ),
                    None,
                )
            # Step 4: ACTIVE branch by mode.
            if mode == "business":
                if _aware(row.access_expires_at) > now + timedelta(
                    seconds=REFRESH_BUFFER_SECONDS
                ):
                    try:
                        access_tok, _refresh_tok = self._decrypt_pair(row)
                    except TokenDecryptError:
                        eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                        uc.transition_to_terminal(
                            session,
                            connection_id=row.connection_id,
                            expected_status="ACTIVE",
                            expected_rotation_version=row.rotation_version,
                            target_status="REVOKED",
                            reason="config_or_identity_drift",
                            now=eff_now,
                        )
                        session.commit()
                        return (
                            AcquiredAccessToken(
                                status="connection_required",
                                reason_code="connection_required",
                            ),
                            None,
                        )
                    eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                    uc.touch_last_used(
                        session,
                        connection_id=row.connection_id,
                        expected_rotation_version=row.rotation_version,
                        now=eff_now,
                    )
                    cid, rv, rseq = row.connection_id, row.rotation_version, row.refresh_seq
                    session.commit()
                    return (
                        AcquiredAccessToken(
                            status="ok",
                            connection_id=cid,
                            access_token=access_tok,
                            rotation_version=rv,
                            refresh_seq=rseq,
                        ),
                        None,
                    )
            elif mode == "keepalive":
                if _aware(row.refresh_expires_at) > now + timedelta(
                    seconds=KEEPALIVE_WINDOW_SECONDS
                ):
                    session.rollback()
                    return (
                        AcquiredAccessToken(status="ok", connection_id=row.connection_id),
                        None,
                    )
            elif mode == "force_401":
                if (
                    expected_refresh_seq is not None
                    and row.refresh_seq > expected_refresh_seq
                    and _aware(row.access_expires_at)
                    > now + timedelta(seconds=REFRESH_BUFFER_SECONDS)
                ):
                    try:
                        access_tok, _refresh_tok = self._decrypt_pair(row)
                    except TokenDecryptError:
                        session.rollback()
                        return (
                            AcquiredAccessToken(
                                status="connection_required",
                                reason_code="connection_required",
                            ),
                            None,
                        )
                    cid, rv, rseq = row.connection_id, row.rotation_version, row.refresh_seq
                    session.rollback()
                    return (
                        AcquiredAccessToken(
                            status="ok",
                            connection_id=cid,
                            access_token=access_tok,
                            rotation_version=rv,
                            refresh_seq=rseq,
                        ),
                        None,
                    )

            # Enter Phase 1 write-ahead fence.
            try:
                old_access, old_refresh = self._decrypt_pair(row)
            except TokenDecryptError:
                eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                uc.transition_to_terminal(
                    session,
                    connection_id=row.connection_id,
                    expected_status="ACTIVE",
                    expected_rotation_version=row.rotation_version,
                    target_status="REVOKED",
                    reason="config_or_identity_drift",
                    now=eff_now,
                )
                session.commit()
                return (
                    AcquiredAccessToken(
                        status="connection_required", reason_code="connection_required"
                    ),
                    None,
                )
            cid = row.connection_id
            v0 = row.rotation_version
            rseq = row.refresh_seq
            binding_id = row.binding_id
            granted_scope = row.granted_scope
            eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
            fenced = uc.begin_refresh_fence(
                session,
                connection_id=cid,
                expected_rotation_version=v0,
                now=eff_now,
            )
            if not fenced:
                session.rollback()
                return self._phase1_reread_status(company_id, employee_id, cid), None
            session.commit()
            return None, (cid, v0 + 1, rseq, binding_id, granted_scope, old_access, old_refresh)

    def _phase2_settle_sync(
        self,
        *,
        company_id: int,
        employee_id: int,
        connection_id: str,
        fenced_rv: int,
        old_refresh_seq: int,
        binding_id: int,
        old_access: str,
        old_refresh: str,
        http_result: RefreshHttpResult,
        gate: TextReleaseGate | None,
        now: datetime,
    ) -> AcquiredAccessToken:
        entering_commit = False
        with self._factory() as session:
            try:
                row = self._lock_subject_and_live_connection(
                    session, company_id=company_id, employee_id=employee_id
                )
                if (
                    row is None
                    or row.connection_id != connection_id
                    or row.status != "REFRESH_UNCERTAIN"
                    or row.rotation_version != fenced_rv
                ):
                    session.rollback()
                    return self._phase1_reread_status(
                        company_id, employee_id, connection_id
                    )
                eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                if http_result.kind == "rejected":
                    ok = uc.transition_to_terminal(
                        session,
                        connection_id=connection_id,
                        expected_status="REFRESH_UNCERTAIN",
                        expected_rotation_version=fenced_rv,
                        target_status="REVOKED",
                        reason="upstream_refresh_rejected",
                        now=eff_now,
                    )
                    if not ok:
                        session.rollback()
                        return self._phase1_reread_status(
                            company_id, employee_id, connection_id
                        )
                    session.commit()
                    return AcquiredAccessToken(
                        status="connection_required",
                        reason_code="upstream_refresh_rejected",
                    )

                if http_result.kind == "uncertain":
                    ok = uc.transition_to_terminal(
                        session,
                        connection_id=connection_id,
                        expected_status="REFRESH_UNCERTAIN",
                        expected_rotation_version=fenced_rv,
                        target_status="REVOKED",
                        reason="refresh_outcome_uncertain",
                        now=eff_now,
                    )
                    if not ok:
                        session.rollback()
                        return self._phase1_reread_status(
                            company_id, employee_id, connection_id
                        )
                    session.commit()
                    return AcquiredAccessToken(
                        status="connection_required",
                        reason_code="refresh_outcome_uncertain",
                    )

                # unsent or ok: pinned check first!
                ev = uc.evaluate_connection_pinned(
                    session,
                    row,
                    expected_status="REFRESH_UNCERTAIN",
                    expected_connection_id=connection_id,
                    expected_rotation_version=fenced_rv,
                    expected_origin=self._expected_origin,
                    expected_client_id_hash=self._expected_client_id_hash,
                    gate=gate,
                    now=eff_now,
                )
                if not ev.ok:
                    if (
                        ev.should_transition_to in ("EXPIRED", "REVOKED")
                        and ev.transition_reason
                    ):
                        ok = uc.transition_to_terminal(
                            session,
                            connection_id=connection_id,
                            expected_status="REFRESH_UNCERTAIN",
                            expected_rotation_version=fenced_rv,
                            target_status=ev.should_transition_to,
                            reason=ev.transition_reason,
                            now=eff_now,
                        )
                        if not ok:
                            session.rollback()
                            return self._phase1_reread_status(
                                company_id, employee_id, connection_id
                            )
                        session.commit()
                    else:
                        session.rollback()
                    return AcquiredAccessToken(
                        status="connection_required",
                        reason_code=ev.reason_code or "connection_required",
                    )

                access_aad = build_token_aad(
                    company_id=company_id,
                    employee_id=employee_id,
                    service_key=uc.NEXTCLOUD_SERVICE_KEY,
                    connection_id=connection_id,
                    binding_id=binding_id,
                    kind="access",
                )
                refresh_aad = build_token_aad(
                    company_id=company_id,
                    employee_id=employee_id,
                    service_key=uc.NEXTCLOUD_SERVICE_KEY,
                    connection_id=connection_id,
                    binding_id=binding_id,
                    kind="refresh",
                )

                if http_result.kind == "unsent":
                    ok = uc.restore_refresh_unsent(
                        session,
                        connection_id=connection_id,
                        expected_rotation_version=fenced_rv,
                        expected_refresh_seq=old_refresh_seq,
                        access_token_enc=encrypt_token(
                            self._kek, old_access, aad=access_aad
                        ),
                        refresh_token_enc=encrypt_token(
                            self._kek, old_refresh, aad=refresh_aad
                        ),
                        key_version=row.key_version,
                        now=eff_now,
                    )
                    if not ok:
                        session.rollback()
                        return self._phase1_reread_status(
                            company_id, employee_id, connection_id
                        )
                    session.commit()
                    return AcquiredAccessToken(
                        status="service_unavailable",
                        reason_code="service_unavailable",
                    )

                # http_result.kind == "ok"
                assert http_result.pair is not None
                pair = http_result.pair
                refreshed_at = max(
                    eff_now,
                    _aware(row.last_refreshed_at)
                    if row.last_refreshed_at is not None
                    else _aware(row.authorized_at),
                )
                new_refresh_exp = max(
                    _aware(row.refresh_expires_at),
                    refreshed_at + timedelta(seconds=REFRESH_TOKEN_TTL_SECONDS),
                )
                ok = uc.complete_refresh_success(
                    session,
                    connection_id=connection_id,
                    expected_rotation_version=fenced_rv,
                    expected_refresh_seq=old_refresh_seq,
                    access_token_enc=encrypt_token(
                        self._kek, pair.access_token, aad=access_aad
                    ),
                    refresh_token_enc=encrypt_token(
                        self._kek, pair.refresh_token, aad=refresh_aad
                    ),
                    access_expires_at=refreshed_at + timedelta(seconds=pair.expires_in),
                    refresh_expires_at=new_refresh_exp,
                    granted_scope=pair.scope,
                    key_version=row.key_version,
                    now=refreshed_at,
                )
                if not ok:
                    session.rollback()
                    return self._phase1_reread_status(
                        company_id, employee_id, connection_id
                    )
                entering_commit = True
                session.commit()
                return AcquiredAccessToken(
                    status="ok",
                    connection_id=connection_id,
                    access_token=pair.access_token,
                    rotation_version=fenced_rv + 1,
                    refresh_seq=old_refresh_seq + 1,
                )
            except (OperationalError, TimeoutError, DBAPIError):
                if entering_commit and http_result.kind == "ok" and http_result.pair is not None:
                    return self._diagnose_phase2_ok_commit_uncertainty(
                        company_id=company_id,
                        employee_id=employee_id,
                        connection_id=connection_id,
                        fenced_rv=fenced_rv,
                        old_refresh_seq=old_refresh_seq,
                        access_token=http_result.pair.access_token,
                        now=now,
                    )
                session.rollback()
                return AcquiredAccessToken(
                    status="service_unavailable", reason_code="service_unavailable"
                )

    def _diagnose_phase2_ok_commit_uncertainty(
        self,
        *,
        company_id: int,
        employee_id: int,
        connection_id: str,
        fenced_rv: int,
        old_refresh_seq: int,
        access_token: str,
        now: datetime,
    ) -> AcquiredAccessToken:
        try:
            with self._factory() as diag:
                row = diag.scalar(
                    select(UpstreamOAuthConnection)
                    .where(
                        UpstreamOAuthConnection.connection_id == connection_id,
                        UpstreamOAuthConnection.company_id == company_id,
                        UpstreamOAuthConnection.employee_id == employee_id,
                    )
                    .execution_options(populate_existing=True)
                )
                if (
                    row is not None
                    and row.status == "ACTIVE"
                    and row.rotation_version == fenced_rv + 1
                    and row.refresh_seq == old_refresh_seq + 1
                ):
                    return AcquiredAccessToken(
                        status="ok",
                        connection_id=connection_id,
                        access_token=access_token,
                        rotation_version=fenced_rv + 1,
                        refresh_seq=old_refresh_seq + 1,
                    )
        except Exception as exc:  # noqa: BLE001
            logger.warning("phase2 diag failed: %s", type(exc).__name__)
        # Best-effort revoke fenced row.
        try:
            with self._factory() as rev_sess:
                row = self._lock_subject_and_live_connection(
                    rev_sess, company_id=company_id, employee_id=employee_id
                )
                if (
                    row is not None
                    and row.connection_id == connection_id
                    and row.status == "REFRESH_UNCERTAIN"
                    and row.rotation_version == fenced_rv
                ):
                    eff_now = max(now, _aware(row.updated_at), _aware(row.authorized_at))
                    uc.transition_to_terminal(
                        rev_sess,
                        connection_id=connection_id,
                        expected_status="REFRESH_UNCERTAIN",
                        expected_rotation_version=fenced_rv,
                        target_status="REVOKED",
                        reason="refresh_outcome_uncertain",
                        now=eff_now,
                    )
                    rev_sess.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning("phase2 uncertain revoke failed: %s", type(exc).__name__)
        return AcquiredAccessToken(
            status="connection_required", reason_code="refresh_outcome_uncertain"
        )

    async def acquire_access_token(
        self,
        *,
        company_id: int,
        employee_id: int,
        mode: Literal["business", "force_401", "keepalive"] = "business",
        expected_connection_id: str | None = None,
        expected_rotation_version: int | None = None,
        expected_refresh_seq: int | None = None,
        deadline: float | None = None,
        now: datetime | None = None,
    ) -> AcquiredAccessToken:
        gate = self._gate_loader()
        lock = self._subject_lock(company_id, employee_id)
        if deadline is not None:
            rem = deadline - self._clock()
            if rem <= 0:
                return AcquiredAccessToken(
                    status="service_unavailable",
                    reason_code="direct_read_deadline_exceeded",
                )
            try:
                await asyncio.wait_for(lock.acquire(), timeout=rem)
            except TimeoutError:
                return AcquiredAccessToken(
                    status="service_unavailable",
                    reason_code="direct_read_deadline_exceeded",
                )
        else:
            await lock.acquire()
        try:
            current = _aware(now) if now is not None else datetime.now(UTC)
            immediate, fenced = await asyncio.to_thread(
                self._phase1_fence_sync,
                company_id=company_id,
                employee_id=employee_id,
                mode=mode,
                expected_connection_id=expected_connection_id,
                expected_rotation_version=expected_rotation_version,
                expected_refresh_seq=expected_refresh_seq,
                gate=gate,
                now=current,
            )
            if immediate is not None:
                return immediate
            assert fenced is not None
            cid, fenced_rv, old_seq, binding_id, _scope, old_access, old_refresh = fenced
            timeout = 10.0
            if deadline is not None:
                rem = deadline - self._clock()
                timeout = max(0.1, min(10.0, rem))
            http_result = await self._token_client().refresh_access_token(
                refresh_token=old_refresh,
                timeout_seconds=timeout,
            )
            settle_now = _aware(now) if now is not None else datetime.now(UTC)
            return await asyncio.to_thread(
                self._phase2_settle_sync,
                company_id=company_id,
                employee_id=employee_id,
                connection_id=cid,
                fenced_rv=fenced_rv,
                old_refresh_seq=old_seq,
                binding_id=binding_id,
                old_access=old_access,
                old_refresh=old_refresh,
                http_result=http_result,
                gate=gate,
                now=settle_now,
            )
        finally:
            lock.release()

    def conditional_revoke_rejected_version(
        self,
        *,
        company_id: int,
        employee_id: int,
        connection_id: str,
        rotation_version: int,
        now: datetime | None = None,
    ) -> bool:
        """Conditionally revoke only the exact ``(connection_id, rv)`` rejected with 401."""
        current = _aware(now) if now is not None else datetime.now(UTC)
        try:
            with self._factory() as session:
                row = self._lock_subject_and_live_connection(
                    session, company_id=company_id, employee_id=employee_id
                )
                if (
                    row is None
                    or row.connection_id != connection_id
                    or row.status != "ACTIVE"
                    or row.rotation_version != rotation_version
                ):
                    session.rollback()
                    return False
                eff_now = max(current, _aware(row.updated_at), _aware(row.authorized_at))
                ok = uc.transition_to_terminal(
                    session,
                    connection_id=connection_id,
                    expected_status="ACTIVE",
                    expected_rotation_version=rotation_version,
                    target_status="REVOKED",
                    reason="upstream_token_rejected_after_refresh",
                    now=eff_now,
                )
                if not ok:
                    session.rollback()
                    return False
                session.commit()
                return True
        except Exception as exc:  # noqa: BLE001 - caller must still propagate real 401
            logger.warning(
                "conditional_revoke_rejected_version failed: %s", type(exc).__name__
            )
            return False

    # -- maintenance sweeps & keepalive --------------------------------------

    def sweep_maintenance_batch(
        self,
        *,
        after_id: int = 0,
        limit: int = 50,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        """Clean expired, drifted or abandoned live connections (even when flag off)."""
        current = _aware(now) if now is not None else datetime.now(UTC)
        gate = self._gate_loader()
        with self._factory() as scan:
            rows = scan.execute(
                select(
                    UpstreamOAuthConnection.id,
                    UpstreamOAuthConnection.company_id,
                    UpstreamOAuthConnection.employee_id,
                    UpstreamOAuthConnection.connection_id,
                )
                .where(
                    UpstreamOAuthConnection.status.in_(("ACTIVE", "REFRESH_UNCERTAIN")),
                    UpstreamOAuthConnection.id > after_id,
                )
                .order_by(UpstreamOAuthConnection.id.asc())
                .limit(limit)
            ).all()
            scan.rollback()
        if not rows:
            return 0, 0
        next_cursor = max(r[0] for r in rows) if len(rows) == limit else 0
        cleaned = 0
        for _row_id, company_id, employee_id, cid in rows:
            try:
                with self._factory() as session:
                    conn = self._lock_subject_and_live_connection(
                        session, company_id=company_id, employee_id=employee_id
                    )
                    if conn is None or conn.connection_id != cid:
                        session.rollback()
                        continue
                    ev = uc.evaluate_connection_validity(
                        session,
                        conn,
                        expected_origin=self._expected_origin,
                        expected_client_id_hash=self._expected_client_id_hash,
                        gate=gate,
                        now=current,
                    )
                    target: Literal["EXPIRED", "REVOKED"] | None = None
                    reason: str | None = None
                    if not ev.ok and ev.should_transition_to in ("EXPIRED", "REVOKED"):
                        target = ev.should_transition_to
                        reason = ev.transition_reason
                    elif conn.status == "REFRESH_UNCERTAIN":
                        started = (
                            _aware(conn.refresh_started_at)
                            if conn.refresh_started_at is not None
                            else current
                        )
                        if (current - started).total_seconds() >= REFRESH_UNCERTAIN_TIMEOUT_SECONDS:
                            target = "REVOKED"
                            reason = "refresh_abandoned"
                    if target is None or reason is None:
                        session.rollback()
                        continue
                    eff_now = max(
                        current, _aware(conn.updated_at), _aware(conn.authorized_at)
                    )
                    ok = uc.transition_to_terminal(
                        session,
                        connection_id=conn.connection_id,
                        expected_status=conn.status,  # type: ignore[arg-type]
                        expected_rotation_version=conn.rotation_version,
                        target_status=target,
                        reason=reason,
                        now=eff_now,
                    )
                    if ok:
                        session.commit()
                        cleaned += 1
                    else:
                        session.rollback()
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "connection maintenance sweep skipped row: %s", type(exc).__name__
                )
        return cleaned, next_cursor

    def run_startup_sweep_to_eof(
        self,
        *,
        batch_size: int = 50,
        now: datetime | None = None,
    ) -> int:
        total = 0
        cursor = 0
        while True:
            cleaned, cursor = self.sweep_maintenance_batch(
                after_id=cursor, limit=batch_size, now=now
            )
            total += cleaned
            if cursor == 0:
                return total

    def expire_stale_connect_handoffs(
        self,
        *,
        after_id: int = 0,
        limit: int = 50,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        current = _aware(now) if now is not None else datetime.now(UTC)
        with self._factory() as scan:
            rows = scan.execute(
                select(UpstreamOAuthConnectHandoff.id, UpstreamOAuthConnectHandoff.handoff_id)
                .where(
                    UpstreamOAuthConnectHandoff.status == "PENDING",
                    UpstreamOAuthConnectHandoff.expires_at <= current,
                    UpstreamOAuthConnectHandoff.id > after_id,
                )
                .order_by(UpstreamOAuthConnectHandoff.id.asc())
                .limit(limit)
            ).all()
            scan.rollback()
        if not rows:
            return 0, 0
        next_cursor = max(r[0] for r in rows) if len(rows) == limit else 0
        expired = 0
        for _row_id, hid in rows:
            try:
                with self._factory() as session:
                    row = session.scalar(
                        select(UpstreamOAuthConnectHandoff)
                        .where(
                            UpstreamOAuthConnectHandoff.handoff_id == hid,
                            UpstreamOAuthConnectHandoff.status == "PENDING",
                        )
                        .with_for_update(skip_locked=True)
                        .execution_options(populate_existing=True)
                    )
                    if row is None or current < _aware(row.expires_at):
                        session.rollback()
                        continue
                    row.status = "EXPIRED"
                    row.reason_code = "connect_handoff_expired"
                    row.settled_at = current
                    session.commit()
                    expired += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("expire_stale_connect_handoffs skipped: %s", type(exc).__name__)
        return expired, next_cursor

    async def run_keepalive_batch(
        self,
        *,
        after_id: int = 0,
        limit: int = 20,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        if self._gate_loader() is None:
            return 0, 0
        current = _aware(now) if now is not None else datetime.now(UTC)
        cutoff = current + timedelta(seconds=KEEPALIVE_WINDOW_SECONDS)
        with self._factory() as scan:
            rows = scan.execute(
                select(
                    UpstreamOAuthConnection.id,
                    UpstreamOAuthConnection.company_id,
                    UpstreamOAuthConnection.employee_id,
                    UpstreamOAuthConnection.connection_id,
                )
                .where(
                    UpstreamOAuthConnection.status == "ACTIVE",
                    UpstreamOAuthConnection.refresh_expires_at <= cutoff,
                    UpstreamOAuthConnection.id > after_id,
                )
                .order_by(UpstreamOAuthConnection.id.asc())
                .limit(limit)
            ).all()
            scan.rollback()
        if not rows:
            return 0, 0
        next_cursor = max(r[0] for r in rows) if len(rows) == limit else 0
        refreshed = 0
        mono_now = self._clock()
        for _row_id, company_id, employee_id, cid in rows:
            fail_state = self._keepalive_failures.get(cid)
            if fail_state is not None and mono_now < fail_state[1]:
                continue
            res = await self.acquire_access_token(
                company_id=company_id,
                employee_id=employee_id,
                mode="keepalive",
                now=current,
            )
            if res.status == "ok":
                self._keepalive_failures.pop(cid, None)
                refreshed += 1
            elif res.status in ("service_unavailable", "refresh_in_progress"):
                count = (fail_state[0] + 1) if fail_state is not None else 1
                idx = min(count - 1, len(KEEPALIVE_BACKOFF_SECONDS) - 1)
                self._keepalive_failures[cid] = (
                    count,
                    mono_now + KEEPALIVE_BACKOFF_SECONDS[idx],
                )
            else:
                self._keepalive_failures.pop(cid, None)
        return refreshed, next_cursor
