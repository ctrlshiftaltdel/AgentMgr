"""Server-signed human decision session cookies for ``/decisions`` (Issue #174).

Isolation & Policy
------------------
* Cookie name: ``ajaimgr_hub_decision_session`` (disjoint from
  ``ajaimgr_governance_session`` and ``ajaimgr_admin_session``).
* Cookie attributes: ``Path=/decisions``, ``HttpOnly=True``, ``Secure=True``,
  ``SameSite=Lax``.
* Signing context: ``b"ajaimgr-hub-decision-session-v1"`` (domain-separated).
* Enforces idle TTL (15m), absolute TTL (30m), and high-risk re-auth window (5m)
  via ``idle_exp``, ``abs_exp``, and ``auth_time``. Sliding refresh only updates
  ``idle_exp`` up to ``abs_exp`` and never extends ``auth_time`` or ``abs_exp``.
* Includes a bounded in-memory revocation registry so ``POST /decisions/logout``
  immediately invalidates the session ID even if a cookie is replayed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

__all__ = [
    "DECISION_FLOW_COOKIE_NAME",
    "DECISION_SESSION_COOKIE_NAME",
    "DECISION_SESSION_COOKIE_PATH",
    "ActiveSessionStore",
    "DecisionSessionData",
    "SessionRevocationStore",
    "create_decision_session_token",
    "decision_session_cookie_kwargs",
    "is_within_reauth_window",
    "refresh_decision_session_token",
    "verify_decision_session_token",
]

DECISION_SESSION_COOKIE_NAME = "ajaimgr_hub_decision_session"
DECISION_FLOW_COOKIE_NAME = "ajaimgr_hub_decision_flow"
DECISION_SESSION_COOKIE_PATH = "/decisions"

_SESSION_SIGNING_CONTEXT = b"ajaimgr-hub-decision-session-v1"
_SESSION_VERSION = 1
_MAX_COOKIE_LENGTH = 2048
_CLOCK_SKEW_SECONDS = 5


@dataclass(frozen=True)
class DecisionSessionData:
    """Verified payload of a Hub human decision session."""

    session_id: str
    employee_id: int
    company_id: int
    principal_id: str
    binding_id: int
    channel_type: str
    auth_method: str
    auth_time: int
    issued_at: int
    idle_expires_at: int
    absolute_expires_at: int


class SessionRevocationStore:
    """Bounded fail-closed set of revoked session IDs until their absolute expiry."""

    def __init__(self, *, max_entries: int = 4096) -> None:
        self._max_entries = max(64, max_entries)
        self._lock = threading.Lock()
        self._revoked: dict[str, int] = {}
        self._saturated_until: int = 0

    def _prune_locked(self, now: int) -> None:
        expired = [sid for sid, exp in self._revoked.items() if exp <= now]
        for sid in expired:
            del self._revoked[sid]
        if self._saturated_until <= now:
            self._saturated_until = 0

    def revoke(self, session_id: str, *, expires_at: int, now: int | None = None) -> None:
        if not session_id:
            return
        current = int(time.time()) if now is None else int(now)
        target_exp = max(int(expires_at), current + 60)
        with self._lock:
            self._prune_locked(current)
            if session_id in self._revoked or len(self._revoked) < self._max_entries:
                self._revoked[session_id] = max(self._revoked.get(session_id, 0), target_exp)
            else:
                # Fail closed rather than evicting unexpired revocations.
                self._saturated_until = max(self._saturated_until, target_exp)

    def is_revoked(self, session_id: str, *, now: int | None = None) -> bool:
        if not session_id:
            return True
        current = int(time.time()) if now is None else int(now)
        with self._lock:
            self._prune_locked(current)
            if self._saturated_until > current:
                return True
            exp = self._revoked.get(session_id)
            return exp is not None and exp > current


class ActiveSessionStore:
    """Bounded fail-closed allowlist of server-minted active decision session IDs."""

    def __init__(self, *, max_entries: int = 4096) -> None:
        self._max_entries = max(64, max_entries)
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}

    def _prune_locked(self, now: int) -> None:
        expired = [sid for sid, exp in self._active.items() if exp <= now]
        for sid in expired:
            del self._active[sid]

    def register(self, session_id: str, *, expires_at: int, now: int | None = None) -> bool:
        if not session_id:
            return False
        current = int(time.time()) if now is None else int(now)
        with self._lock:
            self._prune_locked(current)
            if session_id not in self._active and len(self._active) >= self._max_entries:
                return False
            self._active[session_id] = int(expires_at)
            return True

    def remove(self, session_id: str) -> None:
        if not session_id:
            return
        with self._lock:
            self._active.pop(session_id, None)

    def is_active(self, session_id: str, *, now: int | None = None) -> bool:
        if not session_id:
            return False
        current = int(time.time()) if now is None else int(now)
        with self._lock:
            self._prune_locked(current)
            exp = self._active.get(session_id)
            return exp is not None and exp > current


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes | None:
    if not isinstance(encoded, str) or not encoded:
        return None
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode(encoded + padding)
    except Exception:  # noqa: BLE001
        return None


def _derive_key(secret: bytes) -> bytes:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 32:
        raise ValueError("session secret must be at least 32 bytes")
    return hmac.new(bytes(secret), _SESSION_SIGNING_CONTEXT, hashlib.sha256).digest()


def _sign_payload(secret: bytes, payload: dict[str, Any]) -> str:
    key = _derive_key(secret)
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = _b64url_encode(raw)
    sig = hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64url_encode(sig)}"


def create_decision_session_token(
    secret: bytes,
    *,
    employee_id: int,
    company_id: int,
    principal_id: str,
    binding_id: int,
    channel_type: str,
    auth_method: str,
    auth_time: int,
    idle_ttl_seconds: int,
    absolute_ttl_seconds: int,
    now: int | None = None,
    session_id: str | None = None,
) -> tuple[str, DecisionSessionData]:
    """Mint a signed session token enforcing idle + absolute TTL and auth_time."""
    if (
        isinstance(employee_id, bool)
        or not isinstance(employee_id, int)
        or employee_id <= 0
    ):
        raise ValueError("employee_id must be a positive integer")
    if (
        isinstance(company_id, bool)
        or not isinstance(company_id, int)
        or company_id <= 0
    ):
        raise ValueError("company_id must be a positive integer")
    if (
        isinstance(binding_id, bool)
        or not isinstance(binding_id, int)
        or binding_id <= 0
    ):
        raise ValueError("binding_id must be a positive integer")
    if not isinstance(principal_id, str) or not principal_id.startswith("prin_"):
        raise ValueError("principal_id must start with prin_")
    if not isinstance(channel_type, str) or not channel_type:
        raise ValueError("channel_type is required")
    if not isinstance(auth_method, str) or not auth_method:
        raise ValueError("auth_method is required")
    if idle_ttl_seconds <= 0 or absolute_ttl_seconds <= 0 or idle_ttl_seconds > absolute_ttl_seconds:
        raise ValueError("invalid TTL bounds")

    current = int(time.time()) if now is None else int(now)
    sid = session_id or secrets.token_urlsafe(24)
    abs_exp = current + int(absolute_ttl_seconds)
    idle_exp = min(current + int(idle_ttl_seconds), abs_exp)
    payload = {
        "v": _SESSION_VERSION,
        "sid": sid,
        "eid": employee_id,
        "cid": company_id,
        "pid": principal_id,
        "bid": binding_id,
        "ct": channel_type,
        "am": auth_method,
        "at": int(auth_time),
        "iat": current,
        "iexp": idle_exp,
        "aexp": abs_exp,
    }
    token = _sign_payload(secret, payload)
    data = DecisionSessionData(
        session_id=sid,
        employee_id=employee_id,
        company_id=company_id,
        principal_id=principal_id,
        binding_id=binding_id,
        channel_type=channel_type,
        auth_method=auth_method,
        auth_time=int(auth_time),
        issued_at=current,
        idle_expires_at=idle_exp,
        absolute_expires_at=abs_exp,
    )
    return token, data


def refresh_decision_session_token(
    secret: bytes,
    data: DecisionSessionData,
    *,
    idle_ttl_seconds: int,
    now: int | None = None,
) -> tuple[str, DecisionSessionData]:
    """Slide ``idle_expires_at`` forward without extending ``auth_time`` or ``absolute_expires_at``."""
    current = int(time.time()) if now is None else int(now)
    new_idle_exp = min(current + int(idle_ttl_seconds), data.absolute_expires_at)
    payload = {
        "v": _SESSION_VERSION,
        "sid": data.session_id,
        "eid": data.employee_id,
        "cid": data.company_id,
        "pid": data.principal_id,
        "bid": data.binding_id,
        "ct": data.channel_type,
        "am": data.auth_method,
        "at": data.auth_time,
        "iat": data.issued_at,
        "iexp": new_idle_exp,
        "aexp": data.absolute_expires_at,
    }
    token = _sign_payload(secret, payload)
    refreshed = DecisionSessionData(
        session_id=data.session_id,
        employee_id=data.employee_id,
        company_id=data.company_id,
        principal_id=data.principal_id,
        binding_id=data.binding_id,
        channel_type=data.channel_type,
        auth_method=data.auth_method,
        auth_time=data.auth_time,
        issued_at=data.issued_at,
        idle_expires_at=new_idle_exp,
        absolute_expires_at=data.absolute_expires_at,
    )
    return token, refreshed


def verify_decision_session_token(
    secret: bytes,
    token: str | None,
    *,
    now: int | None = None,
    revocations: SessionRevocationStore | None = None,
) -> DecisionSessionData | None:
    """Verify signature, schema, revocation, idle TTL, and absolute TTL."""
    if not isinstance(token, str) or not token or len(token) > _MAX_COOKIE_LENGTH:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    body, sig_b64 = parts
    if not body or not sig_b64:
        return None
    try:
        key = _derive_key(secret)
        body_bytes = body.encode("ascii")
    except (ValueError, UnicodeEncodeError):
        return None
    expected_sig = hmac.new(key, body_bytes, hashlib.sha256).digest()
    supplied_sig = _b64url_decode(sig_b64)
    if supplied_sig is None or not hmac.compare_digest(supplied_sig, expected_sig):
        return None
    raw = _b64url_decode(body)
    if raw is None:
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("v") != _SESSION_VERSION:
        return None

    sid = payload.get("sid")
    eid = payload.get("eid")
    cid = payload.get("cid")
    pid = payload.get("pid")
    bid = payload.get("bid")
    ct = payload.get("ct")
    am = payload.get("am")
    at = payload.get("at")
    iat = payload.get("iat")
    iexp = payload.get("iexp")
    aexp = payload.get("aexp")

    if not isinstance(sid, str) or len(sid) < 16 or len(sid) > 128:
        return None
    for int_val in (eid, cid, bid, at, iat, iexp, aexp):
        if isinstance(int_val, bool) or not isinstance(int_val, int):
            return None
    if eid <= 0 or cid <= 0 or bid <= 0:
        return None
    if not isinstance(pid, str) or not pid.startswith("prin_"):
        return None
    if not isinstance(ct, str) or not ct or not isinstance(am, str) or not am:
        return None

    current = int(time.time()) if now is None else int(now)
    if iexp > aexp:
        return None
    if current >= aexp or current >= iexp:
        return None
    if at > current + _CLOCK_SKEW_SECONDS or iat > current + _CLOCK_SKEW_SECONDS:
        return None
    if revocations is not None and revocations.is_revoked(sid, now=current):
        return None

    return DecisionSessionData(
        session_id=sid,
        employee_id=eid,
        company_id=cid,
        principal_id=pid,
        binding_id=bid,
        channel_type=ct,
        auth_method=am,
        auth_time=at,
        issued_at=iat,
        idle_expires_at=iexp,
        absolute_expires_at=aexp,
    )


def is_within_reauth_window(
    data: DecisionSessionData,
    *,
    reauth_window_seconds: int,
    now: int | None = None,
) -> bool:
    """Return True iff the human completed interactive IdP auth within the window."""
    current = int(time.time()) if now is None else int(now)
    if data.auth_time > current + _CLOCK_SKEW_SECONDS:
        return False
    return (current - data.auth_time) <= int(reauth_window_seconds)


def decision_session_cookie_kwargs(
    *,
    max_age: int,
    secure: bool = True,
) -> dict[str, Any]:
    """Return Starlette ``set_cookie`` kwargs for ``ajaimgr_hub_decision_session``."""
    return {
        "path": DECISION_SESSION_COOKIE_PATH,
        "httponly": True,
        "secure": bool(secure),
        "samesite": "lax",
        "max_age": max(1, int(max_age)),
    }
