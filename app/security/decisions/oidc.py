"""Standard OIDC / Enterprise IdP PKCE S256 client + pluggable verifier (Issue #174).

Supports Scheme A:
* Standard OIDC Authorization Code + PKCE ``S256`` + ``state`` + ``nonce``;
* Optional ``prompt=login`` & ``max_age=0`` when forcing interactive re-auth
  for the 5-minute high-risk decision window;
* Pluggable :class:`HumanIdentityVerifier` protocol so production deployments
  use :class:`StandardOidcVerifier` while local/CI tests can inject a
  deterministic verifier without external network or Nextcloud dependencies.
* Zero persistence or logging of authorization codes, PKCE verifiers, access
  tokens, ID tokens, or refresh tokens (refresh tokens are immediately discarded).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx2

from app.security.decisions.config import HubDecisionSettings

__all__ = [
    "CODE_CHALLENGE_METHOD",
    "MAX_OIDC_RESPONSE_BYTES",
    "OIDC_IDENTITY_METHOD",
    "HumanIdentityVerificationError",
    "HumanIdentityVerifier",
    "OidcVerifiedIdentity",
    "StandardOidcVerifier",
    "build_oidc_authorization_url",
    "code_challenge_s256",
    "generate_code_verifier",
    "generate_nonce",
]

CODE_CHALLENGE_METHOD = "S256"
OIDC_IDENTITY_METHOD = "oidc_pkce_s256"
MAX_OIDC_RESPONSE_BYTES = 64 * 1024
_MAX_TOKEN_LENGTH = 16384
_CLOCK_SKEW_SECONDS = 5


class HumanIdentityVerificationError(Exception):
    """Stable internal error code for OIDC/IdP verification failures (zero secrets)."""

    def __init__(self, code: str = "identity_verification_failed", *, transient: bool = False) -> None:
        self.code = code
        self.transient = transient
        super().__init__(code)


@dataclass(frozen=True)
class OidcVerifiedIdentity:
    """Verified human identity returned by an OIDC / Enterprise IdP verifier."""

    issuer: str
    subject: str
    auth_time: int
    method: str = OIDC_IDENTITY_METHOD


class HumanIdentityVerifier(Protocol):
    """Pluggable verifier protocol for OIDC / local / CI human authentication."""

    async def verify_callback(
        self,
        *,
        settings: HubDecisionSettings,
        code: str,
        code_verifier: str,
        expected_nonce: str,
        redirect_uri: str,
        flow_started_at: int,
        force_reauth: bool = False,
        now: int | None = None,
    ) -> OidcVerifiedIdentity: ...


def generate_code_verifier() -> str:
    verifier = secrets.token_urlsafe(64)
    if not (43 <= len(verifier) <= 128):
        raise RuntimeError("pkce verifier length out of range")
    return verifier


def generate_nonce() -> str:
    return secrets.token_urlsafe(32)


def code_challenge_s256(verifier: str) -> str:
    if not isinstance(verifier, str) or not (43 <= len(verifier) <= 128):
        raise ValueError("invalid code verifier")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_oidc_authorization_url(
    settings: HubDecisionSettings,
    *,
    state: str,
    nonce: str,
    code_challenge: str,
    force_reauth: bool = False,
) -> str:
    """Build OIDC authorization endpoint URL (``response_type=code``, PKCE ``S256``)."""
    if not state or not nonce or not code_challenge:
        raise ValueError("state, nonce, and code_challenge are required")
    parts = urlsplit(settings.oidc_authorize_url)
    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    params.update(
        {
            "response_type": "code",
            "client_id": settings.oidc_client_id,
            "redirect_uri": settings.oidc_redirect_uri,
            "scope": settings.oidc_scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": CODE_CHALLENGE_METHOD,
        }
    )
    if force_reauth:
        params["prompt"] = "login"
        params["max_age"] = "0"
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment)
    )


def _decode_jwt_payload(id_token: str) -> dict[str, Any]:
    """Decode the JWT payload segment for server-to-server TLS-authenticated IdP responses."""
    if not isinstance(id_token, str) or len(id_token) > _MAX_TOKEN_LENGTH:
        raise HumanIdentityVerificationError("id_token_invalid")
    segments = id_token.split(".")
    if len(segments) != 3 or not all(segments):
        raise HumanIdentityVerificationError("id_token_invalid")
    payload_b64 = segments[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise HumanIdentityVerificationError("id_token_invalid") from None
    if not isinstance(parsed, dict):
        raise HumanIdentityVerificationError("id_token_invalid")
    return parsed


def _audience_matches(aud: Any, client_id: str) -> bool:
    if isinstance(aud, str):
        return hmac.compare_digest(aud, client_id)
    if isinstance(aud, list) and all(isinstance(item, str) for item in aud):
        return any(hmac.compare_digest(item, client_id) for item in aud)
    return False


class StandardOidcVerifier:
    """Standard OIDC Authorization Code + PKCE S256 verifier over direct HTTPS.

    Per OIDC Core ID Token Validation, direct server-to-server TLS communication with the
    configured ``token_url`` (and optional ``userinfo_url``) authenticates the
    token response from the IdP without trusting browser-supplied assertions.
    """

    def __init__(self, *, transport: httpx2.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def verify_callback(
        self,
        *,
        settings: HubDecisionSettings,
        code: str,
        code_verifier: str,
        expected_nonce: str,
        redirect_uri: str,
        flow_started_at: int,
        force_reauth: bool = False,
        now: int | None = None,
    ) -> OidcVerifiedIdentity:
        if (
            not isinstance(code, str)
            or not code
            or len(code) > 4096
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in code)
        ):
            raise HumanIdentityVerificationError("authorization_code_invalid")
        if not isinstance(code_verifier, str) or not (43 <= len(code_verifier) <= 128):
            raise HumanIdentityVerificationError("code_verifier_invalid")
        if not isinstance(expected_nonce, str) or not expected_nonce:
            raise HumanIdentityVerificationError("nonce_invalid")

        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": settings.oidc_client_id,
            "code_verifier": code_verifier,
        }
        if settings.oidc_client_secret:
            form["client_secret"] = settings.oidc_client_secret

        client_kwargs: dict[str, Any] = {
            "trust_env": False,
            "follow_redirects": False,
            "timeout": settings.token_timeout_seconds,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx2.AsyncClient(**client_kwargs) as client:
                response = await client.post(
                    settings.oidc_token_url,
                    data=form,
                    headers={"Accept": "application/json"},
                )
        except httpx2.HTTPError:
            raise HumanIdentityVerificationError(
                "token_endpoint_unreachable", transient=True
            ) from None
        except Exception:  # noqa: BLE001
            raise HumanIdentityVerificationError(
                "token_endpoint_unreachable", transient=True
            ) from None

        if response.status_code != 200:
            raise HumanIdentityVerificationError("token_exchange_rejected")
        raw = response.content
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_OIDC_RESPONSE_BYTES:
            raise HumanIdentityVerificationError("token_response_too_large")
        try:
            token_payload = json.loads(bytes(raw))
        except (ValueError, UnicodeDecodeError):
            raise HumanIdentityVerificationError("token_response_invalid") from None
        if not isinstance(token_payload, dict):
            raise HumanIdentityVerificationError("token_response_invalid")

        id_token = token_payload.get("id_token")
        access_token = token_payload.get("access_token")
        token_type = token_payload.get("token_type")
        if not isinstance(id_token, str) or not id_token.strip():
            raise HumanIdentityVerificationError("id_token_missing")

        claims = _decode_jwt_payload(id_token)
        current = int(time.time()) if now is None else int(now)

        iss = claims.get("iss")
        if not isinstance(iss, str) or iss.rstrip("/") != settings.oidc_issuer.rstrip("/"):
            raise HumanIdentityVerificationError("issuer_mismatch")
        if not _audience_matches(claims.get("aud"), settings.oidc_client_id):
            raise HumanIdentityVerificationError("audience_mismatch")
        if isinstance(claims.get("aud"), list) and len(claims["aud"]) > 1:
            azp = claims.get("azp")
            if not isinstance(azp, str) or not hmac.compare_digest(azp, settings.oidc_client_id):
                raise HumanIdentityVerificationError("azp_mismatch")

        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, int) or exp <= current:
            raise HumanIdentityVerificationError("id_token_expired")
        nbf = claims.get("nbf")
        if nbf is not None:
            if isinstance(nbf, bool) or not isinstance(nbf, int) or nbf > current + _CLOCK_SKEW_SECONDS:
                raise HumanIdentityVerificationError("id_token_not_yet_valid")

        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
            raise HumanIdentityVerificationError("nonce_mismatch")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip() or len(sub) > 255:
            raise HumanIdentityVerificationError("subject_invalid")
        sub = sub.strip()

        raw_auth_time = claims.get("auth_time")
        if raw_auth_time is None:
            if force_reauth:
                raise HumanIdentityVerificationError("auth_time_missing")
            raw_iat = claims.get("iat")
            if isinstance(raw_iat, bool) or not isinstance(raw_iat, int):
                raise HumanIdentityVerificationError("auth_time_missing")
            auth_time = raw_iat
        else:
            if isinstance(raw_auth_time, bool) or not isinstance(raw_auth_time, int):
                raise HumanIdentityVerificationError("auth_time_invalid")
            auth_time = raw_auth_time

        if auth_time > current + _CLOCK_SKEW_SECONDS:
            raise HumanIdentityVerificationError("auth_time_invalid")
        if force_reauth and auth_time < flow_started_at - _CLOCK_SKEW_SECONDS:
            raise HumanIdentityVerificationError("reauth_not_fresh")

        # Optional userinfo cross-check when configured.
        if settings.oidc_userinfo_url is not None:
            if (
                not isinstance(access_token, str)
                or not access_token.strip()
                or len(access_token) > _MAX_TOKEN_LENGTH
                or not isinstance(token_type, str)
                or token_type.strip().lower() != "bearer"
            ):
                raise HumanIdentityVerificationError("access_token_invalid")
            try:
                async with httpx2.AsyncClient(**client_kwargs) as client:
                    ui_resp = await client.get(
                        settings.oidc_userinfo_url,
                        headers={
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "application/json",
                        },
                    )
            except httpx2.HTTPError:
                raise HumanIdentityVerificationError(
                    "userinfo_endpoint_unreachable", transient=True
                ) from None
            except Exception:  # noqa: BLE001
                raise HumanIdentityVerificationError(
                    "userinfo_endpoint_unreachable", transient=True
                ) from None
            if ui_resp.status_code != 200:
                raise HumanIdentityVerificationError("userinfo_rejected")
            ui_raw = ui_resp.content
            if not isinstance(ui_raw, (bytes, bytearray)) or len(ui_raw) > MAX_OIDC_RESPONSE_BYTES:
                raise HumanIdentityVerificationError("userinfo_too_large")
            try:
                ui_payload = json.loads(bytes(ui_raw))
            except (ValueError, UnicodeDecodeError):
                raise HumanIdentityVerificationError("userinfo_invalid") from None
            if not isinstance(ui_payload, dict) or ui_payload.get("sub") != sub:
                raise HumanIdentityVerificationError("userinfo_subject_mismatch")

        return OidcVerifiedIdentity(
            issuer=settings.oidc_issuer,
            subject=sub,
            auth_time=auth_time,
            method=OIDC_IDENTITY_METHOD,
        )
