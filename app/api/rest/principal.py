"""Trusted principal adapters for the governance surfaces.

Two identity sources share this module and nothing else:

* **B1 (client governance surface)**: the existing internal token plus the
  verified employee header consumed by :func:`app.api.deps.get_principal`
  (:func:`resolve_actor_from_headers`).  Its behaviour is frozen; the B1
  ``/mcp`` face keeps using it unchanged (Issue #110 only parameterised the
  resolution step in ``app/api/mcp/server.py`` so #112 can inject the
  Nextcloud resolver).
* **Nextcloud credentials (ADR-011 §3.1, Issue #110)**: the caller's own
  Nextcloud credential (``Authorization`` header value) is re-verified against
  the upstream through the #109 adapter (:func:`resolve_actor_from_nextcloud`),
  the returned ``uid`` is resolved through the existing channel-binding table
  (:func:`app.identity.channel_routing.resolve_principal` with
  ``channel_type="nextcloud"``), and the resolved employee is projected into a
  :class:`GovernancePrincipal`.  This entry is a library surface for #112 (B2
  governed face) and #114 (trusted decision page); it is not wired to any
  endpoint by this issue.

Shared invariants (both sources):

* a model/tool argument can never name a principal, owner, approver, role or
  priority — identity comes only from verified credentials plus the directory;
* the resolver re-reads the directory (roles, permissions, account status) so
  a disabled or unbound employee fails closed even if an earlier step accepted
  it.

Nextcloud-specific invariants (ADR-011 §3.1 / §3.10):

* credentials live only on the call stack: they are never logged, audited,
  persisted or returned; upstream response cookies and other headers never
  enter the principal, the audit or any log (the adapter's
  ``IdentityVerification`` carries only ``uid`` and the verification time);
* ``uid`` matches the binding's ``external_user_id`` **exactly** (database
  text equality, no case folding — case-variant upstream behaviour is
  unmeasured, W3-38 §3.2);
* every rejection is externally indistinguishable: one exception type
  (:class:`app.api.errors.AuthError`, 401 ``unauthorized``) and one static
  message for credential-verification failure, invalid credentials, unbound,
  revoked, unverified, employee-inactive, company-mismatch and ambiguous
  bindings alike; the concrete cause goes only into the existing
  ``channel_identity.rejected`` audit (identity as salted hash, 60 s dedupe
  window, reuse of :func:`app.identity.channel_routing.record_rejection_audit`).
  Missing configuration fails closed separately as 503 (same shape as the B1
  unconfigured-token behaviour) — it is a deployment condition, not a
  caller-visible identity property;
* verification is never retried (the #109 adapter already guarantees this);
  the recheck-result cache is the one provided by #109 — no second cache layer
  is added here;
* ``identity_assurance`` stays inside the frozen enum: Bearer credentials map
  to ``verified_signed_token``, Basic/application passwords map to
  ``verified_session``.  ``verified_signed_token`` means here only "holder
  token re-verified by the upstream" — the upstream access token is an opaque
  string and no signature is ever verified locally (ADR-011 §3.1 item 4,
  owner-confirmed 2026-12-19).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NoReturn, Protocol

from sqlalchemy.orm import Session

from app.api.deps import get_principal
from app.api.errors import AuthError, ServiceUnavailableError
from app.audit.service import record_event
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.identity.authorization import Principal
from app.identity.channel_routing import (
    ChannelIdentityRejectedError,
    hash_channel_identity,
    record_rejection_audit,
    resolve_principal,
)
from app.integrations.nextcloud import (
    IdentityVerification,
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudMcpAdapter,
    NextcloudUpstreamError,
    config_from_env,
)

__all__ = [
    "NEXTCLOUD_CHANNEL_TYPE",
    "NEXTCLOUD_RESOLVED_AUDIT_ACTION",
    "NextcloudIdentityVerifier",
    "TrustedActor",
    "actor_from_identity",
    "actor_from_nextcloud_identity",
    "assurance_for_scheme",
    "nextcloud_adapter_from_env",
    "resolve_actor_from_headers",
    "resolve_actor_from_nextcloud",
]


@dataclass(frozen=True)
class TrustedActor:
    """The verified human identity plus its governance projection."""

    identity: Principal
    governance: GovernancePrincipal

    @property
    def principal_id(self) -> str:
        return self.governance.principal_id

    @property
    def employee_id(self) -> int:
        return self.identity.employee_id


def actor_from_identity(session: Session, identity: Principal) -> TrustedActor:
    """Re-read the employee directory and return a trusted governance actor.

    ``get_principal`` has already validated the internal token and the employee
    header; this second read is deliberate defence in depth (a disabled or
    unbound employee fails closed even if the caller resolved it earlier).
    """
    governance = resolve_employee_principal(
        session,
        employee_id=identity.employee_id,
        identity_assurance="verified_session",
        principal_type="person",
    )
    governance.require_active()
    return TrustedActor(identity=identity, governance=governance)


def resolve_actor_from_headers(
    session: Session,
    *,
    authorization: str | None,
    employee_header: str | None,
) -> TrustedActor:
    """MCP counterpart of the FastAPI dependency.

    ``get_principal`` is reused as a plain function so the token comparison,
    header parsing and active-employee check are exactly the same code path as
    every existing REST endpoint.  It raises the existing ``ApiError`` subclasses
    (401/403/503), which the MCP adapter maps to stable tool errors.
    """
    identity = get_principal(
        session=session,
        authorization=authorization,
        x_employee_id=employee_header,
    )
    return actor_from_identity(session, identity)


# ---------------------------------------------------------------------------
# Nextcloud credential identity source (ADR-011 §3.1, Issue #110)
# ---------------------------------------------------------------------------

#: Channel type recorded in ``employee_channel_bindings`` for Nextcloud
#: identities.  The column is free text and the admin binding page accepts it
#: as-is, so binding a Nextcloud login needs no code or migration.
NEXTCLOUD_CHANNEL_TYPE = "nextcloud"

#: Success-path audit action (rejection audit stays ``channel_identity.rejected``).
#: The event is appended in the caller's transaction; it names the resolved
#: employee and never the uid in plaintext (salted hash only) nor any credential.
NEXTCLOUD_RESOLVED_AUDIT_ACTION = "channel_identity.resolved"

#: ``identity_assurance`` mapping by credential scheme (ADR-011 §3.1 item 4).
#: Frozen enum values only; ``verified_signed_token`` here means "holder token
#: re-verified by the upstream" — no local signature verification exists.
_ASSURANCE_BY_SCHEME = {
    "Bearer": "verified_signed_token",
    "Basic": "verified_session",
}

#: Audit-only internal rejection reasons used when the failure happens before a
#: uid exists (binding rejections keep the ``channel_routing`` reasons).  They
#: never leave the audit ``details``; the external error is always the same.
_REASON_CREDENTIALS_INVALID = "credentials_invalid"
_REASON_VERIFICATION_FAILED = "verification_failed"


def assurance_for_scheme(scheme: str) -> str:
    """Map a credential scheme to the frozen ``identity_assurance`` value.

    ``Bearer`` (OAuth access token re-verified upstream) →
    ``verified_signed_token``; ``Basic`` (account password / application
    password) → ``verified_session``.  Anything else fails closed — the
    credentials object already restricts schemes to this pair, so an unknown
    scheme can only be a programming error.
    """
    assurance = _ASSURANCE_BY_SCHEME.get(scheme)
    if assurance is None:
        raise ValueError("credentials_scheme_invalid")
    return assurance


class NextcloudIdentityVerifier(Protocol):
    """The adapter surface the Nextcloud entry needs (dependency injection seam).

    :class:`~app.integrations.nextcloud.NextcloudMcpAdapter` satisfies it;
    tests substitute an in-process stub so no real network request is ever
    made.  Verification must not retry (the #109 adapter guarantees this).
    """

    async def verify_identity(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
    ) -> IdentityVerification:
        """Re-verify the credentials against the upstream and return the uid."""
        ...


def nextcloud_adapter_from_env() -> NextcloudMcpAdapter:
    """Build the environment-configured adapter (call time, never import time).

    Reading the configuration lazily keeps the B1 path (and application start)
    unaffected when ``AJAIMGR_NEXTCLOUD_UPSTREAM_URL`` is unset: the Nextcloud
    entry simply fails closed at request time with 503 instead.  No cache is
    wired here — the recheck cache is #109's :class:`~.recheck_cache.RecheckCache`
    and long-lived callers (#112) construct and share their own adapter.
    """
    return NextcloudMcpAdapter(config_from_env())


def _reject_nextcloud_identity(
    session: Session,
    *,
    reason: str,
) -> NoReturn:
    """Record ``channel_identity.rejected`` (no uid exists yet), then raise 401.

    Used for failures that happen **before** a uid is known (invalid
    credentials, failed upstream verification): the rejection is recorded via
    the shared committed, deduped audit path with an empty external id — the
    salted hash of the empty id marks "identity unknown at rejection time" —
    so unauthenticated traffic cannot amplify the append-only audit table
    beyond the 60 s dedupe window.  Binding rejections (a uid **is** known)
    skip this helper: :func:`resolve_principal` has already audited them.

    The raised error is always the same :class:`AuthError` (401, one static
    message); ``reason`` exists only in the audit details.
    """
    record_rejection_audit(
        session,
        channel_type=NEXTCLOUD_CHANNEL_TYPE,
        external_user_id="",
        reason=reason,
    )
    raise AuthError() from None


def actor_from_nextcloud_identity(
    session: Session,
    *,
    uid: str,
    scheme: str,
    expected_company_id: int | None = None,
) -> TrustedActor:
    """Resolve an already-verified uid into a trusted governance actor (sync).

    Used by :func:`resolve_actor_from_nextcloud`; also usable directly when a
    caller already holds a verification result (the verification itself is the
    only asynchronous step).  ``uid`` must come from an upstream verification —
    never from a tool argument, request body or query parameter.

    Rejection contract: binding failures (unbound / revoked / unverified /
    employee inactive / company mismatch / ambiguous) raise the one uniform
    :class:`AuthError`; the concrete reason is audited by
    :func:`resolve_principal` in the same transaction (salted hash only).
    """
    if not isinstance(uid, str) or not uid.strip():
        # A verification result without a usable uid cannot authenticate
        # anyone; treat it like a failed verification (audited, uniform 401).
        _reject_nextcloud_identity(session, reason=_REASON_VERIFICATION_FAILED)
    try:
        principal = resolve_principal(
            session,
            channel_type=NEXTCLOUD_CHANNEL_TYPE,
            external_user_id=uid,
            expected_company_id=expected_company_id,
        )
    except ChannelIdentityRejectedError:
        # The rejection audit (reason, salted hash, dedupe) was already
        # written and committed inside resolve_principal; re-raise the one
        # uniform external error, dropping any distinguishing detail.
        raise AuthError() from None
    governance = resolve_employee_principal(
        session,
        employee_id=principal.employee_id,
        identity_assurance=assurance_for_scheme(scheme),
        principal_type="person",
    )
    governance.require_active()
    _record_resolution_audit(session, uid=uid, governance=governance)
    return TrustedActor(identity=principal, governance=governance)


def _record_resolution_audit(
    session: Session,
    *,
    uid: str,
    governance: GovernancePrincipal,
) -> None:
    """Append the success-path audit event (caller's transaction commits it).

    ``actor_id`` is the verified employee; the channel identity appears only
    as a salted hash (or is omitted when no salt is configured) — never the
    uid in plaintext, and never any credential material.
    """
    uid_hash = hash_channel_identity(NEXTCLOUD_CHANNEL_TYPE, uid)
    details: dict[str, str] = {"channel_type": NEXTCLOUD_CHANNEL_TYPE}
    if uid_hash is not None:
        details["external_user_id_hash"] = uid_hash
    record_event(
        session,
        actor_id=governance.employee_id,
        action=NEXTCLOUD_RESOLVED_AUDIT_ACTION,
        resource_type="channel_identity",
        resource_id=governance.principal_id,
        request_id=None,
        details=details,
    )


async def resolve_actor_from_nextcloud(
    session: Session,
    *,
    authorization: str | None,
    adapter: NextcloudIdentityVerifier | None = None,
    client_addr: str | None = None,
    forwarded_for: str | None = None,
    expected_company_id: int | None = None,
) -> TrustedActor:
    """Verify Nextcloud credentials upstream, then resolve the bound principal.

    The asynchronous entry point behind the Nextcloud identity source
    (ADR-011 §3.1).  Steps, in order, all fail closed:

    1. parse the raw ``Authorization`` header value into credentials (invalid
       scheme/value → uniform 401, audited as ``credentials_invalid``);
    2. re-verify them against the upstream through the injected adapter — one
       lightweight MCP call, no retry, no second cache (:class:`AuthError`
       uniform 401, audited as ``verification_failed``);
    3. resolve ``(channel_type="nextcloud", external_user_id=<uid>)`` through
       the existing binding table and directory, recording the success audit.

    ``adapter`` defaults to a fresh environment-configured adapter
    (:func:`nextcloud_adapter_from_env`); a missing/invalid configuration
    raises the B1 503 shape (:class:`ServiceUnavailableError`) so the
    deployment condition stays distinct from identity rejections and the B1
    path keeps running.  Tests must inject a stub adapter — this module never
    issues a real network request itself.

    ``client_addr`` / ``forwarded_for`` are forwarded to the adapter so the
    upstream attributes throttling to the real client (ADR-011 §3.1 item 6).
    Credentials and upstream response headers/cookies are confined to the
    adapter call: nothing from them reaches the return value, the audit or
    any log.
    """
    if adapter is None:
        try:
            adapter = nextcloud_adapter_from_env()
        except NextcloudConfigError:
            # Fail closed: no upstream configured.  503 (deployment
            # condition), not the uniform identity rejection — matching the
            # B1 behaviour for an unconfigured internal token.
            raise ServiceUnavailableError() from None
    try:
        credentials = NextcloudCredentials.from_authorization_header(
            authorization if isinstance(authorization, str) else ""
        )
    except ValueError:
        _reject_nextcloud_identity(session, reason=_REASON_CREDENTIALS_INVALID)
    try:
        verification = await adapter.verify_identity(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
        )
    except NextcloudConfigError:
        # A lazily configured adapter can still surface a missing/invalid
        # configuration at verification time: fail closed with 503, same as
        # the construction-time branch above.
        raise ServiceUnavailableError() from None
    except NextcloudUpstreamError:
        # Any upstream-side failure of the recheck (401/403/5xx/timeout/bad
        # response/missing identity header) is one indistinguishable
        # identity rejection.  Not retried (ADR-011 §3.1 item 6); the adapter
        # has already invalidated its cache entry for these credentials.
        _reject_nextcloud_identity(session, reason=_REASON_VERIFICATION_FAILED)
    return actor_from_nextcloud_identity(
        session,
        uid=verification.uid,
        scheme=credentials.scheme,
        expected_company_id=expected_company_id,
    )
