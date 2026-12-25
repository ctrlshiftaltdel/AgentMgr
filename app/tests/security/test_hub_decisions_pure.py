"""Pure unit tests for independent Hub decision config, session, OIDC, and binding dispatch (Issue #174)."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import httpx2
import pytest

from app.security.approval.identity import parse_channel_identity_ref
from app.security.approval.session import (
    create_session_token as create_legacy_governance_session,
)
from app.security.decisions.config import (
    HubDecisionConfigError,
    hub_decision_settings_from_env,
)
from app.security.decisions.identity import (
    hub_channel_identity_ref_for_binding,
    parse_hub_channel_identity_ref,
)
from app.security.decisions.oidc import (
    HumanIdentityVerificationError,
    StandardOidcVerifier,
    build_oidc_authorization_url,
    code_challenge_s256,
    generate_code_verifier,
)
from app.security.decisions.session import (
    DECISION_SESSION_COOKIE_PATH,
    SessionRevocationStore,
    create_decision_session_token,
    decision_session_cookie_kwargs,
    is_within_reauth_window,
    refresh_decision_session_token,
    verify_decision_session_token,
)
from app.tasks.errors import ConfirmationError
from app.tasks.service import _resolve_web_binding_channel_domain

TEST_SECRET = "s" * 40


def _valid_env() -> dict[str, str]:
    return {
        "AJAIMGR_HUB_DECISION_OIDC_ISSUER": "https://idp.example.test",
        "AJAIMGR_HUB_DECISION_OIDC_AUTHORIZE_URL": "https://idp.example.test/authorize",
        "AJAIMGR_HUB_DECISION_OIDC_TOKEN_URL": "https://idp.example.test/token",
        "AJAIMGR_HUB_DECISION_OIDC_USERINFO_URL": "https://idp.example.test/userinfo",
        "AJAIMGR_HUB_DECISION_OIDC_CLIENT_ID": "hub-decision-client",
        "AJAIMGR_HUB_DECISION_OIDC_REDIRECT_URI": "https://hub.example.test/decisions/auth/callback",
        "AJAIMGR_HUB_DECISION_SESSION_SECRET": TEST_SECRET,
    }


def _fake_jwt(claims: dict) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    body = (
        base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8"))
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{body}.sig"


def test_config_validation_enforces_scheme_a_bounds() -> None:
    cfg = hub_decision_settings_from_env(_valid_env())
    assert cfg.idle_ttl_seconds == 900
    assert cfg.absolute_ttl_seconds == 1800
    assert cfg.reauth_window_seconds == 300
    assert cfg.channel_type == "oidc"
    assert cfg.cookie_secure is True

    # Reject legacy callback path.
    bad_redirect = {
        **_valid_env(),
        "AJAIMGR_HUB_DECISION_OIDC_REDIRECT_URI": "https://hub.example.test/admin/governance/oauth/callback",
    }
    with pytest.raises(HubDecisionConfigError):
        hub_decision_settings_from_env(bad_redirect)

    # Reject offline_access scope.
    bad_scope = {**_valid_env(), "AJAIMGR_HUB_DECISION_OIDC_SCOPE": "openid offline_access"}
    with pytest.raises(HubDecisionConfigError):
        hub_decision_settings_from_env(bad_scope)

    # Reject nextcloud as Hub human IdP channel type.
    bad_channel = {**_valid_env(), "AJAIMGR_HUB_DECISION_CHANNEL_TYPE": "nextcloud"}
    with pytest.raises(HubDecisionConfigError):
        hub_decision_settings_from_env(bad_channel)

    # Reject TTLs above policy caps (idle > 900, absolute > 1800, reauth > 300).
    for key, val in (
        ("AJAIMGR_HUB_DECISION_IDLE_TTL_SECONDS", "901"),
        ("AJAIMGR_HUB_DECISION_ABSOLUTE_TTL_SECONDS", "1801"),
        ("AJAIMGR_HUB_DECISION_REAUTH_WINDOW_SECONDS", "301"),
        ("AJAIMGR_HUB_DECISION_COOKIE_SECURE", "false"),
        ("AJAIMGR_HUB_DECISION_SESSION_SECRET", "short"),
    ):
        with pytest.raises(HubDecisionConfigError):
            hub_decision_settings_from_env({**_valid_env(), key: val})


def test_session_idle_absolute_reauth_revocation_and_domain_isolation() -> None:
    secret = TEST_SECRET.encode("utf-8")
    t0 = 1_700_000_000
    token, data = create_decision_session_token(
        secret,
        employee_id=7,
        company_id=2,
        principal_id="prin_emp_7",
        binding_id=42,
        channel_type="oidc",
        auth_method="oidc_pkce_s256",
        auth_time=t0,
        idle_ttl_seconds=900,
        absolute_ttl_seconds=1800,
        now=t0,
    )
    cookie_opts = decision_session_cookie_kwargs(max_age=1800)
    assert cookie_opts["path"] == DECISION_SESSION_COOKIE_PATH == "/decisions"
    assert cookie_opts["httponly"] is True
    assert cookie_opts["secure"] is True
    assert cookie_opts["samesite"] == "lax"

    # Valid within 5m re-auth window.
    verified = verify_decision_session_token(secret, token, now=t0 + 299)
    assert verified is not None
    assert is_within_reauth_window(verified, reauth_window_seconds=300, now=t0 + 299) is True
    # Outside 5m re-auth window (still within 15m idle TTL).
    assert is_within_reauth_window(verified, reauth_window_seconds=300, now=t0 + 301) is False

    # Idle expiry at +900s.
    assert verify_decision_session_token(secret, token, now=t0 + 900) is None

    # Sliding refresh at +800s extends idle_exp but NEVER auth_time or abs_exp.
    refreshed_token, refreshed_data = refresh_decision_session_token(
        secret, data, idle_ttl_seconds=900, now=t0 + 800
    )
    assert refreshed_data.auth_time == t0
    assert refreshed_data.absolute_expires_at == t0 + 1800
    assert refreshed_data.idle_expires_at == t0 + 1700
    assert verify_decision_session_token(secret, refreshed_token, now=t0 + 1699) is not None
    # Hard absolute ceiling at +1800s even after another refresh at +1600s.
    refreshed2, refreshed2_data = refresh_decision_session_token(
        secret, refreshed_data, idle_ttl_seconds=900, now=t0 + 1600
    )
    assert refreshed2_data.idle_expires_at == t0 + 1800
    assert verify_decision_session_token(secret, refreshed2, now=t0 + 1800) is None

    # Revocation store immediately invalidates session.
    revocations = SessionRevocationStore()
    revocations.revoke(data.session_id, expires_at=data.absolute_expires_at, now=t0 + 10)
    assert (
        verify_decision_session_token(secret, token, now=t0 + 11, revocations=revocations)
        is None
    )

    # Cross-domain isolation: legacy /admin/governance token signed with SAME secret is rejected.
    legacy_token = create_legacy_governance_session(
        TEST_SECRET,
        employee_id=7,
        principal_id="prin_emp_7",
        binding_id=42,
        ttl_seconds=900,
    )
    assert verify_decision_session_token(secret, legacy_token, now=t0 + 10) is None


def test_channel_identity_ref_domain_disjointness() -> None:
    hub_ref = hub_channel_identity_ref_for_binding(19)
    assert hub_ref == "chan_hub_19"
    assert parse_hub_channel_identity_ref(hub_ref) == 19
    # Legacy Nextcloud parser MUST reject chan_hub_* and Hub parser MUST reject chan_nc_*.
    assert parse_channel_identity_ref(hub_ref) is None
    assert parse_hub_channel_identity_ref("chan_nc_19") is None


def test_oidc_authorize_url_includes_pkce_nonce_and_reauth_params() -> None:
    cfg = hub_decision_settings_from_env(_valid_env())
    verifier = generate_code_verifier()
    challenge = code_challenge_s256(verifier)
    normal_url = build_oidc_authorization_url(
        cfg, state="st_1", nonce="nn_1", code_challenge=challenge, force_reauth=False
    )
    assert "code_challenge_method=S256" in normal_url
    assert "nonce=nn_1" in normal_url
    assert "offline_access" not in normal_url
    assert "prompt=login" not in normal_url

    reauth_url = build_oidc_authorization_url(
        cfg, state="st_2", nonce="nn_2", code_challenge=challenge, force_reauth=True
    )
    assert "prompt=login" in reauth_url
    assert "max_age=0" in reauth_url


@pytest.mark.anyio
async def test_standard_oidc_verifier_positive_and_negative() -> None:
    cfg = hub_decision_settings_from_env(_valid_env())
    now = 1_700_000_100
    verifier_str = generate_code_verifier()

    def _make_transport(id_claims: dict, userinfo_sub: str = "sub-human-1") -> httpx2.MockTransport:
        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == cfg.oidc_token_url:
                return httpx2.Response(
                    200,
                    json={
                        "access_token": "at_ephemeral",
                        "token_type": "Bearer",
                        "id_token": _fake_jwt(id_claims),
                        "refresh_token": "rt_must_be_discarded",
                    },
                )
            if str(request.url) == cfg.oidc_userinfo_url:
                return httpx2.Response(200, json={"sub": userinfo_sub})
            return httpx2.Response(404)

        return httpx2.MockTransport(handler)

    valid_claims = {
        "iss": cfg.oidc_issuer,
        "aud": cfg.oidc_client_id,
        "sub": "sub-human-1",
        "nonce": "nonce_ok",
        "iat": now - 5,
        "auth_time": now - 2,
        "exp": now + 300,
    }
    oidc = StandardOidcVerifier(transport=_make_transport(valid_claims))
    identity = await oidc.verify_callback(
        settings=cfg,
        code="code_123",
        code_verifier=verifier_str,
        expected_nonce="nonce_ok",
        redirect_uri=cfg.oidc_redirect_uri,
        flow_started_at=now - 10,
        force_reauth=True,
        now=now,
    )
    assert identity.subject == "sub-human-1"
    assert identity.auth_time == now - 2

    # Nonce mismatch fails closed.
    with pytest.raises(HumanIdentityVerificationError) as exc:
        await oidc.verify_callback(
            settings=cfg,
            code="code_123",
            code_verifier=verifier_str,
            expected_nonce="wrong_nonce",
            redirect_uri=cfg.oidc_redirect_uri,
            flow_started_at=now - 10,
            now=now,
        )
    assert exc.value.code == "nonce_mismatch"

    # Stale auth_time on force_reauth fails closed.
    stale_oidc = StandardOidcVerifier(
        transport=_make_transport({**valid_claims, "auth_time": now - 600})
    )
    with pytest.raises(HumanIdentityVerificationError) as exc2:
        await stale_oidc.verify_callback(
            settings=cfg,
            code="code_123",
            code_verifier=verifier_str,
            expected_nonce="nonce_ok",
            redirect_uri=cfg.oidc_redirect_uri,
            flow_started_at=now - 10,
            force_reauth=True,
            now=now,
        )
    assert exc2.value.code == "reauth_not_fresh"

    # Userinfo subject mismatch fails closed.
    mismatch_oidc = StandardOidcVerifier(
        transport=_make_transport(valid_claims, userinfo_sub="different-sub")
    )
    with pytest.raises(HumanIdentityVerificationError) as exc3:
        await mismatch_oidc.verify_callback(
            settings=cfg,
            code="code_123",
            code_verifier=verifier_str,
            expected_nonce="nonce_ok",
            redirect_uri=cfg.oidc_redirect_uri,
            flow_started_at=now - 10,
            now=now,
        )
    assert exc3.value.code == "userinfo_subject_mismatch"


def test_web_binding_domain_dispatch_and_fail_closed() -> None:
    def _task(*, sla=None, result=None, caps=None, contract=None):
        return SimpleNamespace(
            task_id="task_dispatch_1",
            sla=sla or {"confirmation_channel": "web"},
            result=result or {},
            requested_capabilities=caps or [],
            tool_contract_binding=contract,
        )

    # 1. Legacy Nextcloud B2 task -> nextcloud domain.
    assert _resolve_web_binding_channel_domain(
        _task(caps=["nextcloud.files.delete@1.4.0"])
    ) == ("nextcloud", "nextcloud", None)

    # 2. Explicit Nextcloud channel_binding auth_source -> nextcloud domain + binding_id.
    assert _resolve_web_binding_channel_domain(
        _task(
            result={
                "hub_authorization": {
                    "source_kind": "channel_binding",
                    "channel_type": "nextcloud",
                    "channel_binding_id": 11,
                }
            }
        )
    ) == ("nextcloud", "nextcloud", 11)

    # 3. Hub token auth_source -> hub domain (oidc).
    assert _resolve_web_binding_channel_domain(
        _task(
            result={"hub_authorization": {"source_kind": "hub_token", "token_id": 99}},
            caps=["expense.claim.submit"],
        )
    ) == ("hub", "oidc", None)

    # 4. Non-nextcloud catalog service_key -> hub domain.
    assert _resolve_web_binding_channel_domain(
        _task(contract={"service_key": "internal_expense"}, caps=["expense.claim.submit"])
    ) == ("hub", "oidc", None)

    # 5. Conflicting hint (hub_token + decision_auth_source=nextcloud) -> fail closed.
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(
                sla={"confirmation_channel": "web", "decision_auth_source": "nextcloud"},
                result={"hub_authorization": {"source_kind": "hub_token", "token_id": 99}},
            )
        )

    # 6. Unknown channel_binding type (wechat) for web confirmation -> fail closed.
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(
                result={
                    "hub_authorization": {
                        "source_kind": "channel_binding",
                        "channel_type": "wechat",
                        "channel_binding_id": 5,
                    }
                }
            )
        )

    # 7. Ambiguous legacy task (no auth_source, no service_key, non-nextcloud cap) -> fail closed.
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(_task(caps=["unknown.service.op"]))
