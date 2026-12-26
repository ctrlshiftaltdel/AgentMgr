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

    # 1. Legacy Nextcloud B2 task (including catalog-generated service_key) -> nextcloud domain.
    assert _resolve_web_binding_channel_domain(
        _task(caps=["nextcloud.files.delete@1.4.0"])
    ) == ("nextcloud", "nextcloud", None)
    assert _resolve_web_binding_channel_domain(
        _task(
            contract={"service_key": "test_catalog_abcdef123456"},
            caps=["nextcloud.files.delete@1.4.0"],
        )
    ) == ("nextcloud", "nextcloud", None)

    # 1b. Explicit nextcloud service_key with non-nextcloud capability -> fail closed.
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(
                contract={"service_key": "nextcloud"},
                caps=["internal.action.execute@1.0.0"],
            )
        )

    # 1c. _domain_denial accepts hub tasks and rejects nextcloud/ambiguous tasks cleanly.
    from app.security.decisions.service import _domain_denial

    cfg = hub_decision_settings_from_env(_valid_env())
    assert (
        _domain_denial(
            _task(
                result={"hub_authorization": {"source_kind": "hub_token", "token_id": 99}},
                caps=["internal.action.execute@1.0.0"],
            ),
            cfg,
        )
        is None
    )
    assert (
        _domain_denial(
            _task(
                contract={"service_key": "test_catalog_abcdef123456"},
                caps=["nextcloud.files.delete@1.4.0"],
            ),
            cfg,
        )
        == "decision_domain_mismatch"
    )
    assert (
        _domain_denial(_task(caps=["unknown.service.op"]), cfg)
        == "decision_domain_mismatch"
    )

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

    # 8. Mixed nextcloud + non-nextcloud capabilities -> fail closed (H-2).
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(caps=["nextcloud.files.delete@1.4.0", "expense.claim.submit"])
        )

    # 9. Nextcloud service combined with hub_token or hub channel_binding -> fail closed (H-2).
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(
                caps=["nextcloud.files.delete@1.4.0"],
                result={"hub_authorization": {"source_kind": "hub_token", "token_id": 7}},
            )
        )
    with pytest.raises(ConfirmationError):
        _resolve_web_binding_channel_domain(
            _task(
                caps=["nextcloud.files.delete@1.4.0"],
                result={
                    "hub_authorization": {
                        "source_kind": "channel_binding",
                        "channel_type": "oidc",
                        "channel_binding_id": 8,
                    }
                },
            )
        )


def test_b2_nextcloud_dispatch_does_not_fail_on_invalid_hub_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.tasks.service import _normalize_sla, resolve_task_decision_domain

    monkeypatch.setenv("AJAIMGR_HUB_DECISION_CHANNEL_TYPE", "nextcloud")
    nc_task = SimpleNamespace(
        task_id="task_nc_env_1",
        sla={"confirmation_channel": "web"},
        result={},
        requested_capabilities=["nextcloud.files.delete@1.4.0"],
        tool_contract_binding=None,
    )
    assert _resolve_web_binding_channel_domain(nc_task) == ("nextcloud", "nextcloud", None)
    assert resolve_task_decision_domain(nc_task) == "nextcloud"

    from app.tasks.errors import TaskError

    # _normalize_sla preserves valid decision_auth_source and rejects empty/non-string values.
    normalized = _normalize_sla(
        {"confirmation_channel": "web", "decision_auth_source": "oidc"}
    )
    assert normalized["decision_auth_source"] == "oidc"
    with pytest.raises(TaskError):
        _normalize_sla({"confirmation_channel": "web", "decision_auth_source": "   "})


def test_config_hardening_and_secret_repr_redaction() -> None:
    from app.security.decisions.service import _PendingOidcFlow

    env_with_secret = {
        **_valid_env(),
        "AJAIMGR_HUB_DECISION_OIDC_CLIENT_SECRET": "client-secret-must-not-appear",
    }
    cfg = hub_decision_settings_from_env(env_with_secret)
    cfg_repr = repr(cfg)
    assert "client-secret-must-not-appear" not in cfg_repr
    assert TEST_SECRET not in cfg_repr

    flow = _PendingOidcFlow(
        flow_id="flow-secret-xyz",
        task_id="task_1",
        confirmation_id=None,
        code_verifier="pkce-verifier-secret-xyz",
        nonce="nonce_1",
        redirect_uri="https://hub.example.test/decisions/auth/callback",
        force_reauth=False,
        created_at=1_700_000_000,
    )
    flow_repr = repr(flow)
    assert "flow-secret-xyz" not in flow_repr
    assert "pkce-verifier-secret-xyz" not in flow_repr

    # Reject URLs with query, fragment, missing hostname, or control chars.
    for key, bad_val in (
        ("AJAIMGR_HUB_DECISION_OIDC_ISSUER", "https://idp.example.test?foo=bar"),
        ("AJAIMGR_HUB_DECISION_OIDC_AUTHORIZE_URL", "https://idp.example.test/auth#frag"),
        ("AJAIMGR_HUB_DECISION_OIDC_TOKEN_URL", "https:///token"),
        ("AJAIMGR_HUB_DECISION_OIDC_USERINFO_URL", "https://idp.example.test/ui\r\nX:1"),
        ("AJAIMGR_HUB_DECISION_OIDC_CLIENT_ID", "client\nid"),
        ("AJAIMGR_HUB_DECISION_OIDC_CLIENT_SECRET", "sec\rret"),
    ):
        with pytest.raises(HubDecisionConfigError):
            hub_decision_settings_from_env({**_valid_env(), key: bad_val})


def test_session_non_ascii_and_stores_fail_closed() -> None:
    from app.security.decisions.session import ActiveSessionStore

    secret = TEST_SECRET.encode("utf-8")
    t0 = 1_700_000_000

    # Non-ASCII cookie must return None cleanly instead of raising UnicodeEncodeError.
    assert verify_decision_session_token(secret, "中文载荷.签名", now=t0) is None
    assert verify_decision_session_token(secret, "abc.中文", now=t0) is None

    # SessionRevocationStore fails closed when saturated instead of evicting unexpired entries.
    rev = SessionRevocationStore(max_entries=64)
    for i in range(64):
        rev.revoke(f"sid_{i:03d}", expires_at=t0 + 600, now=t0)
    assert rev.is_revoked("sid_000", now=t0 + 1) is True
    assert rev.is_revoked("sid_unrevoked", now=t0 + 1) is False
    # 65th revocation saturates the store -> fail closed for all sessions until expiry.
    rev.revoke("sid_overflow", expires_at=t0 + 600, now=t0 + 1)
    assert rev.is_revoked("sid_unrevoked", now=t0 + 2) is True
    assert rev.is_revoked("sid_unrevoked", now=t0 + 601) is False

    # ActiveSessionStore enforces bounded allowlist and removal.
    active = ActiveSessionStore(max_entries=64)
    for i in range(64):
        assert active.register(f"asid_{i:03d}", expires_at=t0 + 600, now=t0) is True
    assert active.register("asid_overflow", expires_at=t0 + 600, now=t0 + 1) is False
    assert active.is_active("asid_000", now=t0 + 1) is True
    active.remove("asid_000")
    assert active.is_active("asid_000", now=t0 + 1) is False
    assert active.is_active("asid_001", now=t0 + 601) is False


@pytest.mark.anyio
async def test_standard_oidc_verifier_hardening_negative_matrix() -> None:
    import hashlib
    import hmac as std_hmac

    cfg = hub_decision_settings_from_env(
        {**_valid_env(), "AJAIMGR_HUB_DECISION_OIDC_CLIENT_SECRET": "hs256-shared-secret-key"}
    )
    cfg_no_secret = hub_decision_settings_from_env(_valid_env())
    now = 1_700_000_100
    verifier_str = generate_code_verifier()

    def _build_jwt(
        header: dict, claims: dict, *, hs_secret: str | None = None, sig_override: str | None = None
    ) -> str:
        h = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).rstrip(b"=").decode()
        b = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode()
        if sig_override is not None:
            sig = sig_override
        elif hs_secret is not None:
            mac = std_hmac.new(hs_secret.encode("utf-8"), f"{h}.{b}".encode("ascii"), hashlib.sha256).digest()
            sig = base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
        else:
            sig = base64.urlsafe_b64encode(b"rs256-signature-bytes").rstrip(b"=").decode()
        return f"{h}.{b}.{sig}"

    def _transport(id_token: str, *, access_token: str = "at_ok", userinfo_sub: str = "sub-1") -> httpx2.MockTransport:
        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == cfg.oidc_token_url:
                return httpx2.Response(
                    200,
                    json={"access_token": access_token, "token_type": "Bearer", "id_token": id_token},
                )
            if str(request.url) == cfg.oidc_userinfo_url:
                return httpx2.Response(200, json={"sub": userinfo_sub})
            return httpx2.Response(404)

        return httpx2.MockTransport(handler)

    base_claims = {
        "iss": cfg.oidc_issuer,
        "aud": cfg.oidc_client_id,
        "sub": "sub-1",
        "nonce": "nonce_ok",
        "iat": now - 5,
        "auth_time": now - 2,
        "exp": now + 300,
    }

    # Valid HS256 with matching client secret passes.
    valid_hs = _build_jwt({"alg": "HS256", "typ": "JWT"}, base_claims, hs_secret="hs256-shared-secret-key")
    res = await StandardOidcVerifier(transport=_transport(valid_hs)).verify_callback(
        settings=cfg,
        code="c1",
        code_verifier=verifier_str,
        expected_nonce="nonce_ok",
        redirect_uri=cfg.oidc_redirect_uri,
        flow_started_at=now - 10,
        now=now,
    )
    assert res.subject == "sub-1"

    negative_cases: list[tuple[Any, str, str, str]] = [
        (cfg, _build_jwt({"alg": "none"}, base_claims, sig_override="sig"), "at_ok", "id_token_alg_rejected"),
        (cfg, _build_jwt({"alg": "MD5"}, base_claims), "at_ok", "id_token_alg_rejected"),
        (cfg, _build_jwt({"alg": "RS256"}, base_claims, sig_override=""), "at_ok", "id_token_invalid"),
        (cfg, _build_jwt({"alg": "HS256"}, base_claims, hs_secret="wrong-secret"), "at_ok", "id_token_signature_invalid"),
        (cfg_no_secret, valid_hs, "at_ok", "id_token_signature_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "exp": now - 1}), "at_ok", "id_token_expired"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "nbf": now + 60}), "at_ok", "id_token_not_yet_valid"),
        (cfg, _build_jwt({"alg": "RS256"}, {k: v for k, v in base_claims.items() if k != "iat"}), "at_ok", "id_token_iat_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "iat": now - 7200}), "at_ok", "id_token_iat_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "iat": now + 60}), "at_ok", "id_token_iat_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "iss": cfg.oidc_issuer + "/"}), "at_ok", "issuer_mismatch"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "aud": "other-client"}), "at_ok", "audience_mismatch"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "azp": "other-azp"}), "at_ok", "azp_mismatch"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "sub": " bad-sub "}), "at_ok", "subject_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, {**base_claims, "sub": "bad\nsub"}), "at_ok", "subject_invalid"),
        (cfg, _build_jwt({"alg": "RS256"}, base_claims), "bad\r\ntoken", "access_token_invalid"),
    ]
    for target_cfg, tok, acc_tok, expected_code in negative_cases:
        with pytest.raises(HumanIdentityVerificationError) as exc:
            await StandardOidcVerifier(transport=_transport(tok, access_token=acc_tok)).verify_callback(
                settings=target_cfg,
                code="c_neg",
                code_verifier=verifier_str,
                expected_nonce="nonce_ok",
                redirect_uri=target_cfg.oidc_redirect_uri,
                flow_started_at=now - 10,
                now=now,
            )
        assert exc.value.code == expected_code, f"expected {expected_code}, got {exc.value.code}"


@pytest.mark.anyio
async def test_round2_oidc_reauth_max_age_auth_time_and_non_ascii_token() -> None:
    cfg = hub_decision_settings_from_env(_valid_env())
    now = 1_700_000_200
    verifier_str = generate_code_verifier()
    challenge = code_challenge_s256(verifier_str)

    # 1. max_age is always sent even when force_reauth=False.
    normal_url = build_oidc_authorization_url(
        cfg, state="st_r2", nonce="nn_r2", code_challenge=challenge, force_reauth=False
    )
    assert f"max_age={cfg.reauth_window_seconds}" in normal_url
    assert "prompt=login" not in normal_url

    def _transport(id_claims: dict, *, access_token: str = "at_ok") -> httpx2.MockTransport:
        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == cfg.oidc_token_url:
                return httpx2.Response(
                    200,
                    json={
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "id_token": _fake_jwt(id_claims),
                    },
                )
            if str(request.url) == cfg.oidc_userinfo_url:
                return httpx2.Response(200, json={"sub": "sub-r2"})
            return httpx2.Response(404)

        return httpx2.MockTransport(handler)

    # 2. Missing auth_time fails closed even when force_reauth=False (no fallback to iat).
    claims_no_auth_time = {
        "iss": cfg.oidc_issuer,
        "aud": cfg.oidc_client_id,
        "sub": "sub-r2",
        "nonce": "nonce_r2",
        "iat": now - 5,
        "exp": now + 300,
    }
    with pytest.raises(HumanIdentityVerificationError) as exc_at:
        await StandardOidcVerifier(transport=_transport(claims_no_auth_time)).verify_callback(
            settings=cfg,
            code="code_r2",
            code_verifier=verifier_str,
            expected_nonce="nonce_r2",
            redirect_uri=cfg.oidc_redirect_uri,
            flow_started_at=now - 10,
            force_reauth=False,
            now=now,
        )
    assert exc_at.value.code == "auth_time_missing"

    # 3. Non-ASCII access_token fails closed with access_token_invalid (403, not 503).
    claims_ok = {**claims_no_auth_time, "auth_time": now - 2}
    with pytest.raises(HumanIdentityVerificationError) as exc_ascii:
        await StandardOidcVerifier(
            transport=_transport(claims_ok, access_token="at_non_ascii_\u00e9")
        ).verify_callback(
            settings=cfg,
            code="code_r2",
            code_verifier=verifier_str,
            expected_nonce="nonce_r2",
            redirect_uri=cfg.oidc_redirect_uri,
            flow_started_at=now - 10,
            force_reauth=False,
            now=now,
        )
    assert exc_ascii.value.code == "access_token_invalid"
    assert exc_ascii.value.transient is False


def test_round2_start_auth_upgrades_reauth_when_session_cookie_present() -> None:
    from app.security.decisions.service import HubDecisionService
    from app.security.decisions.session import ActiveSessionStore

    cfg = hub_decision_settings_from_env(_valid_env())
    t0 = 1_700_000_000
    active = ActiveSessionStore()
    svc = HubDecisionService(settings=cfg, active_sessions=active, clock=lambda: float(t0))

    token, data = create_decision_session_token(
        cfg.session_secret,
        employee_id=7,
        company_id=2,
        principal_id="prin_emp_7",
        binding_id=42,
        channel_type="oidc",
        auth_method="oidc_pkce_s256",
        auth_time=t0 - 10,
        idle_ttl_seconds=cfg.idle_ttl_seconds,
        absolute_ttl_seconds=cfg.absolute_ttl_seconds,
        now=t0,
    )
    active.register(data.session_id, expires_at=data.absolute_expires_at, now=t0)

    # Caller passes force_reauth=False while holding an active session cookie -> server upgrades!
    res = svc.start_authorization(
        task_id="task_upgrade_1",
        force_reauth=False,
        existing_session_cookie=token,
    )
    assert hasattr(res, "location")
    assert "prompt=login" in res.location
    assert "max_age=0" in res.location


@pytest.mark.anyio
async def test_round2_security_headers_middleware_emits_lowercase_names() -> None:
    from app.api.hub_app import _DecisionSecurityHeadersMiddleware

    captured_headers: list[tuple[bytes, bytes]] = []

    async def dummy_app(scope, receive, send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def capture_send(message: dict) -> None:
        if message.get("type") == "http.response.start":
            captured_headers.extend(message.get("headers") or [])

    mw = _DecisionSecurityHeadersMiddleware(dummy_app)
    await mw({"type": "http", "path": "/decisions/tasks/t1"}, lambda: None, capture_send)
    assert captured_headers
    for name, _val in captured_headers:
        assert name == name.lower(), f"header name not lowercase: {name!r}"
