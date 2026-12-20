"""Unit tests for the trusted decision page primitives (Issue #114).

Covers PKCE/authorization URL construction, the token-endpoint client
(``httpx2`` with an in-process mock transport — no real Nextcloud), the one-time
TTL store, signed trusted-session tokens, ``channel_identity_ref`` format, and
the operation-summary projection (no credential values ever surface).
"""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest

from app.security.approval import identity, links, oauth, session, store, summary
from app.security.approval.config import (
    TrustedPageConfigError,
    TrustedPageSettings,
    trusted_page_settings_from_env,
)

SECRET = "trusted-page-session-secret-example-0001"
AUTHORIZE_URL = "https://nextcloud.example/apps/mcp/oauth/authorize"
TOKEN_URL = "https://nextcloud.example/apps/mcp/oauth/token"
REDIRECT_URI = "https://agentmgr.example/admin/governance/oauth/callback"


def _settings(**overrides: Any) -> TrustedPageSettings:
    values: dict[str, Any] = {
        "authorize_url": AUTHORIZE_URL,
        "token_url": TOKEN_URL,
        "client_id": "agentmgr-trusted-page",
        "redirect_uri": REDIRECT_URI,
        "session_secret": SECRET,
        "session_ttl_seconds": 600,
        "state_ttl_seconds": 300,
        "token_timeout_seconds": 5.0,
    }
    values.update(overrides)
    return TrustedPageSettings(**values)


# --- PKCE / authorization URL ------------------------------------------------


def test_pkce_s256_matches_rfc7636_vector() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert oauth.code_challenge_s256(verifier) == (
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


def test_generated_verifier_and_challenge_shape() -> None:
    verifier = oauth.generate_code_verifier()
    assert 43 <= len(verifier) <= 128
    challenge = oauth.code_challenge_s256(verifier)
    assert 43 == len(challenge)
    assert "=" not in challenge
    # S256 only: never plain / unsupported methods.
    assert oauth.CODE_CHALLENGE_METHOD == "S256"


def test_authorization_url_has_required_parameters_and_no_offline_access() -> None:
    settings = _settings()
    verifier = oauth.generate_code_verifier()
    url = oauth.build_authorization_url(
        settings, state="state-example-0001", code_challenge=oauth.code_challenge_s256(verifier)
    )
    parts = urlsplit(url)
    assert parts.scheme == "https"
    assert parts.netloc == "nextcloud.example"
    assert parts.path == "/apps/mcp/oauth/authorize"
    query = parse_qs(parts.query)
    assert query["response_type"] == ["code"]
    assert query["client_id"] == ["agentmgr-trusted-page"]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["scope"] == ["mcp"]
    assert query["state"] == ["state-example-0001"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] == [oauth.code_challenge_s256(verifier)]
    assert "offline_access" not in url
    assert "client_secret" not in query
    assert "code_verifier" not in query
    assert set(query) == {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
    }


# --- Token endpoint client ---------------------------------------------------


def _token_client(handler) -> oauth.OAuthTokenClient:
    return oauth.OAuthTokenClient(
        _settings(), transport=httpx2.MockTransport(handler)
    )


def test_token_exchange_uses_public_pkce_form_and_returns_only_access_token() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen["method"] = request.method
        seen["url"] = str(request.url)
        seen["form"] = parse_qs(request.content.decode("ascii"))
        return httpx2.Response(
            200,
            json={
                "access_token": "SYNTHETIC-ACCESS-TOKEN-0001",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "SYNTHETIC-REFRESH-TOKEN-0001",
                "scope": "mcp",
            },
        )

    client = _token_client(handler)
    token = asyncio.run(
        client.exchange_code(code="SYNTHETIC-CODE-0001", code_verifier="v" * 64)
    )
    assert token == "SYNTHETIC-ACCESS-TOKEN-0001"
    assert seen["method"] == "POST"
    assert seen["url"] == TOKEN_URL
    form = seen["form"]
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == ["SYNTHETIC-CODE-0001"]
    assert form["redirect_uri"] == [REDIRECT_URI]
    assert form["client_id"] == ["agentmgr-trusted-page"]
    assert form["code_verifier"] == ["v" * 64]
    assert "client_secret" not in form
    assert "scope" not in form
    assert "offline_access" not in form
    # The returned object is a plain access-token string: refresh token never leaves.
    assert "SYNTHETIC-REFRESH-TOKEN-0001" not in repr(token)


@pytest.mark.parametrize(
    ("response_kwargs", "expected_code"),
    [
        ({"status_code": 400, "json": {"error": "invalid_grant"}}, "token_exchange_rejected"),
        ({"status_code": 500, "content": b"boom"}, "token_exchange_rejected"),
        ({"status_code": 200, "content": b"not-json"}, "token_response_invalid"),
        ({"status_code": 200, "json": {"token_type": "Bearer"}}, "token_response_invalid"),
        (
            {"status_code": 200, "json": {"access_token": "abc", "token_type": "Basic"}},
            "token_response_invalid",
        ),
        (
            {"status_code": 200, "json": {"access_token": "", "token_type": "Bearer"}},
            "token_response_invalid",
        ),
    ],
)
def test_token_exchange_failures_are_stable_and_do_not_echo_body(
    response_kwargs: dict[str, Any], expected_code: str
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(**response_kwargs)

    client = _token_client(handler)
    with pytest.raises(oauth.TokenExchangeError) as excinfo:
        asyncio.run(
            client.exchange_code(code="SYNTHETIC-CODE-0002", code_verifier="w" * 64)
        )
    assert excinfo.value.code == expected_code
    assert "SYNTHETIC-CODE-0002" not in str(excinfo.value)
    assert "boom" not in str(excinfo.value)
    assert "invalid_grant" not in str(excinfo.value)


def test_token_exchange_rejects_oversized_response() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, content=b"x" * (oauth.MAX_TOKEN_RESPONSE_BYTES + 1))

    with pytest.raises(oauth.TokenExchangeError) as excinfo:
        asyncio.run(
            _token_client(handler).exchange_code(
                code="SYNTHETIC-CODE-0003", code_verifier="w" * 64
            )
        )
    assert excinfo.value.code == "token_response_too_large"


def test_token_exchange_transport_failure_is_unreachable_without_leaking() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("SYNTHETIC-TRANSPORT-DETAIL")

    with pytest.raises(oauth.TokenExchangeError) as excinfo:
        asyncio.run(
            _token_client(handler).exchange_code(
                code="SYNTHETIC-CODE-0004", code_verifier="w" * 64
            )
        )
    assert excinfo.value.code == "token_endpoint_unreachable"
    assert "SYNTHETIC-TRANSPORT-DETAIL" not in str(excinfo.value)


def test_token_exchange_rejects_malformed_code_or_verifier_without_calling_upstream() -> None:
    calls: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:  # pragma: no cover - must not run
        calls.append(str(request.url))
        return httpx2.Response(200, json={})

    client = _token_client(handler)
    with pytest.raises(oauth.TokenExchangeError):
        asyncio.run(client.exchange_code(code="", code_verifier="w" * 64))
    with pytest.raises(oauth.TokenExchangeError):
        asyncio.run(client.exchange_code(code="code\nheader", code_verifier="w" * 64))
    with pytest.raises(oauth.TokenExchangeError):
        asyncio.run(client.exchange_code(code="ok", code_verifier="short"))
    assert calls == []


# --- One-time store ----------------------------------------------------------


def test_one_time_store_is_single_use_and_expires() -> None:
    now = [100.0]
    one_time = store.OneTimeStore(clock=lambda: now[0], max_entries=2)
    token = one_time.issue({"value": 1}, ttl_seconds=10)
    assert one_time.consume(token) == {"value": 1}
    assert one_time.consume(token) is None
    assert one_time.consume("not-a-real-token") is None
    assert one_time.consume(None) is None

    short = one_time.issue("x", ttl_seconds=5)
    now[0] += 5
    assert one_time.consume(short) is None


def test_one_time_store_capacity_fails_closed_without_evicting() -> None:
    one_time = store.OneTimeStore(max_entries=1)
    first = one_time.issue("first", ttl_seconds=60)
    with pytest.raises(store.OneTimeStoreFull):
        one_time.issue("second", ttl_seconds=60)
    assert one_time.consume(first) == "first"


# --- Trusted page session ----------------------------------------------------


def test_session_token_roundtrip_and_minimal_payload() -> None:
    token = session.create_session_token(
        SECRET,
        employee_id=7,
        principal_id="prin_0007",
        binding_id=3,
        ttl_seconds=600,
        now=1_000_000,
    )
    payload_part = token.split(".", 1)[0]
    payload = json.loads(
        base64.urlsafe_b64decode(payload_part + "=" * (-len(payload_part) % 4))
    )
    assert set(payload) == {"sub", "prin", "bid", "iat", "exp"}
    assert payload["exp"] - payload["iat"] == 600
    verified = session.verify_session_token(SECRET, token, now=1_000_100)
    assert verified is not None
    assert verified.employee_id == 7
    assert verified.principal_id == "prin_0007"
    assert verified.binding_id == 3
    assert "SYNTHETIC" not in token


def test_session_token_rejects_tampering_expiry_and_wrong_key() -> None:
    token = session.create_session_token(
        SECRET, employee_id=7, principal_id="prin_0007", binding_id=3, ttl_seconds=60, now=1_000_000
    )
    body, signature = token.rsplit(".", 1)
    assert session.verify_session_token(SECRET, f"{body}.{'0' * len(signature)}", now=1_000_001) is None
    assert session.verify_session_token("another-secret-value-0000000000000000", token, now=1_000_001) is None
    assert session.verify_session_token(SECRET, token, now=1_000_060) is None
    assert session.verify_session_token(SECRET, None) is None
    assert session.verify_session_token(SECRET, "garbage") is None
    expired = session.create_session_token(
        SECRET, employee_id=7, principal_id="prin_0007", binding_id=3, ttl_seconds=-1, now=1_000_000
    )
    assert session.verify_session_token(SECRET, expired, now=1_000_001) is None


def test_session_cookie_attributes_are_hardened() -> None:
    options = session.session_cookie_kwargs(600)
    assert options["key"] == session.TRUSTED_SESSION_COOKIE_NAME
    assert options["httponly"] is True
    assert options["secure"] is True
    assert options["samesite"] == "strict"
    assert options["path"] == "/admin/governance"
    assert options["max_age"] == 600
    assert session.TRUSTED_SESSION_COOKIE_NAME != "ajaimgr_admin_session"


# --- channel_identity_ref ----------------------------------------------------


@pytest.mark.parametrize("binding_id", [1, 9, 10, 123, 999999, 10**18])
def test_channel_identity_ref_is_canonical_and_matches_pdp_pattern(binding_id: int) -> None:
    ref = identity.channel_identity_ref_for_binding(binding_id)
    assert ref == f"chan_nc_{binding_id}"
    assert identity.CHANNEL_REF_PATTERN.fullmatch(ref)
    assert identity.PDP_CHANNEL_REF_PATTERN.fullmatch(ref)
    assert identity.parse_channel_identity_ref(ref) == binding_id


@pytest.mark.parametrize(
    "bad",
    [
        "chan_nc_0",
        "chan_nc_01",
        "chan_nc_",
        "chan_nc_abc",
        "chan_nc_-1",
        "chan_nc_12345678901234567890",
        "chan_task_0001",
        "nc_1",
        "",
        None,
        1,
    ],
)
def test_channel_identity_ref_rejects_non_canonical_values(bad: object) -> None:
    assert identity.parse_channel_identity_ref(bad) is None


@pytest.mark.parametrize("bad_id", [0, -1, True, "1", 10**19])
def test_channel_identity_ref_for_binding_validates_id(bad_id: object) -> None:
    with pytest.raises(ValueError):
        identity.channel_identity_ref_for_binding(bad_id)  # type: ignore[arg-type]


def test_link_helpers_build_safe_paths_and_reject_malformed_ids() -> None:
    assert (
        links.trusted_decision_path("task_abc_1234", confirmation_id="conf_abc_1234")
        == "/admin/governance/tasks/task_abc_1234?confirmation_id=conf_abc_1234"
    )
    assert links.trusted_decision_path("task_abc_1234") == "/admin/governance/tasks/task_abc_1234"
    assert (
        links.trusted_verify_path("task_abc_1234", confirmation_id="conf_abc_1234")
        == "/admin/governance/verify?task_id=task_abc_1234&confirmation_id=conf_abc_1234"
    )
    with pytest.raises(ValueError):
        links.trusted_decision_path("../etc/passwd")
    with pytest.raises(ValueError):
        links.trusted_decision_path("task_abc_1234", confirmation_id="bad conf")
    with pytest.raises(ValueError):
        links.trusted_verify_path("task_abc_1234", confirmation_id="x")


# --- Operation summary -------------------------------------------------------


class _FakeTask:
    def __init__(self, *, capability: str | None, payload: dict[str, Any]) -> None:
        self.requested_capabilities = [capability] if capability else []
        self.payload = payload


def test_operation_summary_extracts_tool_category_and_masks_sensitive_values() -> None:
    task = _FakeTask(
        capability="nextcloud.files.delete@1.4.0",
        payload={
            "tool": "files_delete",
            "confirm": True,
            "arguments": {
                "path": "/Shared/report.pdf",
                "token": "SYNTHETIC-ACCESS-TOKEN-SHOULD-NOT-APPEAR",
                "password": "SYNTHETIC-PASSWORD-SHOULD-NOT-APPEAR",
                "plan_state": "opaque-plan-state-value",
                "api_key": "SYNTHETIC-KEY-SHOULD-NOT-APPEAR",
                "confirm": True,
            },
        },
    )
    result = summary.build_operation_summary(task)  # type: ignore[arg-type]
    assert result.tool_name == "files_delete"
    assert result.operation_category == "delete"
    assert result.capability == "nextcloud.files.delete@1.4.0"
    rows = dict(result.parameters)
    assert rows["path"] == "/Shared/report.pdf"
    assert rows["token"] == "（已隐藏）"
    assert rows["password"] == "（已隐藏）"
    assert rows["api_key"] == "（已隐藏）"
    assert rows["plan_state"] == "（已提供，不展示）"
    assert rows["confirm"] == "true"
    rendered = " ".join(f"{k}={v}" for k, v in result.parameters)
    for forbidden in ("SYNTHETIC-ACCESS", "SYNTHETIC-PASSWORD", "SYNTHETIC-KEY", "opaque-plan-state"):
        assert forbidden not in rendered


def test_operation_summary_handles_nested_call_summaries_bounds_and_truncation() -> None:
    many_args: dict[str, Any] = {
        "items": list(range(10)),
        "meta": {"a": 1, "b": 2},
    }
    many_args.update({f"arg{i}": "x" * 200 for i in range(15)})
    task = _FakeTask(
        capability="nextcloud.files.share@1.4.0",
        payload={
            "upstream_call": {
                "tool": "files_share",
                "operation": "share",
                "arguments": many_args,
            }
        },
    )
    result = summary.build_operation_summary(task)  # type: ignore[arg-type]
    assert result.tool_name == "files_share"
    assert result.operation_category == "share"
    assert len(result.parameters) == summary.MAX_PARAMETERS_SHOWN
    assert result.omitted_parameters == 5
    rows = dict(result.parameters)
    assert rows["arg0"].endswith("…")
    assert len(rows["arg0"]) <= summary._MAX_VALUE_LENGTH
    assert rows["items"] == "[共 10 项]"
    assert rows["meta"].startswith("{共 2 个字段:")


def test_operation_summary_without_payload_does_not_fail() -> None:
    result = summary.build_operation_summary(
        _FakeTask(capability=None, payload={})  # type: ignore[arg-type]
    )
    assert result.tool_name is None
    assert result.operation_category is None
    assert result.parameters == ()
    assert result.omitted_parameters == 0


# --- Config ------------------------------------------------------------------


REQUIRED_ENV = {
    "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": AUTHORIZE_URL,
    "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": TOKEN_URL,
    "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": "agentmgr-trusted-page",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI": REDIRECT_URI,
    "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": SECRET,
}


def _set_env(monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str | None]) -> None:
    for key in list(REQUIRED_ENV) + [
        "AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS",
        "AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS",
        "AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS",
    ]:
        monkeypatch.delenv(key, raising=False)
    for key, value in {**REQUIRED_ENV, **overrides}.items():
        if value is not None:
            monkeypatch.setenv(key, value)


def test_settings_from_env_reads_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_env(monkeypatch, {})
    settings = trusted_page_settings_from_env()
    assert settings.authorize_url == AUTHORIZE_URL
    assert settings.token_url == TOKEN_URL
    assert settings.client_id == "agentmgr-trusted-page"
    assert settings.redirect_uri == REDIRECT_URI
    assert settings.session_ttl_seconds == 600
    assert settings.state_ttl_seconds == 300
    assert settings.token_timeout_seconds == 10.0
    assert SECRET not in repr(settings)


@pytest.mark.parametrize("missing", list(REQUIRED_ENV))
def test_settings_from_env_fails_closed_when_required_variable_missing(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    _set_env(monkeypatch, {missing: None})
    with pytest.raises(TrustedPageConfigError) as excinfo:
        trusted_page_settings_from_env()
    assert excinfo.value.code == "missing_config"
    assert SECRET not in str(excinfo.value)


@pytest.mark.parametrize(
    "overrides",
    [
        {"AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": "http://nextcloud.example/apps/mcp/oauth/authorize"},
        {"AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": "https://user:placeholder@nextcloud.example/token"},
        {"AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": "bad client id"},
        {"AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": "too-short"},
        {"AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS": "999999"},
        {"AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS": "5"},
        {"AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS": "nan"},
    ],
)
def test_settings_from_env_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str]
) -> None:
    _set_env(monkeypatch, overrides)
    with pytest.raises(TrustedPageConfigError) as excinfo:
        trusted_page_settings_from_env()
    assert excinfo.value.code == "invalid_config"
