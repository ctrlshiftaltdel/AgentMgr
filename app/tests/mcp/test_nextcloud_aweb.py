"""A-Web 受信浏览器接力路由：功能与 TH-39 回归（#171）。

范围是路由层与部署入口。路由用例的授权服务为内存替身，令牌端点为
httpx2.MockTransport，应用是只挂载本路由的裸 FastAPI。入口用例直接调用
factory 的启动函数，只请求不访问数据库和上游的路径。全程不访问网络。

员工与企业核对、摘要校验和原子绑定由授权服务实现，本文件只验证路由在服务
拒绝时停止处理并透传稳定码。这些校验本身需要在服务层另行测试。

所有令牌都是运行时生成的合成值。涉及令牌的检查以固定文字失败，
避免断言展开把值写进测试报告。
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import gc
import hashlib
import logging
import secrets
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.mcp.nextcloud_gateway import ENABLE_NEXTCLOUD_B2_ENV
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud_b2 import factory
from app.integrations.nextcloud_b2.aweb import (
    AWebOutcome,
    AWebRejected,
    aweb_handoff_path,
    create_aweb_router,
)
from app.security.approval import config as page_config
from app.security.approval.config import TrustedPageConfigError, TrustedPageSettings
from app.security.approval.store import OneTimeStore

BASE_URL = "https://agentmgr.example.invalid"
CLOUD_URL = "https://cloud.example.invalid"
CALLBACK_PATH = "/aweb/nextcloud/oauth/callback"
REDIRECT_URI = BASE_URL + CALLBACK_PATH
FLOW_COOKIE = "ajaimgr_aweb_flow"
RESULT_HEADER = "X-AgentMgr-AWeb-Result"
HANDOFF_ID = "hof_synthetic0001"
STATE_TTL = 120


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(autouse=True)
def _app_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    """迁移里的 fileConfig 会停用已有记录器，重新启用后日志断言才有效。"""
    for name, logger in list(logging.root.manager.loggerDict.items()):
        if name.startswith("app.") and isinstance(logger, logging.Logger):
            monkeypatch.setattr(logger, "disabled", False)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Markers:
    """一次测试内唯一的合成敏感值。"""

    def __init__(self) -> None:
        self.access = "synthetic-access-" + secrets.token_hex(16)
        self.refresh = "synthetic-refresh-" + secrets.token_hex(16)
        self.upstream_cookie = "synthetic-cookie-" + secrets.token_hex(16)
        self.code = "synthetic-code-" + secrets.token_hex(16)
        self.detail = "synthetic-detail-" + secrets.token_hex(16)

    def forbidden(self) -> list[str]:
        """任何响应和日志都不得出现的值，含令牌的 SHA-256。"""
        return [
            self.access,
            self.refresh,
            self.upstream_cookie,
            self.detail,
            hashlib.sha256(self.access.encode()).hexdigest(),
            hashlib.sha256(self.refresh.encode()).hexdigest(),
        ]


class FakeService:
    """只记录调用次数与比对结果，不保存凭据对象。"""

    def __init__(self, markers: Markers) -> None:
        self._markers = markers
        self.preflight_ids: list[str] = []
        self.run_ids: list[str] = []
        self.credentials_matched: list[bool] = []
        self.origins: list[tuple[str | None, str | None]] = []
        self.preflight_errors: dict[int, BaseException] = {}
        self.run_error: BaseException | None = None
        self.outcome: Callable[[], Any] = lambda: None

    async def preflight(self, *, handoff_id: str) -> None:
        self.preflight_ids.append(handoff_id)
        error = self.preflight_errors.get(len(self.preflight_ids))
        if error is not None:
            raise error

    async def run_online(
        self,
        *,
        handoff_id: str,
        credentials: NextcloudCredentials,
        client_addr: str | None,
        forwarded_for: str | None,
    ) -> AWebOutcome | None:
        self.run_ids.append(handoff_id)
        self.origins.append((client_addr, forwarded_for))
        self.credentials_matched.append(
            secrets.compare_digest(
                credentials.secret, "Bearer " + self._markers.access
            )
        )
        if self.run_error is not None:
            raise self.run_error
        return self.outcome()


class TokenEndpoint:
    def __init__(self, markers: Markers) -> None:
        self._markers = markers
        self.requests: list[httpx2.Request] = []
        self.status_code = 200
        self.error: type[httpx2.TransportError] | None = None

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.error is not None:
            raise self.error(self._markers.detail)
        headers = {"Set-Cookie": "upstream=" + self._markers.upstream_cookie}
        if self.status_code != 200:
            return httpx2.Response(
                self.status_code,
                headers=headers,
                json={"error_description": self._markers.detail},
            )
        return httpx2.Response(
            200,
            headers=headers,
            json={
                "access_token": self._markers.access,
                "refresh_token": self._markers.refresh,
                "token_type": "Bearer",
                "expires_in": 3600,
            },
        )


def _settings(redirect_uri: str = REDIRECT_URI) -> TrustedPageSettings:
    return TrustedPageSettings(
        authorize_url=CLOUD_URL + "/apps/mcp/oauth/authorize",
        token_url=CLOUD_URL + "/apps/mcp/oauth/token",
        client_id="synthetic-public-client",
        redirect_uri=redirect_uri,
        session_secret=secrets.token_hex(32),
        state_ttl_seconds=STATE_TTL,
    )


def _client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url=BASE_URL, follow_redirects=False)


class Harness:
    def __init__(self, *, max_entries: int = 16) -> None:
        self.clock = Clock()
        self.markers = Markers()
        self.service = FakeService(self.markers)
        self.tokens = TokenEndpoint(self.markers)
        self.app = FastAPI()
        self.app.include_router(
            create_aweb_router(
                settings=_settings(),
                service=self.service,
                state_store=OneTimeStore(clock=self.clock, max_entries=max_entries),
                token_transport=httpx2.MockTransport(self.tokens),
            )
        )
        self.browser = _client(self.app)

    def start(self, browser: TestClient | None = None) -> Any:
        return (browser or self.browser).get(aweb_handoff_path(HANDOFF_ID))

    def begin(self, browser: TestClient | None = None) -> dict[str, str]:
        """发起授权并返回授权 URL 的查询参数。"""
        response = self.start(browser)
        assert response.status_code == 303
        query = parse_qs(urlsplit(response.headers["location"]).query)
        return {name: values[0] for name, values in query.items()}

    def callback_params(self, state: str) -> dict[str, str]:
        # iss 须逐字等于授权端点去掉 /oauth/authorize 后的值。
        return {"code": self.markers.code, "state": state, "iss": CLOUD_URL + "/apps/mcp"}

    def callback(self, state: str, browser: TestClient | None = None) -> Any:
        return (browser or self.browser).get(
            CALLBACK_PATH, params=self.callback_params(state)
        )


@pytest.fixture()
def harness() -> Harness:
    return Harness()


def _assert_result(response: Any, status_code: int, code: str) -> None:
    assert response.status_code == status_code
    assert response.headers[RESULT_HEADER] == code
    assert response.headers["content-type"].startswith("text/html")


def _assert_no_leak(
    markers: Markers, responses: list[Any], caplog: Any, capfd: Any
) -> None:
    surfaces = [
        response.text + repr(list(response.headers.multi_items()))
        for response in responses
    ]
    for record in caplog.get_records("call"):
        surfaces.append(record.getMessage() + repr(record.__dict__))
    surfaces.append(caplog.text)
    captured = capfd.readouterr()
    surfaces.extend([captured.out, captured.err])
    if any(value in surface for value in markers.forbidden() for surface in surfaces):
        pytest.fail("synthetic sensitive value leaked", pytrace=False)


def _assert_credentials_released(markers: Markers) -> None:
    gc.collect()
    expected = "Bearer " + markers.access
    if any(
        type(item) is NextcloudCredentials and item.secret == expected
        for item in gc.get_objects()
    ):
        pytest.fail("credentials object still referenced", pytrace=False)


# --- 功能 --------------------------------------------------------------------


def test_handoff_path() -> None:
    assert aweb_handoff_path(HANDOFF_ID) == f"/aweb/nextcloud/handoffs/{HANDOFF_ID}"


def test_start_redirects_with_pkce_and_flow_cookie(harness: Harness) -> None:
    response = harness.start()

    assert response.status_code == 303
    assert RESULT_HEADER not in response.headers
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}" == CLOUD_URL
    assert location.path == "/apps/mcp/oauth/authorize"
    query = parse_qs(location.query)
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["mcp"]
    assert query["client_id"] == ["synthetic-public-client"]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"][0] and query["code_challenge"][0]
    assert HANDOFF_ID not in response.headers["location"]

    cookie = response.headers["set-cookie"]
    assert cookie.startswith(FLOW_COOKIE + "=")
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert {
        "path=/aweb/nextcloud/",
        "httponly",
        "secure",
        "samesite=lax",
        f"max-age={STATE_TTL}",
    } <= attributes
    assert harness.service.preflight_ids == [HANDOFF_ID]
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


def test_callback_completes_once_without_leaking_tokens(
    harness: Harness, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    authorize = harness.begin()

    response = harness.callback(authorize["state"])

    _assert_result(response, 200, "completed")
    assert harness.service.preflight_ids == [HANDOFF_ID, HANDOFF_ID]
    assert harness.service.run_ids == [HANDOFF_ID]
    assert harness.service.credentials_matched == [True]
    assert len(harness.tokens.requests) == 1
    form = parse_qs(harness.tokens.requests[0].content.decode())
    assert form["grant_type"] == ["authorization_code"]
    assert form["redirect_uri"] == [REDIRECT_URI]
    verifier = form["code_verifier"][0]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    assert challenge.rstrip(b"=").decode() == authorize["code_challenge"]
    assert verifier not in response.text
    assert harness.markers.code not in response.text
    _assert_no_leak(harness.markers, [response], caplog, capfd)
    _assert_credentials_released(harness.markers)


@pytest.mark.parametrize(
    "next_url", ["/synthetic/next", "https://hub.example.invalid/synthetic/next"]
)
def test_allowed_next_url_is_rendered_as_link(harness: Harness, next_url: str) -> None:
    harness.service.outcome = lambda: AWebOutcome(next_url=next_url)

    response = harness.callback(harness.begin()["state"])

    _assert_result(response, 200, "completed")
    assert f'href="{next_url}"' in response.text


@pytest.mark.parametrize(
    "next_url",
    [
        "http://hub.example.invalid/next",
        "//other.example.invalid/next",
        "javascript:alert(1)",
    ],
)
def test_unsafe_next_url_is_never_linked(harness: Harness, next_url: str) -> None:
    # 不安全地址可能在构造结果时抛错，也可能被路由丢弃，两种都接受。
    harness.service.outcome = lambda: AWebOutcome(next_url=next_url)

    response = harness.callback(harness.begin()["state"])

    assert next_url not in response.text
    assert "location" not in response.headers


@pytest.mark.parametrize(
    "missing", ["settings", "service", "http_redirect", "wrong_redirect_path"]
)
def test_disabled_router_ignores_environment(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    for name, value in {
        page_config.ENV_AUTHORIZE_URL: CLOUD_URL + "/authorize",
        page_config.ENV_TOKEN_URL: CLOUD_URL + "/token",
        page_config.ENV_CLIENT_ID: "synthetic-public-client",
        page_config.ENV_REDIRECT_URI: REDIRECT_URI,
        page_config.ENV_SESSION_SECRET: secrets.token_hex(32),
    }.items():
        monkeypatch.setenv(name, value)
    service = FakeService(Markers())
    redirect_uri = {
        "http_redirect": "http://agentmgr.example.invalid" + CALLBACK_PATH,
        "wrong_redirect_path": BASE_URL + "/other/callback",
    }.get(missing, REDIRECT_URI)
    app = FastAPI()
    app.include_router(
        create_aweb_router(
            settings=None if missing == "settings" else _settings(redirect_uri),
            service=None if missing == "service" else service,
        )
    )
    browser = _client(app)

    for response in (
        browser.get(aweb_handoff_path(HANDOFF_ID)),
        browser.get(CALLBACK_PATH, params={"code": "x", "state": "y"}),
    ):
        _assert_result(response, 404, "aweb_disabled")
        assert "location" not in response.headers
        assert "set-cookie" not in response.headers
    assert service.preflight_ids == []


@pytest.mark.parametrize("handoff_id", ["synthetic", "hof_", "hof_a", "hof_bad.id"])
def test_invalid_handoff_id_is_rejected(harness: Harness, handoff_id: str) -> None:
    response = harness.browser.get(f"/aweb/nextcloud/handoffs/{handoff_id}")

    _assert_result(response, 400, "invalid_handoff_id")
    assert "set-cookie" not in response.headers
    assert harness.service.preflight_ids == []


@pytest.mark.parametrize(
    ("error", "status_code", "code"),
    [
        (AWebRejected("grant_expired", status_code=410), 410, "grant_expired"),
        (AWebRejected("handoff_not_found", status_code=404), 404, "handoff_not_found"),
        (RuntimeError("synthetic failure"), 503, "preflight_unavailable"),
    ],
)
def test_start_preflight_failure_does_not_redirect(
    harness: Harness, error: Exception, status_code: int, code: str
) -> None:
    harness.service.preflight_errors[1] = error

    response = harness.start()

    _assert_result(response, status_code, code)
    assert "location" not in response.headers
    assert "set-cookie" not in response.headers
    assert harness.tokens.requests == []


def test_full_state_store_fails_closed() -> None:
    harness = Harness(max_entries=1)
    first = harness.begin()

    _assert_result(harness.start(_client(harness.app)), 503, "busy")
    _assert_result(harness.callback(first["state"]), 200, "completed")


@pytest.mark.parametrize(
    ("failure", "status_code", "code"),
    [
        (400, 403, "token_exchange_failed"),
        (500, 403, "token_exchange_failed"),
        (httpx2.ConnectError, 503, "token_endpoint_unreachable"),
        (httpx2.ReadTimeout, 503, "token_endpoint_unreachable"),
    ],
)
def test_token_failure_is_single_attempt_and_does_not_leak(
    harness: Harness,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
    failure: Any,
    status_code: int,
    code: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    if isinstance(failure, int):
        harness.tokens.status_code = failure
    else:
        harness.tokens.error = failure

    response = harness.callback(harness.begin()["state"])

    _assert_result(response, status_code, code)
    assert len(harness.tokens.requests) == 1
    assert harness.service.run_ids == []
    _assert_no_leak(harness.markers, [response], caplog, capfd)


@pytest.mark.parametrize(
    ("error_kind", "status_code", "code"),
    [
        ("rejected", 409, "handoff_rejected"),
        ("failure", 500, "online_execution_failed"),
        ("timeout", 500, "online_execution_failed"),
    ],
)
def test_online_failure_releases_credentials_without_leaking(
    harness: Harness,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
    error_kind: str,
    status_code: int,
    code: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    # 异常文本故意带令牌，验证路由不回显也不记录异常内容。
    text = "Bearer " + harness.markers.access
    harness.service.run_error = {
        "rejected": AWebRejected("handoff_rejected", status_code=409),
        "failure": RuntimeError(text),
        "timeout": TimeoutError(text),
    }[error_kind]

    response = harness.callback(harness.begin()["state"])

    _assert_result(response, status_code, code)
    assert harness.service.run_ids == [HANDOFF_ID]
    _assert_no_leak(harness.markers, [response], caplog, capfd)
    # 替身持有的异常带有调用栈，先丢弃再检查凭据是否仍被引用。
    harness.service.run_error = None
    _assert_credentials_released(harness.markers)


def test_cancelled_online_call_releases_credentials(harness: Harness) -> None:
    state = harness.begin()["state"]
    harness.service.run_error = asyncio.CancelledError()

    # 服务内抛出 asyncio 的取消异常，TestClient 的跨线程调用把它转成这一类型。
    with pytest.raises(concurrent.futures.CancelledError):
        harness.callback(state)

    assert harness.service.run_ids == [HANDOFF_ID]
    # 服务确实收到了这份凭据，下面的释放检查才有意义。
    assert harness.service.credentials_matched == [True]
    harness.service.run_error = None
    _assert_credentials_released(harness.markers)


def test_callback_clears_flow_cookie_and_sets_security_headers(
    harness: Harness,
) -> None:
    state = harness.begin()["state"]

    response = harness.browser.get(
        CALLBACK_PATH,
        params=harness.callback_params(state),
        headers={"X-Forwarded-For": "192.0.2.10"},
    )

    _assert_result(response, 200, "completed")
    # TestClient 的固定来源名是 testclient。
    assert harness.service.origins == [("testclient", "192.0.2.10")]
    cleared = response.headers["set-cookie"].lower()
    assert cleared.startswith(FLOW_COOKIE + "=")
    assert "max-age=0" in cleared
    assert "path=/aweb/nextcloud/" in cleared
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


# --- TH-39 -------------------------------------------------------------------


def test_th39_1_redirect_uri_cannot_be_overridden(harness: Harness) -> None:
    forged = "https://other.example.invalid" + CALLBACK_PATH
    start = harness.browser.get(
        aweb_handoff_path(HANDOFF_ID), params={"redirect_uri": forged}
    )
    # 契约未规定起始路由如何处理多余参数：忽略或拒绝都可，但不得采用。
    if start.status_code == 303:
        query = parse_qs(urlsplit(start.headers["location"]).query)
        assert query["redirect_uri"] == [REDIRECT_URI]
    else:
        assert start.status_code == 400
        assert "location" not in start.headers

    state = harness.begin()["state"]
    params = harness.callback_params(state) | {"redirect_uri": forged}
    response = harness.browser.get(CALLBACK_PATH, params=params)

    _assert_result(response, 400, "callback_invalid")
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


@pytest.mark.parametrize("name", ["code", "state", "iss"])
def test_th39_1_duplicate_callback_parameter_is_rejected(
    harness: Harness, name: str
) -> None:
    params = harness.callback_params(harness.begin()["state"])
    query = urlencode([*params.items(), (name, params[name])])

    response = harness.browser.get(f"{CALLBACK_PATH}?{query}")

    _assert_result(response, 400, "callback_invalid")
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


def test_th39_2_replayed_state_is_rejected(harness: Harness) -> None:
    response = harness.start()
    state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
    flow = response.cookies[FLOW_COOKIE]
    _assert_result(harness.callback(state), 200, "completed")

    # 重新带上原 cookie，确保拒绝来自 state 已消费，而不是 cookie 已清除。
    replay = _client(harness.app).get(
        CALLBACK_PATH,
        params=harness.callback_params(state),
        headers={"Cookie": f"{FLOW_COOKIE}={flow}"},
    )

    _assert_result(replay, 400, "state_invalid")
    assert len(harness.tokens.requests) == 1
    assert harness.service.run_ids == [HANDOFF_ID]


@pytest.mark.parametrize("other_has_flow", [False, True])
def test_th39_3_callback_in_other_browser_is_rejected(
    harness: Harness, other_has_flow: bool
) -> None:
    state = harness.begin()["state"]
    other = _client(harness.app)
    if other_has_flow:
        harness.begin(other)

    response = harness.callback(state, other)

    _assert_result(response, 400, "state_invalid")
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


@pytest.mark.parametrize(
    ("status_code", "code"),
    [
        pytest.param(404, "handoff_not_found", id="th39-4-5-identity"),
        pytest.param(409, "payload_hash_mismatch", id="th39-6-payload"),
        pytest.param(410, "handoff_closed", id="th39-8-rebind"),
    ],
)
def test_th39_service_rejection_is_passed_through(
    harness: Harness, status_code: int, code: str
) -> None:
    harness.service.run_error = AWebRejected(code, status_code=status_code)

    response = harness.callback(harness.begin()["state"])

    _assert_result(response, status_code, code)
    assert harness.service.run_ids == [HANDOFF_ID]
    assert len(harness.tokens.requests) == 1


def test_th39_7_expired_state_is_rejected(harness: Harness) -> None:
    state = harness.begin()["state"]
    harness.clock.now += STATE_TTL

    response = harness.callback(state)

    _assert_result(response, 400, "state_invalid")
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


@pytest.mark.parametrize(
    ("status_code", "code"),
    [
        pytest.param(410, "grant_expired", id="th39-7-handoff-expired"),
        pytest.param(409, "request_rejected", id="th39-9-authorization-revoked"),
    ],
)
def test_th39_rejection_while_waiting_stops_before_token_exchange(
    harness: Harness, status_code: int, code: str
) -> None:
    state = harness.begin()["state"]
    harness.service.preflight_errors[2] = AWebRejected(code, status_code=status_code)

    response = harness.callback(state)

    _assert_result(response, status_code, code)
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []


def test_upstream_authorization_error_is_not_echoed(
    harness: Harness, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    state = harness.begin()["state"]

    response = harness.browser.get(
        CALLBACK_PATH,
        params={
            "error": "access_denied",
            "state": state,
            "error_description": harness.markers.detail,
            "error_uri": CLOUD_URL + "/" + harness.markers.detail,
        },
    )

    _assert_result(response, 400, "authorization_incomplete")
    assert harness.tokens.requests == []
    assert harness.service.run_ids == []
    assert harness.markers.detail not in response.text
    # 测试客户端自身会记录请求 URL，只排除这一来源。
    server_logs = " ".join(
        record.getMessage()
        for record in caplog.records
        if not record.name.startswith("httpx")
    )
    assert harness.markers.detail not in server_logs


@pytest.mark.parametrize("stage", ["start", "callback"])
@pytest.mark.parametrize(
    "code", ["write_not_completed", "write_result_unknown", "grant_expired"]
)
def test_unknown_write_page_never_invites_resubmission(
    harness: Harness, stage: str, code: str
) -> None:
    error = AWebRejected(code, status_code=409, write_outcome_unknown=True)
    if stage == "start":
        harness.service.preflight_errors[1] = error
        response = harness.start()
    else:
        harness.service.run_error = error
        response = harness.callback(harness.begin()["state"])

    _assert_result(response, 409, code)
    assert "写入可能已经发生" in response.text
    assert "请勿重复提交" in response.text
    assert "等待核对" in response.text
    assert "请求未被接受" not in response.text
    assert "重新提交原请求" not in response.text


@pytest.mark.parametrize(
    ("status_code", "code", "expected"),
    [
        (410, "handoff_completed", "该步骤已完成，无需重新提交"),
        (410, "handoff_cancelled", "该步骤已取消，重新提交原请求不会恢复"),
        (409, "plan_changed", "需由授权人员核对后才能解除阻断"),
    ],
)
def test_final_outcome_page_never_invites_resubmitting_the_original(
    harness: Harness, status_code: int, code: str, expected: str
) -> None:
    harness.service.preflight_errors[1] = AWebRejected(code, status_code=status_code)
    response = harness.browser.get(aweb_handoff_path("hof_synthetic_final"))
    _assert_result(response, status_code, code)
    assert expected in response.text
    assert "原幂等键" not in response.text


# --- 部署入口 ----------------------------------------------------------------

PAGE_REDIRECT_URI = BASE_URL + "/admin/governance/oauth/callback"
ENTRY_CONFIG_NAMES = (
    factory.ENV_AWEB_REDIRECT_URI,
    page_config.ENV_AUTHORIZE_URL,
    page_config.ENV_TOKEN_URL,
    page_config.ENV_CLIENT_ID,
    page_config.ENV_REDIRECT_URI,
    page_config.ENV_SESSION_SECRET,
)


@pytest.fixture()
def entry_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """清掉宿主环境的影响，写入一套完整的合成配置，两个开关保持未设置。"""
    for name in (
        ENABLE_NEXTCLOUD_B2_ENV,
        factory.ENABLE_NEXTCLOUD_AWEB_ENV,
        page_config.ENV_SESSION_TTL,
        page_config.ENV_STATE_TTL,
        page_config.ENV_TOKEN_TIMEOUT,
        "AJAIMGR_B2_ALLOWED_ORIGINS",
        "AJAIMGR_B2_TRUSTED_PROXIES",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", urlsplit(BASE_URL).netloc)
    values = dict(
        zip(
            ENTRY_CONFIG_NAMES,
            (
                REDIRECT_URI,
                CLOUD_URL + "/apps/mcp/oauth/authorize",
                CLOUD_URL + "/apps/mcp/oauth/token",
                "synthetic-public-client",
                PAGE_REDIRECT_URI,
                secrets.token_hex(32),
            ),
            strict=True,
        )
    )
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return values


@pytest.mark.parametrize("b2_switch", [None, "", "false", "1"])
def test_entry_refuses_to_start_without_b2(
    entry_env: dict[str, str], monkeypatch: pytest.MonkeyPatch, b2_switch: str | None
) -> None:
    if b2_switch is not None:
        monkeypatch.setenv(ENABLE_NEXTCLOUD_B2_ENV, b2_switch)
    monkeypatch.setenv(factory.ENABLE_NEXTCLOUD_AWEB_ENV, "true")

    with pytest.raises(RuntimeError, match="disabled"):
        factory.relay_asgi_app()


@pytest.mark.parametrize("configured", [True, False])
@pytest.mark.parametrize("aweb_switch", [None, "", "false", "1"])
def test_entry_without_aweb_switch_has_no_relay_paths(
    entry_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    aweb_switch: str | None,
    configured: bool,
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_B2_ENV, "true")
    if aweb_switch is not None:
        monkeypatch.setenv(factory.ENABLE_NEXTCLOUD_AWEB_ENV, aweb_switch)
    if not configured:
        for name in ENTRY_CONFIG_NAMES:
            monkeypatch.delenv(name)

    browser = _client(factory.relay_asgi_app())

    assert browser.get("/health").status_code == 200
    for path in (aweb_handoff_path(HANDOFF_ID), CALLBACK_PATH):
        response = browser.get(path)
        assert response.status_code == 404
        assert RESULT_HEADER not in response.headers
        assert "location" not in response.headers
        assert "set-cookie" not in response.headers


@pytest.mark.parametrize("missing", ENTRY_CONFIG_NAMES)
def test_entry_with_aweb_switch_blocks_on_missing_config(
    entry_env: dict[str, str], monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_B2_ENV, "true")
    monkeypatch.setenv(factory.ENABLE_NEXTCLOUD_AWEB_ENV, "true")
    monkeypatch.delenv(missing)

    with pytest.raises(TrustedPageConfigError):
        factory.relay_asgi_app()


def test_entry_with_aweb_switch_mounts_relay_paths(
    entry_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_B2_ENV, "true")
    monkeypatch.setenv(factory.ENABLE_NEXTCLOUD_AWEB_ENV, "true")

    browser = _client(factory.relay_asgi_app())

    # 两个请求都在查库和访问上游之前被拒绝。
    _assert_result(
        browser.get("/aweb/nextcloud/handoffs/synthetic"), 400, "invalid_handoff_id"
    )
    _assert_result(
        browser.get(CALLBACK_PATH, params={"code": "x", "state": "y"}),
        400,
        "state_invalid",
    )


def test_aweb_settings_use_the_relay_redirect_uri(
    entry_env: dict[str, str],
) -> None:
    settings = factory.aweb_settings_from_env()

    assert settings.redirect_uri == REDIRECT_URI
    assert settings.authorize_url == entry_env[page_config.ENV_AUTHORIZE_URL]
    assert settings.token_url == entry_env[page_config.ENV_TOKEN_URL]
    assert settings.client_id == entry_env[page_config.ENV_CLIENT_ID]


@pytest.mark.parametrize(
    ("missing", "code"),
    [
        (factory.ENV_AWEB_REDIRECT_URI, "invalid_config"),
        *((name, "missing_config") for name in ENTRY_CONFIG_NAMES[1:]),
    ],
)
def test_aweb_settings_require_every_value(
    entry_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    missing: str,
    code: str,
) -> None:
    monkeypatch.delenv(missing)

    with pytest.raises(TrustedPageConfigError) as raised:
        factory.aweb_settings_from_env()

    assert raised.value.code == code


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (factory.ENV_AWEB_REDIRECT_URI, "  "),
        (
            factory.ENV_AWEB_REDIRECT_URI,
            "http://agentmgr.example.invalid" + CALLBACK_PATH,
        ),
        (
            factory.ENV_AWEB_REDIRECT_URI,
            "https://" + "synthetic" + "@" + "agentmgr.example.invalid" + CALLBACK_PATH,
        ),
        (factory.ENV_AWEB_REDIRECT_URI, REDIRECT_URI + "?synthetic=1"),
        (factory.ENV_AWEB_REDIRECT_URI, REDIRECT_URI + "#synthetic"),
        (factory.ENV_AWEB_REDIRECT_URI, PAGE_REDIRECT_URI),
        (page_config.ENV_AUTHORIZE_URL, CLOUD_URL + "/oauth/authorize"),
    ],
)
def test_aweb_settings_reject_invalid_values(
    entry_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    value: str,
) -> None:
    monkeypatch.setenv(name, value)

    with pytest.raises(TrustedPageConfigError) as raised:
        factory.aweb_settings_from_env()

    assert raised.value.code == "invalid_config"
