"""A-Web 路由：回调 iss 精确匹配与单个待办的未消费授权上限（#171）。

服务与令牌端点均为进程内替身，不访问网络和数据库。
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.integrations.nextcloud_b2.aweb import aweb_handoff_path, create_aweb_router
from app.security.approval.config import TrustedPageSettings
from app.security.approval.store import OneTimeStore

BASE_URL = "https://relay.example.invalid"
CLOUD_URL = "https://cloud.example.invalid"
ISSUER = CLOUD_URL + "/apps/mcp"
CALLBACK_PATH = "/aweb/nextcloud/oauth/callback"
RESULT_HEADER = "X-AgentMgr-AWeb-Result"
HANDOFF_ID = "hof_synthetic_0001"
OTHER_HANDOFF_ID = "hof_synthetic_0002"
STATE_TTL = 120


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FakeService:
    def __init__(self) -> None:
        self.runs = 0
        self.arrivals = 0
        self.wait_for = 0
        self.gate: asyncio.Event | None = None

    async def preflight(self, *, handoff_id: str) -> None:
        if self.gate is None:
            return
        # 等所有并发请求都越过预检后再一起签发。
        self.arrivals += 1
        if self.arrivals >= self.wait_for:
            self.gate.set()
        await asyncio.wait_for(self.gate.wait(), timeout=5)

    async def run_online(self, **_kwargs: Any) -> None:
        self.runs += 1


class Harness:
    def __init__(
        self,
        *,
        authorize_url: str = ISSUER + "/oauth/authorize",
        **router_options: Any,
    ) -> None:
        self.clock = Clock()
        self.service = FakeService()
        self.token_requests = 0
        settings = TrustedPageSettings(
            authorize_url=authorize_url,
            token_url=ISSUER + "/oauth/token",
            client_id="synthetic-public-client",
            redirect_uri=BASE_URL + CALLBACK_PATH,
            session_secret=secrets.token_hex(32),
            state_ttl_seconds=STATE_TTL,
        )
        self.app = FastAPI()
        self.app.include_router(
            create_aweb_router(
                settings=settings,
                service=self.service,
                state_store=OneTimeStore(clock=self.clock),
                token_transport=httpx2.MockTransport(self._token),
                clock=self.clock,
                **router_options,
            )
        )

    def _token(self, _request: httpx2.Request) -> httpx2.Response:
        self.token_requests += 1
        return httpx2.Response(
            200,
            json={"access_token": secrets.token_hex(16), "token_type": "Bearer"},
        )

    def browser(self) -> TestClient:
        return TestClient(self.app, base_url=BASE_URL, follow_redirects=False)


def _start(browser: TestClient, handoff_id: str = HANDOFF_ID) -> Any:
    return browser.get(aweb_handoff_path(handoff_id))


def _state(response: Any) -> str:
    assert response.status_code == 303
    return parse_qs(urlsplit(response.headers["location"]).query)["state"][0]


def _assert_result(response: Any, status_code: int, code: str) -> None:
    assert response.status_code == status_code
    assert response.headers[RESULT_HEADER] == code


@pytest.mark.parametrize("extra", [{}, {"iss": ISSUER}], ids=["absent", "exact"])
def test_absent_or_exact_issuer_is_accepted(extra: dict[str, str]) -> None:
    harness = Harness()
    browser = harness.browser()
    params = {"code": "synthetic-code", "state": _state(_start(browser)), **extra}

    _assert_result(browser.get(CALLBACK_PATH, params=params), 200, "completed")
    assert harness.service.runs == 1


@pytest.mark.parametrize(
    "issuer",
    [
        "",
        CLOUD_URL,
        ISSUER + "/",
        ISSUER.upper(),
        ISSUER + "/synthetic-marker",
        "https://synthetic-marker.example.invalid/apps/mcp",
    ],
)
def test_wrong_issuer_is_rejected_without_echo(issuer: str) -> None:
    harness = Harness()
    browser = harness.browser()
    started = _start(browser)
    state = _state(started)
    flow = started.cookies["ajaimgr_aweb_flow"]

    response = browser.get(
        CALLBACK_PATH,
        params={"code": "synthetic-code", "state": state, "iss": issuer},
    )

    _assert_result(response, 400, "issuer_mismatch")
    surface = response.text + repr(list(response.headers.multi_items()))
    assert "synthetic-marker" not in surface
    assert harness.token_requests == 0
    assert harness.service.runs == 0
    # 拒绝同时消费了 state，带原 cookie 改用正确的 iss 也不能重试。
    replay = harness.browser().get(
        CALLBACK_PATH,
        params={"code": "synthetic-code", "state": state, "iss": ISSUER},
        headers={"Cookie": "ajaimgr_aweb_flow=" + flow},
    )
    _assert_result(replay, 400, "state_invalid")


@pytest.mark.parametrize(
    ("issuer", "code"),
    [(ISSUER, "authorization_incomplete"), (CLOUD_URL, "issuer_mismatch")],
)
def test_error_callback_checks_issuer(issuer: str, code: str) -> None:
    harness = Harness()
    browser = harness.browser()
    params = {
        "error": "access_denied",
        "state": _state(_start(browser)),
        "iss": issuer,
        "error_description": "synthetic-marker",
    }

    response = browser.get(CALLBACK_PATH, params=params)

    _assert_result(response, 400, code)
    assert "synthetic-marker" not in response.text
    assert harness.token_requests == 0


@pytest.mark.parametrize(
    "authorize_url",
    [
        CLOUD_URL + "/oauth/authorize",
        ISSUER + "/oauth/authorize?x=1",
        "http://cloud.example.invalid/apps/mcp/oauth/authorize",
    ],
)
def test_unrecognized_authorize_url_disables_routes(authorize_url: str) -> None:
    harness = Harness(authorize_url=authorize_url)

    _assert_result(_start(harness.browser()), 404, "aweb_disabled")


def test_pending_cap_is_per_handoff_and_keeps_existing_flows() -> None:
    harness = Harness()
    first = harness.browser()
    first_state = _state(_start(first))
    for _ in range(2):
        _state(_start(harness.browser()))

    refused = _start(harness.browser())

    _assert_result(refused, 429, "too_many_pending")
    assert "location" not in refused.headers
    assert "set-cookie" not in refused.headers
    assert HANDOFF_ID not in refused.text
    _state(_start(harness.browser(), OTHER_HANDOFF_ID))
    # 最早的授权没有被驱逐，消费后释放一个名额。
    params = {"code": "synthetic-code", "state": first_state}
    _assert_result(first.get(CALLBACK_PATH, params=params), 200, "completed")
    _state(_start(harness.browser()))
    _assert_result(_start(harness.browser()), 429, "too_many_pending")


def test_expired_flows_release_the_cap() -> None:
    harness = Harness(max_pending_per_handoff=1)
    _state(_start(harness.browser()))
    harness.clock.now += STATE_TTL - 1
    _assert_result(_start(harness.browser()), 429, "too_many_pending")

    harness.clock.now += 1

    _state(_start(harness.browser()))


def test_concurrent_starts_cannot_exceed_the_cap() -> None:
    harness = Harness(max_pending_per_handoff=2)

    async def start_together() -> list[int]:
        harness.service.gate = asyncio.Event()
        harness.service.wait_for = 8
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=harness.app), base_url=BASE_URL
        ) as client:
            responses = await asyncio.gather(
                *(client.get(aweb_handoff_path(HANDOFF_ID)) for _ in range(8))
            )
        return sorted(response.status_code for response in responses)

    assert asyncio.run(start_together()) == [303] * 2 + [429] * 6


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_invalid_cap_is_refused(limit: Any) -> None:
    with pytest.raises(ValueError):
        create_aweb_router(max_pending_per_handoff=limit)
