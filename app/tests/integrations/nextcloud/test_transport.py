"""传输契约：请求头白名单、无 Origin、XFF 追加、体量上限、响应头剥离。"""

from __future__ import annotations

import httpx2
import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError
from app.integrations.nextcloud.transport import (
    UpstreamTransport,
    append_forwarded_for,
    forwardable_headers,
)

from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_CHALLENGE,
    SYNTHETIC_SET_COOKIE,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import (
    FAKE_URL,
    make_adapter,
    make_config,
    run,
)


def _credentials() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def test_requests_use_header_allowlist_and_no_origin() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    run(adapter.list_tools(_credentials(), client_addr="203.0.113.7"))
    for request in fake.received:
        headers = request["headers"]
        assert headers["accept"] == "application/json, text/event-stream"
        assert headers["content-type"] == "application/json"
        assert headers["authorization"] == SYNTHETIC_BASIC
        # 客户端其它头不转发；绝不含 Origin。
        assert "origin" not in headers
        assert "user-agent" not in headers
        assert "cookie" not in headers
    # 握手后的请求带协议版本头；initialize 本身不带。
    initialize = fake.received[0]["headers"]
    assert "mcp-protocol-version" not in initialize
    tools_list = fake.received[-1]["headers"]
    assert tools_list["mcp-protocol-version"] == "2025-06-18"


def test_forwarded_for_is_appended_not_overwritten() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    run(
        adapter.list_tools(
            _credentials(), client_addr="203.0.113.7", forwarded_for="198.51.100.1, 198.51.100.2"
        )
    )
    xff = fake.received[0]["headers"]["x-forwarded-for"]
    # 追加语义：现有链在前，真实客户端地址在后，绝不覆盖。
    assert xff == "198.51.100.1, 198.51.100.2, 203.0.113.7"


def test_no_forwarded_header_without_client_addr() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    run(adapter.list_tools(_credentials()))
    assert "x-forwarded-for" not in fake.received[0]["headers"]


def test_append_forwarded_for_unit() -> None:
    assert append_forwarded_for(None, "203.0.113.7") == "203.0.113.7"
    assert append_forwarded_for("", "203.0.113.7") == "203.0.113.7"
    assert append_forwarded_for("198.51.100.1", "203.0.113.7") == (
        "198.51.100.1, 203.0.113.7"
    )
    with pytest.raises(ValueError):
        append_forwarded_for("198.51.100.1", "  ")


def test_forwardable_headers_strips_cookies_keeps_challenge() -> None:
    headers = httpx2.Headers(
        [
            ("content-type", "application/json"),
            ("set-cookie", SYNTHETIC_SET_COOKIE),
            ("set-cookie", "second=synthetic; Path=/"),
            ("www-authenticate", SYNTHETIC_CHALLENGE),
            ("retry-after", "1"),
            ("x-unlisted", "synthetic"),
        ]
    )
    forwardable = forwardable_headers(headers)
    names = [name for name, _value in forwardable]
    assert "set-cookie" not in names
    assert "x-unlisted" not in names
    assert ("www-authenticate", SYNTHETIC_CHALLENGE) in forwardable
    assert ("retry-after", "1") in forwardable
    assert ("content-type", "application/json") in forwardable
    # 凭据与 cookie 值不进入可转发头集合。
    rendered = repr(forwardable)
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered


def test_forwardable_headers_from_real_401_response() -> None:
    # 端到端：假上游 401 响应（含挑战与 cookie）→ 剥离处理保留挑战、剥离 cookie。
    fake = FakeUpstream()
    fake.accepted_authorization = "Basic other-synthetic"
    client = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=fake), trust_env=False)

    async def _fetch() -> httpx2.Response:
        return await client.post(
            FAKE_URL,
            headers={"Authorization": SYNTHETIC_BASIC, "Accept": "application/json"},
        )

    response = run(_fetch())
    assert response.status_code == 401
    forwardable = forwardable_headers(response.headers)
    assert ("www-authenticate", SYNTHETIC_CHALLENGE) in forwardable
    assert not [name for name, _ in forwardable if name == "set-cookie"]


def test_response_size_limit_fails_closed() -> None:
    fake = FakeUpstream(oversize_body_bytes=4096)
    config = make_config(max_response_bytes=1024)
    adapter = make_adapter(fake, config)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_response_too_large"
    assert excinfo.value.status == 200


@pytest.mark.parametrize(
    ("status", "code"),
    [(405, "upstream_method_not_allowed"), (406, "upstream_not_acceptable")],
)
def test_upstream_status_codes_map_to_stable_errors(status: int, code: str) -> None:
    fake = FakeUpstream(force_status_by_method={"*": [status]})
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == code
    assert excinfo.value.status == status


def test_unexpected_status_maps_to_stable_error() -> None:
    fake = FakeUpstream(force_status_by_method={"initialize": [500]})
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_unexpected_status"


def test_503_keeps_retry_after_via_forwardable_headers() -> None:
    headers = httpx2.Headers([("retry-after", "1"), ("content-type", "text/plain")])
    forwardable = forwardable_headers(headers)
    assert ("retry-after", "1") in forwardable


def test_config_url_is_used_for_every_request() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake, make_config(upstream_url=FAKE_URL))
    run(adapter.list_tools(_credentials()))
    assert all(item["path"] == "/apps/mcp/" for item in fake.received)


def test_self_built_client_disables_trust_env() -> None:
    # N3：自建客户端必须显式 trust_env=False（出口卫生：宿主的代理 /
    # SSL 环境变量不得改变上游请求去向或信任根；TLS 校验保持开启）。
    transport = UpstreamTransport(make_config())
    assert transport._client.trust_env is False


def test_injected_client_must_not_trust_env() -> None:
    # N3：注入的客户端若 trust_env=True，fail closed 拒绝。
    trusting = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=FakeUpstream()), trust_env=True
    )
    with pytest.raises(ValueError) as excinfo:
        UpstreamTransport(make_config(), http_client=trusting)
    assert "trust_env" in str(excinfo.value)


def test_readonly_retry_does_not_retry_on_timeout() -> None:
    # N1：超时不重试（上游可能仍在处理）——即便配置了只读重试也只尝试一次。
    attempts = 0

    class TimingOutTransport(httpx2.AsyncBaseTransport):
        def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            nonlocal attempts
            attempts += 1
            raise httpx2.ReadTimeout("synthetic timeout")

    from app.integrations.nextcloud.client import NextcloudMcpAdapter

    config = make_config(read_retries=3)
    client = httpx2.AsyncClient(transport=TimingOutTransport(), trust_env=False)
    adapter = NextcloudMcpAdapter(
        config, transport=UpstreamTransport(config, http_client=client)
    )
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_timeout"
    assert attempts == 1
