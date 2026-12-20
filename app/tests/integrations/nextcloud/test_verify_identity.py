"""身份回验契约（ADR-011 §3.1 第 2 条）：统一轻量 MCP 调用取 uid。

成功判据必须解析 MCP 结果层（HTTP 200 + 无 JSON-RPC error + ``X-User-Id``
非空）；其余一切（401 挑战、403、5xx、超时、畸形响应、头缺失、版本不符）
fail closed 映射为稳定错误码；回验失败不重试；失败立即使缓存条目失效。
"""

from __future__ import annotations

import httpx2
import pytest

from app.integrations.nextcloud.client import NextcloudMcpAdapter
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError
from app.integrations.nextcloud.recheck_cache import RecheckCache
from app.integrations.nextcloud.transport import UpstreamTransport

from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_CHALLENGE,
    SYNTHETIC_UID,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import (
    make_adapter,
    make_cache,
    make_config,
    run,
)


def _credentials() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def _verify(adapter: NextcloudMcpAdapter):
    return adapter.verify_identity(
        _credentials(), client_addr="203.0.113.7", forwarded_for="198.51.100.1"
    )


def test_verify_identity_success_returns_uid() -> None:
    adapter = make_adapter(FakeUpstream())
    verification = run(_verify(adapter))
    assert verification.uid == SYNTHETIC_UID
    assert verification.verified_at > 0
    assert verification.from_cache is False


def test_verify_identity_uses_lightweight_initialize_once() -> None:
    # 一次回验 = initialize(200) + notifications/initialized(202)；无 tools 调用。
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    run(_verify(adapter))
    methods = [item["rpc_method"] for item in fake.received]
    assert methods == ["initialize", "notifications/initialized"]


def test_verify_identity_401_fails_closed_and_keeps_challenge() -> None:
    fake = FakeUpstream()
    fake.accepted_authorization = "Basic something-else-synthetic"
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_unauthorized"
    assert excinfo.value.status == 401
    assert excinfo.value.www_authenticate == SYNTHETIC_CHALLENGE
    assert "resource_metadata" in (excinfo.value.www_authenticate or "")
    # 异常文本与日志都不含凭据原值。
    for rendered in (str(excinfo.value), repr(excinfo.value)):
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered


def test_verify_identity_403_fails_closed() -> None:
    fake = FakeUpstream()
    fake.force_status_by_method = {"*": [403]}
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_forbidden"


def test_verify_identity_503_fails_closed_without_retry() -> None:
    fake = FakeUpstream()
    fake.force_status_by_method = {"initialize": [503]}
    adapter = make_adapter(fake, make_config(read_retries=2))
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_unavailable"
    # 回验不重试：initialize 只打到上游一次。
    initialize_calls = [
        item for item in fake.received if item["rpc_method"] == "initialize"
    ]
    assert len(initialize_calls) == 1


def _adapter_over_transport(transport: httpx2.AsyncBaseTransport):
    config = make_config(read_retries=3)
    client = httpx2.AsyncClient(transport=transport, trust_env=False)
    return NextcloudMcpAdapter(
        config, transport=UpstreamTransport(config, http_client=client)
    )


def test_verify_identity_timeout_fails_closed() -> None:
    class TimeoutTransport(httpx2.AsyncBaseTransport):
        def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            raise httpx2.ReadTimeout("synthetic timeout")

    adapter = _adapter_over_transport(TimeoutTransport())
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_timeout"


def test_verify_identity_connection_error_fails_closed() -> None:
    class BrokenTransport(httpx2.AsyncBaseTransport):
        def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            raise httpx2.ConnectError("synthetic refusal")

    adapter = _adapter_over_transport(BrokenTransport())
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_connection_error"


@pytest.mark.parametrize(
    "corrupt",
    ["non_json", "no_result", "bad_jsonrpc_version", "missing_protocol_version"],
)
def test_verify_identity_malformed_responses_fail_closed(corrupt: str) -> None:
    fake = FakeUpstream(corrupt=corrupt)
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_bad_response"


def test_verify_identity_jsonrpc_error_is_not_success() -> None:
    # HTTP 200 + JSON-RPC error 不是成功（不能只看状态码）。
    fake = FakeUpstream(initialize_error=True)
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_jsonrpc_error"


def test_verify_identity_unknown_protocol_version_fails_closed() -> None:
    fake = FakeUpstream(protocol_version="1999-01-01")
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_protocol_version_mismatch"


def test_verify_identity_missing_user_id_header_fails_closed() -> None:
    # X-User-Id 是 Nextcloud 核心行为而非上游应用契约：缺失必须按失败处理。
    fake = FakeUpstream(user_id=None)
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "identity_header_missing"


def test_verify_identity_uses_cache_within_ttl() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake, cache=make_cache())
    first = run(_verify(adapter))
    second = run(_verify(adapter))
    assert first.from_cache is False
    assert second.from_cache is True
    assert second.uid == first.uid
    # 第二次回验完全来自缓存：上游请求数不变（第一次的 2 个请求）。
    assert len(fake.received) == 2


def test_verify_identity_cache_disabled_without_salt() -> None:
    fake = FakeUpstream()
    cache = make_cache(salt=None)
    adapter = make_adapter(fake, cache=cache)
    assert cache.enabled is False
    run(_verify(adapter))
    run(_verify(adapter))
    # 盐缺失 → 缓存禁用 → 每次都真实回验（2 次调用 × 2 请求）。
    assert len(fake.received) == 4


def test_verify_failure_invalidates_cache_entry() -> None:
    class RecordingCache(RecheckCache):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.invalidations = 0

        def invalidate(self, credentials):
            self.invalidations += 1
            super().invalidate(credentials)

    cache = RecordingCache(salt="synthetic-recheck-salt")
    fake = FakeUpstream()
    adapter = make_adapter(fake, cache=cache)
    # 模拟上游撤销：更换接受的凭据 → 回验失败 → 对应条目被失效。
    fake.accepted_authorization = "Basic other-synthetic-value"
    with pytest.raises(NextcloudUpstreamError):
        run(_verify(adapter))
    assert cache.invalidations == 1


def test_cache_hit_within_ttl_accepts_revoked_credentials() -> None:
    # ADR-011 §3.10：短 TTL 缓存只会让已撤销凭据在 TTL 内继续被受理；
    # 其后的转发被上游以 401 拒绝，不产生上游副作用。
    fake = FakeUpstream()
    adapter = make_adapter(fake, cache=make_cache())
    run(_verify(adapter))
    fake.accepted_authorization = "Basic other-synthetic-value"
    second = run(_verify(adapter))
    assert second.from_cache is True
    assert len(fake.received) == 2  # 撤销后的回验未触达上游


def test_verify_identity_never_retries_on_transport_error() -> None:
    attempts = 0

    class CountingBrokenTransport(httpx2.AsyncBaseTransport):
        def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            nonlocal attempts
            attempts += 1
            raise httpx2.ConnectError("synthetic refusal")

    adapter = _adapter_over_transport(CountingBrokenTransport())
    with pytest.raises(NextcloudUpstreamError):
        run(_verify(adapter))
    # 配置了只读重试，回验仍然只尝试一次（回验失败不重试）。
    assert attempts == 1


def test_verify_identity_rejects_response_id_mismatch() -> None:
    # N5：响应 id 与请求 id 不一致 → 无法绑定到请求，fail closed。
    fake = FakeUpstream(corrupt="id_mismatch")
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(_verify(adapter))
    assert excinfo.value.code == "upstream_bad_response"
