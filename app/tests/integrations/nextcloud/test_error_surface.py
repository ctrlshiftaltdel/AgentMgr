"""错误面契约：稳定码进日志，凭据与业务内容不进异常文本与日志。

业务错误的内容（上游文案、cookie 值）只进 MCP 响应（返回值），供 #112
带内转发；异常 / 日志面只有稳定码与计数（W3-38 §3.7、ADR-011 §3.10）。
"""

from __future__ import annotations

import logging

import httpx2
import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import (
    NextcloudConfigError,
    NextcloudUpstreamError,
)

from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_CHALLENGE,
    SYNTHETIC_SET_COOKIE,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import make_adapter, make_config, run


def _credentials() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def test_upstream_error_text_is_code_only() -> None:
    error = NextcloudUpstreamError(
        "upstream_unauthorized",
        status=401,
        detail="status_401",
        www_authenticate=SYNTHETIC_CHALLENGE,
    )
    assert str(error) == "upstream_unauthorized"
    assert repr(error) == "NextcloudUpstreamError('upstream_unauthorized')"
    # detail 与挑战只作为属性存在，不随异常文本扩散。
    assert error.detail == "status_401"
    assert error.www_authenticate == SYNTHETIC_CHALLENGE


def test_config_error_text_is_code_only() -> None:
    error = NextcloudConfigError("upstream_url_missing")
    assert str(error) == "upstream_url_missing"
    assert error.code == "upstream_url_missing"


def test_failed_call_leaks_no_secret_via_exception_or_logging(caplog) -> None:
    fake = FakeUpstream(send_set_cookie=True)
    fake.accepted_authorization = "Basic other-synthetic-value"
    adapter = make_adapter(fake)
    with caplog.at_level(logging.DEBUG, logger=""):
        with pytest.raises(NextcloudUpstreamError) as excinfo:
            run(adapter.verify_identity(_credentials()))
    rendered = " ".join(
        [str(excinfo.value), repr(excinfo.value), repr(excinfo.value.__dict__)]
    )
    # 401 挑战与响应头不携带凭据；cookie 只在上游响应侧，被适配器丢弃。
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered
        assert fragment not in SYNTHETIC_CHALLENGE
    assert SYNTHETIC_SET_COOKIE not in rendered
    # 适配器自身不产生任何日志输出（审计由调用方按稳定码记录）。
    adapter_logs = [record for record in caplog.records if "nextcloud" in record.name]
    assert adapter_logs == []


def test_business_error_text_stays_out_of_exception_path() -> None:
    # isError 的上游文案只进返回值（MCP 响应），适配器不抛含业务内容的异常。
    fake = FakeUpstream(tool_behaviors={"mcp_guide": "is_error"})
    adapter = make_adapter(fake)
    outcome = run(adapter.tool_guide("mcp_guide", _credentials()))
    assert outcome.is_error is True
    assert outcome.content == ({"type": "text", "text": "synthetic business error"},)


def test_transport_error_detail_is_exception_class_name_only() -> None:
    from app.integrations.nextcloud.client import NextcloudMcpAdapter
    from app.integrations.nextcloud.transport import UpstreamTransport

    class BrokenTransport(httpx2.AsyncBaseTransport):
        def handle_async_request(self, request):
            raise httpx2.ConnectError("synthetic refusal with maybe-sensitive context")

    config = make_config()
    client = httpx2.AsyncClient(transport=BrokenTransport(), trust_env=False)
    adapter = NextcloudMcpAdapter(
        config, transport=UpstreamTransport(config, http_client=client)
    )
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.verify_identity(_credentials()))
    # detail 只含异常类名，不含底层消息。
    assert excinfo.value.detail == "ConnectError"
    assert "sensitive" not in str(excinfo.value)
    assert "sensitive" not in repr(excinfo.value)


def test_jsonrpc_error_code_recorded_without_message_in_errors() -> None:
    # JSON-RPC error 归一化为 outcome：码与文案在返回值里，稳定码在异常里。
    fake = FakeUpstream(tool_behaviors={"unknown_tool": "jsonrpc_error"})
    adapter = make_adapter(fake)
    outcome = run(adapter.call_tool("unknown_tool", {}, _credentials(), readonly=True))
    assert outcome.jsonrpc_code == -32602
    assert outcome.jsonrpc_message == "Unknown tool"
