"""工具调用契约：原名透传、业务拒绝识别为失败、写请求不自动重试。"""

from __future__ import annotations

import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError

from app.tests.integrations.nextcloud.fake_upstream import (
    SYNTHETIC_BASIC,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import (
    make_adapter,
    make_config,
    run,
)


def _credentials() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def test_call_tool_forwards_by_original_name_and_normalizes() -> None:
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    outcome = run(
        adapter.call_tool("files_list", {"path": "/"}, _credentials(), readonly=True)
    )
    assert outcome.is_error is False
    assert outcome.error_kind is None
    assert outcome.content == ({"type": "text", "text": "synthetic ok"},)
    assert outcome.structured_content == {"synthetic": True, "tool": "files_list"}
    call = [item for item in fake.received if item["rpc_method"] == "tools/call"][0]
    import json

    params = json.loads(call["body"])["params"]
    assert params == {"name": "files_list", "arguments": {"path": "/"}}


def test_call_tool_is_error_is_recognized_as_failure() -> None:
    # HTTP 200 + result.isError=true 必须识别为调用失败，不得当作成功。
    fake = FakeUpstream(tool_behaviors={"mcp_guide_no_module": "is_error"})
    adapter = make_adapter(fake)
    outcome = run(
        adapter.call_tool(
            "mcp_guide_no_module", {}, _credentials(), readonly=True
        )
    )
    assert outcome.is_error is True
    assert outcome.error_kind == "tool_error"
    assert outcome.content == ({"type": "text", "text": "synthetic business error"},)
    assert outcome.structured_content is None


def test_call_tool_jsonrpc_error_is_recognized_as_failure() -> None:
    # 未知工具形态：HTTP 200 + JSON-RPC -32602。
    fake = FakeUpstream(tool_behaviors={"no_such_tool": "jsonrpc_error"})
    adapter = make_adapter(fake)
    outcome = run(
        adapter.call_tool("no_such_tool", {}, _credentials(), readonly=True)
    )
    assert outcome.is_error is True
    assert outcome.error_kind == "jsonrpc_error"
    assert outcome.jsonrpc_code == -32602
    assert outcome.jsonrpc_message == "Unknown tool"


def test_call_tool_write_request_never_retries() -> None:
    # 写请求（readonly=False）不自动重试：503 一次即失败，上游只见一次调用。
    fake = FakeUpstream(force_status_by_method={"tools/call": [503]})
    adapter = make_adapter(fake, make_config(read_retries=3))
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(
            adapter.call_tool("files_mkdir", {"path": "/x"}, _credentials(), readonly=False)
        )
    assert excinfo.value.code == "upstream_unavailable"
    call_attempts = [item for item in fake.received if item["rpc_method"] == "tools/call"]
    assert len(call_attempts) == 1


def test_call_tool_readonly_request_can_retry() -> None:
    fake = FakeUpstream(force_status_by_method={"tools/call": [503]})
    adapter = make_adapter(fake, make_config(read_retries=1))
    outcome = run(
        adapter.call_tool("files_list", {"path": "/"}, _credentials(), readonly=True)
    )
    assert outcome.is_error is False
    call_attempts = [item for item in fake.received if item["rpc_method"] == "tools/call"]
    assert len(call_attempts) == 2


def test_call_tool_unauthorized_fails_closed() -> None:
    fake = FakeUpstream()
    fake.accepted_authorization = "Bearer revoked-synthetic-token"
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.call_tool("files_list", {}, _credentials(), readonly=True))
    assert excinfo.value.code == "upstream_unauthorized"
    assert excinfo.value.www_authenticate is not None


@pytest.mark.parametrize(
    ("name", "arguments"),
    [("", {}), ("files_list", ["not", "a", "mapping"]), (None, {})],
)
def test_call_tool_rejects_invalid_call_shape(name: object, arguments: object) -> None:
    adapter = make_adapter(FakeUpstream())
    with pytest.raises(ValueError):
        run(
            adapter.call_tool(
                name, arguments, _credentials(), readonly=True
            )  # type: ignore[arg-type]
        )


def test_tool_guide_returns_single_tool_result() -> None:
    # mcp_guide 单工具形态：params 只有 {"tool": <name>}（W3-38 §3.6）。
    fake = FakeUpstream()
    adapter = make_adapter(fake)
    outcome = run(adapter.tool_guide("files_list", _credentials()))
    assert outcome.is_error is False
    call = [item for item in fake.received if item["rpc_method"] == "tools/call"][0]
    import json

    params = json.loads(call["body"])["params"]
    assert params == {"name": "mcp_guide", "arguments": {"tool": "files_list"}}


def test_tool_guide_rejects_empty_tool_name() -> None:
    adapter = make_adapter(FakeUpstream())
    with pytest.raises(ValueError):
        run(adapter.tool_guide("  ", _credentials()))
