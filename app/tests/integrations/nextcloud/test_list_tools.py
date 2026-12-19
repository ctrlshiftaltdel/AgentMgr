"""工具列表归一化契约：确定性条目、无 module/operation 推断、fail closed。"""

from __future__ import annotations

import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError

from app.tests.integrations.nextcloud.fake_upstream import (
    DEFAULT_TOOLS,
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


def test_list_tools_normalizes_deterministic_entries() -> None:
    adapter = make_adapter(FakeUpstream())
    tools = run(adapter.list_tools(_credentials()))
    assert [tool.name for tool in tools] == ["files_list", "files_mkdir", "files_share"]

    read_tool = tools[0]
    assert read_tool.title == "Synthetic files_list"
    assert read_tool.description == "synthetic tool description"
    assert read_tool.has_confirm is False
    assert read_tool.has_plan_state is False
    assert read_tool.annotations["readOnlyHint"] is True

    write_tool = tools[1]
    assert write_tool.has_confirm is True
    assert write_tool.has_plan_state is False
    # confirm 在上游永不 required（W3-38 §3.3）——夹具与实测形态一致。
    assert "confirm" not in write_tool.input_schema.get("required", [])

    plan_tool = tools[2]
    assert plan_tool.has_confirm is True
    assert plan_tool.has_plan_state is True


def test_list_tools_repeated_calls_are_deterministic() -> None:
    adapter = make_adapter(FakeUpstream())
    first = [tool.to_dict() for tool in run(adapter.list_tools(_credentials()))]
    second = [tool.to_dict() for tool in run(adapter.list_tools(_credentials()))]
    assert first == second
    # dict 键序固定（同一输入 → 逐键一致的输出）。
    assert list(first[0].keys()) == [
        "name",
        "title",
        "description",
        "input_schema",
        "annotations",
        "has_confirm",
        "has_plan_state",
    ]


def test_list_tools_does_not_infer_module_or_operation() -> None:
    # 上游不暴露 module/operation；归一化条目也不得从工具名推断出这些字段。
    adapter = make_adapter(FakeUpstream())
    for tool in run(adapter.list_tools(_credentials())):
        entry = tool.to_dict()
        assert "module" not in entry
        assert "operation" not in entry
        assert "version" not in entry
        assert "_meta" not in entry


def test_list_tools_requires_published_entries() -> None:
    fake = FakeUpstream(tools=[])
    adapter = make_adapter(fake)
    assert run(adapter.list_tools(_credentials())) == []


def test_list_tools_malformed_entry_fails_closed() -> None:
    broken = dict(DEFAULT_TOOLS[0])
    broken.pop("name")
    fake = FakeUpstream(tools=[DEFAULT_TOOLS[1], broken])
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_bad_response"


def test_list_tools_missing_input_schema_fails_closed() -> None:
    broken = dict(DEFAULT_TOOLS[0])
    broken.pop("inputSchema")
    fake = FakeUpstream(tools=[broken])
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_bad_response"


def test_list_tools_missing_tools_key_fails_closed() -> None:
    fake = FakeUpstream(corrupt="missing_tools")
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_bad_response"


def test_list_tools_unexpected_pagination_fails_closed() -> None:
    # 本期实测无分页；出现 nextCursor 按失败处理，不静默丢页。
    fake = FakeUpstream(paginate_tools=True)
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_bad_response"


def test_list_tools_unauthorized_fails_closed() -> None:
    fake = FakeUpstream()
    fake.accepted_authorization = "Bearer other-synthetic-token"
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_unauthorized"


def test_list_tools_readonly_retry_recovers_from_503() -> None:
    # 只读目录请求可按配置重试：503 一次后成功。
    fake = FakeUpstream(force_status_by_method={"tools/list": [503]})
    adapter = make_adapter(fake, make_config(read_retries=1))
    tools = run(adapter.list_tools(_credentials()))
    assert [tool.name for tool in tools] == ["files_list", "files_mkdir", "files_share"]
    tools_list_calls = [item for item in fake.received if item["rpc_method"] == "tools/list"]
    assert len(tools_list_calls) == 2


def test_list_tools_retry_exhaustion_maps_to_unavailable() -> None:
    fake = FakeUpstream(force_status_by_method={"tools/list": [503, 503]})
    adapter = make_adapter(fake, make_config(read_retries=1))
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.list_tools(_credentials()))
    assert excinfo.value.code == "upstream_unavailable"
