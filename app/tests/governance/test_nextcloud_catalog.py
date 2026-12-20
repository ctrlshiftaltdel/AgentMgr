"""Nextcloud 能力目录与初始策略文档的纯逻辑测试（Issue #111）。

不发起任何真实网络请求；不依赖数据库夹具（可用 ``--noconftest`` 单独
运行）。上游事实只用**工具名与最小化合成 schema**（上游是 AGPL-3.0，
其描述文本与 schema 不进仓库）；``mcp_guide`` 抽查用合成行（协议行格式
是事实，不是上游文案）。
"""

from __future__ import annotations

from typing import Any

import pytest

from app.governance.nextcloud_catalog import (
    NEXTCLOUD_CONNECTOR_ID,
    GuideConformanceReport,
    GateClass,
    NextcloudCapability,
    NextcloudCatalog,
    NextcloudCatalogError,
    build_catalog,
    capability_name,
    check_guide_text,
    gate_class_for_operation,
    mapped_tool_names,
    resolve_consumed_grant_keys,
    verify_guide_text,
)
from app.governance.nextcloud_policy import (
    NEXTCLOUD_POLICY_SET_ID,
    initial_policy_document,
)
from app.governance.nextcloud_tool_map import (
    GRANT_CATALOG,
    GRANT_KEYS,
    TOOL_DEFINITIONS,
    UPSTREAM_VERSION,
    tool_map,
)
from app.governance.policies import (
    CAPABILITY_PATTERN,
    capability_matches,
    content_hash,
    parse_policy_document,
)
from app.integrations.nextcloud.normalize import NormalizedTool

# ---------------------------------------------------------------------------
# 静态映射：数据自检与验收锚点
# ---------------------------------------------------------------------------


def test_tool_map_self_check_passes_and_is_sorted() -> None:
    index = tool_map()
    assert len(index) == len(TOOL_DEFINITIONS)
    names = [entry[0] for entry in TOOL_DEFINITIONS]
    assert names == sorted(names), "entries must stay sorted for determinism"
    assert len(names) == len(set(names))


def test_users_search_maps_to_people_module_not_inferred_from_prefix() -> None:
    # 验收标准：「people 模块的唯一工具是 users_search」必须有测试；
    # 「名称前缀 = 模块名」推断会把 users_search 归进不存在的 users 模块。
    module, operation, _grant = tool_map()["users_search"]
    assert (module, operation) == ("people", "read")
    people_tools = [n for n, (m, _o, _g) in tool_map().items() if m == "people"]
    assert people_tools == ["users_search"]


def test_every_mapped_grant_key_is_in_the_closed_catalog() -> None:
    for name, module, operation, grant_any_of in TOOL_DEFINITIONS:
        if module in ("mcp", "guide"):
            continue  # 协议层诊断工具不在授权模块清单内（模块 docstring 特例）
        assert module in GRANT_CATALOG, name
        alternatives_ok = bool(grant_any_of) and all(
            module + "." + alternative in GRANT_KEYS for alternative in grant_any_of
        )
        if module + "." + operation not in GRANT_KEYS:
            # operation 不在词汇内时必须由 grantAnyOf 备选补上
            # （routines_prepare_meeting：read + ['prepare']）。
            assert alternatives_ok, name
        for alternative in grant_any_of or ():
            assert module + "." + alternative in GRANT_KEYS, name


def test_documented_special_tools_are_present() -> None:
    index = tool_map()
    assert index["mcp_status"] == ("mcp", "read", None)
    assert index["mcp_guide"] == ("guide", "read", None)
    assert index["files_share"] == ("files", "share", ("share", "link"))
    assert index["files_unshare"] == ("files", "share", ("share", "link"))


def test_pinned_upstream_version_is_a_semver() -> None:
    assert UPSTREAM_VERSION == "1.4.0"
    assert capability_name("files", "read", UPSTREAM_VERSION) == (
        "nextcloud.files.read@1.4.0"
    )


# ---------------------------------------------------------------------------
# 目录生成：命名、preview、确定性
# ---------------------------------------------------------------------------


def _tool(name: str, *, has_confirm: bool = False) -> NormalizedTool:
    schema: dict[str, Any] = {"type": "object", "properties": {}}
    if has_confirm:
        schema["properties"]["confirm"] = {"type": "boolean"}
    return NormalizedTool(
        name=name,
        title=name,
        description="synthetic",
        input_schema=schema,
        annotations={},
        has_confirm=has_confirm,
        has_plan_state=False,
    )


def test_build_catalog_names_capabilities_from_definition_fields() -> None:
    catalog = build_catalog(
        [_tool("files_list"), _tool("users_search"), _tool("mcp_status")],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    capabilities = {entry.capability for entry in catalog.capabilities}
    assert capabilities == {
        "nextcloud.files.read@1.4.0",
        "nextcloud.people.read@1.4.0",
        "nextcloud.mcp.read@1.4.0",
    }


def test_build_catalog_generates_preview_for_confirm_write_tools() -> None:
    catalog = build_catalog(
        [_tool("files_mkdir", has_confirm=True), _tool("files_list")],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    by_capability = {entry.capability: entry for entry in catalog.capabilities}
    assert set(by_capability) == {
        "nextcloud.files.create@1.4.0",
        "nextcloud.files.create.preview@1.4.0",
        "nextcloud.files.read@1.4.0",
    }
    preview = by_capability["nextcloud.files.create.preview@1.4.0"]
    assert preview.is_preview is True
    assert preview.has_confirm is True
    main = by_capability["nextcloud.files.create@1.4.0"]
    assert main.is_preview is False
    assert main.tool_name == "files_mkdir"


def test_read_tools_do_not_get_preview_capabilities() -> None:
    # 上游 confirm 位只在写操作上（W3-38 §3.3）；read 工具没有 preview 形态。
    catalog = build_catalog(
        [_tool("files_read"), _tool("users_search")],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    assert all(not entry.is_preview for entry in catalog.capabilities)
    assert len(catalog.capabilities) == 2


def test_build_catalog_is_deterministic_for_identical_input() -> None:
    tools = [_tool("files_share"), _tool("files_mkdir", has_confirm=True)]
    first = build_catalog(
        tools, UPSTREAM_VERSION, observed_at="2026-12-20T00:00:00+00:00"
    )
    second = build_catalog(
        list(reversed(tools)), UPSTREAM_VERSION, observed_at="2026-12-20T00:00:00+00:00"
    )
    assert first == second
    assert [entry.capability for entry in first.capabilities] == sorted(
        entry.capability for entry in first.capabilities
    )


def test_every_generated_capability_matches_the_frozen_pattern() -> None:
    tools = [_tool(name) for name in mapped_tool_names()]
    catalog = build_catalog(
        tools, UPSTREAM_VERSION, observed_at="2026-12-20T00:00:00+00:00"
    )
    assert catalog.tool_names == mapped_tool_names()
    for entry in catalog.capabilities:
        assert CAPABILITY_PATTERN.fullmatch(entry.capability), entry.capability
    # 非动词键也必须能进能力名（polls.options.remove 是一个字面授权操作）。
    assert any(
        entry.capability == "nextcloud.polls.options.remove@1.4.0"
        for entry in catalog.capabilities
    )


def test_version_must_be_a_semver() -> None:
    with pytest.raises(NextcloudCatalogError) as excinfo:
        capability_name("files", "read", "1.4")
    assert excinfo.value.code == "nextcloud_version_invalid"
    with pytest.raises(NextcloudCatalogError) as excinfo:
        capability_name("files", "read", "not-a-version")
    assert excinfo.value.code == "nextcloud_version_invalid"


# ---------------------------------------------------------------------------
# 一致性校验：fail closed、未发布不进目录
# ---------------------------------------------------------------------------


def test_unmapped_published_tool_fails_closed_without_guessing() -> None:
    with pytest.raises(NextcloudCatalogError) as excinfo:
        build_catalog(
            [_tool("brand_new_upstream_tool")],
            UPSTREAM_VERSION,
            observed_at="2026-12-20T00:00:00+00:00",
        )
    assert excinfo.value.code == "nextcloud_tool_unmapped"
    # 上下文不含被猜测的字段（只有长度计数，供审计）。
    assert "module" not in excinfo.value.context
    assert "operation" not in excinfo.value.context


def test_mapped_but_unpublished_tools_stay_out_of_the_catalog() -> None:
    catalog = build_catalog(
        [_tool("files_list")],  # 映射里有 176 个工具，上游只发布了一个
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    assert catalog.tool_names == ("files_list",)
    assert {entry.tool_name for entry in catalog.capabilities} == {"files_list"}


def test_conflicting_duplicate_tools_fail_closed() -> None:
    first = _tool("files_list")
    second = NormalizedTool(
        name="files_list",
        title="different",
        description="synthetic",
        input_schema={"type": "object", "properties": {}},
        annotations={},
        has_confirm=False,
        has_plan_state=False,
    )
    with pytest.raises(NextcloudCatalogError) as excinfo:
        build_catalog(
            [first, second],
            UPSTREAM_VERSION,
            observed_at="2026-12-20T00:00:00+00:00",
        )
    assert excinfo.value.code == "nextcloud_tool_duplicate"


def test_identical_duplicate_tools_are_collapsed() -> None:
    catalog = build_catalog(
        [_tool("files_list"), _tool("files_list")],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    assert len(catalog.capabilities) == 1


# ---------------------------------------------------------------------------
# grantAnyOf：单能力 + 按入参解析消费的授权键
# ---------------------------------------------------------------------------


def test_grant_any_of_tool_yields_a_single_capability() -> None:
    # 已确认：不把 grantAnyOf 工具拆成多个能力名（Epic #106 确认表第 9 项）。
    catalog = build_catalog(
        [_tool("files_share", has_confirm=True)],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    main = [e for e in catalog.capabilities if not e.is_preview]
    previews = [e for e in catalog.capabilities if e.is_preview]
    assert [e.capability for e in main] == ["nextcloud.files.share@1.4.0"]
    assert [e.capability for e in previews] == ["nextcloud.files.share.preview@1.4.0"]


def test_resolve_consumed_grant_keys_for_share_tools() -> None:
    # files_share：链接 → files.link；人/组 → files.share。
    assert resolve_consumed_grant_keys("files_share", {"with": "link"}) == (
        "files.link",
    )
    assert resolve_consumed_grant_keys(
        "files_share", {"with": "user:ada"}
    ) == ("files.share",)
    assert resolve_consumed_grant_keys(
        "files_share", {"with": "group:cidada"}
    ) == ("files.share",)
    assert resolve_consumed_grant_keys("files_unshare", {"with": "link"}) == (
        "files.link",
    )
    assert resolve_consumed_grant_keys("files_unshare", {"with": "user:ada"}) == (
        "files.share",
    )


def test_resolve_consumed_grant_keys_single_alternative_reads() -> None:
    # 敏感读的单一备选即消费键（与入参无关）。
    assert resolve_consumed_grant_keys("mail_read_message", {}) == ("mail.messages",)
    assert resolve_consumed_grant_keys("mail_read_attachment", {}) == (
        "mail.attachments",
    )
    assert resolve_consumed_grant_keys("calendar_check_availability", {}) == (
        "calendar.availability",
    )
    assert resolve_consumed_grant_keys("forms_read_submission", {}) == (
        "forms.results",
    )
    assert resolve_consumed_grant_keys("routines_prepare_meeting", {}) == (
        "routines.prepare",
    )


def test_resolve_consumed_grant_keys_plain_tools_use_the_definition_key() -> None:
    assert resolve_consumed_grant_keys("files_delete", {}) == ("files.delete",)
    assert resolve_consumed_grant_keys("mail_send_message", {}) == ("mail.send",)


def test_resolve_consumed_grant_keys_fails_closed_on_unmapped_tool() -> None:
    with pytest.raises(NextcloudCatalogError) as excinfo:
        resolve_consumed_grant_keys("not_a_mapped_tool", {})
    assert excinfo.value.code == "nextcloud_tool_unmapped"


# ---------------------------------------------------------------------------
# 门禁类别（ADR-011 §4）
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        ("read", "read"),
        ("delete", "approval"),
        ("share", "approval"),
        ("link", "approval"),
        ("send", "approval"),
        ("create", "confirm"),
        ("edit", "confirm"),
        ("options.remove", "confirm"),
        ("collective.create", "confirm"),
    ],
)
def test_gate_class_for_operation(operation: str, expected: GateClass) -> None:
    assert gate_class_for_operation(operation) == expected


# ---------------------------------------------------------------------------
# mcp_guide 抽查（映射三件套的第 3 件）
# ---------------------------------------------------------------------------


_GUIDE_LINE = "Module: Files (`files`). Grant operation: `read`."


def test_guide_spot_check_matches_consistent_text() -> None:
    report = check_guide_text("files_list", f"# files_list\n\n{_GUIDE_LINE}\n")
    assert report.consistent is True
    assert report.expected_module == "files"
    assert report.expected_operation == "read"
    assert report.found_module == "files"
    assert report.found_operation == "read"


def test_guide_spot_check_reports_inconsistency_without_raising() -> None:
    report = check_guide_text(
        "files_list",
        "Module: Users (`users`). Grant operation: `edit`.",
    )
    assert report.consistent is False
    assert (report.found_module, report.found_operation) == ("users", "edit")
    as_dict = report.as_dict()
    assert as_dict["consistent"] is False


def test_guide_spot_check_treats_missing_line_as_inconsistent() -> None:
    report = check_guide_text("files_list", "no module line here")
    assert report.consistent is False
    assert report.found_module is None
    assert report.found_operation is None


def test_verify_guide_text_is_the_named_entry_point() -> None:
    report = verify_guide_text("files_list", _GUIDE_LINE)
    assert isinstance(report, GuideConformanceReport)
    assert report.consistent is True


def test_guide_spot_check_fails_closed_on_unmapped_tool() -> None:
    with pytest.raises(NextcloudCatalogError) as excinfo:
        check_guide_text("not_a_mapped_tool", _GUIDE_LINE)
    assert excinfo.value.code == "nextcloud_tool_unmapped"


# ---------------------------------------------------------------------------
# 初始策略文档：数据（不是代码分支），真实解析器通过
# ---------------------------------------------------------------------------


def test_initial_policy_document_parses_with_the_real_parser() -> None:
    document = initial_policy_document()
    parsed = parse_policy_document(document)  # 任何偏差都在这里抛 PolicyError
    assert parsed.policy_set_id == NEXTCLOUD_POLICY_SET_ID
    assert parsed.default_effect == "deny"
    assert parsed.hard_denies == ()
    assert [rule.rule_id for rule in parsed.rules] == [
        "nc_read_call",
        "nc_write_preview",
        "nc_delete_approve",
        "nc_share_approve",
        "nc_link_approve",
        "nc_send_approve",
        "nc_write_confirm",
    ]


def test_initial_policy_document_is_stable_data() -> None:
    assert content_hash(initial_policy_document()) == content_hash(
        initial_policy_document()
    )


def test_initial_rule_budgets_match_the_confirmed_table() -> None:
    parsed = parse_policy_document(initial_policy_document())
    by_id = {rule.rule_id: rule for rule in parsed.rules}

    for rule_id in ("nc_read_call", "nc_write_preview"):
        rule = by_id[rule_id]
        assert rule.required_confirmation is False
        assert rule.required_approval is False
        assert (rule.ttl_seconds, rule.max_calls, rule.max_runtime_seconds) == (
            300,
            1,
            60,
        )

    for rule_id in ("nc_delete_approve", "nc_share_approve", "nc_link_approve", "nc_send_approve"):
        rule = by_id[rule_id]
        assert rule.required_confirmation is True
        assert rule.required_approval is True
        assert (rule.ttl_seconds, rule.max_calls, rule.max_runtime_seconds) == (
            3600,
            1,
            300,
        )

    write = by_id["nc_write_confirm"]
    assert write.required_confirmation is True
    assert write.required_approval is False
    assert (write.ttl_seconds, write.max_calls, write.max_runtime_seconds) == (
        900,
        1,
        300,
    )


def test_initial_rules_scope_to_the_nextcloud_connector_only() -> None:
    parsed = parse_policy_document(initial_policy_document())
    for rule in parsed.rules:
        assert rule.allowed_execution_modes == frozenset(
            {"governed_resource_access"}
        )
        assert rule.allowed_scope_types == frozenset({"connector"})
        assert rule.allowed_connector_ids == frozenset({NEXTCLOUD_CONNECTOR_ID})
        assert rule.allowed_data_classifications == frozenset(
            {"public", "internal", "confidential"}
        )
        assert rule.required_permissions == ()
        assert rule.allowed_resource_ids is None


def test_initial_rule_order_is_read_then_approvals_then_general_write() -> None:
    parsed = parse_policy_document(initial_policy_document())
    ids = [rule.rule_id for rule in parsed.rules]
    assert ids.index("nc_read_call") < ids.index("nc_write_preview")
    assert ids.index("nc_write_preview") < ids.index("nc_delete_approve")
    assert ids.index("nc_send_approve") < ids.index("nc_write_confirm")


def test_initial_document_semantics_via_rule_matching() -> None:
    parsed = parse_policy_document(initial_policy_document())

    def rule_for(capability: str):
        return parsed.rule_for(capability)

    # 读能力命中最窄的 read 规则（无人工门禁）。
    read = rule_for("nextcloud.files.read@1.4.0")
    assert read is not None and read.rule_id == "nc_read_call"
    assert read.required_confirmation is False
    # mcp/guide 诊断读能力同样命中 read 规则。
    assert rule_for("nextcloud.mcp.read@1.4.0").rule_id == "nc_read_call"
    # preview 能力命中 preview 规则。
    preview = rule_for("nextcloud.files.create.preview@1.4.0")
    assert preview is not None and preview.rule_id == "nc_write_preview"
    assert preview.required_confirmation is False
    # 审批类按操作命中（含 preview 形态之外的确认形态）。
    delete = rule_for("nextcloud.files.delete@1.4.0")
    assert delete is not None and delete.rule_id == "nc_delete_approve"
    assert delete.required_approval is True
    assert rule_for("nextcloud.files.share@1.4.0").rule_id == "nc_share_approve"
    assert rule_for("nextcloud.files.link@1.4.0").rule_id == "nc_link_approve"
    assert rule_for("nextcloud.mail.send@1.4.0").rule_id == "nc_send_approve"
    # 一般写命中兜底规则（只确认）。
    write = rule_for("nextcloud.files.edit@1.4.0")
    assert write is not None and write.rule_id == "nc_write_confirm"
    assert write.required_confirmation is True and write.required_approval is False
    # 非动词操作键落到一般写。
    assert rule_for("nextcloud.polls.options.remove@1.4.0").rule_id == (
        "nc_write_confirm"
    )
    assert rule_for("nextcloud.collectives.collective.create@1.4.0").rule_id == (
        "nc_write_confirm"
    )


def test_version_drift_does_not_silently_break_policy_matching() -> None:
    # 上游升级产生新能力标识；@* 通配使命禁要么匹配、要么由 PDP fail closed，
    # 不会静默失效（ADR-011 §3.3 第 3 条）。
    parsed = parse_policy_document(initial_policy_document())
    drifted = parsed.rule_for("nextcloud.files.edit@9.9.9")
    assert drifted is not None
    assert drifted.rule_id == "nc_write_confirm"
    assert capability_matches("nextcloud.*.read@*", "nextcloud.files.read@2.0.0")


def test_catalog_entry_shape_records_provenance() -> None:
    catalog = build_catalog(
        [_tool("files_list")],
        UPSTREAM_VERSION,
        observed_at="2026-12-20T00:00:00+00:00",
    )
    entry = catalog.capabilities[0]
    assert isinstance(entry, NextcloudCapability)
    assert entry.version_source == "upstream_self_reported"
    assert entry.observed_at == "2026-12-20T00:00:00+00:00"
    assert catalog.capability_for_tool("files_list") == entry
    assert catalog.capability_for_tool("missing") is None
    assert isinstance(catalog, NextcloudCatalog)
