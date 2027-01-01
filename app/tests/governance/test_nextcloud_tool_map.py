"""Nextcloud 全量双名映射的覆盖、异常与治理边界测试（Issue #226）。

期望值全部在本文件内写成字面量，不从 ``TOOL_DEFINITIONS``、
``HUB_TOOL_NAMES`` 或 ``TOOL_MAPPINGS`` 推导。出处如下：

* 工具、模块、操作：#111 已提交的 1.4.0 定义清单，在此独立抄录一份；
* 模块工具数：``docs/contracts/nextcloud-governed-resource.md`` §5；
* 授权键词汇：``docs/research/W3-38-nextcloud-mcp-spike.md`` §3.10；
* Hub 名约定：``nextcloud.<module>.<去掉模块前缀的上游名>``，另有三个特例。

纯离线测试，不访问网络与数据库，可用 ``--noconftest`` 单独运行。
"""

from __future__ import annotations

import ast
import inspect
from dataclasses import FrozenInstanceError, fields, replace

import pytest

from app.governance import nextcloud_tool_map as mapping_module
from app.governance.nextcloud_catalog import (
    build_catalog,
    gate_class_for_operation,
    mapped_tool_names,
    resolve_consumed_grant_keys,
)
from app.governance.nextcloud_policy import initial_policy_document
from app.governance.nextcloud_read_candidates import (
    MAPPING_VERSION as READ_MAPPING_VERSION,
)
from app.governance.nextcloud_read_candidates import READ_CANDIDATE_NAMES
from app.governance.nextcloud_tool_map import (
    HUB_TOOL_NAMES,
    TOOL_MAPPINGS,
    TOOL_NAME_MAPPING_VERSION,
    NextcloudToolMapError,
    NextcloudToolMapping,
    mapping_for_hub_name,
    mapping_for_upstream_name,
    verify_tool_mappings,
)
from app.governance.policies import CAPABILITY_PATTERN, parse_policy_document
from app.integrations.nextcloud.normalize import NormalizedTool

_UPSTREAM = "1.4.0"
_MAPPING = "1.0.0"
_TABLE = "1.1.0"
_VERSIONS = {"upstream_version": _UPSTREAM, "mapping_version": _MAPPING}
_TABLE_VERSIONS = {"upstream_version": _UPSTREAM, "mapping_version": _TABLE}

# Issue #233 新增或改类的条目
_CHANGED_TOOLS = frozenset(
    "polls_create_poll polls_list_links polls_list_votes polls_read_results".split()
)
# 按读处理、能力名取授权键的条目
_GRANT_NAMED_READS = _CHANGED_TOOLS - {"polls_create_poll"}

# module -> operation -> 上游名中 "<module>_" 之后的部分
_EXPECTED_TOOLS: dict[str, dict[str, str]] = {
    "activity": {"read": "list_events"},
    "availability": {"read": "read_absence", "absence": "set_absence"},
    "calendar": {
        "read": "check_availability list_calendars list_events suggest_times",
        "create": "create_event",
        "delete": "delete_event",
        "move": "move_event",
        "transfer": "transfer_event",
        "edit": "update_event",
    },
    "collectives": {
        "members": "add_member remove_member set_member_level",
        "create": "create",
        "collective.create": "create_collective",
        "edit": "edit",
        "read": "list list_members pages read search",
        "move": "move",
    },
    "contacts": {
        "create": "create_contact",
        "delete": "delete_contact",
        "edit": "edit_contact",
        "read": "list_addressbooks read_contact search_contacts",
    },
    "deck": {
        "edit": "add_card_dependency edit_card edit_card_labels link_card_file "
        "remove_card_dependency set_card_archived set_card_done unlink_card_file",
        "create": "create_board create_card create_stack",
        "labels": "create_label delete_label update_label",
        "delete": "delete_board delete_card delete_stack",
        "read": "followup_cards list_boards list_card_files list_cards "
        "list_labels list_stacks read_card read_card_dependencies",
        "move": "move_card",
    },
    "files": {
        "comments": "add_comment",
        "edit": "checkout edit replace",
        "create": "copy create mkdir upload",
        "delete": "delete",
        "read": "image_search image_view images_view list list_shares list_tags "
        "read read_comments search tree version_read versions_list",
        "move": "move move_batch undo_batch",
        "tags": "set_tag",
        "share": "share unshare",
        "restore": "version_restore",
    },
    "forms": {
        "edit": "add_option add_question change_question_type delete_option "
        "delete_question reorder_options reorder_questions update_option "
        "update_question",
        "create": "create_form",
        "read": "list_forms list_submissions read_form read_submission",
    },
    "logs": {"read": "analyze list"},
    "mail": {
        "draft": "create_draft",
        "read": "list_accounts list_mailboxes list_messages read_attachment "
        "read_message read_thread search_messages",
        "move": "move_message",
        "save": "save_attachment",
        "send": "send_message",
        "flags": "set_flags",
    },
    "notes": {
        "create": "create",
        "delete": "delete",
        "edit": "edit",
        "read": "list read search",
        "move": "move",
    },
    "notifications": {"dismiss": "dismiss", "read": "list"},
    "polls": {
        "options": "add_option reorder_options update_option",
        "share": "add_share update_share",
        "create": "create_poll",
        "invite": "invite_share",
        "links": "list_links",
        "read": "list_polls read_poll",
        "results": "list_votes read_results",
        "options.remove": "remove_option restore_option",
        "configure": "set_poll_state update_poll",
    },
    "routines": {
        "mailtask": "create_mail_card",
        "meeting": "create_meeting",
        "read": "prepare_meeting",
    },
    "status": {"read": "read_own", "edit": "set_message set_type"},
    "tables": {
        "schema": "create_column create_table create_view update_column "
        "update_table update_view",
        "create": "create_row",
        "read": "list_columns list_rows list_tables list_views",
        "share": "share_node unshare_node",
        "edit": "update_row",
    },
    "talk": {
        "attach": "attach_file",
        "create": "create_group",
        "read": "list_conversations list_unread read_messages read_unread",
        "reply": "message_user reply send_batch",
        "quote": "quote_file",
    },
    "tasks": {
        "edit": "complete_task edit_task",
        "create": "create_task",
        "delete": "delete_task",
        "read": "list_calendars list_tasks read_task",
    },
}

# 上游名 -> (Hub 名, module, operation)：不遵循通用命名约定的三项
_SPECIAL_TOOLS = {
    "mcp_guide": ("nextcloud.guide.read", "guide", "read"),
    "mcp_status": ("nextcloud.mcp.status", "mcp", "read"),
    "users_search": ("nextcloud.people.search", "people", "read"),
}

# 上游名 -> (Hub 名, module, operation)
_EXPECTED: dict[str, tuple[str, str, str]] = {
    f"{module}_{suffix}": (f"nextcloud.{module}.{suffix}", module, operation)
    for module, operations in _EXPECTED_TOOLS.items()
    for operation, suffixes in operations.items()
    for suffix in suffixes.split()
} | _SPECIAL_TOOLS

_APPROVAL_TOOLS = frozenset(
    """
    calendar_delete_event contacts_delete_contact deck_delete_board
    deck_delete_card deck_delete_stack files_delete files_share files_unshare
    mail_send_message notes_delete polls_add_share polls_update_share
    tables_share_node tables_unshare_node tasks_delete_task
    """.split()
)

_GRANT_ANY_OF: dict[str, tuple[str, ...]] = {
    "calendar_check_availability": ("availability",),
    "calendar_suggest_times": ("availability",),
    "files_share": ("share", "link"),
    "files_unshare": ("share", "link"),
    "forms_list_submissions": ("results",),
    "forms_read_submission": ("results",),
    "mail_list_messages": ("messages",),
    "mail_read_attachment": ("attachments",),
    "mail_read_message": ("messages",),
    "mail_read_thread": ("messages",),
    "mail_search_messages": ("messages",),
    "polls_list_links": ("links",),
    "polls_list_votes": ("results",),
    "polls_read_results": ("results",),
    "routines_prepare_meeting": ("prepare",),
}

_GRANT_VOCABULARY = {
    "files": "read edit create move restore share link delete tags comments",
    "notes": "read create edit move delete",
    "deck": "read create edit move delete labels",
    "contacts": "read create edit delete",
    "tasks": "read create edit delete",
    "calendar": "read create edit move delete transfer availability",
    "people": "read",
    "talk": "read reply attach quote create",
    "logs": "read",
    "mail": "read messages attachments flags move draft send save",
    "tables": "read create edit schema share",
    "forms": "read results create edit",
    "polls": "read results links create configure options options.remove share invite",
    "collectives": "read create edit move collective.create members",
    "activity": "read",
    "notifications": "read dismiss",
    "availability": "read absence",
    "status": "read edit",
    "routines": "prepare meeting mailtask",
}


def _expected_entry(upstream_name: str) -> NextcloudToolMapping:
    hub_name, module, operation = _EXPECTED[upstream_name]
    stem = f"nextcloud.{module}.{operation}"
    if operation == "read" or upstream_name in _GRANT_NAMED_READS:
        preview, gate = None, "read"
    else:
        preview = f"{stem}.preview@{_UPSTREAM}"
        gate = "approval" if upstream_name in _APPROVAL_TOOLS else "confirm"
    return NextcloudToolMapping(
        hub_tool_name=hub_name,
        upstream_tool_name=upstream_name,
        module=module,
        operation=operation,
        upstream_version=_UPSTREAM,
        mapping_version=_TABLE if upstream_name in _CHANGED_TOOLS else _MAPPING,
        capability=f"{stem}@{_UPSTREAM}",
        preview_capability=preview,
        gate_class=gate,
        grant_any_of=_GRANT_ANY_OF.get(upstream_name),
    )


_EXPECTED_ENTRIES = tuple(_expected_entry(name) for name in sorted(_EXPECTED))
_BY_UPSTREAM = {entry.upstream_tool_name: entry for entry in _EXPECTED_ENTRIES}
_FIRST = _BY_UPSTREAM["files_list"]
_SECOND = _BY_UPSTREAM["files_search"]


def _entries_with(*changed: NextcloudToolMapping) -> list[NextcloudToolMapping]:
    """全量清单，把 ``changed`` 放在最前并移除它们原来的条目。"""
    replaced = {entry.upstream_tool_name for entry in changed}
    return [*changed] + [
        entry for entry in _EXPECTED_ENTRIES if entry.upstream_tool_name not in replaced
    ]


def _assert_rejected(code: str, call) -> NextcloudToolMapError:
    with pytest.raises(NextcloudToolMapError) as excinfo:
        call()
    assert excinfo.value.code == code
    assert str(excinfo.value) == code
    assert excinfo.value.args == (code,)
    return excinfo.value


# ---------------------------------------------------------------------------
# 全量覆盖与双名
# ---------------------------------------------------------------------------


def test_expected_table_matches_documented_counts() -> None:
    assert len(_EXPECTED) == 177
    assert len({hub for hub, _, _ in _EXPECTED.values()}) == 177
    assert _APPROVAL_TOOLS <= set(_EXPECTED)
    assert set(_GRANT_ANY_OF) <= set(_EXPECTED)
    documented = {
        "files": 28,
        "calendar": 9,
        "tasks": 7,
        "deck": 26,
        "people": 1,
        "activity": 1,
        "notifications": 2,
        "availability": 2,
        "status": 3,
    }
    for module, count in documented.items():
        assert sum(1 for item in _EXPECTED.values() if item[1] == module) == count


def test_locked_mappings_equal_the_expected_table_field_by_field() -> None:
    assert TOOL_NAME_MAPPING_VERSION == _TABLE
    assert mapping_module.UPSTREAM_VERSION == _UPSTREAM
    assert isinstance(TOOL_MAPPINGS, tuple)
    assert TOOL_MAPPINGS == _EXPECTED_ENTRIES


def test_explicit_name_pairs_cover_every_tool_once() -> None:
    assert isinstance(HUB_TOOL_NAMES, tuple)
    assert len(HUB_TOOL_NAMES) == 177
    assert set(HUB_TOOL_NAMES) == {
        (hub, upstream) for upstream, (hub, _, _) in _EXPECTED.items()
    }
    assert mapped_tool_names() == tuple(sorted(_EXPECTED))


@pytest.mark.parametrize(
    "expected", _EXPECTED_ENTRIES, ids=lambda entry: entry.upstream_tool_name
)
def test_lookup_is_exact_in_both_directions(expected: NextcloudToolMapping) -> None:
    versions = {**_VERSIONS, "mapping_version": expected.mapping_version}
    by_hub = mapping_for_hub_name(expected.hub_tool_name, **versions)
    by_upstream = mapping_for_upstream_name(expected.upstream_tool_name, **versions)
    assert by_hub == expected
    assert by_upstream == expected


@pytest.mark.parametrize("name", ["files_list", *sorted(_CHANGED_TOOLS)])
def test_each_entry_accepts_only_its_own_mapping_version(name: str) -> None:
    other = _MAPPING if _BY_UPSTREAM[name].mapping_version == _TABLE else _TABLE
    _assert_rejected(
        "nextcloud_mapping_version_mismatch",
        lambda: mapping_for_upstream_name(
            name, upstream_version=_UPSTREAM, mapping_version=other
        ),
    )


@pytest.mark.parametrize(
    "name",
    [
        "",
        "files",
        "files_",
        "files_lis",
        "files_list_extra",
        "Files_list",
        " files_list",
        "files_list ",
        "files_brand_new",
        "nextcloud.files",
        "nextcloud.files.*",
        "nextcloud.files.list@1.4.0",
        "nextcloud.files.read@1.4.0",
        "nextcloud.users.search",
        None,
        1,
        b"files_list",
        ["files_list"],
    ],
)
def test_unknown_names_are_rejected_without_prefix_guessing(name: object) -> None:
    for lookup in (mapping_for_hub_name, mapping_for_upstream_name):
        _assert_rejected(
            "nextcloud_mapping_unknown", lambda: lookup(name, **_VERSIONS)
        )


def test_hub_name_resembling_a_capability_is_a_valid_mapping() -> None:
    # "nextcloud.files.read" 是 files_read 的 Hub 名，带版本段时才是能力标识。
    by_hub = mapping_for_hub_name("nextcloud.files.read", **_VERSIONS)
    by_upstream = mapping_for_upstream_name("files_read", **_VERSIONS)
    assert by_hub == _BY_UPSTREAM["files_read"]
    assert by_upstream == _BY_UPSTREAM["files_read"]
    assert by_hub.hub_tool_name == "nextcloud.files.read"
    assert by_hub.upstream_tool_name == "files_read"
    assert by_hub.capability == "nextcloud.files.read@1.4.0"


def test_lookups_do_not_accept_the_other_direction() -> None:
    _assert_rejected(
        "nextcloud_mapping_unknown",
        lambda: mapping_for_hub_name("files_list", **_VERSIONS),
    )
    _assert_rejected(
        "nextcloud_mapping_unknown",
        lambda: mapping_for_upstream_name("nextcloud.files.list", **_VERSIONS),
    )


# ---------------------------------------------------------------------------
# 版本锁定
# ---------------------------------------------------------------------------


_BAD_VERSIONS = [
    *(
        ("upstream_version", value, "nextcloud_mapping_upstream_version_mismatch")
        for value in ("1.4.1", "1.3.0", "1.4", "v1.4.0", " 1.4.0", "*", "", None)
    ),
    *(
        ("mapping_version", value, "nextcloud_mapping_version_mismatch")
        for value in ("1.0.1", "2.0.0", "1.0", "*", "", None)
    ),
]


@pytest.mark.parametrize(("argument", "value", "code"), _BAD_VERSIONS)
def test_every_entry_point_rejects_a_wrong_version(
    argument: str, value: object, code: str
) -> None:
    versions = {**_VERSIONS, argument: value}
    _assert_rejected(
        code, lambda: mapping_for_hub_name(_FIRST.hub_tool_name, **versions)
    )
    _assert_rejected(
        code,
        lambda: mapping_for_upstream_name(_FIRST.upstream_tool_name, **versions),
    )
    _assert_rejected(
        code,
        lambda: verify_tool_mappings(
            _EXPECTED_ENTRIES, **{**_TABLE_VERSIONS, argument: value}
        ),
    )
    _assert_rejected(
        code,
        lambda: verify_tool_mappings(
            _entries_with(replace(_FIRST, **{argument: value})), **_TABLE_VERSIONS
        ),
    )


def test_upstream_version_is_checked_before_mapping_version_and_name() -> None:
    _assert_rejected(
        "nextcloud_mapping_upstream_version_mismatch",
        lambda: mapping_for_hub_name(
            "unknown", upstream_version="9.9.9", mapping_version="9.9.9"
        ),
    )
    _assert_rejected(
        "nextcloud_mapping_version_mismatch",
        lambda: mapping_for_hub_name(
            "unknown", upstream_version=_UPSTREAM, mapping_version="9.9.9"
        ),
    )


# ---------------------------------------------------------------------------
# 覆盖校验：顺序、遗漏、重复、未知、漂移
# ---------------------------------------------------------------------------


def test_verify_accepts_the_full_set_in_any_order_and_from_an_iterator() -> None:
    result = verify_tool_mappings(
        iter(reversed(_EXPECTED_ENTRIES)), **_TABLE_VERSIONS
    )
    assert result == _EXPECTED_ENTRIES


@pytest.mark.parametrize(
    "entries",
    [(), _EXPECTED_ENTRIES[1:], _EXPECTED_ENTRIES[:-1], (_FIRST,)],
    ids=["empty", "no-first", "no-last", "single"],
)
def test_verify_rejects_missing_entries(entries) -> None:
    _assert_rejected(
        "nextcloud_mapping_missing",
        lambda: verify_tool_mappings(entries, **_TABLE_VERSIONS),
    )


@pytest.mark.parametrize(
    "extra",
    [
        _FIRST,
        replace(_SECOND, hub_tool_name=_FIRST.hub_tool_name),
        replace(_SECOND, upstream_tool_name=_FIRST.upstream_tool_name),
    ],
    ids=["same-entry", "same-hub-name", "same-upstream-name"],
)
def test_verify_rejects_duplicates(extra: NextcloudToolMapping) -> None:
    _assert_rejected(
        "nextcloud_mapping_duplicate",
        lambda: verify_tool_mappings([_FIRST, extra], **_TABLE_VERSIONS),
    )


@pytest.mark.parametrize("field_name", ["hub_tool_name", "upstream_tool_name"])
def test_verify_rejects_unknown_names(field_name: str) -> None:
    forged = replace(_FIRST, **{field_name: "synthetic_unknown"})
    _assert_rejected(
        "nextcloud_mapping_unknown",
        lambda: verify_tool_mappings(_entries_with(forged), **_TABLE_VERSIONS),
    )


_DRIFT = {
    "hub_tool_name": _SECOND.hub_tool_name,
    "upstream_tool_name": _SECOND.upstream_tool_name,
    "module": "notes",
    "operation": "edit",
    "capability": "nextcloud.files.edit@1.4.0",
    "preview_capability": "nextcloud.files.read.preview@1.4.0",
    "gate_class": "confirm",
    "grant_any_of": ("read",),
}


def test_drift_cases_cover_every_non_version_field() -> None:
    assert {field.name for field in fields(NextcloudToolMapping)} == set(_DRIFT) | {
        "upstream_version",
        "mapping_version",
    }


@pytest.mark.parametrize(("field_name", "value"), _DRIFT.items())
def test_verify_rejects_field_drift(field_name: str, value: object) -> None:
    forged = replace(_FIRST, **{field_name: value})
    # 漂移条目排在最前，避免同名条目先被判为重复。
    entries = [forged, *(e for e in _EXPECTED_ENTRIES if e != _FIRST)]
    _assert_rejected(
        "nextcloud_mapping_drift",
        lambda: verify_tool_mappings(entries, **_TABLE_VERSIONS),
    )


def test_verify_rejects_swapped_hub_names() -> None:
    entries = _entries_with(
        replace(_FIRST, hub_tool_name=_SECOND.hub_tool_name),
        replace(_SECOND, hub_tool_name=_FIRST.hub_tool_name),
    )
    _assert_rejected(
        "nextcloud_mapping_drift",
        lambda: verify_tool_mappings(entries, **_TABLE_VERSIONS),
    )


class _MappingSubclass(NextcloudToolMapping):
    pass


@pytest.mark.parametrize(
    "entry",
    [None, "files_list", vars(_FIRST), _MappingSubclass(**vars(_FIRST))],
    ids=["none", "string", "dict", "subclass"],
)
def test_verify_rejects_foreign_entry_types(entry: object) -> None:
    _assert_rejected(
        "nextcloud_mapping_drift",
        lambda: verify_tool_mappings([entry], **_TABLE_VERSIONS),
    )


def test_rejection_does_not_echo_the_input() -> None:
    marker = "synthetic-marker-value"
    error = _assert_rejected(
        "nextcloud_mapping_unknown",
        lambda: mapping_for_hub_name(marker, **_VERSIONS),
    )
    assert marker not in repr(error)


# ---------------------------------------------------------------------------
# B2 目录、授权键与策略覆盖
# ---------------------------------------------------------------------------


def _tool(name: str, *, has_confirm: bool) -> NormalizedTool:
    properties = {"confirm": {"type": "boolean"}} if has_confirm else {}
    return NormalizedTool(
        name=name,
        title=name,
        description="synthetic",
        input_schema={"type": "object", "properties": properties},
        annotations={},
        has_confirm=has_confirm,
        has_plan_state=False,
    )


@pytest.mark.parametrize("writes_have_confirm", [True, False])
def test_b2_catalog_capabilities_match_the_mapping(writes_have_confirm: bool) -> None:
    catalog = build_catalog(
        [
            _tool(
                entry.upstream_tool_name,
                has_confirm=writes_have_confirm and entry.gate_class != "read",
            )
            for entry in _EXPECTED_ENTRIES
        ],
        _UPSTREAM,
        observed_at="",
    )
    expected = {(e.upstream_tool_name, e.capability) for e in _EXPECTED_ENTRIES}
    if writes_have_confirm:
        expected |= {
            (e.upstream_tool_name, e.preview_capability)
            for e in _EXPECTED_ENTRIES
            if e.preview_capability is not None
        }
    actual = [(e.tool_name, e.capability) for e in catalog.capabilities]
    assert len(actual) == len(expected)
    assert set(actual) == expected
    for _, capability in actual:
        assert CAPABILITY_PATTERN.fullmatch(capability), capability


def test_gate_classes_agree_with_the_b2_catalog_rule() -> None:
    for entry in TOOL_MAPPINGS:
        if entry.upstream_tool_name in _GRANT_NAMED_READS:
            # 能力名是授权键，读写分类来自定义 operation。
            assert entry.gate_class == "read"
            continue
        assert entry.gate_class == gate_class_for_operation(entry.operation)


def test_consumed_grant_keys_stay_in_the_documented_vocabulary() -> None:
    vocabulary = {
        f"{module}.{operation}"
        for module, operations in _GRANT_VOCABULARY.items()
        for operation in operations.split()
    }
    for entry in _EXPECTED_ENTRIES:
        # 无入参时，双备选的分享工具取 share 键。
        alternative = (entry.grant_any_of or (entry.operation,))[0]
        keys = resolve_consumed_grant_keys(entry.upstream_tool_name, {})
        assert keys == (f"{entry.module}.{alternative}",)
        if entry.module not in ("mcp", "guide"):
            assert set(keys) <= vocabulary
    for name in ("files_share", "files_unshare"):
        assert resolve_consumed_grant_keys(name, {"with": "link"}) == ("files.link",)


def test_b2_policy_gates_every_capability_as_classified() -> None:
    policy = parse_policy_document(initial_policy_document())
    for entry in _EXPECTED_ENTRIES:
        rule = policy.rule_for(entry.capability)
        assert rule is not None, entry.capability
        if entry.upstream_tool_name in _GRANT_NAMED_READS:
            # 既有策略模板不放行这些读取，读任务无法越过确认门禁。
            assert rule.rule_id == "nc_write_confirm"
            assert rule.required_confirmation
            continue
        expected_id = {
            "read": "nc_read_call",
            "confirm": "nc_write_confirm",
            "approval": f"nc_{entry.operation}_approve",
        }[entry.gate_class]
        assert rule.rule_id == expected_id, entry.upstream_tool_name
        assert rule.required_confirmation is (entry.gate_class != "read")
        assert rule.required_approval is (entry.gate_class == "approval")
        if entry.preview_capability is not None:
            preview = policy.rule_for(entry.preview_capability)
            assert preview is not None
            assert preview.rule_id == "nc_write_preview"


# ---------------------------------------------------------------------------
# 治理边界
# ---------------------------------------------------------------------------


def test_mapping_entries_are_immutable() -> None:
    entry = mapping_for_upstream_name("files_share", **_VERSIONS)
    for field in fields(NextcloudToolMapping):
        with pytest.raises(FrozenInstanceError):
            setattr(entry, field.name, "forged")
    assert isinstance(entry.grant_any_of, tuple)


def test_mapping_module_has_no_runtime_side_dependencies() -> None:
    tree = ast.parse(inspect.getsource(mapping_module))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported <= {"__future__", "collections.abc", "dataclasses", "types"}


def test_read_precheck_keeps_its_three_tools_and_version() -> None:
    expected = (
        ("nextcloud.files.list", "files_list"),
        ("nextcloud.files.tree", "files_tree"),
        ("nextcloud.files.search", "files_search"),
    )
    assert READ_CANDIDATE_NAMES == expected
    assert READ_MAPPING_VERSION == "1.0.0"
    for hub_name, upstream_name in expected:
        entry = mapping_for_hub_name(hub_name, **_VERSIONS)
        assert entry.upstream_tool_name == upstream_name
        assert entry.capability == "nextcloud.files.read@1.4.0"
        assert entry.preview_capability is None
