"""Nextcloud MCP 上游工具的离线静态映射（按上游版本钉住；Issue #111）。

上游是 Nextcloud 宿主上的第三方应用「MCP for Cloud」（AGPL-3.0，上游仓库
``sintax-tech/mcp-for-nextcloud``）。本文件只包含**事实数据**：工具名、
工具定义的 ``module`` / ``operation`` 字段、``grantAnyOf`` 备选，以及上游
管理员可授予的授权键封闭词汇（``GrantCatalog::CATALOG``）。上游的代码、
说明文字与工具描述文本一律不在本文件内（上游是 AGPL-3.0，只引用事实，
不复制表达）。

事实来源（上游基线 1.4.0；ADR-011 §3.3 第 5 条；实测报告
``docs/research/W3-38-nextcloud-mcp-spike.md`` §3.10）

* ``module`` / ``operation`` / ``grantAnyOf``：上游 1.4.0 源码快照中各模块
  的 ``ToolDefinition``（数组形、``*Schema::definition(...)`` 包装调用与
  直接 ``new ToolDefinition(...)`` 三种形态），入口为
  ``lib/Modules/**`` 与 ``lib/Mcp/**``；
* 授权键封闭词汇：上游 1.4.0 ``lib/Access/Grants/GrantCatalog.php`` 的
  ``CATALOG`` 常量（模块作者文档指明其为唯一词汇来源）；
* 与 README 工具表的 ``工具名 → 权限键``、以及 #108 实测产物
  （``tools/list`` 全量 102 工具、单工具 ``mcp_guide`` 的
  ``Module: … Grant operation: …`` 行）逐条交叉核对过：102 个实测发布
  工具全部在映射内；README 单授权键条目与本映射逐条一致（``files_share``
  / ``files_unshare`` 的 ``grantAnyOf`` 双备选按 README 原样记录）。

升级复核（TH-32 / ADR-011 §3.3）
--------------------------------

上游升级后**必须重新提取**本映射，不得沿用旧表：

1. 取得新版本的上游源码快照，从各模块工具定义重新提取
   ``工具名 → (module, operation, grantAnyOf)``；
2. 与新版本的 ``GrantCatalog::CATALOG``、README 工具表交叉核对；
3. 用管理账号对真实上游全量 ``tools/list`` 与逐工具 ``mcp_guide`` 抽查，
   确认每个发布工具都有映射、每条映射的 module/operation 与 guide 行
   一致（本包 :func:`~app.governance.nextcloud_catalog.verify_guide_text`
   即为该核对的可执行入口）；
4. 新版本产生新的能力标识（``@<新版本>``），初始策略文档的 ``@*`` 通配
   使版本漂移不会静默失效（ADR-011 §3.3 第 3 条、§4）。

已知特例（都有源码出处，见下表逐条 ``#`` 注释无法承载，写在此处）

* ``mcp_status`` / ``mcp_guide`` 是协议层诊断工具，不在授权模块清单内
  （W3-38 §3.10 第 6 条）：``mcp_status`` 是 ``McpProtocol`` 内联的合成
  定义（无 ``module`` 字段，annotations 以 operation ``read`` 构造），
  ``mcp_guide`` 的定义字面量是 ``module: 'guide'``。二者按实测报告的
  记述分别记为模块 ``mcp`` / ``guide``、operation ``read``。
* ``users_search`` 是 ``people`` 模块的唯一工具——「名称前缀 = 模块名」
  推断的反例（模块作者文档与 GrantCatalog 中 ``people`` 仅有 ``read``）。

Hub 双名映射（Issue #226）
--------------------------

``TOOL_MAPPINGS`` 为上表每个工具锁定 Hub 名、上游名、能力版本与治理
分类。它是离线核对清单，不注册、授权或发布工具；三项只读预检仍由
:mod:`app.governance.nextcloud_read_candidates` 单独限定。

投票查询的能力名（Issue #233）
------------------------------

``polls_list_links`` / ``polls_list_votes`` / ``polls_read_results`` 在上游是
``operation: 'read'`` 加 ``grantAnyOf`` ``links`` / ``results``。它们按读处理，
能力名仍取授权键（``polls.links`` / ``polls.results``），原有的 ``polls.read``
规则因此不会覆盖投票明细与参与链接。

映射版本按条目锁定：本次新增或改类的 4 条为 1.1.0，其余保持 1.0.0，
已登记的契约不因此漂移。
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = [
    "GRANT_CATALOG",
    "GRANT_KEYS",
    "HUB_TOOL_NAMES",
    "TOOL_DEFINITIONS",
    "TOOL_MAPPINGS",
    "TOOL_NAME_MAPPING_VERSION",
    "UPSTREAM_VERSION",
    "NextcloudToolMapError",
    "NextcloudToolMapping",
    "capability_operation",
    "is_read_tool",
    "mapping_for_hub_name",
    "mapping_for_upstream_name",
    "mapping_version_of",
    "tool_map",
    "verify_tool_mappings",
]

#: 上游应用自身的语义化版本（``initialize.serverInfo.version``，W3-38 §3.3）。
#: 能力名的版本段取自目录生成时观察到的上游版本；本表按该版本钉住。
UPSTREAM_VERSION = "1.4.0"

#: 上游管理员可授予的 ``<module>.<operation>`` 授权键封闭词汇
#: （1.4.0 ``GrantCatalog::CATALOG``，逐模块；含 ``mail.messages``、
#: ``files.tags`` 等非动词键）。升级时必须重新提取。
GRANT_CATALOG: dict[str, tuple[str, ...]] = {
    "files": ("read", "edit", "create", "move", "restore", "share", "link", "delete", "tags", "comments"),
    "notes": ("read", "create", "edit", "move", "delete"),
    "deck": ("read", "create", "edit", "move", "delete", "labels"),
    "contacts": ("read", "create", "edit", "delete"),
    "tasks": ("read", "create", "edit", "delete"),
    "calendar": ("read", "create", "edit", "move", "delete", "transfer", "availability"),
    "people": ("read",),
    "talk": ("read", "reply", "attach", "quote", "create"),
    "logs": ("read",),
    "mail": ("read", "messages", "attachments", "flags", "move", "draft", "send", "save"),
    "tables": ("read", "create", "edit", "schema", "share"),
    "forms": ("read", "results", "create", "edit"),
    "polls": ("read", "results", "links", "create", "configure", "options", "options.remove", "share", "invite"),
    "collectives": ("read", "create", "edit", "move", "collective.create", "members"),
    "activity": ("read",),
    "notifications": ("read", "dismiss"),
    "availability": ("read", "absence"),
    "status": ("read", "edit"),
    "routines": ("prepare", "meeting", "mailtask"),
}

#: 全部授权键的扁平集合（``<module>.<operation>``）。
GRANT_KEYS: frozenset[str] = frozenset(
    module + "." + operation
    for module, operations in GRANT_CATALOG.items()
    for operation in operations
)

#: 工具定义映射：``(工具名, module, operation, grantAnyOf 备选或 None)``，
#: 按工具名排序（同输入重复构建结果确定）。
#:
#: * ``module`` / ``operation`` 是**工具定义字段**，不是从工具名推断的
#:   （ADR-011 §3.3 第 1 条；反例 ``users_search`` → ``people.read``）。
#: * ``grantAnyOf`` 非空表示实际消费的授权键取决于入参
#:   （如 ``files_share``：``with="link"`` → ``files.link``，其余 →
#:   ``files.share``；敏感读如 ``mail_read_message`` → ``mail.messages``）。
TOOL_DEFINITIONS: tuple[tuple[str, str, str, tuple[str, ...] | None], ...] = (
    ('activity_list_events', 'activity', 'read', None),
    ('availability_read_absence', 'availability', 'read', None),
    ('availability_set_absence', 'availability', 'absence', None),
    ('calendar_check_availability', 'calendar', 'read', ('availability',)),
    ('calendar_create_event', 'calendar', 'create', None),
    ('calendar_delete_event', 'calendar', 'delete', None),
    ('calendar_list_calendars', 'calendar', 'read', None),
    ('calendar_list_events', 'calendar', 'read', None),
    ('calendar_move_event', 'calendar', 'move', None),
    ('calendar_suggest_times', 'calendar', 'read', ('availability',)),
    ('calendar_transfer_event', 'calendar', 'transfer', None),
    ('calendar_update_event', 'calendar', 'edit', None),
    ('collectives_add_member', 'collectives', 'members', None),
    ('collectives_create', 'collectives', 'create', None),
    ('collectives_create_collective', 'collectives', 'collective.create', None),
    ('collectives_edit', 'collectives', 'edit', None),
    ('collectives_list', 'collectives', 'read', None),
    ('collectives_list_members', 'collectives', 'read', None),
    ('collectives_move', 'collectives', 'move', None),
    ('collectives_pages', 'collectives', 'read', None),
    ('collectives_read', 'collectives', 'read', None),
    ('collectives_remove_member', 'collectives', 'members', None),
    ('collectives_search', 'collectives', 'read', None),
    ('collectives_set_member_level', 'collectives', 'members', None),
    ('contacts_create_contact', 'contacts', 'create', None),
    ('contacts_delete_contact', 'contacts', 'delete', None),
    ('contacts_edit_contact', 'contacts', 'edit', None),
    ('contacts_list_addressbooks', 'contacts', 'read', None),
    ('contacts_read_contact', 'contacts', 'read', None),
    ('contacts_search_contacts', 'contacts', 'read', None),
    ('deck_add_card_dependency', 'deck', 'edit', None),
    ('deck_create_board', 'deck', 'create', None),
    ('deck_create_card', 'deck', 'create', None),
    ('deck_create_label', 'deck', 'labels', None),
    ('deck_create_stack', 'deck', 'create', None),
    ('deck_delete_board', 'deck', 'delete', None),
    ('deck_delete_card', 'deck', 'delete', None),
    ('deck_delete_label', 'deck', 'labels', None),
    ('deck_delete_stack', 'deck', 'delete', None),
    ('deck_edit_card', 'deck', 'edit', None),
    ('deck_edit_card_labels', 'deck', 'edit', None),
    ('deck_followup_cards', 'deck', 'read', None),
    ('deck_link_card_file', 'deck', 'edit', None),
    ('deck_list_boards', 'deck', 'read', None),
    ('deck_list_card_files', 'deck', 'read', None),
    ('deck_list_cards', 'deck', 'read', None),
    ('deck_list_labels', 'deck', 'read', None),
    ('deck_list_stacks', 'deck', 'read', None),
    ('deck_move_card', 'deck', 'move', None),
    ('deck_read_card', 'deck', 'read', None),
    ('deck_read_card_dependencies', 'deck', 'read', None),
    ('deck_remove_card_dependency', 'deck', 'edit', None),
    ('deck_set_card_archived', 'deck', 'edit', None),
    ('deck_set_card_done', 'deck', 'edit', None),
    ('deck_unlink_card_file', 'deck', 'edit', None),
    ('deck_update_label', 'deck', 'labels', None),
    ('files_add_comment', 'files', 'comments', None),
    ('files_checkout', 'files', 'edit', None),
    ('files_copy', 'files', 'create', None),
    ('files_create', 'files', 'create', None),
    ('files_delete', 'files', 'delete', None),
    ('files_edit', 'files', 'edit', None),
    ('files_image_search', 'files', 'read', None),
    ('files_image_view', 'files', 'read', None),
    ('files_images_view', 'files', 'read', None),
    ('files_list', 'files', 'read', None),
    ('files_list_shares', 'files', 'read', None),
    ('files_list_tags', 'files', 'read', None),
    ('files_mkdir', 'files', 'create', None),
    ('files_move', 'files', 'move', None),
    ('files_move_batch', 'files', 'move', None),
    ('files_read', 'files', 'read', None),
    ('files_read_comments', 'files', 'read', None),
    ('files_replace', 'files', 'edit', None),
    ('files_search', 'files', 'read', None),
    ('files_set_tag', 'files', 'tags', None),
    ('files_share', 'files', 'share', ('share', 'link')),
    ('files_tree', 'files', 'read', None),
    ('files_undo_batch', 'files', 'move', None),
    ('files_unshare', 'files', 'share', ('share', 'link')),
    ('files_upload', 'files', 'create', None),
    ('files_version_read', 'files', 'read', None),
    ('files_version_restore', 'files', 'restore', None),
    ('files_versions_list', 'files', 'read', None),
    ('forms_add_option', 'forms', 'edit', None),
    ('forms_add_question', 'forms', 'edit', None),
    ('forms_change_question_type', 'forms', 'edit', None),
    ('forms_create_form', 'forms', 'create', None),
    ('forms_delete_option', 'forms', 'edit', None),
    ('forms_delete_question', 'forms', 'edit', None),
    ('forms_list_forms', 'forms', 'read', None),
    ('forms_list_submissions', 'forms', 'read', ('results',)),
    ('forms_read_form', 'forms', 'read', None),
    ('forms_read_submission', 'forms', 'read', ('results',)),
    ('forms_reorder_options', 'forms', 'edit', None),
    ('forms_reorder_questions', 'forms', 'edit', None),
    ('forms_update_option', 'forms', 'edit', None),
    ('forms_update_question', 'forms', 'edit', None),
    ('logs_analyze', 'logs', 'read', None),
    ('logs_list', 'logs', 'read', None),
    ('mail_create_draft', 'mail', 'draft', None),
    ('mail_list_accounts', 'mail', 'read', None),
    ('mail_list_mailboxes', 'mail', 'read', None),
    ('mail_list_messages', 'mail', 'read', ('messages',)),
    ('mail_move_message', 'mail', 'move', None),
    ('mail_read_attachment', 'mail', 'read', ('attachments',)),
    ('mail_read_message', 'mail', 'read', ('messages',)),
    ('mail_read_thread', 'mail', 'read', ('messages',)),
    ('mail_save_attachment', 'mail', 'save', None),
    ('mail_search_messages', 'mail', 'read', ('messages',)),
    ('mail_send_message', 'mail', 'send', None),
    ('mail_set_flags', 'mail', 'flags', None),
    ('mcp_guide', 'guide', 'read', None),
    ('mcp_status', 'mcp', 'read', None),
    ('notes_create', 'notes', 'create', None),
    ('notes_delete', 'notes', 'delete', None),
    ('notes_edit', 'notes', 'edit', None),
    ('notes_list', 'notes', 'read', None),
    ('notes_move', 'notes', 'move', None),
    ('notes_read', 'notes', 'read', None),
    ('notes_search', 'notes', 'read', None),
    ('notifications_dismiss', 'notifications', 'dismiss', None),
    ('notifications_list', 'notifications', 'read', None),
    ('polls_add_option', 'polls', 'options', None),
    ('polls_add_share', 'polls', 'share', None),
    ('polls_create_poll', 'polls', 'create', None),
    ('polls_invite_share', 'polls', 'invite', None),
    ('polls_list_links', 'polls', 'read', ('links',)),
    ('polls_list_polls', 'polls', 'read', None),
    ('polls_list_votes', 'polls', 'read', ('results',)),
    ('polls_read_poll', 'polls', 'read', None),
    ('polls_read_results', 'polls', 'read', ('results',)),
    ('polls_remove_option', 'polls', 'options.remove', None),
    ('polls_reorder_options', 'polls', 'options', None),
    ('polls_restore_option', 'polls', 'options.remove', None),
    ('polls_set_poll_state', 'polls', 'configure', None),
    ('polls_update_option', 'polls', 'options', None),
    ('polls_update_poll', 'polls', 'configure', None),
    ('polls_update_share', 'polls', 'share', None),
    ('routines_create_mail_card', 'routines', 'mailtask', None),
    ('routines_create_meeting', 'routines', 'meeting', None),
    ('routines_prepare_meeting', 'routines', 'read', ('prepare',)),
    ('status_read_own', 'status', 'read', None),
    ('status_set_message', 'status', 'edit', None),
    ('status_set_type', 'status', 'edit', None),
    ('tables_create_column', 'tables', 'schema', None),
    ('tables_create_row', 'tables', 'create', None),
    ('tables_create_table', 'tables', 'schema', None),
    ('tables_create_view', 'tables', 'schema', None),
    ('tables_list_columns', 'tables', 'read', None),
    ('tables_list_rows', 'tables', 'read', None),
    ('tables_list_tables', 'tables', 'read', None),
    ('tables_list_views', 'tables', 'read', None),
    ('tables_share_node', 'tables', 'share', None),
    ('tables_unshare_node', 'tables', 'share', None),
    ('tables_update_column', 'tables', 'schema', None),
    ('tables_update_row', 'tables', 'edit', None),
    ('tables_update_table', 'tables', 'schema', None),
    ('tables_update_view', 'tables', 'schema', None),
    ('talk_attach_file', 'talk', 'attach', None),
    ('talk_create_group', 'talk', 'create', None),
    ('talk_list_conversations', 'talk', 'read', None),
    ('talk_list_unread', 'talk', 'read', None),
    ('talk_message_user', 'talk', 'reply', None),
    ('talk_quote_file', 'talk', 'quote', None),
    ('talk_read_messages', 'talk', 'read', None),
    ('talk_read_unread', 'talk', 'read', None),
    ('talk_reply', 'talk', 'reply', None),
    ('talk_send_batch', 'talk', 'reply', None),
    ('tasks_complete_task', 'tasks', 'edit', None),
    ('tasks_create_task', 'tasks', 'create', None),
    ('tasks_delete_task', 'tasks', 'delete', None),
    ('tasks_edit_task', 'tasks', 'edit', None),
    ('tasks_list_calendars', 'tasks', 'read', None),
    ('tasks_list_tasks', 'tasks', 'read', None),
    ('tasks_read_task', 'tasks', 'read', None),
    ('users_search', 'people', 'read', None),
)


def tool_map() -> dict[str, tuple[str, str, tuple[str, ...] | None]]:
    """Return ``工具名 → (module, operation, grantAnyOf)``，导入时构建一次。

    数据自检随构建进行：重复工具名、``<module>.<operation>`` 落在授权键
    封闭词汇之外（诊断工具 ``mcp.*`` / ``guide.*`` 除外）、``grantAnyOf``
    备选不在词汇内——任一命中都在导入期失败（fail closed），宁可进程
    起不来也不发布一份自相矛盾的目录。
    """
    index: dict[str, tuple[str, str, tuple[str, ...] | None]] = {}
    for name, module, operation, grant_any_of in TOOL_DEFINITIONS:
        if name in index:
            raise ValueError(f"nextcloud_tool_map_duplicate: {name}")
        grant_key = module + "." + operation
        alternatives_ok = bool(grant_any_of) and all(
            module + "." + alternative in GRANT_KEYS for alternative in grant_any_of
        )
        if grant_key not in GRANT_KEYS and module not in ("mcp", "guide"):
            # 定义 operation 不在授权词汇内时，必须由 grantAnyOf 备选补上
            # （如 routines_prepare_meeting：operation 'read' +
            # grantAnyOf ['prepare']，消费键是 routines.prepare）。
            if not alternatives_ok:
                raise ValueError(
                    f"nextcloud_tool_map_grant_key_unknown: {name} -> {grant_key}"
                )
        for alternative in grant_any_of or ():
            if module + "." + alternative not in GRANT_KEYS:
                raise ValueError(
                    f"nextcloud_tool_map_grant_alternative_unknown: "
                    f"{name} -> {module}.{alternative}"
                )
        index[name] = (module, operation, grant_any_of)
    return index


#: 整张映射表的版本，与上游版本各自独立锁定。
TOOL_NAME_MAPPING_VERSION = "1.1.0"

#: 单个条目的映射版本。只有新增或变更过的条目离开基线版本。
_BASELINE_MAPPING_VERSION = "1.0.0"
_ENTRY_MAPPING_VERSIONS: Mapping[str, str] = MappingProxyType(
    {
        "polls_create_poll": "1.1.0",
        "polls_list_links": "1.1.0",
        "polls_list_votes": "1.1.0",
        "polls_read_results": "1.1.0",
    }
)
_KNOWN_MAPPING_VERSIONS = frozenset(
    {_BASELINE_MAPPING_VERSION, TOOL_NAME_MAPPING_VERSION}
)

#: 能力名取授权键而非定义 ``operation`` 的只读工具（见模块 docstring）。
_GRANT_NAMED_READS: Mapping[str, str] = MappingProxyType(
    {
        "polls_list_links": "links",
        "polls_list_votes": "results",
        "polls_read_results": "results",
    }
)

_READ_TOOLS = frozenset(
    name for name, _, operation, _ in TOOL_DEFINITIONS if operation == "read"
)


def is_read_tool(upstream_tool_name: str) -> bool:
    """上游定义为 ``read`` 的工具；未知工具返回 False。"""
    return upstream_tool_name in _READ_TOOLS


def capability_operation(upstream_tool_name: str, operation: str) -> str:
    """能力名里的 operation 段。它不决定读写。"""
    return _GRANT_NAMED_READS.get(upstream_tool_name, operation)


def mapping_version_of(upstream_tool_name: str) -> str:
    """条目锁定的映射版本。"""
    return _ENTRY_MAPPING_VERSIONS.get(upstream_tool_name, _BASELINE_MAPPING_VERSION)

#: ``(Hub 名, 上游名)`` 的显式清单，按上游名排序。运行时只查此表，
#: 不做前缀拼接或截取。新增、改名或改类须提升 ``TOOL_NAME_MAPPING_VERSION``，
#: 并在 ``_ENTRY_MAPPING_VERSIONS`` 登记受影响的条目。
HUB_TOOL_NAMES: tuple[tuple[str, str], ...] = (
    ("nextcloud.activity.list_events", "activity_list_events"),
    ("nextcloud.availability.read_absence", "availability_read_absence"),
    ("nextcloud.availability.set_absence", "availability_set_absence"),
    ("nextcloud.calendar.check_availability", "calendar_check_availability"),
    ("nextcloud.calendar.create_event", "calendar_create_event"),
    ("nextcloud.calendar.delete_event", "calendar_delete_event"),
    ("nextcloud.calendar.list_calendars", "calendar_list_calendars"),
    ("nextcloud.calendar.list_events", "calendar_list_events"),
    ("nextcloud.calendar.move_event", "calendar_move_event"),
    ("nextcloud.calendar.suggest_times", "calendar_suggest_times"),
    ("nextcloud.calendar.transfer_event", "calendar_transfer_event"),
    ("nextcloud.calendar.update_event", "calendar_update_event"),
    ("nextcloud.collectives.add_member", "collectives_add_member"),
    ("nextcloud.collectives.create", "collectives_create"),
    ("nextcloud.collectives.create_collective", "collectives_create_collective"),
    ("nextcloud.collectives.edit", "collectives_edit"),
    ("nextcloud.collectives.list", "collectives_list"),
    ("nextcloud.collectives.list_members", "collectives_list_members"),
    ("nextcloud.collectives.move", "collectives_move"),
    ("nextcloud.collectives.pages", "collectives_pages"),
    ("nextcloud.collectives.read", "collectives_read"),
    ("nextcloud.collectives.remove_member", "collectives_remove_member"),
    ("nextcloud.collectives.search", "collectives_search"),
    ("nextcloud.collectives.set_member_level", "collectives_set_member_level"),
    ("nextcloud.contacts.create_contact", "contacts_create_contact"),
    ("nextcloud.contacts.delete_contact", "contacts_delete_contact"),
    ("nextcloud.contacts.edit_contact", "contacts_edit_contact"),
    ("nextcloud.contacts.list_addressbooks", "contacts_list_addressbooks"),
    ("nextcloud.contacts.read_contact", "contacts_read_contact"),
    ("nextcloud.contacts.search_contacts", "contacts_search_contacts"),
    ("nextcloud.deck.add_card_dependency", "deck_add_card_dependency"),
    ("nextcloud.deck.create_board", "deck_create_board"),
    ("nextcloud.deck.create_card", "deck_create_card"),
    ("nextcloud.deck.create_label", "deck_create_label"),
    ("nextcloud.deck.create_stack", "deck_create_stack"),
    ("nextcloud.deck.delete_board", "deck_delete_board"),
    ("nextcloud.deck.delete_card", "deck_delete_card"),
    ("nextcloud.deck.delete_label", "deck_delete_label"),
    ("nextcloud.deck.delete_stack", "deck_delete_stack"),
    ("nextcloud.deck.edit_card", "deck_edit_card"),
    ("nextcloud.deck.edit_card_labels", "deck_edit_card_labels"),
    ("nextcloud.deck.followup_cards", "deck_followup_cards"),
    ("nextcloud.deck.link_card_file", "deck_link_card_file"),
    ("nextcloud.deck.list_boards", "deck_list_boards"),
    ("nextcloud.deck.list_card_files", "deck_list_card_files"),
    ("nextcloud.deck.list_cards", "deck_list_cards"),
    ("nextcloud.deck.list_labels", "deck_list_labels"),
    ("nextcloud.deck.list_stacks", "deck_list_stacks"),
    ("nextcloud.deck.move_card", "deck_move_card"),
    ("nextcloud.deck.read_card", "deck_read_card"),
    ("nextcloud.deck.read_card_dependencies", "deck_read_card_dependencies"),
    ("nextcloud.deck.remove_card_dependency", "deck_remove_card_dependency"),
    ("nextcloud.deck.set_card_archived", "deck_set_card_archived"),
    ("nextcloud.deck.set_card_done", "deck_set_card_done"),
    ("nextcloud.deck.unlink_card_file", "deck_unlink_card_file"),
    ("nextcloud.deck.update_label", "deck_update_label"),
    ("nextcloud.files.add_comment", "files_add_comment"),
    ("nextcloud.files.checkout", "files_checkout"),
    ("nextcloud.files.copy", "files_copy"),
    ("nextcloud.files.create", "files_create"),
    ("nextcloud.files.delete", "files_delete"),
    ("nextcloud.files.edit", "files_edit"),
    ("nextcloud.files.image_search", "files_image_search"),
    ("nextcloud.files.image_view", "files_image_view"),
    ("nextcloud.files.images_view", "files_images_view"),
    ("nextcloud.files.list", "files_list"),
    ("nextcloud.files.list_shares", "files_list_shares"),
    ("nextcloud.files.list_tags", "files_list_tags"),
    ("nextcloud.files.mkdir", "files_mkdir"),
    ("nextcloud.files.move", "files_move"),
    ("nextcloud.files.move_batch", "files_move_batch"),
    ("nextcloud.files.read", "files_read"),
    ("nextcloud.files.read_comments", "files_read_comments"),
    ("nextcloud.files.replace", "files_replace"),
    ("nextcloud.files.search", "files_search"),
    ("nextcloud.files.set_tag", "files_set_tag"),
    ("nextcloud.files.share", "files_share"),
    ("nextcloud.files.tree", "files_tree"),
    ("nextcloud.files.undo_batch", "files_undo_batch"),
    ("nextcloud.files.unshare", "files_unshare"),
    ("nextcloud.files.upload", "files_upload"),
    ("nextcloud.files.version_read", "files_version_read"),
    ("nextcloud.files.version_restore", "files_version_restore"),
    ("nextcloud.files.versions_list", "files_versions_list"),
    ("nextcloud.forms.add_option", "forms_add_option"),
    ("nextcloud.forms.add_question", "forms_add_question"),
    ("nextcloud.forms.change_question_type", "forms_change_question_type"),
    ("nextcloud.forms.create_form", "forms_create_form"),
    ("nextcloud.forms.delete_option", "forms_delete_option"),
    ("nextcloud.forms.delete_question", "forms_delete_question"),
    ("nextcloud.forms.list_forms", "forms_list_forms"),
    ("nextcloud.forms.list_submissions", "forms_list_submissions"),
    ("nextcloud.forms.read_form", "forms_read_form"),
    ("nextcloud.forms.read_submission", "forms_read_submission"),
    ("nextcloud.forms.reorder_options", "forms_reorder_options"),
    ("nextcloud.forms.reorder_questions", "forms_reorder_questions"),
    ("nextcloud.forms.update_option", "forms_update_option"),
    ("nextcloud.forms.update_question", "forms_update_question"),
    ("nextcloud.logs.analyze", "logs_analyze"),
    ("nextcloud.logs.list", "logs_list"),
    ("nextcloud.mail.create_draft", "mail_create_draft"),
    ("nextcloud.mail.list_accounts", "mail_list_accounts"),
    ("nextcloud.mail.list_mailboxes", "mail_list_mailboxes"),
    ("nextcloud.mail.list_messages", "mail_list_messages"),
    ("nextcloud.mail.move_message", "mail_move_message"),
    ("nextcloud.mail.read_attachment", "mail_read_attachment"),
    ("nextcloud.mail.read_message", "mail_read_message"),
    ("nextcloud.mail.read_thread", "mail_read_thread"),
    ("nextcloud.mail.save_attachment", "mail_save_attachment"),
    ("nextcloud.mail.search_messages", "mail_search_messages"),
    ("nextcloud.mail.send_message", "mail_send_message"),
    ("nextcloud.mail.set_flags", "mail_set_flags"),
    ("nextcloud.guide.read", "mcp_guide"),
    ("nextcloud.mcp.status", "mcp_status"),
    ("nextcloud.notes.create", "notes_create"),
    ("nextcloud.notes.delete", "notes_delete"),
    ("nextcloud.notes.edit", "notes_edit"),
    ("nextcloud.notes.list", "notes_list"),
    ("nextcloud.notes.move", "notes_move"),
    ("nextcloud.notes.read", "notes_read"),
    ("nextcloud.notes.search", "notes_search"),
    ("nextcloud.notifications.dismiss", "notifications_dismiss"),
    ("nextcloud.notifications.list", "notifications_list"),
    ("nextcloud.polls.add_option", "polls_add_option"),
    ("nextcloud.polls.add_share", "polls_add_share"),
    ("nextcloud.polls.create_poll", "polls_create_poll"),
    ("nextcloud.polls.invite_share", "polls_invite_share"),
    ("nextcloud.polls.list_links", "polls_list_links"),
    ("nextcloud.polls.list_polls", "polls_list_polls"),
    ("nextcloud.polls.list_votes", "polls_list_votes"),
    ("nextcloud.polls.read_poll", "polls_read_poll"),
    ("nextcloud.polls.read_results", "polls_read_results"),
    ("nextcloud.polls.remove_option", "polls_remove_option"),
    ("nextcloud.polls.reorder_options", "polls_reorder_options"),
    ("nextcloud.polls.restore_option", "polls_restore_option"),
    ("nextcloud.polls.set_poll_state", "polls_set_poll_state"),
    ("nextcloud.polls.update_option", "polls_update_option"),
    ("nextcloud.polls.update_poll", "polls_update_poll"),
    ("nextcloud.polls.update_share", "polls_update_share"),
    ("nextcloud.routines.create_mail_card", "routines_create_mail_card"),
    ("nextcloud.routines.create_meeting", "routines_create_meeting"),
    ("nextcloud.routines.prepare_meeting", "routines_prepare_meeting"),
    ("nextcloud.status.read_own", "status_read_own"),
    ("nextcloud.status.set_message", "status_set_message"),
    ("nextcloud.status.set_type", "status_set_type"),
    ("nextcloud.tables.create_column", "tables_create_column"),
    ("nextcloud.tables.create_row", "tables_create_row"),
    ("nextcloud.tables.create_table", "tables_create_table"),
    ("nextcloud.tables.create_view", "tables_create_view"),
    ("nextcloud.tables.list_columns", "tables_list_columns"),
    ("nextcloud.tables.list_rows", "tables_list_rows"),
    ("nextcloud.tables.list_tables", "tables_list_tables"),
    ("nextcloud.tables.list_views", "tables_list_views"),
    ("nextcloud.tables.share_node", "tables_share_node"),
    ("nextcloud.tables.unshare_node", "tables_unshare_node"),
    ("nextcloud.tables.update_column", "tables_update_column"),
    ("nextcloud.tables.update_row", "tables_update_row"),
    ("nextcloud.tables.update_table", "tables_update_table"),
    ("nextcloud.tables.update_view", "tables_update_view"),
    ("nextcloud.talk.attach_file", "talk_attach_file"),
    ("nextcloud.talk.create_group", "talk_create_group"),
    ("nextcloud.talk.list_conversations", "talk_list_conversations"),
    ("nextcloud.talk.list_unread", "talk_list_unread"),
    ("nextcloud.talk.message_user", "talk_message_user"),
    ("nextcloud.talk.quote_file", "talk_quote_file"),
    ("nextcloud.talk.read_messages", "talk_read_messages"),
    ("nextcloud.talk.read_unread", "talk_read_unread"),
    ("nextcloud.talk.reply", "talk_reply"),
    ("nextcloud.talk.send_batch", "talk_send_batch"),
    ("nextcloud.tasks.complete_task", "tasks_complete_task"),
    ("nextcloud.tasks.create_task", "tasks_create_task"),
    ("nextcloud.tasks.delete_task", "tasks_delete_task"),
    ("nextcloud.tasks.edit_task", "tasks_edit_task"),
    ("nextcloud.tasks.list_calendars", "tasks_list_calendars"),
    ("nextcloud.tasks.list_tasks", "tasks_list_tasks"),
    ("nextcloud.tasks.read_task", "tasks_read_task"),
    ("nextcloud.people.search", "users_search"),
)

#: 治理分类与 ``nextcloud_catalog.gate_class_for_operation`` 取值一致
#: （ADR-011 §4）。目录模块依赖本模块，这里不能反向导入。
_APPROVAL_OPERATIONS = frozenset({"delete", "share", "link", "send"})


class NextcloudToolMapError(Exception):
    """双名查找或覆盖校验被拒绝。只携带稳定错误码，不携带输入内容。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class NextcloudToolMapping:
    """一个工具的锁定映射。本条目不授予任何调用权限。"""

    hub_tool_name: str
    upstream_tool_name: str
    module: str
    operation: str
    upstream_version: str
    mapping_version: str
    capability: str
    #: 非读操作的预览能力名；仅当上游实际发布 ``confirm`` 入参时可用。
    preview_capability: str | None
    #: ``"read"`` / ``"confirm"`` / ``"approval"``。
    gate_class: str
    grant_any_of: tuple[str, ...] | None


def _gate_class(operation: str) -> str:
    if operation == "read":
        return "read"
    if operation in _APPROVAL_OPERATIONS:
        return "approval"
    return "confirm"


def _build_tool_mappings() -> tuple[NextcloudToolMapping, ...]:
    """导入时合并显式双名清单与工具定义；两侧覆盖不一致即失败。"""
    definitions = tool_map()
    hub_names: dict[str, str] = {}
    for hub_name, upstream_name in HUB_TOOL_NAMES:
        if upstream_name in hub_names:
            raise NextcloudToolMapError("nextcloud_mapping_duplicate")
        hub_names[upstream_name] = hub_name
    if len(set(hub_names.values())) != len(hub_names):
        raise NextcloudToolMapError("nextcloud_mapping_duplicate")
    if set(hub_names) - set(definitions):
        raise NextcloudToolMapError("nextcloud_mapping_unknown")
    if set(definitions) - set(hub_names):
        raise NextcloudToolMapError("nextcloud_mapping_missing")

    entries: list[NextcloudToolMapping] = []
    for upstream_name in sorted(definitions):
        module, operation, grant_any_of = definitions[upstream_name]
        operation = capability_operation(upstream_name, operation)
        is_read = is_read_tool(upstream_name)
        prefix = f"nextcloud.{module}.{operation}"
        entries.append(
            NextcloudToolMapping(
                hub_tool_name=hub_names[upstream_name],
                upstream_tool_name=upstream_name,
                module=module,
                operation=operation,
                upstream_version=UPSTREAM_VERSION,
                mapping_version=mapping_version_of(upstream_name),
                capability=f"{prefix}@{UPSTREAM_VERSION}",
                preview_capability=(
                    None
                    if is_read
                    else f"{prefix}.preview@{UPSTREAM_VERSION}"
                ),
                gate_class="read" if is_read else _gate_class(operation),
                grant_any_of=grant_any_of,
            )
        )
    return tuple(entries)


#: 全量锁定映射，按上游名排序。
TOOL_MAPPINGS: tuple[NextcloudToolMapping, ...] = _build_tool_mappings()

_BY_HUB_NAME: Mapping[str, NextcloudToolMapping] = MappingProxyType(
    {entry.hub_tool_name: entry for entry in TOOL_MAPPINGS}
)
_BY_UPSTREAM_NAME: Mapping[str, NextcloudToolMapping] = MappingProxyType(
    {entry.upstream_tool_name: entry for entry in TOOL_MAPPINGS}
)


def _check_versions(upstream_version: str, mapping_version: str) -> None:
    if upstream_version != UPSTREAM_VERSION:
        raise NextcloudToolMapError("nextcloud_mapping_upstream_version_mismatch")
    if mapping_version not in _KNOWN_MAPPING_VERSIONS:
        raise NextcloudToolMapError("nextcloud_mapping_version_mismatch")


def _lookup(
    index: Mapping[str, NextcloudToolMapping], name: str
) -> NextcloudToolMapping:
    entry = index.get(name) if isinstance(name, str) else None
    if entry is None:
        raise NextcloudToolMapError("nextcloud_mapping_unknown")
    return entry


def _locked_lookup(
    index: Mapping[str, NextcloudToolMapping],
    name: str,
    *,
    upstream_version: str,
    mapping_version: str,
) -> NextcloudToolMapping:
    _check_versions(upstream_version, mapping_version)
    entry = _lookup(index, name)
    if entry.mapping_version != mapping_version:
        raise NextcloudToolMapError("nextcloud_mapping_version_mismatch")
    return entry


def mapping_for_hub_name(
    hub_tool_name: str, *, upstream_version: str, mapping_version: str
) -> NextcloudToolMapping:
    """按 Hub 名精确查找；版本不符或名字未知即拒绝。"""
    return _locked_lookup(
        _BY_HUB_NAME,
        hub_tool_name,
        upstream_version=upstream_version,
        mapping_version=mapping_version,
    )


def mapping_for_upstream_name(
    upstream_tool_name: str, *, upstream_version: str, mapping_version: str
) -> NextcloudToolMapping:
    """按上游名精确查找；版本不符或名字未知即拒绝。"""
    return _locked_lookup(
        _BY_UPSTREAM_NAME,
        upstream_tool_name,
        upstream_version=upstream_version,
        mapping_version=mapping_version,
    )


def verify_tool_mappings(
    entries: Iterable[NextcloudToolMapping],
    *,
    upstream_version: str,
    mapping_version: str,
) -> tuple[NextcloudToolMapping, ...]:
    """核对一份清单恰好覆盖全量锁定映射（顺序无关），返回锁定映射。

    ``mapping_version`` 是整张表的版本，各条目另锁自己的版本。
    任一条目版本不符、名字未知、重复或字段漂移即拒绝；最后检查遗漏。
    本函数只做离线核对，不发布也不授权。
    """
    _check_versions(upstream_version, mapping_version)
    if mapping_version != TOOL_NAME_MAPPING_VERSION:
        raise NextcloudToolMapError("nextcloud_mapping_version_mismatch")
    seen_hub: set[str] = set()
    seen_upstream: set[str] = set()
    for entry in entries:
        if type(entry) is not NextcloudToolMapping:
            raise NextcloudToolMapError("nextcloud_mapping_drift")
        _check_versions(entry.upstream_version, entry.mapping_version)
        locked = _lookup(_BY_UPSTREAM_NAME, entry.upstream_tool_name)
        _lookup(_BY_HUB_NAME, entry.hub_tool_name)
        if (
            entry.hub_tool_name in seen_hub
            or entry.upstream_tool_name in seen_upstream
        ):
            raise NextcloudToolMapError("nextcloud_mapping_duplicate")
        if entry != locked:
            raise NextcloudToolMapError("nextcloud_mapping_drift")
        seen_hub.add(entry.hub_tool_name)
        seen_upstream.add(entry.upstream_tool_name)
    if len(seen_upstream) != len(TOOL_MAPPINGS):
        raise NextcloudToolMapError("nextcloud_mapping_missing")
    return TOOL_MAPPINGS
