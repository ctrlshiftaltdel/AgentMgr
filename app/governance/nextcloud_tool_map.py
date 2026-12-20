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
"""

from __future__ import annotations

__all__ = [
    "GRANT_CATALOG",
    "GRANT_KEYS",
    "TOOL_DEFINITIONS",
    "UPSTREAM_VERSION",
    "tool_map",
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
    ('polls_invite_share', 'polls', 'invite', None),
    ('polls_list_links', 'polls', 'links', None),
    ('polls_list_polls', 'polls', 'read', None),
    ('polls_list_votes', 'polls', 'results', None),
    ('polls_read_poll', 'polls', 'read', None),
    ('polls_read_results', 'polls', 'results', None),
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
