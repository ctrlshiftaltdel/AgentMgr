# Nextcloud 读取结果白名单

关联 #229。实现位于 `app/integrations/nextcloud_b2/` 下的 `read_projection.py`、`read_projection_apps.py` 和 `read_projection_values.py`。

## 依据与验证状态

返回结构依据公开源码 `sintax-tech/mcp-for-nextcloud` 的 v1.4.0 标签（提交 `b3220e96c4f0674d323f99c7c75eedd2fc47cdfa`）核对。上游把结果写成 JSON 放在 `content` 的文本块里。目前只有合成数据测试，尚未对真实实例验证。上游版本升级后须重新核对。

## 默认拒绝

72 项读工具都在名单内登记。下面两张表列出的 55 项会解析结果，其余 17 项的 `fields` 为空。日志的两项读取 `structuredContent`，其他工具读取文本块。JSON 无法解析、键重复、类型不符、缺少必需字段或文本块数量不符时，整个 `fields` 为空。正文只能在受信页面查看。

## 返回字段

| 工具 | 每条记录 | 汇总字段 |
| --- | --- | --- |
| `files_list` | `title`、`is_dir`、`type`、`size`、`modified` | `total`、`truncated` |
| `files_tree` | 同 `files_list`，另有 `parent_index` | 另有 `source_truncated` |
| `files_search` | 同 `files_list` | 另有 `search_mode`、`full_text_active` |
| `calendar_list_calendars` | `title`、`writable` | `total`、`truncated` |
| `calendar_list_events` | `title`、`start`、`end`、`all_day` | 另有 `source_truncated` |
| `calendar_check_availability` | 不返回逐人记录 | `start`、`end`、`participant_counts`、`complete` |
| `calendar_suggest_times` | `start`、`end` | `total`、`truncated`、`partial`、`source_truncated`、`actor_included`、`next_index` |
| `tasks_list_calendars` | `title`、`writable` | `total`、`truncated` |
| `tasks_list_tasks` | `title`、`status`、`percent_complete`、`priority`、`start`、`due`、`completed`、`recurring` | `total`、`truncated`、`has_more`、`next_offset` |
| `tasks_read_task` | 同 `tasks_list_tasks` | `total`、`truncated` |

`type` 是粗分类（folder、pdf、office、audio、image、text、video、other）。`parent_index` 指向同一列表中的父目录位置。`total` 是上游本次返回的条数，最多记 1000。

## 其他应用的字段

带“条目”的工具返回列表，并附 `total`、`truncated`。其余只返回汇总值。

| 工具 | 返回内容 |
| --- | --- |
| `activity_list_events`、`notifications_list` | 条目含应用标识和时间。另有截断、部分结果标记，活动另有 `next_since` |
| `status_read_own` | 是否已设置、状态、是否用户设置、是否过期 |
| `availability_read_absence` | 是否已设置、阶段、起止日期 |
| `collectives_list`、`collectives_pages`、`collectives_search` | 条目含标题，以及可编辑标记或大小、修改时间。另有 `has_more` |
| `collectives_list_members` | 人数、角色计数、能否管理、`has_more` |
| `contacts_list_addressbooks` | 通讯录名、是否可写 |
| `contacts_search_contacts` | 条数、偏移分页标记 |
| `users_search` | 条数、用户与群组计数 |
| `deck_list_boards`、`deck_list_stacks` | 条目含标题、归档状态或卡片数 |
| `deck_list_cards`、`deck_read_card`、`deck_followup_cards` | 条目含标题、归档、完成、逾期、到期日、指派人数、标签数 |
| `deck_list_labels` | 标签名、分页数值 |
| `deck_list_card_files`、`deck_read_card_dependencies` | 附件数，或节点数、边数、是否完整 |
| `files_list_shares` | 条目含分享类型、权限档位、能否再分享、到期日、是否有密码 |
| `files_list_tags`、`files_versions_list` | 标签名与可否指派，或版本时间、大小、类型大类 |
| `files_read_comments` | 评论数、未读数、偏移分页标记 |
| `forms_list_forms`、`forms_read_form` | 标题、状态数字码、过期时间。读取单个表单另有题目数、题型计数、必答数 |
| `forms_list_submissions` | 提交数、`has_more` |
| `logs_list`、`logs_analyze` | 级别计数、匹配数、扫描数、截断与偏移标记 |
| `mail_list_accounts` | 账户数 |
| `mail_list_mailboxes` | 标准文件夹角色、未读数、邮件数、分页标记。不返回文件夹名 |
| `mail_list_messages`、`mail_search_messages`、`mail_read_thread` | 邮件数、未读等状态计数、分页或截断标记。不返回主题和地址 |
| `notes_list`、`notes_search` | 标题、修改时间 |
| `polls_list_polls`、`polls_read_poll` | 标题、类型、归档与过期状态。读取单个投票另有选项数 |
| `tables_list_tables`、`tables_list_views`、`tables_list_columns` | 标题，以及归档状态、列数或列类型 |
| `tables_list_rows` | 行数、分页与截断标记 |
| `talk_list_conversations`、`talk_list_unread` | 会话数、未读与归档计数、类型数字码计数。不返回会话名 |
| `talk_read_messages`、`talk_read_unread` | 消息数，后者另有 `has_more` |

数字码按上游原值传递，含义未核对。上游的不透明游标一律不返回，只报告是否还有下一页。

## 只在受信页面查看

`collectives_read`、`contacts_read_contact`、`files_read`、`files_version_read`、`files_image_search`、`files_image_view`、`files_images_view`、`forms_read_submission`、`mail_read_message`、`mail_read_attachment`、`notes_read`、`mcp_guide`、`mcp_status`、`routines_prepare_meeting`、`polls_list_links`、`polls_list_votes`、`polls_read_results`。

`polls_list_links` 返回参与链接，直连 B2 入口不列出也不执行它。三项投票查询的放行条件见[投票工具说明](nextcloud-polls.md)。

## 限量

每个列表最多 50 条，编码后不超过 12 KiB。`truncated` 表示本投影丢弃了记录，`source_truncated` 表示上游已经截断。

## 永不返回

正文、匹配摘录、描述、附件、地点、提醒、分类标签、路径、UID、ETag、所有者与参与人账号、上游提示语和续查令牌。客户端因此不能用 MCP 结果直接发起需要路径或 UID 的后续调用。

## 标题的剩余风险

文件名以及日历、任务、看板、卡片、笔记、投票、表单、表格、标签、知识库和通讯录的名称由用户填写。原始标题或归一化后的标题超过 1024 个字符时，整个标题直接隐藏。其余标题由投影移除控制字符，遇到密码或令牌类词语时隐藏整个标题，遮盖网址、邮箱、长数字和长编码串，并截到 80 个字符。带标题的结果附有 `titles_are_untrusted_data: true`。这些规则识别不了全部敏感内容，例如人名、业务机密或写给模型的指令。不允许标题离开受信页面的部署，须在启用读取前从投影中删除 `title`。
