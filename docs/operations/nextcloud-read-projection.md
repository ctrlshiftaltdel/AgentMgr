# Nextcloud 读取结果白名单

关联 #229。实现位于 `app/integrations/nextcloud_b2/read_projection.py`。

## 依据与验证状态

返回结构依据公开源码 `sintax-tech/mcp-for-nextcloud` 的 v1.4.0 标签（提交 `b3220e96c4f0674d323f99c7c75eedd2fc47cdfa`）核对。上游把结果写成 JSON 放在 `content` 的文本块里。目前只有合成数据测试，尚未对真实实例验证。上游版本升级后须重新核对。

## 默认拒绝

69 项读工具都在名单内登记。只有下表的 10 项会解析结果，其余 59 项的 `fields` 为空。JSON 无法解析、键重复、类型不符、缺少必需字段或文本块数量不符时，整个 `fields` 为空。正文只能在受信页面查看。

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

## 限量

每个列表最多 50 条，编码后不超过 12 KiB。`truncated` 表示本投影丢弃了记录，`source_truncated` 表示上游已经截断。

## 永不返回

正文、匹配摘录、描述、附件、地点、提醒、分类标签、路径、UID、ETag、所有者与参与人账号、上游提示语和续查令牌。客户端因此不能用 MCP 结果直接发起需要路径或 UID 的后续调用。

## 标题的剩余风险

文件名、日历名、日程和任务标题由用户填写。投影会移除控制字符，遇到密码或令牌类词语时隐藏整个标题，遮盖网址、邮箱、长数字和长编码串，并截到 80 个字符。带标题的结果附有 `titles_are_untrusted_data: true`。这些规则识别不了全部敏感内容，例如人名、业务机密或写给模型的指令。不允许标题离开受信页面的部署，须在启用读取前从投影中删除 `title`。
