# Nextcloud 写回执判定

关联 #233。依据上游 `v1.4.0` 源码静态核对。

## 验证状态

- 提交 `b864162` 的 845 项专项测试通过，该提交在 #234 上的 CI（`app-tests` 与 `privacy-scan`）通过。
- 真实部署和真实实例行为未验证。
- 上述结果不包含之后加入的非字符串 `status` / `outcome` 处理及其测试，这部分尚未运行。
- 也不包含与 #232 合并后的代码。跨入口查重、`write_not_applied` 标记及相关测试尚未运行。
- #240 的判定代码、新增测试和旧测试夹具的修改均未运行。

## 判定结果

| 结果 | 含义 | Task 状态 | 客户端 |
| --- | --- | --- | --- |
| 完成 | 回执能证明写入完成 | `succeeded` | 原样返回上游内容 |
| 拒绝 | 能确认没有写入 | `failed` | 错误标记为真。不自动重试，用户重新发起需要重新确认 |
| 不确定 | 无法证明写没写或写了多少 | `unknown` | 错误标记为真。同一调用不再转发，由人工核对 |

投票工具的直连回复保持上游原样，包括错误标记。因此直连调用收到不确定的投票回执时，错误标记可能为假，但 Task 仍记为 `unknown`。直传工具 `files_upload` 和 `files_checkout` 按下文「直传链接的判定」处理。

上游未带错误标记的拒绝使用错误码 `upstream_write_refused`，不确定使用 `upstream_write_unverified`。带错误标记或 JSON-RPC 错误的拒绝沿用原有错误码。

判定为拒绝时，任务结果写入 `write_not_applied: true`。查重依据该标记和能确认没有写入的错误码放行失败的尝试，因为部分沿用的错误码在写入后也可能出现。`unknown` 和 `needs_human` 任务一律阻断。

## 规则

- 超时、断连、5xx 等发出后的传输故障记为不确定。401、403 和本地配置错误记为失败。
- JSON-RPC 的解析、请求、方法和参数错误发生在执行前，记为拒绝。其他 JSON-RPC 错误记为不确定。
- 非投票工具带 `isError` 的回复记为不确定。上游在发信失败、意外异常等写后场景也返回它。
- 非投票工具的回执中出现 `status` 或 `outcome`，但它不是字符串（对象、列表、空值、布尔或数字）时，记为不确定。例外是 `contacts_create_contact` 的整数 `status` 201 和 `contacts_edit_contact` 的 204，上游在此返回 CardDAV 的 HTTP 状态码。带 `requiresConfirmation` 的回复仍记为拒绝。投票工具须 `status` 为该工具的成功值且没有缺口字段，例如 `partial` 为真时记为不确定。
- 回执取自文本块中的 JSON，没有 JSON 文本时取结构化内容。多份 JSON（多个文本块、文本与结构化内容）不一致时记为不确定，这种回复也不会被当作新的预览计划。说明性文字不参与比较。
- 不带 `isError` 但要求确认（`requiresConfirmation`，常见于共享目标缺 `confirm_shared`），且没有任何写入或链接迹象时记为拒绝，否则记为不确定（见「能证明未写入的回复」）。
- 邮件发送只有 `sent` 和 `sentNotCopied` 记为完成。后者已经发出，只是没有存入已发送，重发会重复。`refused` 和 `notSent` 记为拒绝。
- 文件创建与改写、删除、附件保存、表单、团队空间、表格结构、例程和通知有固定的成功值，缺少该值时记为不确定。
- 每个受判定的写工具都须给出下文「合法成功证据」规定的字段。缺口字段（部分完成、失败清单、冲突、排队态、Deck 告警等）优先于成功字段。没有登记规则的工具记为不确定。
- 回复声明拒绝但同时声明已写入（`changed`、`created`、`saved`、`sent` 或 `verified` 为真）时记为不确定。

代码在 `app/tasks/connectors/nextcloud_receipts.py`，投票规则在同目录的 `nextcloud_poll_receipts.py`。

## 局限

- `tables_create_row` 和 `tables_update_row` 在服务端改写了值时仍记为完成。上游只用翻译后的说明文字提示差异。
- 上游版本升级时须重新核对回执形状。
- 查重把同一员工、同一工具、除 `plan_state` 外参数相同的写入视为同一业务调用，直连与接力互相查重。重新预览得到新的 `plan_state` 不能绕过 `unknown` 的阻断。其他参数有任何变化即为另一次调用，仍须经过确认。

## #240 验收场景与判定边界

本节依据上游 `v1.4.0`（提交 `b3220e96c4f0674d323f99c7c75eedd2fc47cdfa`）源码静态阅读写成，判定代码已按本节实现。本节场景尚未运行，也没有对照真实实例。

判定边界是只有读到该工具规定的终态证据才记 `done`。缺字段、类型不对、值不认识或工具没有登记规则时记 `uncertain`。直传工具 `files_upload` 和 `files_checkout` 不按本表判定，规则见下一节。

### 直传链接的判定

两条入口用同一套检查（`app/tasks/connectors/nextcloud_link_receipts.py`）。合法链接回执须同时满足以下条件。

- 没有错误标记，文本是单个 JSON 对象，与结构化内容一致。
- `files_upload` 有 `uploadUrl` 和 `expiresAt`。`files_checkout` 有 `download_url`、`upload_url` 和 `expires_at`。
- 链接是 HTTPS，不带账号、查询串或片段，路径以 `/apps/mcp/checkout/` 加对应类型的一次性令牌结尾。
- 不带 `status`、`outcome`、确认要求、错误或其他缺口字段。

合法链接只表示签发成功。文件是否传输没有验证。旧直连把任务记为 `succeeded`，同时在 Task 结果写入 `link_issued: true` 和 `transfer_verified: false`，审计结果码为 `link_issued`。链接和令牌不写入这两处。重复调用的回复里 `previous_attempt.state` 仍是 `succeeded`，含义同样限于签发。A-Web 接力签发后任务停在 `verifying`。

其余回复一律不记成功。只有通过下一节检查的确认提示记为拒绝或计划变化，其他记为不确定。链接字段（`uploadUrl`、`upload_url`、`download_url`、`curl`）和出现在任何文本（含 `message` 与说明性文字）里的链接令牌都算链接迹象。

旧直连不校验链接的主机名，因为它没有公开的 Nextcloud 地址配置，链接主机以受信上游的回复为准。A-Web 接力另外要求链接指向配置的沙箱。

### 能证明未写入的回复

解除防重阻断需要证明没有写入。文本 JSON 和结构化内容里的每个对象都要检查。

确认写入返回结构化 `requiresConfirmation: true` 时，只有通过以下检查才按计划变化处理（为新计划开门禁，仍须重新确认）。只在文本里要求确认的回复用同一检查决定是否记为拒绝。

- 各份 JSON 一致，没有链接迹象。
- 没有写入声明，例如 `changed`、`created`、`saved`、`sent`、`verified`、`moved` 为真，非空的 `applied`、`created_paths`，或 `partial`。
- 没有结果字段，例如 `status`、`outcome`、`confirmed`、`idAfter`、错误和失败清单。

上游 1.4.0 的合法计划自带一些同名字段，只对相应工具放行。

| 工具 | 允许的计划字段 |
| --- | --- |
| `collectives_edit`、`deck_set_card_done`、`deck_set_card_archived`、`deck_update_label`、`polls_create_poll` | 布尔 `changed` |
| `collectives_add_member` | `outcome` 为 `invited` 或 `member` |
| `files_move_batch` | `conflicts` |

以 `status` 或 `outcome` 表达的拒绝，两个字段出现时都须是拒绝值，且没有链接迹象和写入声明。带 `isError` 的投票回复和执行前的 JSON-RPC 错误原本记为拒绝，同时带链接迹象或写入声明时记为不确定。

预览调用不做写入判定，本节规则只用于确认写入。

### 场景

| 编号 | 上游回复（不带 `isError`，另有说明的除外） | 期望 |
| --- | --- | --- |
| A1 | `{}`，覆盖每个受判定的写工具 | `uncertain` |
| A2 | 非 JSON 文本、JSON 数组或标量，且没有结构化内容 | `uncertain` |
| A3 | 只有说明字段，例如 `{"message": "..."}` 或 `{"notice": "..."}` | `uncertain` |
| A4 | 排队或处理中，例如 `{"status": "queued"}`、`pending`、`accepted`。即使同时带有编号字段也一样 | `uncertain` |
| A5 | `files_copy` 带非空 `conflicts`、`not_copied`，或 `partial` 为真，或 `idAfter` 为空值 | `uncertain` |
| A6 | `files_undo_batch` 带非空 `conflicts`，包括 `undone` 为 0 | `uncertain` |
| A7 | `files_move_batch` 带 `failed` 和 `not_attempted` | `uncertain` |
| A8 | 成功证据与缺口字段同时出现，例如 `status` 为成功值但带 `error` | 缺口优先，`uncertain` |
| A9 | 证据类型不对，例如 `messageId` 为字符串或布尔、`deleted` 为 `"true"` | `uncertain` |
| A10 | `requiresConfirmation` 为真，没有写入、结果字段或链接迹象 | `refused` |
| A10b | `requiresConfirmation` 为真，混有写入、结果字段或链接迹象 | `uncertain` |
| A11 | `files_delete` 返回 `preserved` 或 `uncertain`（上游带 `isError`） | `uncertain` |
| A12 | 下文各工具的合法成功回执，含合法的无变化回执 | `done`，内容原样返回 |

上游 1.4.0 的写回执没有发现取值为 `queued` 的状态。A4 是对异常或改版回复的防御。两个名字相近的字段属于合法回执，判定时不能当作排队或缺口。

- `forms_delete_question` 的回执可能在清理信息里带 `queuedByNativeDeletion`。它描述附带的文件清理，问题是否删除仍看顶层 `status`。
- `deck_edit_card_labels` 成功时带 `pending`，其中 `add` 和 `remove` 为空列表。只有非空才是缺口。

同理，`conflicts`、`failed`、`invitations_failed`、`not_copied` 为空列表时是合法值。

### 两条入口

以下场景须在旧直连入口和 A-Web 接力上分别验收。授权模型、确认流程和旧直连的请求与回复格式保持现状。

| 编号 | 场景 | 期望 |
| --- | --- | --- |
| B1 | 确认写入收到 A1 至 A9 的回复 | Task 为 `unknown`，错误码 `upstream_write_unverified`，不写 `write_not_applied`。客户端收到的错误标记为真。投票工具的直连回复仍按上文保持上游原样 |
| B2 | B1 之后在同一入口重发同一业务调用 | 上游调用次数不增加 |
| B3 | B1 之后换另一入口重发，或重新预览拿到新的 `plan_state` 后重发 | 上游调用次数不增加 |
| B4 | 收到合法成功回执 | Task 为 `succeeded`，回复内容与上游一致 |
| B5 | 预览调用和只读调用返回空对象 | 不受本项规则影响 |

### 合法成功证据

下表是给编码的建议。字段取自上游处理器的返回语句，实现时每个工具都应有一个按上游形状构造的成功样例。「编号」指正整数或该工具原有类型的非空标识。

| 工具 | 记 `done` 所需证据 |
| --- | --- |
| `mail_save_attachment`、`mail_send_message`、`notifications_dismiss` | 沿用上文的 `outcome` 规则 |
| `files_create` | 有 `path`、`etag` 和编号 `fileId`。带 `outcome` 或 `verified` 时须为 `saved` 且 `verified` 为真 |
| `files_edit`、`files_replace` | 有 `path`、`etag`、`backup` 和字符串 `diff`。带 `outcome` 或 `verified` 时须为 `replaced` 且 `verified` 为真 |
| `files_delete`、`forms_create_form`、`routines_create_mail_card`、`routines_create_meeting`、投票工具、表格结构与表格共享工具 | 沿用现有的固定 `status` 值 |
| 其他 `forms_*`、全部 `collectives_*` | `status` 为 `applied`，或 `not_attempted` 且 `nativeCallAttempted` 为假 |
| `files_mkdir` | 有 `path`，`created` 为布尔。为假时不得带非空 `created_paths` |
| `files_copy`、`files_move` | 有 `to`，`idAfter` 为编号 |
| `files_move_batch` | 有 `batch_id`，`moved` 为非空列表，没有 `failed` |
| `files_undo_batch` | 有 `batch_id`，`undone` 为整数，`conflicts` 为空列表 |
| `files_share` | `action` 为 `create`、`update` 或 `none`，`changed` 为布尔。`none` 且 `changed` 为假是合法的无变化 |
| `files_unshare` | `removed` 为非空字符串 |
| `files_set_tag` | `assigned` 为布尔且没有 `error`。`changed` 为假可以是合法的无变化 |
| `files_add_comment` | `added` 为真且 `comment` 为对象 |
| `files_version_restore` | 有 `path`、`etag` 和 `version` |
| `calendar_create_event`、`calendar_update_event` | 有 `uid` 和 `etag`。带 `alarmReceipt` 时其 `status` 须为 `applied` |
| `calendar_move_event`、`calendar_transfer_event` | 有 `uid`、`etag`、`from`、`to` |
| `contacts_create_contact`、`contacts_edit_contact` | 有 `uid`、`uri`，整数 `status` 分别为 201 和 204 |
| `calendar_delete_event`、`contacts_delete_contact`、`notes_delete`、`tasks_delete_task` | `deleted` 为真 |
| `notes_create`、`notes_edit`、`notes_move` | 有编号 `id` 和 `etag` |
| `tasks_create_task`、`tasks_edit_task`、`tasks_complete_task` | 有 `uid` 和 `etag` |
| `mail_create_draft` | `created` 为真，`draftsMailboxId` 为编号，带 `uid` 字段（编号或空值）。回执中的 `sent` 为假是正常值 |
| `mail_set_flags` | 有 `messageId`，`changed` 为列表，空列表是合法的无变化 |
| `mail_move_message` | 有 `messageId`，`moved` 为布尔。`moved` 为假表示邮件已在目标邮箱 |
| `talk_reply`、`talk_message_user`、`talk_quote_file` | 有 `conversation_token` 和编号 `messageId` |
| `talk_attach_file` | 有编号 `attachmentId`，`captionSent` 为真或空值。空值表示没有附言 |
| `talk_send_batch` | `sent` 为非空列表，`failed` 为空列表 |
| `talk_create_group` | 有 `conversation_token`，`invitations_failed` 为空列表 |
| `deck_create_card`、`deck_edit_card`、`deck_move_card`、`deck_delete_card`、`deck_create_stack` | 有编号 `id`。没有 `warnings`，`confirmed` 不是假或 `probable` |
| `deck_set_card_done`、`deck_set_card_archived`、`deck_edit_card_labels`、`deck_link_card_file`、`deck_unlink_card_file`、`deck_add_card_dependency`、`deck_remove_card_dependency` | `confirmed` 为真。`changed` 为假可以是合法的无变化 |
| `deck_create_board` | `complete` 为真且 `created.board.id` 为编号 |
| `deck_create_label` | `confirmed` 为真且 `label` 为对象 |
| `deck_update_label` | `label` 为对象且 `changed` 为布尔 |
| `deck_delete_board`、`deck_delete_stack`、`deck_delete_label` | `deleted` 为真 |
| `tables_create_row`、`tables_update_row` | `target.rowId` 为正整数且带 `cells` |
| `availability_set_absence` | `saved` 为真且 `configured` 为真。回读失败时上游给出空值，记 `uncertain` |
| `status_set_message`、`status_set_type` | `snapshot` 为 `configured` 且 `configured` 为布尔。`status_set_type` 在 `configured` 为真时带 `status` |

这些工具的 `status` 字段含义各不相同（联系人是 HTTP 状态码，状态工具是在线状态值），所以成功值要按工具判断。

### 仍有的局限

- `files_create`、`files_edit`、`files_replace` 的上游处理器返回文件元数据，不带 `outcome`。带 `outcome` 的形状来自附件保存，现有测试仍在使用，所以两种都接受。
- 上游只在共享目录需要确认时返回 `created: false`，同时带 `requiresConfirmation`，记为拒绝。不带确认标记的 `created: false` 按现有测试记为完成。
- `files_add_comment` 写入后回读失败时 `comment` 为空值，记为不确定。
- 当前判定只看回执，不比对调用参数。`files_set_tag` 的 `assigned`、`status_set_type` 的 `status` 与请求值是否一致没有核对。如需核对，须把参数传入判定函数。
- 编号存在只说明上游返回了写入对象，不能证明每个请求字段都按原值保存。
- 建议的证据要求比现状严格。上游版本或插件返回别的形状时，实际成功的写入会记为 `unknown`，需要人工核对。
- 带 `isError` 的例程 `refused` 回执按现有非投票规则记 `uncertain`。本项不放宽这一条。
- 排队态不能只凭顶层 `status` 一刀切判断。任务工具回执的 `status` 是日程任务状态（例如 `NEEDS-ACTION`、`IN-PROCESS`），属于合法成功回执。`queued` 等值应加入未证实状态集合，上述日程任务状态不应加入。
