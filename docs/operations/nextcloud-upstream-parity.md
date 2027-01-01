# Nextcloud MCP 1.4.0 上游清单核对与差距

关联 #233。本文记录上游清单的来源、自动核对的范围和仍然存在的差距。

## 来源

上游是公开仓库 `sintax-tech/mcp-for-nextcloud` 的 `v1.4.0` 标签（提交 `b3220e96c4f0674d323f99c7c75eedd2fc47cdfa`）。

清单文件是 `app/tests/fixtures/nextcloud/upstream_1_4_0_tools.json`。它只含工具名、四个行为标记和参数结构。标题、说明文字和默认值已删除，也不含实例数据或上游源码。枚举值是上游固定的协议取值。上游采用 AGPL 许可，清单只记录接口事实。

- 174 项取自上游合约测试中全部功能开启时的 `tools/list` 快照。
- `mail_read_attachment`、`mail_save_attachment`、`routines_create_mail_card` 不在该快照中，按同一提交的 PHP 定义人工整理。写工具的 `confirm` 按上游统一写入规则补入。复核清单时应优先检查这三项。

上游按已装应用、应用版本和用户授权决定发布哪些工具。单个用户看到的工具可能少于 177 个。

## 清单事实

| 项目 | 数量 |
| --- | --- |
| 工具 | 177 |
| 只读（`readOnlyHint` 为真，无 `confirm`） | 72 |
| 写（带 `confirm`，需要预览） | 105 |
| 带 `plan_state` 的写工具 | 61 |
| 应生成的契约（每个工具一份，写工具另加预览） | 282 |

参数结构用到 `minItems`、`maxItems`、`uniqueItems`、`pattern`、`minProperties`。`pattern` 只有两个。

| 工具与参数 | 取值 |
| --- | --- |
| `files_set_tag.tag_id` | `^[1-9][0-9]{0,18}$` |
| `activity_list_events.app` | `^[a-z0-9_]+$` |

联合类型有五种，分别是 `string|null`、`integer|null`、`boolean|null`、`string|integer`、`string|number|integer`。清单中没有 `anyOf` 或 `oneOf`。

## 自动核对

测试文件是 `app/tests/dispatch/test_nextcloud_upstream_parity.py`。数据库用例须按 AGENTS.md 在隔离测试库上串行运行。它核对以下内容。

- Hub 映射与上游工具名、只读标记和预览要求一致。
- 清单通过后台粘贴页的解析和敏感内容检查。
- 282 份契约全部能批量预览、登记和技术校验。
- 落库的参数结构保留上游全部限制，只去掉由受治理接力提供的 `confirm` 和 `plan_state`。

## 验证状态

- 提交 `b864162` 的 845 项专项测试通过，该提交在 #234 上的 CI（`app-tests` 与 `privacy-scan`）通过。
- 真实部署和真实实例行为未验证。
- 上述结果不包含之后对写回执判定的修改，见[写回执判定](nextcloud-write-receipts.md)。

## 基线差距

以下结论针对 #233 起点提交 `55e123c`，来自静态阅读和脚本比对。对应修复合入后须重新运行测试并更新本节。

| 差距 | 范围 |
| --- | --- |
| 映射缺失，整批登记被拒绝，含该工具的 B2 会话整体失败 | `polls_create_poll` |
| 上游只读，Hub 按写处理，因缺 `confirm` 无法登记 | `polls_list_links`、`polls_list_votes`、`polls_read_results` |
| 参数关键字或联合类型不受支持 | 另有 38 项，含 6 个读工具和 32 个写工具 |
| 必填参数名被过滤，Hub 不展示工具 | 6 个需要 `conversation_token` 的 Talk 工具，以及需要 `permissions` 的 `tables_share_node` |
| 可选参数被过滤 | `files_share.password`、`deck_followup_cards.assignee`、`mcp_guide.tool` |
| 接力只回完成状态，上传或下载链接丢失 | `files_upload`、`files_checkout` |

三个投票查询按读处理，能力名仍为 `polls.results` 和 `polls.links`，原有的 `polls.read` 授权不覆盖投票明细和参与链接。只有这三项和 `polls_create_poll` 使用映射版本 `1.1.0`，其余条目保持 `1.0.0`。测试按此约定断言。

`password` 属于秘密，建议继续拒绝。带密码的分享由用户在 Nextcloud 界面设置。

## 测试不覆盖的部分

批量转换通过只说明契约可以登记。下列事项需要单独验证。

- Hub 发现结果是否列出每个工具及其必填参数。
- 提交时的参数校验是否执行各项限制。
- 预览与确认写入在真实上游上的行为。上游文件类预览在部分未挂载的共享目录上可能拒绝确认写入可以完成的操作。
- 受信确认页目前只展示工具名和参数摘要，不展示上游预览的改动内容和共享影响。
- 读结果投影去掉了路径和 UID，会话列表只返回计数，客户端难以凭返回值发起后续调用。
- 发布仍需逐项人工操作。本测试不发布能力，也不授予权限。
