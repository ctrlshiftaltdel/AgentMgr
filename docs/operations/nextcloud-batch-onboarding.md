# Nextcloud 逐工具批量接入（管理员）

对应 Issue #230。本功能把经核对的上游工具清单批量登记为逐工具契约。日常使用后台页面，服务层模块是 `app/dispatch/catalog/nextcloud_onboarding.py`。

## 后台页面

在“服务治理”页点击“批量接入”，或打开 `/admin/services/onboard/nextcloud`。

1. 填写 `service_key` 和服务端点（`https`）。本企业已登记过该服务时端点可留空。端点解析到内网地址时另填网段，IPv4 须为 `/24` 或更小范围，IPv6 须为 `/64` 或更小范围。
2. 粘贴脱敏后的清单，勾选来源确认，点“批量预览”。预览不写库。
3. 查看拒绝项和影响，点“批量登记”。
4. 点“批量技术校验”。服务未校验时会先校验服务。
5. 到服务详情页发布服务，再点“批量发布 Nextcloud 工具”。按风险分批勾选并确认。

批量发布页打开时不勾选任何工具。写工具与它的 `.preview` 能力合成一个勾选项。适用企业只有本企业，页面不修改策略和授权，现行策略与上游授权已允许的员工在发布后即可使用。整批在一个事务内完成，任一项被现有发布门禁拒绝时全部不发布。

页面会丢弃说明文字和 `outputSchema` 等不参与契约的字段。它按常见形态拒绝私钥、令牌、带账号的网址、敏感键名下的字符串，以及保留字段中的网址和邮箱。这项检查会漏报，脱敏仍由提交人负责。清单上限 900000 字节。

页面无法核实粘贴内容的来源，所以只报告已发布能力与清单的差异，不停用能力，也不记录观测哈希。需要停用时到服务详情页手工操作。

每个表单带一次性 CSRF 令牌，30 分钟过期，保存在进程内存。多进程部署需要会话粘滞，否则提交会返回 403。

以下各节说明服务层接口，页面使用同一套规则。

## 权限与边界

- 调用人必须是本企业在职员工，并持有 `identity/manage/company`。`principal` 只能来自已验证的会话。
- 服务层的批量写入只登记（`REGISTERED`）和停用漂移能力（页面关闭了停用）。批量技术校验另由 `verify_nextcloud_batch` 完成。批量发布由 `nextcloud_publish.py` 逐项调用现有发布门禁。服务发布、恢复和调整适用企业仍单独人工操作。
- 已有声明不会被改写。
- 函数不提交事务。调用方成功后提交，任何异常都要回滚。

## 准备清单

```json
{
  "upstream_version": "1.4.0",
  "tools": [
    {
      "name": "files_list",
      "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
      "annotations": {"readOnlyHint": true}
    }
  ]
}
```

清单只能含上例字段，工具条目另可带 `title`、`description`（读取后丢弃）。交给本功能前先脱敏，删除地址、账号、令牌和任何实例数据，尤其检查 `enum` 取值。程序只检查结构，无法判断内容是否敏感。清单来自哪个账号会影响列出的工具，记录核对人和来源版本。

服务声明沿用目录的服务声明格式，`driver_kind` 必须是 `mcp_streamable_http`。端点和出口策略由部署配置提供，不要写进仓库或工单。

## 预览

调用 `preview_nextcloud_batch(session, principal=..., snapshot=..., service_declaration=...)`。预览不写库。返回值含 `plan_hash`、`blockers`、`unknown_tools`、`missing_tools` 和逐契约的 `items`。

| `status` | 含义 | 写入时的动作 |
|---|---|---|
| `create` | 目录中没有 | 登记 |
| `unchanged` | 与现有契约一致 | 无 |
| `drift` | 与现有契约不同 | `suspend` 为真时停用该已发布能力 |
| `blocked` | 无法安全生成契约，原因见 `reason` | 不登记。`suspend` 为真时停用 |
| `suspended` | 已停用且契约一致 | 无，恢复须人工复核 |
| `removed` | 已退役 | 无 |

`reason` 取值如下。

- `unsupported_schema` 表示入参结构超出目录支持范围，例如 `anyOf`、清单之外的 `pattern` 或联合类型。支持范围见“参数结构与专用参数”。
- `read_only_mismatch` 表示读工具没有被上游明确标为只读。
- `unexpected_confirm` 表示读工具出现 `confirm`。
- `confirm_missing` 表示写工具缺少 `confirm`。

锁定映射按上游定义区分读写。三项投票查询按读处理，见[投票工具说明](nextcloud-polls.md)。

## 参数结构与专用参数

在线 Nextcloud 契约的入参支持 `minItems`、`maxItems`、`uniqueItems`、`minProperties` 和 `pattern`，提交时逐项校验。其他服务的契约和所有出参结构不接受这些关键字和联合类型。

- `pattern` 只接受 `^[1-9][0-9]{0,18}$` 和 `^[a-z0-9_]+$`。代码按原文查找内置的匹配器，不编译声明里的字符串。
- 联合类型只接受 `string|null`、`integer|null`、`boolean|null`、`string|integer`、`string|number|integer`。

下列顶层参数与 Hub 的保留名或敏感词过滤重名，只对所列工具放行。参数类型必须与表中一致，嵌套字段和其他工具仍按原规则拒绝。直接 B2 MCP 入口的过滤规则没有改变。

| 工具 | 参数 | 类型 |
| --- | --- | --- |
| `talk_read_messages`、`talk_read_unread`、`talk_reply`、`talk_attach_file`、`talk_quote_file`、`talk_send_batch` | `conversation_token` | string |
| `tables_share_node` | `permissions` | object |
| `deck_followup_cards` | `assignee` | string |
| `mcp_guide` | `tool` | string |

`password` 仍然拒绝。

## 同一版本内的契约漂移

契约版本固定为上游版本。同一上游版本内入参发生变化时，本功能不能为该工具登记第二份契约。`REGISTERED` 行可以经现有服务层接口更新声明。已校验或已发布的行只有在上游恢复原契约后才能恢复使用，退役后该标识和版本不能再次登记。

`missing_tools` 只报告，不停用任何能力。清单账号授权较窄时也会缺项，请核实后手工处理。

`hub_name_in_use` 为真表示本企业另一个已发布能力占用了同一 Hub 名（例如历史聚合能力）。登记可以进行，发布会被拒绝。是否停用旧能力需单独决定，停用会影响现有 B2 客户端。

## 写入

核对预览后，用相同输入调用 `apply_nextcloud_batch(..., expected_plan_hash=plan.plan_hash)`，然后提交事务。预览后目录或清单有变化会返回 `plan_stale`，需重新预览。`blockers` 非空时整批拒绝。

| 拒绝码 | 处理 |
|---|---|
| `upstream_version_mismatch` | 按升级流程更新锁定映射。此时本功能不会停用旧能力，需人工停用 |
| `unmapped_tools` | 先评审并扩充映射 |
| `service_mismatch` | 服务声明与已登记的不一致，核对端点和认证配置 |
| `service_unavailable` | 该服务键不归本企业单独持有 |
| `service_suspended`、`service_removed` | 按服务生命周期处理 |

## 生成的默认值

读工具和预览无人工门禁。普通写入要求本人确认。删除、分享、外链和发送要求确认加审批。`required_permissions` 为空，实际访问仍受发布范围、策略和上游授权限制。入参中的 `confirm` 与 `plan_state` 由受治理接力提供，不接受调用者填写。

## 回退

登记行按目录规则不删除。撤销未发布的批次时不发布即可，需要时逐项退役（退役后同一标识和版本不能重新登记）。误停用的能力按现有恢复流程处理。
