# Nextcloud 投票工具的分类与放行

关联 #233。适用上游 1.4.0。

## 分类

| 工具 | 读写 | 能力 | 映射版本 |
| --- | --- | --- | --- |
| `polls_create_poll` | 写，带预览 | `nextcloud.polls.create@1.4.0` | 1.1.0 |
| `polls_list_links` | 读 | `nextcloud.polls.links@1.4.0` | 1.1.0 |
| `polls_list_votes` | 读 | `nextcloud.polls.results@1.4.0` | 1.1.0 |
| `polls_read_results` | 读 | `nextcloud.polls.results@1.4.0` | 1.1.0 |

整张映射表的版本是 1.1.0。其余 173 个工具的条目仍为 1.0.0，已登记的契约保持有效。

上游把三项查询定义为 `read`，并分别用 `polls.links`、`polls.results` 授权。Hub 沿用授权键作为能力名，原有的 `polls.read` 规则不覆盖它们。

## 放行条件

本次没有修改初始策略模板，也没有改动任何已发布策略。

- 三项查询在初始模板中只命中要求确认的通配写规则。读任务不能等待确认，因此调用会被拒绝。直连 B2 的工具列表可能仍列出投票明细和结果两项。
- 需要开放时，由策略管理者发布新版本策略，为对应能力增加无确认、无审批的读规则，并放在通配写规则之前。已有的拒绝规则继续生效。
- `polls_create_poll` 只能经 Hub 接力执行，并且接力步骤必须使用逐工具能力 `nextcloud.tool.polls_create_poll@1.4.0` 及其预览能力。两者须逐项登记、校验和发布，写入需要本人确认。上游默认拒绝 `polls.create` 授权。
- 直连 B2 入口不列出也不执行 `polls_create_poll`。已发布的通配写规则和共享能力 `nextcloud.polls.create` 不会开放它。其他工具的直连行为不变。

## 结果限制

- 三项查询不向模型返回任何结果字段。经受信页面读取时，发起者可看到上游原始结果，其中链接查询包含参与链接。发布链接读规则前应确认可以接受。
- 直连 B2 入口不列出也不执行 `polls_list_links`。另两项在策略放行后与其他直连读取一样返回上游原始结果，其中含投票人显示名。
- `polls_create_poll` 的确认写入只有返回 `created` 才记为成功。

## 结果不明时的处理

以下情况任务记为 `unknown`，接力页返回 `write_result_unknown`，系统不会重发。

- 上游返回 `partial`、`uncertain` 或无法解析的结果。
- 上游返回执行阶段的 JSON-RPC 错误，例如内部错误。
- 发出确认调用后超时、断连或响应异常。

以下情况能确认没有写入，记为失败。

- 投票工具返回 `isError`。上游 1.4.0 只在写入前这样回复。
- JSON-RPC 的解析、请求、方法或参数错误。
- 401、403 和连接配置错误。

记为 `unknown` 后，同一员工用同一工具、除 `plan_state` 外相同的参数再次直连调用会返回 `upstream_write_unverified`，不会转发。该写入来自接力时返回 `handoff_task_bound`。

遇到 `unknown` 时，先在 Nextcloud 中查看投票是否已经建出，以及选项是否完整，再由有权限的人员按任务核对流程记录结论。核对完成前不要用新请求再建同一个投票。

## 其他投票写操作的回执

适用于 `polls_add_option`、`polls_add_share`、`polls_invite_share`、`polls_remove_option`、`polls_reorder_options`、`polls_restore_option`、`polls_set_poll_state`、`polls_update_option`、`polls_update_poll`、`polls_update_share`。

- 确认写入只有返回 `applied` 才算完成。`partial`、`uncertain`、无法解析或无法识别的回执记为 `unknown`，处理方式同上。
- 直连 B2 返回给客户端的内容与上游一致，权限和确认流程不变。
- 判定函数在 `app/tasks/connectors/nextcloud_poll_receipts.py`。

## 尚未覆盖

`polls_create_poll` 的参数使用 `maxItems`，批量登记依赖通用参数结构支持该关键字。本文件对应的测试不包含批量登记。
