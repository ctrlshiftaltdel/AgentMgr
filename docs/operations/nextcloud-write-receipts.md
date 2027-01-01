# Nextcloud 写回执判定

关联 #233。依据上游 `v1.4.0` 源码静态核对。

## 验证状态

- 提交 `b864162` 的 845 项专项测试通过，该提交在 #234 上的 CI（`app-tests` 与 `privacy-scan`）通过。
- 真实部署和真实实例行为未验证。
- 上述结果不包含之后加入的非字符串 `status` / `outcome` 处理及其测试，这部分尚未运行。
- 也不包含与 #232 合并后的代码。跨入口查重、`write_not_applied` 标记及相关测试尚未运行。

## 判定结果

| 结果 | 含义 | Task 状态 | 客户端 |
| --- | --- | --- | --- |
| 完成 | 回执能证明写入完成 | `succeeded` | 原样返回上游内容 |
| 拒绝 | 能确认没有写入 | `failed` | 错误标记为真。不自动重试，用户重新发起需要重新确认 |
| 不确定 | 无法证明写没写或写了多少 | `unknown` | 错误标记为真。同一调用不再转发，由人工核对 |

投票工具的直连回复保持上游原样，包括错误标记。因此直连调用收到不确定的投票回执时，错误标记可能为假，但 Task 仍记为 `unknown`。直传工具 `files_upload` 和 `files_checkout` 不走本判定。

上游未带错误标记的拒绝使用错误码 `upstream_write_refused`，不确定使用 `upstream_write_unverified`。带错误标记或 JSON-RPC 错误的拒绝沿用原有错误码。

判定为拒绝时，任务结果写入 `write_not_applied: true`。查重依据该标记和能确认没有写入的错误码放行失败的尝试，因为部分沿用的错误码在写入后也可能出现。`unknown` 和 `needs_human` 任务一律阻断。

## 规则

- 超时、断连、5xx 等发出后的传输故障记为不确定。401、403 和本地配置错误记为失败。
- JSON-RPC 的解析、请求、方法和参数错误发生在执行前，记为拒绝。其他 JSON-RPC 错误记为不确定。
- 非投票工具带 `isError` 的回复记为不确定。上游在发信失败、意外异常等写后场景也返回它。
- 非投票工具的回执中出现 `status` 或 `outcome`，但它不是字符串（对象、列表、空值、布尔或数字）时，记为不确定。例外是 `contacts_create_contact` 的整数 `status` 201 和 `contacts_edit_contact` 的 204，上游在此返回 CardDAV 的 HTTP 状态码。带 `requiresConfirmation` 的回复仍记为拒绝。投票工具只按 `status` 判定。
- 不带 `isError` 但要求确认（`requiresConfirmation`，常见于共享目标缺 `confirm_shared`）记为拒绝。
- 邮件发送只有 `sent` 和 `sentNotCopied` 记为完成。后者已经发出，只是没有存入已发送，重发会重复。`refused` 和 `notSent` 记为拒绝。
- 文件创建与改写、删除、附件保存、表单、团队空间、表格结构、例程和通知有固定的成功值，缺少该值时记为不确定。
- 其他工具按回执里的缺口字段判定，例如部分完成、失败清单、冲突和 Deck 告警。没有这类字段的 JSON 对象记为完成。

代码在 `app/tasks/connectors/nextcloud_receipts.py`，投票规则在同目录的 `nextcloud_poll_receipts.py`。

## 局限

- `tables_create_row` 和 `tables_update_row` 在服务端改写了值时仍记为完成。上游只用翻译后的说明文字提示差异。
- 上游版本升级时须重新核对回执形状。
- 查重把同一员工、同一工具、除 `plan_state` 外参数相同的写入视为同一业务调用，直连与接力互相查重。重新预览得到新的 `plan_state` 不能绕过 `unknown` 的阻断。其他参数有任何变化即为另一次调用，仍须经过确认。
