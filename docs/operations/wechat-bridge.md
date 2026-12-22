# 微信 B1 Bridge 运行手册

- 状态：B1（消息 / 身份 / 去重 / 通知）本地服务运行手册，含治理通知投递 Worker
  （尽力而为）。
- 关联：Issue #104、`docs/integrations/clients/wechat.md`（设计 v2）、#83 / #97、
  #113 / #114 / #115（治理通知）、`docs/architecture/ADR-011-nextcloud-governed-resource-access.md`
  §3.8 / §5.1 及其负向用例 ㉓㉔㉕。
- 适用：测试机上的**单账号、单实例**微信 iLink Bot。生产部署、容量、跨主机恢复
  不在 B1 范围内。
- 本手册是操作步骤，不代表实施者已经执行；QR 扫码只能由所有者在测试机交互式
  会话完成。
- **重要（#115 诚实声明）**：在投递 Worker 经真实环境验证之前，**带内**（MCP
  响应中的门禁文档）是唯一真实通知通道。本仓库的通知测试只使用假 SDK/假渠道，
  不证明真实微信发送可达；真实微信收发与 live 验证由 #119 单独记录。

## 1 B1 能力边界

已实现：

- 服务端 Task Intake + 闭集动作注册表（`app/tasks/intake.py`）；
- 微信身份解析（只读复用 `employee_channel_bindings` / `resolve_principal`）；
- 稳定事件键去重（`from_user_id` + `create_time_ms` -> 幂等任务键）；
- 只读 `/help`、`/whoami`；
- SDK 适配、本地进程入口、systemd 模板；
- **治理通知投递 Worker（Issue #115，尽力而为）**：在 `serve` 进程内与长轮询
  共享同一个 `WeChatBotAdapter`（见 §4.1），消费 #113 写入 Outbox 的门禁事件
  `governance.confirmation_required` / `governance.approval_required` /
  `governance.gate_decided`（payload 含 `gate` 键），按白名单内容与可插拔渠道
  （本期只注册 `weixin`）投递，并写入 `notifications` 状态与审计。

**没有**实现：advisory 回答、模型调用、governed/managed 执行、审批回调、受信审批
页面、进销存写入、公开 HTTP API、内网 token 校验，以及 Bridge 内的任何授权/审批
/决定逻辑。通知只是提醒：链接只用于打开受信页面，本身不构成授权，决定必须在
该页面完成 Nextcloud 身份核验；微信回复“同意”等文字不会生效。通知失败不会
“升级”为带内替代——带内通知本来就在 MCP 响应里。B1 生产动作注册表**没有任何
启用的建任务动作**；除 `/help`、`/whoami` 外的文本统一回复“B1 未开放”。

## 2 部署前提

- 专用测试微信账号 / 租户；所有者已接受 iLink 条款与账号风险。
- 测试机已具备仓库、Python 环境与测试数据库；Bridge 只连**测试/试点**库。
- 凭据文件路径不在仓库内，例如 `/var/lib/ajaimgr-wechat/credentials.json`；
  目录 0700、文件 0600（或 0400），属主为运行 Bridge 的用户。systemd 单元只给
  **凭据目录** `ReadWritePaths`（SDK 在 `-14` 时需要清理并重写凭据），不把整个
  `/var/lib` 或仓库设为可写。
- `AJAIMGR_ENV` 必须是 `pilot` / `test` / `development`；Bridge 启动时拒绝
  未标注或 production 环境。数据库必须是副本/测试库。
- 该本地受信服务**不需要** `AJAIMGR_INTERNAL_TOKEN`；不要把管理 API token 放进
  Bridge 进程。身份哈希使用独立的 `AJAIMGR_IDENTITY_HASH_SALT`。
- 单账号只跑一个 Bridge 进程；systemd 模板用 `flock -n` 做进程级 lease。
- 不要把 token、QR、`context_token`、消息正文写入仓库、Issue、PR 或日志。
- 通知投递循环的非秘密配置（可选，均有安全默认值；非法值启动即失败关闭）：

  | 环境变量 | 默认 | 范围 | 非法时稳定码 |
  |---|---|---|---|
  | `AJAIMGR_WECHAT_NOTIFY_POLL_SECONDS` | `5` | 1–60（秒） | `notify_poll_seconds_invalid` |
  | `AJAIMGR_WECHAT_NOTIFY_BATCH_SIZE` | `10` | 1–100 | `notify_batch_size_invalid` |

## 3 首次扫码登录（所有者执行）

QR 只在**交互式 TTY** 输出；非 TTY（systemd/journal/重定向）会失败关闭，避免
QR 进入日志。

1. 停止可能存在的旧 Bridge（避免两个进程抢同一账号）：

   ```bash
   sudo systemctl stop ajaimgr-wechat-bridge.service
   ```

2. 以运行 Bridge 的用户、在真实终端执行登录：

   ```bash
   cd <repo-root>
   sudo -u <bridge-user> env \
     AJAIMGR_WECHAT_CREDENTIAL_PATH=/var/lib/ajaimgr-wechat/credentials.json \
     AJAIMGR_WECHAT_COMPANY_ID=<company-id> \
     <test-host-venv>/bin/python -m app.integrations.wechat login
   ```

3. 终端会显示一个登录 URL/二维码内容。所有者用手机微信扫码并在微信内确认；
   如果服务器要求 pairing code，按终端提示输入。
4. 登录成功后 SDK 写入凭据文件。确认权限：

   ```bash
   sudo stat -c '%a %U:%G %n' /var/lib/ajaimgr-wechat/credentials.json
   # 期望：600（或 400） 属主为 <bridge-user>
   ```

5. 若终端提示二维码过期/被拒绝，重新执行第 2 步；不要在聊天、工单或日志里粘贴
   QR 内容。

> QR URL 不是长期 token，但仍按敏感信息处理：不写 journal、不截图、不外发。

## 4 日常启动 / 停止 / 状态

```bash
sudo systemctl start ajaimgr-wechat-bridge.service
sudo systemctl status ajaimgr-wechat-bridge.service
sudo journalctl -u ajaimgr-wechat-bridge.service -n 50 --no-pager
```

启动前检查：

- 环境文件存在且 root-only（0600），包含 `AJAIMGR_DB_URL`、
  `AJAIMGR_WECHAT_CREDENTIAL_PATH`、`AJAIMGR_WECHAT_COMPANY_ID`；
- 凭据文件存在且权限不比 0600 宽；Bridge 启动时会对 group/other 可读的凭据
  直接失败关闭；
- 没有第二个 Bridge 进程（`flock` 占用时启动会立即失败，属预期）。

### 4.1 治理通知投递 Worker（Issue #115）

- Worker 运行在 `serve` 进程内：`serve` 登录成功后启动投递任务，再进入长轮询；
  长轮询结束或失败时取消并等待投递任务。**不能**把它拆成独立发送进程：SDK 的
  `context_token` 只存在本进程内存里（入站消息解析时写入），独立进程对所有用户
  都是“冷用户”，永远无法主动发送。
- 每个周期：用 `claim_batch(event_types=GATE_EVENT_TYPES, payload_key="gate")`
  认领一批门禁事件并提交；逐事件在自己的事务里构造白名单内容、解析收件人、幂等
  创建/复用 `notifications` 行并提交；**不持有数据库事务**时调用渠道 `send`；
  再在新事务里结算 `notifications` 与 `outbox_events` 并写审计。已发送过的通知
  即使事件被重新置回 `pending` 也不会再发（第二层幂等）。
- 内容白名单：任务号、门禁类型（`gate_decided` 含已决定/已拒绝结果）、操作类别
  （来自受校验的 `capability`）、受信页面链接，以及固定说明文字（链接仅打开
  受信页面、不构成授权、需 Nextcloud 身份核验、微信回复“同意”无效）。不读取也不
  发送 `summary`、`tool_name`、`payload_hash`、`status`、`ttl_seconds`、
  `expires_at`、`reason_code` 或任何未知字段。
- 收件人只从真实 `tasks` 与 `employee_channel_bindings` 解析：确认门禁→发起员工
  （没有发起员工才回退到 owner）；审批门禁→配置的审批员工；已决定/已拒绝→发起
  员工。员工须 `active`、属于配置公司，且恰有一条 `weixin` / `active` /
  `verified_at` 非空的绑定。
- 未知事件类型与非门禁事件（包括任务状态机写入的同名任务生命周期事件，其 payload
  不含 `gate` 键）保持 `pending` 不动，不报错、不建通知。

**已知限制（如实记录）**：

- 收件人只有在 Bridge 进程最近一次启动后给机器人发过消息才可达；否则发送失败并
  记 `wechat_no_context`（冷用户）。不要假设微信随时可推送。
- Outbox 重试预算固定为 `MAX_ATTEMPTS = 5` 次，退避 `min(2**attempt_count, 300)`
  秒；达上限后事件与通知都置 `failed`，`last_error` 只记稳定码。达上限不会也不
  需要升级为带内替代（带内本来就有）。
- 若进程在“认领（`processing`）之后、结算之前”崩溃，该事件会停留在
  `processing`，直到后续 Issue 的租约恢复（lease recovery）落地；本 Issue **不**
  实现恢复，运维不要期待自动重试。
- 测试只证明假 SDK/假渠道下的行为；真实微信投递验证属于 #119。

## 5 单实例 / lease

- systemd 模板的 `ExecStart` 使用
  `/usr/bin/flock -n /run/ajaimgr-wechat/bridge.lock ...`；第二个实例拿不到锁会
  退出。
- 不要在同一微信账号上并行启动两个 Bridge，也不要在另一台机器上同时扫码登录
  同一账号。
- 迁移到另一台测试机前先停止旧实例，并预期可能需要重新扫码/重新绑定。

## 6 常见状态与处置

| 现象 | 含义 | 处置 |
|---|---|---|
| 启动退出并记录 `credential_missing` | 凭据文件不存在 | 由所有者执行第 3 节扫码登录 |
| 启动退出并记录 `credential_permissions_unsafe` | 凭据对 group/other 可读 | `chmod 600`，属主改为 `<bridge-user>` |
| 日志出现 `qr_required` / `qr_login_requires_interactive_terminal` | 需要重新扫码，且当前不是交互式终端 | 停止服务，按第 3 节在真实终端扫码；不要期待无人值守自动恢复 |
| 日志出现 `sdk_failure code=sdk_error` | 网络/API/发送失败 | 检查网络与账号状态；必要时重启服务 |
| 收到 `-14`（session expired） | SDK 已清空凭据并要求重新登录 | 同 `qr_required`：所有者重新扫码；重新登录后 `from_user_id` 可能变化，需要重新绑定 |
| 通知失败并记 `wechat_no_context`（冷用户 `NoContextError`） | SDK 的主动 `send()` 需要该用户的 `context_token`，而 token 只存在本进程内存中；收件人自 Bridge 进程最近一次启动后没有给机器人发过消息 | 让收件人先给机器人发一条消息（建立 context），后续重试才可能成功；不要假设微信随时可推送；带内门禁仍在 MCP 响应里，不会卡住用户 |
| 日志出现 `reply_failed code=reply_send_failed` | 入站回复发送失败（网络/API） | 检查网络/账号；Bridge 不重试、不把失败当成功；用户可能未收到回复 |

`-14` 与冷用户限制都是 SDK v0.3.0 的已知行为，B1 不声称 at-least-once 或随时可推送。

### 6.1 通知投递稳定码与处置

`outbox_events.last_error`、`notifications.last_error` 与审计 `details.code` 只记
稳定码（成功审计记 `sent`）；`details` 不含消息正文、链接、渠道用户标识或员工
身份。Worker 日志只含稳定码、事件类型与异常类型名。

| 稳定码 | 含义 | 运维处置 |
|---|---|---|
| `sent`（审计）/ `wechat_ok`（渠道） | 已发送 | 无需处置 |
| `wechat_not_ready` | 发送时 bot 尚未构建/登录 | 检查 `serve` 登录流程与凭据；按 §3 重新登录并重启 |
| `wechat_no_context` | 冷用户：本进程内没有该用户的 `context_token` | 让收件人先给机器人发一条消息；确认收件人绑定无误；带内通知仍可用 |
| `wechat_not_logged_in` | SDK 未登录（`_require_creds` 的 `RuntimeError`）或 `AuthError` | 按 §3 重新扫码登录并重启服务 |
| `wechat_session_expired` | `ApiError` errcode `-14`（session expired） | SDK 已清空凭据；所有者按 §3 重新扫码；`from_user_id` 变化时重新绑定 |
| `wechat_send_failed` | 其它发送/API/导入失败 | 检查网络与账号状态；按 Outbox 退避自动重试，达 5 次置 `failed` |
| `wechat_binding_unavailable` | 收件人员工不可用：无绑定、绑定 revoked/未核验/非 `weixin`、跨公司、员工停用或存在多条 active 已验证 `weixin` 绑定 | 通过管理流程修正 `employee_channel_bindings` 与员工状态/公司归属；不会发送 |
| `notification_recipient_unresolved` | 任务不存在或无法按事件类型解析员工 | 检查 `tasks` 行及其 requester/owner/approver 员工引用；不会发送 |
| `notification_content_invalid` | 白名单字段构造断言失败（如 `task_id` / `decision_path` 不匹配受信路径） | 排查事件生产者或事件行是否被篡改；按 Outbox 退避重试至 `failed`，不发送、不清洗后发送 |
| `notification_delivery_error` | 单事件处理中的意外异常（Worker 只记录异常类型名） | 查看服务日志中的异常类型与事件；按 Outbox 退避重试，故障排除后重试可能成功 |
| `notification_delivery_failed` | 服务层回退码：失败渠道结果没有可用稳定码（`settle_governance_notification` 的回退） | 与 `notification_delivery_error` 相同：检查渠道实现/日志，按 Outbox 退避重试 |
| `notify_poll_seconds_invalid` / `notify_batch_size_invalid` | 启动时配置非法 | 修正 §2 环境变量；`serve` 以非零状态退出 |

## 7 日志与隐私

允许记录：稳定事件码、渠道事件哈希（SHA-256 前缀）、任务号、动作 ID、内部拒绝
原因、`reply_*` 稳定码、`qr_required`、通知的 `wechat_*` 稳定码与事件类型。

禁止记录：token / key / QR / `context_token` / 消息正文 / 渠道用户明文 / 员工
姓名或 ID 明文。适配器会丢弃 SDK v0.3.0 直接写 stderr 的内部日志（该日志含
`user_id`），因此不要绕过适配器直接调用 SDK。主动发送失败的异常文本可能含渠道
用户标识，因此 `send_text` 只记录稳定码与异常类型名。

拒绝审计由身份解析服务写入，身份只存加盐哈希；盐未配置时省略哈希而绝不写明文。

通知投递审计（`app.audit.service.record_event`，与结算同事务）：

- 动作：成功 `governance.notification.sent`；失败 `governance.notification.failed`；
- `actor_id = NULL`（系统自身发起，无已验证人员主体），`resource_type = "task"`，
  `resource_id = <task_id>`；
- `details` 只含：`event_type`、`gate`（已知门禁类型时）、`channel`（如
  `weixin`）、`code`（成功为 `sent`，否则稳定码）、`attempt`（尝试序号）；
- **不含**消息正文、受信页面链接、WeChat 用户标识、员工姓名或员工 ID。

## 8 故障排查命令

```bash
# 服务状态与最近日志（不含正文）
sudo systemctl status ajaimgr-wechat-bridge.service
sudo journalctl -u ajaimgr-wechat-bridge.service --since '30 min ago' --no-pager

# 确认只有一个实例持有锁
sudo fuser -v /run/ajaimgr-wechat/bridge.lock || true

# 凭据权限
sudo stat -c '%a %U:%G %n' /var/lib/ajaimgr-wechat/credentials.json

# 语法/配置检查（不联网、不扫码）
cd <repo-root>
<test-host-venv>/bin/python -m py_compile app/integrations/wechat/*.py app/tasks/intake.py
<test-host-venv>/bin/python -m app.integrations.wechat --help
```

配置缺失/非法时 `python -m app.integrations.wechat` 以非零状态退出并记录稳定
`code`；没有默认生产凭据路径，也没有默认公开监听。

### 8.1 检查 Outbox 与通知状态

在测试库上执行只读 SQL（`<test-db>` 替换为 `AJAIMGR_DB_URL` 指向的测试库；不要
在生产库上运行本手册的测试机操作）：

```sql
-- 门禁事件（payload 含 gate 键；区分任务状态机写入的同名生命周期事件）
SELECT id, event_type, aggregate_id, status, attempt_count, last_error,
       available_at, published_at
FROM outbox_events
WHERE payload ? 'gate'
ORDER BY id DESC
LIMIT 20;

-- 最近通知状态（payload 只含白名单字段）
SELECT id, recipient_id, channel_type, event_type, dedup_key,
       delivery_status, attempt_count, last_error
FROM notifications
ORDER BY id DESC
LIMIT 20;

-- 通知审计（只含稳定码与白名单结构化字段）
SELECT id, created_at, action, resource_id, details
FROM audit_events
WHERE action IN ('governance.notification.sent', 'governance.notification.failed')
ORDER BY id DESC
LIMIT 20;
```

状态含义：`outbox_events.status` 为 `pending`（待认领/退避等待）、`processing`
（已被认领未结算；崩溃后可能停留，见 §4.1 限制）、`published`（已投递）、
`failed`（达 5 次上限）；`notifications.delivery_status` 为 `pending`（等待重试）、
`sent`、`failed`（随 Outbox 达上限）。

## 9 B1 验证（Master / 所有者在测试机）

```bash
# DB-free 契约测试（不要把 test_intake_db.py 放进 --noconftest 运行）
<test-host-venv>/bin/python -m pytest \
  app/tests/integrations/wechat/test_action_registry.py \
  app/tests/integrations/wechat/test_bridge.py \
  app/tests/integrations/wechat/test_wechat_config.py \
  -q -o addopts='' --noconftest

# 真实 PostgreSQL 测试（需要 AJAIMGR_TEST_DB_URL）
<test-host-venv>/bin/python -m pytest app/tests/integrations/wechat/test_intake_db.py -q

# 治理通知相关测试（真实 PostgreSQL + 假 SDK/假渠道；不访问真实微信）
<test-host-venv>/bin/python -m pytest app/tests/integrations/wechat app/tests/workflow -q -o addopts=''

# ADR-011 §5.1 负向用例 ㉓㉔㉕（按名称运行）
<test-host-venv>/bin/python -m pytest app/tests/integrations/wechat -q -o addopts='' \
  -k "adr_5_1_23 or adr_5_1_24 or adr_5_1_25" -v

# 隐私与 diff 检查
python3 scripts/check_privacy.py --ci
git diff --check
```

真实微信扫码/收发 E2E 由 Master/所有者执行，B1 先以假 SDK 覆盖消息、身份、去重、
`NoContextError`、通知白名单与日志隐私。不得把“测试通过”表述为“真实微信已验证”；
通知投递的真实可达性验证归 #119。在 Worker 经 live 验证之前，带内是唯一真实通知
通道。

## 10 后续增量（不在 B1）

- B2：只读 advisory 执行器（有来源/引用、无写工具）；
- B3：governed 文件审批（受信页面 + `record_approval`）；
- B4：managed 进销存 applier（副本 DSN、唯一约束、读回校验）；
- 治理通知投递已落在本 B1 Bridge 的 `serve` 进程内（Issue #115，
  `app/integrations/wechat/notification_worker.py`，本期只注册 `weixin` 渠道）；
  其它渠道的适配器、Outbox `processing` 租约恢复以及真实微信 live 验证（#119）
  不在本期范围。

B1 不把 `policy_lookup` 入队，也不回答“已受理 = 已回答”。
