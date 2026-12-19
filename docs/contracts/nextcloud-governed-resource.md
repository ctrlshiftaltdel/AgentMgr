# Nextcloud 受治理资源接入契约（Epic #106 支撑文档）

- 状态：Proposed；随 [ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md) 冻结，所有者评审前不构成实现授权
- 基线：`origin/main` @ `594038d`；上游应用「MCP for Cloud」安装版本 **1.4.0**（`sintax-tech/mcp-for-nextcloud`）
- 占位符约定：`<nextcloud-url>`、`<nextcloud-host>`、`<agentmgr-host>`、`<test-host>`
- 本文档包含：能力映射表、`polset_nextcloud` 策略文档样例、工具调用时序、上游事实登记表。全部上游字段级形状**待 #108 验证**后定稿。

## 1. 能力映射表

上游工具名（`<module>.<operation>`，【上游 1.4.0】）映射为 AgentMgr 能力（模式见 `app/governance/policies.py:71-73`）。**原名透传，不改名**；预览与确认拆为两个能力（ADR-011 §3.3/§3.5）。

| 上游事实 | AgentMgr 能力（读类） | AgentMgr 能力（写类） | 默认门禁类别 |
|---|---|---|---|
| `<module>.read` 工具 | `nextcloud.<module>.read@<上游版本>` | — | 无门禁；会话预算 |
| 非 `read` 工具的预览调用（不带 `confirm`） | `nextcloud.<module>.<operation>.preview@<上游版本>` | — | 无门禁；会话预算 |
| 非 `read` 工具的确认调用（带 `confirm`） | — | `nextcloud.<module>.<operation>@<上游版本>` | 人工确认 |
| `delete` / `share` / `link` / `send` 类操作的确认调用 | — | 同上 | 独立审批（+确认，若上游也要求 `confirm`） |

- `<上游版本>`＝目录生成时观察到的上游应用 semver（本基线 `1.4.0`）；版本来源记录 `upstream_self_reported`，管理员核实后升 `operator_verified`（ADR-011 §3.3）。
- 资源标识映射（确定性，供 `resource_scope.resource_ids` 使用）：上游资源实例（文件/对象 id）→ `res_nc_<sha256(上游资源标识) 前 16 个十六进制字符>`；连接器标识固定 `conn_nextcloud_mcp`。两类标识分别满足 `app/governance/policies.py:111-112` 的 `res_*` / `conn_*` 冻结模式。
- 模块级默认拒绝沿用上游：上游未对用户发布的模块/操作不出现在目录中，AgentMgr 直接拒绝，不设 `hard_denies`（ADR-011 §3.2、§4）。
- 能力目录条目至少记录：能力标识、上游工具原名、上游版本、版本来源、confirm 信号、观察时间、上游授权事实（该用户已发布）。

## 2. `polset_nextcloud` 策略文档样例（非发布稿）

以下样例可被 `parse_policy_document`（`app/governance/policies.py:600-680`）原样解析；`<module>`/操作名与数值是**占位**，实际 v1.0.0 由 #111 在 #108 核对后生成，并经所有者确认（ADR-011 §4）。规则数组**顺序即求值优先序**（先到先得、deny 恒优先，`app/governance/policies.py:306-321`）：read → preview → 审批类 → 一般写。

```json
{
  "policy_set_id": "polset_nextcloud",
  "version": "1.0.0",
  "default_effect": "deny",
  "decision_ttl_seconds": 3600,
  "description": "Nextcloud governed resource access; narrow-only gates; upstream authorization is the sole permission source (ADR-011)",
  "hard_denies": [],
  "rules": [
    {
      "rule_id": "nc_read_session",
      "capability": "nextcloud.*.read@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": false,
      "required_approval": false,
      "ttl_seconds": 3600,
      "max_calls": 200
    },
    {
      "rule_id": "nc_write_preview",
      "capability": "nextcloud.*.preview@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": false,
      "required_approval": false,
      "ttl_seconds": 3600,
      "max_calls": 200
    },
    {
      "rule_id": "nc_delete_approve",
      "capability": "nextcloud.*.delete@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": true,
      "required_approval": true,
      "ttl_seconds": 3600,
      "max_calls": 1
    },
    {
      "rule_id": "nc_share_approve",
      "capability": "nextcloud.*.share@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": true,
      "required_approval": true,
      "ttl_seconds": 3600,
      "max_calls": 1
    },
    {
      "rule_id": "nc_link_approve",
      "capability": "nextcloud.*.link@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": true,
      "required_approval": true,
      "ttl_seconds": 3600,
      "max_calls": 1
    },
    {
      "rule_id": "nc_send_approve",
      "capability": "nextcloud.*.send@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": true,
      "required_approval": true,
      "ttl_seconds": 3600,
      "max_calls": 1
    },
    {
      "rule_id": "nc_write_confirm",
      "capability": "nextcloud.*@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": true,
      "required_approval": false,
      "ttl_seconds": 900,
      "max_calls": 1
    }
  ]
}
```

设计说明：

- `required_permissions` 全部留空：RBAC 不是 Nextcloud 权限的来源（透传模型）；若某规则填写了 RBAC 三元组，将触发 ADR-001 §3.3.1 的 scope 映射约束（`app/governance/policies.py:486-498`）。
- `hard_denies` 刻意为空：模块级默认拒绝在上游（未发布即不可见）；AgentMgr 只收窄（ADR-011 §4）。
- 单次消费由 Grant 形态保证（`single_use`，写类确认引用存在时强制，`app/governance/grants.py:535-540`），不靠 `max_calls` 单独表达。
- 审批类双门禁（确认+审批）是建议值；所有者可改为仅审批（把 `required_confirmation` 改 false 并重发版本）。
- 上游若出现未入表的写操作（规则未命中）→ PDP `capability_not_granted`（fail closed，`app/governance/pdp.py:1482-1484`）；这正是「只收窄」的机器化表达。

## 3. 工具调用时序

写操作全链路（读操作＝步骤 1–4 + 会话读任务的多调用循环，见 ADR-011 §3.4）。括号内是既有函数（基线 `594038d`），全部为服务端调用，客户端不可命名权威字段（闭集先例 `app/tasks/intake.py:116-148`）。

```text
MCP 客户端                 同源反向代理/AgentMgr B2                上游 Nextcloud（MCP for Cloud 1.4.0）
    │  MCP initialize/tools/list + 用户凭据         │                                    │
    ├──────────────────────────────►│ 凭据回验（§3.1，待 #108 端点）──────────────►│
    │                               │◄────────────── uid + 连接资格 ──────────────┤
    │                               │ 绑定解析（channel_routing.resolve_principal）
    │                               │ → GovernancePrincipal（verified_signed_token / verified_session）
    │                               │ 目录生成：tools/list（原凭据，非拦截路径）────►│
    │◄── 上游已发布工具（原名透传）──────┤                                             │
    │  调用 nextcloud.<m>.<op>.preview（无 confirm） │                                 │
    ├──────────────────────────────►│ PDP（polset_nextcloud 读/preview 规则）        │
    │                               │ 受控转发（原凭据，不落库）──────────────────►│
    │◄── 预览结果 + plan_state ─────────┤◄────────────── 预览事实 ──────────────────┤
    │  调用 nextcloud.<m>.<op>（confirm）            │                              │
    ├──────────────────────────────►│ [服务端] submit_task（governed 任务，payload=全参数+plan_state，
    │                               │            payload_hash=JCS-SHA256）        │
    │                               │ [PDP] needs_confirmation / needs_approval   │
    │                               │ [服务端] _open_confirmation（channel_binding={"channel":"web"}）
    │                               │ [Outbox] enqueue_event（微信尽力而为）        │
    │◄── 带内：任务号 + 受信页面链接 + TTL（必达）────┤                               │
    │                               │◄─ 受信页面：Nextcloud 二次验证 → satisfy_confirmation(channel="web")
    │                               │   （审批类：目录解析的配置审批人在页面 record_approval）
    │                               │ [PDP 重评] allow → issue_grant（single_use）  │
    │                               │ start_attempt（T23 dispatch.accepted，exec_* 句柄）
    │                               │ recheck_execution（PEP 重验 + 消费确认，channel="web"）
    │                               │ 受控转发（原凭据）─────────────────────────►│ 上游 ACL/授权照常生效
    │                               │◄────────────── 执行结果 ────────────────────┤
    │                               │ record_attempt_result(completed) → verifying
    │                               │ complete_task（结构化证据验证）
    │◄── governance.get_result / 带内结果 + 审计元数据 ┤                            │
```

关键不变式（对应 ADR-011 冻结点）：

1. 带 `confirm` 的转发请求**只可能**出现在 `recheck_execution` 成功之后的同一次受控转发里（§3.5）。
2. `plan_state` 或任何参数在确认后变化 → `payload_hash_mismatch`，任务 `denied`（§3.5；`app/tasks/service.py:6327-6352`）。
3. 凭据只在上图竖直通道内存活；任何横写（日志/审计/DB/事件）只见 HMAC 哈希与元数据（§3.10）。
4. `dispatch.accepted` / `execution.*` 的产生者是 B2 执行器（`b2_pep`），不是客户端（§3.4；`docs/architecture/task-state-machine.md:53-59`）。

## 4. 上游事实登记表（升级复核清单）

每条上游事实注明版本与出处；上游升级时逐条复核并更新本表与 ADR-011 §1。

| # | 事实 | 版本/出处 | 状态 |
|---|---|---|---|
| U1 | OAuth 2.1：PKCE S256、仅公共客户端、访问令牌受众绑定 MCP 端点 | 1.4.0 README | 已由上游文档证实 |
| U2 | Basic + 应用密码两种认证 | 1.4.0 README | 已由上游文档证实 |
| U3 | 连接资格（connection eligibility）控制可用性 | 1.4.0 README/源码注释 | 已由上游文档证实；字段级形状待 #108 |
| U4 | 用户/组模块授权，命名 `<module>.<operation>` | 1.4.0 README | 已由上游文档证实；操作枚举待 #108 |
| U5 | 资源范围（resource scopes）限制 | 1.4.0 README | 已由上游文档证实；形状待 #108 |
| U6 | 系统标签排除 | 1.4.0 README | 已由上游文档证实 |
| U7 | 非 `read` 操作发布带 `confirm`；不带 `confirm` 的调用是预览 | 1.4.0 README/源码注释 | 已由上游文档证实；载荷形状待 #108 |
| U8 | 部分工具要求回传 `plan_state` | 1.4.0 源码注释 | 已由上游文档证实；形状待 #108 |
| U9 | OAuth 元数据端点、会话核验端点、内部直连端点形态 | — | 待 #108 验证 |
| U10 | `uid` 的精确形态（用户 id vs 登录名、大小写） | — | 待 #108 验证 |
| U11 | 服务开关未启用（实例现状） | 所有者/管理员确认 | 已由 Epic #106 记录 |
