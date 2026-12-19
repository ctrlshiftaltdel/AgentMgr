# Nextcloud 受治理资源接入契约（Epic #106 支撑文档）

- 状态：Proposed；随 [ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md) 冻结，所有者评审前不构成实现授权
- 基线：`origin/main` @ `594038d`；上游应用「MCP for Cloud」安装版本 **1.4.0**（`sintax-tech/mcp-for-nextcloud`）
- 占位符约定：`<nextcloud-url>`、`<nextcloud-host>`、`<agentmgr-host>`、`<test-host>`
- 本文档包含：能力映射表、`polset_nextcloud` 策略文档样例、工具调用时序、上游事实登记表。全部上游字段级形状**待 #108 验证**后定稿。

## 1. 能力映射表

**事实基础**【上游 1.4.0】：上游的**权限键**是 `<module>.<operation>` 形式（`files.read`、`mail.send`），**工具名**是下划线风格（`routines_create_meeting`、`files_image_view`、`mcp_status`、`mcp_guide`）；工具定义内部携带 `module` / `operation` 字段（源码 WriteGate 读取 `$definition['operation']`）。因此：

- **能力名** = `nextcloud.<definition.module>.<definition.operation>@<上游版本>`（来源是工具定义字段，不是工具名）。
- **工具 `name` 原样透传**给客户端（原名透传原则），并记入目录条目与审计；能力名与工具名的对应关系在目录条目中成对保存。
- `module` / `operation` 是否在 `tools/list` 条目中对客户端可见是 **#108 必测项**；不可见时的备选（管理面目录接口 / 名称前缀推断）及风险见 ADR-011 §3.3 第 5 条、§10.7。

| 上游事实 | AgentMgr 能力（读类） | AgentMgr 能力（写类） | 默认门禁类别 |
|---|---|---|---|
| `<module>.read` 权限键下的工具 | `nextcloud.<module>.read@<上游版本>` | — | 无门禁；逐调用任务；B2 面按身份限流 |
| 非 `read` 工具的预览调用（不带 `confirm`） | `nextcloud.<module>.<operation>.preview@<上游版本>` | — | 无门禁；逐调用任务；B2 面按身份限流 |
| 非 `read` 工具的确认调用（带 `confirm`） | — | `nextcloud.<module>.<operation>@<上游版本>` | 人工确认 |
| `delete` / `share` / `link` / `send` 类操作的确认调用 | — | 同上 | 独立审批（+确认，若上游也要求 `confirm`） |

- `<上游版本>`＝目录生成时观察到的上游应用 semver（本基线 `1.4.0`）；版本来源记录 `upstream_self_reported`，管理员核实后升 `operator_verified`（ADR-011 §3.3）。
- **资源范围是连接器级**（ADR-011 §3.2 第 5 条）：`resource_scope` 由 B2 在服务端构造为 `{"scope_type": "connector", "connector_ids": ["conn_nextcloud_mcp"], "data_classifications": <连接器部署配置常量>}`；连接器标识 `conn_nextcloud_mcp` 满足 `app/governance/policies.py:112` 的 `conn_*` 冻结模式。**不做逐资源 `res_*` 枚举**：资源级收窄由上游资源范围与系统标签排除负责；具体上游资源标识（id 或加盐哈希）只作为**审计元数据**记录，不进入 `resource_scope.resource_ids`。
- 数据分类常量建议初始 `["public", "internal", "confidential"]`；`restricted` 不在本期常量内（AgentMgr 没有上游资源的分类事实，不伪造；受限类资源的可见性由上游保证，残余说明见 ADR-011 §3.2/§3.11）。
- 模块级默认拒绝沿用上游：上游未对用户发布的模块/操作不出现在目录中，AgentMgr 直接拒绝，不设 `hard_denies`（ADR-011 §3.2、§4）。
- 能力目录条目至少记录：能力标识、上游工具 `name`（原样）、定义 `module` / `operation`、上游版本、版本来源、confirm 信号、观察时间、上游授权事实（该用户已发布）。

## 2. `polset_nextcloud` 策略文档样例（非发布稿）

**静态核对说明**：以下样例经**静态核对**（顶层与规则键均在 `parse_policy_document` 的允许集合内、`description` 合法、`default_effect` 为 deny、预算字段满足 `max_runtime_seconds ≤ ttl_seconds` 等），**未实际执行解析器**；#111 发布前须以真实解析器运行一次。`<module>`/操作名与数值是**占位**，实际 v1.0.0 由 #111 在 #108 核对后生成，并经所有者确认（ADR-011 §4）。规则数组**顺序即求值优先序**（先到先得、deny 恒优先，`app/governance/policies.py:306-321`）：read → preview → 审批类 → 一般写。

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
      "rule_id": "nc_read_call",
      "capability": "nextcloud.*.read@*",
      "allowed_execution_modes": ["governed_resource_access"],
      "allowed_scope_types": ["connector"],
      "allowed_connector_ids": ["conn_nextcloud_mcp"],
      "allowed_data_classifications": ["public", "internal", "confidential"],
      "required_confirmation": false,
      "required_approval": false,
      "ttl_seconds": 300,
      "max_calls": 1,
      "max_runtime_seconds": 60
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
      "ttl_seconds": 300,
      "max_calls": 1,
      "max_runtime_seconds": 60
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
      "max_calls": 1,
      "max_runtime_seconds": 300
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
      "max_calls": 1,
      "max_runtime_seconds": 300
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
      "max_calls": 1,
      "max_runtime_seconds": 300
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
      "max_calls": 1,
      "max_runtime_seconds": 300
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
      "max_calls": 1,
      "max_runtime_seconds": 300
    }
  ]
}
```

设计说明：

- **逐调用任务形态**（ADR-011 §3.4 第 1 条）：读/预览规则按"单次转发"设预算（`max_calls=1`、`max_runtime_seconds=60`、`ttl_seconds=300`）；运行预算按**尝试开启至今的墙钟时间**累计（`_attempt_runtime_elapsed`，`app/tasks/service.py:491-523`），逐调用形态下窗口即租约窗口，无空闲计费问题。`max_runtime_seconds` 全部**显式设置**，不依赖缺省 300。
- `required_permissions` 全部留空：RBAC 不是 Nextcloud 权限的来源（透传模型）；若某规则填写了 RBAC 三元组，将触发 ADR-001 §3.3.1 的 scope 映射约束（`app/governance/policies.py:486-498`）。
- `hard_denies` 刻意为空：模块级默认拒绝在上游（未发布即不可见）；AgentMgr 只收窄（ADR-011 §4）。
- 范围是连接器级：`allowed_scope_types=["connector"]` + `allowed_connector_ids=["conn_nextcloud_mcp"]`；无 `allowed_resource_ids`（逐资源枚举被 ADR-011 §3.2 第 5 条排除）。Grant 签发时 B2 构造的请求范围必须与规则允许的连接器范围互为子集（`scope_is_subset`，`app/governance/policies.py:797-823`）。
- 单次消费由 Grant 形态保证（`single_use`，写类确认引用存在时强制，`app/governance/grants.py:535-540`），不靠 `max_calls` 单独表达。
- 审批类双门禁（确认+审批）是建议值；所有者可改为仅审批（把 `required_confirmation` 改 false 并重发版本）。
- 上游若出现未入表的写操作（规则未命中）→ PDP `capability_not_granted`（fail closed，`app/governance/pdp.py:1482-1484`）；这正是「只收窄」的机器化表达。

## 3. 工具调用时序

写操作全链路；读/预览操作＝步骤 1–4 + 逐调用任务循环（步骤 7–13 去掉门禁，见 ADR-011 §3.4）。括号内是既有函数（基线 `594038d`），全部为服务端调用，客户端不可命名权威字段（闭集先例 `app/tasks/intake.py:116-148`）。

```text
MCP 客户端                 同源反向代理/AgentMgr B2                上游 Nextcloud（MCP for Cloud 1.4.0）
    │  MCP initialize/tools/list + 用户凭据         │                                    │
    ├──────────────────────────────►│ 凭据回验（§3.1，待 #108 端点；按来源/身份限流 TH-36）─►│
    │                               │◄────────────── uid + 连接资格 ──────────────┤
    │                               │ 绑定解析（channel_routing.resolve_principal）
    │                               │ → GovernancePrincipal（verified_signed_token / verified_session）
    │                               │ 目录生成：tools/list（原凭据，非拦截路径）────►│
    │◄── 上游已发布工具（name 原样透传；能力=module.operation）────┤                  │
    │  调用 nextcloud.<m>.<op>.preview（无 confirm） │                              │
    ├──────────────────────────────►│ [服务端] submit_task（governed 读任务，无门禁；范围=连接器级，
    │                               │            max_calls=1/max_runtime=60）     │
    │                               │ [PDP] allow → issue_grant（single_use）     │
    │                               │ claim_specific_task(task_id, worker_id=b2pep-*)
    │                               │ start_attempt（T23 dispatch.accepted，exec_* 句柄）
    │                               │ recheck_execution（PEP 重验）                │
    │                               │ 受控转发（原凭据，不落库）──────────────────►│
    │◄── 预览结果 + plan_state ─────────┤◄────────────── 预览事实 ──────────────────┤
    │                               │ record_attempt_result(completed) → verifying → complete_task
    │                               │ release_lease（幂等）                        │
    │  调用 nextcloud.<m>.<op>（confirm）            │                              │
    ├──────────────────────────────►│ [服务端] submit_task（governed 写任务，payload=全参数+plan_state，
    │                               │            payload_hash=JCS-SHA256）        │
    │                               │ [PDP] needs_confirmation / needs_approval   │
    │                               │ [服务端] _open_confirmation（channel_binding={"channel":"web"}）
    │                               │ [Outbox] enqueue_event（微信尽力而为）        │
    │◄── 带内：任务号 + 受信页面链接 + TTL（必达）────┤                               │
    │                               │◄─ 受信页面：Nextcloud 二次验证 → satisfy_confirmation(channel="web")
    │                               │   （审批类：目录解析的配置审批人在页面 record_approval）
    │                               │ [PDP 重评] allow → issue_grant（single_use）  │
    │                               │ claim_specific_task(task_id) + start_attempt（T23，exec_* 句柄）
    │                               │ recheck_execution（PEP 重验 + 消费确认，channel="web"）
    │                               │ 受控转发（原凭据）─────────────────────────►│ 上游 ACL/授权照常生效
    │                               │◄────────────── 执行结果 ────────────────────┤
    │                               │ record_attempt_result(completed) → verifying
    │                               │ complete_task（结构化证据验证）+ release_lease
    │◄── governance.get_result / 带内结果 + 审计元数据 ┤                            │
```

关键不变式（对应 ADR-011 冻结点）：

1. 带 `confirm` 的转发请求**只可能**出现在 `recheck_execution` 成功之后的同一次受控转发里（§3.5）。
2. `plan_state` 或任何参数在确认后变化 → `payload_hash_mismatch`，任务 `denied`（§3.5；`app/tasks/service.py:6327-6352`）。
3. 凭据只在上图竖直通道内存活；任何横写（日志/审计/DB/事件）只见 HMAC 哈希与元数据（§3.10）。
4. `dispatch.accepted` / `execution.*` 的产生者是 B2 执行器（`b2_pep`，经事件 `extra` 盖章），不是客户端（§3.4 第 3/4 条；`docs/architecture/task-state-machine.md:53-59,65`）。
5. 每个任务的租约由同一 B2 执行器 claim/renew/release；租约过期后恢复 Worker 接管，B2 以 stale token 写事实会被拒（§3.4 第 5 条）。

## 4. 上游事实登记表（升级复核清单）

每条上游事实注明版本与出处；上游升级时逐条复核并更新本表与 ADR-011 §1。

| # | 事实 | 版本/出处 | 状态 |
|---|---|---|---|
| U1 | OAuth 2.1：PKCE S256、仅公共客户端、访问令牌受众绑定 MCP 端点 | 1.4.0 README | 已由上游文档证实 |
| U2 | Basic + 应用密码两种认证 | 1.4.0 README | 已由上游文档证实 |
| U3 | 连接资格（connection eligibility）控制可用性 | 1.4.0 README/源码注释 | 已由上游文档证实；字段级形状待 #108 |
| U4 | 用户/组模块授权，权限键命名 `<module>.<operation>` | 1.4.0 README | 已由上游文档证实；操作枚举待 #108 |
| U5 | 工具名为下划线风格（如 `routines_create_meeting`、`files_image_view`、`mcp_status`）；工具定义内部带 `module`/`operation` 字段（WriteGate 读取 `$definition['operation']`） | 1.4.0 README/源码注释 | 已由上游文档证实；`tools/list` 条目是否对客户端暴露 `module`/`operation` 待 #108（必测项，ADR-011 §10.7） |
| U6 | 资源范围（resource scopes）限制 | 1.4.0 README | 已由上游文档证实；形状待 #108 |
| U7 | 系统标签排除 | 1.4.0 README | 已由上游文档证实 |
| U8 | 非 `read` 操作发布带 `confirm`；不带 `confirm` 的调用是预览 | 1.4.0 README/源码注释 | 已由上游文档证实；载荷形状待 #108 |
| U9 | 部分工具要求回传 `plan_state` | 1.4.0 源码注释 | 已由上游文档证实；形状待 #108 |
| U10 | 文件直传通道 `GET/PUT/POST /apps/mcp/checkout/{token}`，token 由工具调用签发 | 1.4.0 源码注释 | 已由上游文档证实；token TTL 与大小上限待 #108（治理例外见 ADR-011 §3.9 第 6 条） |
| U11 | OAuth 元数据端点、会话核验端点、内部直连端点形态 | — | 待 #108 验证 |
| U12 | `uid` 的精确形态（用户 id vs 登录名、大小写） | — | 待 #108 验证 |
| U13 | 服务开关未启用（实例现状） | 所有者/管理员确认 | 已由 Epic #106 记录 |
