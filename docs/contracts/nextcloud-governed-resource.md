# Nextcloud 受治理资源接入契约（Epic #106 支撑文档）

> [独立入口决策 ADR-012](../architecture/ADR-012-independent-hub-entry.md)（#163）调整部署范围。统一客户端入口为 `https://<agentmgr-host>/mcp`。下文同源拓扑和同机要求仅适用于历史 B2 兼容方案，原 #117 上线指令暂停。保留逐调用治理与直连阻断要求，生产变更另行授权。

- 状态：Accepted（2026-12-19，随 [ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md) 转为 Accepted；所有者在 Epic #106 确认全部开放问题）
- 基线：`origin/main` @ `594038d`；上游应用「MCP for Cloud」安装版本 **1.4.0**（`sintax-tech/mcp-for-nextcloud`）
- 占位符约定：`<nextcloud-url>`、`<nextcloud-host>`、`<agentmgr-host>`、`<test-host>`
- 本文档包含：能力映射表、`polset_nextcloud` 策略文档样例、工具调用时序、上游事实登记表。
- 修订记录：2026-12-19（Issue #122）——上游字段级事实已按 #108 只读实测标注（PR #121，合并提交 `e0bbd43`；实测报告 `docs/research/W3-38-nextcloud-mcp-spike.md`，引用形如「W3-38 §3.10」）；U5/U10/U11/U12 已验证、U13 已过时；同日补入 #123 Bearer 补测（PR #125，合并提交 `804c2aa`；引用形如「W3-38 补测.2」，新增 U14）；仍未验证项在登记表如实注明（资源范围字段级形状、内部直连端点形态）。
- 修订记录：2026-12-19（Issue #126）——状态随 ADR-011 转为 Accepted（所有者确认见 Epic #106「所有者确认（2026-12-19）」评论）；§1 `grantAnyOf` 条目与 §2 门禁默认说明同步为已确认（ADR-011 §10 第 2/9 项）。技术内容不变
- 修订记录：2026-12-20（Issue #111）——§2 样例已用真实解析器实测通过并作为 v1.0.0 数据发布（说明从「未实际执行解析器」更新为实测结论）；新增 §5 实现锚点：静态映射入库（176 条 @1.4.0，含授权键封闭词汇）、目录生成/一致性校验/`mcp_guide` 抽查/`grantAnyOf` 入参解析的代码落点与服务层发布路径

## 1. 能力映射表

**事实基础**【上游 1.4.0】：上游的**权限键**是 `<module>.<operation>` 形式（`files.read`、`mail.send`），**工具名**是下划线风格（`routines_create_meeting`、`files_image_view`、`mcp_status`、`mcp_guide`）；工具定义内部携带 `module` / `operation` 字段（源码 WriteGate 读取 `$definition['operation']`）。因此：

- **能力名** = `nextcloud.<definition.module>.<definition.operation>@<上游版本>`（来源是工具定义字段，不是工具名）。
- **工具 `name` 原样透传**给客户端（原名透传原则），并记入目录条目与审计；能力名与工具名的对应关系在目录条目中成对保存。
- 【实测，W3-38 §3.3、§3.10】`tools/list` 条目**不携带** `module` / `operation`（顶层键恰为 `annotations`/`description`/`inputSchema`/`name`/`title`；上游源码注释明言这些字段「留在服务端给 guide」）。能力映射来源冻结为三件套：按上游版本钉住的离线静态映射（README 工具表 + 工具定义 + `GrantCatalog::CATALOG`）＋会话建立时 `tools/list` 工具名一致性校验＋`mcp_guide` 逐工具抽查。「名称前缀推断」备选废弃——反例：模块 `people` 的唯一工具是 `users_search`（ADR-011 §3.3 第 5 条；其 §10 第 7 项已由 #108 实测关闭）。

| 上游事实 | AgentMgr 能力（读类） | AgentMgr 能力（写类） | 默认门禁类别 |
|---|---|---|---|
| `<module>.read` 权限键下的工具 | `nextcloud.<module>.read@<上游版本>` | — | 无门禁；逐调用任务；B2 面按身份限流 |
| 非 `read` 工具的预览调用（不带 `confirm`） | `nextcloud.<module>.<operation>.preview@<上游版本>` | — | 无门禁；逐调用任务；B2 面按身份限流 |
| 非 `read` 工具的确认调用（带 `confirm`） | — | `nextcloud.<module>.<operation>@<上游版本>` | 人工确认 |
| `delete` / `share` / `link` / `send` 类操作的确认调用 | — | 同上 | 独立审批（+确认，若上游也要求 `confirm`） |

- `<上游版本>`＝目录生成时观察到的上游应用 semver（本基线 `1.4.0`）；版本来源记录 `upstream_self_reported`，管理员核实后升 `operator_verified`（ADR-011 §3.3）。【实测，W3-38 §3.3】版本的可观测来源两处且一致：`initialize.serverInfo.version` 与 `server/discover` 结果的 `_meta`；`tools/list` 条目不带版本；`annotations.readOnlyHint` 是由 operation 派生的值，只作目录生成初筛、非权威。
- **`grantAnyOf` 工具（已确认：ADR-011 §3.3 第 5 条、§10 第 9 项；Epic #106 确认表第 9 项，2026-12-19）**：一个工具一个能力，取工具定义单值 `operation`；实际消费的授权键按入参解析后记入审计元数据（如 `files_share`：共享给个人/组 → `files.share`、创建公开链接 → `files.link`；能力名仍为 `nextcloud.files.share@<上游版本>` 单值）。门禁类别按 `operation` 映射，`share` 与 `link` 同属审批类；#111 建目录时不得把 `grantAnyOf` 工具拆成多个能力名（已确认按单能力方案，不按授权键拆分——Epic #106 确认表第 9 项）。
- **资源范围是连接器级**（ADR-011 §3.2 第 5 条）：`resource_scope` 由 B2 在服务端构造为 `{"scope_type": "connector", "connector_ids": ["conn_nextcloud_mcp"], "data_classifications": <连接器部署配置常量>}`；连接器标识 `conn_nextcloud_mcp` 满足 `app/governance/policies.py:112` 的 `conn_*` 冻结模式。**不做逐资源 `res_*` 枚举**：资源级收窄由上游资源范围与系统标签排除负责；具体上游资源标识（id 或加盐哈希）只作为**审计元数据**记录，不进入 `resource_scope.resource_ids`。
- 数据分类常量建议初始 `["public", "internal", "confidential"]`；`restricted` 不在本期常量内（AgentMgr 没有上游资源的分类事实，不伪造；受限类资源的可见性由上游保证，残余说明见 ADR-011 §3.2/§3.11）。
- 模块级默认拒绝沿用上游：上游未对用户发布的模块/操作不出现在目录中，AgentMgr 直接拒绝，不设 `hard_denies`（ADR-011 §3.2、§4）。
- 能力目录条目至少记录：能力标识、上游工具 `name`（原样）、定义 `module` / `operation`、上游版本、版本来源、confirm 信号、观察时间、上游授权事实（该用户已发布）。

## 2. `polset_nextcloud` 策略文档样例（v1.0.0 已实测发布）

**实测结论（2026-12-20，Issue #111）**：以下样例已用**真实解析器**（`app/governance/policies.py` 的 `parse_policy_document`）运行通过（`app/tests/governance/test_nextcloud_catalog.py::test_initial_policy_document_parses_with_the_real_parser` 及预算/顺序/匹配专项测试），并经服务层 `create_draft` + `publish` 作为 **v1.0.0** 发布（`app/governance/nextcloud_policy.py::publish_initial_policy`；发布测试 `test_nextcloud_policy_publish.py` 验证审计与主体）。下面的 JSON 就是发布的文档本体：`<module>`/操作名与数值不再是占位。规则数组**顺序即求值优先序**（先到先得、deny 恒优先，`app/governance/policies.py:306-321`）：read → preview → 审批类 → 一般写。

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
- 审批类双门禁（确认+审批）已由所有者确认（Epic #106 确认表第 2 项，2026-12-19）：上游也要求 `confirm` 时确认与审批双门禁；如需调整须修改并重发策略版本。
- 上游若出现未入表的写操作（规则未命中）→ PDP `capability_not_granted`（fail closed，`app/governance/pdp.py:1482-1484`）；这正是「只收窄」的机器化表达。

## 3. 工具调用时序

写操作全链路；读/预览操作＝步骤 1–4 + 逐调用任务循环（步骤 7–13 去掉门禁，见 ADR-011 §3.4）。括号内是既有函数（基线 `594038d`），全部为服务端调用，客户端不可命名权威字段（闭集先例 `app/tasks/intake.py:116-148`）。

```text
MCP 客户端                 同源反向代理/AgentMgr B2                上游 Nextcloud（MCP for Cloud 1.4.0）
    │  MCP initialize/tools/list + 用户凭据         │                                    │
    ├──────────────────────────────►│ 凭据回验（§3.1：Basic→OCS cloud/user，Bearer→MCP 响应头；按来源/身份限流 TH-36）─►│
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
| U1 | OAuth 2.1：PKCE S256、仅公共客户端、访问令牌受众绑定 MCP 端点 | 1.4.0 README | **已验证（#108、#123）**：401 挑战带 RFC 9728 `resource_metadata`（`scope="mcp"`）；发现元数据完整（PKCE 仅 `S256`、`token_endpoint_auth_methods=["none"]` 纯公共客户端）；「受众绑定 MCP 端点」已由元数据推断升级为**直接验证**——Bearer 对 MCP 端点全通，对 OCS 与 WebDAV 均拒绝（W3-38 §3.1、§3.11、补测.2、补测.3） |
| U2 | Basic + 应用密码两种认证 | 1.4.0 README | 部分验证（#108）：Basic（账号口令）对 OCS/`initialize`/`tools/list` 全通；**应用密码未测**（所有者未生成；W3-38 §3.1、§5） |
| U3 | 连接资格（connection eligibility）控制可用性 | 1.4.0 README/源码注释 | **已验证生效形态（#108）**：`tools/list` 按账号授权过滤（102 工具对应 12 个授权模块），`mcp_guide` 明示 grants 与停用应用已应用；管理配置的字段级形状未实测（W3-38 §2、§3.10） |
| U4 | 用户/组模块授权，权限键命名 `<module>.<operation>` | 1.4.0 README | **已验证（#108）**：授权键封闭词汇＝`GrantCatalog::CATALOG`（逐模块清单见 W3-38 §3.10，含非动词键）；上游每次请求重读授权；默认表：`read` 除 `logs.read` 外默认 Allow、全部写操作与 `_system.eligible` 默认 Deny、非 Database 后端的组不可授予（W3-38 §3.10；ADR-011 §3.2，#111 生成输入） |
| U5 | 工具名为下划线风格（如 `routines_create_meeting`、`files_image_view`、`mcp_status`）；工具定义内部带 `module`/`operation` 字段（WriteGate 读取 `$definition['operation']`） | 1.4.0 README/源码注释 | **已验证（#108）**：`tools/list` 条目**不暴露** `module`/`operation`（顶层键恰 5 个）；映射来源冻结为离线静态映射＋`tools/list` 名称校验＋`mcp_guide` 抽查；「名称前缀推断」废弃（`people` 模块唯一工具是 `users_search`）（W3-38 §3.3、§3.10；ADR-011 §3.3 第 5 条，§10 第 7 项已关闭） |
| U6 | 资源范围（resource scopes）限制 | 1.4.0 README | 已由上游文档证实；**#108 未实测字段级形状**（W3-38 §5），保持待复核 |
| U7 | 系统标签排除 | 1.4.0 README | 已由上游文档证实；**#108 未实测**（W3-38 §5），保持待复核 |
| U8 | 非 `read` 操作发布带 `confirm`；不带 `confirm` 的调用是预览 | 1.4.0 README/源码注释 | **已验证（#108）**：58 个非 `read` 工具全部带 `confirm`（boolean、永不 `required`）；预览信封恒带 `requiresConfirmation: true`，实测恰好一次预览零副作用（W3-38 §3.3、§3.8） |
| U9 | 部分工具要求回传 `plan_state` | 1.4.0 源码注释 | **已验证（#108）**：27 个工具入参带 `plan_state`（type string、不 `required`、不透明字符串；状态变化时上游返回新 plan）；值形态部分验证（README 说明为预览缓存身份的 HMAC，预览值本身未实测）（W3-38 §3.3、§3.8） |
| U10 | 文件直传通道 `GET/PUT/POST /apps/mcp/checkout/{token}`，token 由工具调用签发 | 1.4.0 源码注释 | **已验证（#108）**：下载 5 分钟 / 上传 15 分钟（源码常量 300s/900s）、单次使用、绑定用户＋文件＋当前 ETag；大小上限＝管理员可配 `checkout-limit`（MiB）与 PHP `post_max_size` 取小；路由公开无 CSRF、**令牌即凭据**；签发者 `files_checkout`（`files.edit`）与 `files_upload`（`files.create`，确认后）（W3-38 §3.12；治理例外见 ADR-011 §3.9 第 6 条、§3.11 第 6 条） |
| U11 | OAuth 元数据端点、会话核验端点、内部直连端点形态 | — | **已验证（#108、#123）**：发现链完整（`oauth-protected-resource` → `oauth-authorization-server`，均未认证可读；`issuer`、`authorization_endpoint`、`token_endpoint`、`jwks_uri`、`code_challenge_methods_supported=["S256"]`、`grant_types` 含 `refresh_token`、未声明 `revocation_endpoint`）；授权端点未认证统一 401、伪造 code → 400 `invalid_grant`；**授权码 + PKCE 流程已端到端走通**（回环客户端、随机端口、`state`/`iss` 回调参数、令牌端点 200 `token_type=Bearer`/`expires_in=3600`/`scope=mcp`）（W3-38 §3.11、补测.2）。**内部直连端点形态 #108/#123 未覆盖**，仍由 #116/#117 验证 |
| U12 | `uid` 的精确形态（用户 id vs 登录名、大小写） | — | **已验证（#108、#123）**：OCS `cloud/user` 的 `data.id` 与核心 `X-User-Id` 头均等于登录名（小写），**Bearer 下 `X-User-Id` 同样等于登录名**（OCS 带 Bearer 401，身份只取自 MCP 响应头）；大小写变体未测，绑定按精确匹配；`X-User-Id` 是核心行为而非上游应用契约（W3-38 §3.2、补测.2；ADR-011 §3.1） |
| U13 | 服务开关未启用（实例现状） | 所有者/管理员确认 | **已过时（#108）**：服务开关现已启用，本次实测全部走通（W3-38 §2、§4） |
| U14 | Bearer 凭据形态（#123 补测）：访问令牌为不透明串（非 JWT，无 ID 令牌）、默认签发刷新令牌（未请求 `offline_access` 仍签发）、`expires_in=3600`；MCP 响应带 `Set-Cookie`；撤销即时生效（401 带 `error="invalid_token"`）；授权会在个人设置留下带刷新令牌的连接记录、无客户端自助撤销标准端点 | #123 补测（W3-38 补测.2、补测.3、补测.4） | **实测部分已验证（#123）**：MCP 端点接受 Bearer 且能力目录与凭据类型无关；OCS 与 WebDAV 拒绝 Bearer；撤销即时生效（所有者在个人设置撤销后令牌立即 401，W3-38 补测.2 实测项 5）；刷新流程、自然过期形态、应用密码差异未验证（W3-38 补测.5）。**源码部分（上游 v1.4.0 源码，未实测）**：连接记录的建立机制与页面呈现、发现元数据未声明 `revocation_endpoint`（OAuth 相关路由仅 authorize/consent/token）、刷新令牌 30 天常量与刷新时轮换（W3-38 补测.2 实测项 4、补测.4） |

## 5. 实现锚点（Issue #111，2026-12-20）

映射三件套（ADR-011 §3.3 第 5 条）的代码落点与数据边界：

| 件 | 落点 | 内容 |
|---|---|---|
| 离线静态映射 | `app/governance/nextcloud_tool_map.py` | 上游 v1.4.0 的 176 条工具定义（`工具名 → (module, operation, grantAnyOf)`，按工具名排序）＋ `GrantCatalog::CATALOG` 授权键封闭词汇（19 个授权模块）。只含事实数据，不含上游代码或文案（上游是 AGPL-3.0）。来源与升级复核步骤见该模块 docstring |
| 目录生成与一致性校验 | `app/governance/nextcloud_catalog.py` | `build_catalog(tools, upstream_version)`：纯函数，输入是 #109 `list_tools` 结果与 `handshake_info` 版本；上游发布了映射外工具 → 稳定错误码 `nextcloud_tool_unmapped` fail closed；映射内未发布的工具不进目录；`has_confirm` 写工具另生成 `*.preview` 能力；版本非 semver → `nextcloud_version_invalid`；`resolve_consumed_grant_keys` 按入参解析实际消费的授权键（`files_share`/`files_unshare`：`with="link"` → `files.link`，人/组 → `files.share`；单一备选敏感读直接取该键），供 #113 写审计元数据 |
| `mcp_guide` 抽查 | `app/governance/nextcloud_catalog.py::verify_guide_text` | 解析单工具 guide 文本的 `Module: … Grant operation: …` 行并与映射比对，不一致返回 `consistent=False` 的报告（供运维核对与升级复核；行缺失按不一致处理） |
| 初始策略文档与发布 | `app/governance/nextcloud_policy.py` | `initial_policy_document()` 是数据（§2 的 v1.0.0 本体）；`publish_initial_policy(session, principal)` 经服务层 `create_draft` + `publish` 发布并写审计；**不在应用启动时自动发布**，`polset_default` 行为不变 |

- 静态映射的提取方法（升级时必须重做）：从新版本源码快照重新提取各模块工具定义的 `name`/`module`/`operation`/`grantAnyOf`，与新版本 `GrantCatalog::CATALOG`、README 工具表交叉核对，再以管理账号 `tools/list` 全量与逐工具 `mcp_guide` 抽查核对（第 3 件的入口即上面的 `verify_guide_text`）。
- 映射与实测的交叉核对结论（1.4.0）：#108 实测发布的 102 个工具全部在映射内；README 单授权键条目逐条一致；模块计数与 `mcp_guide` 概览一致（files 28、calendar 9、tasks 7、deck 26、people 1、activity 1、notifications 2、availability 2、status 3；mail/forms/routines/polls 等因账号授权只发布子集）；`people` 模块唯一工具 `users_search`（「名称前缀推断」反例）有专项测试。
- 特例登记：`mcp_status`（协议层合成定义，无 `module` 字段，记为 `mcp.read`）、`mcp_guide`（定义字面量 `module: 'guide'`, `operation: 'read'`）不在授权模块清单内（W3-38 §3.10 第 6 条），不参与授权键词汇校验。
- 已知未含在本基线内的上游行为：`files_replace` 实际声明 `edit`（上游源码预留 `replace` 但未使用）；`mail_send_message` 仅在 Mail 应用启用且版本受支持时发布（实测账号未发布，W3-38 §3.10 第 3 条）。上游升级时这两点随映射重提取一并复核。

## 6. 受信页面 `channel_identity_ref` 约定与审计事件（Issue #114 定稿）

受信治理决策页面（确认 / 审批，方案 B：Nextcloud OAuth 授权码 + PKCE S256）在
`app/security/approval/` 实现；本节约定 #113 铸造确认时使用的
`channel_identity_ref` 形态与校验方式，以及上游授权（身份证明）事件与受信页面
决定事件的审计语义。实现锚点：`app/security/approval/identity.py`（引用与比对）、
`app/security/approval/service.py`（流程与审计）。

### 6.1 `channel_identity_ref`（`chan_nc_<binding_id>`）

确认的 `channel_binding` 固定为（字段集合恰为两个键；PDP `validate_channel_binding`
已要求两者同时存在）：

```json
{"channel": "web", "channel_identity_ref": "chan_nc_<binding_id>"}
```

- **取值**：`<binding_id>` 是决策人（确认人）在 `employee_channel_bindings` 中的
  `channel_type='nextcloud'`、`status='active'`、`verified_at IS NOT NULL` 绑定的自增主键
  `id` 的**规范十进制**（无前导零）。前缀 `chan_nc_` 中的 `nc` 表示 Nextcloud，避免与
  其它渠道的 `chan_*` 引用歧义。
- **生成**（#113 铸造确认时）：`app.security.approval.identity.channel_identity_ref_for_binding(binding_id)`
  → `chan_nc_<id>`；对 B2 写任务，确认人即服务端解析出的 requester（= accountable
  owner = 同一次 Nextcloud 请求的已验证主体），取其 `nextcloud` 绑定行的 `id`。
- **模式**：`^chan_nc_[1-9][0-9]{0,18}$`——是 PDP 冻结模式
  `^chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$`（`app/governance/pdp.py` `validate_channel_binding`）
  的严格子集；最小 `chan_nc_1`（8 字符）与 19 位 id 均满足 PDP 模式。
  非规范形态（前导零、非数字、超长、其它前缀）一律拒绝。
- **校验方式（受信页面入口强制）**：身份核验经 #109 适配器 + #110
  `resolve_actor_from_nextcloud` 得到已验证 `uid` 与员工后，按
  `(channel_type='nextcloud', external_user_id=uid, employee_id=<已核验员工>)` 取唯一绑定行
  （要求 `active` 且已核验），由该行 `id` 重新生成期望引用
  `chan_nc_<id>`；确认的 `channel_binding` 必须**恰好**为
  `{"channel": "web", "channel_identity_ref": <期望引用>}`，否则拒绝并审计
  （`task_confirmation_channel_mismatch` / `task_confirmation_identity_ref_mismatch`）。
  由此「该确认只能由持有此绑定的人在受信页面上满足」成为可校验事实：非 `web` 渠道、
  缺失绑定、未知键或引用指向另一绑定/另一员工均无法满足确认。
- **配套约束（既有服务层语义，未改动）**：满足确认时服务层以
  `satisfy_confirmation(..., channel="web")` 校验 `channel_binding.channel`；带
  `channel_binding` 的确认要能通过 T15/T19 的 `confirmation_valid` 守卫，任务
  `sla.confirmation_channel` 必须为 `"web"`（`app/tasks/service.py::_base_context`）。
  #113 提交需确认的写任务时设置 `sla={"confirmation_channel": "web"}`，并在
  `_open_confirmation` 的 `channel_binding` 扩展中写入上述对象。
- **与审批门禁的关系**：`channel_binding` 只属于确认（`task_confirmations`）；独立审批
  不经确认绑定，审批人资格由任务配置审批人 + 受信页面 Nextcloud 核验 + 服务端既有的
  `record_approval` 职责分离校验共同决定（审批人须以本人已核验身份在受信页面提交）。

### 6.2 受信页面审计事件语义

**身份核验（上游授权 / 身份证明）事件**——与决定事件分开记录，只记身份哈希、员工
引用与方式：

| 事件（`action`） | 触发 | `actor_id` | `resource_type` / `resource_id` | `details`（白名单） |
|---|---|---|---|---|
| `governance.trusted_page.identity_verified` | 受信页面 OAuth 核验成功且核验出的员工是该任务的合格决策人 | 已核验员工 ID | `governance_trusted_page` / `prin_*` | `method`（固定 `nextcloud_oauth_pkce_s256`）、`employee_ref`（`prin_*`）、`identity_hash`（上游 `nextcloud` uid 的加盐 HMAC；盐未配置时省略，绝不写明文） |
| `governance.trusted_page.identity_rejected` | 身份已核验但绑定不可用 / 不是该任务的合格决策人（确认人须为 requester 或 accountable owner；审批人须为配置的独立审批人）或任务不可用 | 已核验员工 ID | `governance_trusted_page` / `prin_*` | `method`、`employee_ref`、`identity_hash`（如有）、`result="rejected"`、`reason_code`、`task_id`、`gate`（`confirmation` / `approval` / 其它） |

- `identity_verified` 的 `details` **只有** 上述三个键；不含 uid、授权码、访问令牌、
  刷新令牌、PKCE verifier、邮箱或任何凭据原文。
- 未认证的回调失败（`state` 不符 / 重放、flow cookie 不符、上游返回 `error`、令牌端点
  失败、回验失败）没有可归因的已核验人员，**不写页面审计**（避免匿名写放大）；回验失败
  由 #110 解析器按既有 `channel_identity.rejected`（加盐哈希 + 60 秒去重）记录。
- 令牌响应中的 `refresh_token` 从不读取、不保存、不进审计/日志/会话；授权码、访问
  令牌、PKCE verifier 同样不落库、不进审计。

**受信页面决定事件**：

- **成功的决定**：沿用服务层既有审计，页面**不重复记录**——确认走
  `task.confirmation.satisfied`（`satisfy_confirmation`）及其后的状态迁移审计
  （`task.event.*`）；审批走 `task.event.approval.recorded` / `task.event.approval.rejected`
  等既有事件。审计主体为受信会话绑定的已核验员工，任务为 `resource_id`，哈希证据为
  任务行与确认/审批引用中的 `payload_hash`（JCS SHA-256）。
- **被拒的决定**（含拒绝）：页面入口写 `governance.trusted_page.decision_rejected`——
  `actor_id` = 已核验决策人员工 ID；`resource_type="task"`、`resource_id=<task_id>`；
  `details = {"task_id", "gate" ("confirmation"|"approval"), "payload_hash", "result":"rejected",
  "reason_code", "confirmation_id"（确认门禁时）}`，不含凭据。覆盖：CSRF/一次性令牌无效
  （`csrf_token_invalid`）、任务状态不符（`task_invalid_transition`）、决策人不符
  （`task_confirmation_actor_invalid` / `self_approval_forbidden` /
  `separation_of_duties_violation`）、确认记录缺失或渠道/引用不符、TTL 过期
  （`task_confirmation_expired`）、payload 哈希不符（`payload_hash_mismatch`）、重放
  （`replay_detected`）以及服务层其它拒绝码。服务层对同一尝试已写的状态迁移审计
  （如 `confirmation.rejected`）与页面拒绝审计语义不同，前者记录任务状态变化，后者
  记录受信页面请求级拒绝（含 `payload_hash`），不视为重复的成功决定记录。

### 6.3 §6.1 的 #113 实现说明（铸造与消费路径，全部经真实 PostgreSQL 测试验证）

- **自动铸造**：任务评估进入 `needs_confirmation` 时，
  `app/tasks/service.py::_after_evaluated` 以 `channel_binding=web_channel_binding_for_task(...)`
  调用 `_open_confirmation`——仅当任务 `sla.confirmation_channel == "web"` 时，按 requester
  在 `employee_channel_bindings` 中**唯一**一条 `nextcloud`/`active`/已核验绑定生成
  `{"channel": "web", "channel_identity_ref": "chan_nc_<id>"}`（§6.1 形态）；绑定不唯一或
  缺失即抛 `task_confirmation_channel_mismatch`（fail closed，任务无法确认）。非 web 渠道
  任务保持既有无绑定行为（`channel_binding=None`），语义不变。
- **续铸**：门禁等待期内的重新调用经
  `app/tasks/connectors/nextcloud.py::_ensure_gate_confirmation` 复用未过期的绑定确认；
  过期后以 `create_confirmation(..., channel_binding=<同一绑定>)` 重铸同一 payload 哈希的
  新确认（旧确认保持过期状态，仍不可满足）。
- **消费**：B2 执行器在 `recheck_execution(..., channel="web")` 内一次性消费（服务层
  `consume_confirmation(channel="web")`）；`wechat`/`mcp`/省略渠道满足或消费 web 绑定确认
  → `task_confirmation_channel_mismatch`（既有服务层行为，测试钉住：ADR §5.1 ㉒）。
- **实测**：`app/tests/mcp/test_nextcloud_write_gates.py` 以真实 PostgreSQL + 进程内假上游
  验证铸造形态（`chan_nc_<requester 绑定 id>`）、受信页面满足（服务层同入口
  `confirm_task(channel="web")`）、一次性消费与渠道不匹配拒绝。
