# Nextcloud 受治理资源接入（Epic #106 / ADR-011）

> [独立入口决策 ADR-012](../../architecture/ADR-012-independent-hub-entry.md)（#163）调整部署范围。统一客户端入口为 `https://<agentmgr-host>/mcp`。下文同源拓扑和同机要求仅适用于历史 B2 兼容方案，原 #117 上线指令暂停。保留逐调用治理与直连阻断要求，生产变更另行授权。

- 状态：身份来源（Issue #110）已实现；治理面（#112）、目录与策略（#111）、受信页面（#114）和部署模板（#116）已交付。#117–#119 的切换、扩围及真实验收尚待执行。
- 依据：[ADR-011](../../architecture/ADR-011-nextcloud-governed-resource-access.md)（Accepted）、[契约文档](../../contracts/nextcloud-governed-resource.md)、实测报告 `docs/research/W3-38-nextcloud-mcp-spike.md`。
- 占位符约定：`<nextcloud-url>`（Nextcloud 宿主地址）、`<agentmgr-host>`（本服务地址）。本文不出现任何真实地址、账号或凭据。
- 本文是运维文档：管理员如何绑定、发放凭据、排查拒绝。代码级设计见 ADR-011 §3.1。

## 1 身份模型（当前实现）

每个请求携带用户**自己的** Nextcloud 凭据；本服务逐请求向上游回验（一次轻量
MCP 调用，从响应头 `X-User-Id` 取登录名），再经现有员工渠道绑定表解析出治理
主体：

```text
Authorization 头（Basic / Bearer，原样透传，不落库）
  → 上游回验得到 uid（= Nextcloud 登录名，精确匹配）
  → (channel_type="nextcloud", external_user_id=<uid>) 查 employee_channel_bindings
  → GovernancePrincipal（identity_assurance：Bearer → verified_signed_token；
     Basic/应用密码 → verified_session）
```

不变式（ADR-011 §3.1 / §3.10，已由代码落实）：

- 凭据只在请求处理期驻留内存：不落库、不进日志、不进审计、不进任何返回值；
  上游响应的 cookie 与其它响应头不进入主体、审计或日志。
- uid 与绑定的 `external_user_id` **精确匹配**（区分大小写，不做归一——上游对
  大小写变体的行为未实测，见 W3-38 §3.2）。
- `verified_signed_token` 在本接入中只表示「经上游回验的持有令牌」：上游访问
  令牌是不透明串，本服务不做任何签名验证（所有者已确认，ADR-011 §3.1 第 4 条）。
- 回验失败不重试；回验结果的短 TTL 缓存由上游适配器提供（键为凭据的 HMAC），
  系统不新增第二层缓存。
- **身份拒绝与上游可用性失败分开**（ADR-011 §3.1 第 2 条）：
  - 身份/信任类结果（上游 401/403、畸形响应、缺 `X-User-Id`、协议版本不符、
    上游 JSON-RPC error 等）→ 统一 401 `unauthorized`（`authentication required`），
    原因只进审计 `verification_failed`；
  - 上游不可用/异常状态（连接超时、连接失败、上游 503，以及不构成凭据判定的
    异常状态码如 429/404）→ fail closed 为 **503 `service_unavailable`**
    （不重试），审计用独立原因 `upstream_unavailable`，不记上游状态码 / detail /
    凭据。MCP 客户端收到 401 会去重新授权，因此不能把「上游挂了」报成身份拒绝；
  - 上游地址等配置缺失/非法同样 fail closed 为 503 `service_unavailable`
    （部署条件，与身份拒绝和上面的上游可用性失败分开）。
- 绑定与目录通过后的**投影阶段**治理拒绝（如竞态下员工瞬间非 active、assurance
  不在已验证集合）同样归入统一 401，不外泄可区分的治理错误码；审计
  `channel_identity.rejected` 以已验证 uid 的加盐哈希为身份、原因记该治理原因码
  （如 `principal_disabled`）。
- 适配器生命周期：`resolve_actor_from_nextcloud` 在缺省（未注入适配器）时每次调用
  新建一个适配器，并在请求结束时（成功、拒绝、异常所有退出路径）`aclose()` 关闭；
  **注入的适配器归调用方所有，本模块不会关闭它**。长期调用方（#112 治理面、
  #114 受信页面）必须自行构建、共享并在自身生命周期结束时关闭适配器（避免每请求
  新建 HTTP 客户端，也才能共享 #109 的回验缓存、避免每次调用新建适配器各自
  30 秒缓存形同虚设）；测试注入进程内桩即可（协议只要求 `verify_identity`）。

## 2 绑定的创建与核验（管理员操作）

绑定复用现有后台绑定页，**无需改表**（`channel_type` 列是自由文本）：

1. 管理员登录后台（`<agentmgr-host>` 下的管理页，现有内部令牌登录）。
2. 进入绑定页（Bindings），执行绑定动作：
   - `employee_id`：目标员工（内部目录中的在职员工）；
   - `channel_type`：填 `nextcloud`（自由文本输入，逐字符一致，区分大小写）；
   - `external_user_id`：该员工的 **Nextcloud 登录名**（与上游 `X-User-Id`
     返回值逐字符一致；不要填显示名、邮箱或大小写变体）。
3. 后台 bind 动作会写入 `verified_at`（核验时间）——只有管理员**当面核对过**
   「这个 Nextcloud 登录名确属这名员工」才应执行绑定；未核验（`verified_at`
   为空）的绑定不能认证任何人。
4. 解绑（revoke）将绑定置为非 `active`，该用户随即无法通过 Nextcloud 凭据
   解析出主体。

绑定是授权真源（ADR-011 §3.1 第 3 条）：一条绑定恰好对应一个员工；同一
`(channel_type, external_user_id)` 出现多条属于数据异常，解析一律拒绝。

## 3 凭据策略（试点）

已确认（所有者，2026-12-19，Epic #106）：**试点只发 MCP OAuth 连接，不发应用
密码**。

- 用户在自己的 Nextcloud 个人设置里建立「MCP for Cloud」的 OAuth 连接，客户端
  携带得到的 Bearer 访问令牌。
- 不发放、不登记应用密码：应用密码/账号口令可直接走 WebDAV / OCS 绕过治理
  路径（ADR-011 §3.11 第 2 条），OAuth 访问令牌则受众绑定 MCP 端点，不能用于
  WebDAV / OCS（W3-38 补测.3）。
- 凭据经本服务时只透传：本服务不经手刷新令牌、不代管令牌生命周期；撤销在上游
  个人设置里操作后**立即生效**（上游逐请求验证令牌，W3-38 补测.2）。
- Basic（账号口令/应用密码）路径在代码上受支持并映射到 `verified_session`，
  但试点组织措施是不发放——若后续放开，须先复核应用密码与账号口令在 Basic 上
  的差异（W3-38 §5 未测项）。

## 4 被拒时的排查（管理员）

对**外部**调用方，所有拒绝完全不可区分：同一 HTTP 401、同一错误码
（`unauthorized`）、同一文案（`authentication required`）。这是刻意设计——
防止通过错误差异枚举渠道用户或探测绑定状态。因此排查只能由管理员在**审计**
侧进行：

1. 打开审计事件（`audit_events`），过滤 `action = channel_identity.rejected`、
   `resource_type = channel_identity`、`details.channel_type = "nextcloud"`。
2. `details.reason` 是内部原因，取值：
   - `credentials_invalid`：Authorization 头不是合法的 Basic/Bearer 凭据；
   - `upstream_unavailable`：上游不可用/异常状态（超时、连接失败、上游 503，
     或 429/404 等不构成凭据判定的异常状态码）——对客户端是 503
     `service_unavailable` 而非 401；audit 不记上游 detail / 状态码；
   - `verification_failed`：上游回验的身份/信任类失败（凭据已失效/撤销的上游
     401/403、上游响应畸形、缺 `X-User-Id`、协议版本不符等——具体上游状态码在
     上游适配器的错误码里，不进本审计）；
   - `unbound`：无该 `(nextcloud, uid)` 绑定（含 uid 与绑定记录大小写不一致）；
   - `revoked`：绑定已解绑；
   - `unverified`：绑定未核验（`verified_at` 为空）；
   - `employee_inactive`：绑定指向的员工非 active；
   - `company_mismatch`：调用方指定的期望公司与员工所属公司不一致；
   - `ambiguous`：同一复合键命中多条绑定（数据异常，需清理）；
   - `principal_disabled` / `principal_unbound` / `identity_unverified`（治理
     原因码）：绑定与目录复核已通过，但投影成治理主体时被拒（如员工在两步之间
     瞬间变为非 active 的竞态）；此时审计 `resource_id` 是**已验证 uid** 的加盐
     哈希，对客户端仍是统一 401。
3. 身份标识只有 `external_user_id_hash`（加盐 HMAC-SHA256 的十六进制串）。
   把可疑登录名与 `channel_type` 用同一盐自行计算 HMAC 后比对 `resource_id` /
   `details.external_user_id_hash`，即可确认是哪个登录名被拒（盐由部署注入，
   见 `AJAIMGR_IDENTITY_HASH_SALT`）。
4. 同一身份的重复拒绝在 60 秒窗口内只记一条（写入放大去重）；被拒请求在窗口
   内反复出现时，先看时间戳最近的窗口是否覆盖。
5. 成功解析也有审计：`action = channel_identity.resolved`，`actor_id` 是解析出
   的员工，uid 同样只以加盐哈希出现。
6. 对客户端表现为 503 `service_unavailable` 的部署性/上游性故障，不与身份拒绝
   混用，分两类排查：
   - 部署配置缺失/非法（`AJAIMGR_NEXTCLOUD_UPSTREAM_URL` 等未配置或非法）：
     请求期即 503，不写身份拒绝审计（尚未进入回验）；检查环境变量；
   - 上游不可达（超时、连接失败、上游 503、异常状态码）：同样 503，审计
     `action = channel_identity.rejected`、`details.reason = "upstream_unavailable"`
     （60 秒去重窗口内对同一原因只记一条）；检查上游地址可达性、上游服务状态
     与网络，**不是**凭据或绑定问题，无需让用户重新授权。
7. 拒绝审计只记 `details.channel_type` / `details.reason` 与加盐哈希；上游返回的
   状态码、`WWW-Authenticate` 挑战、响应头和凭据片段都不进入审计或响应体。

## 5 自动开通（本期不实现）

自动开通（按上游目录事实自动创建待核验绑定）是**以后的选项**：本期不实现、
不预留开关、不保留配置项（ADR-011 §3.12）。绑定只能来自 §2 的后台绑定页；
客户端与 Bridge 不能自建绑定。未来若立项，必须走新 Issue 并重审
TH-01/TH-02（自动开通会把「未核验绑定」变成攻击面），扩展点已在 ADR-011 §3.12
记录。

## 6 后续章节（占位）

- B2 治理面（#112）：`/apps/mcp/` 同源拦截挂载、目录、门禁与受控转发。
- 部署与基线配置（#116/#117/#118）：反向代理拓扑、直连阻断证据、试点凭据
  发放在基线配置中的落实。

## 7 客户端接入（B2 治理面，Issue #112 / #113）

B2 治理面的客户端可见入口固定为同源路径 `<nextcloud-url>/apps/mcp/`（由宿主
反向代理原样转发路径与 `Host` 到 AgentMgr；本面不复用 B1 的内部令牌认证）。
客户端在每个请求上携带**用户自己的 Nextcloud 凭据**（`Authorization: Bearer`
OAuth 访问令牌，或 `Authorization: Basic` 账号/应用密码）；AgentMgr 不落库、
不写审计、不写日志该凭据，仅在该请求处理期内透传给上游回验与受控转发。内部
令牌在该面是无效的 Nextcloud 凭据，返回 401。

### 7.1 会话与工具面

1. 客户端先走 MCP `initialize`：AgentMgr 用回验后的凭据构建会话目录——上游
   `tools/list` 对该用户发布的工具 ∩ 当前已发布 `polset_nextcloud` 允许的能力；
   目录与解析出的主体绑定在 MCP `Mcp-Session-Id` 上（本面为有状态
   Streamable HTTP；每会话一个目录，进程内保存，不落盘）。
2. 会话内每个请求都重新回验凭据；解析出的员工与会话主体不一致时以 401
   `unauthorized`（`error.code = session_identity_mismatch`）拒绝，旧目录不会
   被沿用；会话 id 未知/过期 → 404 `session_not_found`。
3. `tools/list` 返回 `governance.*` 查询/协作工具（与 B1 同名同实现，经 #110 的
   可注入主体解析器复用 `app.api.rest.operations`）以及目录中的上游工具
   （工具名、描述与入参 Schema 保持上游原名/原样）。
4. **读、预览与写确认（Issue #113）**：
   - 映射为上游 `read` 的工具按读调用执行（无人工门禁，见第 6 条）。
   - 写工具（非 `read` 工具）按入参 `confirm` 严格判定布尔值：缺省、`false`、
     `null` 为预览；`true` 为确认；其余取值 → 稳定工具错误 `confirm_flag_invalid`。
     - **预览调用**：映射为 `*.preview` 能力，按读形态逐调用建任务、**无人工门禁**，
       参数原样转发给上游（不自动重试）。
     - **确认调用（`confirm: true`）**：建立独立的 `governed_resource_access` 写
       任务；门禁只由已发布 `polset_nextcloud` 决定（`required_confirmation` /
       `required_approval`；上游 `confirm` 属性只是目录输入，不作为运行时门禁
       依据）。门禁未满足时**不转发任何内容**，返回 `isError=false` 的带内门禁
       文档（成功工具结果）：`status`（`awaiting_confirmation` /
       `awaiting_approval`）、`gate`（`confirmation` / `approval`）、`task_id`、
       `capability`、`tool_name`、`payload_hash`（`sha256:` 开头的 JCS SHA-256，
       覆盖工具名、全部参数含 `confirm`/`plan_state` 与任务执行载荷）、
       `confirmation_id`（审批门禁为 `null`）、`decision_path`（形如
       `/admin/governance/tasks/<task_id>`，确认门禁带
       `?confirmation_id=<confirmation_id>`）、`ttl_seconds`（剩余秒数）、
       `expires_at`（RFC 3339）、`next_step`；配置受信页面基址时另带
       `decision_url` 完整链接；存在同参终态前驱时带 `previous_attempt`
       （`task_id` / `state`）提示。确认须由请求人在受信页面经 Nextcloud 身份
       核验后提交（确认行绑定 web 渠道
       `{"channel": "web", "channel_identity_ref": "chan_nc_<binding_id>"}`，
       MCP 调用或其它渠道不能满足）；审批须由目录解析出的独立审批人提交。默认
       策略下 `delete`/`share`/`link`/`send` 类先确认、后独立审批（双门禁：先返回
       `awaiting_confirmation`，确认后再次调用返回 `awaiting_approval`；审批人
       无法解析时 fail closed 为 `task_approver_unresolved`）。
   - 门禁满足后，重复**同一**调用（工具与全部参数含 `confirm`、`plan_state`
     不变）才执行：找到对应 `queued` 任务，领取并分发，经 `recheck_execution`
     校验 Grant、payload 哈希、TTL、职责分离并一次性消费绑定确认后，才以
     `readonly=False` 转发且**只转发一次**（写调用不自动重试）。参数或
     `plan_state` 任何变化 → `payload_hash_mismatch`；同参任务在途 →
     `task_in_flight`；并发创建冲突 → `task_create_conflict`。等待期内重新调用
     复用未过期的 web 绑定确认（`ttl_seconds` 递减）；过期后为同一 payload 重铸
     新确认（新 `confirmation_id`），旧确认不可用。确认 TTL 默认 900 秒
     （`CONFIRMATION_TTL_SECONDS`，默认策略 `nc_write_confirm` 规则 `ttl_seconds`
     亦为 900），审批 TTL 默认 3600 秒（`APPROVAL_TTL_SECONDS`，审批类规则
     `ttl_seconds` 为 3600）。
   - 写入查重：同一员工、同一工具、除 `plan_state` 外参数相同的写入视为同一业务
     调用，直连与接力互相查重。结果未知时返回 `upstream_write_unverified`，不再
     转发，也不新建门禁。授权、确认与幂等键仍绑定含 `plan_state` 的完整载荷。
   - 上游对确认调用返回新计划（`structuredContent.requiresConfirmation: true`，
     零写入）时：旧任务记为失败 `upstream_plan_changed`，为返回的 `plan_state`
     开新任务，并在带内结果中附带 `plan_changed: true`、`plan_state`、`new_plan`、
     `note` 与新门禁文档。
   - 等待门禁的任务经 `governance.get_task` / `governance.get_result` 查询时，
     响应附带同形态的 `pending_gate` 文档。
5. 上游未对该用户发布的工具（含未授权模块，如 `logs`）→ `capability_not_granted`，
   不创建任务、不调用上游。工具参数中夹带身份/权责字段（`owner`、`approver`、
   `executor`、`principal_id`、`execution_mode` 等）→ `identity_unverified`；
   夹带 `resource_scope`/`connector_ids`/`data_classifications` 等范围字段 →
   `resource_scope_denied`（范围与预算只由服务端构造）。
6. 读调用与写工具预览调用各创建一个 `governed_resource_access` 任务（`single_use`
   Grant，`max_calls=1`、`max_runtime_seconds=60`，预算取匹配的已发布策略规则），
   经 `recheck_execution` 后在租约内转发；写确认调用同样逐调用建任务
   （`max_calls=1`、`max_runtime_seconds=300`，门禁满足后才执行，见第 4 条）。
   上游业务拒绝（HTTP 200 + `isError` / JSON-RPC error）按失败映射并带内返回；
   上游 401/403 的 `WWW-Authenticate` 挑战保留在 HTTP 响应上并剥离 `Set-Cookie`。

### 7.2 错误与限流

- 身份拒绝：统一 HTTP 401 + 固定挑战
  `WWW-Authenticate: Bearer resource_metadata="<配置的 metadata URL>", scope="mcp"`。
- 上游不可达/超时/上游 503：HTTP 503 `service_unavailable`（带 `Retry-After`）；
  转发超时映射任务 `timed_out`，其余转发失败映射 `failed`（不自动重试）。
  例外是已发出的确认写入，除能确认没有写入的错误外记为 `unknown`
  （见[写回执判定](../../operations/nextcloud-write-receipts.md)）。
- 失败计数/退避/封禁（按来源地址与来源+凭据指纹两把键）：超限返回 HTTP 429
  `rate_limited` 与 `Retry-After`。
- 调用预算：按已解析身份对上游工具调用做滑动窗口限额（读、预览、确认均计入，
  含等待门禁的重复调用），超限返回工具错误 `rate_limited`。
- 任务/审计中只记元数据：工具名、能力标识、`call_id`、`task_id` / `grant_id` /
  `decision_id`、连接器标识 `conn_nextcloud_mcp`、入参加盐哈希、结果稳定码、
  字节数/内容块计数与 `governed_bypass_possible` 标记；不含凭据、文件名、文件
  内容或用户数据字段值。

### 7.3 部署配置（非秘密，`AJAIMGR_*`；缺失或非法默认 fail closed，`AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL` 缺失/非法仅降级）

| 环境变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL` | 是 | 无 | 401 合成挑战里的 `resource_metadata` URL（例如 `<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource`）；缺失 → 本面请求 503 |
| `AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN` | 否 | `false` | 直连阻断尚未证明时为 `false`，任务与审计记录 `governed_bypass_possible=true`；#117 证据经运维确认后设为 `true` 清除标记 |
| `AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS` | 否 | `public,internal,confidential` | 连接器级 `resource_scope.data_classifications` 常量（逗号分隔，取值须为已知数据分类；`restricted` 不在初始常量内） |
| `AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS` | 否 | `120` | 每身份每窗口允许的上游工具调用数（读、预览、确认均计入；正整数） |
| `AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS` | 否 | `60` | 调用限额滑动窗口（秒） |
| `AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD` | 否 | `5` | 同一来源/凭据指纹的连续失败次数达到该值即封禁 |
| `AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS` | 否 | `1` | 未达封禁阈值前的指数退避基数（秒，`base * 2^(n-1)`） |
| `AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS` | 否 | `300` | 封禁时长（秒） |
| `AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL` | 否 | 无 | 带内门禁文档中完整受信页面链接（`decision_url`）的显式 `<agentmgr-host>` 基址；未设置时取 `AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI` 的源（合法回调路径剥离）；非法或两者皆未配置时仍返回相对 `decision_path`、省略 `decision_url`（不导致请求 503） |

上游 URL、超时、体量上限与回验缓存配置沿用 `AJAIMGR_NEXTCLOUD_*`（见
`app/integrations/nextcloud/__init__.py`）。`AJAIMGR_MCP_ALLOWED_HOSTS` 同时决定
B2 传输层允许的 `Host` / 派生 `Origin` 白名单（与 B1 共用同一传输安全配置）。
本面限流状态为进程内状态（多进程部署需前置共享限流）；重启后计数清零。
