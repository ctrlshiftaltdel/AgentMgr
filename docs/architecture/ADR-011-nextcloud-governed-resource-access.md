# ADR-011：Nextcloud 受治理资源接入（同源拦截、凭据透传、权限透传）

> [独立入口决策 ADR-012](ADR-012-independent-hub-entry.md)（#163）调整部署范围。统一客户端入口为 `https://<agentmgr-host>/mcp`。下文同源拓扑和同机要求仅适用于历史 B2 兼容方案，原 #117 上线指令暂停。保留逐调用治理与直连阻断要求，生产变更另行授权。

- 状态：Accepted（2026-12-19，所有者在 Epic #106「所有者确认（2026-12-19）」评论中确认本 ADR 全部开放问题；后续派发范围见 ADR-012）
- 日期：2026-12-19
- 代码基线：`origin/main` @ `594038d`（Issue #107 派发基线）
- 上游基线：Nextcloud 实例安装的第三方应用「MCP for Cloud」，安装版本 **1.4.0**（上游仓库 `sintax-tech/mcp-for-nextcloud`）；服务开关已启用（原「当前未启用」的记录已过时，见契约文档 U13；W3-38 §2、§4）
- 关联：Epic #106（所有者决策）、Issue #107、#108（真实环境只读 Spike）、#109–#119（Phase 1/2 实现）；[ADR-001](ADR-001-product-boundary.md)、[task-state-machine](task-state-machine.md)、[threat-model](../security/threat-model.md)、[runtime-adapter](../contracts/runtime-adapter.md)、[nextcloud-governed-resource 契约](../contracts/nextcloud-governed-resource.md)
- 证据标记约定：**【代码】**＝已由代码证实（`file:line`，基线 594038d）；**【上游】**＝已由上游文档证实（注明版本与出处）；**【部分】**＝部分证实；**【待 #108】**＝需真实环境验证，本期只冻结设计不声称事实；**【实测】**＝已由 #108 真实环境只读实测证实（出处标注 W3-38 报告章节，形如「W3-38 §3.10」）
- 修订记录：2026-12-19（Issue #122）——依据 #108 实测（PR #121，合并提交 `e0bbd43`；报告 `docs/research/W3-38-nextcloud-mcp-spike.md`）修订：§1 上游事实、§3.1（回验端点、拒绝形态、uid 形态、来源地址归因）、§3.2（逐请求重读授权、上游默认授权表）、§3.3（能力映射三件套、操作词汇两层来源、版本来源、`grantAnyOf` 规则建议）、§3.4/§3.5（预览/`confirm`/`plan_state` 语义升级为实测）、§3.7（受信页面认证实测事实）、§3.9（Origin/Host 实测、checkout 例外参数）、§3.10（刷新令牌、响应体量预算）、§3.11（残余风险）、§5（TH-31…TH-36 已合入威胁模型）、§8、§10（第 7 项关闭；新增第 8/9 项）。同日第二轮修订——依据 #123 补测（PR #125，合并提交 `804c2aa`；报告补测节，引用形如「W3-38 补测.2」）：§1 第 5 条（Bearer 已验证）、§3.1（回验路径按凭据类型分流、`verified_signed_token` 语义）、§3.2（凭据撤销即时生效）、§3.7（方案 B 端到端走通与连接记录代价）、§3.9（新增第 7 条转发响应头）、§3.10（默认签发刷新令牌、缓存与撤销关系、转发响应头）、§3.11（直连绕路凭据收窄）、§8、§10（第 8 项关闭；新增第 10、11 项）。ADR 状态仍为 Proposed
- 修订记录：2026-12-19（Issue #126）——所有者确认回填（结论以 Epic #106「所有者确认（2026-12-19）」评论为准）：状态 Proposed → Accepted；§3.1 第 2/4 条（统一回验路径、`verified_signed_token` 语义）、§3.3 第 5 条（`grantAnyOf` 能力命名）、§3.7（受信页面认证顺序 B → A → C 与方案 B 连接记录代价定稿）、§3.9 第 6 条与 §3.11 第 2/6 条（checkout 治理例外接受、试点凭据发放策略）、§4（门禁默认表照表发布）、§10（标题改为「所有者已确认的决定」，11 项逐项写入结论与出处；第 5 项无需决定，第 7/8 项分别由 #108 实测与 #123 补测关闭）。技术冻结点内容不变
- 修订记录：2026-12-27（Phase 3 · P3-1）——同步修订 §3.5 第 2 条与 §6.3：双门禁求值顺序升级为**策略版本驱动**（存量 `v1.x` 维持「先确认后审批」，新策略版本 `v2.x+` 启用「先审批后确认」；缺版本或策略失效一律 fail closed，禁止把审批前确认当作新版审批后最终确认）；同步说明新策略下自然过期安全重签与主动拒绝（T16）分离，以及状态机升至 `v1.1.0`（新增受控 `T74: queued → awaiting_confirmation`）

## 1. 背景

所有者已决定（Epic #106，2026-12-19）：任意支持 MCP 的客户端经 AgentMgr 操作企业 Nextcloud；拓扑采用**同源拦截**（Nextcloud 宿主的反向代理把 MCP 协议端点路由到 AgentMgr）；凭据**透传、不落库**；权限模型**采用 Nextcloud 中的权限并透传**；人工确认/审批通知走微信、决定动作在受信页面完成；测试阶段管理员手动绑定。AgentMgr 只叠加与用户无关的统一门禁，写在独立策略集 `polset_nextcloud`（数据而非代码），并且**只会收窄、永远不会比 Nextcloud 允许得更多**。

本 ADR 把这些决策落成可派发的冻结契约。它不写产品代码；Phase 1/2 的实现 Issue（#109–#119）在此之前的路径只是候选。

**已核实的现状（基线 `594038d`，全部【代码】）**：

- 客户端 MCP 面（B1）只有 8 个 `governance.*` 工具（`app/api/mcp/server.py:519-566`）；鉴权是内部共享令牌 + `X-Employee-Id` 头（`app/api/deps.py:57,94-138`；传输层 `_MCPBearerAuth` 在 `app/api/mcp/server.py:597-638`），默认仅回环 Host（`app/api/mcp/server.py:82-86,570-594`）；B1 只能提交 advisory 任务（`app/api/rest/operations.py:355-380`，`execution_mode` 缺省 `advisory`）。
- `recheck_execution`（`app/tasks/service.py:6783-6896`）是逐次调用的 PEP，要求任务已 `dispatched`/`running` 且持有 Grant（`app/tasks/service.py:6808-6848`）；当前没有任何生产调用方（仅测试引用）。
- `confirm_task`（`app/tasks/service.py:6288-6401`）、`record_approval`（`app/tasks/service.py:6486-6677`）只有测试在调用：没有任何界面或渠道能真正确认或审批。
- `satisfy_confirmation` / `consume_confirmation` 带 `channel` 参数（`app/tasks/service.py:6211,6412`）；确认绑定的 `channel_binding.channel` 允许 `mcp` / `rest` / `web` / `wechat` / `other`（`app/governance/pdp.py:432`），跨渠道消费默认拒绝（`app/tasks/service.py:6266-6273,6454-6461`）。
- 审批人由目录解析：请求人的经理，其次同公司持管理/财务/行政角色的员工；解析不到即 fail closed（`_approver_is_independent` / `record_approval` 的配置审批人一致性检查在 `app/tasks/service.py:6532-6549`）。
- 身份绑定：`employee_channel_bindings` + `resolve_principal(channel_type, external_user_id)`（`app/identity/channel_routing.py:282-364`）；后台绑定页的 `channel_type` 是自由字符串（`app/identity/models.py:135`，`Text` 列、无枚举约束）。
- 后台登录是过渡方案：共享内部令牌 + 自报员工号（`app/api/admin_auth.py:184-211`），模块文档写明生产必须接入公司账号体系（`app/api/admin_auth.py:39-41`）。
- 策略没有种子或 CLI：只能经服务层 `create_draft` + `publish` 发布（`app/governance/policies.py:857-976`），发布要求 `identity/manage/company` 管理权限（`app/governance/principal.py:100-121`）。
- 状态机已定义 B2 Governed Resource Access：能力须 `verified`，部署必须证明直连被阻断，否则记录 `governed_bypass_possible`（`docs/architecture/task-state-machine.md:50`）。
- Outbox 与通知只有服务层（`enqueue_event` / `claim_batch` / `process_event`、`notifications` 表，`app/workflow/service.py:132-249`）；`claim_batch` 没有任何生产调用方，即**没有后台投递循环**。
- 身份拒绝审计已有 HMAC 加盐哈希、写放大去重与对外不可区分文案的先例（`app/identity/channel_routing.py:105,123,150-258`）。
- 审计白名单与「无审计不执行」的先例在 PEP 网关（`app/security/gateway.py:110-124,795-799`）。

**上游事实（全部【上游】，出处＝安装版本 1.4.0 的 README 与源码注释，以及派发时从外部读取的公开元数据文档；升级时必须逐条复核）**：

1. 自带 OAuth 2.1（PKCE S256、仅公共客户端、访问令牌受众绑定 MCP 端点）。
2. 支持 Basic 与应用密码两种认证。
3. 有连接资格（connection eligibility）、用户/组模块授权 `<module>.<operation>`、资源范围、系统标签排除。
4. 所有非 `read` 操作发布时带 `confirm` 属性；不带 `confirm` 的调用是**预览**，部分工具还要求回传 `plan_state`。
5. 服务开关已启用（原「未启用」记录过时；【实测】W3-38 §4：#108 探测全部走通）；连接资格（`tools/list` 按账号授权过滤，`mcp_guide` 明示 grants 已应用）、授权键封闭词汇（`GrantCatalog::CATALOG`）、`confirm`/`plan_state` 载荷形状、OAuth 元数据端点形状均已实测证实（【实测】W3-38 §3.2、§3.3、§3.8、§3.10、§3.11）。Bearer 凭据的端到端可用性与身份解析已由 #123 补测验证（【实测】W3-38 补测.2；能力目录与凭据类型无关）。仍开放：应用密码与账号口令在 Basic 上的差异（W3-38 §5）。

## 2. 决策总览

```text
任意 MCP 客户端
   │  MCP + 用户自己的 Nextcloud 凭据（OAuth bearer 或 Basic/应用密码）
   ▼
<nextcloud-url>/apps/mcp/      Nextcloud 宿主反向代理：协议端点 → AgentMgr（同源拦截）
   ▼
AgentMgr B2 治理面：上游工具原名透传 + governance.* 查询面
   凭据校验（上游回验）→ 身份（绑定表 → GovernancePrincipal）→ 目录（上游已发布工具）
   → PDP（polset_nextcloud）→ 计划（governed 任务 + payload 哈希）
   → 门禁（确认/审批：带内 + 微信通知 + 受信页面决定）
   → 分发（Grant + start_attempt + recheck_execution）→ 受控转发（原凭据，不落库）
   → 反馈（结果 + 审计元数据）
   │  AgentMgr → 上游：非拦截路径（内部直连），原凭据透传
   ▼
Nextcloud「MCP for Cloud」1.4.0：连接资格 / 组授权 / 资源范围 / 系统标签排除 / 原生 ACL 照常生效
```

B2 是 ADR-001 §2.3 的独立信任边界：**不复用** B1 的内部令牌适配器（`_MCPBearerAuth` / `get_principal`），否则违反「跨边界不共享管理员令牌」（TH-15）。B2 用 Nextcloud 凭据本身完成认证，产出与现有同一形状的 `GovernancePrincipal`（`app/governance/principal.py:143-198`）。

**`governance.*` 查询工具在 B2 上的复用方式**【代码】：现有 8 个 `governance.*` 工具实现经 `_run()` 直接调用 B1 的 `resolve_actor_from_headers`（`app/api/mcp/server.py:294-322`），B2 不能原样挂载。冻结的复用方式是**把主体解析做成可注入**：将 `_run(ctx, operation, call)` 的"从请求头解析 `TrustedActor`"步骤改为注入的解析器接口（B1 注入现有头部解析器，行为不变；B2 注入 Nextcloud 凭据回验 + 绑定解析的实现），`app.api.rest.operations` 的 8 个操作函数**零改动**地服务两个面——规则只写一次，不存在第二份权限/所有权/PDP 复制品。改动落点：`app/api/mcp/server.py` 的解析步骤参数化（#110 的「仅鉴权适配点」路径，须与 #92 的在途改动协调）与新的 B2 注册模块（#112）。若参数化改造被 #92 阻塞，备选是在 B2 模块内重新注册同名工具、委托调用同一批 `operations` 函数（成本：注册代码重复一份；规则本身不重复）——两种方式都不复制业务规则。

## 3. 冻结点

### 3.1 身份来源

**决策**：

1. 客户端每个请求携带用户自己的 Nextcloud 凭据。OAuth bearer 令牌由上游应用自有的验证器校验并绑定 MCP `resource` 受众；Basic/会话身份由 Nextcloud 核心解析。【实测】Basic（账号口令）对 OCS/`initialize`/`tools/list` 全通（200）；无凭据与无效 Bearer 均 401 且带 RFC 9728 `resource_metadata` 挑战（`scope="mcp"`）（W3-38 §3.1）。**Bearer 已端到端验证**：`initialize`/`notifications/initialized`/`tools/list`/只读工具调用全部可用；工具面一致（102 个工具、44 个只读）；响应体量与 Master 复测的 Basic 结果相同，与 W3-38 §3 首轮数字最多相差 2 字节（W3-38 补测.2）；能力目录与凭据类型无关。应用密码与账号口令在 Basic 上的差异仍未实测。
2. AgentMgr **逐请求**用原凭据向上游回验（不是本地验签）：得到 `uid` 与连接资格事实。回验失败即拒绝。**回验路径按凭据类型区分【实测，W3-38 §3.2、补测.2】**：**Basic** 可用 OCS `cloud/user`（一次请求同时返回 `data.id`、`enabled`、组数等回验事实），或任意已认证响应的核心 `X-User-Id` 头；**Bearer 只能用 MCP 端点响应的 `X-User-Id`**——OCS `cloud/user` 带 Bearer 返回 401（OCS 997「Current user is not logged in」），且访问令牌是不透明串、不能本地解析。`X-User-Id` 是 Nextcloud 核心为已认证响应统一附加的行为，**属核心实现细节而非上游应用契约**（W3-38 §3.2；Bearer 下核心仍附加该头，W3-38 补测.2）。**统一回验路径（已确认：2026-12-19 所有者按 Epic #106 确认表第 11 项采纳，§10 第 11 项）**：两类凭据统一用一次轻量 MCP 调用取 uid（`mcp_status` 实测 95 字节或 `initialize` 1428 字节）——写操作必须在转发前完成身份确认，读操作为了审计与限流也需要。**回验成功判据必须解析 MCP 结果层**：上游把业务拒绝（无权模块/不存在路径/未知工具）表达为 **HTTP 200 + `isError` / JSON-RPC error**，只有认证失败才用 HTTP 401（【实测】W3-38 §3.7），不能只看 HTTP 状态码。上游不可达时 fail closed（503 语义），绝不降级放行——与内部令牌的 fail-closed 模型一致（`app/api/deps.py:115-118`）；503 的具体语义（`PolicyUnavailable` → 503 + `Retry-After: 1`）**源码吻合，未实测**（需上游策略不可用才触发，超出只读边界；W3-38 §4）。
3. `uid` → 治理主体：以 `(channel_type="nextcloud", external_user_id=<uid>)` 复合键查 `employee_channel_bindings`（`app/identity/channel_routing.py:306-311`），要求恰好一条、`status='active'`、`verified_at` 非空、员工 `active`、公司匹配；任一不满足即拒绝，对外文案不可区分（`app/identity/channel_routing.py:105,316-364`）。**uid 形态【实测，W3-38 §3.2】**：OCS `data.id` 与核心 `X-User-Id` 均等于登录名（小写字符串）；大小写变体行为未测（不在只读边界内做失败探测），绑定匹配按**精确匹配**处理并记审计。绑定由管理员在现有后台绑定页创建并核验（Epic 第 5 项）。
4. 通过后经 `resolve_employee_principal` 产出 `GovernancePrincipal`（`app/governance/principal.py:242-299`）。`identity_assurance` 取冻结枚举内的值（`app/governance/principal.py:49-51`）：OAuth bearer 回验成功 → `verified_signed_token`；Basic/应用密码回验成功 → `verified_session`。**不新增枚举值**（受冻结契约约束，`docs/contracts/governance-decision.schema.json`）。**`verified_signed_token` 在本接入中的语义【实测，W3-38 补测.2】**：上游访问令牌是不透明串（52 字符，非 JWT；令牌响应无 ID 令牌），AgentMgr **不做任何签名验证**——身份完全来自上游回验响应（`X-User-Id`）。因此该值在这里只表示「**经上游回验的持有令牌**」，不包含「已验证令牌签名」这层含义。枚举映射保持冻结不变；该语义已由所有者确认接受（2026-12-19，Epic #106 确认表第 10 项；§10 第 10 项）。
5. 拒绝语义：对外单一稳定错误码 + 单一文案（沿用 `REJECTION_MESSAGE` 模式，`app/identity/channel_routing.py:105`），具体原因只进审计 `details`；同一身份的重复拒绝在 60 秒窗口内去重（`app/identity/channel_routing.py:123,213-258`）。身份标识只记加盐 HMAC 哈希（§3.10）。
6. **回验不被用作暴力破解中继**（TH-36）：B2 面必须按来源与身份哈希限流（失败计数、退避、封禁）——这是第一道防线，不依赖上游节流兜底；回验失败**不重试**（当次请求直接拒绝，由客户端自行决定是否换凭据重来）。**来源地址归因【实测，W3-38 §3.13】**：上游核心节流器按「受信代理校正后的客户端 IP/子网」归因（仅当 `REMOTE_ADDR ∈ trusted_proxies` 才按 `forwarded_for_headers` 读转发链）。因此：(a) AgentMgr 转发时必须**追加（不得覆盖）**真实客户端地址到 `X-Forwarded-For`——覆盖会丢弃转发链，使上游把所有失败归因到 AgentMgr 出口地址，一次口令爆破会连坐全部用户；(b) 从上游回溯的代理链（宿主 nginx → AgentMgr）必须全部在 `trusted_proxies` 内；(c) 宿主 nginx 的 `proxy_set_header X-Forwarded-For $remote_addr` 指令**所属站点块**的核查列入 #116 的部署验收（若该指令位于 AgentMgr 流量经过的站点块，会丢弃到达 nginx 之前的转发链）；(d) 上游 OAuth 令牌端点有显式节流（`BruteForceProtection`），Basic 失败归核心会话处理。负向测试见 [threat-model.md](../security/threat-model.md) TH-36。

**证据**：【代码】第 3/5 条（file:line 如上）；【上游】第 1 条的认证路径分工（1.4.0 源码，W3-38 §3.1）；【实测】回验路径（Basic/Bearer 分流）、`X-User-Id`、拒绝形态、uid 形态与归因机制（W3-38 §3.2、§3.7、§3.13、补测.2）；Bearer 端到端可用性与撤销形态已验证（W3-38 补测.2）。

### 3.2 权限透传

**决策**：

1. 「谁能对哪个模块、操作、资源做什么」的**唯一来源是 Nextcloud**：上游应用的用户/组模块授权（`<module>.<operation>`）、资源范围、系统标签排除与原生 ACL。【上游 1.4.0】AgentMgr 不镜像、不同步、不维护第二份权限矩阵。
2. 「上游已发布」是唯一的能力事实：AgentMgr 在会话建立时用回验后的凭据调用上游 `tools/list`，**只有上游对该用户发布的工具才进入 AgentMgr 目录**；上游未发布的工具，AgentMgr 直接以稳定错误码拒绝（`capability_not_granted` 语义），不进入 PDP。已发布才进入 `polset_nextcloud` 的评估（PDP 规则未命中同样拒绝，`app/governance/pdp.py:1482-1484`）。**【实测】**`tools/list` 确按账号授权过滤（`mcp_guide` 明示 grants 与停用应用已应用；测试账号 102 个工具对应 12 个授权模块，W3-38 §2、§3.10），且上游**每次请求重读授权**（源码 `ToolRegistry` 逐请求重读，W3-38 §4）——上游撤销在上游侧即时生效；AgentMgr 目录在会话内的不回溯性见第 3 条。**上游默认授权表【实测，W3-38 §3.10】**：`read` 除 `logs.read` 外默认 Allow；全部写操作与 `_system.eligible` 默认 Deny；组授予只 Allow、个人覆盖可 Allow/Deny；LDAP 等非 Database 后端的组**不可**授予权限。该默认表是 #111 生成 `polset_nextcloud` v1.0.0 的输入。
3. AgentMgr 叠加的门禁与用户无关（§4），因此**收窄不变式**成立：AgentMgr 的任何 allow 都以上游 allow 为前提。**上游撤销的感知时点**：PEP 的每次重验针对的是 AgentMgr 侧的策略版本与决策/Grant 绑定（`app/governance/pep.py:538-608`），它不知道上游撤销；上游撤销的实际生效路径是「转发被上游拒绝（401/403 语义）」＋「目录在下次重建（下会话）时不再包含该工具」。目录内未失效的旧目录条目在一个会话内不回溯生效。**凭据撤销即时生效【实测，W3-38 补测.2】**：上游逐请求验证令牌，撤销后同一令牌立即 401（挑战带 `error="invalid_token"`），AgentMgr 无需自行维护撤销状态。
4. 上游授权失败（401/403 语义）按 §3.1 拒绝语义处理，不得转换为「无门禁放行」。
5. **`resource_scope` 与数据分类的来源（服务端构造，客户端不可提供）**：`validate_resource_scope(require_concrete=True)` 要求至少一个资源或连接器、且至少一个数据分类（`app/governance/policies.py:688-786`）；`scope_is_subset` 要求数据分类是规则允许集合的子集（`app/governance/policies.py:797-823`）。透传模型下 AgentMgr **没有** Nextcloud 资源的数据分类事实，客户端又不能提供权威字段（`reject_client_asserted_identity`，`app/governance/principal.py:201-214`）。冻结：B2 在**服务端**构造**连接器级范围**——`scope_type="connector"`、`connector_ids=["conn_nextcloud_mcp"]`、`data_classifications` 取**连接器的部署配置常量**（建议初始 `["public","internal","confidential"]`；`restricted` 不在本期常量内：凡是按上游策略属于受限类的资源，其可见性由上游的资源范围与系统标签排除保证，AgentMgr 不伪造自己没有的分类事实；所有者可在部署配置中收紧该常量）。**不做逐资源 `res_*` 枚举**：现有范围模型是集合成员判断、不支持路径前缀，资源级收窄由上游资源范围负责；具体上游资源标识只作为**审计元数据**记录（§3.10），不进入 `resource_scope.resource_ids`（新建文件在调用前没有稳定 id，任何"逐资源先注册"的设计都会把授权变成可绕过的两段式）。

**证据**：【上游】第 3 条（1.4.0 README）；【代码】PDP/PEP 的既有拒绝与版本绑定机制（file:line 如上）；【实测】按用户过滤、逐请求重读授权与上游默认授权表（W3-38 §2、§3.10、§4）。上游无会话状态（`initialize` 不返回 `Mcp-Session-Id`，W3-38 §2），「目录缓存」即每会话重建。

### 3.3 能力命名

**决策**：

1. AgentMgr 能力标识固定为 `nextcloud.<definition.module>.<definition.operation>@x.y.z`，匹配既有冻结模式 `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*@[0-9]+\.[0-9]+\.[0-9]+$`（`app/governance/policies.py:71-73`）。**事实基础**【上游 1.4.0】：上游的**权限键**是 `<module>.<operation>` 形式（如 `files.read`、`mail.send`），但**工具名**是下划线风格（README 中的 `routines_create_meeting`、`files_image_view`、`mcp_status`、`mcp_guide` 等）；工具定义内部携带 `module` / `operation` 字段（源码 WriteGate 读取 `$definition['operation']`）。因此**能力名的来源是工具定义的 `module` / `operation` 字段，不是工具名**；客户端可见的工具 `name` **原样透传**（原名透传原则，Epic 架构摘要）并记入目录与审计。能力名 ≠ 工具名是本 ADR 的冻结事实。**操作词汇有两层来源【实测，W3-38 §3.10】**：(a) **授权键**（管理员可授予的 `<module>.<operation>` 权限键）是**封闭集合**——`GrantCatalog::CATALOG`（v1.4.0，模块作者文档指明其为唯一词汇来源；逐模块清单见 W3-38 §3.10，含 `mail.messages`、`files.tags` 等非动词键）；(b) 工具定义的 `operation` 字段取值**非穷举**——v1.4.0 全部模块定义源码提取已见约 20 个值（构造函数文档只写「`read`，或它执行的写」，不构成封闭枚举；升级上游时须重新提取）。
2. 版本段 `x.y.z`＝**上游应用自身的语义化版本**（本基线为 `1.4.0`）。来源是目录生成时观察到的上游版本；目录条目记录 `observed_at` 与版本来源 `upstream_self_reported`，只有管理员核实过的版本才能标 `operator_verified`（沿用 runtime-adapter §2.1/§2.2 的版本来源语义，`docs/contracts/runtime-adapter.md:54-72`）。**版本的可观测来源有两处【实测，W3-38 §3.3】**：`initialize.serverInfo.version` 与 `server/discover` 结果的 `_meta["io.modelcontextprotocol/serverInfo"]`（实测二者 name/version 一致）；`tools/list` 条目不带版本。`annotations.readOnlyHint` 是由 operation 派生的值（`readOnlyHint ⟺ operation==read`），只作目录生成的**初筛**信号，不是权威来源（W3-38 §3.10）。
3. 上游升级后新版本产生**新的能力标识**；旧版本目录条目停用（不删除，保持审计可读）。策略规则可用 `@*` 通配或钉住版本（`capability_matches` 支持，`app/governance/policies.py:324-336`）；Grant 的 `tool_contract_version` 逐调用重验（`app/governance/pep.py:598-608`），上游版本漂移使旧 Grant 失效（TH-32）。
4. 预览与确认是**两个能力**（§3.5）：`nextcloud.<module>.<operation>.preview@x.y.z`（无门禁读类）与 `nextcloud.<module>.<operation>@x.y.z`（受门禁写类），映射自同一上游工具的 `confirm` 属性两种调用形态。【实测】`confirm` 是 boolean 入参、**永不 `required`**；58 个非 `read` 工具全部携带（W3-38 §3.3）。
5. **能力映射来源（已冻结；§10 第 7 项已由 #108 实测关闭）**【实测，W3-38 §3.3、§3.10】：`tools/list` 条目**不携带** `module`/`operation`/`version`/`_meta`（顶层键恰为 `annotations`/`description`/`inputSchema`/`name`/`title`；上游源码注释明言 grant 的 module、operation「留在服务端给 guide」）。映射来源冻结为**三件套**：(a) **按上游版本钉住的离线静态映射**（来源＝上游 README 工具表 + 工具定义源码 + `GrantCatalog::CATALOG`）；(b) **会话建立时用 `tools/list` 工具名做一致性校验**；(c) 用 `mcp_guide` 对抽查工具逐个核对（单工具文本含 `Module: … Grant operation: …` 行，102 个工具可全量枚举）。**「名称前缀推断」备选废弃**，反例：模块 `people` 的唯一工具是 `users_search`（前缀 `users`），按前缀推断会把它归进一个并不存在的 `users` 模块（W3-38 §2、§3.10）。**`grantAnyOf` 工具的能力命名规则（已确认：2026-12-19 所有者按 Epic #106 确认表第 9 项采纳，§10 第 9 项）**：一个工具一个能力，取工具定义的单值 `operation`（如 `files_share` → `nextcloud.files.share@1.4.0`）；`files_share`/`files_unshare` 定义恒为 `operation: 'share'` + `grantAnyOf: ['share','link']`，实际消费的授权键按入参解析（共享给个人/组 → `files.share`，创建公开链接 → `files.link`）并**记入审计元数据**（§3.10 第 4 条）；门禁类别按 `operation` 映射，`share` 与 `link` 在 §4 同属审批类，此例不受影响；#111 建目录时不得把 `grantAnyOf` 工具拆成多个能力名（已确认按单能力方案，不按授权键拆分——Epic #106 确认表第 9 项）。

**证据**：【代码】能力模式与匹配（file:line 如上）；【上游】权限键 `<module>.<operation>`、下划线风格工具名、定义内 `module`/`operation` 字段（1.4.0 README 与源码注释 WriteGate）；【实测】字段不可见、映射三件套、操作词汇两层来源、`grantAnyOf` 行为（W3-38 §2、§3.3、§3.10）。

### 3.4 生命周期映射

**决策**：

1. **读操作不使用长寿命「会话任务」。重新论证后的替代形态：逐调用 governed 任务。** Epic 措辞「读操作＝无门禁、受会话预算约束」若落成"每会话一个长寿命读任务"，与既有预算/租约模型直接冲突：【代码】`start_attempt` 强制要求持有带 fencing token 的租约（`app/tasks/service.py:2966-3005`，`DEFAULT_LEASE_SECONDS = 300` 在 `:151`）；运行预算按**尝试开启至今的墙钟时间**累计——开放尝试的空闲时间同样计费（`_assert_task_budget` → `_attempt_runtime_elapsed`，`app/tasks/service.py:491-523,550-609`）；策略规则的 `max_runtime_seconds` 缺省 300（`app/governance/policies.py:530-541`）。三者叠加的后果：空闲超过 300 秒的会话任务，其租约会被恢复 Worker 按失联处理（`recover_expired_leases`，`app/tasks/worker.py:389`起），任务进入 `unknown` 并撤销 Grant；即便续租，墙钟预算也会在用户读与读之间的空闲中被耗尽。长寿命会话任务需要后台心跳续租与"空闲不计费"两项不存在的新机制，且语义上把"预算"从工作量变成了挂钟时长。
   **冻结形态**：读调用（含 `*.preview` 调用）**逐调用**创建 `governed_resource_access` 任务（无人工门禁，PDP 按读/预览规则放行），Grant 为 `single_use`、`max_calls=1`、`max_runtime_seconds=60`（显式设置，覆盖一次上游转发）、`ttl_seconds=300`（`max_runtime_seconds ≤ ttl_seconds` 的策略校验，`app/governance/policies.py:530-541`）。租约只覆盖"受理转发→上游返回"的几十秒窗口，不存在空闲计费与租约失效问题。「会话预算」的诚实落点是 **B2 面按身份哈希的限流**（与 TH-36 同一机制：每身份每窗口读调用上限、超限退避），而不是某个长寿命任务的内部计数器；任务级预算由策略规则承担（§4）。逐调用任务的行数开销（任务+决策+Grant+事件）在试点量级（20–100 人、交互式 MCP）可接受；被拒备选及取舍见 §7。
2. **写操作**（上游非 `read`，带 `confirm`）：单次 `governed_resource_access` 任务。预览调用按读形态逐调用建任务（无门禁）；确认调用有自己的 governed 任务 + 门禁（§3.5）+ `recheck_execution`。Grant 为 `single_use`（默认即单次，`app/governance/grants.py:393`；有确认引用时强制单次，`app/governance/grants.py:535-540`），`recheck_execution` 在转发前消费确认与调用次数（`app/tasks/service.py:6885-6895`）。【实测，W3-38 §3.3、§3.8】上游在确认调用时若状态已变化，不写任何东西并返回**新 plan**（`PlanChanged` 语义）——payload 哈希覆盖全部入参（§3.5 第 3 条），入参（含 `plan_state`）任何变化即哈希失配拒绝，与上游行为吻合。
3. **任务角色与执行事实的产生者**【代码】：B1 的既有提交把 requester/owner/assignee/executor 全部置为解析出的同一主体（`app/api/rest/operations.py:372-385`）。冻结：B2 的读任务与写任务同样取 **requester = accountable owner = assignee = executor = 已解析的同一主体**（`person`；闭集先例 `app/tasks/intake.py:165-181,476-489`——客户端不能命名任何角色）；审批类任务的 approver＝目录解析（§3.4 第 6 条）。`start_attempt` / `mark_running` / `record_attempt_result` / `complete_task` 的操作者都是 **B2 执行器以该主体身份调用**——它就是绑定的 executor，`_require_execution_producer` 通过（`app/tasks/service.py:288-317`）；`complete_task` 的自证拒绝仅针对 `principal_type != "person"` 的执行者（`app/tasks/service.py:3956-3964`），人员主体不受影响，且仍须通过结构化证据验证与 `_assert_completion_authority`（`app/tasks/service.py:3967`）。`boundary = b2_pep` 的落点：当前核心服务不盖章，状态机文档要求每个 `execution.*` 事件携带 `boundary`（`docs/architecture/task-state-machine.md:65`）。实现上需要**对 `app/tasks/service.py` 做一处最小改动**：`_perform_transition` 虽有 `extra` 参数（`app/tasks/service.py:851-864`），但 `start_attempt` / `mark_running` / `record_attempt_result` 都没有把它对外暴露（`start_attempt` 内部写死 `extra={"attempt": …, "worker_id": …}`，`app/tasks/service.py:3117-3129`），B2 无法不经改动地传入 `boundary`。冻结要求：给这三个函数增加 `boundary` 透传（默认行为不变），B2 调用时传 `boundary="b2_pep"`，写入任务事件与审计 details。这是 **#112 的实现要求**；#112 的收窄路径已包含 `app/tasks/service.py`（仅确需最小改动、PR 逐处说明），该改动即属此列。
4. **B2 边界事件的时点**（`docs/architecture/task-state-machine.md:53-59,97,104-109`）：`dispatch.accepted`（T23，`app/tasks/service.py:2966-3130`，绑定 `exec_*` 句柄，`3018-3023`）在 B2 执行器**接受该次受控转发请求**时写入；`execution.started` 在上游受理并开始处理时写入（`mark_running`，`app/tasks/service.py:3188-3235`）；`execution.completed` 在上游返回结果、进入 `verifying` 时写入（`record_attempt_result(outcome="completed")`，`app/tasks/service.py:3327-3341`）；`execution.failed`/`timed_out`/`lost`/`stopped` 按上游事实映射（`app/tasks/service.py:3304-3354`）。产生者固定为 B2 PEP/执行器（`b2_pep`），不是客户端、不是 Runtime Adapter。
5. **B2 执行器的租约协议**【代码】：每任务一次——(a) **按任务 id 领取租约**：新增 `claim_specific_task(task_id, *, worker_id, execution_mode="governed_resource_access", lease_seconds=缺省 300)`（落点 `app/tasks/worker.py`，#112/#113 实现）。**为什么不是现有原语**：`claim_task` 是"领取优先级最高的下一个可受理任务"（`app/tasks/worker.py:161-315`：`Task.state == "queued"` 全队列扫描 + 模式过滤 + `SKIP LOCKED` + 公平排序 + owner 状态复核/升级 + 运行预算升级），**没有按任务 id 领取的参数**——B2 执行器要执行的是**自己刚创建的那一个任务**，用它会把队列里更早的同类任务（例如另一个用户已确认、尚未重试的写任务）租给 B2，而 B2 自己的任务没有租约、`start_attempt` 的 `_assert_lease`（`app/tasks/service.py:2824-2876`）直接失败；`acquire_recovery_lease`（`app/tasks/service.py:2878-2965`）则明确排除 `queued` 任务且要求受信服务/身份管理员主体，语义是崩溃恢复，不是同步领取。给 `claim_task` 加 `task_id` 过滤会把"队列公平领取"与"同步自执行领取"两种契约塞进同一函数、模糊其守卫语义（owner 升级、依赖检查、预算升级是否还适用），因此选择**新增独立入口**，复用同一套 TaskLease / fencing-token 签发逻辑（取该任务历史最大 fencing token + 1；存在已过期的未释放租约则先释放再签发更高 token）。**并发语义冻结**：任务行 `FOR UPDATE` 加载；只允许领取 `state="queued"` 的任务，否则 `task_invalid_transition` 拒绝——已 `dispatched` 且有活租约 → 拒绝（`task_lease_active` 语义）；已 `dispatched` 但租约过期 → **不静默重租**，拒绝并交由恢复路径（`acquire_recovery_lease` + `recover_expired_leases`）处理；同一 B2 worker 释放后再次领取自己的任务 → 允许，签发更高 fencing token；与轮询 Worker 抢同一行 → 行锁串行化，输者看到活租约即拒绝，fencing token 单调递增保证 stale token 永远写不进执行事实；领取时复核 owner 状态与 `execution_mode` 匹配（不代为升级，非 active 即拒绝）。(b) `start_attempt(worker_id, fencing_token, execution_ref="exec_*")`（T23）；(c) 上游转发在租约窗口内完成；仅当单次上游调用的预期时长可能超过租约窗口一半时才 `renew_lease`（`app/tasks/worker.py:320-355`；过期租约不可续，只能恢复）；(d) 结果写入后任务收口，`release_lease` 幂等释放（`app/tasks/worker.py:362-387`）。**与恢复 Worker 的并发**：租约使 B2 成为每任务唯一写者；`recover_expired_leases`（`app/tasks/worker.py:389`起）只处理租约已过期的任务——B2 进程在调用中途崩溃时，该任务按 `execution.lost → unknown` 失联处理并撤销 Grant（`execution_evidence_lost`），B2 不得以过期 fencing token 写任何执行事实（`renew_lease`/`release_lease` 均拒绝 stale token）。**任务级 `max_runtime_seconds` / `max_calls` / `max_cost_units` 由 B2 在 `submit_task` 时按匹配的已发布策略规则显式设置**（客户端不可设置；任务预算随后仍被决策钳制，`_clamp_budget`，`app/tasks/service.py:393-489`），不依赖缺省值。
6. **审批人解析的共享落点**：审批类任务的 approver 解析复用现有目录规则（请求人经理 → 同公司持管理/财务/行政角色的 active 员工；请求人必被排除；解析不到返回 `None` 并 fail closed）。现有实现是 B1 应用层私有函数 `_resolve_approver`（`app/api/rest/operations.py:196-240`，输入 `TrustedActor`）。冻结：把它提取为**共享目录解析模块**（建议 `app/identity/approver_resolution.py`，输入 employee/company 事实、输出 `GovernancePrincipal | None`），B1 `operations.py` 改为调用共享模块，B2 执行器同样调用——`record_approval` 的人员主体与配置审批人一致性检查（`app/tasks/service.py:6532-6549`）不变。路径影响记录在 PR 正文 #113 行。

**证据**：【代码】全部（file:line 如上）。B2 执行器是新建组件（#113，落点 `app/tasks/connectors/nextcloud.py`，见 PR 正文收窄表）；本条冻结的是它**必须**复用的既有函数、预算语义与时序，不是新机制。

### 3.5 门禁组合

**决策**：

1. **上游预览 / `confirm` / `plan_state` 的语义**【实测，W3-38 §3.3、§3.8；原「上游文档说明」升级为实测】：非 `read` 工具不带 `confirm` 的调用是预览（无副作用——实测恰好一次 `files_mkdir` 预览，只读核对确认零副作用）；带 `confirm` 才执行；**预览信封恒带 `requiresConfirmation: true`**；`confirm` **永不 `required`**；`plan_state` 是**不透明字符串**（README v1.4.0 说明其本质是对预览缓存身份的 HMAC；值形态本身部分验证），仅 **27 个工具**的入参要求回传；确认调用时状态已变化则上游返回新 plan（§3.4 第 2 条）。**AgentMgr 的门禁永远加在确认调用上**；预览调用只需 PDP allow（按 `*.preview` 能力，读类规则）。禁止在门禁未满足时转发任何带 `confirm` 的调用。
2. **与 AgentMgr 确认/审批的组合规则（策略版本驱动，P3-1 修订）**：门禁来源只有已发布的 `polset_nextcloud` 策略文档（数据，`required_confirmation` / `required_approval`，`app/governance/policies.py`）；上游 `confirm` 属性只是**目录生成的输入信号**（决定一个工具是否拆出 `*.preview` 能力），不是运行时门禁依据（TH-35：上游版本漂移可能改变 confirm 语义）。双门禁组合求值顺序改为**由策略版本驱动**（`dual_gate_order`）：
   - 存量策略版本（`v1.x`，缺省 `confirm_then_approve`）维持「先确认后审批」（`evaluated → awaiting_confirmation → evaluated → awaiting_approval → evaluated → queued`）；
   - 新策略版本（`v2.x+`，默认 `approve_then_confirm`）启用「先审批后确认」（`evaluated → awaiting_approval → evaluated → awaiting_confirmation → evaluated → queued`），使审批先裁决边界、再由受影响用户对最终 payload 做最终确认；策略回滚时显式继承目标版本的有效门禁顺序，不因版本号递增而静默切换；
   - **Fail-closed 与防混淆**：任务缺少有效策略版本或策略已撤销/不可解析时一律拒绝（`policy_version_invalid`）；在 `approve_then_confirm` 模式下，PDP 与 Grant 签发/消费双层均拒绝把早于审批决定时间（`confirmation.satisfied_at < approval.decided_at`）的旧确认当作新版审批后最终确认；
   - **自然过期重签 vs 主动拒绝**：新策略下确认自然过期允许安全重签（`reissue_confirmation`，不误触发 T16 `deny`、不延长审批 TTL、不重置预算/截止时间、并发重签至多 1 条有效确认、重签后须重跑 PDP 签发新 Grant；若任务已入 `queued` 则经状态机 `v1.1.0` 受控 `T74` 同事务置 `task.grant_status='revoked'`、失效旧租约与旧确认并复核审批有效）；用户主动拒绝仍走 T16（`confirmation.rejected → denied`）；已消费、已派发或发送状态不明的确认禁止回退重签（转对账）。`delete`/`share`/`link`/`send` 类按 §4 可同时要求确认与审批。
3. **payload 哈希覆盖**：RFC 8785 JCS 规范化 SHA-256（`app/governance/policies.py:209-255`）。确认/审批绑定的 payload 哈希覆盖**完整上游调用参数对象**：工具名、全部参数（含目标资源引用）、`confirm` 标志与 `plan_state` 回传值，再叠加任务 `execution_payload`（goal、resource_scope、requested_capabilities、execution_mode，`app/tasks/service.py:1838-1848`）。确认创建后参数或 `plan_state` 任何变化 → `payload_hash_mismatch` 拒绝并 `confirmation.rejected`（`app/tasks/service.py:6255-6265,6327-6352`）；一次性消费防重放（`app/governance/grants.py:967`；`app/tasks/service.py:6424-6432`）。
4. 确认人资格：requester 或 accountable owner（`_confirmer_authorized`，`app/tasks/service.py:6180-6184`）；审批人独立且必须等于目录解析出的配置审批人（`app/tasks/service.py:6532-6549`）。默认审批人解析沿用现有目录规则（请求人经理 → 同公司管理/财务/行政），解析不到 fail closed。`TaskEvidenceVerifier` 保证只有本任务的、未消费的、未过期的、由合格确认人满足的确认才能通过 PEP（`app/tasks/service.py:6685-6780`）。

**证据**：【代码】PDP/PEP/确认/审批机制（file:line 如上）；【实测】confirm/预览/`plan_state` 语义与载荷形状（W3-38 §3.3、§3.8；`plan_state` 具体值形态部分验证）。

### 3.6 确认的渠道绑定

**决策**：

1. **创建**：门禁确认由服务端在 PDP 返回 `needs_confirmation` 时铸造（`_open_confirmation`，`app/tasks/service.py:2300-2338`；purpose=`high_impact_action`，TTL 900 秒，single_use），并必须带渠道绑定：`channel_binding = {"channel": "web", "channel_identity_ref": <受信页面会话引用>}`——决定动作在受信页面完成（Epic 第 3 项），`web` 是冻结枚举内的合法值（`app/governance/pdp.py:432`）。绑定经由既有 `create_confirmation` 的 `channel_binding` 参数落库（`app/tasks/service.py:6109,6142`）；`_open_confirmation` 的自动铸造路径需以该参数扩展（#113 实现，不改语义）。
2. **满足**：只能经受信页面以 `satisfy_confirmation(channel="web")` 完成（`app/tasks/service.py:6204-6285`；渠道不符拒绝在 `6266-6273`）。微信、聊天「同意」、MCP 工具调用都**不能**满足确认（Epic 第 3 项；wechat.md §6「聊天同意不是授权」）。
3. **消费**：由 B2 执行器在 `recheck_execution` 内以 `consume_confirmation(channel="web")` 消费（`app/tasks/service.py:6404-6478`，渠道校验在 `6454-6461`）。约定：`channel` 记录的是**决定渠道约束**（该一次性同意只能被「决策来自 web 受信页面」的执行消费），不是执行发生的物理渠道；这样任何试图绕过受信页面（例如经微信或 MCP 直 satisfaction）的路径都被渠道校验拒绝。
4. **带内回传**：待确认/待审批状态随 MCP 响应带内返回（含受信页面链接与 `confirmation_id`），推送失败不阻塞（§3.8）。

**证据**：【代码】渠道枚举、满足/消费的渠道校验（file:line 如上）。`channel_identity_ref` 的精确形态（`chan_*` 模式，`app/governance/pdp.py:436-444`）由 #114 产出。

### 3.7 受信页面的认证方式（已确认：2026-12-19 所有者按 Epic #106 确认表第 1 项采纳推荐顺序 B → A → C）

**为何现有后台登录不足**【代码】：共享内部令牌 + 自报员工号（`app/api/admin_auth.py:184-211`）只证明「知道共享秘密 + 报出一个存在的 active 员工号」，不能证明操作者是该员工本人；模块文档已自我声明这是过渡方案（`app/api/admin_auth.py:25-41`）。把审批/确认决定放在这个登录之后，等于把「谁批准了不可撤销动作」绑定在一个可共享、可转述的凭据上，且无法与被治理资源的账号体系核对（TH-34）。ADR-001 §2.3 B4 也要求管理面强认证与职责分离。

**已确认方案（2026-12-19，Epic #106 确认表第 1 项）：Nextcloud 二次验证；顺序 B → A → C（按凭据敏感性排序）**。受信页面由 AgentMgr 提供、挂在 `<agentmgr-host>`（或同源拦截后的路径）之下；决策人须证明其 Nextcloud 身份后才能看到并提交决定：

1. 页面后端要求决策人完成一次 Nextcloud 身份证明，AgentMgr 用该证明向上游回验得到 `uid`（复用 §3.1 的回验与绑定解析），要求解析出的员工 == 该任务的 `approver_employee_id` / 合格确认人（`record_approval` 已强制实际审批人 == 配置审批人，`app/tasks/service.py:6538-6549`）。
2. 具体形态与推荐顺序（上游能力已由 #108 实测——实测项 9/11，W3-38 §3.9、§3.11；选择与降级顺序已由所有者确认：2026-12-19，Epic #106 确认表第 1 项）：
   - **B（推荐首选）：OAuth 授权码流程**——AgentMgr 作为上游 OAuth 的（可能需要注册的）客户端发起授权码 + PKCE 流程，回验取 `uid`。**推荐理由：凭据敏感性最低**——AgentMgr 进程只接触受众受限的短时授权码/令牌，不接触任何长效凭据。代价：需要管理员在上游注册一个客户端应用（一次性配置；与「AgentMgr 不持有 Nextcloud 特权凭据」不冲突，公共客户端无秘密），决策人多一次登录交互。**时序含「上游登录 / consent」一跳【实测，W3-38 §3.11】**：受信页面把决策人带到上游页面完成登录与 consent 批准，回跳后 AgentMgr 才能核验。**审计语义**：上游 consent 属于**身份证明与凭据签发**步骤，治理决定仍在受信页面完成（Epic 第 3 项）——二者在审计中分开记录（上游授权事件 vs 受信页面决定事件），语义在 #114 前定稿。实测：上游自托管 OAuth 客户端的静态要素齐备（发现链完整；PKCE 仅 `S256`、纯公共客户端 `token_endpoint_auth_methods=["none"]`、RFC 客户端元数据发现 `client_id_metadata_document_supported=true`）；**授权码 + PKCE 流程已端到端走通**（W3-38 补测.2：本机回环客户端、随机端口、`state` 核对、令牌端点 200 `expires_in=3600`）。**新代价（已确认：所有者知情并接受——Epic #106 确认表第 1 项，2026-12-19；W3-38 补测.2、补测.4）**：每次重新认证都会在用户个人设置里留下一条**带刷新令牌的连接记录**（未请求 `offline_access` 也默认签发刷新令牌），而上游**没有供客户端自助撤销的标准端点**（发现元数据未声明 `revocation_endpoint`）——撤销只能经个人设置的「Revoke」或以用户本人身份调用应用接口（MCP 访问令牌能否用于该接口未验证）。**冻结要求（已确认，2026-12-19，Epic #106 确认表第 1 项）**：受信页面后端只用访问令牌做**一次**回验，**刷新令牌立即丢弃**，不落任何存储、不进日志；连接记录的清理办法已定稿：由受信页面提示用户自行撤销，AgentMgr 不代为撤销。方案 B 的推荐地位已由所有者确认维持首选（2026-12-19，Epic #106 确认表第 1 项）。
   - **A（次选）：同源会话核验**——决策人在浏览器里已登录 Nextcloud；受信页面经同源反向代理读取该会话状态并由 AgentMgr 回验（利用 Epic 决策 1 的同源拓扑，用户无感知）。**必须知情的风险**：这条路径实际是让 AgentMgr 进程**短暂持有浏览器的 Nextcloud 会话凭据**（cookie）并转交上游核验——完整交互会话的权限大于 MCP 受众令牌与应用密码，一旦在内存窗口内泄漏，影响面是整个上游账号会话。**【实测，W3-38 §3.11】**上游匿名响应的 `Set-Cookie` 全部 `Secure`、`HttpOnly`、`SameSite`（Lax/Strict）、`Path=/`（会话 cookie、`oc_sessionPassphrase`、`__Host-nc_sameSiteCookielax/strict`）——同源部署下浏览器必然把这些 cookie 发给 AgentMgr 页面，`HttpOnly` 只挡 JS 读取、不妨碍服务端转交；上游源码证实 MCP 端点接受会话身份（`authenticate()` 先取会话用户）。**实际「浏览器登录 + 转交核验出 uid」未测**（需所有者配合）；**本方案的凭据敏感性顾虑不因实测结果减轻**。若所有者选择 A，缓解为：凭据仅在请求处理期驻留内存、不落盘、不进缓存、不进日志，核验完成后立即丢弃；只转发到上游的会话核验端点，不用于任何其它上游调用。
   - **C（兜底，不推荐为最终态）：现有共享令牌登录 + Nextcloud 应用密码二次输入核验**。实现最薄，但把凭据输入引入决策页面（凭据经过页面后端，扩大 §3.10 的暴露面），仅作为 A/B 均不可行时的降级。
3. 会话安全沿用现有机制：签名 HttpOnly + SameSite cookie、短期 TTL（`app/api/admin_auth.py:127-149,238-246`）；决策动作一次性、绑定 payload 哈希、防重放（`satisfy_confirmation` 已有）。

**备选对比**：

| 方案 | 身份强度 | AgentMgr 持有的凭据（敏感性） | 实现成本 | 主要风险 |
|---|---|---|---|---|
| B OAuth 授权码 | 高 | 授权码/短时令牌（受众受限；**最低**） | 中高（需注册客户端） | 多一次登录交互；依赖上游 OAuth 客户端注册 |
| A 同源会话核验 | 高 | **完整交互会话 cookie（最高）**，内存短持有 | 中（上游 MCP 端点接受会话身份【实测/源码，W3-38 §3.11】；实际转交链路未测） | 凭据敏感性最高（顾虑保留） |
| C 共享令牌 + 应用密码核验 | 中 | 应用密码明文经过页面后端 | 低 | 凭据暴露面扩大；共享令牌仍可转述 |
| D 维持现状（仅共享令牌登录） | 低 | 无新增 | 无 | **被拒**：不能证明审批人身份（TH-34） |

**已确认（2026-12-19，Epic #106 确认表第 1 项）**：接受 B 为首选，顺序 B → A → C（A 为次选、C 为兜底）；所有者知情并接受方案 B 的连接记录代价（见上）。

### 3.8 通知

**决策**：

1. **带内必达**：待确认/待审批信息**始终**随 MCP 响应带内返回（`governance.get_task` / `governance.get_result` / 门禁铸造响应），包含任务号、门禁类型、payload 摘要、受信页面链接与 TTL。带内是唯一承诺必达的通道；任何推送失败不得让人无路可走（Epic 第 3 项取舍）。
2. **微信尽力而为**：复用事务性 Outbox + `notifications` 表（`app/workflow/service.py:132-249`）。接口约定：门禁事件统一 `enqueue_event(event_type ∈ {"governance.confirmation_required", "governance.approval_required", "governance.gate_decided", ...})`，通知 `dedup_key = f"{event_type}:{idempotency_key}"` 幂等去重（`app/workflow/service.py:231-238` 的既有模式）。投递适配器可插拔（本期微信，经 #104 B1 Bridge 的发送路径；冷用户不能主动推送、真实收发未验证——`docs/integrations/clients/wechat.md:90,213-220`，所以只能是尽力而为）。`delivery_status` 如实记录；失败重试按 Outbox 退避（`mark_failed`，`app/workflow/service.py:196-214`），达上限置 `failed` 且**不升级为带内替代**（带内本来就有）。
3. **无后台投递循环是现状事实**【代码】：`claim_batch` 目前没有生产调用方。#115 交付投递 Worker；在该 Worker 落地并验证前，通知只有「带内」一条真实通道，运行手册必须如实说明。
4. 通知内容白名单：任务号、门禁类型、摘要、链接、TTL；**不含** payload 全文、文件名/内容、凭据或渠道明文身份（沿用 `docs/DEPLOYMENT-REQUIREMENTS.md` §7 日志禁止项与 `app/security/gateway.py:110-124` 的白名单先例）。

**证据**：【代码】Outbox/通知机制与无投递循环（file:line 如上）；【部分】微信可达性（Bridge 已落地但真实推送未验证，待 #115 实测）。

### 3.9 同源拦截拓扑

**决策**：

1. Nextcloud 宿主的反向代理把 MCP 协议端点（`<nextcloud-url>/apps/mcp/`）路由到 AgentMgr（`<agentmgr-host>`）；客户端看到的地址与授权服务器不变（Epic 决策 1）。所有入口一致：**直连上游 MCP 端点必须在所有入口被阻断**，否则任务与审计记录 `governed_bypass_possible`（`docs/architecture/task-state-machine.md:50`）。
2. **Host / Origin 处理**【代码】：AgentMgr MCP 传输层启用 DNS-rebinding 防护，`Host` 必须命中 `AJAIMGR_MCP_ALLOWED_HOSTS`（`app/api/mcp/server.py:81,570-594`），Origin 白名单由允许 Host 派生（http/https 两种 schemes，`585-589`）。部署要求：反向代理**原样转发 `Host`**（客户端可见的 `<nextcloud-host>`），并把该 Host 加入允许列表；代理设置 `X-Forwarded-Proto=https`，AgentMgr 不信任其它转发头。禁止在代理层改写 Host 为内部名（会让 Origin 校验与授权服务器的同源性失真）。**【实测，W3-38 §3.5】**上游只校验 `Origin`（与授权服务器地址比较 scheme/host/port；外域 `Origin` → **403** 空 body），**不校验 `Host`**（外域 `Host` 仍 200）；同源 `Origin` 与无 `Origin` 均 200。因此「原样转发 `Host`」的理由是**同源语义**（保持 `Origin` 与授权服务器 URL 的同源关系），而非上游强制——Host 改写不会在上游失败，但本条的转发要求不变。**挂载路径与代理转发路径的关系**：B2 面保持客户端可见的 `/apps/mcp/` 原路径——代理原样转发路径、不改写，AgentMgr 把该路径映射到 B2 处理器；改写路径会破坏「客户端看到的地址不变」并使审计中的路径语义失真。
3. **AgentMgr → 上游的路径**：必须走**非拦截路径**（宿主内部直连：内部监听地址 / 宿主回环 / 独立内部端口），绝不经公网反向代理绕回，否则「执行器 → 上游」会再次被路由回 AgentMgr 形成拦截环，且无法区分「透传调用」与「客户端直连」。上游端点的内部形态（内部端口/监听地址）#108 未覆盖（W3-38 §5），仍由 #116/#117 部署证据。【实测，W3-38 §3.5】上游不校验 `Host`、无 `Origin` 放行——AgentMgr 的内部直连**不带 `Origin` 天然通过**，无需伪造浏览器头。
4. B2 面挂载：独立于 B1 的 `/mcp` 挂载（`app/api/mcp/server.py:641-650`）与内部令牌适配器；B2 面的传输安全仍复用同一 `_transport_security_settings` 机制，但认证层替换为 §3.1 的凭据回验（#109/#110/#112 实现）。
5. 负向证据要求：从每个入口（客户端网络、宿主本机、AgentMgr 主机）直连上游 MCP 协议端点必须失败或被重定向到治理路径；证据进入 #117 验收。
6. **checkout 文件直传通道是有意例外（已确认：所有者知情并接受——Epic #106 确认表第 6 项，2026-12-19）**【上游 1.4.0 + 实测，W3-38 §3.12】：上游除 MCP 协议端点外还有 `GET/PUT/POST /apps/mcp/checkout/{token}` 文件直传通道，其 `{token}` 由工具调用签发。按本拓扑只拦截协议端点，文件字节在客户端与 Nextcloud 之间直达——**不经 AgentMgr、不进 AgentMgr 审计**。冻结立场：治理发生在**令牌签发**——签发该 token 的上游工具调用按**其操作类别**受治理：【实测】签发下载 + 上传链接的 `files_checkout` 是**非 `read` 写类**（权限键 `files.edit`、`destructiveHint=true`，走 §3.5 全门禁）；`files_upload`（权限键 `files.create`）在 `confirm: true` 后返回 `uploadUrl`，同为确认调用。传输本身是记录在案的例外。**实测参数（写入残余风险记录，§3.11 第 6 条）**：下载令牌 TTL 5 分钟 / 上传 15 分钟（源码常量 300s / 900s）；**单次使用**；绑定「用户 + 文件 + 当前 ETag」；大小上限＝管理员可配 `checkout-limit`（MiB）与 PHP `post_max_size` 取小；checkout 路由**公开、无 CSRF**（上游源码注释：path 里的 token 就是凭据——**令牌即凭据**）；无效令牌 GET → 404。取舍：若也拦截 checkout，文件内容将流经 AgentMgr（带宽/存储/隐私面扩大，且与「凭据透传、轻量治理面」的定位冲突）；不拦截则治理与审计覆盖不到文件字节本身（审计只有元数据：签发调用的门禁记录、能力、资源标识哈希）。已确认立场（2026-12-19，Epic #106 确认表第 6 项）：接受该例外——治理发生在令牌签发，传输不经 AgentMgr、不进审计，例外写入剩余风险记录；#117 的验收按例外立场对齐：负向证据只覆盖协议端点。
7. **网关转发的响应头处理**【实测，W3-38 补测.3】：B2 面把上游响应回传给 MCP 客户端时必须**剥离 `Set-Cookie`**——Bearer 请求的 MCP 响应与令牌端点响应都带上游会话 cookie，透传会把 Nextcloud 会话 cookie 带给客户端（会话凭据越过 §3.1 的凭据边界）；401 响应的 `WWW-Authenticate` 挑战（含 RFC 9728 `resource_metadata`）**必须原样保留**——它是客户端发现授权服务器并发起 OAuth 流程的入口；撤销后的挑战带 `error="invalid_token"`（W3-38 补测.2），如实透传。

**证据**：【代码】Host/Origin 机制（file:line 如上）；【实测】Origin 校验（外域 403）、Host 不校验、无 `Origin` 放行、checkout 参数（W3-38 §3.5、§3.12）；上游内部端点形态未验证（W3-38 §5，#116/#117）；Bearer 响应头形态（W3-38 补测.3）。

### 3.10 凭据与审计

**决策**：

1. **不落库**：Nextcloud 凭据（bearer 令牌、Basic 头、应用密码）只存在于请求处理期间；不写入任何表、迁移、日志、审计 `details`、Trace、任务 payload、确认/审批引用或错误响应。`tasks.payload` 与审计只记录哈希与元数据。现有先例：审计身份只记加盐 HMAC 哈希（`app/identity/channel_routing.py:150-176`）；审计字段白名单（`app/security/gateway.py:110-124`）；日志禁止项（`docs/DEPLOYMENT-REQUIREMENTS.md` §7）。
2. **进程内缓存**：只允许以**凭据的 HMAC-SHA256** 为键的短 TTL 缓存；缓存的**值是回验结果**（uid、连接资格、回验时间），**不是凭据本身**。盐来自部署注入的专用环境变量（沿用 `AJAIMGR_IDENTITY_HASH_SALT` 的模式，`app/identity/channel_routing.py:109,150-162`）；盐缺失时禁止缓存（宁可每请求回验，不得退化出可被离线爆破的键）。TTL 建议初始 30 秒、上限 60 秒；回验失败立即失效对应条目；进程重启即全失效。禁止把缓存序列化到磁盘或跨进程共享。**与上游撤销的关系【实测，W3-38 补测.2；§3.2 第 3 条】**：上游逐请求验证令牌、撤销即时生效——短 TTL 缓存只会让已撤销凭据在 TTL 内继续被 AgentMgr **受理**，其后的转发被上游以 401 `invalid_token` 拒绝，**不产生上游副作用**；冻结的缓存设计不变。
3. **上游转发**：B2 执行器向上游转发时使用原凭据（透传）；转发失败不得重试到凭据过期之后；`recheck_execution` 与转发在同一请求处理期内完成，凭据不跨请求滞留（读会话缓存的是回验结果，转发仍用当次请求带来的原凭据——客户端每次 MCP 调用都带凭据，这是透传模型的前提）。**【实测，W3-38 补测.2】上游默认签发刷新令牌**——实测只请求 `scope=mcp`、**没有请求 `offline_access`**，令牌响应仍带 `refresh_token`；访问令牌 `expires_in=3600`——即客户端可**长期持有凭据**并自行刷新；AgentMgr 逐请求只见到当次请求携带的访问令牌，**不经手刷新令牌**，不存储、不代管刷新（第 1 条不落库不变式覆盖一切凭据形态）。**转发响应头（补测.3）**：网关转发上游响应时**剥离 `Set-Cookie`**（Bearer 请求的 MCP 响应带上游会话 cookie，不得带给 MCP 客户端）；401 响应的 `WWW-Authenticate` 挑战（含 `resource_metadata`）**必须保留**——它是客户端发现授权服务器的入口（§3.9 第 7 条）。
4. **审计内容**：记录调用元数据——工具 `name` 与 `nextcloud.<module>.<operation>` 能力标识（§3.3）、`call_id`、`task_id`/`grant_id`/`decision_id`、`conn_nextcloud_mcp` 连接器标识与**上游资源标识（id 或加盐哈希）作为审计元数据**（仅描述"动了哪个资源"，不构成授权范围——授权范围是连接器级，见 §3.2 第 5 条）、结果稳定码、字节数/条数等粗粒度计数；**不记录**文件名、文档内容、文件正文、用户数据字段值。读结果回传给客户端属于 MCP 响应，不属于审计。对 `grantAnyOf` 工具，**实际消费的授权键按入参解析后记入审计元数据**（§3.3 第 5 条，已确认——Epic #106 确认表第 9 项，2026-12-19）。
5. **响应体量预算**【实测，W3-38 §3.6】：`tools/list` 响应实测约 **159 KB**（102 工具）、`mcp_guide`（无参）实测约 **108 KB**，是本期观测到的最大上游响应面；`files_list` 无分页与截断机制（响应体量随目录内容线性增长）。因此**目录生成与 `mcp_guide` 等大响应工具的转发必须设响应体量预算**（上限可配、超限拒绝并记审计），防止大响应拖垮治理面或被用作资源耗尽向量（TH-24、TH-36 的限流之外叠加单响应上限）。

**证据**：【代码】HMAC 哈希/白名单/fail-closed 先例（file:line 如上）；缓存与转发的实现归 #109；本条冻结其必须满足的不变式；【实测】默认刷新令牌、访问令牌 3600 秒、撤销即时生效与响应体量（W3-38 §3.6、§3.11、补测.2）。

### 3.11 残余风险

1. **`governed_bypass_possible` 的适用范围**：只要「直连上游 MCP 端点」未被证明在所有入口阻断，所有经 B2 的任务与审计必须记录该剩余风险（`docs/architecture/task-state-machine.md:50`）。#117 交付阻断证据后才能在商用就绪记录中移除；在此之前对外的治理声明必须带此限制（ADR-001 §2.4 第 4 条）。
2. **WebDAV / OCS 直连不可治理**：应用密码与用户密码可直接走 WebDAV / OCS / 上游其它端点，完全绕过 MCP 治理路径；AgentMgr 管不到，也不试图管理（Epic「不在范围」）。**残余风险已收窄【实测，W3-38 补测.3】**：OAuth 访问令牌**不能**用于 WebDAV（401，挑战 `Basic realm="Nextcloud"`），也**不能**用于 OCS（401）——直连绕路的凭据只剩**应用密码与账号口令**；checkout 直传令牌是 §3.9 第 6 条的有意例外（短时效、单次使用、绑定用户、文件与 ETag）。这直接支撑「试点只发 MCP OAuth 连接、不应用密码」的组织措施（已确认：Epic #106 确认表第 3 项，2026-12-19）；残余风险（应用密码/账号口令直连）写入商用就绪记录。**已确认**：试点只发 MCP OAuth 连接、不发应用密码，在 #118 的基线配置中落实（落实动作由 #118 完成，仍待执行）。
3. **凭据透传的固有暴露**：凭据经过 AgentMgr 进程内存（虽不落库）。进程被攻破时窗口内的凭据可被读取；短 TTL 缓存、不序列化、最小日志面（§3.10）把窗口压到最小，但不能归零（TH-31）。
4. **上游是快速迭代的第三方应用**：`confirm`/`plan_state`/目录语义可能在升级后变化；本 ADR 要求每条上游事实注明版本与出处，升级必须重跑 #108 的核对清单并复审目录与策略（TH-32）。
5. **读内容不进审计≠读不受治理**：读结果内容只出现在 MCP 响应；审计只有元数据。内容保密性完全依赖上游 ACL 与传输 TLS；AgentMgr 不提供内容级 DLP。
6. **checkout 直传通道的残余风险（实测参数，W3-38 §3.12）**：签发后的 token 一旦泄露，持有者即可在 TTL 内不经治理面直传——下载令牌 5 分钟 / 上传 15 分钟、**单次使用**、绑定「用户 + 文件 + 当前 ETag」，大小上限为 `checkout-limit`（MiB，管理员可配）与 PHP `post_max_size` 取小；checkout 路由**公开、无 CSRF，令牌即凭据**。TTL/单次/绑定把泄露窗口压到最小，但字节本身不经 AgentMgr、不进审计（§3.9 第 6 条的治理例外，§10 第 6 项由所有者知情确认）。

### 3.12 自动开通（只记录扩展点）

**决策**：本期不实现、不留开关、不留配置项。记录的扩展点：身份解析的唯一入口是 `app.identity.channel_routing.resolve_principal` 对 `employee_channel_bindings` 的复合键查询（`app/identity/channel_routing.py:282-364`）。未来自动开通的正确位置是一个**新的解析器组件**（在绑定缺失时按目录事实创建待核验绑定），它必须继续满足：绑定表仍是授权真源、`verified_at` 语义不被绕过、拒绝语义与审计不变。任何实现都必须走新 Issue 并重审 TH-01/TH-02（自动开通会把「未核验绑定」变成攻击面）。本期代码、配置、文档中的开关一律不建。

**证据**：【代码】解析器入口与绑定语义（file:line 如上）。

## 4. 初始门禁默认表（已确认：2026-12-19 所有者按 Epic #106 确认表第 2 项照表发布；#111 发布 `polset_nextcloud` v1.0.0 时按此执行）

Epic 决策 4 的三类默认，落成策略文档建议如下（完整可解析样例见 [契约文档](../contracts/nextcloud-governed-resource.md)）：

| 上游操作类别 | AgentMgr 能力 | 默认门禁 | Grant 形态 | 任务预算（建议初始值；`max_runtime_seconds` 显式设置） |
|---|---|---|---|---|
| `read` 与 `*.preview` 调用 | `nextcloud.<module>.read@x.y.z`、`nextcloud.<module>.<operation>.preview@x.y.z` | 无人工门禁；逐调用任务；会话预算由 B2 面按身份限流承担（TH-36） | single_use（逐调用任务） | ttl 300s；max_calls 1；max_runtime_seconds 60 |
| 其余写操作（上游要求 `confirm` 的操作） | `nextcloud.<module>.<operation>@x.y.z` | 人工**确认**（`required_confirmation=true`） | single_use | ttl 900s；max_calls 1；max_runtime_seconds 300 |
| `delete` / `share` / `link` / `send`（难撤销或对外发出） | 同上 | 独立**审批**（`required_approval=true`；若上游对该操作也要求 `confirm`，则确认+审批双门禁） | single_use | ttl 3600s（审批 TTL 上限内）；max_calls 1；max_runtime_seconds 300 |

预算语义说明：【代码】任务运行预算按**尝试开启至今的墙钟时间**累计，空闲同样计费（`_attempt_runtime_elapsed`，`app/tasks/service.py:491-523`）；上表的 `max_runtime_seconds` 覆盖的是"单次受理转发 → 上游返回"的窗口（B2 执行器持有租约的同一窗口，§3.4 第 5 条），逐调用任务形态下不存在空闲计费问题。

- 模块级默认拒绝沿用上游（例如 `logs` 在上游默认不授予）：AgentMgr 不另设硬拒绝（`hard_denies` 保持空），上游未发布 → 目录不含 → 直接拒绝（§3.2）。
- 规则匹配顺序（`rule_for` 先到先得、deny 恒优先，`app/governance/policies.py:306-321`）：read（最窄）→ 审批类（delete/share/link/send）→ 一般写。**顺序是策略文档正确性的组成部分**，评审时逐条核对。
- 资源范围是**连接器级**（§3.2 第 5 条）：`scope_type="connector"`、`allowed_connector_ids=["conn_nextcloud_mcp"]`、`data_classifications` 为连接器部署常量；**无逐资源 `res_*` 枚举**——资源级收窄由上游资源范围负责，上游资源标识只进审计元数据（§3.10）。`required_permissions` 留空：RBAC 不是 Nextcloud 权限的来源（透传），AgentMgr 不要求员工持内部 RBAC 三元组。
- 所有者已确认（Epic #106 确认表第 2 项，2026-12-19）：三类门禁照上表发布——读与预览无人工门禁，其余写操作需确认，`delete/share/link/send` 需独立审批（上游也要求 `confirm` 时确认与审批双门禁）；读/写预算数值与审批 TTL 取表中建议初始值。

## 5. 威胁映射与负向测试清单

`docs/security/threat-model.md` 现有 **TH-01…TH-36**：TH-01…TH-30 为既有条目；**TH-31…TH-36（Nextcloud 受治理资源接入）已于 2026-12-19（Issue #122）按本 ADR 冻结点合入该文档**，条目全文以 [threat-model.md](../security/threat-model.md) §2 为准，本 ADR 不再重复候选文本。下表是本 ADR 冻结点到威胁的映射。每条负向测试在实现 Issue 落地时必须真实运行并记录命令/退出码/SHA。

### 5.1 映射到既有威胁

| 接入面 / 冻结点 | 威胁 | 关键缓解（本 ADR 冻结点） | 负向测试（每条都必须有） |
|---|---|---|---|
| 身份来源 §3.1 | TH-01（身份伪造/自报）、TH-02（停用主体）、TH-29（停用主体获授权决策） | 凭据逐请求上游回验；绑定表复合键恰一条/active/verified；fail closed | ①伪造 bearer/Basic → 回验失败拒绝，无目录、无任务；②解绑/未核验/停用员工的 `nextcloud` 绑定 → 单一不可区分文案 + 审计；③回验成功但员工 `inactive` → `principal_disabled`；④工具参数携带身份字段 → `reject_client_asserted_identity` 拒绝 |
| 权限透传 §3.2 | TH-03（能力升级）、TH-05（范围逃逸）、TH-07（版本错配） | 上游未发布即拒绝；连接器级 `resource_scope`（服务端构造，§3.2 第 5 条）+ 数据分类子集检查；Grant 版本绑定 | ⑤请求上游未发布的工具 → `capability_not_granted` 且未触达上游；⑥请求范围带入规则未允许的连接器或数据分类 → `resource_scope_denied`；⑦上游未授权的模块（如 `logs`）→ 目录不含，直接拒绝 |
| 能力命名 §3.3 | TH-07、TH-21（能力误判） | 版本=上游 semver；目录条目带版本来源；`tool_contract_version` 逐调用重验 | ⑧上游版本升级后用旧 Grant 调用 → `tool_contract_mismatch`；⑨目录条目缺版本来源 → 拒绝发布目录 |
| 生命周期 §3.4 | TH-06（Grant 重放）、TH-12（取消竞态）、TH-25/TH-26/TH-27（决策重放/Grant 越界/模式混淆） | 单次写 Grant；`recheck_execution` 要求 dispatched/running；终态撤 Grant；事件产生者固定 B2 | ⑩用已消费/过期/撤销 Grant 转发 → `grant_consumed`/`grant_expired`/`grant_revoked`；⑪`queued` 任务直接 recheck → `task_invalid_transition`；⑫读调用超过任务 `max_calls`/运行预算 → `budget_exceeded`；⑬B2 之外的主体写 `dispatch.accepted` → 状态机拒绝 |
| 租约与预算 §3.4 | TH-06、TH-13（失联对账）、TH-24（资源耗尽） | B2 租约协议（claim/renew/release + fencing token）；墙钟预算显式设置；恢复 Worker 只处理过期租约 | ㊵以过期 fencing token 调 `renew_lease`/`release_lease`/写执行事实 → `task_fencing_token_stale`/`task_lease_not_held`；㊶B2 进程在调用中途崩溃、租约过期后 → 恢复 Worker 按 `execution.lost → unknown` 处理、Grant 同事务撤销（`execution_evidence_lost`），B2 不得复活该任务；㊷运行预算耗尽后再接受转发请求 → `budget_exceeded` 且无上游副作用 |
| 门禁组合 §3.5 | TH-08/TH-28（自审）、TH-09（审批绕过）、TH-10（payload 重放）、TH-23（注入业务参数） | 门禁只在已发布策略；确认绑定全参数+`plan_state` 哈希；审批人独立且==配置审批人 | ⑭owner 确认自己的任务 → `task_confirmation_actor_invalid`；⑮审批人==requester/owner/executor → `self_approval_forbidden`；⑯确认后改参数/`plan_state` → `payload_hash_mismatch` + `confirmation.rejected`；⑰重放已消费确认 → `replay_detected`；⑱`awaiting_approval` 任务请求转发 → `approval_missing`；⑲文档内容含注入指令试图改参 → 参数变化即哈希失配拒绝 |
| 渠道绑定 §3.6 | TH-10、TH-34（见 5.2 / threat-model.md §2） | `web` 绑定；满足与消费渠道校验；微信不能 satisfy | ⑳`channel="wechat"` 或省略渠道 satisfy `web` 绑定确认 → `task_confirmation_channel_mismatch`；㉑MCP 工具调用满足确认 → 拒绝；㉒消费渠道不符 → `task_confirmation_channel_mismatch` |
| 通知 §3.8 | TH-24（资源耗尽） | Outbox 去重键；退避上限；白名单字段 | ㉓同一门禁事件重复入队 → 单条通知；㉔投递失败达上限 → `failed` 且带内仍在；㉕通知 payload 含禁字段 → 构造断言拒绝 |
| 拓扑 §3.9 | TH-14（本地绕行）、TH-15（共享管理员令牌） | 同源拦截；Host/Origin 白名单；B2 不复用内部令牌 | ㉖各入口直连上游 MCP 端点 → 全部阻断（#117 负向证据）；㉗内部令牌调 B2 面 → 401/403；㉘Host 不在白名单 → 传输层拒绝；㉙Host 被代理改写 → Origin 校验失败（部署负向） |
| 凭据与审计 §3.10 | TH-17（凭据泄漏）、TH-20（审计篡改） | 不落库；HMAC 键短 TTL 缓存；审计白名单+哈希 | ㉚构造含合成凭据的请求/异常 → 日志/审计/Trace/错误响应/DB 均无原值；㉛缓存键非 HMAC 或 TTL 超限 → 实现评审断言拒绝；㉜审计含文件内容/文件名 → 断言不存在 |
| 残余风险 §3.11 | TH-14 | `governed_bypass_possible` 如实记录 | ㉝阻断未证明期间的任务/审计记录缺该标记 → 断言失败 |
| 自动开通 §3.12 | TH-01/TH-02 | 无实现无开关 | ㉞确认无任何自动创建绑定路径（代码评审 + 配置扫描断言） |

### 5.2 新增威胁（已合入 threat-model.md）

TH-31…TH-36 已按本 ADR 冻结点合入 [threat-model.md](../security/threat-model.md) §2（2026-12-19，Issue #122；状态全部为 `设计（未实现）`——本功能尚未实现）：TH-31 凭据经治理面的泄漏/滞留（§3.10）；TH-32 上游目录漂移/伪造工具面（§3.3、§3.5）；TH-33 直连绕过受治理路径（§3.9、§3.11）；TH-34 决策渠道身份不足/渠道绑定绕过（§3.6、§3.7）；TH-35 门禁分类漂移（§3.5、§3.3）；TH-36 治理面成为上游认证的暴力破解中继（§3.1 第 6 条，含来源地址归因细化——追加而非覆盖 `X-Forwarded-For`、代理链全部在 `trusted_proxies` 内、宿主 nginx 指令站点块核查列入 #116 部署验收）。

## 6. 后果

### 6.1 正面

- 企业 Nextcloud 的既有账号、权限与 ACL 成为治理事实来源，AgentMgr 不维护第二份权限矩阵；「收窄不变式」让治理增量可解释。
- 同源拦截让任意 MCP 客户端零配置接入（地址与授权服务器不变）。
- 凭据透传消除了一份静态凭据托管面；AgentMgr 不持有 Nextcloud 特权凭据。
- 复用既有 PDP/PEP/任务/门禁/Outbox 机制，B2 执行器只是新增边界，不改核心状态机。

### 6.2 代价与约束

- B2 面的认证、目录、执行器、受信页面、通知投递都是新组件（#109–#115），在 #108 实测前全部只能按本 ADR 的冻结形状准备。
- 读/预览逐调用任务带来可控的行数开销（每调用一条任务+决策+Grant）；客户端会感知写操作的确认/审批摩擦（ADR-001 §3.2 同款代价）。
- 上游是第三方且迭代快：目录与策略的发布流程必须包含升级复核，否则 TH-32/TH-35 失守。
- 微信通知的可达性受 Bridge 已知限制约束；带内必须始终可用。

### 6.3 对既有资产的影响

- B1 面（8 个 `governance.*` 工具、内部令牌适配器）不动；B2 是独立挂载与独立认证。
- `employee_channel_bindings` 新增 `channel_type="nextcloud"` 取值：列本身是自由字符串（`app/identity/models.py:135`），后台绑定页的 `channel_type` 输入也是自由文本框（`app/api/templates/bindings.html:13`），**绑定 `nextcloud` 无需改任何代码**——这是运营步骤（管理员在绑定页录入并核验），操作说明落 #110 的 `docs/integrations/resources/nextcloud.md`。
- 策略存储无需结构变更：`policy_set_id` 本就是参数（`app/governance/policies.py:67,991-1017`；`app/governance/pdp.py:91` 的 `polset_` 模式容纳 `polset_nextcloud`）；缺种子/CLI 的现状由 #111 以服务层发布流程补齐。
- Phase 1/2 基线阶段状态机与契约零改动，`recheck_execution` 成为 B2 执行器的规范入口；Phase 3（P3-1）按策略版本驱动双门禁顺序与安全重签需求，将任务状态机升级至 `v1.1.0`（新增受控 `T74: queued → awaiting_confirmation`、`confirmation.reissue_required` 事件及对应 `CHECK` 约束迁移），并在 PDP/Grant/任务服务层落地门禁顺序与防混淆校验。

## 7. 备选方案与被拒理由

| 方案 | 描述 | 拒绝理由 |
|---|---|---|
| AgentMgr 镜像 Nextcloud 权限矩阵 | 同步用户/组授权到本地表 | 违反 Epic 决策 4；第二份真源必然漂移；同步延迟窗口内授权失真（TH-05/TH-07） |
| AgentMgr 托管服务账号代替透传 | 用管理员级凭据代表用户调用上游 | 违反 Epic 决策 2；审计无法区分真实用户；特权凭据托管面大；Nextcloud 通知路径同样因此被否 |
| 客户端本地装 SDK/代理拦截 | 在客户端侧强制走 AgentMgr | 客户端可绕过可替换（ADR-001 §4「客户端 SDK 强制」已拒）；无法覆盖任意 MCP 客户端 |
| 长寿命「会话读任务」+ multi_use Grant | 每会话一个 governed 读任务，会话内多次读调用共享 Grant | **被既有预算/租约模型拒绝**（§3.4 第 1 条）：租约缺省 300 秒、空闲即失效，恢复 Worker 会把失联任务打成 `unknown`；运行预算按墙钟累计、空闲同样计费；要让它成立需要后台心跳续租与"空闲不计费"两项新机制，且把"预算"语义从工作量改成挂钟时长。逐调用任务（已采纳）以可控的行数开销换取全部既有机制的直接复用 |
| 每次读调用单独 governed 任务 | 读操作逐调用建任务 | （原稿以此拒斥逐调用、倾向会话任务；第 1 轮审查后反转——见上一行，逐调用任务成为已采纳形态，开销在试点量级可接受） |
| 以上游 confirm 属性做运行时门禁 | 门禁=上游 confirm 位 | 上游升级可静默改变语义（TH-35）；门禁必须是所有者可发版的策略数据（Epic 决策 4） |
| Nextcloud 通知作为主通知通道 | 用上游通知应用推送待办 | 需要管理员级凭据或宿主侧转接，与「不持有特权凭据」冲突（Epic 第 3 项取舍原文）；本期不做，通知层保持可插拔 |
| 微信聊天「同意」作为授权 | 在 Bridge 内 satisfy 确认 | 违反既有决策（#83/#104：聊天同意不是授权；wechat.md §6）；渠道身份不能证明 payload 知情 |

## 8. 验证与验收关联

- 本 ADR 是分析/冻结交付：不声称任何上游行为、拦截拓扑或通知投递已验证。
- 上游事实的复核清单已由 #108 在真实环境逐项只读实测（2026-12-19，PR #121，合并提交 `e0bbd43`；报告 `docs/research/W3-38-nextcloud-mcp-spike.md`），结论已按修订记录回填本 ADR；Bearer 路径由 #123 补测验证（W3-38 补测节）。仍未验证：资源范围与系统标签排除的字段级形状、上游内部端点形态（#116/#117）、checkout 真实签发与字节流、停用用户拒绝形态、`prompts`/`resources` 能力内容、刷新令牌的刷新流程与自然过期形态、应用密码与账号口令的差异（W3-38 §5、补测.5）。
- 每条冻结点的验证归属：§3.1/§3.2 → #109/#110；§3.3/§3.5/§4 → #111；§3.4/§3.5 → #112/#113；§3.6/§3.7 → #114；§3.8 → #115；§3.9 → #116/#117；§3.10 → #109+#113；§3.11 → #117/#119；端到端 → #119。
- §5 的负向测试是各实现 Issue 验收规格的一部分；未真实运行的测试不得标记通过。
- CI 门禁不变：`kit-validate`、`privacy-scan`、`app-tests`。

## 9. 非目标

- 治理 WebDAV / OCS / 上游非 MCP 端点的直连（残余风险，§3.11）。
- Nextcloud 通知推送、用户自动开通（本期明确不做）。
- 用 Nextcloud 替换 AgentMgr 全部登录（只用于受信页面二次验证）。
- 内容级 DLP / 文件内容审计。
- 多租户、SaaS 化、备份异地存储或文档存储改造（另行立项）。

## 10. 所有者已确认的决定（2026-12-19，Epic #106「所有者确认（2026-12-19）」评论逐项汇总）

1. **受信页面认证方式**（§3.7）：**已确认（2026-12-19，Epic #106 确认表第 1 项）**——采用推荐顺序 **B OAuth 授权码（首选）→ A 同源会话核验 → C 应用密码二次输入**。所有者知情并接受方案 B 的代价：每次重新认证会在决策人的 Nextcloud 个人设置里留下一条带刷新令牌的连接记录，上游没有客户端自助撤销的标准端点。定稿：受信页面后端只用访问令牌做一次回验，刷新令牌立即丢弃、不落任何存储；连接记录由受信页面提示用户自行撤销，AgentMgr 不代为撤销。实测事实（#108/#123）见 §3.7。仍待所有者/管理员亲自完成：#114 前在上游注册 OAuth 客户端（一次性配置，未完成）。
2. **初始门禁默认表**（§4）：**已确认（2026-12-19，Epic #106 确认表第 2 项）**——照 §4 的表发布：读与预览无人工门禁；其余写操作需确认；`delete`/`share`/`link`/`send` 需独立审批，上游也要求 `confirm` 时确认与审批双门禁；预算与 TTL 取表中的建议初始值。#111 发布 `polset_nextcloud` v1.0.0 时按此执行。
3. **试点凭据发放策略**（§3.11 第 2 条）：**已确认（2026-12-19，Epic #106 确认表第 3 项）**——试点只发 MCP OAuth 连接、不发应用密码；在 #118 的基线配置中落实（落实动作由 #118 完成，仍待执行）。
4. **读任务的形态与「会话预算」的解释**（§3.4 第 1 条）：**已确认（2026-12-19，Epic #106 确认表第 4 项）**——每次读调用一个短任务（逐调用 governed 任务），会话预算由 B2 面按身份限流承担。「会话级多次使用 Grant」不可按字面落地（长寿命任务被租约与墙钟预算模型拒绝；Grant 必须绑任务，`app/governance/grants.py:430-431`），逐调用形态是对 Epic 措辞的实现替代而非字面机制，所有者已确认接受该替代（含行数开销）。
5. **无需决定**（Epic #106 确认评论注明第 5 项无需决定）：未发现「Epic 决策不可实现」项——Epic 五项决策在本基线代码上均可按原样落地；唯一的措辞级偏差是第 4 项对「会话级」的实现替代（已确认，见上）。
6. **checkout 文件直传通道的治理例外**（§3.9 第 6 条、§3.11 第 6 条）：**已确认（2026-12-19，Epic #106 确认表第 6 项）**——接受该例外：治理发生在令牌签发，传输不经 AgentMgr、不进审计，例外写入剩余风险记录；#117 的验收按例外立场对齐。#108 实测例外参数（下载 5 分钟 / 上传 15 分钟、单次使用、绑定用户 + 文件 + 当前 ETag、大小上限可配、路由公开、令牌即凭据；W3-38 §3.12）支持该立场。
7. **`module` / `operation` 字段的可见性**（§3.3 第 5 条）：**已关闭（2026-12-19，#108）**——实测 `tools/list` 不携带这两个字段（W3-38 §3.3、§3.10）；映射来源冻结为「离线静态映射（钉上游版本）+ `tools/list` 工具名一致性校验 + `mcp_guide` 抽查」三件套，「名称前缀推断」备选废弃（反例：模块 `people` 的唯一工具是 `users_search`）。不再需要所有者决定。
8. **Bearer 凭据下的身份解析**（§3.1 第 1/2 条）：**已关闭（2026-12-19，#123 补测，W3-38 补测.2）**——Bearer 对 `initialize`/`notifications/initialized`/`tools/list`/只读工具全部可用，工具面一致（102 个工具、44 个只读），响应体量与 Master 复测的 Basic 结果相同、与 W3-38 §3 首轮数字最多相差 2 字节；Bearer 下 MCP 端点的每个已认证响应带 `X-User-Id`（值=登录名），OCS `cloud/user` 拒绝 Bearer（401）、访问令牌为不透明串不可本地解析。回验路径已按凭据类型分流（§3.1 第 2 条），#110 可按此实现。
9. **`grantAnyOf` 工具的能力命名规则**（§3.3 第 5 条）：**已确认（2026-12-19，Epic #106 确认表第 9 项）**——一个工具一个能力，取工具定义的单值 `operation`（如 `files_share` → `nextcloud.files.share@1.4.0`）；实际消费的授权键按入参解析后记入审计元数据；门禁类别按 `operation` 映射（`share` 与 `link` 同属审批类）。不按授权键拆分能力名，#111 建目录时按单能力方案执行。
10. **`verified_signed_token` 在本接入中的语义**（§3.1 第 4 条）：**已确认（2026-12-19，Epic #106 确认表第 10 项）**——枚举映射不变；ADR 写明它在本接入中只表示「经上游回验的持有令牌」（上游访问令牌是不透明串、AgentMgr 不做签名验证）。
11. **统一回验路径**（§3.1 第 2 条）：**已确认（2026-12-19，Epic #106 确认表第 11 项）**——两类凭据统一用一次轻量 MCP 调用取 uid（`mcp_status` 实测 95 字节或 `initialize` 1428 字节；W3-38 补测.2）：写操作必须在转发前完成身份确认，读操作为了审计与限流也需要；Basic 仍可选用 OCS `cloud/user` 回验。#110 按此实现。
