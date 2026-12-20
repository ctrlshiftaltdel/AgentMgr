# Nextcloud 受治理资源接入（Epic #106 / ADR-011）

- 状态：身份来源（Issue #110）已实现；治理面（#112）、目录与策略（#111）、受信页面（#114）、部署（#116/#117/#118）待后续任务追加。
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
   - `verification_failed`：上游回验失败（凭据已失效/撤销、上游不可达、上游
     响应异常——具体上游状态码在上游适配器的错误码里，不进本审计）；
   - `unbound`：无该 `(nextcloud, uid)` 绑定（含 uid 与绑定记录大小写不一致）；
   - `revoked`：绑定已解绑；
   - `unverified`：绑定未核验（`verified_at` 为空）；
   - `employee_inactive`：绑定指向的员工非 active；
   - `company_mismatch`：调用方指定的期望公司与员工所属公司不一致；
   - `ambiguous`：同一复合键命中多条绑定（数据异常，需清理）。
3. 身份标识只有 `external_user_id_hash`（加盐 HMAC-SHA256 的十六进制串）。
   把可疑登录名与 `channel_type` 用同一盐自行计算 HMAC 后比对 `resource_id` /
   `details.external_user_id_hash`，即可确认是哪个登录名被拒（盐由部署注入，
   见 `AJAIMGR_IDENTITY_HASH_SALT`）。
4. 同一身份的重复拒绝在 60 秒窗口内只记一条（写入放大去重）；被拒请求在窗口
   内反复出现时，先看时间戳最近的窗口是否覆盖。
5. 成功解析也有审计：`action = channel_identity.resolved`，`actor_id` 是解析出
   的员工，uid 同样只以加盐哈希出现。
6. 部署性故障（上游地址未配置）对客户端表现为 503 `service_unavailable`，不与
   身份拒绝混用；检查 `AJAIMGR_NEXTCLOUD_UPSTREAM_URL` 等环境变量。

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
