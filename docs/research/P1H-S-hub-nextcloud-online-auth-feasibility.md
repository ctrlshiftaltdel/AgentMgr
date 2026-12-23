# P1H-S · 独立 Hub 与 Nextcloud 在线授权可行性验证（Issue #175）

- 日期：2026-12-23
- 关联议题：Issue `#175`（`P1H-S`），规划 `#163` / `#106`，阻塞 `#171`（`P1H-4`）
- 基线提交：`main`（`30ab31c365e9ec558382f3d1cecb499c8b557d48`）
- 占位符约定：`<nextcloud-url>`、`<hub-host>`、`<agentmgr-host>`、`<test-account>`、`<loopback-host>`

> **范围与红线声明**：本文为纯只读代码分析与既有脱敏实测汇总，**未接触任何真实凭据、令牌或在线 Nextcloud 环境**。依据 [ADR-012](../architecture/ADR-012-independent-hub-entry.md) 与 Issue `#175` 约束，**在项目所有者正式审阅并通过本报告结论前，禁止启动 `#171`（`P1H-4`）编码**；若在线授权前提无法证明安全可用，按 ADR-012 维持 Nextcloud 在线能力关闭，不影响内部闭环（`#166 → #167 → #174 → #170`）。

## 1. 执行结论与 `#171` 放行建议

依据 [ADR-012](../architecture/ADR-012-independent-hub-entry.md)，**B2 原请求透传**与**独立 Hub 在 OAuth 回调后短暂持有上游令牌**属于两条不同的信任边界，不得从 ADR-012 推定后者已获授权。

| 评估对象 | 建议结论 | 核心依据 |
| --- | --- | --- |
| 全量场景（含高频读）均由独立 Hub 每次跳转 OAuth 回调并暂持上游 `access_token` | **BLOCK（不建议实施）** | 1. 上游 `mcp-for-cloud` v1.4.0 在不请求 `offline_access` 时仍默认签发 `refresh_token`，并在用户个人设置留下一条连接记录，且发现元数据未声明 `revocation_endpoint`（见 [W3-38](W3-38-nextcloud-mcp-spike.md) 补测.2）；2. 若按“每次授权新增 1 条记录且无清理”估算，高频读会导致连接记录线性膨胀且每次读均跳浏览器同意页，交互不可用 |
| `#171`（`P1H-4`）整体实施 | **CONDITIONAL-GO（条件放行，须先由所有者在方案 A-Web / 兼容直连 B2 偏差 / 方案 B 间拍板）** | 方案 A-Web 保持新客户端零新增 B2 配置且不引入 Hub 暂持 Nextcloud 凭据的新边界；方案 B 仅限低频写/按需接力且须先获批并完成 2 项前置补测 |

### 三条路径与信任边界区分

1. **推荐方案 A-Web（仅配置 Hub 的新客户端 — 受信浏览器接力至隔离同源 B2，零新增 Hub 暂持边界）**：
   - 新客户端**仅配置 `<hub-host>/mcp` 与 Hub Opaque Token**（完全符合 ADR-012「新客户端不配置 B2 地址」与 [HUB_EVOLUTION_DESIGN.md](../HUB_EVOLUTION_DESIGN.md) §1.3「接入/断开 Nextcloud 时客户端配置不变」）。
   - Hub 生成短时一次性 `handoff_id` 与规范化 `intent_hash`（状态 `PENDING`），仅向客户端返回指向**隔离同源 B2 受信接力页**的无凭据链接。
   - 用户在浏览器打开接力链接，在隔离同源 B2 侧完成 Nextcloud 在线认证与预览/执行；B2 按 [ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md) §3.5 第 3 条计算覆盖完整调用参数的最终 `payload_hash`，并通过一次性原子绑定将待办推进为 `BOUND`（最终 `COMPLETED`）。**独立 Hub 进程零接触、零暂持 Nextcloud 上游令牌**，客户端继续使用 Hub Token 回到 Hub 查询状态与受控证据引用（详见 §3.1）。
2. **兼容路径 A-Legacy（仅限既有 B2 MCP 客户端）**：
   - 已有 B2 客户端继续直连隔离同源 B2 `/apps/mcp/`，由客户端自行维护单一 OAuth 会话并逐请求透传。
   - **架构偏差提示**：若为支持高频读而要求**新客户端**额外配置 B2 地址与 Nextcloud OAuth，偏离了 ADR-012「新客户端不配置 B2 地址」与设计 §1.3「客户端配置不变」的约束，**属于须由项目所有者单独批准的架构偏差**。
3. **备选方案 B（独立 Hub 自身在回调后单次同步内存暂持 — 需单独批准新信任边界）**：
   - 同样满足新客户端零新增 B2 配置，但仅面向**低频写/按需接力**。开工前须额外获批并完成 2 项受控实测：
     1. `DELETE /apps/mcp/api/my/connections/{id}` 能否使用当次 MCP `access_token` 自助撤销连接记录（决定能否自动清理，还是须接受人工清理与记录上限）；
     2. 独立 Hub 非回环 HTTPS `redirect_uri` 在上游注册与回调精确校验可用性（或 `client_id_metadata_document_supported=true` 实测）。
   - 运行时须将 `access_token` 严格限定在单次同步请求栈内，`try/finally` 释放引用，零持久化、零 Worker、零重试，并通过 §5 全部 TH-39 / TH-40 负向测试。

## 2. 证据分级总表（已实测 vs 源码常量 vs 未知项）

### 2.1 A 类：已实测事实

全部来自 [W3-38-nextcloud-mcp-spike.md](W3-38-nextcloud-mcp-spike.md)（`#108` Basic 52 次只读请求 + `#123` OAuth Bearer 11 次只读请求；上游 Nextcloud 35.0.3 / `mcp-for-cloud` v1.4.0）。

| 编号 | 事实 | 出处 |
| --- | --- | --- |
| A-1 | OAuth 2.1 发现链完整：`/apps/mcp/.well-known/oauth-protected-resource` → `/apps/mcp/.well-known/oauth-authorization-server`；纯公共客户端（`token_endpoint_auth_methods=["none"]`），PKCE 仅 `S256`，`client_id_metadata_document_supported=true` | W3-38 §3.11 |
| A-2 | 回环公共客户端授权码 + PKCE 端到端走通：回调含 `code`、`state`、`iss`；只请求 `scope=mcp`（未请求 `offline_access`）仍签发 `refresh_token`；`access_token` 为 52 字符不透明串、`expires_in=3600`、不可本地解析 | W3-38 补测.2 |
| A-3 | 身份回验路径：MCP 已认证响应均携带核心 `X-User-Id` 响应头（值与 `<test-account>` 一致）；OCS `cloud/user` 与 WebDAV `PROPFIND` 均拒绝 Bearer（401），OAuth Bearer 仅限 MCP 端点 | W3-38 §3.2、补测.2、补测.3 |
| A-4 | 撤销即时生效：在个人设置「Your connected clients」执行 Revoke 后，同一令牌立即返回 401，`WWW-Authenticate` 带 `error="invalid_token"`，响应不再带 `X-User-Id` | W3-38 补测.2 |
| A-5 | 响应头与体量：`initialize` 1428 B、`tools/list` 159 336 B（102 工具，不暴露 `module`/`operation`）、`mcp_guide` 107 989 B；Bearer 请求的 MCP 响应与令牌响应均携带 `Set-Cookie`（网关必须剥离） | W3-38 §3.3、§3.6、补测.3 |
| A-6 | 只读/前置拒绝形态：未知工具、无权模块、不存在路径均返回 **HTTP 200** + `isError=true` 或 JSON-RPC `-32602`，不能仅凭 HTTP 状态码判定成功；**注：写工具部分执行后返回工具错误的行为未实测（不能推断无副作用，见 §4.6）** | W3-38 §3.7 |
| A-7 | 预览零副作用：`files_mkdir` 不带 `confirm` 返回 `requiresConfirmation=true` 且零副作用；58 个非读工具均含非必填 `confirm`，27 个入参含 `plan_state` | W3-38 §3.3、§3.8 |
| A-8 | 传输与节流：外域 `Origin` 返回 403、无 `Origin` 放行、外域 `Host` 仍 200（上游不校验 `Host`）；令牌端点返回 `x-nextcloud-bruteforce-throttled` | W3-38 §3.5、补测.3 |

### 2.2 B 类：源码常量与现存代码现状（未在独立 Hub 场景端到端实测）

| 类别 | 组件 / 出处 | 关键事实或常量 |
| --- | --- | --- |
| 上游常量 | `mcp-for-cloud` v1.4.0 `TokenLifetime::REFRESH_TTL` | **30 天**（刷新时轮换 `OAuthStore::rotate`），**实际过期、轮换条目数与回收均未实测** |
| 上游常量 | `mcp-for-cloud` v1.4.0 `CheckoutService` | `DOWNLOAD_TTL=300s`（5 分钟）、`UPLOAD_TTL=900s`（15 分钟）；单次使用、绑定用户+文件+ETag；路由公开无 CSRF |
| 上游路由 | `mcp-for-cloud` v1.4.0 `ServerMetadata` / `routes.php` | 无 `revocation_endpoint`；OAuth 路由仅 `authorize`/`consent`/`token`；用户级连接撤销接口为 `DELETE /apps/mcp/api/my/connections/{id}` |
| 现有代码 | [oauth.py](../../app/security/approval/oauth.py) | `OAuthTokenClient` 固定 `scope=mcp`、`S256`、`trust_env=False`、`follow_redirects=False`、单次不重试、响应上限 64 KiB、仅返回 `access_token` 并丢弃 `refresh_token` |
| 现有代码 | [config.py](../../app/security/approval/config.py) | 默认 `state_ttl=300s`（30–900s）、`session_ttl=600s`（30–1800s）、`token_timeout=10s`（1–60s）；要求全 HTTPS 与 ≥32 字节专用签名密钥 |
| 现有代码 | [service.py](../../app/security/approval/service.py) | `OneTimeStore` 一次性消费 `state` + `ajaimgr_governance_flow`（SameSite=Lax）浏览器绑定 + `resolve_actor_from_nextcloud` 单次回验 + 提示用户自行 Revoke |
| 现有代码 | [credentials.py](../../app/integrations/nextcloud/credentials.py) / [recheck_cache.py](../../app/integrations/nextcloud/recheck_cache.py) / [client.py](../../app/integrations/nextcloud/client.py) | `NextcloudCredentials` 遮蔽封装；`RecheckCache` 进程内 HMAC 键缓存（默认 30s、硬上限 60s、缺盐禁用、失败即失效）；统一 `initialize` 回验 |
| 现有代码 | [nextcloud.py](../../app/tasks/connectors/nextcloud.py) / [nextcloud_gateway.py](../../app/api/mcp/nextcloud_gateway.py) | JCS 规范化 `payload_hash`、`polset_nextcloud` 门禁（**当前基线及 Phase 2 为先确认 900s、后审批 3600s**）、**发包前先提交事务再转发**（`nextcloud.py:2245–2321`）、`upstream_plan_changed` 处理、写调用 `readonly=False` 零自动重试、剥离 `Set-Cookie` |
| 在审基座 | Issue `#164` / Draft PR `#181`（尚未合入 `main`） | Hub Opaque Token（`audience="hub"`）与 `AuthorizationSource -> Task -> TaskLease` 锁序串行化；合入后供 `#171` 复用 |

### 2.3 C 类：未知项 / 未验证缺口

| 编号 | 未知项 | 影响面 | 关闭所需批准 / 条件 |
| --- | --- | --- | --- |
| U-1 | `DELETE /apps/mcp/api/my/connections/{id}` 能否接受当次 MCP `access_token` 自助删除连接记录 | 直接决定方案 B 能否自动清理连接记录 | 需所有者批准一次受控实测（专用测试账号） |
| U-2 | `REFRESH_TTL`（30 天）的实际过期、刷新轮换与重复授权是否合并/新增条目及后台清理行为 | 影响 §4.3 情景估算是否成立与长期记录上限 | 需所有者批准测试或上游版本核实 |
| U-3 | 独立 Hub 或隔离 B2 接力页的非回环 HTTPS `redirect_uri` 注册、精确校验与 `client_id_metadata_document_supported=true` 实际可用性 | `#123` 仅实测回环端口无关匹配；决定回调可行性 | 需所有者批准在隔离测试环境注册并验证 |
| U-4 | `access_token` 自然过期（3600s）后的 401 精确挑战格式与授权码 `code` 有效期 | 影响超时/过期映射与重试提示 | 需等待 3600s 受控实测 |
| U-5 | 被停用 Nextcloud 用户在已持有有效 Bearer 时的上游拒绝形态 | 影响撤权与账号停用的错误处理 | 需另建专用测试账号临时停用后测试 |
| U-6 | 含 `plan_state` 工具的真实预览返回值与并发变更触发 `PlanChanged` 的真实信封结构 | `#108` 仅预览了不含 `plan_state` 的 `files_mkdir` | 需所有者批准在沙箱目录实测 |
| U-7 | 独立 Hub / B2 → Nextcloud 内部直连拓扑、`X-Forwarded-For` 追加链、`trusted_proxies` 暴力破解归因与全入口防绕行 | 归 `#116` / `#117` 部署验收；未证实前保留 `governed_bypass_possible` | 需部署变更窗口审批 |
| U-8 | 上游 `prompts`/`resources` 能力面与 `mcp-for-cloud` 升级时的兼容性回归 | 影响 TH-32 工具契约漂移监控 | 升级前重跑核对清单 |

## 3. 四条核心时序图

### 3.1 推荐方案 A-Web：仅配置 Hub 的新客户端 → 受信浏览器接力至隔离同源 B2

> **核心不变量**：新客户端**仅配置 `<hub-host>/mcp` 与 Hub Token**；**独立 Hub 进程零接触、零暂持 Nextcloud 凭据**；隔离同源 B2 接力页在浏览器会话侧完成一次性绑定、预览与执行触发，并仅通过服务端受信内部契约回传任务绑定与脱敏结果引用。

```mermaid
sequenceDiagram
    actor Client as Client (仅配置 Hub)
    participant Browser as Browser
    participant Hub as Hub
    participant B2 as Isolated B2 (同源接力)
    participant Nextcloud as Nextcloud

    Client->>Hub: POST /mcp 提交资源请求或写意图 (Hub Opaque Token)
    Hub->>Hub: 校验 Hub Token (受众/撤销/组织/员工), 禁止透传到下游
    Hub->>Hub: 创建短时一次性 handoff_id + intent_hash (状态 PENDING)
    Hub-->>Client: 返回 PENDING + handoff_id + 指向隔离 B2 接力页的无凭据链接

    Client->>Browser: 打开隔离 B2 受信接力链接 (无 Hub/Nextcloud 凭据)
    Browser->>B2: GET B2 接力页 (handoff_id)
    B2->>Hub: 服务端内网核验 handoff_id (未过期/未消费/组织与员工标识)
    B2->>B2: 生成一次性 state + flow cookie (Lax) + PKCE S256
    B2-->>Browser: 303 重定向 Nextcloud /apps/mcp/oauth/authorize (scope=mcp)

    Browser->>Nextcloud: 登录并批准 OAuth (仅作身份证明与凭据签发)
    Nextcloud-->>Browser: 302 回跳 B2 回调 (code + state + iss)
    Browser->>B2: GET B2 回调 (携带 flow cookie)

    B2->>B2: 原子消费 state 并核对 flow cookie / redirect_uri / TTL
    B2->>Nextcloud: POST /apps/mcp/oauth/token 换取 access_token (丢弃 refresh_token)
    B2->>Nextcloud: POST /apps/mcp/ initialize 核验 X-User-Id 绑定等于 handoff 主体
    B2->>Hub: 服务端内网复核 handoff_id (PENDING 未过期) + 实时员工/组织 + Hub Token 未撤销
    Hub->>Hub: 按 ADR-012 对本次读取/预览独立执行 PDP / Grant / 执行前复核
    alt 复核或 PDP/Grant 拒绝 (如等待期间 Hub Token 撤销或 handoff 过期)
        Hub-->>B2: 拒绝放行 (零业务工具调用)
        B2->>B2: finally 释放 access_token 内存引用并提示手动 Revoke
        B2-->>Browser: 返回稳定错误码 (零上游业务工具调用)
    else 复核与 Grant 通过
        Hub-->>B2: 放行本次读取/预览调用 (含独立 Grant 与 call_id)
        B2->>Nextcloud: 执行只读或写预览 (无 confirm, 剥离 Set-Cookie)
        Nextcloud-->>B2: 返回读取结果或 plan + plan_state (零写入副作用)
        B2->>Hub: 原子条件绑定 PENDING -> BOUND (task_id + 最终 payload_hash, Hub 不见令牌)
        B2->>B2: finally 释放 access_token 内存引用并提示手动 Revoke
    end
    Note over B2,Hub: 写执行阶段按 §3.4 执行: 人工门禁 -> 再次打开 B2 接力重认证 -> 先 COMMIT 再单次发包
    Client->>Hub: 携 Hub Opaque Token 查询状态与结果
    Hub-->>Client: 返回脱敏状态、门禁链接或受控证据引用
```

- **凭据持有人**：Client 仅持 Hub Opaque Token；Browser 仅持 Nextcloud 浏览器会话与一次性 `flow` cookie；隔离 B2 仅在当次同步请求栈内短暂接触 `access_token`（`finally` 释放，零持久化、丢弃 `refresh_token`）；**Hub 全程零接触 Nextcloud 凭据**。
- **回调后/工具调用前授权复核**：用户停留在浏览器授权页期间 Hub Token 可能被撤销、`handoff_id` 可能过期或员工/组织状态变化；因此在 `initialize` 校验 `X-User-Id` 之后、任何 Nextcloud 读取/预览业务工具调用之前，B2 必须重新向 Hub 核对待办与实时 Hub `AuthorizationSource`，并按 ADR-012 对本次读取/预览独立完成 PDP / Grant / 执行前复核。任一失败即刻释放 `access_token`，上游业务工具调用次数必须为 **0**（见 `TH-39-9`）。
- **一次性绑定校验**：`handoff_id` 与 `intent_hash` 原子条件更新 `PENDING → BOUND`；主体、组织、`payload_hash` 或 `handoff_id` 任一不匹配、过期或重放即拒绝。
- **若采用兼容路径 A-Legacy**（客户端直连 B2 自行维持单一 OAuth 会话）：仅限已有 B2 客户端；若要求**新客户端**配置 B2 地址，则属须所有者单独批准的架构偏差。

### 3.2 备选方案 B — 读取（Read，Hub 单次同步内存暂持）

> 以下 §3.2、§3.3 与 §3.4 的「Hub 换取并暂持 `access_token`」片段仅适用于**所有者单独批准备选方案 B** 的低频/按需接力边界，用于完整审查 TH-39 / TH-40 最严约束；在方案 A-Web 下对应上游调用全部收敛至隔离同源 B2 边界。

```mermaid
sequenceDiagram
    actor Client as Client
    participant Browser as Browser
    participant Hub as Hub
    participant Nextcloud as Nextcloud

    Client->>Hub: POST /mcp tools/call (Hub Opaque Token)
    Hub->>Hub: 校验 Hub Token (受众/撤销/组织/员工) 拒绝透传到下游
    Hub->>Hub: 创建短时 handoff_id (绑定组织/员工/能力版本/资源范围)
    Hub-->>Client: 返回 awaiting_authorization + 受信接力链接 (无凭据)

    Client->>Browser: 打开受信接力链接
    Browser->>Hub: GET 接力页 (handoff_id)
    Hub->>Hub: 生成一次性 state + flow cookie (Lax) + PKCE S256
    Hub-->>Browser: 303 重定向 Nextcloud /apps/mcp/oauth/authorize (scope=mcp)

    Browser->>Nextcloud: 登录并点击 Allow (仅作身份证明与凭据签发)
    Nextcloud-->>Browser: 302 回跳 Hub 回调 (code + state + iss)
    Browser->>Hub: GET 回调 (携带 flow cookie)

    Hub->>Hub: 原子消费 state 并核对 flow cookie / redirect_uri / TTL
    Hub->>Nextcloud: POST /apps/mcp/oauth/token (code + code_verifier)
    Nextcloud-->>Hub: 返回 access_token + refresh_token (含 Set-Cookie)
    Hub->>Hub: 立即丢弃 refresh_token 且剥离 Set-Cookie
    Hub->>Nextcloud: POST /apps/mcp/ initialize (Bearer access_token)
    Nextcloud-->>Hub: 200 + X-User-Id (核对同组织同员工活跃绑定)
    Hub->>Hub: 复核 handoff TTL 与实时 Hub 授权 (未撤销/员工活跃), 独立校验 PDP / Grant / 执行前复核后执行只读调用
    Hub->>Nextcloud: POST /apps/mcp/ tools/call (readonly, 无 Hub Token)
    Nextcloud-->>Hub: 200 JSON-RPC 结果 (剥离 Set-Cookie)
    Hub->>Hub: finally 立即释放 access_token 内存引用并记脱敏审计
    Hub-->>Browser: 展示已完成状态 + 提示个人设置手动 Revoke 连接记录
    Client->>Hub: 查询结果 (Hub Opaque Token)
    Hub-->>Client: 返回脱敏且经授权过滤的读取结果
```

### 3.3 备选方案 B — 写预览（Write Preview，无 `confirm`）

```mermaid
sequenceDiagram
    actor Client as Client
    participant Browser as Browser
    participant Hub as Hub
    participant Nextcloud as Nextcloud

    Client->>Hub: 提交写意图 (Hub Opaque Token)
    Hub->>Hub: 校验 Hub Token 并计算规范化 intent_hash
    Hub->>Hub: 创建 handoff_id (PENDING, 绑定计划版本/步骤/组织/员工/范围)
    Hub-->>Client: 返回 PENDING + handoff_id + 预览接力链接

    Client->>Browser: 打开预览接力链接
    Browser->>Hub: GET 预览接力页 (handoff_id)
    Hub->>Hub: 生成一次性 state + flow cookie + PKCE S256
    Hub-->>Browser: 303 重定向 Nextcloud OAuth 授权页

    Browser->>Nextcloud: 登录并批准 OAuth (不构成治理确认或审批)
    Nextcloud-->>Browser: 302 回跳回调 (code + state + iss)
    Browser->>Hub: GET 回调 (携带 flow cookie)

    Hub->>Hub: 原子消费 state 并核对 handoff 期限 / flow cookie
    Hub->>Nextcloud: POST /apps/mcp/oauth/token 换取 access_token
    Nextcloud-->>Hub: 返回 access_token + refresh_token
    Hub->>Hub: 丢弃 refresh_token 并用 initialize 核对 X-User-Id 绑定
    Hub->>Hub: 复核 handoff TTL 与实时 Hub 授权 (未撤销/员工活跃), 预览作为独立只读调用 (*.preview) 经 PDP / Grant / 执行前复核放行
    Hub->>Nextcloud: POST /apps/mcp/ tools/call (无 confirm 字段)
    Nextcloud-->>Hub: 200 返回 plan (requiresConfirmation=true) + 可选 plan_state (零副作用)
    Hub->>Hub: 核对预览符合 intent_hash / 组织 / 主体 / 资源范围
    Hub->>Hub: 按 ADR-011 计算最终 payload_hash (含工具名/全部参数/confirm/plan_state/执行载荷)
    Hub->>Hub: 同事务创建或复用写任务并原子转换 PENDING -> BOUND
    Hub->>Hub: finally 立即释放 access_token 引用并写元数据审计
    Hub-->>Browser: 展示预览结果 + 独立受信决策页链接 (#174) + Revoke 提示
    Client->>Hub: 查询状态 (Hub Opaque Token)
    Hub-->>Client: 返回 BOUND + task_id + confirmation_id + payload_hash + 门禁 TTL
```

### 3.4 写执行（Write Execution，`confirm: true`，含双门禁版本与先提交再发包事务边界）

> **双门禁顺序按任务绑定的 `policy_version` 决定**（见 [HUB_EVOLUTION_DESIGN.md](../HUB_EVOLUTION_DESIGN.md) §1.3 & §3.4）：
> - **当前基线及 Phase 2（`polset_nextcloud` v1.x / ADR-011 §3.5 / PR #133）**：**先确认（900s）→ 后审批（3600s）**；
> - **Phase 3 验收后新策略版本**：**先审批 → 后短时确认**。
> - 若长时间等待导致确认或审批过期，`recheck_execution` / PEP 必须 fail closed 拒绝消费与发包，须重新签署（若 `plan_state` 变更则须重新预览绑定）。

```mermaid
sequenceDiagram
    actor Client as Client
    participant Browser as Browser
    participant Hub as Hub (或隔离 B2 执行器)
    participant DB as PostgreSQL
    participant Nextcloud as Nextcloud

    Note over Browser,Hub: 阶段一: 独立人类决策 (#174 /decisions/, 按任务绑定的 policy_version 执行)
    Browser->>Hub: 当前/Phase 2 为 先确认(900s)->后审批(3600s)，Phase 3 新策略为 先审批->后确认
    Hub->>DB: 校验 CSRF / 职责分离 / payload_hash / 任务版本并落库

    Note over Browser,Hub: 阶段二: 等待后重新在线认证 (Hub 不持久化任何 Nextcloud 凭据)
    Client->>Hub: 请求触发执行 (Hub Opaque Token + handoff_id)
    Hub-->>Client: 返回需重新在线认证链接 (绑定 BOUND 任务与 payload_hash)
    Browser->>Hub: 打开执行接力页 -> 签发新 state + flow cookie + PKCE S256
    Browser->>Nextcloud: 用户重新完成 OAuth 登录与 Allow
    Nextcloud-->>Browser: 302 回跳回调 (code + state + iss)
    Browser->>Hub: GET 回调 (携带 flow cookie)

    Hub->>Hub: 原子消费 state 并换取 access_token (丢弃 refresh_token)
    Hub->>Nextcloud: initialize 核验 X-User-Id 绑定一致

    Note over Hub,DB: 阶段三: 发包前独立事务 — 先提交再发包 (对齐设计 §3.3 与 nextcloud.py:2245-2321)
    Hub->>DB: BEGIN 事务
    Hub->>DB: 按锁序 AuthorizationSource -> Task -> TaskLease 锁验 Hub 授权与员工状态
    Hub->>DB: claim_specific_task(task_id) 领取指定任务短租约 (单调 fencing token)
    Hub->>DB: start_attempt (queued -> dispatched) 并重算 payload_hash
    Hub->>DB: recheck_execution (复核 ACL/策略版本/Grant/门禁未过期/SoD + 消费 web 确认 + 持久化调用意图)
    Hub->>DB: COMMIT 提交事务并释放数据库连接

    alt 本地复核失败或已确认 COMMIT 明确失败 (事务回滚)
        DB-->>Hub: 回滚 (确认未消费, 未提交发送意图)
        Hub->>Hub: 释放 access_token, 零上游发送, 返回稳定错误码
    else COMMIT 响应丢失或连接中断 (提交结果不明)
        DB--xHub: 无法确认事务是否已提交及确认是否已消费
        Hub->>Hub: 当前进程立即停止发送并释放 access_token (零上游发送)
        Hub->>DB: 恢复连接后按 call_id 核对持久化调用意图与确认消费记录 (未查清前禁止重新派发)
    else COMMIT 明确成功 (随后脱离 DB 事务做单次发送)
        Hub->>Nextcloud: POST /apps/mcp/ tools/call (confirm=true + plan_state, readonly=False, 零重试)
        alt 成功返回
            Nextcloud-->>Hub: 200 报告写入成功 (剥离 Set-Cookie)
            Hub->>Nextcloud: 独立授权读回核验对象/版本/摘要 (若策略要求)
            Nextcloud-->>Hub: 200 返回核验事实
            Hub->>DB: 新事务核对租约代次, 签发 StepOutput 并原子转换 BOUND -> COMPLETED
        else 上游返回 PlanChanged (requiresConfirmation=true, 明确零写入)
            Nextcloud-->>Hub: 200 新 plan (零写入副作用)
            Hub->>DB: 新事务置旧任务终态 (upstream_plan_changed), 旧确认作废, 提示重新预览绑定
        else 超时 / 断链 / 5xx / 无未执行证明的写工具错误 (isError=true 或 JSON-RPC error)
            Nextcloud--xHub: 无法证明写入未生效或无部分写入
            Hub->>DB: 新事务冻结冲突写入与下游依赖, 撤销 Grant, 保留 BOUND 进入 UNKNOWN / RECONCILING (严禁自动重放)
        end
    end

    Hub->>Hub: finally 无论成功/异常/取消/超时均释放 access_token 内存引用并记脱敏审计
    Hub-->>Browser: 展示执行/待对账结果 + 提示个人设置手动 Revoke 连接记录
    Client->>Hub: 查询最终任务状态 (Hub Opaque Token)
    Hub-->>Client: 返回任务状态与受控证据引用
```

## 4. 六大核心维度专项评估

### 4.1 凭据归属与每步持有人矩阵

| 凭据 / 令牌 | 签发方 | 合法持有人 | 生命周期 | 禁止流向 |
| --- | --- | --- | --- | --- |
| Hub Opaque Token（`audience="hub"`） | Hub（`app/identity/hub_tokens.py`） | Client | 60s–30d，支持即时撤销/轮换 | 禁止传给 Nextcloud、下游或写入日志/审计 |
| 独立受信决策页会话 cookie | Hub（`#174` `/decisions/`） | Browser | 短时 HttpOnly/SameSite | 禁止替代资源凭据或 Hub Token |
| Nextcloud 浏览器会话 cookie | Nextcloud | Browser | 由 Nextcloud 控制 | 禁止被 Hub 转交/持久化；MCP 响应 `Set-Cookie` 必须剥离 |
| OAuth `code` / PKCE `verifier` / `state` | Nextcloud / Hub | 方案 A-Web：B2 回调栈；方案 B：Hub 回调栈 | `state` 默认 300s（30–900s），一次性消费 | 禁止落盘、日志或跨浏览器复用 |
| Nextcloud `access_token` | Nextcloud | A-Legacy：Client → B2 透传；A-Web：仅隔离 B2 单次请求栈；B：Hub 单次同步请求栈 | 实测 `expires_in=3600`（不透明串） | 禁止落库、进缓存值、日志、审计、Outbox、任务载荷或后台 Worker；A-Web 下 Hub 零接触 |
| Nextcloud `refresh_token` | Nextcloud（默认签发） | A-Legacy：仅 Client；A-Web / B：**立即丢弃** | 源码常量 30 天（未实测） | 服务端严禁读取、存储、刷新或记录 |
| Checkout 直传令牌 | Nextcloud 工具调用（`files_checkout`/`files_upload`） | Client | 源码常量下载 300s / 上传 900s，单次 | ADR-011 例外：仅治理签发调用，字节直传不经治理面 |

### 4.2 授权次数与交互开销评估

| 场景 | 兼容路径 A-Legacy（已有 B2 客户端）浏览器 OAuth 次数 | 方案 A-Web / 方案 B 浏览器 OAuth 次数 | 独立人类决策次数 |
| --- | --- | --- | --- |
| 单次只读查询 | 0（假设复用客户端已有 OAuth 会话） | 1 | 0 |
| 日常 20 次只读查询 | 0（仅首次连接 1 次） | **20（不可用）** | 0 |
| 纯写预览（无 `confirm`） | 0 | 1 | 0 |
| 写（预览 + 单门禁确认） | 0 | 2（预览 1 + 执行 1） | 1（确认） |
| 写（预览 + 双门禁：当前基线先确认后审批；Phase 3 新策略先审批后确认） | 0 | 2（预览 1 + 执行 1） | 2（按策略版本顺序） |
| 写（含独立授权读回核验） | 0 | 2（同次同步请求内复核读回，或按需再加 1） | 同上 |

### 4.3 连接记录增长与清理边界（情景模型估算，非已测上限）

依据 [W3-38](W3-38-nextcloud-mcp-spike.md) 补测.2 与 `mcp-for-cloud` v1.4.0 源码：

- 即使**不请求** `offline_access`，上游仍默认签发 `refresh_token` 并在「Your connected clients」留存 1 条记录（单次授权与撤销已实测）；
- 上游无标准 `revocation_endpoint`；用户级接口为 `DELETE /apps/mcp/api/my/connections/{id}`（能否用 MCP `access_token` 调用属未知项 **U-1**）；
- **未实测假设声明**：`REFRESH_TTL` = **30 天**为源码常量；重复授权是否合并或新增记录、刷新轮换（`OAuthStore::rotate`）是否递增记录数、到期后是否物理清理均属未知项 **U-2**。下表为基于显式假设的**情景估算**，不能当作已测上限。

| 使用强度（单员工，30 天） | A-Legacy 授权次数 | A-Legacy 估算留存条数（假设持续复用同一客户端且刷新轮换不新增条目） | A-Web / B 浏览器授权次数 | A-Web / B 估算留存条数（假设每次授权新增 1 条、无合并与清理） | 待验证项与评估 |
| --- | --- | --- | --- | --- | --- |
| 日均 50 次读取 | 1 次初始 + 刷新 | 1（模型估算） | 1 500 | 1 500（模型估算） | 依赖 **U-2** 核实；高频场景不可采用每次弹窗授权 |
| 日均 3 次低频写（预览+执行各 1 次） | 1 次初始 + 刷新 | 1（模型估算） | 180 | 180（模型估算） | 依赖 **U-1**（能否自动撤销）与 **U-2** |
| 周均 2 次低频写（预览+执行各 1 次） | 1 次初始 + 刷新 | 1（模型估算） | 16–18 | 16–18（模型估算） | 仅在此量级配合页面 Revoke 提示可评估接受 |

### 4.4 等待后重认证与时间窗对齐

| 层级 | 当前值 | 出处 |
| --- | --- | --- |
| OAuth `state` / PKCE 一次性条目 | 默认 300s（允许 30–900s） | [config.py](../../app/security/approval/config.py) |
| 受信决策页会话 | 默认 600s（允许 30–1800s） | [config.py](../../app/security/approval/config.py) |
| `RecheckCache` 回验缓存 | 默认 30s（硬顶 60s，缺盐禁用） | [recheck_cache.py](../../app/integrations/nextcloud/recheck_cache.py) |
| 任务确认门禁 TTL | 900s | [ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md) §3.6 |
| 任务审批门禁 TTL | 3600s | [nextcloud.py](../../app/tasks/connectors/nextcloud.py) |
| Nextcloud `access_token` | 3600s（实测 `expires_in`） | W3-38 补测.2 |
| Checkout 下载 / 上传令牌 | 300s / 900s（源码常量） | W3-38 §3.12 |

- **重认证与门禁过期阻断**：因为服务端不持久化 `access_token` 或 `refresh_token`，预览后等待人工决策的场景在触发执行时均须重新在线认证。**若等待期间确认（900s）或审批（3600s）已过期**，发包前事务内 `recheck_execution` / PEP 一律 fail closed 阻断（零上游发送、不消费过期门禁），须重新签署；若上游对象变化导致 `plan_state` 变更，还须重新预览并绑定新的 `payload_hash`。

### 4.5 撤权传播与多面联动

1. **Nextcloud 侧 Revoke**：实测即时生效（后续请求立即返回 401 `invalid_token`）。若开启 `RecheckCache`（最长 60s），缓存最多延迟本地受理判断，但转发至上游仍会被 401 拒绝，**不会产生上游副作用**。
2. **Hub Opaque Token 撤销 / 轮换**（Issue `#164` / PR `#181` 待合入）：按 `AuthorizationSource -> Task -> TaskLease` 锁序与派发串行化；先撤销则禁止新派发并撤销未使用 Grant，旧任务不自动继承轮换后的新令牌；已提交发送意图的在途任务保留状态并进入对账，禁止追加写入。
3. **员工停用 / 渠道解绑**：同时在 Hub 入口与发包前复核实时 `active` 状态及当前员工组织归属；任一失效立即阻断，不影响历史审计与证据留存。

### 4.6 失败分类与对账边界

| 失败场景 | 是否有副作用 | 治理处置 |
| --- | --- | --- |
| 用户取消授权 / `state` 重放或过期 / `flow` cookie 不符 | 否 | 拒绝请求，保持原待办状态不变，零上游调用 |
| 令牌端点失败 / 429 / 节流（`x-nextcloud-bruteforce-throttled`） | 否 | 稳定错误码拒绝，**不自动重试**（防放大爆破节流） |
| 本地复核失败 / 已确认 `COMMIT` 明确失败（事务回滚，未发出上游请求） | 否 | 事务确认回滚、确认未消费，**零上游发送**，释放内存令牌 |
| **`COMMIT` 响应丢失或连接中断（提交结果不明）** | **上游无发送，但库内提交状态未知** | 当前进程立即停止并**零上游发送**、释放内存令牌；重连后按 `call_id` 核对持久化调用意图与确认消费记录，**未查清前禁止重新派发**（见 `TH-40-9`） |
| **可证明未执行的明确前置拒绝**（如未知工具 `-32602`、权限/模块未发布、只读/预览调用业务拒绝） | **否**（仅限只读或具备明确未执行证明者） | 解析 MCP 结果层判定失败，禁止误判 HTTP 200 为成功 |
| **已发送写调用返回 `isError=true` 或 JSON-RPC 错误（缺少无副作用证明）** | **未知**（可能已发生部分写入） | 按设计 §5.2 撤销 Grant、保留 `BOUND` 进入 `UNKNOWN` / `RECONCILING`、冻结冲突写入并人工对账，**严禁自动重放**（见 `TH-40-10`） |
| 上游返回 `PlanChanged`（`requiresConfirmation=true`） | 否（明确零写入） | 旧任务转终态（`upstream_plan_changed`），旧确认已消费作废，须重新预览绑定 |
| 写请求发包后超时 / 断链 / 5xx | **未知** | 冻结下游依赖与冲突写入、撤销 Grant、保留 `BOUND` 进入 `UNKNOWN` / `RECONCILING`，**禁止自动重放** |
| 已消费一次性确认后发生中断 | 未知 | 严禁复用旧确认；确认无副作用后须建新任务并重新履行全部门禁 |
| Checkout 令牌签发成功后传输失败 | 直传侧未知 | 治理仅覆盖签发调用；须在业务侧核对对象状态，禁止静默重试签发 |

## 5. TH-39 与 TH-40 验证矩阵（供 `#171` 落地验收）

当前状态统一标注为 **`未实现（设计门槛）`**；全部负向测试须在 `#171` 实施后以真实命令、退出码与提交 SHA 留证（对齐 [threat-model.md](../security/threat-model.md)）。

### 5.1 TH-39：接力回调被替换、重放或跨员工绑定

| 编号 | 攻击面 / 向量 | 目标边界 | 必需控制 | `#171` 负向测试用例 | 期望拒绝与审计 | 当前状态 |
| --- | --- | --- | --- | --- | --- | --- |
| TH-39-1 | 替换回调 `redirect_uri` | OAuth 授权/回调 | 精确校验配置允许的 HTTPS 回调地址，拒绝任意参数覆盖 | 伪造外域或路径篡改的 `redirect_uri` 发起回调 | 拒绝，不换取令牌、不写绑定 | 未实现（设计门槛） |
| TH-39-2 | 重放已消费 `state` | 回调接口 | `OneTimeStore` 原子消费（单次有效） | 同一 `(code, state)` 连续提交两次 | 第二次 4xx 拒绝，零上游请求 | 未实现（设计门槛） |
| TH-39-3 | 跨浏览器会话登录 CSRF | 回调接口 | 绑定 `flow` cookie（SameSite=Lax）与 `state` | 用浏览器 B 的回调 URL 在无 `flow` cookie 或不同 cookie 下提交 | 拒绝，不换取令牌、不签发会话 | 未实现（设计门槛） |
| TH-39-4 | 跨员工绑定（A 的意图用 B 的 Nextcloud 账号回调） | 回调 + 绑定解析 | 核对 `X-User-Id` 对应员工与组织等于 `handoff_id` 发起主体 | 员工 A 发起待办，员工 B 完成 OAuth 回调 | 拒绝，记 `identity_rejected`（脱敏），任务不变 | 未实现（设计门槛） |
| TH-39-5 | 跨企业绑定 / 停用员工或企业 | 绑定解析 | 核对 `company_id` 与实时 `active` 状态 | 其他公司或已停用员工账号回调 | 拒绝，不推进待办 | 未实现（设计门槛） |
| TH-39-6 | 预览后篡改参数或 `plan_state` | `PENDING -> BOUND` / 写执行 | 校验 `intent_hash` 与 JCS `payload_hash` 全量一致 | 预览后修改路径/参数/`plan_state` 再提交绑定或执行 | 拒绝（`payload_hash_mismatch`），旧门禁不可复用 | 未实现（设计门槛） |
| TH-39-7 | 过期 `handoff_id` / `state` / 确认或审批门禁 | 接力全流程 | 绑定前校验短时 TTL，发包前复核确认与审批有效期 | 推进时钟超过 `state_ttl` / `handoff` TTL / 确认 900s / 审批 3600s | 拒绝且不消费过期门禁、零上游发送 | 未实现（设计门槛） |
| TH-39-8 | 重复提交 `PENDING -> BOUND`（不同任务或摘要） | 状态转换 | 原子条件更新；相同返回原记录，不同一律拒绝 | 并发提交相同 `handoff_id` 绑定两个不同 `payload_hash` | 仅首个成功，第二个拒绝 | 未实现（设计门槛） |
| TH-39-9 | **浏览器等待授权期间 Hub Token 被撤销或 `handoff_id` 过期** | 回调后 / 工具调用前复核 | `initialize` 后、任何业务工具调用前重核待办、主体与实时 Hub 授权，并独立执行 PDP / Grant / 执行前复核 | 发起接力后、回调前撤销 Hub Token 或推进时钟过 `handoff` TTL，再完成 OAuth 回调 | 拒绝并立即释放 `access_token`，**业务工具调用次数为 0**，零 `BOUND` 绑定 | 未实现（设计门槛） |

### 5.2 TH-40：Hub 暂持上游令牌时被复用、泄漏或写结果失真

| 编号 | 攻击面 / 向量 | 目标边界 | 必需控制 | `#171` 负向测试用例 | 期望拒绝与审计 | 当前状态 |
| --- | --- | --- | --- | --- | --- | --- |
| TH-40-1 | 跨请求复用暂持 `access_token` | Hub / B2 内存 | 仅限当次同步请求局部栈，不挂全局/会话对象 | 首次回调完成后发起第二次请求不重新认证 | 拒绝并要求重新在线认证 | 未实现（设计门槛） |
| TH-40-2 | 异常 / 取消 / 超时未释放引用 | 请求生命周期 | `try/finally` 清理并置空局部变量 | 注入超时、`CancelledError`、上游 500 故障 | 引用立即释放，无残余对象挂留 | 未实现（设计门槛） |
| TH-40-3 | 保留或使用 `refresh_token` | 令牌兑换 | 响应解析仅提取 `access_token`，立刻丢弃 `refresh_token` | 返回带合成标记 `refresh_token` 的令牌响应 | 全库/内存/日志/审计无标记，无刷新请求 | 未实现（设计门槛） |
| TH-40-4 | 合成标记全链路泄露 | 日志/审计/Outbox/Task/错误 | 统一遮蔽封装 + 元数据白名单 | 用唯一合成令牌跑通成功、业务拒绝、500 与超时 | 全表、日志、响应、Outbox 零出现标记原文或哈希 | 未实现（设计门槛） |
| TH-40-5 | Hub Token 与 Nextcloud 凭据互换 | 双面入口 | 禁止按令牌形状回退 | Hub 令牌发往 B2/上游；Nextcloud 令牌发往 Hub | 双方各自返回 401，上游请求头不含 Hub 令牌 | 未实现（设计门槛） |
| TH-40-6 | 写请求失败自动重试放大 | 转发层 | `readonly=False` 严禁自动重试 | 模拟写调用 500/超时 | 恰好发送 1 次上游请求，进入 `UNKNOWN` | 未实现（设计门槛） |
| TH-40-7 | 上游凭据进入后台 Worker / 任务表 | 调度边界 | 严禁写入 `tasks`、`outbox_events`、`worker` 上下文 | 提交绑定任务并检查序列化与 Worker 领取 | 数据库与 Worker 参数零上游凭据字段 | 未实现（设计门槛） |
| TH-40-8 | 响应透传上游 `Set-Cookie` | 网关响应头 | 无条件剥离 `Set-Cookie`，仅保留必要 `WWW-Authenticate` | 模拟上游返回 `Set-Cookie` 与 401 挑战 | 返回给客户端无 `Set-Cookie`，401 保留 `WWW-Authenticate` | 未实现（设计门槛） |
| TH-40-9 | 撤权、提交前失败或 `COMMIT` 响应丢失后仍发起发送或盲目重派 | 派发复核 / 事务边界 | 发包前实时核验 + 先 `COMMIT` 再发包 + 区分确认回滚与提交结果不明 | 分别模拟：(a) 撤权后再触发；(b) 提交前注入异常确认回滚；(c) 数据库已提交后断连丢失 `COMMIT` 响应 | (a)(b) 零发送且 (b) 确认未消费；(c) 当前进程零发送，重连后按 `call_id` 核对持久化意图与确认消费记录，未查清前拒绝重新派发 | 未实现（设计门槛） |
| TH-40-10 | **部分写入后返回工具错误**（`isError=true` / JSON-RPC error） | 结果分类与对账 | 缺少明确未执行证明的写工具错误一律按 `UNKNOWN` 处理 | 模拟写工具在执行副作用后返回 HTTP 200 + `isError=true` 或 JSON-RPC error | 任务保留 `BOUND` 并进入 `UNKNOWN` / `RECONCILING`、撤销 Grant、冻结冲突写入、**严禁自动重放** | 未实现（设计门槛） |

## 6. 所有者审阅决策清单

请项目所有者审阅并明确答复以下 4 项后，再决定是否解除 `#171` 编码冻结：

1. **边界选型**：
   - 采纳**推荐方案 A-Web**（仅配置 Hub 的新客户端经受信浏览器接力至隔离同源 B2，独立 Hub 零暂持 Nextcloud 凭据）；
   - 或批准架构偏差要求新客户端直接配置隔离 B2 地址（**A-Legacy 扩围**）；
   - 或批准**备选方案 B**（低频写/按需接力允许 Hub 单次同步内存暂持）。
2. **前置补测授权**：是否批准用专用测试账号执行 **U-1**（验证 `DELETE /apps/mcp/api/my/connections/{id}` 能否用 MCP `access_token` 自助删除）、**U-2**（验证 `REFRESH_TTL` 与重复授权条目合并/清理）与 **U-3**（验证非回环 HTTPS `redirect_uri` 注册及元数据发现）？
3. **连接记录策略**：若无自动撤销能力，是否接受低频场景下仅由页面提示用户前往 Nextcloud 个人设置手动 Revoke（并明确残余记录容忍上限）？
4. **放行决定**：签字前维持 `#171` 编码冻结；签字后按选定方案推进 `#171`（并将 §5 全部适用 TH-39 / TH-40 用例作为 `#171` 合并门禁）。
