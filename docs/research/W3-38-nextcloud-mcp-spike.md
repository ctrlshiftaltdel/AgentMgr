# W3-38 — Nextcloud MCP 真实环境只读 Spike（Issue #108）

- 日期：2026-12-19
- 执行：Execution Agent（Issue #108，分支 `chore/108-nextcloud-mcp-spike`）
- 目标上游：`<nextcloud-url>` 上的 Nextcloud 实例 + 第三方应用「MCP for Cloud」
- 凭据：专用测试账号（`<test-account>`）的账号口令，Basic 认证；口令仅在探测进程内从本地环境文件按键名读取，未回显、未落盘、未进任何命令行参数
- 证据文件：探测脚本与全部原始输出在仓库外草稿目录（`<scratch-dir>`），不入库；本报告只含脱敏后的结构化事实
- 占位符约定：`<nextcloud-url>`（Nextcloud 实例地址）、`<test-account>`（专用测试账号）、`<scratch-dir>`（仓库外草稿目录）
- 请求总量：执行者**52 次记录在案**（其中 **3 次**为执行者客户端缺陷造成的无害 GET 探测，HTTP 405 空 body——首轮共 4 个请求，第 4 个是 OCS 的合法 GET 并正常成功；另有约 10 次 SDK 内部协议请求与 4 次 Master 预检脚本复跑未逐条入台账），远低于 150 次上限；无认证失败重试循环。台账文件此后另追加 19 条 `master-*` 行，为 Master 独立复测的请求，不属于执行者探测
- 副作用核查：除第 8 项的**恰好一次**无 `confirm` 预览外，未调用任何非 `read` 工具；预览后经只读 `files_list` 核对未产生任何对象；未对 Nextcloud 发送任何 PUT / DELETE / PATCH；未完成任何 OAuth 授权流程；未创建任何凭据

## 1. 摘要结论表

| # | 实测项 | 结论 | 一句话证据 |
|---|---|---|---|
| 1 | Basic 与 OAuth Bearer 凭据形态 | **部分验证** | Basic（账号口令）对 OCS/`initialize`/`tools/list` 全通（200）；无凭据与无效 Bearer 均 401 且带 RFC 9728 `resource_metadata` 挑战；真实 Bearer 无令牌未测；应用密码未测 |
| 2 | 凭据 → uid 的最轻量方式 | **已验证** | OCS `cloud/user` 1 次（1254 B）含 `data.id`；更轻量的是**任何已认证响应的核心 `X-User-Id` 头**（0 解析，值与测试账号一致，97 B 的 `mcp_status` 响应也携带） |
| 3 | `tools/list` 条目结构 | **已验证** | 顶层键恰为 `annotations`/`description`/`inputSchema`/`name`/`title`；无 `module`/`operation`/`version`/`_meta`；58 个非 read 工具全部带 `confirm`（boolean、永不 required）；27 个工具入参带 `plan_state` |
| 4 | `mcp==2.3.0` 握手与 `server/discover` | **已验证** | SDK 握手成功（协议协商 2025-06-18，102 工具）；SDK 原生 `session.discover()` 与裸 JSON-RPC `server/discover` 均 200（`resultType=complete`、支持 4 个协议版本、无会话 id = 无状态） |
| 5 | Host / Origin 校验 | **已验证** | 无 `Origin` 200；同源 `Origin` 200；外域 `Origin` 403 空 body；外域 `Host` 仍 200（Host 不被校验） |
| 6 | 只读调用与结果体量 | **已验证** | `files_list`（9 条、5803 B、无分页参数无截断标记）、`files_search`（未命中 169 B）、`calendar_list_calendars`（2 个、473 B）；单次最大响应为 `tools/list` 159 336 B |
| 7 | 上游拒绝形态 | **部分验证** | 未知工具/无权模块/不存在路径都是 **HTTP 200 + 业务层错误**（`-32602` 或 `isError=true`），认证失败才是 401；停用用户无法实测 |
| 8 | 写工具预览（无 `confirm`） | **已验证** | `files_mkdir` 恰好一次预览 → 200，返回可读 plan + `structuredContent`（`requiresConfirmation=true`、`recoverable=true`），**无 `plan_state` 字段**；只读核对确认零副作用 |
| 9 | Login flow v2 与应用密码端点 | **部分验证** | `POST /index.php/login/v2` → 200（`login`/`poll.token`/`poll.endpoint`，只记字段名）；`cloud/user/apppasswords` 不存在（404）、`core/getapppassword` 未认证 401（路由存在）；自撤销 DELETE 未发（只读边界），流程后半段（批准）未走 |
| 10 | `module`/`operation` 能力映射来源 | **已验证** | `tools/list` 刻意不暴露（上游源码注释明示）；运行时可经 `mcp_guide(tool=<name>)` 逐工具取回（文本行 `Module: … Grant operation: …` + `structuredContent.module`）；授权键封闭词汇 = `GrantCatalog::CATALOG`，静态映射另可由 README v1.4.0 工具表 + 源码定义离线生成，并用 `tools/list` 工具名做一致性校验；模块名 ≠ 工具名前缀（`people` 模块的工具是 `users_search`） |
| 11 | 受信页面二次验证两条候选路径 | **部分验证** | (a) 同源会话：匿名 `Set-Cookie` 全部 `Secure+HttpOnly+SameSite`（Path=/），结构上同源页面必收到会话 cookie，实际转交核验未做；(b) OAuth 自托管客户端：元数据齐全（PKCE 仅 S256、公共客户端、`client_id_metadata_document_supported=true`），授权端点未认证统一 401（redirect_uri 差异不可观测），伪造 code → 400 `invalid_grant` |
| 12 | 文件直传通道（checkout） | **已验证** | 令牌由 `files_checkout`（权限键 `files.edit`）与 `files_upload`（确认后）签发；下载 5 分钟 / 上传 15 分钟、单次使用、绑定用户+文件+ETag；大小上限为管理员可配 `checkout-limit`（MiB）与 PHP `post_max_size` 取小；无效令牌 GET → 404「Invalid edit link.」 |
| 13 | 暴力破解防护的来源地址归因 | **部分验证** | 核心节流器按「受信代理校正后的客户端 IP/子网」归因（源码 `getRemoteAddress()`：仅当 `REMOTE_ADDR ∈ trusted_proxies` 才读 `forwarded_for_headers`，默认 `HTTP_X_FORWARDED_FOR`）；上游 OAuth token 端点显式 `#[BruteForceProtection]`；无真实失败流量实测归因 |

结论分布：已验证 8 项，部分验证 5 项，无「整体未验证」项（个别子问题未验证，见 §5）。

## 2. 环境与边界

- 上游：Nextcloud 35.0.3；「MCP for Cloud」**1.4.0**（上游开源仓库 `sintax-tech/mcp-for-nextcloud`，tag `v1.4.0`）。版本由 Master 核对（执行者未复核主机侧），协议面由执行者实测：`initialize` 回报 `protocolVersion 2025-06-18`、`serverInfo {"name":"mcp-for-cloud","version":"1.4.0"}`，与主机侧核对一致。
- 协议：MCP Streamable HTTP（JSON，非 SSE）；`initialize` 响应**不带 `Mcp-Session-Id`**，服务器无状态；`notifications/initialized` → 202 空 body。`initialize` 能力：`prompts`/`resources`/`tools`（三者皆有，`resources` 能力值得关注但本期未测）。
- 凭据类型：**Basic + 账号口令**（所有者未生成应用密码，本报告所有"Basic"结论均指账号口令；应用密码的差异未实测）。OAuth 访问令牌不存在（未完成授权流程），只测了无效 Bearer / 缺失凭据的 401 形态。
- 测试账号授权面：`tools/list` 发布 **102 个工具**。**工具名前缀**（13 个）：`activity`/`availability`/`calendar`/`deck`/`files`/`forms`/`mail`/`mcp`/`notifications`/`routines`/`status`/`tasks`/`users`；**授权模块名**（`mcp_guide` 列出、对账号可用的 12 个）：`files`/`calendar`/`tasks`/`deck`/`people`/`mail`/`forms`/`activity`/`notifications`/`availability`/`status`/`routines`。两者**不是同一回事**：模块 `people` 的唯一工具是 `users_search`（前缀 `users`，账号的工具列表里没有任何 `people_*` 工具；上游 README v1.4.0 模块表作「People | `users_search`」），模块 `mcp`（`mcp_status`/`mcp_guide`）不出现在授权模块清单里。其中 `readOnlyHint=true` 44 个、`false` 58 个；`mcp_guide` 明示「Grants and disabled apps are already applied」，即列表已按该账号授权过滤。
- 只读边界执行情况：见文首「副作用核查」。探测期间唯一的意外是执行者客户端初期把 **3 个**带 body 的 JSON-RPC 请求误发为 GET（HTTP 405，空 body；`initialize`/`notifications/initialized`/`tools/list` 各 1 次，台账可查）——属只读探测请求的方法错误，无副作用；已修正后重发。

## 3. 逐项结果

以下「方法」列为脱敏后的请求描述；状态码与字节数均来自真实响应（台账在 `<scratch-dir>/requests.log`）。

### 3.1 实测项 1 — Basic 与 OAuth Bearer

| 方法 | 状态 | 关键观察 |
|---|---|---|
| `GET /ocs/v1.php/cloud/user?format=json`，Basic（账号口令） | 200 | `ocs.data.id` = 测试账号名；`enabled=true`；`groups` 含 1 个组；响应 1254 B |
| `POST /apps/mcp/` `initialize`，Basic | 200 | 1428 B；`serverInfo` mcp-for-cloud 1.4.0 |
| `POST /apps/mcp/` `initialize`，**无凭据** | 401 | 空 body（0 B）；`WWW-Authenticate: Bearer resource_metadata="<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource", scope="mcp"`（RFC 9728 成立） |
| `initialize` / `tools/list`，**无效 Bearer** | 401 ×2 | 同上 Bearer 挑战（`resource_metadata` + `scope`）；空 body |
| Basic（**不存在的用户名**，恰好 1 次，按派发授权） | 401 | **无** `WWW-Authenticate`；body `{"message":""}`（14 B）——形态与无凭据 401 不同 |

**结论**：Basic（账号口令）**已验证**可用。Bearer 的 401 挑战形态（含 RFC 9728 发现路径与 `scope="mcp"`）**已验证**；真实 Bearer 的端到端可用性**未验证**（无令牌，见 §5）。应用密码**未验证**。补充源码事实（上游 v1.4.0）：Bearer 由应用自有的 `AccessTokenAuthenticator` 验证并绑定 `resource`（`<nextcloud-url>/apps/mcp/`），Basic/会话身份由 Nextcloud 核心解析（`McpController::authenticate()`）。

### 3.2 实测项 2 — 凭据 → uid 的最轻量方式

| 方法 | 状态 | uid 信息 | 体量 |
|---|---|---|---|
| OCS `cloud/user?format=json`，Basic | 200 | `ocs.data.id`（= 登录名） | 1254 B |
| `mcp_status`（`tools/call`） | 200 | **不含 uid**（纯文本 "MCP endpoint available"） | 97 B |
| 任意已认证响应的 `X-User-Id` 响应头 | — | 值 = 登录名（实测与测试账号一致） | 0 解析 |

**结论**：**已验证**。最轻量路径是核心 `X-User-Id` 响应头：Nextcloud 核心为每个已认证的 AppFramework 响应统一附加（核心源码 `lib/public/AppFramework/Http/Response.php`：`$mergeWith['X-User-Id'] = $user->getUID()`），实测在 OCS 与 MCP 端点响应上都存在且值一致。注意依赖「核心为已登录请求附加该头」这一行为，属核心实现细节而非上游应用契约，ADR 引用时应注明。OCS `cloud/user` 是结构化备选（一次请求同时拿到 `enabled`/组数等回验事实）。uid 精确形态：`data.id` 与 `X-User-Id` 均等于登录名（小写形式）；大小写变体**未验证**（不在只读边界内做失败探测）。「OAuth 令牌只被 MCP 端点接受」：源码证实 Bearer 验证绑定 MCP `resource` 且仅上游应用自有令牌走此路径（`isOwnBearer` + audience 校验），实测未做 → **部分验证**。

### 3.3 实测项 3 — `tools/list` 条目结构

`POST /apps/mcp/` `tools/list`（Basic）→ 200，159 336 B，102 工具，无 `nextCursor`。

- 顶层键并集：`annotations`、`description`、`inputSchema`、`name`、`title`（恰好 5 个）。
- **无** `module`、`operation`、`version`、`_meta`、`outputSchema`。
- `annotations` 键并集：`title`、`readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint`。
- **全部 58 个非 read 工具的 `inputSchema.properties` 均含 `confirm`**：type boolean、`required` 不含它（永不 required）、全部工具的描述文本完全一致（要点：「先向用户展示 plan 并获明确同意才传 true；不传则不改任何东西，只返回 plan」）。
- **27 个工具的入参含 `plan_state`**（`files_share`/`files_unshare`/`files_set_tag`/`files_add_comment`/`deck_*`/`forms_*`/`availability_set_absence`/`routines_create_mail_card` 等）：type string、不 required；描述要点：「plan 的不透明值，与 `confirm: true` 一起原样回传；若状态已变则不写任何东西，返回新 plan」。README（v1.4.0）说明其本质是对预览缓存身份的 HMAC。
- 版本来源：`tools/list` 条目**不带版本**；可见来源有二——`initialize.serverInfo.version`（1.4.0）与 `server/discover` 结果的 `_meta["io.modelcontextprotocol/serverInfo"]`（同 name/version）。二者一致。
- 无 `outputSchema`；`inputSchema` 均 `additionalProperties:false`（有参工具）/`type:object`。

**结论**：**已验证**。上游源码与实测互相印证：`ToolRegistry::list()` 的注释明言「tools/list 只携带客户端展示与校验所需字段；grant 的 module、operation 与 app 留在服务端给 guide」。

### 3.4 实测项 4 — `mcp==2.3.0` SDK 兼容性与 `server/discover`

方法：`uv run --no-project --with "mcp==2.3.0" --with httpx python <脚本>`（`<scratch-dir>/probe_02_sdk.py`）。

- 2.3.0 的客户端入口是 `mcp.client.streamable_http.streamable_http_client`（下划线命名，二元组返回，无 `get_session_id`）；Basic 头经 `create_mcp_http_client(headers={"Authorization": "Basic …"})` 注入，握手**成功**。
- SDK `initialize` 成功：`protocol_version=2025-06-18`、`server_info` mcp-for-cloud 1.4.0、能力 `prompts/resources/tools`；SDK `list_tools` 成功：102 工具（SDK 结果模型的 `cache_scope`/`ttl_ms`/`result_type` 字段为 SDK 缺省值填充，服务端裸 JSON 未携带——记录以免误读）。
- **`server/discover` 存在且被支持**：裸 JSON-RPC `POST /apps/mcp/` `server/discover` → 200（1582 B）；结果字段：`resultType=complete`、`supportedVersions=["2026-07-28","2025-11-25","2025-06-18","2025-03-26"]`、`ttlMs=0`、`cacheScope=private`、`capabilities`（同 initialize）、`instructions`、`_meta`（含 serverInfo）。SDK 2.3.0 原生 `session.discover()` 调用**成功**（这是 SDK 的新扩展 API，非 MCP 2025-06-18 标准方法）。
- 服务器无状态：无 `Mcp-Session-Id` 头，无会话终结需求。

**结论**：**已验证**。AgentMgr 若以 `mcp==2.3.0` 作为客户端 SDK 可直连上游；`server/discover` 是上游支持的扩展发现方法（含版本协商信息），可用于目录生成前的兼容性探测。

### 3.5 实测项 5 — Host / Origin 校验

各 1 次 `initialize`（Basic）：

| 变体 | 状态 | 观察 |
|---|---|---|
| 不带 `Origin`（基线） | 200 | 通过 |
| `Origin` = 同源 | 200 | 通过（响应 1430 B） |
| `Origin` = `https://example.invalid` | **403** | 空 body（0 B），无错误说明 |
| `Host` 头 = 外域值（连接仍指向真实主机） | **200** | 完整 initialize 结果，Host 不被校验（落到默认站点照常服务） |

**结论**：**已验证**。上游只校验 `Origin`（与授权服务器地址比较 scheme/host/port，源码 `McpController::authenticate()`），不校验 `Host`。对 AgentMgr 同源拦截的含义：客户端可见地址不变时 `Origin` 本来就是同源值，原样转发即可通过；AgentMgr → 上游的**内部直连不带 `Origin` 天然放行**；`Host` 改写不会在上游失败，但 ADR §3.9.2「原样转发 Host」仍应保留（为的是 Origin 同源语义与授权服务器 URL 一致，而不是因为上游会拒绝）。

### 3.6 实测项 6 — 只读工具调用与结果体量

先读 `inputSchema` 确认参数（`files_list` 只有 `path`，无分页参数；`files_search` 有 `query`/`limit`(1–100, 默认 25)/`mode`(auto|name)）：

| 调用 | 状态 | 响应字节数 | 结构 |
|---|---|---|---|
| `files_list {path:"/"}` | 200 | 5803 | 9 条；条目键 `access`/`contentType`/`isDir`/`mtime`/`name`/`path`/`size`；无截断标记 |
| `files_search {query:<未命中串>, limit:5, mode:"name"}` | 200 | 169 | 结构键 `files`/`full_text_active`/`search_mode` |
| `calendar_list_calendars` | 200 | 473 | 2 个日历；条目键 `name`/`owner`/`path`/`writable` |
| `mcp_guide`（无参） | 200 | 107 989 | 文本 3069 B（模块清单）+ `structuredContent`；列出的模块：files(28)/calendar(9)/tasks(7)/deck(26)/people(1)/mail(7)/forms(12)/activity(1)/notifications(2)/availability(2)/status(3)/routines(2) |
| `mcp_guide {tool:"files_list"}` | 200 | 12 047 | 单工具详情（见实测项 10） |

业务数据（文件名、日历名等）未记录。**结论**：**已验证**。要点：`files_list` 无分页与截断机制（响应体量随目录内容线性增长，`tools/list` 159 KB 是本期观测到的单响应上限）；`files_search` 自带 limit；`mcp_guide` 是大响应面（107 KB），治理面如转发它需预算上限。

### 3.7 实测项 7 — 上游拒绝形态

| 场景 | 方法 | 状态 | 错误形态 |
|---|---|---|---|
| 未知工具 | `tools/call` 不存在的名字 | 200 | JSON-RPC error `-32602`「Unknown tool」（151 B） |
| 无权模块 | `mcp_guide {module:"logs"}`（guide 只读，logs 未授权该账号） | 200 | `result.isError=true` + 文案「无此模块可用，可用模块是 …」（272 B） |
| 无权/不存在路径 | `files_list {path:"/zzq…不存在…zzq"}` | 200 | `result.isError=true` +「Resource not found in Nextcloud.」（122 B） |
| 认证失败 | Basic 不存在用户名（1 次） | 401 | 无挑战头，`{"message":""}` |
| 认证失败 | 无凭据 / 无效 Bearer | 401 | Bearer 挑战（见实测项 1） |
| 停用用户 | — | — | **未验证**（不能停用测试账号） |

**结论**：**部分验证**（缺停用用户）。关键事实：上游把业务拒绝（无权/不存在）表达为 **HTTP 200 + `isError`/JSON-RPC error**，只有认证与授权通道问题才用 HTTP 4xx。AgentMgr 治理面不能以「HTTP 200」误判成功——必须解析 MCP 结果层；转发失败重试的判定也不能只看状态码。

### 3.8 实测项 8 — 写工具预览（无 `confirm`，恰好一次）

方法：`tools/call files_mkdir {path:"/zzq-spike108-onetime-mkdir"}`（**无 `confirm`**，一次性明显名称）→ 200（765 B）。

- `content[0].text`：可读 plan（含目标路径、「Nothing was changed. Confirm to execute.」语义）。
- `structuredContent` 键：`access`/`action`/`created`/`createdIn`/`message`/`path`/`recoverable`/`requiresConfirmation`/`shared`/`title`/`tool`；标量：`requiresConfirmation=true`、`recoverable=true`。
- **`plan_state` 不在返回中**（`files_mkdir` 不需要回传状态）。27 个带 `plan_state` 工具的形态：入参 type string、不 required、描述为「plan 的不透明值原样回传」；README v1.4.0 说明其值是对预览缓存身份的 HMAC（未实测预览值本身——那需要预览这类工具，超出「恰好一次」授权）。
- 预览后 `files_list {path:"/"}`（只读核对）→ 200，仍 9 条，无任何含探测标记的对象。**零副作用。**

**结论**：**已验证**（`plan_state` 具体值形态为部分验证）。上游源码（`WriteGate`）与实测一致：无 `confirm` 永远到不了模块，plan 信封恒有 `requiresConfirmation:true`；带 `plan_state` 的工具在确认后若状态变化会返回新 plan（`PlanChanged`）——这正好支撑 ADR §3.5 把 `plan_state` 纳入 payload 哈希的设计。

### 3.9 实测项 9 — Login flow v2 与应用密码自撤销端点

- `POST /index.php/login/v2`（未认证，**恰好一次**）→ 200（402 B）：字段名 `login`、`poll.token`、`poll.endpoint`，与 Nextcloud 文档一致。`login` 字段是带令牌的页面 URL（只记路径前缀 `/login/v2/flow/…`）。**未轮询、未在任何页面批准**（未产生任何凭据）。
- 应用密码自撤销：`GET /ocs/v2.php/cloud/user/apppasswords`（未认证）→ **404**（OCS meta 998，路由不存在）；`GET /ocs/v2.php/core/getapppassword`（未认证）→ **401**（OCS meta 997「Current user is not logged in」，路由存在、要求登录）。按只读边界**未发送任何带凭据的 DELETE**；该路由的 DELETE 语义以 Nextcloud 文档为准（Login flow v2 文档：对 `core/getapppassword` 的 DELETE 撤销当前应用密码）。

**结论**：**部分验证**。端点与发起流程已验证；流程后半段（浏览器批准、应用密码生成）与自撤销动作未验证（需所有者配合完成一次授权，见 §5）。

### 3.10 实测项 10 — `module` / `operation` 的能力映射来源

1. **`tools/list` 不暴露**（实测项 3 + 上游源码注释「留在服务端，给 guide」）。
2. **运行时逐工具取回**：`mcp_guide {tool:"files_list"}` 文本第 7 行即「Module: Files (`files`). Grant operation: `read`.」；`{tool:"files_delete"}` → 「Module: Files (`files`). Grant operation: `delete`.」；`structuredContent.module="files"`、`structuredContent.tool.confirmation=["confirm"]`（`files_delete` 为 `["confirm","confirm_shared"]`）。粒度 = 每工具 1 次调用（102 次可全量枚举；模块级 guide 只给 module + 读写分类，不给 operation）。
3. **静态离线映射与操作集合**：上游 v1.4.0 README 的工具表逐行给出「工具名 → 权限键」（如 `files_checkout | files.edit`、`files_upload | files.create`）；源码模块定义带 `module`/`operation`（`ToolRegistry::present()`）。操作词汇有**两层，均来源可核对**：
   - **授权操作目录（管理员可授予的 `<module>.<operation>` 键）——封闭集合**：`GrantCatalog::CATALOG`（v1.4.0 `mcp/lib/Access/Grants/GrantCatalog.php`，模块作者文档 `docs/en/adding-a-module.md` 指明其为唯一词汇来源）。逐模块清单：`files`=read/edit/create/move/restore/share/link/delete/tags/comments；`notes`=read/create/edit/move/delete；`deck`=read/create/edit/move/delete/labels；`contacts`=read/create/edit/delete；`tasks`=read/create/edit/delete；`calendar`=read/create/edit/move/delete/transfer/availability；`people`=read；`talk`=read/reply/attach/quote/create；`logs`=read；`mail`=read/messages/attachments/flags/move/draft/send/save；`tables`=read/create/edit/schema/share；`forms`=read/results/create/edit；`polls`=read/results/links/create/configure/options/options.remove/share/invite；`collectives`=read/create/edit/move/collective.create/members；`activity`=read；`notifications`=read/dismiss；`availability`=read/absence；`status`=read/edit；`routines`=prepare/meeting/mailtask。注意其中含**非动词键**（`mail.messages`/`mail.attachments`/`deck.labels`/`files.tags`/`files.comments`/`tables.schema`/`calendar.availability`/`collective.create`/`options.remove` 等）。
   - **工具定义 `operation` 字段的取值（ADR 能力名 `nextcloud.<module>.<operation>` 的直接输入）——已见值（对 v1.4.0 全部模块定义源码的提取，约 140 个定义，含本账号未发布模块；非穷举，升级复核时须重新提取）**：`read`、`create`、`edit`、`delete`、`move`、`restore`、`share`、`transfer`、`send`、`comments`、`tags`、`absence`、`dismiss`、`meeting`、`mailtask`、`attach`、`reply`、`quote`、`save`、`schema`。构造函数文档只写「`read`，或它执行的写」，不构成封闭枚举；`ToolPresentation::DESTRUCTIVE_OPERATIONS` 另预留 `replace`（但 `files_replace` 实际声明 `edit`）；`send` 仅由 Mail 的 `SendMessage` 使用（`mail.send` 授权，Mail 应用未启用或版本不受支持时整个工具不发布——测试账号的 102 工具里就没有它）。
   - `annotations` 由 operation 派生（`ToolPresentation::annotations`：`readOnlyHint ⟺ operation==read`；`destructiveHint` 由 `DESTRUCTIVE_OPERATIONS={delete,restore,transfer,move,edit,replace,reply,attach,quote}` 派生、模块可加强；`idempotentHint` 由 `{read,restore}` 派生）。
4. **同一工具按入参落到不同授权键（`grantAnyOf`）**：`files_share`/`files_unshare` 的定义恒为 `operation: 'share'`、`grantAnyOf: ['share','link']`——共享给个人/组消费 `files.share`，创建公开链接消费 `files.link`（README v1.4.0 工具表第 379–380 行「files.share (person/group) or files.link (link)」；源码 `ShareFile.php`/`UnshareFile.php`）。敏感读同理：`calendar_check_availability`/`calendar_suggest_times` 是 `operation: 'read'` + `grantAnyOf: ['availability']`，`mail` 的消息/附件读是 `operation: 'read'` + `grantAnyOf: [mail.messages / mail.attachments]`。`ToolDefinition` 对 `grantAnyOf` 的定义是「写操作类型取决于入参时的授权备选」，且 guide 的越权文案按 `grantAnyOf ?? [operation]` 拼接。**对 ADR 的含义**：能力名仍可取定义字段（`nextcloud.files.share@1.4.0` 单值），但 (a) 每次调用实际消费的权限键要按入参解析后记入审计元数据；(b) 门禁类别可按操作映射（`share` 与 `link` 在 ADR §4 都属审批类，此例不受影响），但 #111 建目录时不得把 `grantAnyOf` 工具拆成多个能力名，除非所有者决定按授权键拆分；(c) payload 哈希本就覆盖全部入参（§3.5.3），入参变化即失配，与该机制吻合。
5. **权限键语义**（README）：`<module>.<operation>`（如 `files.read`、`mail.messages`、`files.delete`）；组授予 `mcp_group_grants`、用户覆盖偏好 `grant_<module>_<operation>`；默认表：read 除 `logs.read` 外默认 Allow，全部写与 `_system.eligible` 默认 Deny；组只授予（Allow），个人覆盖可 Allow/Deny；LDAP 等非 Database 后端的组**不可**授予权限。
6. **模块名 ≠ 工具名前缀**（「废弃名称前缀推断」的最直接实例）：模块 `people` 的唯一工具是 `users_search`（README v1.4.0 模块表作「People | `users_search`」；`GrantCatalog` 中 `people` 模块仅 `read` 一个授权操作），账号的 `tools/list` 里没有任何 `people_*` 工具；模块 `mcp`（`mcp_status`/`mcp_guide`）不在授权模块清单里。按「工具名前缀 = 模块名」推断会把 `users_search` 归进一个并不存在的 `users` 模块。

**结论**：**已验证**。ADR §10.7 的答案：`tools/list` 条目不携带 `module`/`operation`；推荐组合 = **离线静态映射表（按上游版本钉住）+ 会话建立时用 `tools/list` 工具名做一致性校验 + 对抽查工具用 `mcp_guide` 逐工具核对 Grant operation 行**。`annotations.readOnlyHint` 可作为初筛信号但非权威（它是派生值）。

### 3.11 实测项 11 — 受信页面二次验证的两条候选路径

**(a) 浏览器会话转交（方案 A）**：

- 匿名 `GET /`（未跟随重定向）→ 302；`Set-Cookie`（只记名与标志，不记值）：会话 cookie（`oc<实例前缀>` 形态）、`oc_sessionPassphrase`、`__Host-nc_sameSiteCookielax/strict`；全部 `Path=/`、`Secure`、`HttpOnly`、`SameSite`（Lax/Strict）。
- 同源部署（AgentMgr 挂在同域路径）下浏览器**必然**把这些 cookie 发给 AgentMgr 页面；`HttpOnly` 只挡 JS 读取，不妨碍服务端转交。
- OCS 的 CSRF 机制 = `OCS-APIRequest: true` 请求头：无该头的浏览器型请求拿不到 OCS API 响应（本次探测全程带该头）。会话 cookie 能否被 MCP 端点当作身份：源码证实可（`authenticate()` 先看 `userSession->getUser()`，即会话身份可用；注释明示「Basic + app password, Nextcloud token」三类身份）。
- **实际「浏览器登录 + 转交核验出 uid」未做**（需所有者配合）→ **部分验证**。ADR §3.7 对方案 A 的「凭据敏感性最高」顾虑不因本次结果减轻。

**(b) OAuth 自托管客户端（方案 B）**：

- 发现链完整（均 200，未认证可读）：`/apps/mcp/.well-known/oauth-protected-resource`（229 B；`resource="<nextcloud-url>/apps/mcp/"`、`authorization_servers=["<nextcloud-url>/apps/mcp"]`、`scopes_supported=["mcp"]`）→ `/apps/mcp/.well-known/oauth-authorization-server`（762 B；`issuer=<nextcloud-url>/apps/mcp`、`authorization_endpoint=/apps/mcp/oauth/authorize`、`token_endpoint=/apps/mcp/oauth/token`、`jwks_uri=/apps/mcp/.well-known/jwks.json`、`code_challenge_methods_supported=["S256"]`、`grant_types=["authorization_code","refresh_token"]`、`response_types=["code"]`、`token_endpoint_auth_methods=["none"]`（纯公共客户端）、`client_id_metadata_document_supported=true`）。根路径 `/.well-known/*` 404（发现必须经 401 挑战里的 `resource_metadata` URL 或 MCP 路径前缀）。`openid-configuration` 变体存在（同文档）。
- 授权端点（未认证，各 1 次）：合法 loopback `redirect_uri` 与外域 `redirect_uri` 均 → **401** JSON「Current user is not logged in」，二者不可区分。原因：控制器缺 `#[PublicPage]`（要求登录），核心在参数校验之前就拒绝；带浏览器的会话请求才会进入 consent 页面（源码：`TemplateResponse`/`RedirectResponse`，consent POST 受核心 CSRF 保护）。**redirect_uri 校验差异未验证**（需要登录态）。
- 令牌端点（恰好 1 次，伪造 `authorization_code`）→ **400** `{"error":"invalid_grant","error_description":"Invalid authorization code"}`。标准 OAuth 错误形态。
- **未提交任何登录表单、未批准任何 consent、未产生任何凭据。**

**结论**：**部分验证**。方案 B 的全部静态要素（发现、PKCE 约束、公共客户端、已启用的 native 回环客户端 `nextcloud-mcp-native`）已验证；端到端授权流程未走（需所有者一次浏览器授权）。新事实：上游支持 RFC 客户端元数据发现（`client_id_metadata_document_supported`），AgentMgr 未来可能免手工注册客户端（待验证）。**对 §3.7 的重要修订输入：方案 B 下 consent 决定发生在上游页面**（用户被带离 AgentMgr 受信页面去上游登录并批准），ADR 的「决定动作在受信页面完成」需要把上游 consent 步骤纳入时序描述。

### 3.12 实测项 12 — 文件直传通道（checkout）

- **令牌签发者**：`files_checkout`（`tools/list` 描述 + README 工具表：权限键 `files.edit`、`destructiveHint=true`、非 read）签发**下载 + 上传**两个链接；`files_upload`（权限键 `files.create`）在 `confirm: true` 后返回 `uploadUrl`。入参含 `etag`（预读 ETag，不一致则不写）与 `confirm_shared`（个人文件夹外必须）。
- **有效期与绑定**（`tools/list` 描述 + README v1.4.0 一致）：下载 5 分钟 / 上传 15 分钟（源码常量 `CheckoutService::DOWNLOAD_TTL=300s`、`UPLOAD_TTL=900s`）；**单次使用**；绑定「用户 + 文件 + 当前 ETag」。大小上限：管理员可配 `checkout-limit`（MiB，≥1，经 `/apps/mcp/api/checkout-limit`）与 PHP `post_max_size` 取小。
- **流向**：`GET/PUT/POST /apps/mcp/checkout/{token}` 是**公开路由、无 CSRF**（上游 routes.php 注释：「path 里的 token 就是凭据，所以这些路由故意公开且无 CSRF」）——字节在客户端与 Nextcloud 之间直达，不经任何治理面。这与 ADR §3.9.6 的「有意例外」描述一致。
- 实测：`GET /apps/mcp/checkout/<无效令牌>`（恰好 1 次）→ **404**「Invalid edit link.」（18 B，响应含 `Content-Disposition` 头名）。未实测真实字节流（那需要先成功签发 token，涉及写工具确认调用，超出授权）。

**结论**：**已验证**（签发工具、TTL、绑定、上限机制、无效令牌形态；实际 PUT 上传字节流未测）。

### 3.13 实测项 13 — 暴力破解防护的来源地址归因

结合上游/核心源码、Nextcloud 核心文档语义与 Master 提供的主机事实（执行者未复核主机侧）：

1. **归因机制**（Nextcloud 核心源码 `lib/private/AppFramework/Http/Request.php::getRemoteAddress()`）：取 `REMOTE_ADDR`；仅当其命中系统配置 `trusted_proxies` 时，才按 `forwarded_for_headers`（**默认 `['HTTP_X_FORWARDED_FOR']`**）逆序逐跳读取，跳过仍属受信代理的项，返回第一个非受信 IP。
2. **节流器**（核心 `IThrottler`/`Throttler`）：按 IP/子网记录失败并延迟后续登录尝试（首次失败后从 200 ms 起，上限 25–30 s）；按 `action` 键分桶。
3. **上游应用的事实**（v1.4.0 源码）：OAuth token 端点显式 `#[BruteForceProtection(action: 'mcp_oauth_token')]` 且失败时调用 `$response->throttle(...)`；MCP 协议端点的 Basic/会话身份交给**核心**会话解析（应用自身不节流 Basic 失败）——即 Basic 失败是否入核心节流取决于核心对 Basic 认证路径的处理（对 DAV 路径核心明确节流；对 AppFramework 路由的 Basic 路径未逐一核实）。
4. **主机事实**（Master 核对）：`trusted_proxies` 配了 1 项；`forwarded_for_headers` 未设（默认 `X-Forwarded-For`，与核心默认一致）；宿主 nginx 存在 `proxy_set_header X-Forwarded-For $remote_addr;`，但该指令所属站点块未确认（未验证项）。
5. **实测**：本 spike 的 1 次不存在用户名 401 是否被记入节流无从外部观测。

**结论**：**部分验证**。对 AgentMgr 转发设计的**明确要求**（喂给 TH-36 / §3.1.6 的修订）：

- AgentMgr → 上游的受控转发必须把**真实客户端 IP** 放进 `X-Forwarded-For`（追加语义），且保证从上游回溯的代理链（宿主 nginx → AgentMgr）都在 `trusted_proxies` 内；否则上游把所有失败归因到 AgentMgr 出口地址，一次口令爆破会连坐全部用户（共享延迟/封禁）。
- 当前宿主 nginx 的 `X-Forwarded-For $remote_addr` 若位于 AgentMgr 流量经过的站点块，会**丢弃**到达 nginx 之前的转发链（`$remote_addr` 是直连对端）——部署设计必须明确「AgentMgr 在哪一跳、谁负责追加客户端 IP」，并列入 #116/#117 的部署验收（核对上游看到的地址 = 真实客户端地址）。
- B2 面自身的限流（按来源 + 身份哈希）仍是第一道防线，不能依赖上游节流兜底。

## 4. 对 ADR-011 的影响（修订建议；未改动 ADR 与契约文档本身）

| ADR 条目 | 实测结果 | 建议修订 |
|---|---|---|
| §1 上游事实 1–5 | OAuth 2.1 元数据/端点形状、连接资格语义、confirm/plan_state 载荷形状全部落实 | 按本文 §3 的字段级事实把「待 #108」标注升级为实测标注（注明 Basic=账号口令、应用密码差异未测） |
| §3.1 身份来源（第 1/2 条） | OCS 回验可行（200 + `data.id`）；新增更轻量的核心 `X-User-Id` 响应头；上游 fail-closed 503 语义与源码吻合、**未实测**（`PolicyUnavailable` → 503 + `Retry-After: 1` 出自 `McpController.php`，需上游策略不可用才触发，超出只读边界） | 回验端点冻结为 OCS `cloud/user`，`X-User-Id` 头列为低成本旁证（注明「核心行为、非上游应用契约」）；补充：上游业务拒绝是 HTTP 200 + `isError`，回验成功判据不能只看 HTTP 状态码 |
| §3.1 第 3 条（uid 形态） | uid = 登录名（`data.id`/`X-User-Id` 均同） | 回填：uid 形态为登录名字符串；大小写变体未测，绑定表匹配建议按精确匹配 + 审计 |
| §3.1 第 6 条 / TH-36 | 归因链完整（§3.13） | 把「真实客户端 IP 经受信代理头传给上游」从部署要求细化为：AgentMgr 追加（不覆盖）XFF；宿主 nginx 指令归属核查列入 #116；补充上游 token 端点有显式节流、Basic 失败归核心 |
| §3.2 权限透传 | `tools/list` 按用户过滤证实（guide 文案 + 源码 `definitions()` 逐请求重读授权）；权限键默认表获取（read Allow 除 logs.read、写 Deny、eligible Deny、LDAP 组不可授予） | §3.2.2「上游已发布」机制证实且上游**每次请求重读授权**；默认表数据可进 `polset_nextcloud` v1.0.0 的生成输入（#111） |
| §3.3 能力命名（第 1/5 条） | `module`/`operation` 不在 `tools/list`（§10.7 答案）；操作词汇两层均来源可核对：授权键 = `GrantCatalog::CATALOG`（v1.4.0 封闭清单，含 `mail.messages` 等非动词键），定义字段 `operation` 已见 20 个值（read/create/edit/delete/move/restore/share/transfer/send/comments/tags/absence/dismiss/meeting/mailtask/attach/reply/quote/save/schema；非穷举，升级复核重提取）；`files_share`/`files_unshare` 按 `grantAnyOf` 按入参消费 `files.share` 或 `files.link`；模块名 ≠ 工具名前缀（`people` ↔ `users_search`）；静态映射来源 = README v1.4.0 工具表 + 源码定义 + GrantCatalog；运行时逐工具 `mcp_guide` 可取回 | §10.7 关闭：推荐「离线静态映射（钉上游版本）+ `tools/list` 名称一致性校验 + `mcp_guide` 抽查」三件套；废弃「名称前缀推断」备选（不必再考虑）；能力名取定义字段单值，`grantAnyOf` 工具实际消费的授权键按入参解析后记入审计；是否按授权键拆分能力名留 #111 决定 |
| §3.3 第 2 条（版本来源） | 版本可见来源两处：`initialize.serverInfo.version` 与 `server/discover._meta`；`tools/list` 无版本 | 版本来源补充 `server/discover`；`upstream_self_reported` 语义不变 |
| §3.4 生命周期 | 无冲突新事实；`PlanChanged` → 新 plan 信封证实 | 无需修订；可在 §3.4.2 补一句「上游确认调用状态变化时返回新 plan，payload 哈希失配即拒绝（§3.5.3）与上游行为吻合」 |
| §3.5 门禁组合 | 预览/confirm/plan_state 语义实测吻合（信封恒 `requiresConfirmation:true`；`confirm` 永不 required；`plan_state` 为 HMAC 字符串） | §3.5.1 的「上游文档说明」升级为实测；目录生成的 confirm 信号输入补 `annotations` 派生关系（`readOnlyHint ⟺ read`）作为初筛说明（权威仍是静态映射的 operation） |
| §3.6 渠道绑定 | 无直接实测项 | 无修订 |
| §3.7 受信页面认证（方案 A/B） | B 的全部静态要素验证 + **consent 决定发生在上游页面**（新增事实）；A 的 cookie 结构可行、核验端点存在（MCP 端点接受会话身份） | §3.7 修订：方案 B 时序需加入「上游 consent/登录跳转」步骤（受信页面把用户带到上游完成批准，回跳后 AgentMgr 才能核验）；若所有者坚持「决定动作完全在受信页面」，方案 B 需要把上游 consent 视为凭据签发步骤而非决定步骤，二者的审计语义要在 #114 前定稿 |
| §3.9 同源拦截（第 2/3/6 条） | Origin 校验实测（外域 403）；Host 不校验；无 Origin 放行（内部直连天然安全）；checkout 路由公开、token 即凭据、TTL/绑定/上限落实 | §3.9.2 补充「上游不会因 Host 失败，原样转发 Host 的理由是同源语义而非上游强制」；§3.9.6 例外补实测参数（下载 5 min/上传 15 min、单次、user+file+ETag 绑定、checkout-limit 可配）；内部直连端点形态仍未验证（保持 #116/#117） |
| §3.10 凭据与审计 | 无冲突；新增体量事实（`tools/list` 159 KB、`mcp_guide` 108 KB） | 目录生成建议补充响应体量预算；其余不变 |
| §10.6 checkout 例外 | 例外参数全部落实；token 即凭据、路由公开无 CSRF | 支持维持「治理在令牌签发」立场；把 TTL/绑定/上限写进剩余风险记录；#117 验收只需覆盖协议端点 |
| §10.7 module/operation 可见性 | 已回答（不可见；映射三件套可行） | 关闭该开放问题；映射生成与校验写进 #111/#112 的输入 |
| 契约文档 U1–U13 | — | U11（OAuth 元数据）→ 已验证；U12（uid 形态）→ 已验证（登录名；大小写未测）；U5 → 已验证（不暴露；映射来源落实）；U10 → 已验证（TTL/绑定/上限）；U13 → 已过时（服务开关现已启用，本次全通） |

## 5. 未验证项与需要的所有者配合

| 项 | 未验证内容 | 需要的配合 |
|---|---|---|
| 1/9/11(b) | 真实 OAuth Bearer 的端到端可用性（initialize/tools/list 带 Bearer）；Bearer 身份下核心 `X-User-Id` 头是否仍存在、OCS 是否接受 Bearer（直接决定 #110 对 Bearer 的回验实现方式）；授权 consent 流程；应用密码与账号口令在 Basic 上的行为差异；应用密码自撤销 | 所有者用测试账号在浏览器完成**一次**上游授权（生成真实 Bearer/凭据，存放方式同本次），并告知；执行者即可补测（仍只读） |
| 11(a) | 浏览器已登录会话经受信代理转交上游核验出 uid 的实际链路 | 所有者用测试账号在浏览器登录一次，配合受信页面原型联调（#114 前） |
| 2 | uid 大小写变体行为；OAuth 令牌「只被 MCP 端点接受」的端到端实测 | 前者不建议实测（会制造额外失败记录）；后者随 Bearer 补测 |
| 7 | 停用用户的拒绝形态 | 所有者愿意时临时停用一个**另一个**专用测试账号再测（本次账号不可停用） |
| 12 | checkout 真实签发 + 下载/上传字节流 | 涉及写工具的确认调用（`confirm: true`）与文件写入，超出本 Issue 授权；建议在后续实现 Issue 的沙箱目录内做 |
| 13 | 真实失败流量的归因观测（上游日志看到的地址） | 部署/主机侧操作（occ 日志或上游审计查看），属 #116/#117 |
| 4 | `prompts`/`resources` 能力的实际内容（`initialize` 宣告了这两项能力，本期未调用 `prompts/list`/`resources/list`） | 可在后续核对清单补充（只读，低风险） |

## 6. 脱敏说明

以下内容被有意不记录、不落盘、不进本报告：

1. 测试账号口令（全程仅在 Python 进程内从本地环境文件按键名读取；未进命令行、环境变量导出、日志、异常栈或任何文件）。
2. 真实域名、IP、主机名、个人路径、账号名——一律以 `<nextcloud-url>`、`<test-account>`、`<scratch-dir>` 占位。
3. 上游返回的**业务数据**：文件名、目录名、日历名、日历条目内容、邮件/看板/表单内容、显示名、邮箱、组名（仅记录「组数 = 1」）、分享对象。只记录字段名、类型、条数、字节数、状态码。
4. Login flow v2 响应中的令牌值与授权 URL 完整内容（只记字段名与路径前缀形态）；`Set-Cookie` 值（只记 cookie 名与属性标志）。
5. 探测脚本与全部原始输出（含真实域名与账号的请求台账、`tools_full.json`、guide 全文）只存在于 `<scratch-dir>`，不入库、不进 PR。

## 附：探测方法索引（脱敏，含可复现调用形式）

约定：`<python>`＝uv 管理的 CPython 3.13 解释器；`<uv>`＝uv 可执行文件；`<scratch-dir>`＝仓库外草稿目录；`<repo-root>`＝仓库根（其下 `.env` 为本地环境文件，只被脚本按键名读取）。所有调用都在 shell 内先 `export PYTHONIOENCODING=utf-8`；执行者台账请求数以 `<scratch-dir>/requests.log` 中执行者行为准（Master 复测另追加 `master-*` 行 19 条，不计入）。

| 步骤（脚本在 `<scratch-dir>`） | 调用形式（占位符） | 覆盖实测项 | 台账请求数 |
|---|---|---|---|
| `probe_01_core.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_01_core.py` | 1/2/3/10/12 基础 | 8（其中 3 次为 GET 误发 405；OCS 用户接口 2 次） |
| Master 预检脚本复跑对照 | `cd <repo-root> && PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_base.py`（Master 编写；4 次请求未入执行者台账，见脚注） | 1/3/4 对照 | 0（未入台账） |
| `probe_02_sdk.py` | `PYTHONIOENCODING=utf-8 <uv> run --no-project --with "mcp==2.3.0" --with httpx python <scratch-dir>/probe_02_sdk.py` | 4 | 6（裸 `server/discover`；SDK 内部协议请求约 10 次不逐条入台账） |
| `probe_03a_schema.py`（tools/list 全量留档） | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_03a_schema.py` | 3 | 1 |
| `probe_03_readtools.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_03_readtools.py` | 2/6/10 | 6（`mcp_status`/`mcp_guide` 全量/`mcp_guide` 单工具/`files_list`/`files_search`/`calendar_list_calendars` 各 1） |
| `probe_03b_guide_detail.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_03b_guide_detail.py` | 10 | 1（`mcp_guide {tool:"files_list"}` 全文留档） |
| `probe_04_reject.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_04_reject.py` | 1/7 | 7（未知工具/无权模块/不存在路径/不存在用户名 401 ×1/无凭据/无效 Bearer ×2） |
| 内联一次性脚本（401 挑战详情） | 同上解释器；请求 = 无凭据 `initialize`，打印 `WWW-Authenticate` 全文（域名打码） | 1 | 1 |
| `probe_05_origin.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_05_origin.py` | 5 | 3（同源 `Origin`/外域 `Origin`/外域 `Host` 各 1） |
| `probe_06_preview.py`（`files_mkdir` 预览恰好一次 + 只读核对） | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_06_preview.py` | 8 | 2 |
| `probe_07_loginflow.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_07_loginflow.py` | 9/11(a) | 4（login v2 恰好 1 次；应用密码端点候选 2 次未认证 GET；匿名首页 1 次） |
| `probe_08_oauth.py`（四个 well-known 候选路径） | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_08_oauth.py` | 11(b) | 5 |
| 内联一次性脚本（MCP 路径下授权服务器元数据） | 同上解释器；请求 = 未认证 `GET /apps/mcp/.well-known/oauth-authorization-server` | 11(b) | 1 |
| `probe_08b_endpoints.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_08b_endpoints.py` | 11(b) | 3（authorize 合法/非法 redirect_uri 各 1；token 伪造 code 1） |
| `probe_09_checkout.py` | `PYTHONIOENCODING=utf-8 <python> <scratch-dir>/probe_09_checkout.py` | 12 | 1 |
| 内联一次性脚本（`mcp_guide {tool:"files_delete"}` + `openid-configuration` 变体） | 同上解释器 | 10/11(b) | 2 |
| 内联一次性脚本（`server/discover` 的 `_meta` 补充） | 同上解释器 | 3 | 1 |

本列合计 **52**，即台账中执行者的全部行（含 3 次 GET 误发 405）。另有两类请求**未入台账**、故不计入本列：Master 预检脚本复跑 4 次（见上表对应行）、`probe_02_sdk.py` 的 SDK 内部协议请求约 10 次。

上游源码引用（`sintax-tech/mcp-for-nextcloud` tag `v1.4.0`）：`mcp/lib/Mcp/Tools/ToolRegistry.php`（`list()` 只回传 5 键；逐请求重读授权；`present()` 内含 module/operation）、`mcp/lib/Mcp/Confirmation/WriteGate.php`（confirm 注入与预览信封）、`mcp/lib/Mcp/Guide/ToolGuide.php`（单工具文本含 `Grant operation` 行）、`mcp/lib/Mcp/Tools/ToolPresentation.php`（annotations 由 operation 派生；`DESTRUCTIVE_OPERATIONS`/`IDEMPOTENT_OPERATIONS`）、`mcp/lib/Mcp/Tools/ToolDefinition.php`（`operation`/`grantAnyOf` 字段语义）、`mcp/lib/Access/Grants/GrantCatalog.php`（授权操作目录，权限键封闭词汇）、`mcp/lib/Controller/McpController.php`（Origin 校验、身份解析、503 语义）、`mcp/lib/Controller/OAuthController.php`（`#[BruteForceProtection]`、throttle）、`mcp/appinfo/routes.php`（checkout 公开路由、well-known 元数据路由）、`mcp/README.md`（工具 → 权限键表、TTL 常量、授权默认表、模块表）、`docs/en/adding-a-module.md`（模块作者规则，指向 GrantCatalog）。Nextcloud 核心引用（master 分支）：`lib/private/AppFramework/Http/Request.php::getRemoteAddress()`、`lib/public/Security/Bruteforce/IThrottler.php`、`lib/public/AppFramework/Http/Response.php`（`X-User-Id`）。

## 补测（Issue #123，2026-12-19）：OAuth Bearer 的可用性与身份解析

- 日期：2026-12-19
- 执行：Master（本机脚本，单次会话）；所有者在浏览器用专用测试账号完成一次授权，第一阶段结束后在界面撤销；审查由 Reviewer Subagent 提供第二意见，Master 对验收负责
- 目的：#108 只用 Basic（账号口令）完成了实测。本节补上 Bearer 凭据的三件事：对 MCP 端点的可用性、Bearer 下如何取得 uid、授权与撤销流程的形态
- 请求总量：**11 次**（换令牌 1、握手 2、`tools/list` 1、只读工具 2、OCS 1、WebDAV 1、撤销后 3）；全部只读，未调用任何非 `read` 工具
- 副作用：专用测试账号下产生一条授权记录，所有者已在第一阶段结束后撤销
- 凭据处理：授权码与访问令牌只存在于脚本进程内存，未落盘、未打印；脚本结束即丢弃。未使用、未记录任何账号口令

### 补测.1 方法与边界

1. 本机脚本在回环地址的随机端口监听，生成 PKCE（S256）与 `state`，给出授权链接。
2. 所有者在浏览器的隐私窗口打开授权链接（避免带入已登录的其它账号），用专用测试账号登录并点「Allow」。
3. 上游回跳到本机回环地址，带回授权码；脚本先核对 `state`，再在令牌端点换取令牌。
4. **身份保险**：握手后先确认令牌对应的身份是专用测试账号，确认不了就不调用任何工具。本次经响应头确认后才继续。
5. 第一阶段探测完成后，所有者在个人设置中断开该客户端；脚本用同一个令牌再发三次只读请求。

只请求了 `scope=mcp`，**没有**请求 `offline_access`。

### 补测.2 结果

| #123 实测项 | 结论 | 一句话证据 |
|---|---|---|
| 1 Bearer 可用性 | **已验证** | `initialize` / `notifications/initialized` / `tools/list` / `mcp_status` / `files_list` 全部 200 / 202；工具面与响应体量同 Master 复测的 Basic 结果（见实测项 1） |
| 2 Bearer 下如何得到 uid | **已验证** | MCP 端点的每个已认证响应都带 `X-User-Id`，值等于专用测试账号；OCS `cloud/user` 带 Bearer → 401；令牌是不透明串，不能本地解析 |
| 3 无效 / 过期 Bearer 的拒绝形态 | **部分验证** | 撤销后三个请求均 401，挑战带 `error="invalid_token"`；自然过期未测 |
| 4 授权流程形态 | **部分验证** | 同意页出现、回调参数、令牌响应已验证；未请求 `offline_access` 仍然签发刷新令牌；没有客户端自助撤销的标准端点（源码）；刷新流程与授权码有效期未测 |
| 5 撤销后的响应形态 | **已验证** | 个人设置中撤销后立即 401，`initialize` 与 `mcp_status` 的响应不再带 `X-User-Id` |

**实测项 1 — 可用性（已验证）。** 凭据由 Basic 换成 Bearer 后：

| 请求 | 状态 | 字节数 | 与 Basic 对比（基线为 Master 复测） |
|---|---|---|---|
| `initialize` | 200 | 1428 | 相同 |
| `notifications/initialized` | 202 | 0 | 相同 |
| `tools/list` | 200 | 159 336 | 相同：102 个工具，`readOnlyHint=true` 44 个 |
| `tools/call` `mcp_status` | 200 | 95 | 相同，文本「MCP endpoint available」 |
| `tools/call` `files_list {path:"/"}` | 200 | 5801 | 相同：9 条 |

对比基线是 Master 在 #108 审查时用 Basic 复测的结果：`mcp_status` 95 字节、`files_list` 5801 字节。§3.2 与 §3.6 记录的执行者首轮数字是 97 与 5803 字节，相差 2 字节；`initialize` 与 `tools/list` 两处与执行者的数字完全相同。

对同一账号，Bearer 与 Basic 看到的工具面一致。ADR-011 的能力目录不因凭据类型而变化。

**实测项 2 — uid 的取得（已验证）。**

- MCP 端点的 4 个已认证响应（`initialize`、`tools/list`、两次 `tools/call`）都带 `X-User-Id`，值等于专用测试账号。Bearer 由上游应用自有认证器验证后，核心仍会附加这个响应头（见 §3.2 的出处说明）。
- `mcp_status` 的返回文本不含 uid，身份只在响应头里。
- 访问令牌是 52 个字符的不透明串，不是 JWT，AgentMgr 无法本地解析或验签。元数据声明了 `jwks_uri` 与 RS256，但本次令牌响应的键只有 `access_token` / `token_type` / `expires_in` / `refresh_token` / `scope`，没有 ID 令牌。
- OCS `cloud/user` 带 Bearer → **401**（OCS 状态码 997「Current user is not logged in」，无 `WWW-Authenticate`）。**OCS 不接受 Bearer**，§3.2 记录的 OCS 回验只对 Basic 成立。

**实测项 3 — 拒绝形态（部分验证）。** 撤销后三个请求（`initialize`、`tools/list`、`mcp_status`）均为 HTTP 401、0 字节；`initialize` 与 `mcp_status` 的响应不再带 `X-User-Id`，`WWW-Authenticate` 为：

```text
Bearer error="invalid_token", resource_metadata="<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource", scope="mcp"
```

与 §3.1 记录的无效 Bearer 挑战相比多了 `error="invalid_token"`。自然过期（非撤销）的令牌形态未测，需要等待 3600 秒。

**实测项 4 — 授权流程形态（部分验证）。**

- 回调地址：回环主机不限制端口。上游源码 `RedirectUriMatcher` 对 `127.0.0.1` / `[::1]` / `localhost` 的回环地址按「端口无关」匹配；实测用随机端口成功。
- 授权请求的必备参数（上游源码 `AuthorizationValidator`）：`response_type=code`、S256 的 `code_challenge`（43 个字符）、已注册的 `redirect_uri`；`resource` 可选，缺省即 MCP 端点；`scope` 缺省即 `mcp`。
- 同意页（上游源码 `consent.php`，本次未独立观察页面内容）：显示账号显示名、客户端名、回调主机；对本机客户端提示「This client returns to a program on your own computer. Only continue if you started this connection yourself.」；按钮为「Allow」与「Cancel」；说明文字称可随时在个人设置中断开。
- 回调参数：`code`、`state`、`iss`（与元数据的 `authorization_response_iss_parameter_supported` 一致）；`state` 核对通过。
- 令牌端点：HTTP 200，196 字节；`token_type=Bearer`、`expires_in=3600`、`scope=mcp`。
- **刷新令牌：没有请求 `offline_access` 也签发了 `refresh_token`。** 上游默认给客户端一个长期凭据。刷新流程本身未执行，授权码有效期未测（换令牌在数秒内完成）。
- **授权流程会在用户的个人设置里留下一条带刷新令牌的连接记录。** 分两步：上游源码 `OAuthController::consent` 在同一事务里建立用户的「已连接」状态与授权码；「Your connected clients」列表里的条目是随后换令牌时写入的授权记录（`OAuthStore`，含刷新令牌）。个人设置页面的文案是「MCP clients you signed in with OAuth. Revoking signs a client out at once; you can sign in again later.」。Master 未独立观察该记录在页面上的呈现；所有者随后在该列表执行撤销，令牌立即失效（实测项 3、5）。
- **没有供客户端自助撤销的标准端点。** 上游源码 v1.4.0：发现元数据（`ServerMetadata`）未声明 `revocation_endpoint`，路由里与 OAuth 相关的只有 `authorize`、`consent`、`token` 三个。撤销入口是个人设置的「Revoke」，或以用户本人身份调用应用接口 `DELETE /apps/mcp/api/my/connections/{id}`；MCP 访问令牌能否用于该接口未验证。
- 刷新令牌的有效期常量为 30 天，刷新时轮换（上游源码 `TokenLifetime::REFRESH_TTL`、`OAuthStore::rotate`；未实测）。

**实测项 5 — 撤销（已验证）。** 入口是 MCP 应用的个人设置「Your connected clients」：对列表中的客户端执行撤销。上游 v1.4.0 源码中该按钮文案为「Revoke」，确认框文案称撤销后客户端立即退出登录。所有者操作的具体控件 Master 未独立观察；实测撤销后同一令牌立即 401（见实测项 3）。

### 补测.3 额外观察

- **WebDAV 不接受 Bearer。** `PROPFIND /remote.php/dav/files/<test-account>/`（`Depth: 0`）带 Bearer → HTTP 401，`WWW-Authenticate: Basic realm="Nextcloud", charset="UTF-8"`。OAuth 访问令牌只被 MCP 端点接受，不能用于 WebDAV，也不能用于 OCS。除上游工具签发的短时效、单次使用的 checkout 令牌（§3.12，ADR-011 §3.9 第 6 条的有意例外）外，能绕开治理面直连的凭据只有应用密码与账号口令。
- **Bearer 请求的 MCP 响应带 `Set-Cookie`。** `initialize` 的响应头含 `set-cookie`，令牌端点的响应头也含。网关转发上游响应时必须剥离，否则会把 Nextcloud 的会话 cookie 带给 MCP 客户端。
- 令牌端点的响应头含 `x-nextcloud-bruteforce-throttled`（值未记录）。

### 补测.4 对 ADR-011 的影响（修订输入，随 #122 落实）

1. **身份回验（ADR §3.1）按凭据类型分两条路径。** Basic：OCS `cloud/user`，或任意 MCP 响应的 `X-User-Id`。Bearer：只能用 MCP 端点响应的 `X-User-Id`，因为 OCS 拒绝 Bearer、令牌本身不可解析。建议（待所有者确认）：两类凭据统一用一次轻量 MCP 调用取 uid——写操作必须在转发前知道身份，读操作为了审计与限流也需要；`mcp_status`（95 字节）或 `initialize`（1428 字节）都可以。
2. **凭据与审计（ADR §3.10）。** 上游默认签发刷新令牌，访问令牌有效期 3600 秒；AgentMgr 只经手访问令牌，不经手刷新令牌。
3. **撤销即时生效。** 上游逐请求验证令牌，撤销后立即 401 `invalid_token`。AgentMgr 不需要自己维护撤销状态；ADR §3.10 第 2 条的短 TTL 回验缓存只会让已撤销的凭据在 TTL 内继续被 AgentMgr 受理，随后的转发会被上游拒绝，不产生上游副作用。是否保留该缓存由 ADR 修订决定。
4. **转发响应头（ADR §3.9）。** 剥离上游响应的 `Set-Cookie`，只透传 MCP 响应需要的头；401 响应的 `WWW-Authenticate` 挑战（含 `resource_metadata`）必须保留，它是客户端发现授权服务器的入口（§3.1，RFC 9728）。
5. **治理绕路的残余风险。** OAuth 令牌不能用于 WebDAV / OCS（已验证），绕路风险只来自应用密码与账号口令，支持「试点只发 MCP OAuth 连接」的建议。
6. **能力目录与凭据类型无关。** 同一账号在 Bearer 与 Basic 下的 `tools/list` 完全一致。
7. **失败与重试（ADR §3.1 第 6 条）。** 令牌端点的响应带 `x-nextcloud-bruteforce-throttled` 头，上游对失败的令牌请求有显式节流。AgentMgr 不代客户端调用令牌端点；B2 面的失败重试策略不得把一次失败放大为对上游的重复验证请求。
8. **受信页面方案 B 的代价（ADR §3.7）。** 每次重新认证都会在用户的个人设置里留下一条带刷新令牌的连接记录，而上游没有供客户端自助撤销的标准端点。建议（待所有者确认）：受信页面后端只用访问令牌做一次回验，刷新令牌立即丢弃，不落任何存储、不进日志；连接记录的清理办法（提示用户撤销，或由 AgentMgr 代为撤销）由所有者知情并在 #114 前定稿。
9. **`identity_assurance` 的语义（ADR §3.1 第 4 条）。** 访问令牌是不透明串，AgentMgr 不做签名验证，`verified_signed_token` 在这里只表示「经上游回验的持有令牌」。枚举映射保持不变；该语义是否可接受由所有者确认。

### 补测.5 未验证项

| 未验证内容 | 原因 |
|---|---|
| 刷新令牌的刷新流程 | 未使用刷新令牌，避免产生新的访问令牌 |
| 授权码有效期 | 换令牌在数秒内完成 |
| 自然过期（非撤销）的令牌拒绝形态 | 需等待 3600 秒 |
| ID 令牌与 `openid` 范围 | 未请求 |
| 同意页的实际页面内容 | 由所有者操作，Master 未独立观察；页面要素引自上游源码 |
| 应用密码与账号口令在 Basic 上的差异 | 仍未实测 |
| MCP 访问令牌能否用于应用的用户级接口（例如撤销自己的连接） | 未测 |
| 刷新令牌的实际有效期（30 天是源码常量） | 未实测 |

### 补测.6 脱敏说明

授权链接（含 `state` 与 `code_challenge`）曾写入草稿目录的文件并提供给所有者打开，一次性使用后已失效，文件已删除。PKCE verifier、授权码、回调参数值与令牌值从未落盘、从未打印。脱敏后的结果文件与请求台账在仓库外草稿目录，不入库。
