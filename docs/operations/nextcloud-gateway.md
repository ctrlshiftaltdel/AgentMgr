# Nextcloud B2 网关部署单元与运行手册

> [独立入口决策 ADR-012](../architecture/ADR-012-independent-hub-entry.md)（#163）调整部署范围。统一客户端入口为 `https://<agentmgr-host>/mcp`。下文同源拓扑和同机要求仅适用于历史 B2 兼容方案，原 #117 上线指令暂停。保留逐调用治理与直连阻断要求，生产变更另行授权。

- 状态：**模板与运行手册**（Issue #116，Epic #106）。本任务**只交付模板与手册，不执行任何部署**；宿主上的实际变更（反向代理切换、直连阻断）属于 Issue #117，需要所有者另行授权与时间窗；基线配置属于 Issue #118。
- 关联：[ADR-011](../architecture/ADR-011-nextcloud-governed-resource-access.md)（§3.1、§3.6、§3.8、§3.9、§3.10、§3.11）、[Nextcloud 接入与绑定文档](../integrations/resources/nextcloud.md)、[W3-38 实测报告](../research/W3-38-nextcloud-mcp-spike.md)、[威胁模型](../security/threat-model.md)（TH-31…TH-36）、[微信 Bridge 运行手册](./wechat-bridge.md)（通知投递 Worker）。
- 交付物：[`ops/nextcloud/ajaimgr-nextcloud-gateway.service`](../../ops/nextcloud/ajaimgr-nextcloud-gateway.service)、[`ops/nextcloud/nextcloud-gateway.env.example`](../../ops/nextcloud/nextcloud-gateway.env.example)、[`ops/nextcloud/preflight.py`](../../ops/nextcloud/preflight.py)、[`ops/nextcloud/verify_templates.py`](../../ops/nextcloud/verify_templates.py)、[`ops/nextcloud/README.md`](../../ops/nextcloud/README.md)。
- 原 B2 模板部署位置（2026-12-20）：**AgentMgr 部署在 Nextcloud 宿主上（同机）**。只监听宿主回环地址，由宿主反向代理把 MCP 协议端点转到它；AgentMgr 自身不对公网接口暴露。
- 占位符约定（本文只写占位符，不写真实地址、账号或凭据）：
  - `<nextcloud-url>`：Nextcloud 公网基址（含 scheme），例如 `https://<nextcloud-host>`；
  - `<nextcloud-host>`：客户端可见的 Nextcloud Host（不含 scheme、路径与端口）；
  - `<agentmgr-host>`：受信决策页面 / AgentMgr 的主机名（不含 scheme）；
  - `<upstream-internal-base-url>`：AgentMgr → 上游的**内部非拦截入口**基址（`scheme://host[:port]`，无尾斜杠）。其实际形态由 #117 部署证据确定并记录，不得使用公网 `<nextcloud-url>`；
  - 单元模板中的 `<repo-root>`、`<gateway-user>`、`<gateway-group>`、`<gateway-venv>`、`<gateway-port>`、`<nextcloud-gateway-env-file>` 由部署方替换。

> 隔离环境已在提交 `4943ef2` 上运行 `uv run --no-sync python ops/nextcloud/verify_templates.py`，退出码为 0。最终提交的复测记录见 PR #228。此检查不含系统服务管理器的单元验证。部署前仍应在目标环境替换占位符并验证单元。

## 1 范围与边界

本单元启动 `app.integrations.nextcloud_b2.factory:relay_asgi_app`，提供 B2 Nextcloud 治理面（客户端可见路径固定为 `/apps/mcp/`）及同进程的受信决策页面（`/admin/governance/...`）。开关见 §1.1。它：

- 以**专用非特权用户**运行（`<gateway-user>` / `<gateway-group>`，不得与 Nginx / PHP-FPM / Nextcloud Web 用户共用），只绑定 `127.0.0.1:<gateway-port>`；
- 与 Nextcloud 同机运行，模板带资源上限（`MemoryHigh`、`MemoryMax`、`TasksMax`、`CPUQuota`、`LimitNOFILE`），避免 AgentMgr 拖垮宿主上的 Nextcloud；
- 运行前提：宿主有 **Python 3.13** 与 `uv`，经 `uv` 安装到服务用户目录的虚拟环境（`<gateway-venv>`，不在 home 下），不改动系统 Python、不使用 `pip`；
- 单进程单实例（`--workers 1` + `flock -n`）：MCP 会话、失败计数/封禁、调用配额与回验缓存都是进程内状态，多 worker 会破坏会话一致性与限流语义。

本单元**不**修改 `app/**` 或 `config/**`；Nextcloud 接入的非秘密配置全部是 `AJAIMGR_*` 环境变量。本单元不做通知投递（通知 Worker 在微信 Bridge 进程内，见 §6.4）。

### 1.1 启动开关与运行模式

| `AJAIMGR_ENABLE_NEXTCLOUD_B2` | `AJAIMGR_ENABLE_NEXTCLOUD_AWEB` | 结果 |
|---|---|---|
| 非 `true` | 任意 | preflight 与工厂都拒绝启动 |
| `true` | 非 `true` | 只提供 B2 MCP 端点、受信决策页与 `/health`。不读取 A-Web 配置，`/aweb/nextcloud/*` 返回 404 |
| `true` | `true` | 另外提供 A-Web 接力路径 `/aweb/nextcloud/*` |

两个开关默认都是 `false`。原有的纯 B2 工厂 `app.api.mcp.nextcloud_gateway:b2_asgi_app` 保持不变，仍可单独启动（见 [独立入口手册](./independent-hub-entry.md)），但它不带受信决策页。

独立只读接力另有两个默认关闭的开关，Hub 和 B2 各一个，与写接力分开。

- B2 进程的 `AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ` 只认字面值 `true`，且要求 `AJAIMGR_ENABLE_NEXTCLOUD_B2` 与 `AJAIMGR_ENABLE_NEXTCLOUD_AWEB` 都是 `true`。关闭时 `/aweb/nextcloud/reads/*` 返回 404，已建读单无法消费，300 秒后过期。写接力不受影响。
- Hub 进程的 `AJAIMGR_HUB_NEXTCLOUD_READ_RELAY_ENABLED` 还要求 `AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED` 已开启，链接基地址沿用 `AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL`。关闭时不新建或续建读单，查询不给链接。已发出的链接能否消费由 B2 开关控制。

A-Web 还需要：

- `AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI`，取值为 `https://<agentmgr-host>/aweb/nextcloud/oauth/callback`，并登记到受信页面使用的同一个 OAuth 公共客户端；
- `AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL` 以 `/apps/mcp/oauth/authorize` 结尾；
- Hub 进程另设 `AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED` 与 `AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL`（见 [`hub-nextcloud-relay.env.example`](../../ops/nextcloud/hub-nextcloud-relay.env.example)）；
- 反向代理把 `/aweb/nextcloud/` 转到网关，且访问日志不得记录回调的查询串。

接力限制：预览值只存进程内存，网关必须单进程，否则另一个进程会把有效接力判为丢失。预览后进程重启或超过 300 秒未完成确认，该接力不能继续执行。发起人重新打开原链接时，B2 释放从未发送的旧接力并拒绝本次请求；Hub 查询是只读的，只显示 EXPIRED、不带链接；发起人须用原幂等键和原内容重新提交原请求，取得新链接后重新预览并确认或审批。写入已发送、结果未知，或写任务已被拒绝、失败、取消的接力不释放。未发送的写任务被拒绝、取消或超时后，Hub 查询与重提分别显示 DENIED、CANCELLED、TIMED_OUT（reason_code 为 write_task_ 加任务状态），不带链接和期限；原内容重提仍返回原请求，不新建接力。受信页面拒绝审批后，与 Hub 决策页一致：请求置为 failed，并释放从未执行任务的写占用。同一请求内其他尚未发送的接力随之不能再发起预览、绑定或写入（task_terminal_state_immutable）。发起人用具有 hub.write 的令牌对该请求调用 hub.requests.cancel，回收未发送的兄弟接力、待确认与待审批项和写占用；请求仍为 failed，被拒接力保留，已发送、在途或结果未知的不回收并列在 pending_reconciliation。拒绝时不会自动回收。与拒绝无关的 failed 请求不受此限制。写入已发送且尚未结清的接力，超过预览期限后 Hub 查询仍显示 RECONCILING（待对账），不带链接；授权页面提示可能已经写入、请勿重复提交并等待核对。首版没有读回验证。
接力还要求 Hub 令牌同时具有 `hub.read` 与 `hub.write`、上游版本为 1.4.0、`AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS` 保持默认的 `public,internal,confidential`。

**撤销后取消旧请求**：接力请求绑定发起时使用的 Hub 令牌。该令牌撤销或过期后，换用新令牌不会改变旧请求的绑定；旧请求未取消时，重提相同内容仍会返回它。发起人须用具有 `hub.write` 的有效令牌调用 `hub.requests.cancel` 取消旧请求，再用新幂等键发起新请求。取消不能撤回已经发出的写入；结果未知的写入按下段处理。

**写入结果未知**：确认写入发出后，只有回执证明完成才记为成功。超时、断连、上游 5xx、工具报错、回执不完整或无法识别等无法判断是否写入的结果，任务记为 `unknown`，同一员工的同一写入调用继续被拒（`upstream_write_unverified`，接力路径也可能返回 `handoff_task_bound` 或 `task_not_executable`），换预览、幂等键或经另一入口都不放行。按未写入处理的情况限于上游 401、403、本地配置错误、执行前的 JSON-RPC 拒绝（-32700、-32600、-32601、-32602）、回执明确表示拒绝或要求再次确认（投票工具除外）、投票写工具的工具报错，以及要求重新确认的新预览计划。`files_upload` 与 `files_checkout` 签发链接后任务停在 `verifying` 并保持占用，回复中没有有效链接时记为 `unknown`。当前版本没有供运维调用的对账入口，不要承诺核对后即可重发。直连任务只有经内部对账服务记录“未写入”证明后才能重新发起，并重新通过门禁。接力写入一旦发出，即使取得未写入证明，接力仍保持占用，本版本不提供释放。人工宣告失败、确认停止或撤销授权结束的已发送写任务，缺少未写入证明时同样继续被拒；升级前已记为失败或超时且结论未知的记录也保持原状。

### 1.2 只读工具的独立调用

真实上游的只读工具经 B2 MCP 端点调用：客户端连接 `/apps/mcp/`，携带用户自己的 Nextcloud 凭据，不带 `X-AgentMgr-Handoff-Id`，`tools/list` 后直接 `tools/call`。可见工具是上游已发布工具与公司生效策略的交集，每次调用都经治理与审计。A-Web 开关不影响这条路径。

经 Hub 发起独立只读需打开 §1.1 的两个只读开关，并已应用迁移 `0030`。Hub 只建一次性读单，发起人在 B2 重新认证后读取。完整内容只在受信页面显示一次，Hub 查询只返回脱敏结果。工具权限或原授权撤销后查询被拒绝。返回已存结果前（含幂等重放）还会复核当前生效的 `polset_nextcloud` 和发起人的 Nextcloud 绑定。策略不再允许该读工具直接执行，或读取所用的那条绑定被撤销、改绑或重新绑定时，查询返回 403。受信页面在上游返回后、显示正文前做同样的复核。读单里的调用参数在领取、取消或过期清理时清空。Hub 进程启动时和此后约每 60 秒清理一次过期未领取的读单，只读提交时也会清理本公司的过期读单。后台清理不受只读开关影响。Hub 进程停止期间参数仍然保留，下次启动时清理。经只读接力建立的读任务只保存参数摘要，任务载荷摘要仍覆盖完整调用。直接经 B2 MCP 端点的读取仍按既有规则在任务记录中保存参数。

### 1.3 从旧环境文件升级

旧单元启动的 `app.api.main:app` 已不再挂载 B2。沿用旧环境文件前须补齐：

- `AJAIMGR_ENABLE_NEXTCLOUD_B2=true`；
- `AJAIMGR_B2_ALLOWED_HOSTS`（B2 面不读取 `AJAIMGR_MCP_ALLOWED_HOSTS`）与 `AJAIMGR_B2_TRUSTED_PROXIES`；
- 按新模板更新单元的 `ExecStart`。

## 2 拓扑、路由与转发链

### 2.1 流量路径

```text
MCP 客户端 (Authorization: 用户自己的 Nextcloud 凭据)
   │  https://<nextcloud-host>/apps/mcp/
   ▼
宿主反向代理（仅把协议端点 /apps/mcp/ 转到） ──► AgentMgr 网关 127.0.0.1:<gateway-port>
                                                       │
                                                       │ 原凭据透传；内部非拦截路径
                                                       ▼
                                          上游内部入口（<upstream-internal-base-url>）
                                                       │
                                                       ▼
                                      Nextcloud「MCP for Cloud」1.4.0 MCP 端点
```

受信决策页面：浏览器 → `https://<agentmgr-host>/admin/governance/...` → 同一 AgentMgr 网关（或专用 AgentMgr 实例）的受信页面路由；其 OAuth 核验回调固定为 `https://<agentmgr-host>/admin/governance/oauth/callback`。

**关键路由约束（宿主反向代理必须遵守）：**

| 路径 | 去向 | 说明 |
|---|---|---|
| `/apps/mcp/`（精确路径，MCP 协议端点） | AgentMgr 网关 `127.0.0.1:<gateway-port>` | 保留原路径，不改写；仅此协议端点受拦截 |
| `/apps/mcp/oauth/*`（`authorize`、`token`、`consent` 等） | Nextcloud 上游（不变） | OAuth 授权与令牌端点属于上游；客户端与受信页面都需要 |
| `/apps/mcp/.well-known/*`（受保护资源/授权服务器元数据、JWKS） | Nextcloud 上游（不变） | 401 挑战中的 `resource_metadata` 指向这里 |
| `/apps/mcp/checkout/{token}`、`/apps/mcp/api/*` | Nextcloud 上游（不变） | checkout 是**有意例外**（ADR-011 §3.9 第 6 条）：文件字节在客户端与 Nextcloud 之间直达，不经 AgentMgr、不进审计；治理在令牌签发调用上 |
| `/admin/governance/*`（`<agentmgr-host>`） | AgentMgr 网关 | 受信决策页、OAuth 核验与回调、确认/审批提交 |

不要用 `location /apps/mcp/ { ... }` 这种**前缀匹配**把整个 `/apps/mcp/` 前缀转到 AgentMgr——它会误伤 OAuth、well-known 元数据、checkout 与上游 API 路径；只对协议端点做精确匹配（`location = /apps/mcp/`）。

### 2.2 Host、路径与转发头要求

- **原样转发 `Host`**：代理把客户端可见的 `<nextcloud-host>` 原样转发给 AgentMgr，**不得改写为内部名**（如 `127.0.0.1` 或内部主机名）。理由是同源语义与 Origin 校验；改写会使 AgentMgr 的 Host/Origin 校验失真（ADR-011 §3.9 第 2 条）。
- **路径原样转发**：`/apps/mcp/` 不改写、不剥离前缀；AgentMgr 在该路径上提供 B2 面。
- **`X-Forwarded-Proto: https`**：代理显式设置。AgentMgr 不信任 `X-Forwarded-Host`、`X-Real-IP`、`Forwarded` 等其它转发头；不要依赖它们传递身份或来源。
- **`AJAIMGR_B2_ALLOWED_HOSTS` 必须与代理实际转发的 `Host` 逐字符匹配**（同时列出 `<nextcloud-host>` 与 `<agentmgr-host>`）：无端口时写精确的 `<nextcloud-host>`；若 `Host` 带端口（如非默认端口或代理使用 `$http_host`），加入精确的 `<nextcloud-host>:<port>`。`host:*` 只在 `Host` **带端口**时匹配，不会匹配不带端口的裸主机名。Origins 由允许列表按 `http://` 与 `https://` 派生。
- **`X-Forwarded-For` 只追加、不覆盖（TH-36 / ADR-011 §3.1 第 6 条）**：
  - 宿主代理在 AgentMgr 流量经过的**每个站点块**（公网 `/apps/mcp/` 转发与内部上游入口）必须使用 `$proxy_add_x_forwarded_for` 这类**追加**语义；
  - **禁止**在这些站点块使用 `proxy_set_header X-Forwarded-For $remote_addr`——它会丢弃到达之前的转发链，上游会把所有失败归因到 AgentMgr 的出口地址，一次口令爆破会连坐全部用户；
  - AgentMgr 进程以 `--no-proxy-headers` 启动，由 B2 入口按 `AJAIMGR_B2_TRUSTED_PROXIES`（回环代理）判断是否信任 `X-Forwarded-For`，从中解析真实客户端地址用于按来源限流；转发上游时再把该真实客户端地址**追加**到现有 `X-Forwarded-For` 链之后（`append_forwarded_for`，绝不覆盖）。
- **上游受信代理解析链（ADR-011 §3.9；W3-38 §3.13）**：
  - Nextcloud 核心 `Request::getRemoteAddress()` 仅当直连对端 `REMOTE_ADDR` 命中系统配置 `trusted_proxies` 时才读取 `forwarded_for_headers`（默认 `X-Forwarded-For`），并逆序跳过仍属受信代理的项；
  - 因此从上游回溯的代理链（宿主 Nginx → AgentMgr → 内部入口）**必须全部在 `trusted_proxies` 内**（包括 AgentMgr 到内部入口的实际连接地址、内部入口到上游的实际连接地址，通常涉及 `127.0.0.1`）；
  - 上游 `forwarded_for_headers` 必须包含 `X-Forwarded-For`（默认值即可）；
  - 两项核查（代理解析链全部受信、AgentMgr 流量站点块不丢链）列入 #117 部署验收；未核查前 `governed_bypass_possible` 保持未证明（见 §6.3）。
- **内部入口形态（#117 部署证据填写）**：AgentMgr → 上游必须走宿主内部的非拦截路径（回环上的内部入口或独立内部端口，示例见下），绝不经公网虚拟主机，否则拦截上线后该路径会被转回 AgentMgr 形成环路。上游不校验 `Host`、无 `Origin` 放行（W3-38 §3.5），AgentMgr 内部直连不带 `Origin`。内部入口的实际形态 #108 未覆盖（W3-38 §5），由 #117 部署证据确认并在验收记录中填写下表：

  | 项 | 实际值（#117 填写，不在仓库写真实地址） |
  |---|---|
  | 内部入口形态（回环内部端口 / 内部 server 块 / 其它） | `<待 #117 部署证据记录>` |
  | AgentMgr 使用的 `<upstream-internal-base-url>` | `<待 #117 部署证据记录>` |
  | 上游 `trusted_proxies` 中的各项（含 127.0.0.1 与内部入口地址） | `<待 #117 部署证据记录>` |
  | 上游看到的来源地址 = 真实客户端地址的证据 | `<待 #117 部署证据记录>` |

### 2.3 反向代理配置示意（占位符，非已部署配置）

以下 Nginx 片段仅示意必须满足的语义；实际文件由 #117 在宿主上受控修改。

```nginx
# A) 客户端可见的 <nextcloud-host> 虚拟主机：只拦截 MCP 协议端点（精确路径）。
server {
    server_name <nextcloud-host>;
    # ... 既有 TLS / Nextcloud 配置保持不变 ...

    location = /apps/mcp/ {
        proxy_pass http://127.0.0.1:<gateway-port>;   # 不改写 URI；路径仍为 /apps/mcp/
        proxy_http_version 1.1;
        proxy_set_header Host $host;                  # 原样转发客户端可见 Host，不改内部名
        proxy_set_header X-Forwarded-Proto https;
        # 追加而不覆盖；禁止 proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 5s;
        proxy_read_timeout 330s;
    }

    # /apps/mcp/oauth/*、/apps/mcp/.well-known/*、/apps/mcp/checkout/*、
    # /apps/mcp/api/* 继续由既有 Nextcloud 配置处理，不改动。
}

# B) 受信决策页面与 A-Web 接力（<agentmgr-host>）：只路由需要的路径到网关。
#    网关对所有路径校验 Host，AJAIMGR_B2_ALLOWED_HOSTS 须同时包含 <agentmgr-host>。
server {
    server_name <agentmgr-host>;
    # ... 既有 TLS 配置 ...

    # OAuth 回调的查询串含授权码。access_log 与 error_log 都会记录请求行，两者都要关闭。
    location /admin/governance/ {
        access_log off;
        error_log /dev/null crit;
        proxy_pass http://127.0.0.1:<gateway-port>;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # 仅在启用 A-Web 时添加。
    location /aweb/nextcloud/ {
        access_log off;
        error_log /dev/null crit;
        proxy_pass http://127.0.0.1:<gateway-port>;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 330s;
    }
}
```

上述回调请求经过的其它代理层（CDN、负载均衡、外层反向代理）同样不得记录查询串。

内部上游入口示意（**形态 #117 确定，未验证**）：

```nginx
# 仅监听宿主回环的内部 server 块（不匹配公网虚拟主机，不经公网入口）
server {
    listen 127.0.0.1:<internal-port>;
    location = /apps/mcp/ {
        proxy_pass http://<nextcloud-upstream-loopback-or-internal-endpoint>;
        # 关键：内部入口同样必须追加转发链，不得覆盖为 $remote_addr
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        # 不添加 Origin（AgentMgr 内部直连不带 Origin）
    }
}
```

## 3 前置条件

1. **Nextcloud 侧**：已安装并启用第三方应用「MCP for Cloud」1.4.0（本基线实测版本）；宿主 Nginx 由运维维护。上游 `trusted_proxies` / `forwarded_for_headers` 中已按 §2.2 补齐或记录待改项。
2. **OAuth 公共客户端**（受信页面 #114 所需）：已在 Nextcloud 注册公共客户端（无客户端秘密，PKCE S256），重定向 URI 为 `https://<agentmgr-host>/admin/governance/oauth/callback`（启用 A-Web 时另加 §1.1 的接力回调）。模板的 preflight 将 `AJAIMGR_TRUSTED_PAGE_*` 视为必需配置；未注册前不要启动本单元（缺失时启动即失败关闭，而不是运行时静默 503）。
3. **主机与账号**：
   - 宿主具备 Python 3.13 与 `uv`；
   - 创建专用系统用户/组 `<gateway-user>:<gateway-group>`（非交互、无登录 shell、非 root，**不与** Web 服务器用户共用）；
   - 仓库检出到 `<repo-root>`、虚拟环境安装到 `<gateway-venv>`，二者都**不在 home 目录下**（单元设置 `ProtectHome=yes`）；`<gateway-venv>` 的父目录归服务用户所有，虚拟环境由服务用户拥有、权限不宽于 `0750`。
4. **数据库**：准备试点/测试用 PostgreSQL 库（不要指向生产库）；`AJAIMGR_DB_URL` 必须显式配置（preflight 要求 `postgresql+psycopg://` 前缀，缺失即失败关闭，不会回落到默认开发 DSN）。若使用本地 PostgreSQL unix socket 而不使用回环 TCP，需要在单元中为该 socket 目录增加受控 `ReadWritePaths`（本模板默认无额外可写路径，推荐回环 TCP DSN）。
5. **凭据与绑定**：
   - 每个试点用户的 `(channel_type="nextcloud", external_user_id=<Nextcloud 登录名>)` 绑定已在后台核验（`verified_at` 非空，见 [nextcloud.md §2](../integrations/resources/nextcloud.md)）；
   - `polset_nextcloud` 已按公司发布（#111 的 v1.0.0）；试点凭据策略按 ADR-011 §3.11 第 2 条执行（只发 MCP OAuth 连接、不发应用密码，具体在 #118 基线配置落实）。
6. **环境文件**：从 `ops/nextcloud/nextcloud-gateway.env.example` 复制到 root-only 位置 `<nextcloud-gateway-env-file>`（`root:root`、`0600`），替换全部 `<...>` 占位符。文件中**不含真实秘密**；密码、盐、会话密钥由部署注入：
   - `AJAIMGR_TRUSTED_PAGE_SESSION_SECRET`：≥32 字节专用随机值，不得复用内部令牌或其它密钥；
   - `AJAIMGR_NEXTCLOUD_RECHECK_SALT`：回验缓存 HMAC 盐；缺失时缓存禁用而不是启动失败；
   - `AJAIMGR_IDENTITY_HASH_SALT`：审计身份哈希盐（建议配置，缺失时不写明文、只是省略哈希）。
7. **本单元不需要** `AJAIMGR_INTERNAL_TOKEN`：B2 面使用调用者自己的 Nextcloud 凭据完成认证，内部共享令牌在 B2 面是无效凭据并返回 401。不要把管理 API 的内部令牌放进该环境文件（除非明确要在这同一进程额外暴露 B1/后台控制台）。

### 3.1 安装命令（宿主侧，本任务未执行）

在目标 Linux 宿主、经所有者授权的变更窗口内执行；本交付未执行以下任何部署命令：

```bash
# 专用非特权用户（与 Web 服务器用户分离）；目录与虚拟环境不在 home 下
sudo useradd --system --home-dir /var/lib/ajaimgr-nextcloud --shell /usr/sbin/nologin <gateway-user>
sudo install -d -o <gateway-user> -g <gateway-group> -m 0700 /var/lib/ajaimgr-nextcloud

# 以服务用户经 uv 安装依赖到 <gateway-venv>（不改系统 Python，不用 pip）
sudo -u <gateway-user> env UV_PROJECT_ENVIRONMENT=<gateway-venv> \
  uv sync --frozen --no-dev --python 3.13 --project <repo-root>

# 环境文件：root-only，替换全部占位符（不要提交真实文件）
sudo install -d -o root -g root -m 0755 /etc/ajaimgr
sudo install -o root -g root -m 0600 ops/nextcloud/nextcloud-gateway.env.example \
  /etc/ajaimgr/nextcloud-gateway.env
sudoedit /etc/ajaimgr/nextcloud-gateway.env

# 单元文件：替换全部占位符后安装并校验
sudo install -o root -g root -m 0644 ops/nextcloud/ajaimgr-nextcloud-gateway.service \
  /etc/systemd/system/ajaimgr-nextcloud-gateway.service
sudoedit /etc/systemd/system/ajaimgr-nextcloud-gateway.service
sudo systemd-analyze verify /etc/systemd/system/ajaimgr-nextcloud-gateway.service
sudo systemctl daemon-reload
```

## 4 上线顺序（必须按序）

1. **部署 AgentMgr 并通过健康检查**（本手册 §3、§5.1）：
   - 安装单元与环境文件，`systemctl enable --now ajaimgr-nextcloud-gateway.service`；
   - 确认 `ExecStartPre` 通过、服务 active、只监听 `127.0.0.1:<gateway-port>`；
   - `curl -fsS http://127.0.0.1:<gateway-port>/health` 返回 `{"status":"ok"}`；B2 应用不提供 `/health/db`；
   - 此时**尚未**改动反向代理，不拦截任何现有流量。
2. **#117 同源拦截与直连阻断**（单独授权、单独变更窗口）：
   - 按 §2.3 在宿主反向代理把协议端点 `/apps/mcp/` 精确路由到网关；保留 OAuth、well-known、checkout、API 路径去上游；
   - 按 #117 的要求阻断所有入口对上游 MCP 协议端点的直连，并执行负向证据检查（含 §2.2 的两项转发链核查）；
   - 浏览器 Web UI 与同步客户端（WebDAV / OCS）不得受影响（它们不经过 `/apps/mcp/`）。
3. **#118 基线配置**：
   - 按 #118 落实基线（含试点只发 MCP OAuth 连接、不发应用密码的组织措施等）；
   - 只有 #117 的阻断证据通过并经运维确认后，才可把 `AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN` 从默认 `false` 改为 `true` 并重启网关（见 §6.3）。

每一步记录命令、退出码、时间与证据；未运行的验证不得写成通过。

## 5 验证步骤

### 5.1 网关本机验证（不泄露配置）

```bash
sudo systemctl status --no-pager ajaimgr-nextcloud-gateway.service
sudo journalctl -u ajaimgr-nextcloud-gateway.service -n 100 --no-pager

# 健康检查只返回固定状态，不含上游地址或任何配置值
curl -fsS http://127.0.0.1:<gateway-port>/health        # {"status":"ok"}

# 仅监听宿主回环地址（不得出现 0.0.0.0 或公网/LAN 监听）
sudo ss -ltnp | grep ':<gateway-port>'
```

- 启动日志出现 `configuration_invalid: <VAR> (<code>)` 时，按提示变量修正环境文件；日志不会回显变量值。
- 缺失必需配置时 `ExecStartPre` 以非零退出，单元不启动（失败关闭）。`AJAIMGR_NEXTCLOUD_RECHECK_SALT` 缺失**不会**导致失败（缓存禁用）。
- 健康检查端点不访问上游、不回显上游地址或配置；不要把 `systemctl show`、`/proc/<pid>/environ` 或环境文件内容贴进工单/日志。

### 5.2 模板静态校验

```bash
uv run --no-sync python ops/nextcloud/verify_templates.py
```

检查项：单元文件结构、必需指令（专用用户、回环绑定、资源上限、硬化项、`ExecStartPre`、单实例）；环境变量示例无真实秘密且必需键齐全；preflight 失败关闭用例（缺失必需项非零退出、缺失回盐仍成功、TTL 越界失败、占位符未替换失败、输出不含取值）；手册与 README 的相对 Markdown 链接存在。

`verify_templates.py` 在提交 `4943ef2` 上的运行结果见本文开头，之后提交的复测记录见 PR #228。`systemd-analyze verify` **未运行**；Linux 宿主替换占位符后应运行 `sudo systemd-analyze verify /etc/systemd/system/ajaimgr-nextcloud-gateway.service` 作为上线前门槛。

### 5.3 拦截后的端到端验证（#117 执行）

```bash
# 未认证请求应 401，并带 RFC 9728 挑战；路径 /apps/mcp/ 由代理转到网关
curl -sS -D - -o /dev/null -X POST https://<nextcloud-host>/apps/mcp/ \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ops-check","version":"0"}}}'
# 期望：HTTP 401；WWW-Authenticate: Bearer resource_metadata="<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource", scope="mcp"
```

- 真实 MCP 客户端（使用试点用户自己的 OAuth 连接，不以命令行明文传密码/令牌）应能 `initialize`/`tools/list`；读工具按默认策略无人工门禁执行；写工具的 `confirm: true` 请求返回带内门禁文档并给出受信决策页链接（`https://<agentmgr-host>/admin/governance/...`）。
- **OAuth 可用性**：未认证访问 `<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource` 与 `/apps/mcp/oauth/*` 仍由上游返回 200（不被误路由到 AgentMgr）。
- **checkout 例外**：`/apps/mcp/checkout/{token}` 不回网关；无效令牌由上游返回 404（见 W3-38 §3.12）。不要把 checkout 路径路由到 AgentMgr。
- **转发链核查（#117 验收）**：
  1. `sudo nginx -T`（或等价配置导出）确认 `/apps/mcp/` 转发站点块、内部上游入口站点块、受信页面站点块均未出现 `proxy_set_header X-Forwarded-For $remote_addr`（只追加）；
  2. 确认上游 `trusted_proxies` 列出全部回溯跳（含 AgentMgr 到内部入口的连接地址、内部入口到上游的连接地址），`forwarded_for_headers` 含 `X-Forwarded-For`；
  3. 用一次受控失败请求观测上游日志/审计看到的是真实客户端地址（不是 AgentMgr 出口地址），并确认单个来源的失败不会触发其它用户共享封禁（TH-36）；证据记入 §2.2 表格与 #117 验收记录。
- **不可用行为验证**：停止网关（或维护窗口）时，`/apps/mcp/` 返回代理错误/503（**fail closed**，不回落到上游直连）；同一时刻 `https://<nextcloud-host>` 浏览器页面与 WebDAV/同步客户端保持正常。
- **隐私**：验证用请求不得把真实用户口令或令牌写入 shell 历史、工单或日志；拒绝审计只在服务端以加盐哈希记录身份，见 [nextcloud.md §4](../integrations/resources/nextcloud.md)。

## 6 运行语义与限制

### 6.1 AgentMgr 不可用时的行为

- **MCP 路径 fail closed**：网关停止、重启或配置非法时，`/apps/mcp/` 无法完成治理；反向代理不得配置回退到上游 MCP 端点的兜底（否则绕过治理）。客户端得到代理 502/503/504 或网关 503 `service_unavailable`，不会产生未受治理的上游副作用。
- **浏览器与同步客户端不受影响**：Web UI、WebDAV、OCS 等路径不经过本网关，AgentMgr 故障不影响其使用。
- 网关进程重启会使全部 MCP 会话失效（会话与限流状态在进程内），客户端需重新 `initialize`；回验缓存同时清空，属预期。

### 6.2 配置与运行期错误

- 缺失/非法必需配置：启动前被 `preflight.py` 拒绝（失败关闭）；运行期若配置被破坏，B2 面返回 503 `service_unavailable`。
- 上游不可达/超时/503：返回 503（带 `Retry-After`），不降级放行、不重试回验；上游业务拒绝（HTTP 200 + `isError` / JSON-RPC error）按上游结果映射。
- 身份拒绝：统一 401 + 固定计费挑战（`resource_metadata` + `scope="mcp"`），具体原因只进审计；按来源与来源+凭据指纹失败计数、退避、封禁（超限 429 + `Retry-After`）。
- 读/预览/确认调用均有按身份调用配额（默认 120 次/60 秒滑动窗口）；超限工具错误 `rate_limited`。这些计数都是进程内状态，重启清零。
- 响应体量上限默认 512 KiB（`AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES`），超限 `upstream_response_too_large`，防止 `tools/list`/`mcp_guide` 级大响应拖垮治理面。
- 回验缓存 TTL 默认 30 秒、硬上限 60 秒（`AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS`）；盐缺失时缓存禁用、每请求回验但启动成功。

### 6.3 `governed_bypass_possible` 标记的开关

- 环境变量 `AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN`（#112 引入，**默认 `false` = 未证明**）。模板与示例显式写 `false`：任务与审计记录 `governed_bypass_possible=true`，如实标注「直连上游 MCP 端点尚未证明在所有入口被阻断」的剩余风险（ADR-011 §3.11 第 1 条）。
- **只有 #117 的阻断证据通过后**，才由运维把该值改为 `true` 并**重启**网关，从而清除后续记录中的该标记。改回 `false`/删除该变量会恢复标记。不要提前打开；也不要在未重跑 #117 证据的情况下因代理配置漂移长期保持 `true`。

### 6.4 通知通道（如实声明）

- **带内通知始终可用**：待确认/待审批文档随 MCP 响应返回（含任务号、门禁类型、`payload_hash`、受信页面链接与 TTL），是唯一承诺必达的通道。
- **微信投递是尽力而为**：通知投递 Worker（#115）运行在**微信 Bridge 的 `serve` 进程内**（与长轮询共享同一 SDK 适配器，不是独立 systemd 单元，也由本网关单元负责）；其配置与故障排查见 [wechat-bridge.md](./wechat-bridge.md) §4.1、§6.1。
- **在投递 Worker 经真实环境验证之前，通知只有「带内」一条真实通道**；仓库测试只使用假 SDK/假渠道，不证明真实微信发送可达。微信推送失败不会阻塞带内文档，也不会升级为带内替代（带内本来就在 MCP 响应里）。真实可达性验证属于 #119。

## 7 回滚

回滚目标：停止网关并撤销拦截/路由，恢复部署前行为。**没有数据库结构变更或数据迁移需要回退**；内存状态随进程退出消失。

```bash
# 1) 停止并禁用网关单元（MCP 路径随之失败关闭）
sudo systemctl disable --now ajaimgr-nextcloud-gateway.service

# 2) 撤销 #117 的代理拦截：恢复变更前备份的 Nginx 配置（移除 /apps/mcp/ 到网关的路由与直连阻断规则）
sudo nginx -t && sudo systemctl reload nginx

# 3) 可选：移除单元与环境文件（环境文件含部署秘密，按运维销毁流程处理）
sudo rm -f /etc/systemd/system/ajaimgr-nextcloud-gateway.service
sudo systemctl daemon-reload
```

- 若曾把 `AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN` 设为 `true`，回滚时改回 `false`（或删除）；重启后 `governed_bypass_possible` 恢复标记。
- 仅停止网关而不撤销代理路由时，`/apps/mcp/` 保持 fail closed（代理 502/503），不会回退到上游直连；因此**回滚必须同时恢复代理配置**。
- 不要通过把 `/apps/mcp/` 直接指回上游来做「临时绕过」——那会绕过治理并让审计失真。

## 8 常见故障排查

| 现象 | 可能原因 | 处置 |
|---|---|---|
| 单元启动失败，日志 `configuration_invalid: <VAR> (<code>)` | 必需配置缺失/非法，或 `ExecStartPre` 占位符未替换（`placeholder_not_replaced`） | 检查 `/etc/ajaimgr/nextcloud-gateway.env` 对应变量；日志只打印变量名与稳定码，不含取值；修复后重启 |
| 日志 `configuration_invalid: AJAIMGR_B2_ALLOWED_HOSTS (missing/empty/invalid_entry)` | 未显式设置允许的 Host，或条目含协议/路径/通配符 | 设置精确 `<nextcloud-host>`（或带端口的精确值）；去除 scheme/路径；不要在条目里写 `https://` |
| 启动失败 `status=217/USER` 或权限错误 | 专用用户不存在，或 `<repo-root>`/`<gateway-venv>` 在 home 下被 `ProtectHome=yes` 遮蔽 | 创建 `<gateway-user>`；把仓库/虚拟环境放在系统路径；确认属主与权限 |
| 启动失败 `flock` 无法获取锁 / 端口占用 | 已有实例在运行，或 `RuntimeDirectory` 残留 | `systemctl status`；检查 `fuser -v /run/ajaimgr-nextcloud-gateway/gateway.lock`、`ss -ltnp`；不要并行启两个实例 |
| `/health` 正常但经代理访问 `/apps/mcp/` 返回 421 `Invalid Host header` | 代理改写了 `Host`（如改成 127.0.0.1/内部名），或 `Host` 带端口但允许列表只有裸主机名（`:*` 只匹配带端口的 Host） | 代理改为原样转发 `<nextcloud-host>`（`proxy_set_header Host $host`）；允许列表与转发值逐字符一致 |
| 返回 403 `Invalid Origin header` | 代理改写了 Host/Host 与 Origin 不同源，或跨域 Origin 被拒 | 保持 Host 原样、路径不改写；客户端同源访问 `<nextcloud-url>/apps/mcp/` |
| 所有请求都 401 且带固定挑战 | 凭据无效/已撤销、绑定未核验/解绑、员工停用、公司不匹配、或上游回验失败 | 对客户端始终统一 401；管理员在 `audit_events` 查 `channel_identity.rejected` 的 `details.reason`（见 [nextcloud.md §4](../integrations/resources/nextcloud.md)）；不要记录/回显凭据 |
| 大量 503 `service_unavailable` | 上游不可达/超时/上游 503，或运行期配置缺失/非法 | 检查网关 health、上游内部入口可达性及上游服务状态；查看审计 `details.reason=upstream_unavailable` 与日志稳定码；不要用重启掩盖上游故障 |
| 429 `rate_limited` 且多用户同时受影响 | 代理未使用 append 的 XFF，或网关 client 地址退化为 127.0.0.1，导致来源计数共享；或某来源触发封禁 | 确认代理使用 `$proxy_add_x_forwarded_for` 且单元包含 `--no-proxy-headers`、`AJAIMGR_B2_TRUSTED_PROXIES` 含代理地址；检查 `AJAIMGR_NEXTCLOUD_B2_AUTH_*` 配置；等待 `Retry-After` 或临时封禁窗口 |
| 写调用一直返回 `awaiting_confirmation` / `awaiting_approval` | 属于门禁正常行为：须请求人/合格审批人在受信页面完成 Nextcloud 身份核验与提交 | 确认 `<agentmgr-host>/admin/governance/...` 可从决策人浏览器访问、OAuth 回调可达；这不是网关故障；微信未验证前只依赖带内链接 |
| 日志出现 `trusted page ... 503` / 受信页面不可用 | `AJAIMGR_TRUSTED_PAGE_*` 配置缺失/非法（preflight 正常应拦截）或 OAuth 客户端未注册/回调不匹配 | 核对受信页面环境变量与 Nextcloud OAuth 客户端注册、redirect URI 精确一致；修复后重启 |
| 请求返回 500 或 503，日志指向数据库 | 数据库不可达或 DSN 错误 | 检查 `AJAIMGR_DB_URL` 与数据库状态；模板默认只允许回环地址（`IPAddressAllow=localhost`），若数据库在其它受控内网地址，须按部署证据将 `IPAddressAllow` 改为该单个内部地址；使用本地 unix socket 时需增加受控 `ReadWritePaths` 或改用回环 TCP |
| 上游日志显示所有失败都归因到 AgentMgr 出口地址 | 代理某站点块用了 `X-Forwarded-For $remote_addr`，或代理链未全部列入上游 `trusted_proxies` | 按 §2.2 / §5.3 核查站点块改为追加、补齐 `trusted_proxies`；这是 TH-36 共享封禁风险，优先修复 |
| 通知未送达但 MCP 响应里仍有门禁文档 | 微信 Bridge Worker 未运行/冷用户/真实可达性未验证（#115/#119） | 不影响带内通道；按 [wechat-bridge.md](./wechat-bridge.md) §4.1、§6.1 排查；在 live 验证前不要声称微信推送可用 |

## 9 验收对照与证据

| Issue #116 验收项 | 落点 |
|---|---|
| 专用非特权用户、回环监听、最小文件系统/网络权限 | 单元 `User/Group`、`--host 127.0.0.1`、`ProtectSystem=strict`、`ProtectHome=yes`、`CapabilityBoundingSet=`、`RestrictAddressFamilies`、`IPAddressAllow=localhost`/`IPAddressDeny=any` |
| 同机部署、资源上限防止拖垮 Nextcloud | 单元 `MemoryHigh/MemoryMax/TasksMax/CPUQuota/LimitNOFILE`；§1 |
| 运行前提 Python 3.13 via uv 装到服务用户目录，不改系统 Python | §1、§3、§3.1；示例环境不含秘密 |
| 缺失必需配置（上游内部直连地址、允许的客户端可见 Host、B2 其它非秘密项）启动即 fail closed | `ExecStartPre=preflight.py`、`verify_templates.py` 失败关闭用例、§3、§5.2、§6.2 |
| 回验缓存盐来自专用环境变量；示例只有占位符；盐缺失缓存禁用而非启动失败 | 环境示例 `AJAIMGR_NEXTCLOUD_RECHECK_SALT` 占位符；preflight 可选校验；`verify_templates.py` 缺盐成功用例；§6.2 |
| 健康检查不泄露上游地址或配置值 | §5.1（`/health` 固定状态；不在日志/输出回显配置） |
| 代理原样转发 Host 与 `/apps/mcp/`、`X-Forwarded-Proto=https`、不信任其它转发头 | §2.2、§2.3、§5.3 |
| 上游内部非拦截入口不经公网虚拟主机；形态由部署证据确定并记入手册 | §2.2 表格（待 #117 填写）、§2.3 示意 |
| 转发链核查两项（全部在 `trusted_proxies`；站点块不得丢链） | §2.2、§5.3、§8；证据记入 #117 验收 |
| 手册覆盖前置条件、上线顺序、验证、回滚、不可用行为、排障 | §3、§4、§5、§6.1、§7、§8 |
| 通知 Worker 落地并验证前只有「带内」一条真实通道 | §6.4、§8 |
| 写明 `governed_bypass_possible` 开关，默认未证明，#117 通过后才打开 | §6.3、环境示例、§4 第 3 步 |
| 手册只写占位符 `<nextcloud-url>`、`<nextcloud-host>`、`<agentmgr-host>` | 全文；无真实地址/账号/凭据 |
| 模板经 `systemd-analyze verify` 或等价静态检查；不能执行时如实标注 | 本文开头、§5.2、`verify_templates.py`（本环境无 systemd-analyze，已如实标注） |
