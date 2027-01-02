# Nextcloud 单文档只读 MVP 执行手册与方案 v9（Issue #245）

- 关联议题：[#245](https://github.com/ctrlshiftaltdel/AgentMgr/issues/245)（归属 Epic [#106](https://github.com/ctrlshiftaltdel/AgentMgr/issues/106)、[#171](https://github.com/ctrlshiftaltdel/AgentMgr/issues/171)）
- 主干基线：`main` `a68210f7673a7be58403abc4b925da8fac9a6222`（`a68210f`）
- 规划参考：Draft [PR #246](https://github.com/ctrlshiftaltdel/AgentMgr/pull/246)（分支 `docs/nextcloud-read-first`，`9dbe6f6`）
- 既有基线文档：[独立只读接力](nextcloud-read-relay.md)、[读取结果白名单](nextcloud-read-projection.md)、[逐工具批量接入](nextcloud-batch-onboarding.md)

## 0. 范围、状态与硬边界

- 仅限**隔离沙箱**、**专用测试账号**和**合成 UTF-8 `.txt` 文档**；严禁触碰生产环境。
- **严禁**写入、删除、分享操作；不将 Draft [PR #242](https://github.com/ctrlshiftaltdel/AgentMgr/pull/242)（暂停点 `84d4f04`）合入本分支或作为前置条件；`POST-1` 维持冻结。
- 不代用户登录、授权、审批或自动发布策略；不引入新第三方依赖（复用 `uv.lock` 既有 `cryptography` 提供 `AES-256-GCM`）；**轨道 1/2** 保持零长期 OAuth 凭据存储，**轨道 3（方案 v9）** 经项目所有者明确确认后，仅在显式开启 `AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED=true` 且满足 6 变量默认关闭沙箱门禁时，引入按用户加密托管、最长 90 天可随时撤销的上游 OAuth 连接。
- 本文档严格采用占位符（`<sandbox-nextcloud-host>`、`<sandbox-hub-host>`、`<trusted-decision-host>`、`<test-account>`、`<dedicated-test-nc-uid>`、`<test-employee>`、`<dedicated-token-id>`），禁止填入真实地址、账号、`client_id`、本地路径或凭据。
- 本任务分**三轨**推进，当前状态如下：
  - **轨道 1（人工初始化与运行期只读接力通联已完成）**：零新增数据外发。已完成最小 3 工具清单、沙箱人工初始化、B2/Hub/nginx 只读接力启用、`HEAD`/`POST` 显式 `405` 拦截与非敏感实时探针核验（见第 2 节）。**轨道 1 完成不关闭 #245**。
  - **轨道 2（已完成编码、PG17 专项验证与沙箱上线探针）**：HEAD `f80e2b8` 已完成 `0031` 迁移、逐次 `/consent` 人工确认页、PG17 专项测试（375 passed）与沙箱实时探针（见第 3 节）。保留为可选的“高敏感逐次人工确认”模式（默认关闭，不作为日常查文档默认路径）。
  - **轨道 3（方案 v9 · 待独立 Codex 方案审核）**：响应项目所有者 2027-01-02 明确确认的日常工作体验简化要求——**90 天一次连接确认 + 按策略同步直读**（零逐次浏览器跳转、零 `/consent` 点击、零正文落库，见第 6 节）。在方案审核通过、端到端功能审核（第 2 次审核）与最终合并前审核（第 3 次审核）通过前，不得在生产或非隔离环境启用任何直读或令牌托管开关。

---

## 1. 轨道 1 · 最小 3 工具脱敏清单

以下清单提取自仓库 `app/tests/fixtures/nextcloud/upstream_1_4_0_tools.json`，并已对照沙箱 Nextcloud `mcp` 1.4.0 的 `ListFiles.php`、`SearchFiles.php`、`ReadFile.php` 核对。MVP **不纳入 `files_tree`**，以减少目录树带来的路径披露面。

> 说明（对应审核项 `M-R4`）：本清单依据上游 `1.4.0` 实际定义核对，而非旧 `#223` 离线候选脚本（旧脚本排除了 `files_read`）。实际启用状态以管理员 `/admin` 发布记录及 Hub 实时 `hub.capabilities.search` 输出为准。

```json
{
  "upstream_version": "1.4.0",
  "tools": [
    {
      "name": "files_list",
      "annotations": {
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
      },
      "inputSchema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string"
          }
        },
        "additionalProperties": false
      }
    },
    {
      "name": "files_read",
      "annotations": {
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
      },
      "inputSchema": {
        "type": "object",
        "properties": {
          "path": {
            "type": "string",
            "minLength": 1
          }
        },
        "additionalProperties": false,
        "required": [
          "path"
        ]
      }
    },
    {
      "name": "files_search",
      "annotations": {
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
      },
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": {
            "type": "string",
            "minLength": 1
          },
          "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100
          },
          "mode": {
            "type": "string",
            "enum": [
              "auto",
              "name"
            ]
          }
        },
        "additionalProperties": false,
        "required": [
          "query"
        ]
      }
    }
  ]
}
```

对应锁定双名映射（`app/governance/nextcloud_tool_map.py`）：

| 上游工具名 | Hub 工具名 |
| --- | --- |
| `files_list` | `nextcloud.files.list` |
| `files_search` | `nextcloud.files.search` |
| `files_read` | `nextcloud.files.read` |

---

## 2. 轨道 1 · 沙箱初始化、接力通联与 Milestone 1 验收

### 2.1 所有者 / 沙箱管理员人工初始化（已完成）

#### A. 沙箱 Nextcloud（`https://<sandbox-nextcloud-host>:8443`）

1. **公共 OAuth 客户端（已完成）**：已注册无 client secret 的公共客户端，含两条回调：
   - 回调 1（受信决策页）：`https://<trusted-decision-host>:9443/admin/governance/oauth/callback`
   - 回调 2（A-Web 接力）：`https://<sandbox-hub-host>:9443/aweb/nextcloud/oauth/callback`
   - `client_id` 仅写入沙箱部署环境 `b2.env`，不入库、不贴入 Issue/PR。
2. **最小只读权限（已完成）**：在 Nextcloud `mcp` 管理设置中，仅向 `<test-account>` 授予 `files.read`。
3. **合成测试文档（已完成）**：
   - 目标文件：`/项目资料/项目周报.txt`（UTF-8 小文件，含虚构决定、负责人、截止日期及无害提示注入测试句）。
   - 同名文件：`/归档/项目周报.txt`（内容不同，用于验证同名澄清）。
   - 无权文件：位于第二个沙箱账号目录下、未共享给 `<test-account>`。
   - 边界文件：1 份超 `32 KiB` 的合成 `.txt` 文件及 1 份非文本图片文件。

#### B. 沙箱 AgentMgr 管理后台（`/admin`）

1. `/admin/services/onboard/nextcloud`：已完成 `nextcloud_mcp` 服务登记、3 工具脱敏清单导入与技术校验（`lifecycle_status=PUBLISHED`）。
2. `/admin/services/{service_id}/nextcloud-publish`：已仅勾选并发布 `files_list`、`files_search`、`files_read`（版本 `1.4.0`）。
3. `/admin/governance/nextcloud/initial-policy`：已人工复核并发布 `polset_nextcloud`（当前沙箱库记录 `status=published`）。
4. `/admin/bindings`：已为 `<test-employee>` 创建 `channel_type=nextcloud` 的活跃且已核验绑定（`status=active`，`verified_at IS NOT NULL`），指向 `<dedicated-test-nc-uid>`。
5. `/admin/tokens`：已为 `<test-employee>` 签发专用 Hub Opaque Token（数据库非秘密主键 `<dedicated-token-id>`），范围仅 `hub.read`（不含 `hub.write`）。

### 2.2 沙箱运行期只读接力通联（已完成配置与探针验证）

1. **Hub 环境**（`hub.env`，参考 `ops/nextcloud/hub-nextcloud-relay.env.example`）：
   - `AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED=true`
   - `AJAIMGR_HUB_NEXTCLOUD_READ_RELAY_ENABLED=true`
   - `AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL=https://<sandbox-hub-host>:9443`
2. **B2 环境**（`b2.env`，参考 `ops/nextcloud/nextcloud-gateway.env.example`）：
   - 已填入真实 `AJAIMGR_DB_URL`、`AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID`、独立生成的 256-bit `AJAIMGR_TRUSTED_PAGE_SESSION_SECRET`（权限 `0600`，无残留 `<...>` 占位符）。
   - `AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI=https://<sandbox-hub-host>:9443/aweb/nextcloud/oauth/callback`
   - `AJAIMGR_B2_ALLOWED_HOSTS` 已包含 `<trusted-decision-host>:9443` 与 `<sandbox-hub-host>:9443`。
   - `AJAIMGR_ENABLE_NEXTCLOUD_B2=true`、`AJAIMGR_ENABLE_NEXTCLOUD_AWEB=true`、`AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ=true`。
3. **沙箱 nginx（`:9443` · 轨道 1 独立配置）**：
   - 新增 `map $cookie_ajaimgr_aweb_flow $sbx_aweb_flow_cookie`，仅向本地 B2（`127.0.0.1:18092`）转发以下两个精确 `GET` 路径：
     - `GET /aweb/nextcloud/reads/rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}`
     - `GET /aweb/nextcloud/oauth/callback`
   - **显式方法拦截（对应 `M-R4-5`）**：使用 `if ($request_method != GET) { return 405; }`（不使用会隐式放行 `HEAD` 的 `limit_except GET`），确保 `HEAD`、`POST`、`PUT`、`DELETE` 等非 `GET` 方法在 nginx 边界即返回 `405 Method Not Allowed`。
   - `access_log off`，剥离 `Authorization`、`X-Forwarded-Host`、`Forwarded`，仅透传 `ajaimgr_aweb_flow` Cookie。
   - **独立性声明**：轨道 1 nginx 配置独立有效，不依赖第 3.2.8 节轨道 2 的 `/consent` 路由。
4. **启动与非敏感实时探针结果（已验证）**：
   - `nginx -t` 通过；`agentmgr-sbx-b2` 启动时自动通过 `ExecStartPre` 中的 `ops/nextcloud/preflight.py`；`agentmgr-sbx-hub`、`agentmgr-sbx-b2`、`nginx` 均为 `active`。
   - Hub `/health/` 与 B2 `/health/`（带允许的 `Host` 头）均返回 `{"status":"ok"}`。
   - 未认证 `POST /mcp` 返回 `401 Unauthorized`。
   - `GET /aweb/nextcloud/reads/rdh_test1234` 返回 `404` 及 `x-agentmgr-aweb-result: handoff_not_found`、`cache-control: no-store`、`referrer-policy: no-referrer`、`x-frame-options: DENY`、`x-content-type-options: nosniff`、`content-security-policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`。
   - `GET /aweb/nextcloud/oauth/callback?state=invalid&code=<canary>` 返回 `400` 及 `x-agentmgr-aweb-result: state_invalid`、`referrer-policy: no-referrer`；`nginx` 日志与 `journalctl -u agentmgr-sbx-b2` 均无 `<canary>` 痕迹。
   - 切换显式 `if ($request_method != GET) { return 405; }` 并重载后实测：`HEAD /aweb/nextcloud/reads/rdh_test1234`、`POST /aweb/nextcloud/reads/rdh_test1234`、`HEAD /aweb/nextcloud/oauth/callback` 均由 nginx 直接返回 `405 Not Allowed`（`Content-Type: text/html`、`Content-Length: 150`），未穿透至 B2。
   - `GET /aweb/nextcloud/handoffs/hof_test1234` 返回 `404` 且无 `x-agentmgr-aweb-result` 头（写接力路由未暴露）。

### 2.3 Milestone 1 验收标准（轨道 1 · 待浏览器实测 · 不关闭 #245）

- 只配置 Hub `/mcp` 的客户端经 `hub.capabilities.search` 可发现 `nextcloud.files.list`、`nextcloud.files.search`、`nextcloud.files.read`（明确记录实际启用结果）。
- 使用**已知合成文件路径**提交 `nextcloud.files.read` 读取请求，用户本人在浏览器完成 OAuth 授权后，B2 受信页面能展示预置事实。
- MCP 返回仍维持现有默认投影（`content_location: "trusted_page_only"`，**零新增外发**：无路径、无正文、无摘录；`files_search` 默认投影仍按既有白名单返回脱敏标题、粗类型、大小与修改时间）。
- 负向用例（对应审核项 `M-R1`）：
  - 无权文件读取被拒绝；
  - 撤销 Hub Token 或 Nextcloud 绑定后查询被拒绝；
  - 专用 `hub.read` Token 调用 `hub.requests.cancel` 被拒绝（**不扩权**）；
  - 另行使用合法获授权主体验证：取消未领取的 `PENDING` 读单后，该读单无法再被领取或使用。
- 明确结论：Milestone 1 仅证明「已能发现 + 受信页面读通」，**不关闭 #245**，不宣称已完成客户端同名澄清或 AI 文档摘要。

---

## 3. 轨道 2 · 方案 v8 与已签署数据授权条款

> **放行门禁**：第 3.1 节数据授权已完成书面签认并在此持久留档；独立只读 Codex Astra（`medium`）八审（会话 `01a2d4d1-7a6e-7f82-9d8e-1925241aca1f`，HEAD `4b5093c`）已对方案 v8 出具 `VERDICT: PASS`（`0 Blocker / 0 High / 0 Medium / 1 Low L-R8-1`），轨道 2 已获准进入编码与 `0031` 迁移实施。

### 3.1 项目所有者已签署的数据授权条款（v8 · 持久留档）

- **签署状态**：**已签署**。项目所有者在完成沙箱初始化后明确回复确认两跳接收者（`workbuddy`、`zcode`；模型 `deepseek` 或 `glm`），并确认“其他按照你的建议来”（原始确认对应本 PR 所属迭代会话记录；敏感 `client_id` 仅写入沙箱环境，不入库）。

1. **适用实例与身份（硬绑定）**：
   - 仅限隔离沙箱 Nextcloud 实例（启动与 `preflight.py` 精确校验 authorize/token/resource_metadata 端点均归属 `<sandbox-nextcloud-host>`）；
   - 仅限唯一指定测试企业（`company_id`）、唯一指定测试员工（`<test-employee>` / `employee_id`）、其**唯一 `active` 且 `verified_at IS NOT NULL`** 的 Nextcloud 绑定（`<dedicated-test-nc-uid>`）；
   - 仅限该测试员工持有的**唯一指定专用只读 Token**（非秘密主键 `hub_tokens.token_id == <dedicated-token-id>`，且数据库 `scopes` **精确等于 `["hub.read"]`**；已明确披露 Bearer Token 本身无法独立证明具体终端硬件设备）。
2. **数据接收者（两跳均已明确签认）**：
   - 第 1 跳：本地 AI MCP 客户端 **WorkBuddy**、**ZCode**（**仅通过 Hub `/mcp` 的 `hub.requests.get`** 取回数据；REST API、`hub.requests.submit` 重放、任务/列表接口均**永不返回**交付载荷）。
   - 第 2 跳：下游大模型与服务商 **DeepSeek** 或 **GLM（智谱）**（云端 API 推理；外部处理位置、服务商侧日志留存及是否用于训练受 DeepSeek / 智谱各自 API 服务条款约束。本阶段**严格限定仅传输合成 UTF-8 `.txt` 测试文档，严禁任何真实业务数据**）。
   - 明确**排除**：其他员工、其他企业、AgentMgr 内部路由模型（`app/analyzer/`）、`tasks`、`audit_events`、`nextcloud_read_handoffs.result`、nginx/应用日志、下载或直传链接。
3. **逐项授权的数据范围**：
   - **定位与同名澄清（`files_search`，以及实际启用时的 `files_list`）**：经用户本人在 B2 受信页面核对完整清单并 1 次点击确认后，交付用户相对路径 `path`（`/` 开头、最长 512 字符、**严格拒绝**含控制/格式/Bidi/代理字符或 `..`/`\\`/`//` 的路径，**绝不静默改写**）、文件名 `name`（最长 255 字符）、`is_dir`、`type`（闭集枚举）、`size`（非负整数或 `null`）、`modified`（ISO UTC 字符串或 `null`）、截断标记 `truncated`/`source_truncated`、以及精确同名/大小写折叠冲突提示 `duplicate_names`（排序去重，最多 25 项、每项最长 255 字符）；最多 50 条、规范化 JSON 载荷 `<= 65,536` 字节（数据库防御上限 `81,920` 字节）。明确**排除** `excerpts`、`access`、`etag`、`notice` 及其他应用数据。
   - **单文档纯文本正文（`files_read`）**：仅限用户本人在 B2 受信页面**预览待交付载荷本身并 1 次点击明确确认放行**的单个 `.txt` 文件；校验直接作用于上游原始 `ToolCallOutcome`（严禁取自可能截断的 `ReadView`）：必须恰好 2 个文本块、元数据 JSON 严格无重复键且无 NaN/Infinity、基础 MIME 为 `text/plain`（可选 charset 仅限 `utf-8`/`us-ascii`）、路径以 `.txt` 结尾且与请求参数精确一致、无 `text_layer=false` 或 OCR 缺文本 `notice`、无 `\u0000`/非法 C0-C1 控制/独立 `\r`/Bidi 覆写/代理字符、上游报告 `size <= 32,768`、交付文本 UTF-8 字节 `<= 32,768`、规范化 JSON 载荷 `<= 65,536` 字节（数据库防御上限 `81,920` 字节）；附来源字段（`service`、`path`、`mime`、`upstream_reported_size`、`delivered_text_bytes`、`delivered_text_sha256`、`line_endings`、`retrieved_at` UTC）与 `content_is_untrusted_data: true`。明确**排除** PDF/Office/图片/二进制、`etag`、`access` 及下载链接。诚实声明：`delivered_text_*` 描述上游 `files_read` 经文本提取返回后的交付文本，不宣称原始磁盘字节级等价。
   - **既有临时位置披露**：待浏览器 OAuth 期间，`nextcloud_read_handoffs.arguments` 按既有机理暂存请求参数（`query`/`path`），领取、过期或取消时清空（`expire_stale` 周期清扫）；B2 读任务保持 `seal_arguments=True`（任务表仅存哈希）。
4. **处理位置与数据流**：
   - 沙箱 Nextcloud → B2 只读接力进程（内存校验 + 进程内受限 `PendingConsentStore` 暂存待确认载荷，**绝对截止时间 `handoff.settled_at + 120s`** + B2 `lifespan` 后台主动清理 `30s` 周期，**零写库**；用户拒绝或关闭页面时正文永不入库）→ `/oauth/callback` 返回 `303 See Other`（`Referrer-Policy: no-referrer`，无 `code`/`state` 泄露）→ `GET /aweb/nextcloud/reads/{handoff_id}/consent`（`Referrer-Policy: same-origin`、`Cache-Control: no-store`）预览待交付载荷 → `POST /aweb/nextcloud/reads/{handoff_id}/consent`（同源 `Origin` 校验 + `Sec-Fetch-Site` + 一次性 CSRF + 按 `handoff_id` 路径隔离的 `ajaimgr_aweb_consent` Cookie + **全量实时授权复核**）→ 写入沙箱 PostgreSQL `nextcloud_read_deliveries` → Hub `/mcp` `hub.requests.get`（`Cache-Control: no-store`）→ WorkBuddy / ZCode → DeepSeek / GLM。
   - 硬性使用约定：不得将取回的正文重新提交至 `hub.requests.submit(text=...)` 自然语言路由。
5. **三层留存与时间契约（对应 `H2`、`M-R5`、`M-R3-4`）**：
   - **第 1 层（在线可取回窗口）**：已签认为自 B2 读取完成时刻（`handoff.settled_at`）起**两阶段合计严格 `< 300s`**（Phase 1 待确认窗口上限 `handoff.settled_at + 120s`，Phase 2 在线交付截止时间固定为 `delivery.expires_at = handoff.settled_at + 300s`，确认后剩余可取回窗口为 `180s–300s`）。`AVAILABLE` 行写入 `delivery.created_at = max(now_utc, handoff.settled_at)`（且确认时刻须满足 `now_utc < handoff.settled_at + 120s`），严格保证 `created_at < expires_at <= created_at + 300s` 且自 `handoff.settled_at` 起总窗口 `<= 300s`。`now >= delivery.expires_at` 立即逻辑拒绝，**不依赖清扫器**。
   - **第 2 层（活跃数据库逻辑清除）**：Hub 约 `60s` 周期清扫（外加 Hub 启动首次 `purge_expired` 成功提交后才宣称启动恢复完成，以及提交时顺带清扫）将过期行及关联请求/Token/绑定已失效行的 `payload` 置为 SQL `NULL`（`status` 改为 `EXPIRED`/`PURGED`，写入 `purged_at`）。周期清扫为**尽最大努力的定期清理**，不承诺瞬时硬实时擦除。既有 `nextcloud_read_handoffs.arguments` 遵循相同逻辑过期 + 周期清扫规则。
   - **第 3 层（底层存储与外部留存边界）**：PostgreSQL 将字段置 `NULL` 不即时擦除 MVCC 旧行版本、WAL 或备份中的历史字节，须随常规 vacuum/checkpoint/备份轮换自然清理；正文交付至客户端与下游大模型后的留存由客户端及模型服务商政策决定。
   - **重复取回策略（已签认）**：有效窗口内只读幂等取回（每次取回均独立实时复核全部本地门禁与专用只读 Token）。
6. **撤销语义与上游剩余风险（对应 `H3`、`M-R7-2`）**：
   - B2 准备暂存、`POST /consent` 确认入库、以及每次 MCP `hub.requests.get` 均实时复核本地授权（含专用只读 Token 精确匹配与 `scopes == ["hub.read"]`）。
   - **上游撤销剩余风险（已获书面接受）**：因不保存长期外部 OAuth 凭据，在 B2 完成读取后的两阶段合计短窗口内（Phase 1 待确认 `<= 120s` + Phase 2 确认后可取回 `180s–300s`，自 `handoff.settled_at` 起合计严格 `< 300s`），若 Nextcloud 侧撤销文件 ACL 或断开 OAuth 连接，Hub 本地查询无法实时感知；而确认前发生的本地撤销（Hub Token、绑定、策略或门禁）仍将在 `POST /consent` 实时复核中被阻断。所有者已确认接受该短时快照剩余风险。实施验收须分别测试「确认前上游撤销」与「确认前本地撤销」两条路径。

### 3.2 方案 v8 技术契约（覆盖历次审核整改项）

#### 3.2.1 唯一交付出口（`B2` + `H-R1`）

- 完整调用链显式透传默认关闭参数 `include_authorized_delivery: bool = False`：
  - `app/api/hub_mcp.py::get_request`（**唯一传 `True` 处**）
  - → `app/api/hub_service.py::get_request`（新增默认 `False` 参数并转发）
  - → `app/api/hub_requests.py::get_request`（新增默认 `False` 参数并转发）
  - → `app/api/hub_requests.py::_read_request_view`（新增默认 `False` 参数）
- `hub_v1.py`（REST GET/POST）、`hub_mcp.py::submit_request`（含重放，因 `hub_requests.py:1491` 复用 `_read_request_view`）、`cancel_request` 等全部保持 `False`。
- `_HubMCPDispatchMiddleware` 为 `/mcp` 响应显式设置 `Cache-Control: no-store`。

#### 3.2.2 6 变量沙箱门禁与专用只读 Token 全三阶段强约束（`H1` + `H4` + `H-R4-1` + `L-R4-1`）

- 新增独立模块 `app/governance/nextcloud_text_release_gate.py`（不改 `nextcloud_link_gate.py`），强制 **6 项非秘密环境变量**全部齐全、合法且无 `<...>` 占位符（任一缺失或非法即 fail-closed）：
  1. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED=true`
  2. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL=https://<sandbox-nextcloud-host>:8443`
  3. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_COMPANY_ID=<positive_int>`
  4. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_EMPLOYEE_ID=<positive_int>`
  5. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TEST_UID=<dedicated-test-nc-uid>`
  6. `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TOKEN_ID=<positive_int>`（非秘密数据库主键 `hub_tokens.token_id`，**绝不配置 Bearer 原文或哈希**）
- **专用只读 Token 精确校验函数 `is_dedicated_readonly_token(...)`（对应 `H-R4-1`、`L-R5-1`）**：
  - 要求 `token_id == gate.token_id`、`req.source_channel_binding_id is None`；
  - 依托既有签发规范 `app/identity/hub_tokens.py::normalize_scopes()`（签发时去重并排序为规范字符串数组），从数据库新鲜读取（`populate_existing=True`）`HubToken` 行，核验：`company_id == gate.company_id`、`employee_id == gate.employee_id`、`audience == "hub"`、`revoked_at is None`、`expires_at > now`，且 **`isinstance(row.scopes, list) and list(row.scopes) == ["hub.read"]`**（同时校验 `frozenset(row.scopes) == frozenset({"hub.read"})`；拒绝重复项 `["hub.read", "hub.read"]`、`hub.write` 或任何多余 scope），与 PostgreSQL `0031 BEFORE INSERT` 的 `t.scopes = '["hub.read"]'::jsonb` 严格等价。
- **唯一已核验绑定校验**：要求该员工在 `employee_channel_bindings` 下 `channel_type == 'nextcloud' AND status == 'active'` 的行**恰好 1 条**，且 `verified_at IS NOT NULL`、`external_user_id == gate.test_uid`。
- **数据访问边界（对应 `L-R4-1`）**：
  - `ReadHandoff` 数据类仅在现有字段上**新增 `settled_at: datetime | None = None`**（UTC-aware）；
  - 内部绑定证据列 `read_binding_id`、`read_binding_verified_at`、`read_binding_digest` **仅存在于 ORM 行 `NextcloudReadHandoff`**，绝不放入 `ReadHandoff` 快照或对外视图；B2 确认与 Hub 取回的实时复核均直接通过 `populate_existing=True` 查询 ORM 持久化行完成核对。
- **沙箱端点一致性**：B2 启动及 `ops/nextcloud/preflight.py` 校验 `authorize_url`、`token_url`、`resource_metadata_url` 均严格归属 `AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL`（绝不打印值）。
- **隔离必测用例**：同员工另一个纯 `hub.read` Token（`token_id` 不同）、更宽权限 Token（`["hub.read", "hub.write"]`）、已撤销或已过期专用 Token、以及由渠道绑定发起的请求，在全部三阶段均须被拒绝交付。

#### 3.2.3 规范化序列化、统一安全字符串域、HTML `<pre>` 保真与 80 KiB 结构上界证明（`H-R2` + `H-R3-3` + `M-R4-3`）

显式区分以下三层并闭合动态字符串值域与浏览器渲染规则：

1. **统一安全字符串域（适用全部动态字符串）**：
   - 严禁 `\u0000`（PostgreSQL `JSONB` 拒绝 `\u0000`）、全部孤立代理字符（`unicodedata.category(ch) == "Cs"`）、**全部 Unicode 格式字符（`unicodedata.category(ch) == "Cf"`，完整覆盖全部 Bidi 覆写/隔离/方向标记与零宽格式符，与 §3.1(3) 授权条款完全对齐）**及全部非法控制字符（`unicodedata.category(ch) == "Cc"`）。
   - `files_read` 的 `text`：除上述禁止项外，仅允许 `\n`、`\t` 与成对 `\r\n`；**严禁独立 `\r`**（未紧跟 `\n` 时拒收 `text_invalid_control`）。
   - `path`、`name`、`duplicate_names` 元素：除上述禁止项外，**严禁任何换行（`\r`/`\n`）、制表符（`\t`）及其他所有 C0/C1 控制字符**；`path` 须以 `/` 开头、最长 512 字符、严禁 `..`/`\\`/`//` 且绝不静默改写；`name` 与 `duplicate_names` 元素最长 255 字符。
2. **`files_read` 纯文本 UTF-8 字节层与 HTML `<pre>` 无损预览**：
   - 交付文本 UTF-8 字节 `payload["text"].encode("utf-8")` 上限 `32,768` 字节，SHA-256 记录于 `delivered_text_sha256`，换行类型记录于 `line_endings`（闭集：`LF`、`CRLF`、`mixed`、`none`）。
   - **HTML `<pre>` 精确保真（遵循 WHATWG HTML 输入流预处理与 `pre` 元素解析规则）**：预览页渲染为 `<pre>\n` + `html.escape(text, quote=True).replace("\r", "&#13;")` + `</pre>`——前置的单个哨兵 `\n` 吸收 HTML 解析器对 `<pre>` 首行换行的自动剥离，数字字符引用 `&#13;` 在输入流预处理后解码以在 DOM `textContent` 中完整保留 `U+000D`（`CRLF` 不被折叠为 `LF`）；预览页同时展示 `delivered_text_bytes`、`delivered_text_sha256`、`canonical_sha256` 与 `line_endings`。
3. **授权载荷 JSON 规范化层**：
   - 唯一确定性序列化函数 `canonical_delivery_json(payload)`：
     ```python
     json.dumps(
         payload,
         ensure_ascii=False,
         allow_nan=False,
         sort_keys=True,
         separators=(",", ":"),
     ).encode("utf-8")
     ```
   - `payload` 仅允许 UTF-8 `str`、`int`、`bool`、`None`、`list`、`dict`（**严禁 `float`**）。数据库 JSONB 往返与 MCP 载荷一致性以 **`canonical_delivery_json(roundtripped_payload) == canonical_delivery_json(preview_payload)`** 及 `files_read` 的 `payload["text"].encode("utf-8")` 原始字节相等为验收依据（MCP 外层 JSON-RPC 信封格式由 FastMCP 决定，不计入载荷字节相等范围）。
4. **结构上界与双重大小上限证明**：
   - **应用层上限**：`len(canonical_delivery_json(payload)) <= 65,536` 字节（`64 KiB`）；超限在入库前拒收 `REFUSED`（`payload_too_large`）。
   - **结构键数与 PostgreSQL `jsonb::text` 膨胀上界**：PostgreSQL `jsonb::text` 仅在冒号 `:` 与逗号 `,` 后各多插入最多 1 个空格（每分隔符 `+1` 字节），不改写已转义字符串内容：
     - `files_read`：顶层闭集固定 `<= 12` 键（`< 24` 个 `:`/`,` 分隔符），膨胀 `< 24` 字节；
     - `files_list` / `files_search`：顶层 `<= 10` 键 + 最多 `50` 条 `items`（每条闭集固定 `6` 键：`path`/`name`/`is_dir`/`type`/`size`/`modified`）+ 排序去重 `duplicate_names`（最多 `25` 项，每项 `<= 255` 字符），总计 `:`/`,` 分隔符 `< 700` 个，膨胀 `< 700` 字节。
   - **结论**：任何通过结构约束与 `64 KiB` 应用层上限的载荷，其 `octet_length(payload::text)` 在最坏情形下均 `< 66,236` 字节，远低于数据库防御性 `CHECK` 上限 `81,920` 字节（`80 KiB`，冗余 `> 15 KiB`）。实施时须通过真实 PostgreSQL 17 往返测试验证（含 `32 KiB` ASCII、`32 KiB` 转义密集文本、50 条清单 + 25 项重复名、CRLF/首行换行/CJK、以及 `> 64 KiB` 触发 `REFUSED: payload_too_large`）。

#### 3.2.4 `PendingConsentStore` 与单一绝对截止时间 `consent_expires_at`（`B3` + `H-R3` + `M-R3-3` + `M-R4-2`）

- 现有 `app/security/approval/store.py::OneTimeStore` **保持零改动**。
- 在 `app/integrations/nextcloud_b2/text_delivery.py` 新增专用单进程内存组件 `PendingConsentStore`（`threading.Lock` + `OrderedDict`，默认 `max_entries=64`，满额抛 `PendingConsentStoreFull`，**绝不驱逐既有待确认条目**）：
  - **单一绝对截止时间（对应 `M-R4-2`）**：Hub 与 B2 唯一共用 **`consent_expires_at = handoff.settled_at + timedelta(seconds=120)`**（UTC-aware）。
    - `put(entry, *, expires_at_utc: datetime) -> tuple[str, str]`：接收已提交的精确 `handoff.settled_at + 120s`（**不使用相对 `ttl_seconds=120`**）。若入队时刻 `now_utc >= expires_at_utc`（例如结算提交延迟超过 120s），**拒绝入队**并返回 `410 consent_expired` 受限页。内部同时记录 `expires_at_utc` 与 `expires_at_mono = clock() + (expires_at_utc - now_utc).total_seconds()` 防止时钟回拨延长有效期。
    - `peek(*, handoff_id: str, session_id: str, now_utc: datetime) -> PendingConsentEntry | None`：非消费预览，同时检查 `now_utc < expires_at_utc` 与 `clock() < expires_at_mono`，过期立刻移除并返回 `None`。
    - `consume(*, handoff_id: str, session_id: str, csrf_token: str, now_utc: datetime) -> ConsumeResult`：返回结构化 **`ConsumeResult(entry: PendingConsentEntry | None, error_code: Literal["consent_expired", "csrf_invalid"] | None)`**（对应 `M-R5-4`）：
      - 若条目不存在、双时钟已过期，或 `handoff_id` / `session_id` Cookie 缺失或不匹配 → 返回 `ConsumeResult(None, "consent_expired")`（伪造 Cookie **不会驱逐**合法条目）；
      - 若 `handoff_id` + `session_id` 匹配且未过期，但 `csrf_token` 无效 → fail-closed **立即销毁该条目**并返回 `ConsumeResult(None, "csrf_invalid")`；
      - 全部匹配且未过期 → 加锁原子弹出条目并返回 `ConsumeResult(entry, None)`。
    - `purge_expired(*, now_utc: datetime | None = None) -> int`、`__len__() -> int`。
  - **Cookie `Max-Age` 仅为提示**：设 `max_age = max(1, min(120, int((expires_at_utc - now_utc).total_seconds())))`，**绝不作为服务端授权延长依据**。
  - **并发与满额语义**：双击 / 并发 `POST /consent` 由锁串行化，至多一次成功，其余返回 `410 consent_expired`；伪造 Cookie 不会驱逐合法条目；容量满时渲染受限页 `consent_busy`（零交付记录写入）。
  - **主动清理**：在 B2 FastAPI `lifespan` 启动 `30s` 周期后台协程调用 `purge_expired()`，关机时取消并清空内存。分别验收 `120s` 逻辑失效与 `<= 150s` 空闲主动内存移除，以及延迟提交超过 120s / 临界时刻 `now == consent_expires_at` 的一致性。

#### 3.2.5 三阶段授权责任、`tasks.state` 核验分工与 `POST /consent` 决策矩阵（`H-R4-2` + `M-R5-2` + `M-R5-4`）

| 阶段 | 执行位置 | 必须成立的授权契约 | `tasks.state == 'succeeded'` 校验职责（对应 `M-R5-2`） |
| --- | --- | --- | --- |
| 1. 结算 / 准备待确认条目 | B2 `read_relay` 结算后 | 读取成功、载荷通过全部校验、请求未取消、6 变量沙箱门禁匹配、专用只读 Token 精确有效、`now_utc < settled_at + 120s` | 由 `read_handoffs.settle()`（`read_handoffs.py:454-460`）与 `0030` 更新触发器核验结算证据 |
| 2. 确认入库（写正文前） | B2 `POST /consent` | HTTP 边界校验通过后，在**单一数据库事务加锁**内重新执行以下全部必检项；任一失败**禁止持久化正文** | `read_deliveries` 在锁内显式新鲜读取 `Task` ORM 行校验 `task.state == "succeeded"`，并由 `0031 BEFORE INSERT` 触发器兜底 |
| 3. 客户端取回 | Hub MCP `hub.requests.get` | 每次独立重验第 3.2.7 节五阶段前置条件、6 变量门禁、专用只读 Token 及 `now < delivery.expires_at` | 注意现有 `read_handoffs.result_access_refusal()`（`read_handoffs.py:201-240`）**不检查** `task.state`；由 `read_deliveries` 额外显式新鲜读取 `Task` ORM 行校验 `task.state == "succeeded"`（失败抛 `ApiError(403, "resource_scope_denied")` → MCP `ToolError`，零载荷） |

- **`POST /aweb/nextcloud/reads/{handoff_id}/consent` 事务锁顺序**（严格对齐 `read_handoffs.py`，避免反向加锁）：
  `HubRequest (FOR UPDATE)` → `NextcloudReadHandoff (FOR UPDATE)` → `EmployeeChannelBinding (FOR SHARE, read_binding_id)` → `HubToken (FOR SHARE, req.source_token_id)`
- **锁内 10 项必检清单（`action=approve`）**：
  (a) `now_utc < handoff.settled_at + 120s`；
  (b) ORM `handoff.status == "COMPLETED"`、`handoff.task_id IS NOT NULL`、`handoff.read_binding_id IS NOT NULL`、`handoff.upstream_tool_name in ("files_list", "files_search", "files_read")`；
  (c) `req.status != "cancelled"`（否则 `409 request_cancelled`，零正文落库）；
  (d) 6 变量沙箱门禁开启且匹配；
  (e) 企业 `active`、员工 `active` 且归属该企业；
  (f) `req.source_channel_binding_id is None`、`req.source_token_id == gate.token_id`，且加锁 `HubToken` 未撤销、未过期、`audience == "hub"`、`list(scopes) == ["hub.read"]`；
  (g) 唯一 `active` 且 `verified_at IS NOT NULL` 的 Nextcloud 绑定与 ORM `handoff.read_binding_id` / `read_binding_verified_at` / `read_binding_digest` 精确一致；
  (h) `DispatchCapability` 仍为 `PUBLISHED`、适用本企业且 RBAC 放行；
  (i) `read_handoffs.require_live_origin`、`read_handoffs.result_access_refusal`（绑定与活跃 `polset_nextcloud`）通过，且显式新鲜读取 `Task` ORM 行满足 `task.state == "succeeded"`；
  (j) `nextcloud_read_deliveries` 中不存在该 `handoff_id` 记录。
  （注：`action=decline` 锁内必检子集为 **(a)(b)(c)(d)(e)(f)(g)(j) 及显式 `task.state == "succeeded"`**；任一不满足均回滚、不写 `DECLINED`。）
- **三阶段取消边界（对应 `M-R6-3`，保持既有请求生命周期不变、不扩大取消权限）**：

| 阶段 | `request.status` | 取消 / 终止交付的合法机制 |
| --- | --- | --- |
| `PENDING`（未领取） | `in_progress` | 沿用既有 `hub.requests.cancel`（需 `hub.write`）取消读单、清空参数 |
| `CLAIMED`（已领取、结算前） | `in_progress` | 允许并发取消；结算命中 `request.status == 'cancelled'` 时，按 §3.2.6 分支 3 先提交 `handoff=COMPLETED`（不持久化 `row.result`、不写 `REFUSED`、不入暂存）再返回 `409 request_cancelled` |
| `COMPLETED`（已结算、等待 `/consent`） | `completed`（终态） | `read_handoffs.settle()` 已将请求置为终态 `completed`（`_TERMINAL_REQUEST_STATUSES`），**常规 `hub.requests.cancel` 不再适用**；此阶段阻止交付的合法方式为：用户点击「拒绝」（`action=decline`）、等待 120s 确认超时、撤销 Token/绑定/策略、或关闭放行开关 |

- **锁内检查 `(c)` 说明**：`POST /consent` 与 `0031 BEFORE INSERT` 中的 `req.status != "cancelled"` 保留为**防御性检查**（异常数据库状态防护，**不代表**常规取消 API 可在 `COMPLETED` 后取消）；实施测试须将异常 DB 状态夹具测试与常规 API 并发验收分开。
- **`POST /consent` 完整请求与响应决策矩阵（11 行：场景 1–8 + `9a`/`9b`/`9c`，对应 `M-R5-4`、`M-R6-1`）**：

| # | 场景 | 消费内存暂存 | 数据库结果 | HTTP / 页面结果码 | B2 清除 Cookie |
| --- | --- | --- | --- | --- | --- |
| 1 | 缺失/错误 `Origin` 或非 `same-origin` `Sec-Fetch-Site` | 否 | 无写入 | `403 origin_invalid` | 否 |
| 2 | 缺失或非法 `action`（非 `approve`/`decline`） | 否 | 无写入 | `400 invalid_action` | 否 |
| 3 | Cookie 缺失/不匹配，或暂存不存在/已过期（`ConsumeResult(None, "consent_expired")`） | 否（不驱逐他人） | 无写入 | `410 consent_expired` | 是（精确路径） |
| 4 | Cookie 匹配但 `csrf_token` 错误（`ConsumeResult(None, "csrf_invalid")`） | 是（销毁该条目） | 无写入 | `403 csrf_invalid` | 是（精确路径） |
| 5 | `action=approve` 通过全部锁内 10 项检查且明确提交成功 | 是 | 单事务插入 `AVAILABLE`（`created_at=max(now_utc, handoff.settled_at)`, `expires_at=handoff.settled_at+300s`, `content_bytes=len(canonical_delivery_json)`） | `200 consent_approved` | 是（精确路径） |
| 6 | `action=approve` 任一锁内检查失败（防御性 `cancelled`/过期/撤权/解绑/策略/门禁/非 `succeeded`/已有行） | 是 | 回滚，**零正文落库** | `409 request_cancelled` / `410 consent_expired` / `403 consent_denied` | 是（精确路径） |
| 7 | `action=decline` 通过锁内子集检查 `(a)(b)(c)(d)(e)(f)(g)(j)` + `task.state == "succeeded"` 且明确提交成功 | 是 | 单事务插入 `DECLINED`（`payload=NULL`, `content_bytes=0`, `reason_code='user_declined'`） | `200 consent_declined` | 是（精确路径） |
| 8 | `action=decline` 任一锁内子集检查失败（授权变更/防御性 `cancelled`/过期/已有行） | 是 | 回滚，不写 `DECLINED` | `409 request_cancelled` / `410 consent_expired` / `403 consent_denied` | 是（精确路径） |
| 9a | 并发 `approve` vs `decline` | 内存锁串行仅一方胜出；不恢复暂存 | 败方零写入（胜出方按场景 5–9c 处理） | 败方 `410 consent_expired` | 是（精确路径） |
| 9b | **明确提交前失败**（`flush` / 约束异常，未进入 `commit()`） | 已消费，不恢复 | `session.rollback()`，无持久化行 | `503 consent_unavailable`（可另起新幂等键重读） | 是（精确路径） |
| 9c | **提交结果不确定**（`session.commit()` 抛 `OperationalError` / PostgreSQL `08007 transaction_resolution_unknown` / 连接中断） | 已消费，不恢复、不自动重试 | **不承诺回滚**（DB 可能已提交 `AVAILABLE` 或 `DECLINED`）；独立只读会话尽力记录脱敏诊断 | `503 consent_outcome_unknown`（明确提示用户先通过 MCP 查询原读单状态再决定是否重读） | 是（精确路径） |

- **与清扫器并发兼容性**：Hub `purge_expired` 仅对 `nextcloud_read_deliveries` 既有 `AVAILABLE` 行使用 `FOR UPDATE SKIP LOCKED` 且不反向锁 `requests`/`handoffs`；无锁序冲突（实施须通过并发集成测试实证：GET 预览与 POST 确认之间发生撤权/解绑/改策略/关开关/过期/非 `succeeded`、并发 `approve` vs `decline`、`approve` 与 `decline` 各自的不确定提交 `9c`，以及独立异常 DB 状态夹具对防御性 `cancelled` 检查的验证）。

#### 3.2.6 五分支结算事务语义与不确定提交处理（`M-R3-1` + `M-R4-4` + `M-R5-3`）

在 `app/integrations/nextcloud_b2/read_relay.py` 中，先在内存对原始 `ToolCallOutcome` 完成放行载荷构建与校验（不涉及 DB）。重构 `_settle()` 返回结构化 **`_SettleOutcome(kind: Literal["committed", "pre_commit_failed", "commit_uncertain"], handoff: ReadHandoff | None)`**（不再将全部异常静默吞为 `None`，并兼容非放行普通读单），按以下**五分支互斥决策表**执行：

| # | 分支 | 传给 `read_handoffs.settle()` 的 `projection` 参数 | 持久化结果 | 提交次数 | `settled` 标记 | 入队暂存 | 最终响应 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **正常成功**（符合放行门禁、校验通过、请求未取消） | 合法默认投影（经 `_checked_result` 校验） | 写 `handoff=COMPLETED` + `row.result`；**不写交付表** | 1 | `True` | 若 `now < settled_at + 120s` 且未满则入队 | `303 /consent`（超时返 `410 consent_expired`；满额返 `consent_busy`） |
| 2 | **校验拒收**（符合放行门禁、校验不通过、请求未取消） | 合法默认投影（经 `_checked_result` 校验） | 同事务写 `handoff=COMPLETED` + `row.result` **及** `REFUSED`（`payload=NULL`, `content_bytes=0`, `reason_code=...`） | 1 | `True` | 否 | 标准受限提示页（`code=completed`） |
| 3 | **并发取消**（`settled.request_cancelled is True`） | 仍传合法默认投影（以满足 `_checked_result`，见 `read_handoffs.py:461-466`：当 `request.status=='cancelled'` 时自动跳过持久化 `row.result`） | **仅**写 `handoff=COMPLETED`（无 `row.result`，无 `REFUSED`）；**先提交再响应** | 1 | `True` | 否 | `409 request_cancelled` |
| 4 | **提交前明确失败**（`flush` 或校验异常，未进入 `commit`） | 合法默认投影 | `session.rollback()`，回滚未提交变更 | 0（已回滚） | `False`（允许 `finally` 执行单次 `FAILED` 结算） | 否 | `result_not_recorded` |
| 5 | **提交结果不确定**（`session.commit()` 抛 `OperationalError` / 连接中断） | 合法默认投影 | 未知；在独立只读会话尽力读回持久化状态仅作脱敏诊断日志（异常吞掉） | 1（异常） | **`True`**（阻止 `finally` 二次结算，禁止重调上游） | **否** | `result_not_recorded` |

> 说明：现有 `read_handoffs.settle()` 仅 `flush()` 不 `commit()`，锁顺序沿用「先 `requests` 后 `handoffs`」与上述设计兼容；但“无死锁”属于待实施期并发测试验证的设计性质，本文档不提前宣称已证明无死锁。

#### 3.2.7 跨进程时间字段 `settled_at` 与五阶段确定性决策树（`H-R3-1` + `H-R3-2` + `M-R4-1` + `M-R5-5`）

- **复用既有 `settled_at`（零修改迁移 `0030`）**：`ReadHandoff` 数据类及 `_snapshot(row)` 新增 `settled_at: datetime | None = None`（UTC-aware）；仅当 `handoff.status == "COMPLETED"` 时解释为读取完成时刻（`0030` CHECK 保证非空）。
- **严格五阶段前置判定顺序**（前阶段命中立即返回/抛错，绝不落入阶段 3–5 交付状态计算）：
  1. **基础认证、请求归属、能力与来源活期检查**（`_reverify_hub_actor`、`_load_request` [`hub_requests.py:203-227`]、归属核对、`resolve_callable_hub_capability` [`hub_mcp.py:402-452`]、`read_handoffs.require_live_origin`）：
     - `401 unauthorized`（认证失效/过期）；
     - `403 forbidden` / `tool_mapping_invalid` / 调度门禁或 `require_live_origin` 返回的 `reason_code`（含同企业非原请求人）；
     - `404 request_not_found`（请求不存在或跨企业）；
     - `404 not_found`（能力未发布、已下线或无可用匹配，与 `request_not_found` 业务语义不同）；
     - `409 tool_name_conflict`（多能力匹配、工具名或契约版本映射冲突）；
     - 以上**保留既有异常传播行为、绝不降级为 `WITHHELD`**，亦不进入阶段 3–5，确保零授权载荷。
  2. **出口与终态过滤**：
     - `include_authorized_delivery is False` → **省略 `authorized_delivery`**；
     - `req.status == "cancelled"` → 按既有 `hub_requests.py:1549-1550` 提前返回（**即使 `handoff.status == "COMPLETED"` 亦同时省略 `result` 与 `authorized_delivery`**）；
     - `handoff.status != "COMPLETED"`（含 `PENDING`/`CLAIMED`/`FAILED`/`EXPIRED`/`CANCELLED` 及结算未落盘的 `result_not_recorded`）→ **省略 `authorized_delivery`**；
     - 执行 `read_handoffs.result_access_refusal`（绑定与活跃策略），**并显式新鲜读取 `Task` ORM 行校验 `task.state == "succeeded"`**（对应 `M-R5-2`）：任一失败抛 `ApiError(403, ...)`（**绝不降级为 `WITHHELD`**）。
  3. **读取交付表事实**：`delivery = read_deliveries.load_by_handoff(session, handoff.handoff_id)`。
  4. **计算当前 6 变量沙箱交付门禁**：`gate_allowed`（6 项 env 合法开启 + 唯一已核验绑定 + `actor.auth_source.source_kind == "hub_token"` 且 `actor.auth_source.token_id == req.source_token_id == gate.token_id` 且 `req.source_channel_binding_id is None` 且 `is_dedicated_readonly_token(...)` 为真 + `upstream_tool_name in ("files_list", "files_search", "files_read")`）。
  5. **互斥且穷尽的状态输出表**（此时已保证 `handoff.status == "COMPLETED"`、`req.status != "cancelled"` 且 `task.state == "succeeded"`）：

| 分支 | 持久化事实 | `gate_allowed` / 时间条件 | `authorized_delivery` 输出 | 性质与客户端行为 |
| --- | --- | --- | --- | --- |
| A1 | `delivery is not None`（任意状态） | `False`（例如开关关闭或换用了同员工非专用 Token） | `{"status": "WITHHELD", "reason_code": "text_release_disabled"}`（无载荷） | 门禁扣留（仅对已通过阶段 1–2 基础鉴权的原请求人可见） |
| A2 | `delivery.status == 'AVAILABLE'` | `True` 且 `now < delivery.expires_at` | `{"status": "AVAILABLE", "payload_kind": ..., "expires_at": ..., "payload": ...}` | 持久化有效交付 |
| A3 | `delivery.status == 'AVAILABLE'` | `True` 且 `now >= delivery.expires_at` | `{"status": "EXPIRED"}`（无载荷） | 逻辑过期（不依赖清扫器），需新幂等键重读 |
| A4 | `delivery.status IN ('EXPIRED','PURGED')` | `True` | `{"status": delivery.status}`（无载荷） | 持久化已过期/已清除，需新幂等键重读 |
| A5 | `delivery.status == 'DECLINED'` | `True` | `{"status": "DECLINED", "reason_code": "user_declined"}`（无载荷） | 持久化用户拒绝 |
| A6 | `delivery.status == 'REFUSED'` | `True` | `{"status": "REFUSED", "reason_code": delivery.reason_code}`（无载荷） | 持久化校验拒收 |
| B1 | `delivery is None` | `False` | **省略该字段** | 普通读取或门禁关闭时的历史读单，维持默认投影 |
| B2 | `delivery is None` | `True` 且 `now < handoff.settled_at + 120s` | `{"status": "AWAITING_CONSENT", "derived": true, "consent_expires_at": ...}`（无载荷） | **时间推导状态**（含仅依据可观测事实进入此分支的新/近时读单）；若 B2 重启、暂存满额或刚开启开关，点击 `/consent` 将 fail-closed 返回 `410 consent_expired`，客户端以新幂等键重读 |
| B3 | `delivery is None` | `True` 且 `now >= handoff.settled_at + 120s` | `{"status": "CONSENT_EXPIRED", "derived": true}`（无载荷） | **时间推导状态**：永久不可交付（含开启放行开关前超过 120s 完成的旧读单），需新幂等键重读 |

- **三层传输错误区分（对应 `M-R3`、`M-R5-5`、`M-R6-2`）**：

| 协议层 | 入口 | 错误表现（均零授权载荷） |
| --- | --- | --- |
| HTTP 认证中间件 | `HubAuthMiddleware` | 业务层之前返回 HTTP `401` / `403` JSON |
| REST 请求查询 | `GET /api/v1/requests/{request_id}`（`hub_v1.py:246-253`） | 保留既有 HTTP `401` / `403` / `404`（区分 `request_not_found` 与 `not_found`）/ `409`（`tool_name_conflict`）；`include_authorized_delivery` 恒 `False` |
| 已认证 MCP 工具调用 | `hub.requests.get`（`hub_mcp.py:619-633`） | 将阶段 1–2 全部 `ApiError`（含 `401`、`403`、`404 request_not_found`、`404 not_found`、`409 tool_name_conflict`）统一包装为 `ToolError(f"{exc.code}: {exc.message}")` |

#### 3.2.8 轨道 2 独立代理部署、显式方法拦截与按单路径隔离 Cookie（`M-R3-2` + `M-R4-5`）

| 阶段 | 方法与路径 | nginx 方法拦截 | 允许 Cookie | `client_max_body_size` | `Referrer-Policy` |
| --- | --- | --- | --- | --- | --- |
| 轨道 1 | `GET /aweb/nextcloud/reads/rdh_...` | `if ($request_method != GET) { return 405; }` | 仅 `ajaimgr_aweb_flow` | 继承 `1m` | `no-referrer` |
| 轨道 1 | `GET /aweb/nextcloud/oauth/callback` | `if ($request_method != GET) { return 405; }` | 仅 `ajaimgr_aweb_flow` | 继承 `1m` | `no-referrer` |
| 轨道 2 | `GET`/`POST /aweb/nextcloud/reads/rdh_.../consent` | `if ($request_method !~ ^(GET|POST)$) { return 405; }` | 仅 `ajaimgr_aweb_consent` | `16k` | `same-origin` |

- 明确不使用会隐式放行 `HEAD` 的 `limit_except`；轨道 1 与轨道 2 均在 nginx 边界阻断 `HEAD`（返回 `405`）。
- 轨道 2 新增 `map $cookie_ajaimgr_aweb_consent $sbx_aweb_consent_cookie`，`access_log off`，剥离 `Authorization`、`X-Forwarded-Host`、`Forwarded`，**永不**转发 `ajaimgr_aweb_flow`。
- **Cookie 路径隔离与响应清理责任（对应 `M-R4-5`、`L-R5-2`、`L-R6-1`）**：
  - `ajaimgr_aweb_flow`：保留固定名称与共享路径 `Path=/aweb/nextcloud/`、`HttpOnly; Secure; SameSite=Lax`，**仅在通过 flow/state 校验的 `GET /oauth/callback` 响应中删除**（既有 `callback_invalid` 与 `state_invalid` 提前返回路径见 `aweb.py:575-605`，保持不变且不清除 Cookie）。**多标签页并行隔离保证仅覆盖已完成 `/oauth/callback` 并进入各自 `/consent` 页面的待确认流程**，不覆盖并行发起中的 OAuth 流程。
  - `ajaimgr_aweb_consent`：**`Path=/aweb/nextcloud/reads/{handoff_id}/consent`**、`HttpOnly; Secure; SameSite=Lax; Max-Age=<clamped_remaining>`。不同 `handoff_id` 的 Cookie 路径互不相交，同一浏览器并行打开多个确认标签页时**互不覆盖、互不串单**，且仍复用单个固定 Cookie 名（无需动态 nginx map）。
  - **清理责任边界**：仅在**由 B2 生成的 `POST /consent` 响应场景 3–9c** 中，B2 须下发 `Max-Age=0` 删除该精确路径 Cookie。场景 1–2（`origin_invalid`、`invalid_action`）**不删除** Cookie；由 nginx 边界直接拦截的 `405`（方法拒收）与 `413`（请求体超 `16k`）不经过 B2，**不携带 `Set-Cookie` 删除头**（须在代理与浏览器验收中分别核实）。
- **浏览器验收清单**：（1）`/oauth/callback` 有效流程的 `303` 跳转不含 `code`/`state` 且 `Referrer-Policy: no-referrer`；（2）`GET /consent` 含 `Referrer-Policy: same-origin`、`Cache-Control: no-store`、`CSP: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`；（3）`POST /consent` 精确校验 `Origin == expected_origin`（拒 `null` / 缺失 / 跨源）及 `Sec-Fetch-Site: same-origin`（若存在）；（4）并行双标签页确认互不覆盖；（5）严格按场景矩阵验收 Cookie 清理（场景 3–9c 清除精确路径 Cookie；场景 1–2、`callback_invalid`/`state_invalid` 及 nginx `405`/`413` 不携带删除头）；（6）`HEAD` 在 nginx 返回 `405`；（7）nginx 与 B2 日志零 `code`/`state`/正文。

#### 3.2.9 独立迁移 `0031_nextcloud_read_deliveries.py`、逐列 DDL 契约与固定拒绝码表（`H5` + `H-R4-3` + `M-R5-1` + `M1` + `M2` + `L1` + `L-R1` + `M-R3-4` + `L-R4-2` + `L-R5-3`）

- **逐列 DDL 契约（`nextcloud_read_deliveries`，无冗余企业/员工/principal，无持久化 `content_sha256` 独立列）**：

| 列名 | PostgreSQL 类型 | 可空性 | 默认值 / 约束 | 语义说明 |
| --- | --- | --- | --- | --- |
| `id` | `BIGINT` | `NOT NULL` | `PRIMARY KEY` 自增 | 代理主键 |
| `handoff_id` | `TEXT` | `NOT NULL` | `UNIQUE`、`FK → nextcloud_read_handoffs(handoff_id) ON DELETE RESTRICT` | 每张读单至多一条交付记录 |
| `payload_kind` | `TEXT` | `NOT NULL` | `CHECK IN ('files_list', 'files_search', 'files_read')` | 须与读单 `upstream_tool_name` 一致 |
| `status` | `TEXT` | `NOT NULL` | `CHECK IN ('AVAILABLE', 'EXPIRED', 'PURGED', 'DECLINED', 'REFUSED')` | 交付状态 |
| `payload` | `JSONB`（ORM `JSONB(none_as_null=True)`） | `NULL` | 见四分支 `ck_nextcloud_read_deliveries_state_shape` | 仅 `AVAILABLE` 非空，清扫后置 SQL `NULL` |
| `reason_code` | `TEXT` | `NULL` | `CHECK (reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$')` | 仅 `DECLINED`/`REFUSED` 非空 |
| `content_bytes` | `INTEGER` | `NOT NULL` | `CHECK (content_bytes >= 0 AND content_bytes <= 65536)` | **精确定义**：`len(canonical_delivery_json(payload))`；确认行（`AVAILABLE` 及后续 `EXPIRED`/`PURGED`）为 `1..65536` 且不可变；`DECLINED`/`REFUSED` 恒 `0` |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL` | `server_default=now()` | 行创建时间（见四时间戳表） |
| `expires_at` | `TIMESTAMPTZ` | `NULL` | 见四分支 `ck_nextcloud_read_deliveries_state_shape` | 仅确认交付行非空 |
| `purged_at` | `TIMESTAMPTZ` | `NULL` | 见四分支 `ck_nextcloud_read_deliveries_state_shape` | 仅 `EXPIRED`/`PURGED` 非空 |

- **四时间戳精确定义**：

| 时间概念 | 对应字段 / 表达式 | 适用范围 |
| --- | --- | --- |
| 1. 待确认绝对截止时间 | `handoff.settled_at + INTERVAL '120 seconds'` | Hub 推导与 B2 `PendingConsentStore` 唯一共用截止时间 |
| 2. 行创建时间（含确认时刻） | `delivery.created_at`（`NOT NULL`） | 所有行创建时间：`AVAILABLE`/`EXPIRED`/`PURGED` = `max(now_utc, handoff.settled_at)`（与确认时刻一致，极短时钟偏斜时夹取至 `handoff.settled_at`）；`DECLINED` = 用户拒绝时刻；`REFUSED` = 结算拒收时刻 |
| 3. 在线交付截止时间 | `delivery.expires_at` | 确认交付行（`AVAILABLE`/`EXPIRED`/`PURGED`）必 `NOT NULL`，写入值固定为 `handoff.settled_at + INTERVAL '300 seconds'`，并由 `BEFORE INSERT` 触发器强制满足 `created_at >= handoff.settled_at`、`created_at < handoff.settled_at + INTERVAL '120 seconds'` 与 `expires_at <= handoff.settled_at + INTERVAL '300 seconds'`（且 CHECK 约束 `expires_at > created_at`、`expires_at <= created_at + 300s`），确保两阶段合计自 `handoff.settled_at` 起严格 `<= 300s`；`DECLINED`/`REFUSED` 必 `NULL` |
| 4. 活跃库逻辑清扫时间 | `delivery.purged_at` | 仅 `EXPIRED`/`PURGED` 必 `NOT NULL` 且 `>= created_at`；其余状态必 `NULL` |

- **CHECK 参考 SQL 片段（完整可执行 DDL 将在放行后落入 `migrations/versions/0031_nextcloud_read_deliveries.py`）**：
  - `payload_kind IN ('files_list', 'files_search', 'files_read')`
  - `status IN ('AVAILABLE', 'EXPIRED', 'PURGED', 'DECLINED', 'REFUSED')`
  - `reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$'`
  - `content_bytes >= 0 AND content_bytes <= 65536`
  - 四分支 `ck_nextcloud_read_deliveries_state_shape`（数据库层显式非空并直接锁定 `DECLINED` 与 `REFUSED` 原因码闭集，对应 `L-R6-2`、`M-R7-1`）：
    ```sql
    (
        status = 'AVAILABLE'
        AND payload IS NOT NULL
        AND jsonb_typeof(payload) = 'object'
        AND octet_length(payload::text) <= 81920
        AND content_bytes >= 1
        AND content_bytes <= 65536
        AND expires_at IS NOT NULL
        AND expires_at > created_at
        AND expires_at <= created_at + INTERVAL '300 seconds'
        AND purged_at IS NULL
        AND reason_code IS NULL
    ) OR (
        status IN ('EXPIRED', 'PURGED')
        AND payload IS NULL
        AND content_bytes >= 1
        AND content_bytes <= 65536
        AND expires_at IS NOT NULL
        AND expires_at > created_at
        AND expires_at <= created_at + INTERVAL '300 seconds'
        AND purged_at IS NOT NULL
        AND purged_at >= created_at
        AND reason_code IS NULL
    ) OR (
        status = 'DECLINED'
        AND payload IS NULL
        AND content_bytes = 0
        AND expires_at IS NULL
        AND purged_at IS NULL
        AND reason_code IS NOT NULL
        AND reason_code = 'user_declined'
    ) OR (
        status = 'REFUSED'
        AND payload IS NULL
        AND content_bytes = 0
        AND expires_at IS NULL
        AND purged_at IS NULL
        AND reason_code IS NOT NULL
        AND reason_code IN (
            'unsupported_content_shape',
            'invalid_metadata_json',
            'unsupported_mime',
            'unsupported_extension',
            'path_mismatch',
            'invalid_path',
            'text_layer_missing',
            'text_invalid_control',
            'invalid_string_value',
            'invalid_item_shape',
            'file_too_large',
            'text_too_large',
            'payload_too_large'
        )
    )
    ```
- **触发器行为契约与参考 SQL 片段（对应 `L-R5-3`：完整可执行 PL/pgSQL 将在放行后落入 `0031` 迁移并经 PostgreSQL 17 实测）**：
  - `BEFORE INSERT`（行为契约）：
    - 禁止直接插入 `EXPIRED` 或 `PURGED`；
    - 校验 `nextcloud_read_handoffs`（`status='COMPLETED'`、`task_id IS NOT NULL`、`read_binding_id IS NOT NULL`、`upstream_tool_name = NEW.payload_kind`）、`tasks`（`state='succeeded'` 且归属一致）、`requests` 归属一致；
    - 对 `NEW.status = 'AVAILABLE'` 额外强制：`r.status <> 'cancelled'`、`r.source_channel_binding_id IS NULL`、`r.source_token_id IS NOT NULL`、关联 `hub_tokens` 未撤销且 **`t.scopes = '["hub.read"]'::jsonb`**（对应 `L-R5-1`，与 `normalize_scopes()` 及 Python 精确检查等价）、关联 `employee_channel_bindings` 仍 `active` 且 `verified_at = h.read_binding_verified_at`、以及两阶段总窗口硬边界 **`NEW.created_at >= h.settled_at`**、**`NEW.created_at < h.settled_at + INTERVAL '120 seconds'`** 与 **`NEW.expires_at <= h.settled_at + INTERVAL '300 seconds'`**（对应 `M-R7-2`）。
  - `BEFORE UPDATE`（参考 SQL 片段）：
    - 不可变列锁死：
      ```sql
      IF (to_jsonb(NEW) - ARRAY['status', 'payload', 'purged_at'])
         IS DISTINCT FROM
         (to_jsonb(OLD) - ARRAY['status', 'payload', 'purged_at']) THEN
          RAISE EXCEPTION 'nextcloud_read_deliveries immutable columns cannot change'
              USING ERRCODE = 'restrict_violation';
      END IF;
      ```
      （严格锁定 `id`、`handoff_id`、`payload_kind`、`reason_code`、`content_bytes`、`created_at`、`expires_at` 不可变）；
    - 状态转移仅允许：`OLD.status = 'AVAILABLE' AND NEW.status IN ('EXPIRED', 'PURGED') AND NEW.payload IS NULL AND NEW.purged_at IS NOT NULL`。
  - `BEFORE DELETE`（行为契约）：一律抛出 `restrict_violation` 拒绝删除。
- **最小运行期 DB 权限**：仅 `SELECT, INSERT, UPDATE` + 序列 `USAGE`（无 `DELETE`、无 DDL）。
- **固定拒绝与状态原因码闭集注册表（对应 `L-R4-2`、`M-R5-4`）**：

| 所属状态 / 场景 | 允许的原因码闭集 | 约束与持久化位置 |
| --- | --- | --- |
| `DECLINED` | `user_declined` | 数据库 CHECK 精确锁定 + `nextcloud_read_deliveries.reason_code` |
| `REFUSED` | `unsupported_content_shape`、`invalid_metadata_json`、`unsupported_mime`、`unsupported_extension`、`path_mismatch`、`invalid_path`、`text_layer_missing`、`text_invalid_control`、`invalid_string_value`、`invalid_item_shape`、`file_too_large`、`text_too_large`、`payload_too_large` | 数据库 CHECK 闭集锁定 + `nextcloud_read_deliveries.reason_code` |
| `WITHHELD` | `text_release_disabled` | 运行期响应投影（不落库） |
| 复用既有 A-Web 结算码（`read_relay.py:512-514`） | `completed`、`request_cancelled`、`result_not_recorded` | 运行期响应头/页面（不落 `nextcloud_read_deliveries`） |
| 新增轨道 2 `/consent` 响应码 | `origin_invalid`、`invalid_action`、`consent_busy`、`consent_expired`、`csrf_invalid`、`consent_approved`、`consent_declined`、`consent_denied`、`consent_unavailable`、`consent_outcome_unknown` | 运行期响应头/页面（不落库） |

- **迁移测试与回退**：
  - `test_migration_0031.py` 必测：必要列 `NOT NULL`（`handoff_id`、`payload_kind`、`status`、`content_bytes`、`created_at`）、`content_bytes = 0` on `AVAILABLE` 与 `content_bytes > 0` on `DECLINED`/`REFUSED`、`DECLINED` + `reason_code IS NULL` 被拒、`REFUSED` + `reason_code IS NULL` 被拒、`DECLINED`/`REFUSED` 交叉原因码被拒、未登记原因码被拒、全部合法闭集原因码通过、`expires_at IS NULL`、`expires_at <= created_at`、`expires_at > created_at + 300s`、触发器拒绝 `created_at < h.settled_at`、`created_at >= h.settled_at + 120s` 与 `expires_at > h.settled_at + 300s`（含 `settled_at + 420s`）、直插 `EXPIRED`/`PURGED`、篡改不可变列、重复 scope 数组 `["hub.read","hub.read"]` 被拒、非法状态转移、`DELETE` 拒绝、运行期角色权限、非空表拒绝 `downgrade`、`0030 <-> 0031` 往返；
  - 同步更新 5 处固定迁移头测试断言（`test_migration_0030.py:41`、`test_p4_1_dag.py:599`、`test_p4_2_storage.py:249`、`test_p4_3_storage.py:308`、`test_p4_4_migration.py:54`），保留 `test_migration_0030.py:38-51,92-103` 的非空降级拒绝与 `finally: upgrade head` 保护，并分别记录 `0030` 独立迁移证据与 `0031` 往返证据；**零改动** `test_nextcloud_read_projection.py`。
  - 区分**应用回退**（关闭放行环境变量重启，立刻停止新交付）与**空库降级**（非空表拒绝 `downgrade`）。

#### 3.2.10 异常脱敏、Q2 边界与防注入验收（`H6` + `H8` + `M6`）

- `app/plans/read_deliveries.py` 位于核心层（零越界导入），捕获 `SQLAlchemyError` 并丢弃原始异常；上游解析与路径/正文校验全部留在 `app/integrations/nextcloud_b2/text_delivery.py`。
- 合成金丝雀测试验证正文与完整路径绝不进入 `tasks`、`audit_events`、`nextcloud_read_handoffs.result`、异常、日志、REST 响应、MCP 提交重放响应。
- 端到端验收覆盖：同名澄清、无权/跨组织、授权中途撤销、缺失、超 `32 KiB`、非 `.txt`/二进制、含可疑提示注入指令的正文（零额外工具调用，且 `hub.read` Token 无法触发写入）、缺失事实明示未知。

---

## 4. 独立审核记录与完整台账

### 4.1 审核批次

| 节点 | 工具 / CLI 指定参数 | 会话标识 | 审核对象 HEAD | 结论 |
| --- | --- | --- | --- | --- |
| 第 1 次审核（方案 v1） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d409-cc29-7c12-8ab5-c53af44b30c6` | `a68210f` + 方案 v1 | `VERDICT: FAIL`（3B / 8H / 7M / 2L） |
| 第 1 次复审（方案 v2） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d40f-c971-7a02-a1c0-ac53c6851072` | `a68210f` + 方案 v2 | 轨道 1 放行；轨道 2 `VERDICT: FAIL`（1 人工 B / 0 技术 B / 3H / 5M / 2L） |
| 第 1 次三审（方案 v3） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d481-dee1-7cc0-b4a3-34f0f15e436d` | `ba07152` + 补充细化 | `VERDICT: FAIL`（1B / 3H / 4M / 2L） |
| 第 1 次四审（方案 v4） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d48f-0458-7cf2-a36b-834ed5d3e61d` | `e8a9180` | `VERDICT: FAIL`（0B / 3H / 5M / 2L） |
| 第 1 次五审（方案 v5） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d4b9-5b9e-7bb0-92c5-e6df8c80ef46` | `10ebb88` | `VERDICT: FAIL`（0B / 0H / 5M / 3L） |
| 第 1 次六审（方案 v6） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d4c4-a803-75c0-b9cf-6a63bc148aa7` | `fde227f` | `VERDICT: FAIL`（0B / 0H / 3M / 3L） |
| 第 1 次七审（方案 v7） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d4cc-4dc7-7963-9d59-3fe7fd6007ce` | `76bac63` | `VERDICT: FAIL`（0B / 0H / 2M / 1L） |
| 第 1 次八审（方案 v8） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d4d1-7a6e-7f82-9d8e-1925241aca1f` | `4b5093c` | `VERDICT: PASS`（0B / 0H / 0M / 1L） |
| 第 2 次审核（功能审核） | 首条端到端链路跑通后调用全新只读会话 | 待执行 | 待执行 | 待执行 |
| 第 3 次审核（合并前） | 最终 HEAD 与主干对齐、`app-tests` + `privacy-scan` 全绿后调用全新只读会话 | 待执行 | 待执行 | 待执行 |

> 审核参数证据说明（对应 `L2`）：每次审核均由本机 Codex CLI 显式传入 `-m gpt-6.3-astra --effort medium -s read-only --ephemeral --no-read-memories`，启动横幅输出 `model: gpt-6.3-astra`、`reasoning effort: medium`、`sandbox: read-only`；同时如实注明被调会话内部无法自省外部 CLI 运行参数。

### 4.2 完整问题追溯台账（v1 → v2 → v3 → v4 → v5 → v6 → v7 → v8 · 69 项）

状态取值说明（严格区分证据层级）：
- `已补录`：历史条目已完整登记，原始外部会话全文未附仓库内供逐字核验；
- `方案已定义`：已在本文档给出可验证契约，待当前轮次独立审核复核；
- `独立审核通过`：已由独立只读 Codex 会话明确核验通过；
- `实现已验证`：已完成代码/迁移/现场测试实证（目前轨道 2 尚未进入编码，仅轨道 1 探针为已验证）。

| 批次 | 编号 | 问题摘要 | 当前状态 | 对应章节 / 依据 |
| --- | --- | --- | --- | --- |
| v1 | `B1` | 所有者未明确批准路径/正文外发 | `独立审核通过` | §3.1（四审 `B-R3-1` 确认文档入档达标；原始签署身份边界已披露） |
| v1 | `B2` | 共享 `_read_request_view` 扩大交付出口 | `独立审核通过` | §3.2.1（三审/四审方案层通过，实现待验证） |
| v1 | `B3` | 缺少用户明确选定单文档的可验证绑定 | `方案已定义` | §3.2.4、§3.2.5、§3.2.8（PRG `/consent` + 实时复核 + 路径隔离 Cookie） |
| v1 | `H1` | 当前 Token 与原请求 Token 一致性缺失 | `方案已定义` | §3.2.2（叠加 `H-R4-1` 专用 `token_id` 与精确 `hub.read`） |
| v1 | `H2` | 300s 留存承诺与异步清扫/DB 语义不符 | `独立审核通过` | §3.1(5)（三审/四审方案层通过，实现待验证） |
| v1 | `H3` | Hub 复核无法覆盖上游 ACL/OAuth 撤销 | `独立审核通过` | §3.1(6)（已披露并签认剩余风险） |
| v1 | `H4` | `is_sole_test_account` 未查 `verified_at` | `方案已定义` | §3.2.2（6 变量门禁 + 唯一 `verified_at IS NOT NULL` 绑定） |
| v1 | `H5` | 交付表缺少跨表一致性与并发撤销约束 | `方案已定义` | §3.2.5、§3.2.9（锁顺序 + `BEFORE INSERT`/`UPDATE`/`DELETE` SQL） |
| v1 | `H6` | 路径规范化、正文真实性与编码完整性不足 | `方案已定义` | §3.1(3)、§3.2.3（统一安全字符串域 + 原始 `ToolCallOutcome`） |
| v1 | `H7` | 失败/撤销/取消响应与 Token scope 冲突 | `独立审核通过` | §2.3、§3.2.7（`hub.read` 不扩权，取消路径前置处理） |
| v1 | `H8` | 日志/异常/备份/客户端留存边界未闭合 | `方案已定义` | §3.1(2)(5)、§3.2.10（待实现期金丝雀测试验证） |
| v1 | `M1` | `0031` 与 5 处固定迁移头测试冲突 | `独立审核通过` | §3.2.9（四审已逐行核实 5 处测试文件） |
| v1 | `M2` | 32 KiB 正文与 48 KiB JSONB 限制不自洽 | `方案已定义` | §3.2.3（结构键数上界证明 64 KiB vs 80 KiB） |
| v1 | `M3` | `trusted_page_only` 与新增交付字段矛盾 | `方案已定义` | §3.2.7（外层独立 `authorized_delivery` + 五阶段决策树） |
| v1 | `M4` | 轨道 1 验收范围及代理/preflight 需收窄 | `实现已验证` | §2.2、§2.3（轨道 1 探针与 `HEAD`/`POST` `405` 已实测；浏览器 OAuth 待体验） |
| v1 | `M5` | 300s 只读幂等 vs 首次消费需明确取舍 | `独立审核通过` | §3.1(5)（所有者已签认 300s 窗口只读幂等） |
| v1 | `M6` | 最小能力集、防注入与摘要验收收敛 | `方案已定义` | §1、§3.2.10（已移除 `files_tree`；注入验收待端到端） |
| v1 | `M7` | CI 20 分钟超时应独立评估 | `独立审核通过` | §5（解耦独立 Issue/PR，不削减覆盖） |
| v1 | `L1` | `content_sha256`、时间戳及拒绝码生命周期 | `方案已定义` | §3.2.9（无独立 `content_sha256` 列，四时间戳 + 拒绝码闭集） |
| v1 | `L2` | 审核模型及推理强度缺少可核验运行证据 | `已补录` | §4.1（记录 CLI 参数与启动横幅，保留会话不可自省说明） |
| v2 | `B1` | 等待所有者书面签署 | `独立审核通过` | 同 v1 `B1` |
| v2 | `H-R1` | 唯一出口遗漏 `hub_service.get_request` | `独立审核通过` | §3.2.1（四审已核实四层源码入口） |
| v2 | `H-R2` | `ReadView` 截断导致预览与交付不一致 | `方案已定义` | §3.2.3（原始 `ToolCallOutcome` + `<pre>\n` + `&#13;` 保真） |
| v2 | `H-R3` | `OneTimeStore` 无后台主动清理 | `方案已定义` | §3.2.4（`PendingConsentStore` + 30s 清理协程） |
| v2 | `M-R1` | `hub.read` Token 无法取消读单 | `独立审核通过` | §2.3（四审已核实 MCP cancel 需 `hub.write`） |
| v2 | `M-R2` | 交付状态矩阵缺待确认及无记录语义 | `方案已定义` | §3.2.7（五阶段前置 + 互斥穷尽表） |
| v2 | `M-R3` | MCP 错误语义与 HTTP 状态码混用 | `独立审核通过` | §3.2.7（三审/四审方案层通过） |
| v2 | `M-R4` | 最小工具清单需区分离线候选与发布结果 | `独立审核通过` | §1（已对照仓库 `1.4.0` fixture 核实） |
| v2 | `M-R5` | 三层留存时间定义与验证方式不完整 | `独立审核通过` | §3.1(5)、§3.2.9 |
| v2 | `L-R1` | 迁移头更新与历史迁移证据需分开记录 | `独立审核通过` | §3.2.9（四审确认 `test_migration_0030.py` 风险提示） |
| v2 | `L-R2` | v1 原始审核记录缺失 | `已补录` | §4.2（已登记全部 v1 20 项；外部原始会话未入库） |
| v3 | `B-R3-1` | 授权与两项补充细化未进入审核 HEAD | `独立审核通过` | 四审明确确认已闭环（0 Blocker） |
| v3 | `H-R3-1` | 引用不存在的 `completed_at` | `独立审核通过` | §3.2.7（四审确认改用 `settled_at` 已闭环） |
| v3 | `H-R3-2` | 无交付记录状态仍缺乏完整定义 | `方案已定义` | §3.2.7（五阶段前置与唯一归属表） |
| v3 | `H-R3-3` | `JSONB` 与字节级一致契约未统一 | `独立审核通过` | §3.2.3（五审/七审确认含完整 Unicode `Cf` 闭环） |
| v3 | `M-R3-1` | `REFUSED` 与读单结算事务边界不一致 | `独立审核通过` | §3.2.6（六审确认五分支表与 `_SettleOutcome` 闭环） |
| v3 | `M-R3-2` | 303 重定向代理部署契约未同步 | `方案已定义` | §2.2、§3.2.8（显式 `405`、路径隔离 Cookie 与清理边界） |
| v3 | `M-R3-3` | `OneTimeStore` 与 `PendingConsentStore` 接口未对齐 | `独立审核通过` | §3.2.4（五审确认绝对 `expires_at_utc` 闭环） |
| v3 | `M-R3-4` | `created_at == confirmed_at` 对拒绝/拒收不成立 | `独立审核通过` | §3.2.9（六审确认 10 列 DDL 与参考 SQL 时间约束闭环） |
| v3 | `L-R3-1` | 台账缺 `M4`/`M5`/`M7`/`L2` | `独立审核通过` | §4.2（四审确认条目齐全） |
| v3 | `L-R3-2` | 文档仍写等待 `client_id` | `独立审核通过` | §0、§2.1、§2.2（四审确认已闭环） |
| v4 | `H-R4-1` | 专用只读 Token 授权条件与门禁不等价 | `独立审核通过` | §3.2.2（六审确认 `normalize_scopes` 与精确数组等价闭环） |
| v4 | `H-R4-2` | 确认阶段缺全量实时复核与锁顺序 | `独立审核通过` | §3.2.5（七审随 `M-R6-1`/`M-R6-3` 闭环；总窗口锚点调整见 `M-R7-2`） |
| v4 | `H-R4-3` | `0031` CHECK 与时间契约未完全一致 | `独立审核通过` | §3.2.9（六审确认参考 SQL 的 `NOT NULL`、`<= 300s`、直插禁令与不可变列锁定） |
| v4 | `M-R4-1` | A1–A6/B1–B4 尚未完全确定 | `独立审核通过` | §3.2.7（七审确认五阶段前置顺序与既有 `404`/`409` 错误表闭环） |
| v4 | `M-R4-2` | 120s 确认窗口存在两个时间起点 | `独立审核通过` | §3.2.4（五审确认闭环：唯一绝对 `settled_at + 120s`） |
| v4 | `M-R4-3` | HTML `<pre>` 换行、JSONB 值域与 80 KiB 证明不足 | `独立审核通过` | §3.2.3（五审确认方案层闭环：DOM `textContent` 与 642 分隔符证明） |
| v4 | `M-R4-4` | 取消提交顺序与不确定提交语义歧义 | `独立审核通过` | §3.2.6（六审确认五分支结算表与 `_SettleOutcome` 闭环） |
| v4 | `M-R4-5` | `limit_except` 放行 `HEAD` 及多标签 Cookie 覆盖 | `独立审核通过` | §2.2、§3.2.8（轨道 1 已实测 `HEAD`→`405`；七审确认 Cookie 清理边界闭环） |
| v4 | `L-R4-1` | `ReadHandoff` 快照与 ORM 行边界不清 | `独立审核通过` | §3.2.2（五审确认闭环） |
| v4 | `L-R4-2` | 台账闭环措辞超前且缺固定拒绝码闭集 | `独立审核通过` | §3.2.9、§4.2（八审确认 DB CHECK 显式非空闭集闭环） |
| v5 | `M-R5-1` | `0031` 缺逐列非空契约与 `content_bytes` 定义 | `独立审核通过` | §3.2.9（六审确认 10 列 DDL 表与 `content_bytes` 精确定义闭环） |
| v5 | `M-R5-2` | `tasks.state == 'succeeded'` 职责与 `result_access_refusal` 不符 | `独立审核通过` | §3.2.5、§3.2.7（六审确认三阶段职责分工闭环） |
| v5 | `M-R5-3` | 结算路径缺正常成功分支与取消参数说明 | `独立审核通过` | §3.2.6（六审确认五分支表与 `_SettleOutcome` 闭环） |
| v5 | `M-R5-4` | `action=decline` 契约与 `consume()` 分类缺失 | `独立审核通过` | §3.2.4、§3.2.5（七审确认 `ConsumeResult` 与 11 行决策矩阵闭环） |
| v5 | `M-R5-5` | 查询错误契约遗漏既有 `404 request_not_found` | `独立审核通过` | §3.2.7（七审确认补全 `404 not_found` 与 `409 tool_name_conflict` 闭环） |
| v5 | `L-R5-1` | `HubToken.scopes` 集合与数组相等表述需统一 | `独立审核通过` | §3.2.2、§3.2.9（六审确认闭环） |
| v5 | `L-R5-2` | 代理与 B2 清理 Cookie 责任及多标签边界 | `独立审核通过` | §3.2.8（七审确认对齐场景 1–2 与无效回调例外闭环） |
| v5 | `L-R5-3` | `hub_requests.py` 行号与触发器描述措辞 | `独立审核通过` | §3.2.7、§3.2.9（六审确认 `1549-1550` 与参考 SQL 区分闭环） |
| v6 | `M-R6-1` | `POST /consent` 提交结果不确定时误承诺回滚 | `独立审核通过` | §3.2.5、§3.2.9（七审确认 `9a`/`9b`/`9c` + `consent_outcome_unknown` 闭环） |
| v6 | `M-R6-2` | 能力复核 `404 not_found` / `409 tool_name_conflict` 遗漏 | `独立审核通过` | §3.2.7（七审确认阶段 1 与三层协议表闭环） |
| v6 | `M-R6-3` | 确认期间取消验收与既有 `completed` 终态冲突 | `独立审核通过` | §3.2.5（七审确认三阶段取消边界与防御性检查定位闭环） |
| v6 | `L-R6-1` | Cookie 清理与浏览器验收措辞不一致 | `独立审核通过` | §3.2.8（七审确认严格对齐矩阵场景 1–2/3–9c 与无效回调闭环） |
| v6 | `L-R6-2` | 原因码闭集与 DB CHECK 强度及 `completed` 边界 | `独立审核通过` | §3.2.9（八审确认四分支 CHECK 显式 `reason_code IS NOT NULL` 闭环） |
| v6 | `L-R6-3` | 历史台账残留五审前过时措辞 | `独立审核通过` | §4.1、§4.2（七审确认 65 项历史台账清理闭环；八审后共 69 项） |
| v7 | `M-R7-1` | 四分支 CHECK 的 `DECLINED`/`REFUSED` 缺显式 `reason_code IS NOT NULL` | `独立审核通过` | §3.2.9（八审确认显式非空约束与测试清单闭环） |
| v7 | `M-R7-2` | `120s` 确认 + `300s` 交付合计 `420s` 与 §3.1(6) `< 300s` 披露不符 | `独立审核通过` | §3.1(5)(6)、§3.2.5、§3.2.9（八审确认统一 `settled_at + 300s` 封顶与触发器边界数学一致） |
| v7 | `L-R7-1` | 10 列 DDL 表残留三处「见三分支 CHECK」且需更新审核批次与台账 | `独立审核通过` | §3.2.9、§4.1、§4.2（八审确认四分支约束名、七审登记与台账核验通过） |
| v8 | `L-R8-1` | §3.2 标题残留超前闭环措辞 | `方案已定义` | §3.2（已改为「覆盖历次审核整改项」，待实现审复核） |

---

## 5. CI 超时说明（独立跟踪）

远端 `app-tests` 20 分钟超时问题（已观察到临时 CI PostgreSQL 17 容器在 run `53156748473` 中出现 `sync files=503016`、checkpoint 耗时数分钟）与 `#245` 解耦，另开独立 Issue 与 PR，先以相同测试集做延长超时与临时存储基准对比，不预设关闭全部持久性参数，不削减任何测试覆盖或跳过用例。

---

## 6. 轨道 3 · 90 天一次连接与按策略同步直读方案（Plan v9）

### 6.1 项目所有者安全模型确认记录与不可变红线

- **确认日期**：2027-01-02（沙箱轨道 2 实测体验反馈后，项目所有者明确回复「确认」）。
- **已确认的两项安全模型变更**：
  1. **按用户加密托管上游 OAuth 连接（最长 90 天，可扩展至未来其他 MCP 服务）**：用户只需在浏览器完成一次连接确认；服务端以 `AES-256-GCM`（绑定 AAD，主密钥 KEK 严格隔离在 B2 进程）按 `(company_id, employee_id, service_key)` 加密托管 `access_token` 与 `refresh_token`，上限 `90` 天（`authorized_until = authorized_at + max_days`，默认 `90`、允许范围 `1..90`），在用户无感的情况下自动完成短期访问令牌与单次轮换刷新令牌的续期，且支持在 AgentMgr 或 Nextcloud 任一端随时撤销并即时擦除密文。
  2. **命只读策略规则的请求同步直出**：对白名单只读工具（`files_list`、`files_search`、`files_read`），在满足 6 变量沙箱门禁、用户自身 Nextcloud ACL、文件格式与大小上限的前提下，由 Hub MCP 经本机回环同步调用 B2 并直接返回受控路径清单或合成 UTF-8 `.txt` 正文（`<= 32 KiB`），**不再产生逐次浏览器接力链接与 `/consent` 确认页，且不在 PostgreSQL 中持久化文档正文**。
- **解耦范围**：项目所有者提出的“简化 AgentMgr 后台上线服务流程”将在 `#245` MVP 验收完成后，另开独立 Issue/PR 设计实现，不阻塞本轮只读 MVP 交付。
- **保持不变的硬红线**：
  - 始终使用调用方本人对应的 Nextcloud 账号权限，绝不使用全局管理员身份绕过文件 ACL；
  - 严禁写入、删除、分享操作；不将 Draft [PR #242](https://github.com/ctrlshiftaltdel/AgentMgr/pull/242)（`84d4f04`）合入或作为前置；`POST-1` 维持冻结；
  - 仅限隔离沙箱、专用测试账号 `<dedicated-test-nc-uid>`、专用只读 Token `<dedicated-token-id>` 与合成 UTF-8 `.txt` 文档；严禁触碰生产环境；
  - 零新增第三方依赖（`pyproject.toml` / `uv.lock` 零改动，直接复用 `uv.lock` 既有 `cryptography` 的 `AESGCM`）；
  - 既有核心基线文件零破坏性修改：`app/security/approval/oauth.py`、`OneTimeStore`、`migrations/versions/0030_nextcloud_read_handoffs.py`、`migrations/versions/0031_nextcloud_read_deliveries.py`、`app/governance/nextcloud_link_gate.py`、`app/tests/mcp/test_nextcloud_read_projection.py` 均保持不变；`HUB_MCP_TOOLS` 工具集合与名称不变（仍为 11 项）。

### 6.2 端到端用户交互与状态流转

1. **首次连接（未连接 / 已过期 / 已撤销）**：
   - AI 客户端调用 `hub.requests.submit`（`source == "hub_mcp"`，白名单只读工具）。
   - Hub 发现当前 `(company_id, employee_id, "nextcloud")` 无有效 `ACTIVE` 连接（或已达 `authorized_until` / `refresh_expires_at` / 绑定不匹配）。
   - Hub **创建或保留** `HubRequest`（`in_progress`）与 `NextcloudReadHandoff`（保持 `PENDING`，绝不 claim 或 fail），同时创建或复用单次连接接力记录 `ncc_<32 hex>`（TTL `10` 分钟，绑定发起时的 `company_id`、`employee_id`、`requester_principal_id`、`binding_id`、`binding_verified_at`）。
   - 返回结构：
     - `status`: `"connection_required"`
     - `connection_required`: `true`
     - `service_key`: `"nextcloud"`
     - `connect_url`: `"https://<sandbox-hub-host>/aweb/nextcloud/connect/ncc_<32 hex>"`
     - `max_days`: `90`（取配置值 `AJAIMGR_UPSTREAM_OAUTH_MAX_DAYS`）
     - `expires_at`: 连接链接过期时间（ISO 8601 UTC）
   - 用户打开 `connect_url` 完成**唯一一次**浏览器授权：
     - B2 `GET /aweb/nextcloud/connect/{handoff_id}` 校验 `handoff_id` 格式、存在性、`PENDING` 未过期、6 变量沙箱门禁、员工/组织/唯一已验证绑定实时有效后，发起 PKCE `S256` 授权并设置 `HttpOnly; Secure; SameSite=Lax` 的 `ajaimgr_aweb_flow` Cookie（**复用既有回调路径 `/aweb/nextcloud/oauth/callback`，无需改动 Nextcloud OAuth 客户端登记**）。
     - 在既有回调 `GET /aweb/nextcloud/oauth/callback` 中：按 `flow.handoff_id` 前缀分发——`ncc_` 进入连接托管流程，其余（既有 `rdh_` / 写接力）完全保持原逻辑不变。
     - 连接回调调用新的独立 `OAuthConnectionTokenClient`（绝不修改既有 `app/security/approval/oauth.py`）兑换授权码，取得 `access_token`、`refresh_token`、`expires_in`、`scope`；随后通过 `resolve_actor_from_nextcloud` 向 Nextcloud 证实真实登录身份。
     - 校验返回身份必须精确匹配 `connect_handoff` 冻结的 `(company_id, employee_id, binding_id, binding_verified_at)`、当前唯一已验证绑定以及 6 变量沙箱门禁（严防账号混淆攻击：若用户在浏览器登录了另一个 Nextcloud 账号，立即拒绝且不落库）。
     - 通过后在同一短事务内按锁序：将同 `(company_id, employee_id, service_key)` 下任何既有 `ACTIVE` 连接置为 `REVOKED`（清空密文，`revoked_reason='replaced_by_new_connection'`），插入新的 `ACTIVE` 连接（`authorized_at = now`，`authorized_until = now + max_days`，密文经 `AES-256-GCM` 绑定 AAD 加密），将 `ncc_...` 置为 `COMPLETED`（写入 `connection_id` 与 `settled_at`），记录 `upstream_oauth_connected` 审计事件（不含任何令牌/秘密）。
     - 返回一次性确认 HTML 页，附带 `Referrer-Policy: no-referrer`、`Cache-Control: no-store`、`Pragma: no-cache`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`。
2. **连接完成后重试幂等性**：
   - 无论 AI 客户端使用**原 `idempotency_key`** 重试（命中仍处于 `PENDING` 的 `NextcloudReadHandoff`，不触发 `409` 冲突），还是使用**新 `idempotency_key`** 发起新请求，Hub 均直接走同步直读流程返回结果。
   - 若用户曾打开旧的已过期 `ncc_...` 链接，Hub 在下次 `hub.requests.submit` 时自动创建新的 `PENDING` `ncc_...`（原 `PENDING` `ncc_...` 若已过期先置为 `EXPIRED`）。
3. **日常同步直读（90 天连接有效期内，0 次浏览器跳转）**：
   - 启用条件（全部满足才走直读路径）：`source == "hub_mcp"`、`AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED=true`、6 变量沙箱门禁通过、上游工具属于 `DELIVERY_UPSTREAM_TOOLS`（`files_list` / `files_search` / `files_read`）、调用方持专用只读 Token `<dedicated-token-id>`。否则保持既有轨道 1/2 行为。
   - Hub 先在短事务中创建/锁定 `PENDING` 的 `NextcloudReadHandoff` 并写入 `req.normalized_input["direct_read"] = True`（`input_hash` 不包含该运行期标记，兼容既有重放语义），**提交事务后再发起本机回环调用**（不在持有 DB 锁或事务期间等待网络 I/O）。
   - Hub 调用 `POST http://<loopback>:<port>/internal/nextcloud/direct-read`，请求体仅含 `{"handoff_id": "rdh_..."}`。
   - B2 独立完成全链路鉴权与执行：
     1. 从 DB 加载 `NextcloudReadHandoff` 与关联 `HubRequest`，复核门禁、专用只读 Token、员工/组织/绑定与目录能力；
     2. 获取或自动刷新用户的加密 `access_token`（独立短事务提交，绝不在 `NextcloudReadHandoff` claim 之后再锁连接行）；若无有效连接或刷新被上游拒绝（`invalid_grant`），**保持 `NextcloudReadHandoff` 为 `PENDING`** 并返回 `{"status": "connection_required"}`，Hub 随即创建/复用 `ncc_...` 并返回 `connection_required` 给 AI 客户端；
     3. 按既有 `read_relay` 规则复核目录能力、配额与上游工具映射后，claim `NextcloudReadHandoff` 并经 `connector.execute_read_call` 发起**单次**本人权限只读调用；
     4. 若上游返回 `401`（令牌在 Nextcloud 端刚过期或被吊销），执行**至多一次**基于 `expected_rotation_version` 的串行强制刷新并重试一次只读调用；若刷新返回 `invalid_grant`，立即擦除密文并置为 `REVOKED`（`revoked_reason='upstream_refresh_rejected'`），同时按未完成结算或返回 `connection_required`（若已 claim，先将本次 `rdh_...` 结算为 `FAILED`/`reason_code='connection_required'`，下次新请求或重试走重新连接，不留僵尸 `CLAIMED` 行）；
     5. 上游返回后再次复核员工状态、角色、发起授权与结果访问权限，经既有 `build_delivery_payload` 严格校验（`files_list` / `files_search` 返回精确路径与元数据及 `duplicate_names`；`files_read` 仅允许 UTF-8/ASCII 文本 `<= 32 KiB`、禁 `float`、禁控制/双向/孤立代理字符、规范化 JSON `<= 64 KiB`）；
     6. 结算 `NextcloudReadHandoff` 为 `COMPLETED`，仅保存脱敏 `result` 投影（**零文档正文落库、零 `nextcloud_read_deliveries` 行写入**），写入不含正文/路径/令牌的元数据审计事件；
     7. 将受控 `payload`（或 `REFUSED` 及固定 `reason_code`）仅通过本次回环 HTTP 响应同步返回给 Hub，响应头强制 `Cache-Control: no-store`、`Pragma: no-cache`。
   - Hub 在 `hub.requests.submit` 返回中直接附带：
     - 放行成功：`status: "completed"`、`read: {...}`、`authorized_delivery: {"status": "AVAILABLE", "payload_kind": ..., "payload": ...}`；
     - 校验拒绝（如二进制图片、超 32 KiB 文本）：`status: "completed"`、`read: {...}`、`authorized_delivery: {"status": "REFUSED", "reason_code": ...}`。
   - **同名文件澄清**：`files_search` 同步返回 `duplicate_names` 与每条精确 `path`，AI 客户端直接在对话内向用户确认目标路径，随后同步调用 `files_read` 并输出带来源的摘要。
4. **`hub.requests.get` 与重放语义兼容**：
   - 当 `req.normalized_input.get("direct_read") is True` 且无 `nextcloud_read_deliveries` 行时，`_resolve_authorized_delivery` 返回 `{"status": "DELIVERED_DIRECTLY"}`，**绝不误报 `AWAITING_CONSENT` 或 `CONSENT_EXPIRED`**。
   - 以相同 `idempotency_key` 重放已 `COMPLETED` 的直读请求时，Hub 返回 `replayed: true` + 脱敏 `read.result` + `authorized_delivery: {"status": "DELIVERED_DIRECTLY"}`（因为服务端未持久化正文，重放不回传正文副本）。
   - 若请求在直读期间被并发取消，`read_handoffs.settle` 的既有取消胜出语义继续生效：不返回正文、不返回 `payload`。
   - 若 `hub_mcp` 直读响应经过 Hub HTTP 出口，既有 `/mcp` 与 `/mcp/` 的 `Cache-Control: no-store` 与 `Pragma: no-cache` 中间件继续强制生效。

### 6.3 数据模型与可回滚迁移（`migrations/versions/0032_upstream_oauth_connections.py`）

- 严格遵循工程红线 3 与迁移隔离要求：**零 `app.*` 导入**、`down_revision = "0031_nextcloud_read_deliveries"`、验证 `upgrade / downgrade / upgrade` 可回滚。
- 降级守卫：在 `ACCESS EXCLUSIVE` 锁下检查两张新表均为空表；任一表非空时立即中止并抛出异常，绝不静默丢弃记录。
- **表 1：`upstream_oauth_connections`**（通用表结构，不写死 Nextcloud，供后续其他 MCP 服务复用）：

| 列名 | 类型 / 约束 | 说明 |
| --- | --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` | 内部主键 |
| `connection_id` | `TEXT NOT NULL UNIQUE` | 格式 `^uoc_[0-9a-f]{32}$`（CHECK） |
| `company_id` | `BIGINT NOT NULL FK -> companies.id ON DELETE RESTRICT` | 所属企业 |
| `employee_id` | `BIGINT NOT NULL FK -> employees.id ON DELETE RESTRICT` | 所属员工 |
| `service_key` | `TEXT NOT NULL` | 归一化服务标识（如 `nextcloud`） |
| `status` | `TEXT NOT NULL` | 闭集 `('ACTIVE','REVOKED','EXPIRED')` |
| `binding_id` | `BIGINT NOT NULL FK -> employee_channel_bindings.id ON DELETE RESTRICT` | 建立连接时锁定的外部账号绑定 |
| `binding_verified_at` | `TIMESTAMPTZ NOT NULL` | 绑定核验时间快照 |
| `external_user_digest` | `TEXT NOT NULL` | `sha256(f"{connection_id}:{external_user_id}")`（64 位小写 hex CHECK） |
| `upstream_origin` | `TEXT NOT NULL` | 精确 `https` origin 快照 |
| `client_id_hash` | `TEXT NOT NULL` | `sha256(client_id)`（64 位小写 hex CHECK） |
| `granted_scope` | `TEXT NOT NULL` | 上游实际授予的 scope |
| `key_version` | `SMALLINT NOT NULL DEFAULT 1` | 加密信封密钥版本（`>= 1`） |
| `rotation_version` | `INTEGER NOT NULL DEFAULT 1` | 刷新轮换 CAS 计数器（`>= 1`） |
| `access_token_enc` | `BYTEA NULL` | `AES-256-GCM` 信封密文（`ACTIVE` 必填；终态必空） |
| `refresh_token_enc` | `BYTEA NULL` | `AES-256-GCM` 信封密文（`ACTIVE` 必填；终态必空） |
| `access_expires_at` | `TIMESTAMPTZ NULL` | 访问令牌到期时间（`ACTIVE` 必填） |
| `refresh_expires_at` | `TIMESTAMPTZ NULL` | 刷新令牌到期时间（`ACTIVE` 必填） |
| `authorized_at` | `TIMESTAMPTZ NOT NULL` | 授权建立时间（不可变） |
| `authorized_until` | `TIMESTAMPTZ NOT NULL` | 最长 90 天绝对截止时间（不可变） |
| `last_refreshed_at` | `TIMESTAMPTZ NULL` | 最近一次刷新成功时间 |
| `last_used_at` | `TIMESTAMPTZ NULL` | 最近一次业务调用时间 |
| `revoked_at` | `TIMESTAMPTZ NULL` | 撤销/过期时间（终态必填） |
| `revoked_reason` | `TEXT NULL` | 稳定原因码（终态必填） |
| `created_at` | `TIMESTAMPTZ NOT NULL` | 创建时间（不可变） |
| `updated_at` | `TIMESTAMPTZ NOT NULL` | 更新时间 |

  - 部分唯一索引：`uq_upstream_oauth_connections_active_one ON upstream_oauth_connections (company_id, employee_id, service_key) WHERE status = 'ACTIVE'`（保证同用户同服务至多一条有效连接）。
  - 辅助索引：`ix_upstream_oauth_connections_maintenance (status, authorized_until, refresh_expires_at)`。
  - 状态形状 CHECK `ck_upstream_oauth_connections_state_shape`：
    - `ACTIVE`：`access_token_enc IS NOT NULL AND refresh_token_enc IS NOT NULL AND access_expires_at IS NOT NULL AND refresh_expires_at IS NOT NULL AND revoked_at IS NULL AND revoked_reason IS NULL AND authorized_until > authorized_at AND authorized_until <= authorized_at + INTERVAL '90 days' AND rotation_version >= 1`
    - `REVOKED` / `EXPIRED`：`access_token_enc IS NULL AND refresh_token_enc IS NULL AND revoked_at IS NOT NULL AND revoked_reason IS NOT NULL`
  - PL/pgSQL 触发器：
    1. `BEFORE DELETE`：一律拒绝删除（`NO DELETE`）。
    2. `BEFORE UPDATE`：锁定身份/绑定/上限/来源列不可变（`connection_id`、`company_id`、`employee_id`、`service_key`、`binding_id`、`binding_verified_at`、`external_user_digest`、`upstream_origin`、`client_id_hash`、`authorized_at`、`authorized_until`、`created_at`）；强制 `rotation_version >= OLD.rotation_version`，且当任一 `*_enc` 发生变化而新状态仍为 `ACTIVE` 时要求 `NEW.rotation_version = OLD.rotation_version + 1`；强制终态（`REVOKED` / `EXPIRED`）不可逆转回 `ACTIVE` 或改写密文。

- **表 2：`upstream_oauth_connect_handoffs`**（单次连接确认接力记录）：

| 列名 | 类型 / 约束 | 说明 |
| --- | --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` | 内部主键 |
| `handoff_id` | `TEXT NOT NULL UNIQUE` | 格式 `^ncc_[0-9a-f]{32}$`（CHECK） |
| `company_id` | `BIGINT NOT NULL FK -> companies.id ON DELETE RESTRICT` | 所属企业 |
| `employee_id` | `BIGINT NOT NULL FK -> employees.id ON DELETE RESTRICT` | 所属员工 |
| `requester_principal_id` | `TEXT NOT NULL` | 发起主体 |
| `service_key` | `TEXT NOT NULL` | 归一化服务标识 |
| `source_token_id` | `BIGINT NULL` | 发起时 Hub Token ID |
| `source_channel_binding_id` | `BIGINT NULL` | 发起时渠道绑定 ID（专用 Token 场景为 `NULL`） |
| `binding_id` | `BIGINT NOT NULL FK -> employee_channel_bindings.id ON DELETE RESTRICT` | 冻结的目标账号绑定 |
| `binding_verified_at` | `TIMESTAMPTZ NOT NULL` | 冻结的绑定核验时间 |
| `status` | `TEXT NOT NULL` | 闭集 `('PENDING','COMPLETED','EXPIRED','FAILED')` |
| `connection_id` | `TEXT NULL FK -> upstream_oauth_connections.connection_id ON DELETE RESTRICT` | 成功建立的连接编号 |
| `reason_code` | `TEXT NULL` | 失败/过期稳定原因码 |
| `expires_at` | `TIMESTAMPTZ NOT NULL` | 链接过期时间（`<= created_at + INTERVAL '15 minutes'`，默认 `10` 分钟） |
| `created_at` | `TIMESTAMPTZ NOT NULL` | 创建时间（不可变） |
| `settled_at` | `TIMESTAMPTZ NULL` | 结算时间 |

  - 状态形状 CHECK：
    - `PENDING`：`settled_at IS NULL AND connection_id IS NULL`
    - `COMPLETED`：`settled_at IS NOT NULL AND connection_id IS NOT NULL`
    - `EXPIRED` / `FAILED`：`settled_at IS NOT NULL AND connection_id IS NULL AND reason_code IS NOT NULL`
  - PL/pgSQL 触发器：`BEFORE DELETE` 一律拒绝；`BEFORE UPDATE` 锁定身份/来源/绑定/过期时间列不可变，且一旦离开 `PENDING` 不可再变更。

- **运行期与 DDL 角色分离（最小权限）**：
  - 两张新表归 DDL 角色 `agentmgr_sbx_migrator` 所有；
  - 运行期角色 `agentmgr_sbx_app` 授予 `SELECT, INSERT, UPDATE` 与序列 `USAGE, SELECT`，并显式 `REVOKE DELETE`（与 `nextcloud_read_deliveries` 一致，防止误删审计轨迹）。

### 6.4 凭据加密、进程隔离、串行刷新与 90 天生命周期

- **加密信封**：
  - 算法：`cryptography.hazmat.primitives.ciphers.aead.AESGCM`（`AES-256-GCM`，零新依赖）。
  - 主密钥：`AJAIMGR_UPSTREAM_TOKEN_KEK`（标准或 URL-safe base64 编码的 32 字节随机数；启动与 `preflight.py` 拒绝占位符 `<...>`、非法长度与全零密钥）。
  - **严格进程隔离**：`AJAIMGR_UPSTREAM_TOKEN_KEK` **仅存在于 B2 环境变量**（`b2.env`，权限 `0600`），Hub 进程、数据库、日志、审计记录、错误消息与 MCP 响应永不接触 KEK 或明文令牌。
  - 二进制格式：`b"\x01" || nonce(12 CSPRNG bytes) || ciphertext_and_tag`（`len >= 29`）；解析时校验首字节版本为 `0x01`。
  - AAD 强制绑定：`f"agentmgr:upstream_oauth:v1|company={company_id}|employee={employee_id}|service={service_key}|conn={connection_id}|binding={binding_id}|kind={kind}"`（`kind` 闭集 `{"access", "refresh"}`）。任一字段篡改或跨行/跨用户/跨种类密文调换均在 GCM 验签阶段立即失败拒绝。
- **上游 Nextcloud `mcp` 1.4.0 真实 OAuth 契约（已从 `TokenService.php` / `TokenLifetime.php` 核实）**：
  - `ACCESS_TTL = 3600` 秒；`REFRESH_TTL = 30 * 86400` 秒（滑动续期）。
  - `refresh_token` 为**单次轮换**：旧 `refresh_token` 在 `rotate()` 后立即失效，若被重放会触发上游吊销该 `(uid, client_id)` 的**全部**会话。
- **防重放串行刷新设计**：
  - 进程内按 `(company_id, employee_id, service_key)` 维护 `asyncio.Lock`（B2 单 worker 部署），避免并发请求同时用同一旧 `refresh_token` 冲击上游。
  - 刷新流程：加锁 → 短事务 `SELECT ... FOR UPDATE` 读取连接并核验状态/到期/绑定/员工/企业/`upstream_origin`/`client_id_hash` → 若 `access_expires_at > now + 60s` 且非 `force_refresh`（或 `force_refresh` 时 `row.rotation_version != expected_rotation_version`）直接解密返回最新 `access_token` 并释放锁 → 否则先提交释放 DB 行锁再向 Nextcloud 发起单次 `refresh_token` 请求（绝不在持有 DB 行锁时发网络请求）→ 成功后短事务 `FOR UPDATE` + `WHERE rotation_version = observed_version` CAS 写入新密文与新 `rotation_version + 1`、`last_refreshed_at = now`（若 CAS 未命中，说明并发状态已变，拒绝覆盖并重新评估；若 `authorized_until` 已到或已撤销，直接丢弃新令牌不写入）。
  - 刷新失败分流：
    - 上游返回 `400`/`401` 且错误码为 `invalid_grant`（或 `invalid_client` / `unauthorized_client`）：立即短事务将连接置为 `REVOKED`（清空双密文，`revoked_reason='upstream_refresh_rejected'`），写审计事件，返回 `connection_required`。
    - 网络超时 / 连接失败 / `5xx`：不误擦除密文，返回 `503 service_unavailable`。
    - 上游轮换成功但本地 DB commit 不确定：日志仅记脱敏状态码，不重放旧 `refresh_token`；下一次请求若仍持有旧密文触发 `invalid_grant`，自动进入上述吊销擦除流程并引导用户重新连接。
- **90 天上限与静默保活**：
  - 每次连接写入 `authorized_until = authorized_at + timedelta(days=max_days)`（`1..90`，默认 `90`）；自动续期**永不延长 `authorized_until`**。
  - B2 `lifespan` 定期后台维护任务（默认每 `60` 秒轻扫到期，每 `600` 秒检查保活）：
    1. 将 `status='ACTIVE'` 且 `(now >= authorized_until OR now >= refresh_expires_at)` 的连接置为 `EXPIRED` 并清空双密文（`revoked_reason='connection_expired'` / `'refresh_token_expired'`）；
    2. 将过期的 `PENDING` `ncc_...` 连接接力置为 `EXPIRED`（`reason_code='connect_handoff_expired'`）；
    3. 对 `status='ACTIVE'` 且 `now < authorized_until` 且 `refresh_expires_at <= now + 7 days` 的连接，实时复核企业/员工/绑定/门禁有效后，经同一串行刷新器静默保活，实现**一次连接确认、90 天内无感连续使用**。
- **多路径即时撤销**：
  1. **用户自助撤销（AgentMgr 端）**：Hub REST 新增 `POST /api/v1/connections/{service_key}/revoke`（经 `HubAuthMiddleware` 鉴权，接受 `hub.read` 或 `hub.write`），仅可撤销调用方本人 `(company_id, employee_id, service_key)` 的 `ACTIVE` 连接，直接将双密文置 `NULL`、`status='REVOKED'`、`revoked_reason='user_revoked'` 并写 `upstream_oauth_revoked` 审计事件。**Hub 无需 KEK 即可立即擦除密文。**
  2. **Nextcloud 端撤销**：下次直读收到上游 `401` → 单次串行刷新收到 `invalid_grant` → 立即擦除双密文并引导重新连接。
  3. **身份/配置失效联动**：加载或刷新时发现企业非 `active`、员工非 `active`、绑定变化/撤销/未验证、`client_id_hash` 或 `upstream_origin` 漂移，立即擦除双密文并置为 `REVOKED`（对应固定 `revoked_reason`）。
  - 审计与日志脱敏：任何日志、异常消息、审计 `payload` 均严禁包含 `access_token`、`refresh_token`、`code`、`code_verifier`、`KEK`、`internal_secret`、文档正文或完整文件路径。

### 6.5 跨进程内部通信、全局锁序、Preflight 与 Nginx 边界

- **无环全局锁序**（在轨道 2 基础上显式扩展）：
  `HubRequest -> NextcloudReadHandoff -> UpstreamOAuthConnectHandoff -> UpstreamOAuthConnection -> EmployeeChannelBinding (FOR SHARE) -> HubToken (FOR SHARE)`。
  - 获取/刷新访问令牌在**单独短事务**中提交，之后才开始 `NextcloudReadHandoff` 的 claim 事务，严禁跨事务或反向加锁。
- **B2 内部回环端点 `POST /internal/nextcloud/direct-read`**：
  - 仅当 `AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED=true` 且 6 变量门禁有效时注册/启用，否则返回 `404`。
  - 校验顺序（全部 fail-closed）：
    1. 仅允许 `request.client.host` 为本机回环地址（`127.0.0.1` 或 `::1`），否则 `403`；
    2. 严禁存在 `X-Forwarded-For` 或 `Forwarded` 头（防止任何经反向代理绕入的流量），否则 `403`；
    3. 必须携带 `X-AgentMgr-Internal-Auth`，与 `AJAIMGR_INTERNAL_DIRECT_READ_SECRET` 使用 `hmac.compare_digest` 恒定时间比对，否则 `401`；
    4. 请求体 `<= 1024` 字节、严格 JSON 对象且仅含 `handoff_id`（匹配 `^rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$`），否则 `400`；
    5. 所有工具名、参数、企业、员工、绑定与权限均由 B2 直接从 PostgreSQL 权威读取，绝不信任内部 HTTP 请求携带的附加字段；
    6. 所有响应均强制 `Cache-Control: no-store`、`Pragma: no-cache`。
- **Hub 内部调用客户端**：
  - 读取 `AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL`，严格校验仅允许 `http` 协议 + 主机为 `127.0.0.1` 或 `::1` + 精确路径 `/internal/nextcloud/direct-read` + 无 userinfo/query/fragment。
  - 因为 `hub_mcp.py` 的 `submit_request` 为同步工具函数，内部直接使用 `httpx2.Client(trust_env=False, follow_redirects=False, timeout=30.0)` 调用回环地址（忽略环境代理，绝不跟随重定向，避免在运行中的事件循环内误调 `asyncio.run`）。
- **Nginx 边界（`<sandbox-hub-host>`）**：
  - **绝不代理 `/internal/*`**（继续由 `location / { return 404; }` 拦截）；
  - 仅新增一条路由：
    ```nginx
    location ~ "^/aweb/nextcloud/connect/ncc_[0-9a-f]{32}$" {
        if ($request_method != GET) { return 405; }
        access_log off;
        proxy_pass http://127.0.0.1:18092;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header Forwarded "";
        proxy_set_header Authorization "";
        proxy_set_header Cookie $sbx_aweb_flow_cookie;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 60s;
    }
    ```
  - 说明：B2 回调仍走既有 `location = /aweb/nextcloud/oauth/callback`，无需改动 Nextcloud OAuth 客户端配置。
- **`ops/nextcloud/preflight.py` 扩展（零值回显）**：
  - 将新增环境变量加入占位符 `<...>` 拒绝清单：`AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED`、`AJAIMGR_UPSTREAM_TOKEN_KEK`、`AJAIMGR_INTERNAL_DIRECT_READ_SECRET`、`AJAIMGR_UPSTREAM_OAUTH_MAX_DAYS`。
  - 当 `AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED=true` 时，强制校验：
    1. `AJAIMGR_ENABLE_NEXTCLOUD_B2`、`AJAIMGR_ENABLE_NEXTCLOUD_AWEB`、`AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ` 均为 `true`；
    2. 6 变量沙箱门禁通过且 OAuth / resource metadata origin 与沙箱 Nextcloud origin 精确一致；
    3. `AJAIMGR_UPSTREAM_TOKEN_KEK` 可解为精确 32 字节且非全零；
    4. `AJAIMGR_INTERNAL_DIRECT_READ_SECRET` 为 `>= 32` 字符的可打印 ASCII 且无首尾空白；
    5. `AJAIMGR_UPSTREAM_OAUTH_MAX_DAYS` 若设置必须为 `1..90` 的纯 ASCII 整数；
    6. `AJAIMGR_B2_ALLOWED_HOSTS` 包含至少一个 loopback 主机项（如 `127.0.0.1:18092` 或 `127.0.0.1:*`），防止 `EntrySecurityMiddleware` 拒绝 Hub 回环请求。

### 6.6 实施分期与验证计划（Stage 3A – 3D）

- **Stage 3A（数据层与核心门禁）**：新增 `migrations/versions/0032_upstream_oauth_connections.py`、ORM 模型（`app/plans/models.py`）、核心服务 `app/plans/upstream_connections.py`、直读开关配置校验辅助（`app/governance/nextcloud_text_release_gate.py`），更新既有固定 head 迁移测试；在隔离 PG17 测试库验证 `upgrade / downgrade / upgrade`、CHECK/触发器/部分唯一索引/非空降级拒绝。
- **Stage 3B（B2 加密托管、连接接力、刷新轮换与回环直读）**：新增 `app/integrations/nextcloud_b2/oauth_connection.py`（AES-256-GCM 信封、独立 `OAuthConnectionTokenClient`、串行刷新器、保活/过期维护）；扩展 `read_relay.py`（`execute_direct_read` 与连接回调）、`aweb.py`（`GET /aweb/nextcloud/connect/{handoff_id}` 与 `POST /internal/nextcloud/direct-read`）、`factory.py`（维护循环）、`ops/nextcloud/preflight.py`；补充并发刷新防重放、`401` 单次重试、`invalid_grant` 擦除、账号混淆拒绝、AAD 篡改拒绝、回环/密钥/转发头拒绝、90 天过期与 7 天保活专项测试。
- **Stage 3C（Hub 同步直读、连接引导与自助撤销）**：更新 `app/api/hub_requests.py`（首次 `connection_required`、连完同键/新键重试、直读返回、`DELIVERED_DIRECTLY` 重放与查询兼容）、`app/api/hub_v1.py`（`POST /api/v1/connections/{service_key}/revoke`）、`app/api/hub_mcp.py`（更新服务 `instructions` 引导 AI 在返回 `connection_required` 时提示用户打开一次性 `connect_url` 并在完成后直接重试，不增删 `HUB_MCP_TOOLS` 集合）；补齐 Hub 端到端测试。
- **Stage 3D（沙箱上线、真实客户端体验与强制审核门禁）**：
  - 部署 `0032` 到隔离沙箱、执行 `grants.sql`（两张新表 `REVOKE DELETE`）、向 `b2.env` 注入 `AJAIMGR_UPSTREAM_TOKEN_KEK`（仅 B2）、向 `hub.env` 与 `b2.env` 注入 `AJAIMGR_INTERNAL_DIRECT_READ_SECRET` 与直读开关、配置 nginx `/aweb/nextcloud/connect/` 路由、重启服务并执行全套非敏感实时探针（含验证公网端口访问 `/internal/*` 返回 `404`）。
  - 立即通知项目所有者使用 WorkBuddy / ZCode 真实体验：首次点一次连接 → 之后 0 次跳转完成同名搜索澄清与 `.txt` 正文总结。
  - 首次真实端到端成功后依次执行：Codex Astra（`medium`）**功能审核（第 2 次审核）** → 对齐最新 `origin/main` + 隔离 PG17 全量 `app-tests` + `privacy-scan` → Codex Astra（`medium`）**合并前对抗性审核（第 3 次审核）**。

### 6.7 解耦后续议题

1. 远端 `app-tests` 20 分钟超时调查（见第 5 节，独立 Issue/PR，不削减测试覆盖）。
2. AgentMgr 后台上线服务流程人性化向导（项目所有者明确要求后续简化，独立 Issue/PR，与 `#245` 只读 MVP 解耦）。
