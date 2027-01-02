# Nextcloud 单文档只读 MVP 执行手册与方案 v4（Issue #245）

- 关联议题：[#245](https://github.com/ctrlshiftaltdel/AgentMgr/issues/245)（归属 Epic [#106](https://github.com/ctrlshiftaltdel/AgentMgr/issues/106)、[#171](https://github.com/ctrlshiftaltdel/AgentMgr/issues/171)）
- 主干基线：`main` `a68210f7673a7be58403abc4b925da8fac9a6222`（`a68210f`）
- 规划参考：Draft [PR #246](https://github.com/ctrlshiftaltdel/AgentMgr/pull/246)（分支 `docs/nextcloud-read-first`，`9dbe6f6`）
- 既有基线文档：[独立只读接力](nextcloud-read-relay.md)、[读取结果白名单](nextcloud-read-projection.md)、[逐工具批量接入](nextcloud-batch-onboarding.md)

## 0. 范围、状态与硬边界

- 仅限**隔离沙箱**、**专用测试账号**和**合成 UTF-8 `.txt` 文档**；严禁触碰生产环境。
- **严禁**写入、删除、分享操作；不将 Draft [PR #242](https://github.com/ctrlshiftaltdel/AgentMgr/pull/242)（暂停点 `84d4f04`）合入本分支或作为前置条件；`POST-1` 维持冻结。
- 不代用户登录、授权、审批或自动发布策略；不引入新第三方依赖；不新增长期 OAuth 凭据存储。
- 本文档严格采用占位符（`<sandbox-nextcloud-host>`、`<sandbox-hub-host>`、`<test-account>`、`<dedicated-test-nc-uid>`、`<test-employee>`），禁止填入真实地址、账号、`client_id`、本地路径或凭据。
- 本任务分**两轨**推进，当前状态如下：
  - **轨道 1（人工初始化与运行期只读接力通联已完成；浏览器 OAuth 端到端待实测）**：零新增数据外发。已完成最小 3 工具清单、沙箱人工初始化、B2/Hub/nginx 只读接力启用与非敏感实时探针核验（见第 2 节）。待完成真实浏览器 OAuth 端到端验收；**轨道 1 完成不关闭 #245**。
  - **轨道 2（授权已签认并入档；待本提交独立四审 `PASS` 后进入编码）**：受控路径与 `.txt` 正文向 AI 客户端交付。项目所有者已完成书面数据授权签认（见第 3.1 节）。在对**本提交唯一新 HEAD** 完成全新独立 Codex Astra（medium）会话审核并取得 `VERDICT: PASS`（0 Blocker / 0 High / 0 Medium）前，**不得编写或合入轨道 2 放行代码及 `0031` 迁移，不得启用任何正文放行开关**。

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
5. `/admin/tokens`：已为 `<test-employee>` 签发专用 Hub Opaque Token，范围仅 `hub.read`（不含 `hub.write`）。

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
   - 新增 `map $cookie_ajaimgr_aweb_flow $sbx_aweb_flow_cookie`，仅向本地 B2（`127.0.0.1:18092`）转发以下两个 `GET` 路径：
     - `GET /aweb/nextcloud/reads/rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}`
     - `GET /aweb/nextcloud/oauth/callback`
   - `limit_except GET { deny all; }`、`access_log off`，剥离 `Authorization`、`X-Forwarded-Host`、`Forwarded`，仅透传 `ajaimgr_aweb_flow` Cookie。
   - **独立性声明**：轨道 1 nginx 配置独立有效，不依赖第 3.2.7 节轨道 2 的 `/consent` 路由。
4. **启动与非敏感实时探针结果（已验证）**：
   - `nginx -t` 通过；`agentmgr-sbx-b2` 启动时自动通过 `ExecStartPre` 中的 `ops/nextcloud/preflight.py`；`agentmgr-sbx-hub`、`agentmgr-sbx-b2`、`nginx` 均为 `active`。
   - Hub `/health/` 与 B2 `/health/`（带允许的 `Host` 头）均返回 `{"status":"ok"}`。
   - 未认证 `POST /mcp` 返回 `401 Unauthorized`。
   - `GET /aweb/nextcloud/reads/rdh_test1234` 返回 `404` 及 `x-agentmgr-aweb-result: handoff_not_found`、`cache-control: no-store`、`referrer-policy: no-referrer`、`x-frame-options: DENY`、`x-content-type-options: nosniff`、`content-security-policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`（实证 `AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ=true` 生效且代理头完整）。
   - `GET /aweb/nextcloud/oauth/callback?state=invalid&code=<canary>` 返回 `400` 及 `x-agentmgr-aweb-result: state_invalid`、`referrer-policy: no-referrer`；`nginx` 日志与 `journalctl -u agentmgr-sbx-b2` 均无 `<canary>` 痕迹。
   - `POST /aweb/nextcloud/reads/rdh_test1234` 返回 `403 Forbidden`（轨道 1 未开放 POST）。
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

## 3. 轨道 2 · 方案 v4 与已签署数据授权条款

> **放行门禁**：第 3.1 节数据授权已完成书面签认并在此持久留档。**仍须等待**全新独立 Codex Astra（medium）会话对本提交新 HEAD 的方案 v4 出具 `VERDICT: PASS`（0 Blocker / 0 High / 0 Medium）后，方可开始编写或合入轨道 2 放行代码及 `0031` 迁移。

### 3.1 项目所有者已签署的数据授权条款（v4 · 持久留档）

- **签署状态**：**已签署**。项目所有者在完成沙箱初始化后明确回复确认两跳接收者（`workbuddy`、`zcode`；模型 `deepseek` 或 `glm`），并确认“其他按照你的建议来”（原始确认对应本 PR 所属迭代会话记录；敏感 `client_id` 仅写入沙箱环境，不入库）。

1. **适用实例与身份（硬绑定）**：
   - 仅限隔离沙箱 Nextcloud 实例（启动与 `preflight.py` 精确校验 authorize/token/resource_metadata 端点均归属 `<sandbox-nextcloud-host>`）；
   - 仅限唯一指定测试企业（`company_id`）、唯一指定测试员工（`<test-employee>` / `employee_id`）、其**唯一 `active` 且 `verified_at IS NOT NULL`** 的 Nextcloud 绑定（`<dedicated-test-nc-uid>`）；
   - 仅限该测试员工持有的专用 **`hub.read` 只读** Hub Opaque Token（已明确披露：Bearer Token 本身无法独立证明具体终端硬件设备）。
2. **数据接收者（两跳均已明确签认）**：
   - 第 1 跳：本地 AI MCP 客户端 **WorkBuddy**、**ZCode**（**仅通过 Hub `/mcp` 的 `hub.requests.get`** 取回数据；REST API、`hub.requests.submit` 重放、任务/列表接口均**永不返回**交付载荷）。
   - 第 2 跳：下游大模型与服务商 **DeepSeek** 或 **GLM（智谱）**（云端 API 推理；外部处理位置、服务商侧日志留存及是否用于训练受 DeepSeek / 智谱各自 API 服务条款约束。本阶段**严格限定仅传输合成 UTF-8 `.txt` 测试文档，严禁任何真实业务数据**）。
   - 明确**排除**：其他员工、其他企业、AgentMgr 内部路由模型（`app/analyzer/`）、`tasks`、`audit_events`、`nextcloud_read_handoffs.result`、nginx/应用日志、下载或直传链接。
3. **逐项授权的数据范围**：
   - **定位与同名澄清（`files_search`，以及实际启用时的 `files_list`）**：经用户本人在 B2 受信页面核对完整清单并 1 次点击确认后，交付用户相对路径 `path`（`/` 开头、最长 512 字符、**严格拒绝**含控制/格式/Bidi/代理字符或 `..`/`\\`/`//` 的路径，**绝不静默改写**）、文件名 `name`、`is_dir`、`type`、`size`、`modified`、截断标记 `truncated`/`source_truncated`、以及精确同名/大小写折叠冲突提示 `duplicate_names`；最多 50 条、规范化 JSON 载荷 `<= 65,536` 字节（数据库防御上限 `81,920` 字节）。明确**排除** `excerpts`、`access`、`etag`、`notice` 及其他应用数据。
   - **单文档纯文本正文（`files_read`）**：仅限用户本人在 B2 受信页面**预览待交付载荷本身并 1 次点击明确确认放行**的单个 `.txt` 文件；校验直接作用于上游原始 `ToolCallOutcome`（严禁取自可能截断的 `ReadView`）：必须恰好 2 个文本块、元数据 JSON 严格无重复键且无 NaN/Infinity、基础 MIME 为 `text/plain`（可选 charset 仅限 `utf-8`/`us-ascii`）、路径以 `.txt` 结尾且与请求参数精确一致、无 `text_layer=false` 或 OCR 缺文本 `notice`、无 NUL/非法 C0 控制/Bidi 覆写/代理字符、上游报告 `size <= 32,768`、交付文本 UTF-8 字节 `<= 32,768`、规范化 JSON 载荷 `<= 65,536` 字节（数据库防御上限 `81,920` 字节）；附来源字段（`service`、`path`、`mime`、`upstream_reported_size`、`delivered_text_bytes`、`delivered_text_sha256`、`retrieved_at` UTC）与 `content_is_untrusted_data: true`。明确**排除** PDF/Office/图片/二进制、`etag`、`access` 及下载链接。诚实声明：`delivered_text_*` 描述上游 `files_read` 经文本提取返回后的交付文本，不宣称原始磁盘字节级等价。
   - **既有临时位置披露**：待浏览器 OAuth 期间，`nextcloud_read_handoffs.arguments` 按既有机理暂存请求参数（`query`/`path`），领取、过期或取消时清空（`expire_stale` 周期清扫）；B2 读任务保持 `seal_arguments=True`（任务表仅存哈希）。
4. **处理位置与数据流**：
   - 沙箱 Nextcloud → B2 只读接力进程（内存校验 + 进程内受限 `PendingConsentStore` 暂存待确认载荷，逻辑 TTL `120s` + B2 `lifespan` 后台主动清理 `30s` 周期，**零写库**；用户拒绝或关闭页面时正文永不入库）→ `/oauth/callback` 返回 `303 See Other`（`Referrer-Policy: no-referrer`，无 `code`/`state` 泄露）→ `GET /aweb/nextcloud/reads/{handoff_id}/consent`（`Referrer-Policy: same-origin`、`Cache-Control: no-store`）预览待交付载荷 → `POST /aweb/nextcloud/reads/{handoff_id}/consent`（同源 `Origin` 校验 + `Sec-Fetch-Site` + 一次性 CSRF + `ajaimgr_aweb_consent` Cookie）→ 写入沙箱 PostgreSQL `nextcloud_read_deliveries` → Hub `/mcp` `hub.requests.get`（`Cache-Control: no-store`）→ WorkBuddy / ZCode → DeepSeek / GLM。
   - 硬性使用约定：不得将取回的正文重新提交至 `hub.requests.submit(text=...)` 自然语言路由。
5. **三层留存与时间契约（对应 `H2`、`M-R5`、`M-R3-4`）**：
   - **第 1 层（在线可取回窗口）**：已签认为自用户确认放行时刻（即 `AVAILABLE` 行的 `delivery.created_at`）起严格 `< 300s`。`now >= delivery.expires_at` 立即逻辑拒绝，**不依赖清扫器**。
   - **第 2 层（活跃数据库逻辑清除）**：Hub 约 `60s` 周期清扫（外加 Hub 启动首次 `purge_expired` 成功提交后才宣称启动恢复完成，以及提交时顺带清扫）将过期行及关联请求/Token/绑定已失效行的 `payload` 置为 SQL `NULL`（`status` 改为 `EXPIRED`/`PURGED`，写入 `purged_at`）。周期清扫为**尽最大努力的定期清理**，不承诺瞬时硬实时擦除。既有 `nextcloud_read_handoffs.arguments` 遵循相同逻辑过期 + 周期清扫规则。
   - **第 3 层（底层存储与外部留存边界）**：PostgreSQL 将字段置 `NULL` 不即时擦除 MVCC 旧行版本、WAL 或备份中的历史字节，须随常规 vacuum/checkpoint/备份轮换自然清理；正文交付至客户端与下游大模型后的留存由客户端及模型服务商政策决定。
   - **重复取回策略（已签认）**：有效窗口内只读幂等取回（每次取回均独立实时复核全部 7 项本地门禁）。
6. **撤销语义与上游剩余风险（对应 `H3`）**：
   - 每次 MCP `hub.requests.get` 实时复核本地 7 项门禁：当前认证为 `hub_token` 且 `actor.auth_source.token_id == req.source_token_id`（拒绝跨 Token 与渠道绑定来源）、企业与员工活跃、能力已发布且 RBAC 放行、`require_live_origin`、`result_access_refusal`、`nextcloud_text_release_gate`、以及 `now < expires_at`。
   - **上游撤销剩余风险（已获书面接受）**：因不保存长期外部 OAuth 凭据，在 B2 完成读取且用户确认后的短窗口（`< 300s`）内，若 Nextcloud 侧撤销文件 ACL 或断开 OAuth 连接，Hub 本地查询无法实时感知。所有者已确认接受该短时快照剩余风险。

### 3.2 方案 v4 技术契约（闭环全部历史及 v3 审核项）

#### 3.2.1 唯一交付出口（`B2` + `H-R1`）

- 完整调用链显式透传默认关闭参数 `include_authorized_delivery: bool = False`：
  - `app/api/hub_mcp.py::get_request`（**唯一传 `True` 处**）
  - → `app/api/hub_service.py::get_request`（新增默认 `False` 参数并转发）
  - → `app/api/hub_requests.py::get_request`（新增默认 `False` 参数并转发）
  - → `app/api/hub_requests.py::_read_request_view`（新增默认 `False` 参数）
- `hub_v1.py`（REST GET/POST）、`hub_mcp.py::submit_request`（含重放，因 `hub_requests.py:1491` 复用 `_read_request_view`）、`cancel_request` 等全部保持 `False`。
- `_HubMCPDispatchMiddleware` 为 `/mcp` 响应显式设置 `Cache-Control: no-store`。

#### 3.2.2 当前 Token 一致性与严格沙箱门禁（`H1` + `H4`）

- 仅当 `source_kind == "hub_token"`、`req.source_token_id is not None`、`req.source_channel_binding_id is None`、`actor.auth_source.token_id == req.source_token_id` 时允许返回 `authorized_delivery`。
- 新增 `app/governance/nextcloud_text_release_gate.py`（不改 `nextcloud_link_gate.py`）：强制校验 `ENABLED=true`、`SANDBOX_URL`、`COMPANY_ID`、`EMPLOYEE_ID`、`TEST_UID` 五项齐全；要求唯一 `active` 且 `verified_at IS NOT NULL` 的 Nextcloud 绑定，并与 `handoff.read_binding_id`/`read_binding_verified_at` 精确一致；B2 启动及 `ops/nextcloud/preflight.py` 校验 `authorize_url`、`token_url`、`resource_metadata_url` 均严格归属 `SANDBOX_URL`（绝不打印值）。

#### 3.2.3 规范化序列化、字节一致性与双重大小上限（`H-R2` + `H-R3-3`）

显式区分以下三层，不再将 PostgreSQL `JSONB` 文本表示与原始 JSON 字节混为一谈：

1. **`files_read` 纯文本 UTF-8 字节层**：`payload["text"].encode("utf-8")` 上限 `32,768` 字节，SHA-256 记录于 `delivered_text_sha256`。预览页面展示的文本与 MCP 返回的 `payload["text"]` 必须 **UTF-8 字节级完全一致**（零截断、零清洗、零改写）。
2. **授权载荷 JSON 规范化层**：在 `app/integrations/nextcloud_b2/text_delivery.py` 与 `app/plans/read_deliveries.py` 共享（或各自保持一致且单测锁定）唯一确定性序列化规则：
   ```python
   def canonical_delivery_json(payload: Mapping[str, Any]) -> bytes:
       return json.dumps(
           payload,
           ensure_ascii=False,
           allow_nan=False,
           sort_keys=True,
           separators=(",", ":"),
       ).encode("utf-8")
   ```
   `payload` 仅允许包含 UTF-8 `str`、`int`、`bool`、`None`、`list`、`dict`（**严禁 `float`**）。PostgreSQL `JSONB` 不保留对象键顺序与空白；因此数据库往返与 MCP 交付一致性统一以 **`canonical_delivery_json(roundtripped_payload) == canonical_delivery_json(preview_payload)`**（及 `files_read` 的原始 UTF-8 文本字节相等）为准。MCP 外层 JSON-RPC 信封序列化由 FastMCP 负责，不在载荷规范字节相等范围内。
3. **双重大小上限**：
   - **应用层上限**：`len(canonical_delivery_json(payload)) <= 65_536` 字节（`64 KiB`）。超过即在落库前判定 `REFUSED`（`reason_code="payload_too_large"`），绝不触发 DB 约束错误。
   - **数据库防御性上限**：PostgreSQL `CHECK` 约束 `octet_length(payload::text) <= 81920` 字节（`80 KiB`），为 `jsonb::text` 冒号/逗号空格留出至少 25% 冗余，确保任何通过应用层 `64 KiB` 校验的载荷不会误触 DB CHECK。
   - **必测边界用例**：32 KiB ASCII `.txt`、32 KiB 高密度 JSON 转义 `.txt`（双引号/反斜杠/换行）、以及规范化 JSON `> 65,536` 字节触发 `REFUSED (payload_too_large)`（无 500/DB 错误）。

#### 3.2.4 `PendingConsentStore` 契约与生命周期（`B3` + `H-R3` + `M-R3-3`）

- 现有 `app/security/approval/store.py::OneTimeStore` **保持零改动**（继续专用于 OAuth `state`/CSRF 一次性消费）。
- 在 `app/integrations/nextcloud_b2/text_delivery.py` 新增专用进程内暂存组件 `PendingConsentStore`（线程安全 `threading.Lock` + `OrderedDict`，适配单 worker B2 进程；默认 `max_entries=64`，满额抛 `PendingConsentStoreFull`，**绝不驱逐既有待确认条目**）：
  - 公开接口：
    - `put(entry, *, ttl_seconds: int = 120) -> str`（生成高熵 `session_id` 与 `csrf_token`，满额抛 `PendingConsentStoreFull`）；
    - `peek(*, handoff_id: str, session_id: str, now_utc: datetime) -> PendingConsentEntry | None`（**非消费预览**，先判 `now_utc < expires_at`，过期立即返回 `None` 并移除该过期项）；
    - `consume(*, handoff_id: str, session_id: str, csrf_token: str, now_utc: datetime) -> PendingConsentEntry | None`（加锁原子消费；若 `session_id` 与 `handoff_id` 匹配但 `csrf_token` 不匹配，fail-closed **立即销毁**该条目并返回 `None`）；
    - `purge_expired(*, now_utc: datetime | None = None) -> int`；
    - `__len__() -> int`。
  - 并发与失败语义：
    - 双击 / 并发 `POST /consent` 由锁串行化，至多一次成功，其余返回 `410 consent_expired`；
    - 伪造 `session_id` Cookie 找不到条目，**不会驱逐**合法用户的待确认条目；
    - 容量满时（`PendingConsentStoreFull`），B2 不跳转 `/consent`，直接渲染受限提示页（`code="consent_busy"`，零交付记录写入）；
  - 主动清理：在 B2 FastAPI `lifespan`（`app/integrations/nextcloud_b2/factory.py` 包装 `create_b2_app` lifespan 或注入清理任务）启动 `30s` 周期后台协程调用 `purge_expired()`，关机时取消并清空内存。
  - 验收指标分离：（a）`120s` 逻辑失效（`now_utc >= expires_at` 时 `peek`/`consume` 立刻返回 `None`）；（b）`<= 150s` 空闲主动内存移除（`30s` 清扫协程运行后 `len(store) == 0`）。

#### 3.2.5 单事务 `REFUSED` 结算与并发顺序（`M-R3-1`）

- 调整 `app/integrations/nextcloud_b2/read_relay.py::_settle`：先对上游原始 `ToolCallOutcome` 执行放行载荷构建与校验（仅针对符合放行门禁且工具为 `files_list`/`files_search`/`files_read` 的读单），再进入**单一 SQLAlchemy 会话与单次 `session.commit()`**：
  1. 若 `status == "COMPLETED"` 且校验产出拒收原因码 `refusal_code`：
     - 调用 `read_handoffs.settle(session, ..., status="COMPLETED", ...)`（flush，不提交）；
     - 若 `settled.request_cancelled` 为 `False`，在同一事务内调用 `read_deliveries.record_refused(session, handoff_id=..., payload_kind=..., reason_code=refusal_code, now=current)`（flush）；
     - 若 `settled.request_cancelled` 为 `True`，**跳过** `REFUSED` 写入与暂存，返回 `409 request_cancelled`；
     - 随后执行**单次 `session.commit()`**。若提交失败，两者原子回滚，`handoff.status` 维持 `CLAIMED`，B2 返回 `result_not_recorded`，不创建暂存、不跳转 `/consent`，Hub 亦绝不会显示 `AWAITING_CONSENT`。
  2. 若 `status == "COMPLETED"` 且校验通过：
     - 仅调用并提交 `read_handoffs.settle(COMPLETED)`（**不写交付表**）；
     - 若 `settled.request_cancelled` 为 `True`，不创建暂存，返回 `409 request_cancelled`；
     - 否则调用 `PendingConsentStore.put(...)` 并返回 `303 See Other` 至 `/aweb/nextcloud/reads/{handoff_id}/consent`（`PendingConsentStoreFull` 时返回受限页 `consent_busy`）。

#### 3.2.6 跨进程时间字段 `settled_at` 与确定性状态决策树（`H-R3-1` + `H-R3-2`）

- **复用既有 `settled_at`（零修改迁移 `0030`）**：
  - 现有表 `nextcloud_read_handoffs`（`migrations/versions/0030_nextcloud_read_handoffs.py:167`、`app/plans/models.py:1965`、`app/plans/read_handoffs.py:472`）使用 `settled_at` 而**不存在** `completed_at` 列。
  - 在 `app/plans/read_handoffs.py` 的 `ReadHandoff` 数据类及 `_snapshot(row)` 中新增只读字段 `settled_at: datetime | None = None`（UTC-aware）。
  - **契约**：**仅当** `handoff.status == "COMPLETED"` 时将 `handoff.settled_at` 解释为读取完成时刻（迁移 `0030` 约束 `ck_nextcloud_read_handoffs_state_times` 保证 `COMPLETED` 必非空）。
- **唯一确定性决策树**（Hub 与 B2 进程隔离，零共享内存、零新增跨进程 HTTP 调用）：

| 分支 | 数据库持久化事实 | 门禁 / 时间条件 | `authorized_delivery` 输出 | 性质与客户端行为 |
| --- | --- | --- | --- | --- |
| A1 | `delivery_row` 存在（任意状态） | 放行开关关闭或调用方/沙箱不匹配 | `{"status": "WITHHELD", "reason_code": "text_release_disabled"}`（无载荷） | 持久化 + 门禁扣留 |
| A2 | `delivery_row` 存在，`status='AVAILABLE'` | 门禁匹配且 `now < delivery.expires_at` | `{"status": "AVAILABLE", "payload_kind": ..., "expires_at": ..., "payload": ...}` | 持久化有效交付 |
| A3 | `delivery_row` 存在，`status='AVAILABLE'` | 门禁匹配且 `now >= delivery.expires_at` | `{"status": "EXPIRED"}`（无载荷） | 逻辑过期（不依赖清扫器），需新幂等键重读 |
| A4 | `delivery_row` 存在，`status IN ('EXPIRED','PURGED')` | 门禁匹配 | `{"status": delivery.status}`（无载荷） | 持久化已过期/已清除，需新幂等键重读 |
| A5 | `delivery_row` 存在，`status='DECLINED'` | 门禁匹配 | `{"status": "DECLINED", "reason_code": delivery.reason_code}`（无载荷） | 持久化用户拒绝 |
| A6 | `delivery_row` 存在，`status='REFUSED'` | 门禁匹配 | `{"status": "REFUSED", "reason_code": delivery.reason_code}`（无载荷） | 持久化校验拒收 |
| B1 | `delivery_row is None` | `handoff.status != 'COMPLETED'`（含 `PENDING`/`CLAIMED`/`FAILED`/`EXPIRED`/`CANCELLED` 及结算失败未成 `COMPLETED` 的 `result_not_recorded`） | **省略该字段** | 尚未完成读取或结算未落盘 |
| B2 | `delivery_row is None` | `handoff.status == 'COMPLETED'` 且（门禁关闭或主体/工具不在放行范围，含历史普通读单） | **省略该字段** | 维持默认投影不变 |
| B3 | `delivery_row is None` | `handoff.status == 'COMPLETED'` 且门禁匹配且 `upstream_tool_name IN ('files_list','files_search','files_read')` 且 `now < handoff.settled_at + 120s` | `{"status": "AWAITING_CONSENT", "derived": true, "consent_expires_at": ...}`（无载荷） | **时间推导状态**：提示用户去浏览器确认。若 B2 在 120s 内重启、暂存满额或刚开启开关，点击 `/consent` 将 fail-closed 返回 `410 consent_expired`，客户端以新幂等键重读 |
| B4 | `delivery_row is None` | `handoff.status == 'COMPLETED'` 且门禁匹配且 `upstream_tool_name IN ('files_list','files_search','files_read')` 且 `now >= handoff.settled_at + 120s` | `{"status": "CONSENT_EXPIRED", "derived": true}`（无载荷） | **时间推导状态**：永久不可交付（含开启放行前完成的旧读单），需新幂等键重读 |

- **传输层错误区分（对应 `M-R3`）**：HTTP 认证中间件拒绝返 `401`/`403` JSON；REST API 拒绝返 `401`/`403` HTTP 状态 + 错误码；MCP `hub.requests.get` 遇到授权/Token/绑定/策略失效时抛 `ToolError`（稳定错误码如 `forbidden` / `identity_unverified` / `policy_denied`，**不含载荷**）。

#### 3.2.7 轨道 2 独立代理部署、Cookie 生命周期与浏览器验收（`M-R3-2`）

轨道 2 在保留轨道 1 配置完全有效的基础上，**额外**在沙箱 nginx（`:9443`）增量挂载确认路由：

| 阶段 | 方法与路径 | 上游 | 允许 Cookie | `client_max_body_size` | `Referrer-Policy` |
| --- | --- | --- | --- | --- | --- |
| 轨道 1 | `GET /aweb/nextcloud/reads/rdh_...` | B2 `127.0.0.1:18092` | 仅 `ajaimgr_aweb_flow` | 继承 `1m` | `no-referrer` |
| 轨道 1 | `GET /aweb/nextcloud/oauth/callback` | B2 `127.0.0.1:18092` | 仅 `ajaimgr_aweb_flow` | 继承 `1m` | `no-referrer` |
| 轨道 2 | `GET /aweb/nextcloud/reads/rdh_.../consent` | B2 `127.0.0.1:18092` | 仅 `ajaimgr_aweb_consent` | `16k` | `same-origin` |
| 轨道 2 | `POST /aweb/nextcloud/reads/rdh_.../consent` | B2 `127.0.0.1:18092` | 仅 `ajaimgr_aweb_consent` | `16k` | `same-origin` |

- 轨道 2 新增 `map $cookie_ajaimgr_aweb_consent $sbx_aweb_consent_cookie`，对 `/consent` 设置 `limit_except GET POST { deny all; }`、`access_log off`，剥离 `Authorization`、`X-Forwarded-Host`、`Forwarded`，**永不**转发 `ajaimgr_aweb_flow`。
- **Cookie 生命周期**：
  - `ajaimgr_aweb_flow`：`Path=/aweb/nextcloud/`、`HttpOnly; Secure; SameSite=Lax`，在 `GET /oauth/callback` 完成时立即删除。
  - `ajaimgr_aweb_consent`：`Path=/aweb/nextcloud/reads/`、`HttpOnly; Secure; SameSite=Lax; Max-Age=120`，仅在符合放行门禁且通过校验的 `GET /oauth/callback` 返回 `303` 时签发，并在 `POST /consent` 处理完成后立即删除。
- **浏览器验收清单**：
  1. `/oauth/callback` 返回 `303` 至 `/consent`（带 `Referrer-Policy: no-referrer`），确认页 URL 与 `Referer` 均不含 `code`/`state`；
  2. `GET /consent` 返回 `Referrer-Policy: same-origin`、`Cache-Control: no-store`、`Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`；
  3. `POST /consent` 精确校验 `Origin == expected_origin`（拒绝缺失、`Origin: null` 与跨源），若存在 `Sec-Fetch-Site` 须为 `same-origin`；
  4. Cookie 按路径隔离并在 POST 后清除；nginx 与 B2 日志零 `code`/`state`/正文。

#### 3.2.8 独立迁移 `0031_nextcloud_read_deliveries.py` 与四时间戳定义（`H5` + `M1` + `M2` + `L1` + `L-R1` + `M-R3-4`）

- 表 `nextcloud_read_deliveries` 不冗余存储企业/员工/principal，不持久化 `content_sha256` 独立列，仅含：`id`、`handoff_id`（UNIQUE FK → `nextcloud_read_handoffs.handoff_id`）、`payload_kind`、`status`、`payload`（`JSONB(none_as_null=True)`）、`reason_code`、`content_bytes`、`created_at`、`expires_at`、`purged_at`。
- **四时间戳精确定义**：

| 时间概念 | 对应字段 / 表达式 | 适用范围 |
| --- | --- | --- |
| 1. 待确认截止时间 | `handoff.settled_at + 120s`（及 B2 内存条目 `expires_at`） | `COMPLETED` 且无交付行；逻辑过期后不可确认 |
| 2. 行创建时间（含确认时刻） | `delivery.created_at`（`NOT NULL`） | **所有交付行**的创建时间：`AVAILABLE`（及后续转入 `EXPIRED`/`PURGED`）等于用户确认时刻 `confirmed_at`；`DECLINED` 等于用户拒绝时刻；`REFUSED` 等于结算校验拒收时刻 |
| 3. 在线交付截止时间 | `delivery.expires_at` | 仅确认交付行（`AVAILABLE`/`EXPIRED`/`PURGED`）非空且 `expires_at > created_at`；`DECLINED`/`REFUSED` 为 `NULL` |
| 4. 活跃库逻辑清扫时间 | `delivery.purged_at` | 仅 `EXPIRED`/`PURGED` 非空（由清扫器置 `payload=NULL` 时写入）；其余状态为 `NULL` |

- CHECK 约束：`AVAILABLE` 要求 `payload IS NOT NULL`、`jsonb_typeof(payload)='object'`、`octet_length(payload::text) <= 81920`、`expires_at > created_at`、`purged_at IS NULL`、`reason_code IS NULL`；`EXPIRED`/`PURGED` 要求 `payload IS NULL`、`expires_at IS NOT NULL`、`purged_at IS NOT NULL`、`reason_code IS NULL`；`REFUSED`/`DECLINED` 要求 `payload IS NULL`、`expires_at IS NULL`、`purged_at IS NULL`、`reason_code IS NOT NULL`。
- 跨表触发器：`BEFORE INSERT` 校验 `nextcloud_read_handoffs.status='COMPLETED'`、`task_id IS NOT NULL`、`read_binding_id IS NOT NULL`、`upstream_tool_name IN ('files_list','files_search','files_read')`、`tasks.state='succeeded'`；对 `AVAILABLE` 另校验 `requests.status <> 'cancelled'` 且原绑定仍 `active` 且 `verified_at` 一致。`BEFORE UPDATE` 仅允许 `AVAILABLE -> EXPIRED | PURGED` 且 `NEW.payload IS NULL`；`BEFORE DELETE` 拒绝删除。
- 运行期 DB 角色仅授予 `SELECT, INSERT, UPDATE` + 序列 `USAGE`（无 `DELETE`、无 DDL）。
- 同步更新 5 处固定迁移头测试断言（`test_migration_0030.py:41`、`test_p4_1_dag.py:599`、`test_p4_2_storage.py:249`、`test_p4_3_storage.py:308`、`test_p4_4_migration.py:54`），**分别记录** `0030` 独立迁移验证与 `0031` 完整 `upgrade / downgrade / upgrade` 往返证据；**零改动** `test_nextcloud_read_projection.py`。
- 区分**应用回退**（关闭放行环境变量重启，立刻停止新交付）与**空库降级**（非空表拒绝 `downgrade`）。

#### 3.2.9 异常脱敏、Q2 边界与防注入验收（`H6` + `H8` + `M6`）

- `app/plans/read_deliveries.py` 位于核心层（零越界导入），捕获 `SQLAlchemyError` 并丢弃原始异常；上游解析与路径/正文校验全部留在 `app/integrations/nextcloud_b2/text_delivery.py`。
- 合成金丝雀测试验证正文与完整路径绝不进入 `tasks`、`audit_events`、`nextcloud_read_handoffs.result`、异常、日志、REST 响应、MCP 提交重放响应。
- 端到端验收覆盖：同名澄清、无权/跨组织、授权中途撤销、缺失、超 `32 KiB`、非 `.txt`/二进制、含可疑提示注入指令的正文（零额外工具调用，且 `hub.read` Token 无法触发写入）、缺失事实明示未知。

---

## 4. 独立审核记录与完整闭环台账

### 4.1 审核批次

| 节点 | 工具 / CLI 指定参数 | 会话标识 | 审核对象 HEAD | 结论 |
| --- | --- | --- | --- | --- |
| 第 1 次审核（方案 v1） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d409-cc29-7c12-8ab5-c53af44b30c6` | `a68210f` + 方案 v1 | `VERDICT: FAIL`（3B / 8H / 7M / 2L） |
| 第 1 次复审（方案 v2） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d40f-c971-7a02-a1c0-ac53c6851072` | `a68210f` + 方案 v2 | 轨道 1 放行；轨道 2 `VERDICT: FAIL`（1 人工 B / 0 技术 B / 3H / 5M / 2L） |
| 第 1 次三审（方案 v3） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | `01a2d481-dee1-7cc0-b4a3-34f0f15e436d` | `ba07152` + 补充细化 | `VERDICT: FAIL`（1B / 3H / 4M / 2L） |
| 第 1 次四审（方案 v4） | `OpenAI Codex v0.180.0` · `gpt-6.3-astra` / `medium` · `read-only` `--ephemeral` | 待执行 | 本提交新 HEAD | 待执行 |
| 第 2 次审核（功能审核） | 首条端到端链路跑通后调用全新只读会话 | 待执行 | 待执行 | 待执行 |
| 第 3 次审核（合并前） | 最终 HEAD 与主干对齐、`app-tests` + `privacy-scan` 全绿后调用全新只读会话 | 待执行 | 待执行 | 待执行 |

> 审核参数证据说明（对应 `L2`）：每次审核均由本机 Codex CLI 显式传入 `-m gpt-6.3-astra --effort medium -s read-only --ephemeral --no-read-memories`，启动横幅均输出 `model: gpt-6.3-astra`、`reasoning effort: medium`、`sandbox: read-only`；同时如实注明被调会话内部无法自省外部 CLI 运行参数。

### 4.2 完整问题逐项闭环台账（v1 → v2 → v3 → v4）

| 批次 | 编号 | 问题摘要 | 方案 v4 闭环位置与依据 |
| --- | --- | --- | --- |
| v1 | `B1` | 所有者未明确批准路径/正文外发 | §3.1（已签署并入档：WorkBuddy/ZCode、DeepSeek/GLM、300s 窗口、剩余风险及合成数据范围） |
| v1 | `B2` | 共享 `_read_request_view` 扩大交付出口 | §3.2.1（默认 `False` 四层显式透传，仅 MCP `get_request` 传 `True`） |
| v1 | `B3` | 缺少用户明确选定单文档的可验证绑定 | §3.2.4、§3.2.7（PRG `/consent` 预览 + 1 次点击确认 + CSRF/Cookie/Origin） |
| v1 | `H1` | 当前 Token 与原请求 Token 一致性缺失 | §3.2.2（`source_kind == "hub_token"` 且 `token_id == req.source_token_id`） |
| v1 | `H2` | 300s 留存承诺与异步清扫/DB 语义不符 | §3.1(5)（三层留存：逻辑即时过期 / 尽最大努力周期清扫 / MVCC-WAL-备份边界） |
| v1 | `H3` | Hub 复核无法覆盖上游 ACL/OAuth 撤销 | §3.1(6)（7 项本地门禁 + 已签认 300s 短时上游撤权剩余风险） |
| v1 | `H4` | `is_sole_test_account` 未查 `verified_at` | §3.2.2（独立 `nextcloud_text_release_gate.py`，强制 5 项 env + 唯一 `verified_at IS NOT NULL` 绑定） |
| v1 | `H5` | 交付表缺少跨表一致性与并发撤销约束 | §3.2.8（`0031` 跨表 `BEFORE INSERT`/`UPDATE`/`DELETE` 触发器与运行期最小权限） |
| v1 | `H6` | 路径规范化、正文真实性与编码完整性不足 | §3.1(3)（原始 `ToolCallOutcome` 校验、严拒控制/Bidi/`..`、绝不静默改写路径） |
| v1 | `H7` | 失败/撤销/取消响应与 Token scope 冲突 | §2.3、§3.2.6（`hub.read` 不扩权、拆分取消验收、完整决策树） |
| v1 | `H8` | 日志/异常/备份/客户端留存边界未闭合 | §3.1(2)(5)、§3.2.9（`SQLAlchemyError` 脱敏、金丝雀防泄露测试、`Cache-Control: no-store`） |
| v1 | `M1` | `0031` 与 5 处固定迁移头测试冲突 | §3.2.8（列出 5 处准确行号，分别保留 `0030`/`0031` 往返证据） |
| v1 | `M2` | 32 KiB 正文与 48 KiB JSONB 限制不自洽 | §3.2.3、§3.2.8（应用层 64 KiB 规范 JSON + DB 80 KiB `payload::text` CHECK） |
| v1 | `M3` | `trusted_page_only` 与新增交付字段矛盾 | §3.2.6（保留默认投影，外层独立 `authorized_delivery` + 决策树） |
| v1 | `M4` | 轨道 1 验收范围及代理/preflight 需收窄（`preflight.py` 通过不代表读取开关/代理/回调/权限全通） | §2.2、§2.3（已完成实测探针逐项列明；Milestone 1 仅限发现 + 受信页读通，不关闭 #245） |
| v1 | `M5` | 300s 只读幂等 vs 首次消费需明确取舍与契约 | §3.1(5)（所有者已签认 300s 窗口内只读幂等取回，每次独立复核 7 项本地门禁与有效期） |
| v1 | `M6` | 最小能力集、防注入与摘要验收收敛 | §1、§3.2.9（移除 `files_tree`；提示注入零额外工具调用与 `hub.read` 防写测试） |
| v1 | `M7` | CI 20 分钟超时应独立评估（不凭猜测全关持久性参数，不削减覆盖） | §5（独立 Issue/PR，相同测试集基准对比，保持 #245 范围干净） |
| v1 | `L1` | `content_sha256`、时间戳及拒绝码生命周期 | §3.2.8（移除持久化 `content_sha256` 独立列；定义四时间戳与固定拒绝码） |
| v1 | `L2` | 审核模型及推理强度缺少可核验运行证据 | §4.1（如实记录 CLI 指定参数、启动横幅及被调会话无法自省外部参数之限制） |
| v2 | `B1` | 等待所有者书面签署 | 同 v1 `B1`，已在 §3.1 签认留档 |
| v2 | `H-R1` | 唯一出口遗漏 `hub_service.get_request` | §3.2.1（补齐四层调用链） |
| v2 | `H-R2` | `ReadView` 截断导致预览与交付不一致 | §3.2.3（源自原始 `ToolCallOutcome`，UTF-8 字节级 + `canonical_delivery_json`） |
| v2 | `H-R3` | `OneTimeStore` 无后台主动清理 | §3.2.4（专用 `PendingConsentStore` + B2 `lifespan` 30s 清理协程） |
| v2 | `M-R1` | `hub.read` Token 无法取消读单 | §2.3（拆分为 `hub.read` 调 cancel 被拒 + 合法主体测 `PENDING` 取消） |
| v2 | `M-R2` | 交付状态矩阵缺待确认及无记录语义 | §3.2.6（确定性 A1–A6 / B1–B4 决策树） |
| v2 | `M-R3` | MCP 错误语义与 HTTP 状态码混用 | §3.2.6（明确区分 HTTP 401/403 JSON、REST 状态与 MCP `ToolError`） |
| v2 | `M-R4` | 最小工具清单需区分离线候选与发布结果 | §1（注明依据上游 `1.4.0` 核对，非旧 `#223` 脚本） |
| v2 | `M-R5` | 三层留存时间定义与验证方式不完整 | §3.1(5)、§3.2.8（明确启动恢复判定与尽力而为周期清扫） |
| v2 | `L-R1` | 迁移头更新与历史迁移证据需分开记录 | §3.2.8（`0030`/`0031` 各自独立往返验证） |
| v2 | `L-R2` | v1 原始审核记录缺失 | §4.2（本表已补齐 v1 全部 20 项完整追溯） |
| v3 | `B-R3-1` | 授权与两项补充细化未进入审核 HEAD | §0、§3.1、§3.2（统一合入本提交新 HEAD） |
| v3 | `H-R3-1` | 引用不存在的 `completed_at` | §3.2.6（改用既有 `settled_at`，扩展 `ReadHandoff` 快照，零改 `0030`） |
| v3 | `H-R3-2` | 无交付记录状态仍缺乏完整定义 | §3.2.6（A1–A6 / B1–B4 决策树，删除不可能的 `COMPLETED + no row -> REFUSED`） |
| v3 | `H-R3-3` | `JSONB` 与字节级一致契约未统一 | §3.2.3（区分 UTF-8 正文、`canonical_delivery_json` 与 64/80 KiB 双上限） |
| v3 | `M-R3-1` | `REFUSED` 与读单结算事务边界不一致 | §3.2.5（单会话单次 `commit`，取消则跳过，失败原子回滚） |
| v3 | `M-R3-2` | 303 重定向代理部署契约未同步 | §3.2.7（轨道 1/2 独立矩阵、Cookie 隔离与浏览器验收清单） |
| v3 | `M-R3-3` | `OneTimeStore` 与 `PendingConsentStore` 接口未对齐 | §3.2.4（保持 `OneTimeStore` 不动，完整定义 `PendingConsentStore` 契约） |
| v3 | `M-R3-4` | `created_at == confirmed_at` 对拒绝/拒收不成立 | §3.2.8（统一 `created_at` 与四时间戳定义表） |
| v3 | `L-R3-1` | 台账缺 `M4`/`M5`/`M7`/`L2` | §4.2（已补齐全部条目说明与闭环依据） |
| v3 | `L-R3-2` | 文档仍写等待 `client_id` | §0、§2.1、§2.2（更新为已完成初始化与实测探针状态） |

---

## 5. CI 超时说明（独立跟踪）

远端 `app-tests` 20 分钟超时问题（已观察到临时 CI PostgreSQL 17 容器在 run `53156748473` 中出现 `sync files=503016`、checkpoint 耗时数分钟）与 `#245` 解耦，另开独立 Issue 与 PR，先以相同测试集做延长超时与临时存储基准对比，不预设关闭全部持久性参数，不削减任何测试覆盖或跳过用例。
