# AgentMgr 演进实施任务清单（Phase 0 – Phase 5）

- 设计基线：[HUB_EVOLUTION_DESIGN.md](HUB_EVOLUTION_DESIGN.md)（版本 3.0 · 2026-12-23）
- 适用范围：从工程基线清理到可选自然语言入口的全周期拆解与依赖排期
- 历史快照：Phase 0 已完成（2026-12-22）——P0-2 由 PR #137 合并；P0-3 Ruleset 已移除 `kit-validate` 必需检查，`app-tests` 与 `privacy-scan` 保留；P0-4 由 PR #139（Issue #138）合并；收口报告见 Issue #138。截至 main `28a8136`，Phase 1A（#152、#153、#155）、P1B-1/2（#158、#162）、P1C-1（#161）已合并。下文保留已交付项的原验收条件。执行顺序以最新计划和开放事项为准。

## 当前优先项 · Nextcloud 单文档只读 MVP

先交付 #245，用户通过 Hub MCP 找到一份测试文档，读取并得到可核对的摘要。详见 [交付顺序、授权边界与 agy 交接](operations/nextcloud-read-first.md)。只读验证属于 #171 的阶段成果。#240 和 Draft #242 暂停，POST-1 仍冻结。下方阶段依赖和完整验收条件保留，未授权正文外发或生产切换。

## 通用执行纪律（适用于全部阶段）

1. **隐私与秘密红线**：仓库文件、提交消息、PR/Issue 文本、日志与汇报中严禁出现本机路径、个人用户名、主机名 / SSH 别名、内网或公网 IP、代理地址、真实账号标识或任何凭据值；禁止读取或输出 `.env`、`local_info.md` 中的敏感内容。
2. **隔离测试库与环境锁定**：全量应用测试必须在隔离测试库上经 `flock` 串行执行，固定 Python 3.13 与 `uv run --no-sync pytest app/tests -q -o addopts=""`；禁止使用 `pip`，并行执行期间禁止就地 `uv sync`（改动 `pyproject.toml` / `uv.lock` 必须独占执行）。
3. **迁移可回滚与角色分离**：数据库迁移须与功能代码同 PR 交付并验证 `upgrade / downgrade / upgrade` 往返；迁移由独立 DDL 角色执行，运行期应用角色不得拥有 DDL 权限。
4. **分支与证据纪律**：禁止直推或强推 `main`；每个任务通过独立分支 + PR 交付，验收结论必须附当前 head SHA 对应的真实命令输出与退出码。
5. **人工决策门禁**：涉及新依赖、权限 / 安全模型变更、凭据处理、分支保护 / Ruleset 切换、数据删除 / 不可逆操作、公开行为变化，以及遇到在途冲突或契约实质偏差时，必须立即暂停交由项目所有者确认。

## 依赖总览

```mermaid
flowchart LR
    P01["P0-1 基线同步与盘点"] --> P02["P0-2 PR #A (CI迁移+入库)"]
    P02 --> P03["P0-3 Ruleset切换 (人工门禁)"]
    P03 --> P04["P0-4 PR #B (退出AgentOrch)"]
    P04 --> P1A["Phase 1A 组织与审批资格"]
    P1A --> P1B["P1B-3 禁止降级（目录已合并）"]
    P1A --> P1C["Phase 1C Hub身份与令牌"]
    P1B --> H3
    P1C --> P1D["Phase 1D 三层键与防重"]
    P1C --> HA["P1H-A 独立受信决策"] --> H3
    P1C --> H1["P1H-1 独立入口"]
    H1 --> H2["P1H-2 注册与发现"]
    HS["P1H-S 在线授权验证"] --> H4
    H2 --> H3["P1H-3 内部闭环"]
    P1D --> H3
    H3 --> H4["P1H-4 可选资源验证"]
    H4 -.-> LIVE["另批试点 #117 → #118 → #119"]
    H3 --> P2["Phase 2 单步执行与恢复"]
    P2 --> P3["Phase 3 门禁、页面与Outbox"]
    P3 --> P4["Phase 4 跨系统计划与在线接力"]
    P4 --> P5["Phase 5 可选自然语言入口"]
    P2 -.-> POST["POST-1 物理清理旧Runtime与枚举"]
```

---

## Phase 0 · 工程基线与退出 Agent-Orchestration

> **硬约束**：严格按 `P0-1 → P0-2 (PR #A) → P0-3 (人工确认暂停点) → P0-4 (PR #B)` 串行推进。在 `kit-validate` 尚未从 GitHub 分支保护 / Ruleset 的必需检查中移除前，**禁止**删除规则包、`scripts/validate_kit.py`，也**禁止**移动 `templates/PLAN.md`（其扫描全仓 Markdown 相对链接）。切换生效前继续遵守现行 `AGENTS.md`、`AGENT-ORCHESTRATION.md`、`ORCHESTRATION-PROJECT.md`。

### P0-1 · 基线同步与在途盘点
- **目标**：对齐最新默认分支，盘清在途任务与远端契约偏差，备份分支保护配置。
- **动作**：
  1. 执行 `git status`，确认工作区干净且当前分支已包含 `docs/HUB_EVOLUTION_DESIGN.md` 与 `docs/HUB_EVOLUTION_TASKS.md`。
  2. 执行 `git fetch origin`，核对并对齐本地 `main` 与 `origin/main`。
  3. 只读盘点开放 Issues、PRs 与未释放活动任务登记（重点 Epic #106、Issue #113 / #114 / #119、PR #133），记录责任人、分支与阻塞状态。
  4. 对照最新 `origin/main` 核实远端资产（`app/tasks/connectors/nextcloud.py`、`docs/architecture/ADR-011-nextcloud-governed-resource-access.md`、`docs/contracts/nextcloud-governed-resource.md` 等）与 v2.2 设计稿的一致性；将仓库内已存在文件的 GitHub 绝对 URL 收敛为相对路径（未合入的 Issue/PR 仍保留 GitHub URL）。
  5. 只读导出并记录当前 `main` 分支保护 / Ruleset（如 `main-protection`）配置快照，供切换与回退使用。
- **暂停条件**：若存在未交接的冲突活动锁，或远端 Nextcloud / ADR-011 实际契约与 v2.2 有实质偏差，立即停下汇报。

### P0-2 · PR #A（CI 隐私单测迁移 + 方案与任务文档入库 + 交接归档）
- **依赖**：P0-1。
- **分支**：从最新 `main` 创建（如 `chore/phase0-ci-privacy-prep`）。
- **动作**：
  1. 修改 `.github/workflows/ci.yml`：在 `privacy-scan` Job 新增步骤运行 `python3 -m unittest discover -s tests -p 'test_check_privacy.py' -v`，继续保留 `python3 scripts/check_privacy.py --ci`；**保留 `kit-validate` Job 不动**。
  2. 提交已收敛相对链接的 `docs/HUB_EVOLUTION_DESIGN.md` / `docs/HUB_EVOLUTION_TASKS.md` 修订（若 P0-1 存在链接或契约微调）。
  3. 新建 `docs/archive/HANDOVER_SUMMARY.md`，归档 `HANDOVER.md` 中的未结事项、关键历史证据、已识别债务与接手人（本 PR **不删除** `HANDOVER.md`，**不移动** `templates/PLAN.md`）。
- **验证与合并门禁**：
  - 本地运行并留存退出码：`python3 scripts/validate_kit.py --project-ready`、`python3 -m unittest discover -s tests -v`、`python3 scripts/check_privacy.py --ci`、隔离库全量 `uv run --no-sync pytest app/tests -q -o addopts=""`。
  - PR #A 的 `kit-validate`、`privacy-scan`、`app-tests` 三项检查在当前 head SHA 全绿后，经维护者确认合并。

### P0-3 · 分支保护 / Ruleset 切换（强制人工确认暂停点）
- **依赖**：P0-2 已合入 `main`。
- **动作**：
  1. 输出 Ruleset 原配置备份、精确切换步骤（**仅从必需检查移除 `kit-validate`，保留 PR 保护、`app-tests`、`privacy-scan`**）与回退步骤。
  2. **在此暂停并等待维护者确认切换完成**。
  3. 收到确认后，只读复核当前生效 Ruleset，确认 `kit-validate` 已非必需且 `app-tests`、`privacy-scan` 仍为必需检查，再进入 P0-4。

### P0-4 · PR #B（退出 Agent-Orchestration 清理与工程指南定稿）
- **依赖**：P0-3 复核通过。
- **分支**：从合入 PR #A 后的最新 `main` 创建（如 `chore/phase0-exit-agent-orch`）。
- **动作**：
  1. 改写 `AGENTS.md` 为精简工程指南，固化 **5 条工程硬红线**：
     - 全量测试必须在隔离测试库上经 `flock` 串行执行，不触碰开发/生产库；
     - 固定 Python 3.13 与 `uv run --no-sync`（禁止 `pip`，改动 `pyproject.toml` / `uv.lock` 独占执行）；
     - Alembic 迁移须验证 `upgrade / downgrade / upgrade` 可回滚，运行期与 DDL 角色分离；
     - 严格遵守 `scripts/check_privacy.py` 隐私与脱敏红线；
     - 高风险变更（新依赖、权限/安全模型、凭据、数据删除/迁移、不可逆或公开行为变化）须经人工确认。
  2. 删除框架专属文件：`ORCHESTRATION-PROJECT.md`、`AGENT-ORCHESTRATION.md`、`AGENT-ORCHESTRATION-ACCEPTANCE.md`、`MASTER.md`、`HANDOVER.md`、`prompts/`、`templates/ACTIVE-TASK-REGISTRY.md`、`templates/PROJECT-CHARTER.md`、`scripts/validate_kit.py`、`scripts/github_preflight.py`、`tests/test_validate.py`。
  3. 从 `.github/workflows/ci.yml` 移除 `kit-validate` Job；保留 `privacy-scan`（含隐私单测）、`app-tests` 与 `.github/workflows/privacy-audit.yml`。
  4. 将 `templates/PLAN.md` 移至 `docs/archive/LEGACY_EXPENSE_PLAN.md`（若 `templates/` 为空一并移除）。
  5. 更新现行文档与模板：
     - `docs/PROJECT-CHARTER.md`：更新 O7（记录归档新路径）、D8（允许受约束提案并指向 `docs/HUB_EVOLUTION_DESIGN.md`）及去 AgentOrch 引用；
     - `README.md`：更新为企业级 MCP 治理与任务分发中枢定位、启动与自检命令，移除 Agent-Orchestration 章节；
     - `VERSION.txt`：区分产品版本与历史 Starter Kit 版本；
     - `LICENSE.txt`：保留原 MIT 适用声明并注明产品代码授权由所有者另行明确；
     - `.github/ISSUE_TEMPLATE/` 与 `.github/pull_request_template.md`：移除 AgentOrch 字段，保留目标、验收标准、测试证据、风险与回退说明。
  6. 全仓检查并修复现行 Markdown 相对链接与残余框架引用（`docs/research/` 仅作历史背景保留，不篡改历史实测结论）。
- **验证与收口**：
  - 本地运行并留存退出码：`python3 -m unittest discover -s tests -p 'test_check_privacy.py' -v`、`python3 scripts/check_privacy.py --ci`、全仓 `.md` 相对链接零断链检查、隔离库全量 `uv run --no-sync pytest app/tests -q -o addopts=""`。
  - PR #B 的 `privacy-scan` 与 `app-tests` 在当前 head SHA 全绿后合并；在 `main` 上执行合并后复验并输出 Phase 0 收口报告（最终 SHA、全部命令与退出码、开放项接手人、Ruleset 状态与回退验证说明）。

---

## Phase 1 · 基础可信底座（1A → 1B / 1C → 1D 与 1H）

> 已合并目录基线供 1D 与 1H 复用。#165 不阻塞建表或发现，必须在 #170 实际执行前通过。#167 与 #168 的迁移按主干顺序串行定基，禁止产生分叉迁移头。

### Phase 1A · 组织与审批资格

| 编号 | 目标与关键动作 | 主要路径 | 依赖 | 核心验收点 |
| --- | --- | --- | --- | --- |
| `P1A-1` | 为 `tasks`、`execution_grants`、`governance_decisions`、`governance_policy_versions` 及关联表补齐 `company_id` 与索引；历史归属不明记录隔离待核实 | `app/tasks/models.py`、`app/governance/models.py`、`migrations/` | Phase 0 | `upgrade/downgrade/upgrade` 通过；历史记录隔离策略可核查 |
| `P1A-2` | 强约束跨组织隔离：修复 `_is_privileged()`、`_actor_authorized()` 与执行事实写入入口；服务/运行时主体必须绑定获准组织、任务与执行边界 | `app/tasks/service.py`、`app/governance/` | `P1A-1` | 同组织正例通过；跨组织读写、越权服务写入全部拒绝 |
| `P1A-3` | 重构共享审批人解析器（`app/identity/approver_resolution.py`）与 B1/B2/任务服务审批路径，移除 `sysadmin` 兜底，主管及候选人均须通过业务审批资格与职责分离检查；**同步核对既有 B1/B2 审批测试夹具**（含 `app/tests/mcp/test_nextcloud_write_gates.py`、`app/tests/rest/`、`app/tests/mcp/`） | `app/identity/approver_resolution.py`、`app/identity/authorization.py`、`app/api/rest/operations.py`、`app/tasks/connectors/nextcloud.py`、`app/tasks/service.py`、`app/tests/` | `P1A-2` | 主管无权、仅有系统管理权、自审、跨组织及无合格审批人全部阻断；审批落库前复核资格 |

### Phase 1B · 服务目录与策略

| 编号 | 目标与关键动作 | 主要路径 | 依赖 | 核心验收点 |
| --- | --- | --- | --- | --- |
| `P1B-1` | 实现可插拔服务目录表与生命周期（`REGISTERED → VERIFIED → PUBLISHED → SUSPENDED → REMOVED` 逻辑退役），含契约哈希锁定、漂移自动挂起、出口白名单 / SSRF 校验 | `app/dispatch/`（新增目录子模块）、`migrations/` | `P1A-1` | 未发布/停用/退役/漂移阻断新调用；退役保留历史与受限对账 |
| `P1B-2` | 消除 7 处 `risk="low"`（`app/tasks/service.py` 6 处 + `app/api/rest/operations.py` 1 处）与 3 处 `tool_contract_version="1.0.0"`；贯通 `目录 → Task → Decision → Grant → PEP` 的 `tool_contract_id` / `version` / `tool_contract_hash` 校验 | `app/tasks/`、`app/governance/pdp.py`、`app/governance/pep.py`、`app/api/rest/operations.py` | `P1B-1` | 提交/复评/澄清/审批/确认/重试全链路均按目录风险与契约哈希判定 |
| `P1B-3` | 冻结 `app/runtime/` 与 `RuntimeDispatcher`，实现 `requires_managed_execution` / `managed_execution_required` **禁止自动降级**守卫；新增正式 ADR 取代 ADR-001 固定三模式划分 | `app/governance/`、`app/tasks/`、`docs/architecture/` | `P1B-2` | 无等效隔离/验证/审批前不得降级改派；旧决策可读不可擅自执行 |

### Phase 1C · Hub 身份与令牌

| 编号 | 目标与关键动作 | 主要路径 | 依赖 | 核心验收点 |
| --- | --- | --- | --- | --- |
| `P1C-1` | 新增 `hub_tokens` 表与生命周期服务（`secrets.token_urlsafe(32)`、仅存 SHA-256 哈希、绑定 `company_id`/`employee_id`/`audience="hub"`/范围/TTL/撤销），审计不记录明文或摘要 | `app/identity/`、`migrations/` | `P1A-1` | 零新增密码学依赖；签发/轮换/撤销/拒绝均有审计且无敏感泄露 |
| `P1C-2` | 实现 Hub Opaque Token 鉴权中间件（MCP/REST 共用）及渠道绑定映射；撤销与发包按同一授权记录串行化，排队任务停发撤 Grant，旧任务不自动继承新令牌 | `app/api/`、`app/tasks/`、`app/tests/` | `P1C-1` | 伪造身份、解绑、错误受众、越权范围、过期/撤销与并发撤权全拒绝 |

### Phase 1D · 三层键与防重

| 编号 | 目标与关键动作 | 主要路径 | 依赖 | 核心验收点 |
| --- | --- | --- | --- | --- |
| `P1D-1` | 新增 `requests` 与 `business_operations` 表（按 `(company_id, service_id, operation_key)` 唯一 + `operation_fingerprint`），落地请求键 / 业务键 / 任务目标三层键与 `classify_necessity` 兼容 | `app/plans/`、`app/tasks/service.py`、`migrations/` | `P1C-2` | 迁移可回滚；无自然标识时生成持久化业务键；跨期与调用角色不误撞 |
| `P1D-2` | 覆盖同键同内容去重、同键异内容冲突、跨渠道重复、跨期新单、改版与补偿测试，以及旧 B1/B2 兼容与历史证据可读回归 | `app/tests/` | `P1D-1` | 业务内容冲突被拒绝；旧 B1/B2 接口语义及历史记录可读 |

---

### Phase 1H · 独立入口与第二个服务

按 [ADR-012](architecture/ADR-012-independent-hub-entry.md) 隔离身份。P1D-1 #168、P1D-2 #169 与入口建设并行。每项独立 PR，暂不改变生产路由。

| 编号与议题 | 实施范围 | 前置 | 验收 |
| --- | --- | --- | --- |
| P1H-1 #166 | 独立 ASGI、监听与白名单、部署模板、TH-37/38 及测试 | P1C-2 | 独立主机可启动与发现。拒绝资源令牌、伪造代理头和跨域请求。尾斜杠不切换身份，B1 八工具保持兼容 |
| P1H-2 #167 | dispatch 契约、注册表、装配、发现、`migrations/` 与测试 | P1H-1 | 按设计 §2.1 验证进程内驱动、双门禁与迁移往返。拒绝混用驱动、任意导入、映射漂移和停用后的调用，保留外部出口校验 |
| P1H-A #174 | 受信页面、认证会话、审批服务、任务绑定与测试 | P1C-2 | 独立人类身份驱动任务审批与确认。拒绝 Agent 代签、自审、重放和跨企业操作。B2 精确匹配不变 |
| P1H-3 #170 | 内部报销适配样例、应用服务及契约测试 | P1H-2、P1D-2、P1H-A、P1B-3 | 零资源配置经受信页面完成提交、审批、执行、查询和审计，另测取消及驳回。不得绕过页面直接写决定。用已有任务路径验证，不提前启用新后台派发 |
| P1H-S #175 | 读、写预览、写执行三条时序图与脱敏证据 | 可提前研究 | 按 ADR-012 评估凭据、撤权、连接清理与 TH-39/40，所有者审阅通过后才可实施 |
| P1H-4 #171 | Nextcloud 连接器、集成、受信页面及测试 | P1H-3、P1H-S | 在线重认证、ACL、预览绑定、重放拒绝。禁用或故障时重跑内部闭环。授权不可验证则关闭该能力 |

#106 的真实环境路径为 #171 → #117 防绕行与试点切换 → #118 所有者扩围 → #119 真实验收。旧同源生产切换暂停。核心 Phase 2 从 #170 推进，涉及 Nextcloud 新接力的用例另依赖 #171，不能用替身关闭 #119。

### 并行质量治理（#172）

#132 至 #161 合并后，核心风险集中在任务服务、B2 网关及连接器。以行为契约和故障隔离作为验收依据。先独立交付 Q3，再交付 Q2 的静态依赖检查（AST 识别新增导入，存量显式登记），然后启动 #164、#165。Q1 与 Q2 的大文件拆分排在 Phase 1 收口后。以下各项单独建实施议题，避免与同路径功能并行修改。

- Q1 先覆盖提交、责任、审批、执行、恢复与结果验证，再逐项提取任务服务实现。保留入口签名、事务与锁序。
- Q2 分离 B2 协议、资源认证和调用。自动检查核心层不得新增具体连接器导入，装配层显式注册，既有依赖逐项清退。
- Q3 独立处理 `.gitattributes`、任务服务和 worker 的 LF 和新增空白检查，行尾规范与业务提交分开，核对忽略行尾差异后的语义变化。
- Q4 在 CI 覆盖无配置、禁用、断连、跨企业、撤权与身份串用矩阵。每阶段交付核对主干 SHA、设计、Issue 和真实验证状态。

## Phase 2 – Phase 5 与独立收尾

| 阶段 | 编号 | 交付范围 | 前置依赖 | 核心验收点 |
| --- | --- | --- | --- | --- |
| **Phase 2 · 单步执行与恢复** | `P2-1` | 扩展 P1H-2 连接器执行契约 + 可插拔财务测试替身 + 复用既有 Nextcloud B2 基线 | Phase 1A–1D、P1H-3 | B1 继续拒绝多能力提交；替身与真实环境证据分开记录 |
| | `P2-2` | 贯通后台与在线（`claim_specific_task`）的 `TaskLease` + fencing token 全链路校验（`start_attempt`、`recheck_execution`、`record_attempt_result`、`complete_task`、`reconcile_task` 及租约恢复）；后台轮询隔离在线任务 | `P2-1` | 无授权零写入；后台不领取在线任务；旧代次拒写结果及释放新租约 |
| | `P2-3` | 落地 T55→T65 每尝试副作用证据契约（`NONE` / `PRESENT` / `UNKNOWN`）与恢复并发测试（区分 `attempt=0` T71、`attempt>=1` T55→T65 与已消费确认不自动重排） | `P2-2` | 符合设计 §7.1 T55/T65 与失联迟到回写用例 |
| **Phase 3 · 门禁、页面与 Outbox** | `P3-1` | 按策略版本切换“先审批、后确认”：同步修订 ADR-011、PDP 门禁顺序、状态机 v1.1.0（新增受守卫 `queued → awaiting_confirmation` 转换与 `task_events` `CHECK` 迁移） | Phase 2 | 新旧任务各按绑定顺序执行；审批后确认过期可安全重签而不误 `deny` |
| | `P3-2` | 扩展 Hub 受信交互页面（统一 `ClarificationQuestion`、审批、驳回、短时确认及并发重签防护） | `P3-1` | 重签并发至多一条有效确认；旧 Grant/旧链接/跨用户/自审/参数替换全拒绝 |
| | `P3-3` | 为 `outbox_events` / `notifications` 增补 `locked_by` / `lease_expires_at` 租约回收、审计与通知事件分层及多渠道去重 | `P3-1` | 通知 Worker 崩溃可回收且不增加业务写入；高频内部事件不淹没 Outbox |
| **Phase 4 · 跨系统计划与在线接力** | `P4-1` | 实现 `app/plans/` 静态 DAG 协调器（展开后 ≤10 步上限、跨表锁序、总预算计量与耗尽处理、在途改版冲突阻断） | Phase 3 | 符合锁序、预算耗尽与冲突在途禁止激活新版约束 |
| | `P4-2` | 不可变 `StepOutput` 快照签发与跨步骤白名单 / 数据分类校验 | `P4-1` | 下游仅能读经独立验证的 `StepOutput`，不可读原始响应 |
| | `P4-3` | 两阶段 `OnlineHandoff`（`intent_hash` `PENDING` → 预览后由 B2 生成含动态 `plan_state` 的 `payload_hash` 原子 `BOUND` → `COMPLETED` / `EXPIRED` / `CANCELLED`） | `P4-2` | 身份不符/旧摘要/旧确认拒写；重复提交返回原绑定；预览不代表已写入 |
| | `P4-4` | 补全并回归单步入口及计划场景的 `hub.requests.submit` / `hub.requests.get` / `hub.requests.provide_input` / `hub.requests.cancel` 的 MCP 与 REST 对等接口及 §5.3 + §7.1 全量回归 | `P4-3` | 取消及改版不重做归档；未知结果阻断冲突写入；补偿需独立授权 |
| **Phase 5 · 可选自然语言入口** | `P5-1` | 实现 `app/analyzer/` 统一模型接口、最小能力摘要投影、字段白名单外发与歧义转澄清 | Phase 4 | 模型超时、非法输出或歧义只返澄清，不可直接触发下游调用 |
| | `P5-2` | 等价结构化 vs 自然语言同策略测试、提示注入/越权/超时负例、**模型出站载荷拦截测试**、关闭模型降级验证 | `P5-1` | 原始附件、OCR 全文、凭据与禁止字段不出现在模型请求中；关模型可用 |
| **独立收尾** | `POST-1` | 确认旧在途任务清零后，独立 PR 物理移除 `app/runtime/`、`RuntimeDispatcher` 与历史冗余 `execution_mode` 约束 | Phase 2+ 稳定后 | 历史记录可读；无断链、无测试回退；不阻塞主线里程碑 |

## 关键实现防坑提醒

1. **防令牌撤销与派发死锁（Phase 1C / 2）**：现有 `start_attempt` / `recheck_execution` 先锁 `Task`。发包复核必须**先无锁读取**关联的 `plan_id` / `step_id` / `operation_id` / `token_id`，再严格按 `Plan → Step → 业务操作记录 → 授权来源 → Task → TaskLease` 顺序加锁，禁止持有 `Task` 锁反向申请上层或授权来源锁。
2. **确认重签转换联动（Phase 3）**：新增 `queued → awaiting_confirmation` 时，同步升级状态机次版本、通过 Alembic 更新 `task_events.event_type` 的 `CHECK` 约束、回退时显式置 `task.grant_status = 'revoked'`；守卫按“无未关闭 attempt 且当前确认未消费”判定（不要写死 `attempt == 0`），以兼容 T65 重试后再入队场景。
3. **10 步上限提示口径（Phase 4）**：错误文案与界面提示明确为“**展开后的受控调用步数上限**”（含需独立授权的预览、写入与读回），避免用户误解为业务动作数。
4. **Web 确认渠道绑定抽象（P1H-A / #174）**：`app/tasks/service.py::web_channel_binding_for_task()` 当前对所有 `sla.confirmation_channel == "web"` 的任务硬编码要求唯一 `nextcloud` 活跃且已核验的绑定。P1H-3 前，须将其从 Nextcloud 专属绑定抽象为按服务/认证来源分发，避免拒收非 Nextcloud 服务的 Web 确认，同时保留既有 Nextcloud B2 精确匹配契约（该耦合点随 PR #133/#144/#145 合入主干而引入）。
