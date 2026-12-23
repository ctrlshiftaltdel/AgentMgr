# ADR-013 · 统一接入服务目录、废止固定三模式并禁止受管执行降级

- 状态：Proposed（待项目所有者确认，依据 [AGENTS.md](../../AGENTS.md) §2 硬红线 5）
- 日期：2026-12-23
- 关联：Issue #165（P1B-3）、#163、[顶层设计 §2.1](../HUB_EVOLUTION_DESIGN.md)、[实施清单](../HUB_EVOLUTION_TASKS.md)、[ADR-001](ADR-001-product-boundary.md)、[ADR-012](ADR-012-independent-hub-entry.md)
- 替代范围：取代 [ADR-001 §2.2](ADR-001-product-boundary.md) 的固定三模式划分（`advisory` / `governed_resource_access` / `managed_execution`）以及将 B3 `app/runtime/` / `RuntimeDispatcher`（Hermes / Rakazo Runtime Adapter）作为并行默认执行轨道的设计。

## 1. 背景

ADR-001 §2.2 定义了三类固定执行模式与一条独立的 B3 Runtime Adapter 轨道。随独立 Hub 入口（[ADR-012](ADR-012-independent-hub-entry.md)）和可插拔服务目录（P1B-1 / P1B-2，`dispatch_services`）落地，继续维护双轨模型会造成：

1. **治理口径分裂**：同一项外部能力可能同时存在目录契约与旧 `execution_mode` 语义，容易误将同名 MCP / HTTP 工具视为已满足强隔离要求。
2. **静默降级风险**：若某项动作在策略上仍要求 `requires_managed_execution`，或已产生 `managed_execution_required` 决策，但在受控执行运行时不可用时回退到 `advisory`、`governed_resource_access` 或普通 MCP / HTTP 派发，会削弱原本承诺的 OS 隔离、出口限制、可停止性与审计能力。

## 2. 决策

### 2.1 统一服务目录与声明-验证-审批模型

所有接入服务（内部业务适配器、Nextcloud、财务测试替身及后续外部服务）统一作为可注册、停用和逻辑退役的服务模块，由 `dispatch_services` 与关联能力表承载权威声明：

1. **`REGISTERED`（默认禁用）**：声明能力清单、契约版本、输入输出 Schema、驱动形态、风险与副作用、所需 RBAC 权限、确认/审批要求、幂等/对账/验证契约及直连绕行剩余风险。
2. **`VERIFIED`（技术验证通过）**：完成确定性 Schema、出口白名单 / SSRF 防护、认证与对账契约校验，锁定内容哈希 `tool_contract_hash`。
3. **`PUBLISHED`（人工治理审批启用）**：经人工审批确认风险等级、所需权限、门禁策略与适用组织后生效；任何漂移自动挂起（fail closed）。
4. **`SUSPENDED` / `REMOVED`（停用 / 逻辑退役）**：阻断新调用与未发送派发，永久保留历史契约、决策、调用与证据引用供审计与受限对账。

声明本身不产生权限；提示词与工具描述不构成安全边界。

### 2.2 保留 ADR-001 的核心治理不变量

本 ADR 不废除 ADR-001 的核心治理契约，以下约束继续生效：

- 授权型决策（`allow` / `managed_execution_required`）必须绑定非空 `task_id` 与 `task_revision`；
- `unknown` 状态 fail closed，终态或 `unknown` 任务拒绝 active Grant；
- 默认禁止自审与职责分离（`Accountable Owner ≠ Approver`）；
- 优先级仅影响调度，不提升权限（`priority_cannot_override_deny`）；
- 诚实边界声明：存在直连绕行路径或无后台执行器时，须如实披露剩余风险。

### 2.3 过渡兼容口径

- **B1 入口**：继续沿用 `execution_mode = "advisory"`，不改变既有参数、错误码与权限语义。
- **在线与后台资源调用**：过渡期内沿用 `governed_resource_access`，另存经服务端批准的驱动形态（如 `http_template`、`mcp_streamable_http` 或后续 P1H-2 引入的 `internal_in_process`）。
- **历史记录可读**：既有的 `execution_mode`、策略版本、决策文档与 `ExecutionGrant` 保持可读、可审计；未经明确映射的旧契约不得执行。

### 2.4 禁止自动降级（No-Downgrade Invariant）

对于**任一**满足下列条件的动作或记录：

- 活动策略规则声明 `requires_managed_execution = True`；
- 持久化决策类型为 `managed_execution_required`；
- 持久化决策或 Grant 的 `execution_mode == "managed_execution"`；

必须严格执行以下 fail-closed 规则：

1. **禁止降级模式**：在 `issue_grant`、`enforce_tool_call`（PEP）、`_issue_grant_and_queue`、`_fresh_retry_decision`（覆盖 `retry_task`、`reconcile_task(not_found)`、`human_resolve_task(redispatch)`、`reassign_owner_and_requeue`）、`start_attempt`、`recheck_execution` 与 `worker.claim_task` 全部环节拒绝将其改派或降级为 `advisory` 或 `governed_resource_access`（原因码 `execution_mode_mismatch`，上下文 `reason="managed_execution_downgrade_forbidden"`）。
2. **同名服务不构成等效隔离**：Phase 1 服务目录中的全部驱动（`http_template`、`mcp_streamable_http`、`internal_in_process` 及未知驱动）均**不**自动证明与 `managed_execution` 等效的隔离、出口控制、可停止性与审计能力。`check_no_managed_downgrade` 与 PEP 的 `dispatch_driver_kind` 校验均会拒绝（原因码 `runtime_capability_unverified`）。
3. **受控迁移路径**：若业务确实要把原要求 `managed_execution` 的能力迁移到新的服务模块，必须依次完成：
   - 替代服务完成技术验证（`VERIFIED`）与人工治理审批（`PUBLISHED`）；
   - 发布**新版本策略**，显式移除或调整 `requires_managed_execution`；
   - 对任务重新执行 PDP 评估，生成**新决策**并签发**新 Grant**。
   旧的 `managed_execution_required` 决策与 Grant 永不改义、永不复用。

统一守卫实现位于 [app/governance/managed_guard.py](../../app/governance/managed_guard.py)。

### 2.5 冻结旧运行时轨道与延迟物理清理（`POST-1`）

- 即日起冻结 `app/runtime/`、`app/tasks/execution.py`（`RuntimeDispatcher`）与 `app/runtime/hermes_managed_cli.py`，不再新增功能或作为新能力的默认执行路径。
- 相关模块已标注冻结常量（`RUNTIME_TRACK_FROZEN = True`、`RUNTIME_DISPATCHER_FROZEN = True`、`LEGACY_RUNTIME_TRACK_FROZEN = True`），保留既有维护与在途对账能力，避免破坏存量测试与在途任务处理。
- 物理移除 `app/runtime/`、`RuntimeDispatcher` 与历史冗余 `execution_mode` 约束排在 `POST-1` 独立 PR 中执行，前置条件为确认旧在途 `managed_execution` 任务已清零且历史审计与决策记录仍可读。

## 3. 备选方案与取舍

| 方案 | 描述 | 拒绝理由 |
| --- | --- | --- |
| 立即物理删除 `app/runtime/` 与 `RuntimeDispatcher` | 本 PR 直接删掉旧代码与枚举 | 存在存量在途处置与历史约束耦合，违背 [实施清单](../HUB_EVOLUTION_TASKS.md) 将物理清理拆至 `POST-1` 的顺序 |
| 允许同名已发布 MCP/HTTP 工具直接承接 `requires_managed_execution` 能力 | 只要目录里已发布即可执行 | 跳过隔离与出口等价性证明，破坏最小安全边界 |
| 新增数据库迁移移除 `managed_execution` 枚举 | 提前删掉数据库 `CHECK` 值 | 会破坏历史决策/Grant 的完整性与可读性，且无法回滚语义 |

## 4. 验证与回退

- **验证**：
  - 纯单元测试 `app/tests/governance/test_managed_guard_pure.py`（判定矩阵、驱动非等效、冻结标记）。
  - 数据库集成回归 `app/tests/governance/test_no_managed_downgrade.py`（同名已发布 MCP 工具拒绝、提交/B1 提交/重试/Grant/PEP/worker 拒绝降级、历史记录可读、获批新策略+新决策+新 Grant 的合规迁移路径）。
  - 静态依赖边界 `app/tests/qa/test_core_dependency_boundaries.py` 与 CI `privacy-scan` / `app-tests`。
- **回退**：本变更无新增依赖、无数据库迁移；若需回退，直接 `git revert` 合并提交即可，数据库数据与历史记录不受影响。

## 5. 待项目所有者确认事项

依据 [AGENTS.md](../../AGENTS.md) §2 硬红线 5（安全模型 / 权限 / 公开行为变更），合并本 PR 前须确认：

1. 同意以本 ADR 正式取代 ADR-001 §2.2 的固定三模式划分与 B3 并行 Runtime Adapter 轨道；
2. 同意冻结 `app/runtime/` 与 `RuntimeDispatcher`，待 `POST-1` 清点在途任务清零后再物理移除；
3. 同意无等效证明前禁止将 `requires_managed_execution` / `managed_execution_required` 降级到 `advisory`、`governed_resource_access` 或同名 MCP/HTTP 目录服务（返回 `execution_mode_mismatch` / `runtime_capability_unverified`）。
