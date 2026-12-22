# AgentMgr

**企业级 MCP 治理与任务分发中枢**。AgentMgr 接收企业用户的需求，把每个动作交给有权执行、且已通过验证与审批的服务模块，并向用户说明哪些动作已经完成、哪些仍在等待、谁需要作决定。一次需求可以跨越多个系统：计划负责协调，每项实际调用单独授权，业务结果有证据才能确认。

目标架构与阶段路线见 [docs/HUB_EVOLUTION_DESIGN.md](docs/HUB_EVOLUTION_DESIGN.md) 与 [docs/HUB_EVOLUTION_TASKS.md](docs/HUB_EVOLUTION_TASKS.md)；协作规则见 [AGENTS.md](AGENTS.md)。

## 现状

- **客户端治理入口（B1）**：MCP 工具（`/mcp/`）与对等的 REST 接口（`/governance/...`）共享同一应用服务、PDP/PEP 与授权规则。现有 8 个 `governance.*` 工具：`evaluate_task`、`submit_task`、`get_task`、`list_my_tasks`、`request_confirmation`、`request_approval`、`cancel_task`、`get_result`。
- **Nextcloud 受治理资源接入（B2）代码已合入主干**：写操作门禁（Issue #113 / PR #133 及加固 PR #144、#145）已合入；通知（#115）、部署与同源反向代理上线（#116–#118）及真实环境端到端验收（#119）尚未完成，不将其表述为已上线生产能力；已有能力与边界以 [docs/architecture/](docs/architecture/) 与 [docs/contracts/](docs/contracts/) 为准。
- **既有业务模块**：报销等现有业务代码继续维护兼容性、安全修复与数据可读性；设计已冻结其新增业务范围，逐步通过内部适配器接入。
- 未经验证的能力不在本文档中作为已交付能力陈述。

## 启动

前置条件：Python 3.13（仓库根 `.python-version`）、`uv`，依赖按 `pyproject.toml` / `uv.lock` 管理，不使用 `pip`。以下命令只把服务绑定在回环地址上，健康检查 `/health` 不访问数据库。

```bash
AJAIMGR_INTERNAL_TOKEN=placeholder-token uv run --no-sync uvicorn app.api.main:app --host 127.0.0.1 --port 8000
```

另开终端确认响应：

```bash
curl -s http://127.0.0.1:8000/health
# {"status":"ok"}
```

`AJAIMGR_INTERNAL_TOKEN` 是受保护端点使用的内部共享令牌环境变量；未配置时受保护端点返回 503。上面的值是占位示例，实际部署由环境注入。

## 自检

```bash
uv run --no-sync python -m unittest discover -s tests -p 'test_check_privacy.py' -v   # 隐私扫描器单元测试
uv run --no-sync python scripts/check_privacy.py --ci                                 # 隐私与凭据扫描（文件与历史）
uv run --no-sync pytest app/tests -q -o addopts=""                                    # 全量应用测试（隔离测试库）
```

全量应用测试必须在隔离测试库上经 `flock` 串行执行，并通过 `AJAIMGR_TEST_DB_URL` 指定测试库，不得触碰开发或生产库；本地环境细节只记录在不入库的 `local_info.md`。完整工程硬红线见 [AGENTS.md](AGENTS.md)。

## 文档索引

- [docs/HUB_EVOLUTION_DESIGN.md](docs/HUB_EVOLUTION_DESIGN.md) — 目标架构与演进设计
- [docs/HUB_EVOLUTION_TASKS.md](docs/HUB_EVOLUTION_TASKS.md) — 分阶段任务与验收
- [docs/PROJECT-CHARTER.md](docs/PROJECT-CHARTER.md) — 项目章程
- [docs/DEPLOYMENT-REQUIREMENTS.md](docs/DEPLOYMENT-REQUIREMENTS.md) — 部署要求
- [docs/architecture/](docs/architecture/) — 架构决策、状态机与契约
- [docs/contracts/](docs/contracts/) — 契约 Schema 与 fixtures
- [docs/archive/](docs/archive/) — 历史归档（含实施历史、交接摘要）
- [docs/research/](docs/research/) — 调研与历史证据

## 目录结构

```
app/        领域代码（api/identity/tasks/governance/intake/expense/workflow/
            documents/integrations/audit/runtime/security/export/db/core 等）
app/tests/  pytest 测试套件
tests/      隐私扫描器单元测试
migrations/ Alembic 迁移
ops/        备份与恢复等运维工具
docs/       架构、契约、部署要求与历史归档
scripts/    隐私检查等辅助脚本
```

## 隐私与本地信息

公开仓库不保存任何可识别本机或个人的信息（用户名、主机名 / SSH 别名、绝对家目录、内网或公网 IP、代理地址、凭据、真实账号标识）。环境细节写入本地 `local_info.md`（已忽略，不入库）；仓库内一律使用 `<repo-root>`、`<test-host>`、`<test-host-venv>` 等占位符。CI 的 `privacy-scan` 会扫描文件、提交消息与历史；`Privacy Audit` 工作流每周及手动审计 Issue / PR 文本。

## 许可

规则包的规则文本、模板与辅助脚本已从本仓库移除；其原始材料及仍留存的部分按 [LICENSE.txt](LICENSE.txt)（MIT）提供。产品代码的授权范围由项目所有者另行明确。
