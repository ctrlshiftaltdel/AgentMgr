# AGENTS.md — 工程指南

本文件是开发者与开发 Agent 的权威入口。每次接手先读本文件，再读 [docs/HUB_EVOLUTION_DESIGN.md](docs/HUB_EVOLUTION_DESIGN.md)（目标架构）与 [docs/HUB_EVOLUTION_TASKS.md](docs/HUB_EVOLUTION_TASKS.md)（分阶段任务与验收）。GitHub Issues / PRs、仓库文件、Git 提交和当前 head 的真实检查结果构成持久事实来源；聊天记忆不得代替可核验记录。

## 1. 适用范围与必读

- 本指南适用于本仓库中的一切开发、测试、评审与交付活动；人类开发者与开发 Agent 遵循同一套工程纪律，自主规划实现路径，同时保留工程质量、安全与可追溯性。
- 先读 [docs/HUB_EVOLUTION_DESIGN.md](docs/HUB_EVOLUTION_DESIGN.md) 了解产品目标架构与边界，再读 [docs/HUB_EVOLUTION_TASKS.md](docs/HUB_EVOLUTION_TASKS.md) 了解分阶段任务、依赖与验收方式。
- 退出旧的编排框架不改变产品运行时的治理、审批与审计。

## 2. 工程硬红线

以下 5 条为不可协商的硬性约束，任何任务不得违反或绕过：

1. 全量测试必须在隔离测试库上经 `flock` 串行执行，不触碰开发/生产库；
2. 固定 Python 3.13 与 `uv run --no-sync`（禁止 `pip`，改动 `pyproject.toml` / `uv.lock` 独占执行）；
3. Alembic 迁移须验证 `upgrade / downgrade / upgrade` 可回滚，运行期与 DDL 角色分离；
4. 严格遵守 `scripts/check_privacy.py` 隐私与脱敏红线；
5. 高风险变更（新依赖、权限/安全模型、凭据、数据删除/迁移、不可逆或公开行为变化）须经人工确认。

## 3. 规划与协作

- 每个任务从最新 `main` 创建专属分支，一个任务对应一个 Issue、一个 PR；PR 标题与正文须明确关联 Issue。
- 尽早开 Draft PR，便于跟踪与评审；交回前将分支更新到最新 `main` 并重新运行验证。
- 禁止直推或强推 `main`。合并前建议由更高智能的 AI 审查，不硬性禁止批准或合并自己的 PR。
- PR 须在当前 head SHA 上通过 `app-tests` 与 `privacy-scan` 检查，并经项目所有者或其授权的维护者确认后合并；head 有任何变化，旧的检查结论失效，须重新验证。
- 只改任务允许的路径，不扩大范围、不顺手重构；路径冲突、依赖未满足或契约出现实质偏差时停下与项目所有者确认。
- 新依赖、权限/安全模型变更、凭据处理、分支保护 / Ruleset 变更、数据删除/迁移、不可逆或公开行为变化须经项目所有者确认。

## 4. 验证与证据

- 结论必须由真实命令和当前提交支持；不得伪造测试、审查或产物，不得通过删测试、弱化断言或跳过用例取得通过。
- 测试、迁移与集成验证命令连同退出码写入 PR 与交付说明；未运行的验证不得声称通过。
- 新增数据库迁移须与功能代码同 PR 交付，并验证可回滚（见 §2 硬红线 3）。已发布迁移的语义不得被后续对活动代码的编辑追溯改写。
- 文档中写出的命令须按原文实际运行过；未验证或跑不通的命令不要写。

## 5. 交付与合并

- PR 正文写清目标与变更摘要、变更路径与范围、验收标准对照、验证证据（命令、退出码、head SHA）、风险与回退说明。
- 合并前确认全部门禁通过，且结论对应当前 head SHA；合并后按需在默认分支复查。
- 交付物必须推送到远端分支，未推送的产物不能作为跨会话证据。

## 6. 自检命令

```bash
uv run --no-sync python -m unittest discover -s tests -p 'test_check_privacy.py' -v   # 隐私扫描器单元测试
uv run --no-sync python scripts/check_privacy.py --ci                                 # 隐私与凭据扫描（文件与历史）
uv run --no-sync pytest app/tests -q -o addopts=""   # 全量应用测试（隔离测试库，经 flock 串行）
```

全量应用测试须通过 `AJAIMGR_TEST_DB_URL` 指向隔离测试库，不触碰开发/生产库；本地环境细节只记录在本地 `local_info.md`（不入库）。

## 7. 秘密与项目内容

禁止提交密钥、访问令牌、`.env`、个人路径、真实用户私密数据或敏感日志。**不得提交可识别本机或个人的信息**：个人用户名、主机名 / SSH 别名、绝对家目录、内网或公网 IP、本地代理地址、真实账号标识。环境细节只放本地 `local_info.md`（不入库），仓库内一律使用 `<repo-root>`、`<test-host>`、`<test-host-venv>` 等占位符；提交消息、Issue、PR 与评论同样适用。隐私检查（`scripts/check_privacy.py`）必须通过。通用规则不得覆盖项目所有者明确的内容许可证、数据使用和安全限制。
