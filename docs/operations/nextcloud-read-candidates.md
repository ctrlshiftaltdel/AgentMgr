# Nextcloud 文件只读能力的离线目录核对（#223）

维护者把一份离线整理的工具清单交给核对程序，得到三项只读工具的候选清单。程序只做预检。候选清单不代表已注册、已授权或已发布。

衔接 #171。#171 的在线接力和 #117 的生产切换不在本变更中，仍需独立验收。

## 边界

- 不访问网络和数据库，不读取凭据，不调用任何工具。
- 不改变 B2 网关、策略和 Hub 目录的现有行为。
- 输入只能使用脱敏或合成内容。不得放入凭据、用户数据、账号、主机名或内网地址。`mcp_guide` 文本入库或分享前须人工检查。
- 输出只含工具名、能力标识、版本、摘要和计数。原始描述、Schema、Guide 文本和文件路径不会输出。

## 候选工具

| 用途 | Hub 名 | 上游名 |
| --- | --- | --- |
| 文件列表 | `nextcloud.files.list` | `files_list` |
| 目录树 | `nextcloud.files.tree` | `files_tree` |
| 文件搜索 | `nextcloud.files.search` | `files_search` |

上游版本固定为 `1.4.0`，映射版本固定为 `1.0.0`。

这三项与正文读取、图片、版本、分享、标签、评论等工具共用能力 `nextcloud.files.read@1.4.0`。现有 B2 策略按能力放行，无法只开放这三项。输出中的 `excluded_files_read_tools` 列出共用该能力的其它工具。这份列表取自 B2 静态映射，与输入清单无关，其中的工具不一定出现在上游发布的清单里。这个字段只说明它们不是候选，程序不会关闭它们。

## 输入

输入是一个 UTF-8 JSON 文件，上限 4 MiB，顶层只有以下字段。

| 字段 | 内容 |
| --- | --- |
| `schema_version` | `1` |
| `upstream_version` | 整理清单时记录的上游版本 |
| `tools` | `tools/list` 条目，只允许 `name`、`title`、`description`、`inputSchema`、`annotations` |
| `guides` | 以上游工具名为键的 `mcp_guide` 文本，三项候选必须齐全 |
| `mappings` | 三条记录，各含 `hub_tool_name`、`upstream_tool_name`、`mapping_version` |

`tools` 可以是完整清单。清单中任何一个工具不在 B2 静态映射内，整份输入都会被拒绝。

## 使用

程序入口是模块 `app.governance.nextcloud_read_candidates`，按项目约定经 `uv run --no-sync` 以模块方式启动。必填参数是输入文件路径，可选参数 `--baseline` 后接基线文件路径。完整命令尚未实际运行，验证后再写入本文。

成功时退出码为 0，标准输出是候选清单。拒绝时退出码为 2，标准错误只有一个错误码，不产出部分清单。

首次核对没有基线，结果中的 `baseline_status` 为 `not_provided`。维护者人工检查后可保存这份输出。以后用 `--baseline` 传入它，版本、摘要算法、双名、能力标识或任一候选摘要变化都会被拒绝。两个 `excluded_` 字段不参与比对。`excluded_tool_count` 随输入清单变化。清单里有哪些其它工具取决于账号授权，不影响候选。`excluded_files_read_tools` 取自静态映射，不反映输入内容。基线文件由维护者保管，程序无法判断它是否经过审批。

三项候选的 Guide 模块权限行完全相同，仅靠这一行无法确认某段 Guide 属于哪个工具。维护者须另行核对每段文本的来源。

## 摘要

每项 `contract_digest` 是 SHA-256，输入先按 RFC 8785 规范化。摘要覆盖上游版本、映射版本、双名、`module`、`operation`、能力标识、归一化后的工具条目（名称、标题、描述、`inputSchema`、`annotations` 以及是否带 `confirm`、`plan_state`）和 Guide 全文。

该摘要只用于离线比对。它与 Hub 目录的 `tool_contract_hash` 算法输入不同，不能用于发布。

## 拒绝原因

除 `nextcloud_tool_unmapped` 外，错误码都以 `nextcloud_read_` 开头。

| 错误码后缀 | 含义 |
| --- | --- |
| `input_invalid` | 文件读不出、JSON 键重复、字段缺失、多余或类型错误（含 `inputSchema.properties` 不是对象） |
| `upstream_version_mismatch` | 上游版本与静态映射不同 |
| `tool_duplicate`、`tool_missing` | 工具名重复，或缺少候选工具 |
| `mapping_invalid`、`mapping_ambiguous`、`mapping_version_mismatch` | 双名不在固定表内或缺失，一名对应多条记录，映射版本不符 |
| `guide_unverified`、`guide_mismatch`、`guide_ambiguous` | Guide 缺失、与静态映射不符，或含多行模块声明 |
| `not_read_only` | 候选工具缺少 `readOnlyHint: true`，`destructiveHint` 存在且不是布尔值 `false`，或带 `confirm`、`plan_state` |
| `baseline_invalid`、`contract_changed` | 基线格式错误，或与本次结果不一致 |

## 尚待验收

- 专项测试在 `app/tests/governance/test_nextcloud_read_candidates.py`。单独运行时需要加 `--noconftest`，否则根 `conftest.py` 会连接测试库。
- 未用真实上游核对这三项的 `tools/list` 条目和 Guide。程序只能检查输入内容，无法证明输入来自哪个上游。
- Hub 侧尚无这三项的注册和发布。
- 按工具名限制 B2 的读取范围尚未实现。
- Hub 接力校验要求步骤动作名等于上游名，而提案写入 Hub 名。双名不同时的接力须在 #171 解决。
- 在线重认证、ACL、撤权和端到端行为属于 #171。防绕行与生产切换属于 #117。
