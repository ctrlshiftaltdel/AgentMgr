"""Nextcloud 能力目录生成、一致性校验与 ``mcp_guide`` 抽查（Issue #111）。

能力命名（ADR-011 §3.3，已由所有者确认）

* 一个上游工具一个能力 ``nextcloud.<module>.<operation>@<上游版本>``，
  ``module`` / ``operation`` 来自离线静态映射（
  :mod:`app.governance.nextcloud_tool_map`），**不从工具名推断**（反例：
  ``people`` 模块唯一工具是 ``users_search``）；
* 版本段是上游应用自身的版本（``initialize.serverInfo.version``），
  来源记 ``upstream_self_reported``；版本不匹配既有能力模式即拒绝；
* 入参带 ``confirm`` 的工具（``NormalizedTool.has_confirm``）另生成
  ``nextcloud.<module>.<operation>.preview@<上游版本>``（无门禁读类）；
  ``operation == "read"`` 的工具不生成 preview（上游 ``confirm`` 位只
  出现在写操作上，W3-38 §3.3）；
* ``grantAnyOf`` 工具**不拆成多个能力名**（所有者确认，Epic #106
  确认表第 9 项）：能力取定义的单值 ``operation``；实际消费的授权键
  由 :func:`resolve_consumed_grant_keys` 按入参解析，供 #113 写审计
  元数据（ADR-011 §3.3 第 5 条、§3.10 第 4 条）。

一致性校验（映射三件套的第 2 件；ADR-011 §3.3 第 5 条）

上游 ``tools/list`` 发布的每个工具都必须在静态映射内；映射里有但上游
未发布的工具不进目录；发现映射外工具即 fail closed（稳定错误码
``nextcloud_tool_unmapped``），绝不猜测。目录生成是纯函数：输入是
#109 适配器 ``list_tools`` 的结果与 ``handshake_info`` 得到的上游版本，
本模块不发任何网络请求。
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from app.governance.nextcloud_tool_map import (
    capability_operation,
    is_read_tool,
    tool_map,
)
from app.governance.policies import CAPABILITY_PATTERN
from app.integrations.nextcloud.normalize import NormalizedTool

__all__ = [
    "NEXTCLOUD_CONNECTOR_ID",
    "GateClass",
    "GuideConformanceReport",
    "NextcloudCapability",
    "NextcloudCatalog",
    "NextcloudCatalogError",
    "VERSION_SOURCE_OPERATOR_VERIFIED",
    "VERSION_SOURCE_UPSTREAM_SELF_REPORTED",
    "build_catalog",
    "capability_name",
    "check_guide_text",
    "gate_class_for_operation",
    "mapped_tool_names",
    "resolve_consumed_grant_keys",
    "verify_guide_text",
]

#: B2 服务的连接器标识（契约 §1；满足 policies.py 的 ``conn_*`` 冻结模式）。
NEXTCLOUD_CONNECTOR_ID = "conn_nextcloud_mcp"

#: 版本来源（沿用 runtime-adapter §2.1/§2.2 的语义，ADR-011 §3.3 第 2 条）。
VERSION_SOURCE_UPSTREAM_SELF_REPORTED = "upstream_self_reported"
VERSION_SOURCE_OPERATOR_VERIFIED = "operator_verified"

#: 上游版本必须是可以进能力名的语义化版本。
_UPSTREAM_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

#: ``mcp_guide`` 单工具文本里的模块/授权行（W3-38 §3.10 第 2 条）：
#: ``Module: Files (`files`). Grant operation: `read`.``（反引号内是字段值）
_GUIDE_LINE_PATTERN = re.compile(
    r"^Module:\s*.+?\s*\(\s*`(?P<module>[A-Za-z0-9_]+)`\s*\)\.\s+"
    r"Grant operation:\s*`(?P<operation>[A-Za-z0-9_.]+)`\s*\.?\s*$",
    re.MULTILINE,
)


class NextcloudCatalogError(Exception):
    """目录生成/校验失败的稳定错误码封装（fail closed，绝不猜测）。

    ``code`` 是稳定内部错误码（进审计）；``context`` 只含工具名、版本等
    非敏感计数；``__str__`` / ``__repr__`` 只输出错误码。
    """

    def __init__(self, code: str, *, context: Mapping[str, Any] | None = None) -> None:
        self.code = code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(code)

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        return f"NextcloudCatalogError({self.code!r})"


@dataclass(frozen=True)
class NextcloudCapability:
    """目录条目：能力标识与它的全部出处字段（ADR-011 §3.3）。"""

    capability: str
    tool_name: str
    module: str
    operation: str
    upstream_version: str
    version_source: str
    #: 上游 ``confirm`` 位（写操作的确认调用形态）。
    has_confirm: bool
    #: True 时本条是 ``*.preview`` 能力（同一工具的预览调用形态）。
    is_preview: bool
    #: 目录生成时间（调用方传入的观察时间，ISO-8601 UTC 字符串）。
    observed_at: str

    @property
    def is_read(self) -> bool:
        """读写分类。``operation`` 是能力名段，不能用来判断。"""
        return is_read_tool(self.tool_name)


@dataclass(frozen=True)
class NextcloudCatalog:
    """一次目录生成的不可变结果；条目按能力名排序（同一输入必然确定）。"""

    upstream_version: str
    version_source: str
    capabilities: tuple[NextcloudCapability, ...]
    #: 本目录对应的已发布上游工具名（原样透传给客户端的名字）。
    tool_names: tuple[str, ...]

    def capability_for_tool(self, tool_name: str) -> NextcloudCapability | None:
        """Return the main (non-preview) capability of a published tool."""
        for entry in self.capabilities:
            if entry.tool_name == tool_name and not entry.is_preview:
                return entry
        return None


def capability_name(
    module: str, operation: str, upstream_version: str, *, preview: bool = False
) -> str:
    """Build ``nextcloud.<module>.<operation>[.preview]@<上游版本>``.

    版本非语义化版本即 ``nextcloud_version_invalid``（上游版本来自
    ``initialize.serverInfo``，不是可猜测的自由文本）；拼出的名字不匹配
    既有冻结能力模式即 ``nextcloud_capability_invalid``（映射数据损坏时
    宁可拒绝也不发布错误能力名）。
    """
    name = f"nextcloud.{module}.{operation}" + (".preview" if preview else "")
    capability = f"{name}@{upstream_version}"
    if not _UPSTREAM_VERSION_PATTERN.fullmatch(upstream_version):
        raise NextcloudCatalogError(
            "nextcloud_version_invalid",
            context={"upstream_version_length": len(upstream_version)},
        )
    if not CAPABILITY_PATTERN.fullmatch(capability):
        raise NextcloudCatalogError(
            "nextcloud_capability_invalid",
            context={"capability_length": len(capability)},
        )
    return capability


def mapped_tool_names() -> tuple[str, ...]:
    """Return every tool name in the pinned static map (sorted)."""
    return tuple(sorted(tool_map()))


def build_catalog(
    tools: Sequence[NormalizedTool],
    upstream_version: str,
    *,
    observed_at: str,
    version_source: str = VERSION_SOURCE_UPSTREAM_SELF_REPORTED,
) -> NextcloudCatalog:
    """Build the capability catalog from already-fetched upstream facts.

    ``tools`` 是 #109 ``NextcloudMcpAdapter.list_tools`` 的结果；
    ``upstream_version`` 来自 ``handshake_info``（``serverInfo.version``）。
    纯函数：不发网络请求、不落库。

    * 上游发布了映射里没有的工具 → ``nextcloud_tool_unmapped``（fail
      closed，绝不猜测 module/operation——TH-32 的目录漂移防线）；
    * 映射里有但上游未发布的工具**不进目录**（权限透传：上游未发布即
      不可见，收窄不变式）；
    * 同名工具重复出现且字段不一致 → ``nextcloud_tool_duplicate``。
    """
    mapping = tool_map()
    seen: dict[str, NormalizedTool] = {}
    for tool in tools:
        previous = seen.get(tool.name)
        if previous is not None:
            if previous.to_dict() != tool.to_dict():
                raise NextcloudCatalogError(
                    "nextcloud_tool_duplicate",
                    context={"tool_name_length": len(tool.name)},
                )
            continue
        seen[tool.name] = tool

    entries: list[NextcloudCapability] = []
    tool_names: list[str] = []
    for name in sorted(seen):
        mapped = mapping.get(name)
        if mapped is None:
            # 上游发布了映射里没有的工具：fail closed（稳定错误码），不得
            # 从工具名猜测模块（ADR-011 §3.3；TH-32）。
            raise NextcloudCatalogError(
                "nextcloud_tool_unmapped",
                context={"tool_name_length": len(name)},
            )
        module, operation, _grant_any_of = mapped
        operation = capability_operation(name, operation)
        tool_names.append(name)
        has_confirm = seen[name].has_confirm
        entries.append(
            NextcloudCapability(
                capability=capability_name(module, operation, upstream_version),
                tool_name=name,
                module=module,
                operation=operation,
                upstream_version=upstream_version,
                version_source=version_source,
                has_confirm=has_confirm,
                is_preview=False,
                observed_at=observed_at,
            )
        )
        if has_confirm and not is_read_tool(name):
            entries.append(
                NextcloudCapability(
                    capability=capability_name(
                        module, operation, upstream_version, preview=True
                    ),
                    tool_name=name,
                    module=module,
                    operation=operation,
                    upstream_version=upstream_version,
                    version_source=version_source,
                    has_confirm=has_confirm,
                    is_preview=True,
                    observed_at=observed_at,
                )
            )
    entries.sort(key=lambda entry: entry.capability)
    return NextcloudCatalog(
        upstream_version=upstream_version,
        version_source=version_source,
        capabilities=tuple(entries),
        tool_names=tuple(tool_names),
    )


#: 门禁类别（ADR-011 §4 初始门禁默认表；``GateClass`` 是稳定字面量集合）。
GateClass = str


def gate_class_for_operation(operation: str) -> GateClass:
    """Map a mapped operation to the initial gate class of ADR-011 §4.

    * ``read`` → ``"read"``（无人工门禁）；
    * ``delete`` / ``share`` / ``link`` / ``send`` → ``"approval"``
      （确认+审批双门禁；上游也要求 ``confirm`` 时按 §3.5 组合）；
    * 其余写操作 → ``"confirm"``。
    """
    if operation == "read":
        return "read"
    if operation in ("delete", "share", "link", "send"):
        return "approval"
    return "confirm"


#: ``files_share`` / ``files_unshare`` 的 ``with`` 参数值：``"link"`` 表示
#: 公开链接形态（上游 ``ShareWriter``：``with: "link"`` → 链接分享；
#: ``user:<uid>`` / ``group:<gid>`` → 人/组分享）。
_LINK_WITH_VALUE = "link"

#: 多备选 ``grantAnyOf`` 工具的按入参解析规则（工具名 → 解析函数的输入键）。
#: 只有 ``files_share`` / ``files_unshare`` 有多于一个备选（所有者确认的
#: 解析规则：人/组 → ``files.share``，链接 → ``files.link``）；其余
#: ``grantAnyOf`` 工具都是单一敏感读备选，无需入参即可判定。
_WITH_PARAM = "with"


def resolve_consumed_grant_keys(tool_name: str, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Resolve the grant key(s) a call actually consumes (ADR-011 §3.3 第 5 条).

    * 无 ``grantAnyOf`` 的工具：恒 ``<module>.<operation>``；
    * 单一备选的敏感读（``mail_read_message`` → ``mail.messages`` 等）：
      该备选即消费键（上游按此键门禁，与入参无关）；
    * ``files_share`` / ``files_unshare``（两个备选）：``with == "link"``
      → ``<module>.link``，否则 ``<module>.share``（上游 ``ShareWriter``
      / ``ShareRemover`` 的语义：``with: "link"`` 是链接形态）；
    * 其它多备选工具：没有已确认的解析规则 → ``nextcloud_grant_ambiguous``
      fail closed（显式拒绝而不是猜测，供升级复核时补充规则）。

    返回值供 #113 写入审计元数据（ADR-011 §3.10 第 4 条）；本函数不做
    任何授权判断，收窄不变式仍由上游授权兜底。
    """
    mapping = tool_map()
    mapped = mapping.get(tool_name)
    if mapped is None:
        raise NextcloudCatalogError(
            "nextcloud_tool_unmapped", context={"tool_name_length": len(tool_name)}
        )
    module, operation, grant_any_of = mapped
    if not grant_any_of or len(grant_any_of) == 1:
        alternatives = grant_any_of or (operation,)
        return tuple(sorted(module + "." + alt for alt in alternatives))
    if tool_name in ("files_share", "files_unshare"):
        with_value = arguments.get(_WITH_PARAM)
        if isinstance(with_value, str) and with_value.strip() == _LINK_WITH_VALUE:
            return (module + ".link",)
        return (module + ".share",)
    raise NextcloudCatalogError(
        "nextcloud_grant_ambiguous", context={"tool_name_length": len(tool_name)}
    )


@dataclass(frozen=True)
class GuideConformanceReport:
    """一次 ``mcp_guide`` 抽查的核对结果（映射三件套的第 3 件）。"""

    tool_name: str
    expected_module: str
    expected_operation: str
    found_module: str | None
    found_operation: str | None
    #: False = guide 行缺失或与映射不一致（升级复核必须处理）。
    consistent: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "expected_module": self.expected_module,
            "expected_operation": self.expected_operation,
            "found_module": self.found_module,
            "found_operation": self.found_operation,
            "consistent": self.consistent,
        }


def check_guide_text(tool_name: str, guide_text: str) -> GuideConformanceReport:
    """Compare one tool's ``mcp_guide`` text against the static map.

    ``guide_text`` 是 ``mcp_guide {tool: <name>}`` 的文本结果（W3-38 §3.10：
    第 7 行形如 ``Module: Files (`files`). Grant operation: `read`.``）。
    解析**失败或缺失**按不一致处理（fail closed），不猜测；不一致只报告、
    不改映射（升级复核的人类决定项）。
    """
    mapping = tool_map()
    mapped = mapping.get(tool_name)
    if mapped is None:
        raise NextcloudCatalogError(
            "nextcloud_tool_unmapped", context={"tool_name_length": len(tool_name)}
        )
    expected_module, expected_operation, _grant_any_of = mapped
    found_module: str | None = None
    found_operation: str | None = None
    for match in _GUIDE_LINE_PATTERN.finditer(guide_text):
        found_module = match.group("module")
        found_operation = match.group("operation")
        break
    consistent = (
        found_module == expected_module and found_operation == expected_operation
    )
    return GuideConformanceReport(
        tool_name=tool_name,
        expected_module=expected_module,
        expected_operation=expected_operation,
        found_module=found_module,
        found_operation=found_operation,
        consistent=consistent,
    )


def verify_guide_text(
    tool_name: str, guide_text: str
) -> GuideConformanceReport:
    """Spot-check entry point; identical to :func:`check_guide_text`.

    保留独立名字是为了让升级复核脚本与运维核对（契约 §1 的「三件套」第 3
    件）有一个语义化的调用入口；不一致时**返回** ``consistent=False`` 的
    报告而不是抛错，由调用方决定是否阻断升级。
    """
    return check_guide_text(tool_name, guide_text)
