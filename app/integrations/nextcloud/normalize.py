"""上游响应的归一化形状：工具条目、调用结果、握手信息、身份回验。

归一化原则（Issue #109、ADR-011 §3.3 第 5 条）：``tools/list`` 条目只做
**确定性**归一化（实测顶层键恰为 ``annotations`` / ``description`` /
``inputSchema`` / ``name`` / ``title`` 5 个，W3-38 §3.3）；**不从工具名推断**
``module`` / ``operation``——上游不暴露这两个字段，能力映射由 #111 的离线
静态表负责。任何必需字段缺失或类型不符都按 ``upstream_bad_response``
fail closed。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "HandshakeInfo",
    "IdentityVerification",
    "NormalizedTool",
    "ToolCallOutcome",
]

#: ``server/discover`` 结果 ``_meta`` 里携带上游 serverInfo 的键
#: （W3-38 §3.3 / §3.4：与 ``initialize.serverInfo`` 的 name/version 一致）。
DISCOVER_SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"


@dataclass(frozen=True)
class NormalizedTool:
    """``tools/list`` 条目的确定性归一化形状。

    * ``input_schema`` / ``annotations`` 是上游原样值（浅拷贝；调用方不得
      就地修改后复用）。
    * ``has_confirm`` / ``has_plan_state``：入参 ``properties`` 是否含
      ``confirm`` / ``plan_state``（实测：58 个非 read 工具全部带 ``confirm``
      且永不 required；27 个工具带 ``plan_state``，W3-38 §3.3）。
    * :meth:`to_dict` 固定键序，同一输入重复调用输出逐字节确定。
    """

    name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any]
    has_confirm: bool
    has_plan_state: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "input_schema": self.input_schema,
            "annotations": self.annotations,
            "has_confirm": self.has_confirm,
            "has_plan_state": self.has_plan_state,
        }


def parse_tool_entry(entry: Any) -> NormalizedTool:
    """把一个上游 ``tools/list`` 条目归一化；必需字段缺失即 fail closed。

    ``name`` / ``inputSchema`` 是必需（缺失或类型不符 → ``ValueError``，由
    调用方包装为 ``upstream_bad_response``）；``title`` / ``description`` /
    ``annotations`` 缺失时如实给缺省值（空串 / 空映射），不虚构上游没有的
    信息。
    """
    if not isinstance(entry, dict):
        raise ValueError("tool_entry_not_a_mapping")
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("tool_name_missing")
    input_schema = entry.get("inputSchema")
    if not isinstance(input_schema, dict):
        raise ValueError("tool_input_schema_missing")
    title = entry.get("title")
    description = entry.get("description")
    annotations = entry.get("annotations")
    properties = input_schema.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    return NormalizedTool(
        name=name,
        title=title if isinstance(title, str) else "",
        description=description if isinstance(description, str) else "",
        input_schema=dict(input_schema),
        annotations=dict(annotations) if isinstance(annotations, dict) else {},
        has_confirm="confirm" in properties,
        has_plan_state="plan_state" in properties,
    )


@dataclass(frozen=True)
class ToolCallOutcome:
    """``tools/call`` 的归一化结果（原样转发 + 明确的成功 / 失败标记）。

    上游把业务拒绝表达为 HTTP 200 + ``result.isError=true`` 或 JSON-RPC
    ``error``（W3-38 §3.7）——两者都必须被识别为失败（``is_error=True``），
    绝不当作成功：

    * ``error_kind="tool_error"``：结果层 ``isError=true``；上游业务文案在
      ``content`` 里（它是 MCP 响应的一部分，供 #112 带内转发——不进日志）；
    * ``error_kind="jsonrpc_error"``：JSON-RPC ``error`` 对象；``jsonrpc_code``
      / ``jsonrpc_message`` 是上游错误码与文案（如 -32602 "Unknown tool"）。
    """

    is_error: bool
    error_kind: str | None = None
    jsonrpc_code: int | None = None
    jsonrpc_message: str | None = None
    content: tuple[dict[str, Any], ...] = ()
    structured_content: dict[str, Any] | None = None


@dataclass(frozen=True)
class HandshakeInfo:
    """``initialize`` 握手信息 + ``server/discover`` 的版本交叉核对。

    版本可观测来源有两处（W3-38 §3.3）：``initialize.serverInfo.version`` 与
    ``server/discover`` 结果 ``_meta`` 里的 serverInfo；``tools/list`` 条目不带
    版本。两处不一致时**如实报告**（两个值都给出，``versions_consistent=False``），
    不猜测哪一方权威。
    """

    protocol_version: str
    server_info: dict[str, Any]
    discover_server_info: dict[str, Any] | None
    versions_consistent: bool


@dataclass(frozen=True)
class IdentityVerification:
    """身份回验结果：uid + 回验时间（不含凭据、不含凭据的任何派生）。"""

    uid: str
    verified_at: float
    from_cache: bool = field(default=False)
