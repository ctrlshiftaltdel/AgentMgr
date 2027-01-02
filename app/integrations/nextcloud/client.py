"""Nextcloud MCP 上游适配器：透传凭据的 JSON-RPC 客户端。

只做协议与传输，**不含任何治理判断**（治理在 #112 的 B2 面）。上游是
「MCP for Cloud」1.4.0 的 Streamable HTTP 端点（JSON 模式）；上游事实
全部出自 ``docs/research/W3-38-nextcloud-mcp-spike.md``（下称 W3-38）
与修订后的 ADR-011。

选择直接用 HTTP（httpx）而非 ``mcp`` SDK 的理由：请求头白名单、逐请求
凭据透传、响应体量上限与「业务拒绝（HTTP 200 + isError / JSON-RPC
error）必须识别为失败」这些契约都要求对请求与响应做逐字节控制；SDK 的
会话层无法精确约束这些面。上游形状已在实测中冻结（W3-38 §3.4：裸
JSON-RPC ``POST`` 均 200、无会话 id、服务器无状态），直接 HTTP 不引入
协议兼容风险，也不新增依赖。

身份回验路径（ADR-011 §3.1 第 2 条，所有者已确认统一路径）：两类凭据
统一用一次轻量 MCP 调用取 uid。本实现选 ``initialize``（而非 95 字节的
``mcp_status``）：``initialize`` 是 MCP 协议核心方法，对任何通过认证的
客户端都可用，不依赖上游应用层对某个工具的发布策略（``mcp_status`` 属
应用层工具，上游升级可改变其发布）；响应头 ``X-User-Id`` 同样携带 uid
（Nextcloud 核心为已认证响应统一附加，W3-38 §3.2——核心行为而非上游
应用契约，缺失必须按失败处理）。成本是 1428 字节（W3-38 补测.2），在
体量预算内；回验结果另有 30 秒进程内缓存（:mod:`.recheck_cache`）。

成功判据是**解析 MCP 结果层**：HTTP 200 + ``protocolVersion`` 匹配 +
无 JSON-RPC error + ``X-User-Id`` 非空；只看 HTTP 状态码会把上游的
业务拒绝误判成功（W3-38 §3.7）。任何其它结果（401 及其 ``WWW-Authenticate``
挑战、403、5xx、超时、畸形响应、响应头缺失）都 fail closed 映射为稳定
错误码；回验失败不重试。
"""

from __future__ import annotations

import itertools
import json
import time
from collections.abc import Awaitable, Callable
from typing import Any

from app.integrations.nextcloud.config import NextcloudAdapterConfig
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError
from app.integrations.nextcloud.normalize import (
    DISCOVER_SERVER_INFO_META_KEY,
    HandshakeInfo,
    IdentityVerification,
    NormalizedTool,
    ToolCallOutcome,
    parse_tool_entry,
)
from app.integrations.nextcloud.recheck_cache import RecheckCache
from app.integrations.nextcloud.transport import UpstreamResponse, UpstreamTransport

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "NextcloudMcpAdapter",
]

#: 本适配器声明的 MCP 协议版本（W3-38 §2 / §3.4：实测协商版本；上游
#: ``server/discover`` 报告的支持列表含此版本）。响应版本不一致即
#: ``upstream_protocol_version_mismatch`` fail closed。
MCP_PROTOCOL_VERSION = "2025-06-18"

#: 客户端标识（非秘密；上游 ``initialize`` 要求 clientInfo）。
_CLIENT_INFO = {"name": "agentmgr-nextcloud-adapter", "version": "1.0.0"}


class NextcloudMcpAdapter:
    """透传凭据的 Nextcloud MCP 上游客户端。

    每个公开方法都按实测请求序列工作：``initialize`` → ``notifications/
    initialized``（202 空 body）→ 实际请求。上游无会话状态（无
    ``Mcp-Session-Id``，W3-38 §2），适配器不维护会话，只在单次方法调用内
    按协议先握手——与实测形态一致，也不依赖未实测的"跳过握手直发请求"
    行为。

    ``cache`` 可选（:class:`~.recheck_cache.RecheckCache`）；不传则每次
    回验都打上游。
    """

    def __init__(
        self,
        config: NextcloudAdapterConfig,
        *,
        transport: UpstreamTransport | None = None,
        cache: RecheckCache | None = None,
    ) -> None:
        self._config = config
        self._transport = transport or UpstreamTransport(config)
        self._cache = cache
        self._ids = itertools.count(1)

    async def aclose(self) -> None:
        await self._transport.aclose()

    # ------------------------------------------------------------------
    # 公开接口
    # ------------------------------------------------------------------

    async def verify_identity(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        deadline: float | None = None,
    ) -> IdentityVerification:
        """用调用方带来的凭据向上游回验身份，返回 uid。

        成功判据（ADR-011 §3.1 第 2 条）：HTTP 200 + MCP 结果层无错误 +
        响应头 ``X-User-Id`` 非空。失败不重试；缓存命中（30 秒 TTL）不发
        请求；失败立即使该凭据的缓存条目失效。
        """
        if self._cache is not None:
            cached = self._cache.get(credentials)
            if cached is not None:
                return cached
        try:
            session = await self._open_session(
                credentials,
                client_addr=client_addr,
                forwarded_for=forwarded_for,
                deadline=deadline,
            )
            self._check_protocol_version(session["protocol_version"])
            uid = (session["response"].headers.get("x-user-id") or "").strip()
            if not uid:
                raise NextcloudUpstreamError(
                    "identity_header_missing",
                    status=session["response"].status,
                    detail="x_user_id_missing",
                )
        except Exception:
            if self._cache is not None:
                self._cache.invalidate(credentials)
            raise
        verification = IdentityVerification(uid=uid, verified_at=time.time())
        if self._cache is not None:
            self._cache.put(credentials, uid)
        return verification

    async def handshake_info(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        deadline: float | None = None,
    ) -> HandshakeInfo:
        """``initialize`` 握手信息 + ``server/discover`` 的版本交叉核对。

        ``serverInfo``（含上游版本）来自 ``initialize``；``_meta`` 里的
        serverInfo 来自 ``server/discover``（W3-38 §3.3 / §3.4）。两处版本
        不一致时如实报告（两个值都保留，``versions_consistent=False``），
        不猜测权威方。
        """
        session = await self._open_session(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        self._check_protocol_version(session["protocol_version"])
        discover_result = await self._rpc(
            "server/discover",
            {},
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=self._config.read_retries,
            deadline=deadline,
        )
        meta = discover_result.get("_meta")
        discover_server_info: dict[str, Any] | None = None
        if isinstance(meta, dict):
            raw = meta.get(DISCOVER_SERVER_INFO_META_KEY)
            if isinstance(raw, dict):
                discover_server_info = dict(raw)
        server_info = session["server_info"]
        versions_consistent = (
            discover_server_info is not None and discover_server_info == server_info
        )
        return HandshakeInfo(
            protocol_version=session["protocol_version"],
            server_info=server_info,
            discover_server_info=discover_server_info,
            versions_consistent=versions_consistent,
        )

    async def list_tools(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        deadline: float | None = None,
    ) -> list[NormalizedTool]:
        """上游 ``tools/list`` 的确定性归一化（同名重复调用结果确定）。

        不从工具名推断 ``module`` / ``operation``（上游不暴露这两个字段，
        W3-38 §3.3；映射由 #111 的离线静态表负责）。上游出现未预期的
        分页（``nextCursor``）时按 ``upstream_bad_response`` 拒绝——本期
        实测无分页（102 工具、无 ``nextCursor``），静默丢页会伪造目录。
        """
        await self._open_session(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        result = await self._rpc(
            "tools/list",
            {},
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=self._config.read_retries,
            deadline=deadline,
        )
        entries = result.get("tools")
        if not isinstance(entries, list):
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="tools_missing"
            )
        next_cursor = result.get("nextCursor")
        if next_cursor:
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="pagination_unsupported"
            )
        tools: list[NormalizedTool] = []
        for entry in entries:
            try:
                tools.append(parse_tool_entry(entry))
            except ValueError as exc:
                raise NextcloudUpstreamError(
                    "upstream_bad_response", detail=str(exc)
                ) from exc
        return tools

    async def tool_guide(
        self,
        tool: str,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        deadline: float | None = None,
    ) -> ToolCallOutcome:
        """上游 ``mcp_guide`` 的单工具结果（供 #111 抽查 ``Grant operation``）。

        只提供单工具形态（``{"tool": <name>}``，W3-38 §3.6：单工具响应约
        12 KB）；无参全量 guide 实测约 108 KB，属大响应面，不在此暴露。
        """
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool_name_required")
        return await self.call_tool(
            "mcp_guide",
            {"tool": tool},
            credentials,
            readonly=True,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        credentials: NextcloudCredentials,
        *,
        readonly: bool = False,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        pre_send_check: Callable[[], Awaitable[None]] | None = None,
        deadline: float | None = None,
    ) -> ToolCallOutcome:
        """按原名转发工具调用，返回归一化结果（不做任何治理判断）。

        ``readonly`` 只影响重试：只读调用可按配置重试（**仅连接失败与
        503**；超时不重试，见 :mod:`~.transport`），写调用**永不**自动重试。
        业务拒绝（HTTP 200 + ``isError`` / JSON-RPC error）返回
        ``is_error=True`` 的结果，绝不当作成功。
        """
        if not isinstance(name, str) or not name:
            raise ValueError("tool_name_required")
        if not isinstance(arguments, dict):
            raise ValueError("tool_arguments_not_a_mapping")
        await self._open_session(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        if pre_send_check is not None:
            await pre_send_check()
        request_id, response = await self._send(
            "tools/call",
            {"name": name, "arguments": arguments},
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=self._config.read_retries if readonly else 0,
            deadline=deadline,
        )
        try:
            result = self._parse_result(response, request_id)
        except _JsonRpcErrorBubble as bubble:
            code, message = _jsonrpc_error_fields(bubble.error)
            return ToolCallOutcome(
                is_error=True,
                error_kind="jsonrpc_error",
                jsonrpc_code=code,
                jsonrpc_message=message,
            )
        is_error = result.get("isError") is True
        return ToolCallOutcome(
            is_error=is_error,
            error_kind="tool_error" if is_error else None,
            content=_content_blocks(result),
            structured_content=_structured_content(result),
        )

    # ------------------------------------------------------------------
    # 内部：握手与 JSON-RPC 往返
    # ------------------------------------------------------------------

    async def _send(
        self,
        method: str,
        params: dict[str, Any],
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None,
        forwarded_for: str | None,
        retries: int,
        with_protocol_version_header: bool = True,
        deadline: float | None = None,
    ) -> tuple[int | None, UpstreamResponse]:
        """发一个 JSON-RPC 请求（或通知），返回 (请求 id, 状态已核对的响应)。

        通知（``params is _NOTIFICATION``）没有 id，返回 ``None``。
        """
        request_id: int | None = None
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not _NOTIFICATION:
            request_id = next(self._ids)
            payload["id"] = request_id
            payload["params"] = params
        response = await self._transport.post_jsonrpc(
            payload,
            credentials,
            protocol_version=(
                MCP_PROTOCOL_VERSION if with_protocol_version_header else None
            ),
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=retries,
            deadline=deadline,
        )
        self._raise_for_status(response)
        return request_id, response

    async def _rpc(
        self,
        method: str,
        params: dict[str, Any],
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None,
        forwarded_for: str | None,
        retries: int,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        """JSON-RPC 请求 → ``result``；协议层的 ``error`` 视为上游失败。"""
        request_id, response = await self._send(
            method,
            params,
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=retries,
            with_protocol_version_header=True,
            deadline=deadline,
        )
        try:
            return self._parse_result(response, request_id)
        except _JsonRpcErrorBubble as bubble:
            code, _message = _jsonrpc_error_fields(bubble.error)
            raise NextcloudUpstreamError(
                "upstream_jsonrpc_error",
                status=response.status,
                detail=f"jsonrpc_code_{code}",
            ) from None

    async def _open_session(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None,
        forwarded_for: str | None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        """``initialize`` + ``notifications/initialized``，返回握手事实。

        所有公开方法的协议前置。``initialize`` 恒不重试——它是身份相关
        请求，回验失败不重试（ADR-011 §3.1 第 6 条）。
        """
        request_id, response = await self._send(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": _CLIENT_INFO,
            },
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=0,
            with_protocol_version_header=False,
            deadline=deadline,
        )
        try:
            result = self._parse_result(response, request_id)
        except _JsonRpcErrorBubble as bubble:
            code, _message = _jsonrpc_error_fields(bubble.error)
            raise NextcloudUpstreamError(
                "upstream_jsonrpc_error",
                status=response.status,
                detail=f"jsonrpc_code_{code}",
            ) from None
        protocol_version = result.get("protocolVersion")
        if not isinstance(protocol_version, str) or not protocol_version:
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="protocol_version_missing"
            )
        server_info = result.get("serverInfo")
        if not isinstance(server_info, dict):
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="server_info_missing"
            )
        await self._notify_initialized(
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            deadline=deadline,
        )
        return {
            "response": response,
            "protocol_version": protocol_version,
            "server_info": dict(server_info),
        }

    async def _notify_initialized(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None,
        forwarded_for: str | None,
        deadline: float | None = None,
    ) -> None:
        """``notifications/initialized``（实测 202 空 body，W3-38 §2）。

        通知没有请求 id，202 空 body 不做 JSON-RPC 解析。
        """
        _request_id, response = await self._send(
            "notifications/initialized",
            _NOTIFICATION,
            credentials,
            client_addr=client_addr,
            forwarded_for=forwarded_for,
            retries=0,
            with_protocol_version_header=True,
            deadline=deadline,
        )
        if response.status != 202:
            raise NextcloudUpstreamError(
                "upstream_unexpected_status",
                status=response.status,
                detail="initialized_notification",
            )

    def _check_protocol_version(self, protocol_version: str) -> None:
        if protocol_version != MCP_PROTOCOL_VERSION:
            raise NextcloudUpstreamError(
                "upstream_protocol_version_mismatch",
                detail="upstream_reported_other_version",
            )

    def _raise_for_status(self, response: UpstreamResponse) -> None:
        """非成功状态 → 稳定错误码；保留 401/403 的 ``WWW-Authenticate``。"""
        if response.status in (200, 202):
            return
        code = {
            401: "upstream_unauthorized",
            403: "upstream_forbidden",
            405: "upstream_method_not_allowed",
            406: "upstream_not_acceptable",
        }.get(response.status, "upstream_unexpected_status")
        raise NextcloudUpstreamError(
            code,
            status=response.status,
            detail=f"status_{response.status}",
            www_authenticate=response.www_authenticate,
        )

    def _parse_result(
        self, response: UpstreamResponse, request_id: int | None
    ) -> dict[str, Any]:
        """解析 JSON-RPC 响应体；畸形一律 ``upstream_bad_response``。

        ``id`` 必须与请求 id 严格一致（响应无法绑定到请求即不可判定，
        fail closed）；通知（``request_id=None``）不进本方法——202 空 body
        在调用点单独处理。返回 ``result``。JSON-RPC ``error`` 以
        :class:`_JsonRpcErrorBubble` 冒泡（``tools/call`` 的业务错误要归一化
        为 ``ToolCallOutcome``，其余调用点转为 ``upstream_jsonrpc_error``）。
        """
        try:
            payload = json.loads(response.body)
        except ValueError as exc:
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="body_not_json"
            ) from exc
        if not isinstance(payload, dict):
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="body_not_an_object"
            )
        if payload.get("jsonrpc") != "2.0":
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="jsonrpc_field_invalid"
            )
        if payload.get("id") != request_id:
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="response_id_mismatch"
            )
        if "error" in payload:
            error = payload["error"]
            raise _JsonRpcErrorBubble(error if isinstance(error, dict) else {})
        result = payload.get("result")
        if not isinstance(result, dict):
            raise NextcloudUpstreamError(
                "upstream_bad_response", detail="result_missing"
            )
        return result


class _JsonRpcErrorBubble(Exception):
    """``_parse_result`` 把 JSON-RPC ``error`` 冒泡给调用点的私有载体。"""

    def __init__(self, error: dict[str, Any]) -> None:
        self.error = error
        super().__init__("jsonrpc_error")


#: ``_send`` 的哨兵：通知（JSON-RPC 无 id 的请求）不携带 params。
_NOTIFICATION = object()


def _jsonrpc_error_fields(error: dict[str, Any]) -> tuple[int | None, str | None]:
    """取上游 JSON-RPC 错误码与文案；文案是业务内容，调用方不得写日志。"""
    code = error.get("code")
    message = error.get("message")
    code = code if isinstance(code, int) else None
    message = message if isinstance(message, str) else None
    return code, message


def _content_blocks(result: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    content = result.get("content")
    if not isinstance(content, list):
        return ()
    return tuple(dict(block) for block in content if isinstance(block, dict))


def _structured_content(result: dict[str, Any]) -> dict[str, Any] | None:
    structured = result.get("structuredContent")
    return dict(structured) if isinstance(structured, dict) else None
