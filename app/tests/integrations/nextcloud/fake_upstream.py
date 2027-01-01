"""进程内 ASGI 假上游：按 W3-38 实测形态构造的「MCP for Cloud」1.4.0 替身。

夹具依据（全部合成值，`synthetic` 前缀；不发起任何真实网络请求）：

* ``initialize`` → 200，``result`` 含 ``protocolVersion=2025-06-18`` 与
  ``serverInfo``；已认证响应带核心 ``X-User-Id`` 头（可配置缺失，覆盖
  "核心行为而非上游应用契约"分支）——W3-38 §2、§3.2、§3.4；
* ``notifications/initialized`` → 202 空 body——W3-38 §2；
* ``tools/list`` → 200，条目顶层键恰为 ``annotations`` / ``description``
  / ``inputSchema`` / ``name`` / ``title``；写工具带 ``confirm``（boolean、
  非 required）、部分带 ``plan_state``（string、非 required）——W3-38 §3.3；
* ``tools/call``：未知工具 → 200 + JSON-RPC ``-32602``；业务拒绝 → 200 +
  ``result.isError=true``；正常 → ``content`` + ``structuredContent``——
  W3-38 §3.7；
* 认证失败 → 401 空 body + RFC 9728 挑战（``error="invalid_token"`` 与
  ``resource_metadata``，补测.2 撤销后形态）；外域 ``Origin`` → 403 空
  body——W3-38 §3.1、§3.5、补测.2；
* ``server/discover`` → 200，``_meta`` 携带 serverInfo（可配置为不同版本，
  覆盖"两处版本不一致"分支）——W3-38 §3.4；
* 已认证响应可带 ``Set-Cookie``（补测.3：Bearer 请求的 MCP 响应带上游
  会话 cookie）；503 带 ``Retry-After``（源码语义 PolicyUnavailable，
  W3-38 §4）。
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

# --------------------------------------------------------------------------
# 合成常量（占位形态，不含任何真实值）
# --------------------------------------------------------------------------

#: 合成 Basic 凭据（``base64("synthetic-user:synthetic-password")``）。
SYNTHETIC_BASIC = "Basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3N3b3Jk"
#: 合成 Bearer 凭据（不透明串形态）。
SYNTHETIC_BEARER = "Bearer synthetic-access-token"
#: 401 挑战（W3-38 补测.2 撤销后形态：error + resource_metadata + scope）。
SYNTHETIC_CHALLENGE = (
    'Bearer error="invalid_token", '
    'resource_metadata="<nextcloud-url>/apps/mcp/.well-known/oauth-protected-resource", '
    'scope="mcp"'
)
#: 上游会话 cookie（合成值；适配器必须剥离，不得让它到达客户端）。
SYNTHETIC_SET_COOKIE = (
    "ocsynthetic=synthetic-cookie-value; Path=/; Secure; HttpOnly; SameSite=Lax"
)
#: X-User-Id 的合成 uid（登录名形态，小写）。
SYNTHETIC_UID = "synthetic-user"
#: serverInfo（W3-38 §2：name/version 形态）。
SYNTHETIC_SERVER_INFO = {"name": "mcp-for-cloud", "version": "1.4.0"}
#: server/discover 的 `_meta` serverInfo 键。
DISCOVER_META_KEY = "io.modelcontextprotocol/serverInfo"

MCP_PROTOCOL_VERSION = "2025-06-18"

# cache-key-material / 凭据泄漏断言用的"绝不应出现在输出中"的片段。
SECRET_FRAGMENTS = (
    "c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3N3b3Jk",
    "synthetic-access-token",
    "synthetic-cookie-value",
)


def _tool(name: str, *, confirm: bool = False, plan_state: bool = False, read_only: bool = True) -> dict[str, Any]:
    """构造一个 5 键形态的上游工具条目（W3-38 §3.3）。"""
    properties: dict[str, Any] = {"path": {"type": "string", "description": "synthetic"}}
    if confirm:
        properties["confirm"] = {"type": "boolean", "description": "synthetic confirm"}
    if plan_state:
        properties["plan_state"] = {"type": "string", "description": "synthetic plan_state"}
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if properties:
        schema["additionalProperties"] = False
    return {
        "name": name,
        "title": f"Synthetic {name}",
        "description": "synthetic tool description",
        "inputSchema": schema,
        "annotations": {
            "title": f"Synthetic {name}",
            "readOnlyHint": read_only,
            "destructiveHint": not read_only,
            "idempotentHint": read_only,
            "openWorldHint": False,
        },
    }


#: 默认工具面：只读、带 confirm 写、带 confirm + plan_state 写各一。
DEFAULT_TOOLS = [
    _tool("files_list", read_only=True),
    _tool("files_mkdir", confirm=True, read_only=False),
    _tool("files_share", confirm=True, plan_state=True, read_only=False),
]


def run(coro: Any) -> Any:
    """在独立事件循环里跑一个协程（测试不依赖任何 async pytest 插件）。"""
    return asyncio.run(coro)


#: 确认写入按上游 1.4.0 回执形状作答的工具；其余调用仍回 "synthetic ok"。
WRITE_RECEIPT_TOOLS = frozenset({"files_mkdir", "files_share"})


def write_receipt(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """合成的成功回执，字段与上游处理器的返回一致。"""
    path = arguments.get("path")
    if name == "files_mkdir":
        return {"path": path, "created": True, "created_paths": [path]}
    return {
        "action": "create",
        "changed": True,
        "shareId": "ocinternal:1",
        "path": path,
    }


class FakeUpstream:
    """「MCP for Cloud」1.4.0 的进程内 ASGI 替身。

    可配置行为（全部默认关闭/正常）：

    * ``user_id=None``：响应缺 ``X-User-Id``（核心行为缺失分支）；
    * ``send_set_cookie``：已认证响应带 ``Set-Cookie``；
    * ``force_status_by_method``：按 RPC 方法（或 ``"*"`` 匹配任意请求）逐
      请求弹出的强制状态码队列（405/406/503 等；503 附 ``Retry-After: 1``）；
    * ``sleep_seconds``：每请求延迟（配合小超时覆盖超时分支）；
    * ``corrupt``：畸形响应模式（非 JSON / 缺 result / 坏 jsonrpc 字段 /
      ``id_mismatch`` 响应 id 不匹配等）；
    * ``discover_server_info``：``server/discover`` 的 ``_meta`` serverInfo
      （可设为不同版本，覆盖"两处版本不一致"分支）；
    * ``tool_behaviors``：``tools/call`` 按 ``{"<name>": "is_error"|"jsonrpc_error"|...}``
      分派行为；
    * ``protocol_version``：``initialize`` 回报的协议版本（默认
      2025-06-18，可设为其它值覆盖"未知协议版本"分支）；
    * ``initialize_error``：``initialize`` 返回 JSON-RPC error；
    * ``paginate_tools``：``tools/list`` 结果带 ``nextCursor``（未预期的
      分页分支）；
    * ``oversize_body_bytes``：以固定大小的 body 覆盖体量上限分支。

    ``received`` 记录每个请求的 method/path/headers/body，供测试断言
    请求头白名单、无 ``Origin``、``X-Forwarded-For`` 追加与凭据透传。
    """

    def __init__(
        self,
        *,
        accepted_authorization: str = SYNTHETIC_BASIC,
        user_id: str | None = SYNTHETIC_UID,
        send_set_cookie: bool = False,
        force_status_by_method: dict[str, list[int]] | None = None,
        sleep_seconds: float = 0.0,
        corrupt: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        discover_server_info: dict[str, Any] | None = SYNTHETIC_SERVER_INFO,
        tool_behaviors: dict[str, str] | None = None,
        protocol_version: str = MCP_PROTOCOL_VERSION,
        initialize_error: bool = False,
        paginate_tools: bool = False,
        oversize_body_bytes: int = 0,
    ) -> None:
        self.accepted_authorization = accepted_authorization
        self.user_id = user_id
        self.send_set_cookie = send_set_cookie
        #: 按 RPC 方法（或 ``"*"`` 匹配任意请求）弹出的强制状态码队列。
        self.force_status_by_method = dict(force_status_by_method or {})
        self.sleep_seconds = sleep_seconds
        self.corrupt = corrupt
        self.tools = tools if tools is not None else DEFAULT_TOOLS
        self.discover_server_info = discover_server_info
        self.tool_behaviors = dict(tool_behaviors or {})
        self.protocol_version = protocol_version
        self.initialize_error = initialize_error
        self.paginate_tools = paginate_tools
        self.oversize_body_bytes = oversize_body_bytes
        self.received: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # ASGI 入口
    # ------------------------------------------------------------------

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        body = b""
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body += message.get("body", b"")
                if not message.get("more_body"):
                    break
            elif message["type"] == "http.disconnect":
                return
        headers = {
            name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in scope["headers"]
        }
        try:
            parsed_body = json.loads(body)
        except ValueError:
            parsed_body = None
        rpc_method = (
            parsed_body.get("method") if isinstance(parsed_body, dict) else None
        )
        self.received.append(
            {
                "method": scope["method"],
                "rpc_method": rpc_method,
                "path": scope["path"],
                "headers": headers,
                "body": body,
            }
        )
        status, response_headers, payload = self._route(scope["method"], headers, body)
        encoded = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in response_headers]
        await send({"type": "http.response.start", "status": status, "headers": encoded})
        await send({"type": "http.response.body", "body": payload})

    # ------------------------------------------------------------------
    # 路由
    # ------------------------------------------------------------------

    def _route(
        self, method: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if method != "POST":
            # W3-38 §2 / 附录：带 body 的 GET 被 405（空 body）拒绝。
            return 405, [("content-type", "application/json")], b""

        accept = headers.get("accept", "")
        if "application/json" not in accept:
            # Streamable HTTP 规范分支：Accept 不符 → 406。
            return 406, [("content-type", "application/json")], b""

        try:
            request = json.loads(body)
        except ValueError:
            request = {}
        rpc_method = request.get("method") if isinstance(request, dict) else None
        status_queue = self.force_status_by_method.get(rpc_method or "*")
        if status_queue is None:
            status_queue = self.force_status_by_method.get("*")
        if status_queue:
            status = status_queue.pop(0)
            extra: list[tuple[str, str]] = [("content-type", "application/json")]
            if status == 503:
                extra.append(("retry-after", "1"))
            return status, extra, b""

        if self.sleep_seconds:
            import time

            time.sleep(self.sleep_seconds)

        if headers.get("authorization") != self.accepted_authorization:
            # 401：空 body + RFC 9728 挑战 + 会话 cookie（W3-38 §3.1、补测.2/3）。
            response_headers = [
                ("www-authenticate", SYNTHETIC_CHALLENGE),
                ("set-cookie", SYNTHETIC_SET_COOKIE),
            ]
            return 401, response_headers, b""

        # 上游只校验 Origin（同源/无 Origin 放行、外域 403，W3-38 §3.5）；
        # 适配器必须不带 Origin，带了就按外域处理 → 403 空 body。
        if headers.get("origin"):
            return 403, [("content-type", "application/json")], b""

        if self.oversize_body_bytes:
            return 200, [("content-type", "application/json")], b"x" * self.oversize_body_bytes

        response_headers = [("content-type", "application/json")]
        if self.user_id is not None:
            response_headers.append(("x-user-id", self.user_id))
        if self.send_set_cookie:
            response_headers.append(("set-cookie", SYNTHETIC_SET_COOKIE))

        if not isinstance(request, dict):
            return 200, response_headers, b"not-json"
        rpc_id = request.get("id")

        if rpc_method == "notifications/initialized":
            return 202, response_headers, b""
        if rpc_method == "initialize":
            if self.initialize_error:
                error_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {"code": -32603, "message": "synthetic initialize error"},
                    }
                ).encode("utf-8")
                return 200, response_headers, error_body
            result: dict[str, Any] = {
                "protocolVersion": self.protocol_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": dict(SYNTHETIC_SERVER_INFO),
                "instructions": "synthetic instructions",
            }
            return self._result_response(rpc_id, result, response_headers)
        if rpc_method == "tools/list":
            listed: dict[str, Any] = {"tools": self.tools}
            if self.paginate_tools:
                listed["nextCursor"] = "synthetic-cursor"
            return self._result_response(rpc_id, listed, response_headers)
        if rpc_method == "server/discover":
            result = {
                "resultType": "complete",
                "supportedVersions": [MCP_PROTOCOL_VERSION],
                "capabilities": {},
                "_meta": {DISCOVER_META_KEY: self.discover_server_info},
            }
            return self._result_response(rpc_id, result, response_headers)
        if rpc_method == "tools/call":
            return self._tools_call(request, response_headers)
        return self._result_response(rpc_id, {"synthetic": True}, response_headers)

    def _tools_call(
        self, request: dict[str, Any], response_headers: list[tuple[str, str]]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        params = request.get("params") or {}
        name = params.get("name")
        behavior = self.tool_behaviors.get(name, "ok")
        if behavior == "jsonrpc_error":
            # 未知工具形态（W3-38 §3.7）：HTTP 200 + JSON-RPC -32602。
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": request.get("id"),
                    "error": {"code": -32602, "message": "Unknown tool"},
                }
            ).encode("utf-8")
            return 200, response_headers, body
        if behavior == "is_error":
            # 业务拒绝形态（W3-38 §3.7）：HTTP 200 + result.isError=true。
            result = {
                "isError": True,
                "content": [{"type": "text", "text": "synthetic business error"}],
            }
            return self._result_response(request.get("id"), result, response_headers)
        result = {
            "isError": False,
            "content": [{"type": "text", "text": "synthetic ok"}],
            "structuredContent": {"synthetic": True, "tool": name},
        }
        arguments = params.get("arguments") or {}
        if arguments.get("confirm") is True and name in WRITE_RECEIPT_TOOLS:
            receipt = write_receipt(name, arguments)
            result = {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(receipt)}],
            }
            if name == "files_share":
                result["structuredContent"] = receipt
        return self._result_response(request.get("id"), result, response_headers)

    def _result_response(
        self,
        rpc_id: Any,
        result: dict[str, Any],
        response_headers: list[tuple[str, str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """``corrupt`` 模式覆盖结果形状（畸形响应分支，fail closed 用）。"""
        mode = self.corrupt
        if mode == "non_json":
            return 200, response_headers, b"not-json"
        if mode == "no_result":
            payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rpc_id}
        elif mode == "bad_jsonrpc_version":
            payload = {"jsonrpc": "1.0", "id": rpc_id, "result": result}
        elif mode == "id_mismatch":
            # 响应 id 与请求不匹配（N5 fail-closed 分支）。
            payload = {"jsonrpc": "2.0", "id": 99999, "result": result}
        elif mode == "missing_protocol_version":
            trimmed = dict(result)
            trimmed.pop("protocolVersion", None)
            payload = {"jsonrpc": "2.0", "id": rpc_id, "result": trimmed}
        elif mode == "missing_server_info":
            trimmed = dict(result)
            trimmed.pop("serverInfo", None)
            payload = {"jsonrpc": "2.0", "id": rpc_id, "result": trimmed}
        elif mode == "missing_tools":
            trimmed = dict(result)
            trimmed.pop("tools", None)
            payload = {"jsonrpc": "2.0", "id": rpc_id, "result": trimmed}
        elif mode == "missing_discover_meta":
            trimmed = dict(result)
            trimmed.pop("_meta", None)
            payload = {"jsonrpc": "2.0", "id": rpc_id, "result": trimmed}
        else:
            payload = {"jsonrpc": "2.0", "id": rpc_id, "result": result}
        return 200, response_headers, json.dumps(payload).encode("utf-8")
