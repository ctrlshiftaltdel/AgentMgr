"""上游 HTTP 传输层：请求头白名单、XFF 追加、体量上限、只读重试。

行为契约（ADR-011 §3.9 第 2/3/7 条、§3.1 第 6 条；W3-38 §3.5、补测.3）：

* **请求头白名单**（由构造保证，调用方无法注入其它头）：
  ``Authorization``（凭据原样透传）、``Accept``、``Content-Type``、
  握手后请求的 ``MCP-Protocol-Version``；**不带 ``Origin``**——内部直连
  不带 ``Origin`` 天然通过上游校验（W3-38 §3.5），也绝不伪造浏览器头。
* **``X-Forwarded-For`` 追加语义**：调用方提供真实客户端地址时**追加**到
  现有转发链之后，绝不覆盖——覆盖会丢弃转发链，使上游把所有失败归因到
  AgentMgr 出口地址，一次口令爆破会连坐全部用户（TH-36，W3-38 §3.13）。
* **体量上限**：流式读取响应，累计超过 ``max_response_bytes`` 即中断并报
  稳定错误码，防止大响应拖垮治理面（ADR-011 §3.10 第 5 条；W3-38 §3.6）。
* **只读重试**：仅对**连接失败与 503** 重试，次数来自配置（默认 0）；
  **超时不重试**（超时意味着上游可能仍在处理，重试有重复请求风险）；
  写请求与身份回验永不重试（调用方传 ``retries=0``）。
* **出口卫生**：HTTP 客户端显式 ``trust_env=False``——宿主的
  ``HTTPS_PROXY`` / ``ALL_PROXY`` / ``SSL_CERT_FILE`` 等环境变量不得改变
  上游请求的去向或信任根；TLS 校验保持开启（从不 ``verify=False``）。
  注入的客户端同样必须 ``trust_env=False``，否则 fail closed。
* **响应头剥离**（:func:`forwardable_headers`）：按白名单只保留 MCP 响应
  需要的头，``Set-Cookie`` 一律剥离（上游会把会话 cookie 发给 Bearer 请求，
  透传会越过凭据边界，W3-38 补测.3）；401 / 403 的 ``WWW-Authenticate``
  挑战（RFC 9728 ``resource_metadata``）与 503 的 ``Retry-After`` 保留。

依赖说明：本模块用 ``httpx2``（``mcp==2.3.0`` 的传递依赖，uv.lock 固定
2.16.0）；``httpx`` 在 ``pyproject.toml`` 只属于 dev 依赖组，生产运行环境
（``uv sync --no-dev``）没有它。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import httpx2

from app.integrations.nextcloud.config import NextcloudAdapterConfig
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError

__all__ = [
    "UpstreamResponse",
    "UpstreamTransport",
    "append_forwarded_for",
    "forwardable_headers",
]

#: Streamable HTTP 客户端必须同时接受 JSON 与 SSE（MCP 规范；上游实测走
#: JSON 模式，W3-38 §2）。
ACCEPT_VALUE = "application/json, text/event-stream"

#: 响应转发白名单：MCP 响应所需的头 + 401/403 挑战 + 503 重试提示。
#: 默认拒绝：其余响应头（尤其 ``Set-Cookie``）一律剥离。
FORWARDABLE_RESPONSE_HEADERS = (
    "content-type",
    "www-authenticate",
    "retry-after",
)


@dataclass(frozen=True)
class UpstreamResponse:
    """上游原始响应（状态码、头、已完整读取的 body）。"""

    status: int
    headers: httpx2.Headers
    body: bytes

    @property
    def www_authenticate(self) -> str | None:
        """401 / 403 挑战原值；无则 ``None``。RFC 9728 元数据，不含凭据。"""
        value = self.headers.get("www-authenticate")
        return value if value else None


def append_forwarded_for(forwarded_for: str | None, client_addr: str) -> str:
    """把真实客户端地址**追加**到现有 ``X-Forwarded-For`` 链之后（不覆盖）。"""
    existing = (forwarded_for or "").strip()
    client = client_addr.strip()
    if not client:
        raise ValueError("client_addr_empty")
    return f"{existing}, {client}" if existing else client


def forwardable_headers(headers: httpx2.Headers) -> list[tuple[str, str]]:
    """按白名单返回可转发给 MCP 客户端的响应头。

    ``Set-Cookie`` 不在白名单，恒被剥离；``WWW-Authenticate``（401/403 的
    RFC 9728 挑战，客户端发现授权服务器的入口）与 ``Retry-After``（503）
    保留原值。
    """
    out: list[tuple[str, str]] = []
    for name in FORWARDABLE_RESPONSE_HEADERS:
        for value in headers.get_list(name):
            out.append((name, value))
    return out


def _remaining_timeout(config_timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return config_timeout
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise NextcloudUpstreamError("upstream_timeout", detail="deadline_exceeded")
    return min(config_timeout, rem)


class UpstreamTransport:
    """对上游 MCP 端点的 POST 传输（JSON-RPC over Streamable HTTP）。

    ``http_client`` 可注入（测试用 ``httpx2.ASGITransport`` 驱动进程内假上游，
    不发起真实网络请求）；缺省自建 ``httpx2.AsyncClient``，跟随重定向恒关闭
    （上游无 3xx 语义；3xx 属「无法判定」，由调用方按稳定错误码拒绝）、
    ``trust_env=False``（出口卫生，见模块文档）。注入的客户端必须已经
    ``trust_env=False``，否则 :class:`ValueError` fail closed。
    """

    def __init__(
        self,
        config: NextcloudAdapterConfig,
        *,
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self._config = config
        if http_client is None:
            self._client = httpx2.AsyncClient(
                timeout=httpx2.Timeout(config.timeout_seconds),
                follow_redirects=False,
                trust_env=False,
            )
        else:
            if http_client.trust_env:
                raise ValueError("upstream_http_client_trust_env")
            self._client = http_client
        # 请求头白名单由构造保证：HTTP 客户端默认的 ``User-Agent`` 不属于
        # 白名单，从（自建或注入的）客户端默认头中移除。
        self._client.headers.pop("user-agent", None)

    async def aclose(self) -> None:
        await self._client.aclose()

    def _build_headers(
        self,
        credentials: NextcloudCredentials,
        protocol_version: str | None,
        xff: str | None,
    ) -> dict[str, str]:
        """请求头白名单：仅此四类，无 ``Origin``，无客户端其它头。"""
        headers = {
            "Authorization": credentials.secret,
            "Accept": ACCEPT_VALUE,
            "Content-Type": "application/json",
        }
        if protocol_version is not None:
            headers["MCP-Protocol-Version"] = protocol_version
        if xff is not None:
            headers["X-Forwarded-For"] = xff
        return headers

    async def post_jsonrpc(
        self,
        payload: dict[str, Any],
        credentials: NextcloudCredentials,
        *,
        protocol_version: str | None = None,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
        retries: int = 0,
        deadline: float | None = None,
    ) -> UpstreamResponse:
        """POST 一个 JSON-RPC 载荷并完整读取响应（受体量上限保护）。

        ``retries`` 仅对**连接失败与 503** 生效（超时不重试——上游可能仍在
        处理，重试有重复请求风险），且必须由调用方按请求性质决定：身份回验
        与写调用恒传 0（回验失败不重试、写不自动重试）。重试立即进行、
        无退避——上游 503 带 ``Retry-After: 1``（源码语义，W3-38 §4），
        治理面不按它等待，重试耗尽即失败。
        """
        xff: str | None = None
        if client_addr is not None:
            xff = append_forwarded_for(forwarded_for, client_addr)
        headers = self._build_headers(credentials, protocol_version, xff)
        content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        max_bytes = self._config.max_response_bytes

        attempt = 0
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise NextcloudUpstreamError(
                    "upstream_timeout", detail="deadline_exceeded"
                )
            try:
                return await self._post_once(
                    headers=headers,
                    content=content,
                    max_bytes=max_bytes,
                    deadline=deadline,
                )
            except httpx2.TransportError as exc:
                if attempt >= retries:
                    code = (
                        "upstream_timeout"
                        if isinstance(exc, httpx2.TimeoutException)
                        else "upstream_connection_error"
                    )
                    raise NextcloudUpstreamError(code, detail=type(exc).__name__) from exc
                attempt += 1
            except NextcloudUpstreamError as exc:
                if exc.code != "upstream_unavailable" or attempt >= retries:
                    raise
                attempt += 1

    async def _post_once(
        self,
        *,
        headers: dict[str, str],
        content: bytes,
        max_bytes: int,
        deadline: float | None = None,
    ) -> UpstreamResponse:
        url = self._config.upstream_url
        stream_kwargs: dict[str, Any] = {"headers": headers, "content": content}
        if deadline is not None:
            rem = _remaining_timeout(self._config.timeout_seconds, deadline)
            stream_kwargs["timeout"] = httpx2.Timeout(rem)
        try:
            async with self._client.stream("POST", url, **stream_kwargs) as response:
                status = response.status_code
                if status == 503:
                    # 503（上游策略不可用，源码语义 PolicyUnavailable，W3-38 §4）
                    # 交给重试循环判定；body 同样受体量上限保护。
                    await self._read_body(response, max_bytes, deadline=deadline)
                    raise NextcloudUpstreamError(
                        "upstream_unavailable",
                        status=503,
                        detail="upstream_503",
                    )
                body = await self._read_body(response, max_bytes, deadline=deadline)
                return UpstreamResponse(
                    status=status, headers=response.headers, body=body
                )
        except httpx2.TimeoutException as exc:
            raise NextcloudUpstreamError(
                "upstream_timeout", detail=type(exc).__name__
            ) from exc

    async def _read_body(
        self,
        response: httpx2.Response,
        max_bytes: int,
        *,
        deadline: float | None = None,
    ) -> bytes:
        chunks: list[bytes] = []
        received = 0
        async for chunk in response.aiter_bytes():
            if deadline is not None and time.monotonic() >= deadline:
                raise NextcloudUpstreamError(
                    "upstream_timeout", detail="deadline_exceeded"
                )
            received += len(chunk)
            if received > max_bytes:
                raise NextcloudUpstreamError(
                    "upstream_response_too_large",
                    status=response.status_code,
                    detail=f"bytes_gt_{max_bytes}",
                )
            chunks.append(chunk)
        return b"".join(chunks)
