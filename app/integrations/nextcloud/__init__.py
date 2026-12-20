"""Nextcloud MCP 上游适配器（凭据透传，Issue #109；Epic #106 / ADR-011）。

只做**协议与传输**，不含任何治理判断：透传凭据的 MCP 客户端、身份回验
（凭据 → uid）、工具列表归一化、上游错误映射、响应头剥离处理。治理
（身份绑定、目录、PDP、门禁、转发）属于 #110–#114 的 B2 面，它们经由
本适配器访问上游。

上游事实
--------
上游是 Nextcloud 宿主上的第三方应用「MCP for Cloud」**1.4.0** 的 MCP
Streamable HTTP 端点（JSON 模式，非 SSE）。本包注释与实现引用的全部上游
行为都出自真实环境实测报告 ``docs/research/W3-38-nextcloud-mcp-spike.md``
（#108，下称 W3-38；「补测」节为 #123 的 Bearer 补测）与修订后的
``docs/architecture/ADR-011-nextcloud-governed-resource-access.md``：

* 端点 ``POST <nextcloud-url>/apps/mcp/``；``initialize`` 200（1428 B，
  ``serverInfo mcp-for-cloud 1.4.0``，协议 2025-06-18）、
  ``notifications/initialized`` 202 空 body、无 ``Mcp-Session-Id``
  （服务器无状态）——W3-38 §2、§3.4、补测.2；
* 已认证响应带核心 ``X-User-Id`` 头（值 = 登录名；核心行为而非上游应用
  契约）——W3-38 §3.2、补测.2；
* 认证失败 401 空 body + RFC 9728 Bearer 挑战（撤销后带
  ``error="invalid_token"``）；外域 ``Origin`` 403 空 body；业务拒绝是
  HTTP 200 + ``isError`` / JSON-RPC ``-32602``——W3-38 §3.1、§3.5、§3.7、
  补测.2；
* ``tools/list`` 条目顶层键恰为 ``annotations`` / ``description`` /
  ``inputSchema`` / ``name`` / ``title`` 5 个（无 ``module`` /
  ``operation`` / 版本）——W3-38 §3.3；
* Bearer 请求的 MCP 响应带 ``Set-Cookie``（会话 cookie，转发必须剥离）；
  401 的 ``WWW-Authenticate`` 挑战必须保留——W3-38 补测.3、ADR-011 §3.9
  第 7 条。

凭据安全（第一要求）
--------------------
凭据只经 ``Authorization`` 头原样透传（:mod:`.credentials`）；不出现在
任何返回值、异常文本、日志或 ``repr`` / ``str`` 里（``repr`` 恒为遮蔽
形式）。适配器不存储凭据、不接触 cookie 值（只剥离）、不接触刷新令牌、
不实现令牌端点调用。配置（:mod:`.config`）只从环境变量读取**非秘密**项，
缺失即 fail closed；回验缓存的 HMAC 盐（``AJAIMGR_NEXTCLOUD_RECHECK_SALT``，
:mod:`.recheck_cache`）是**部署注入的秘密**——不进配置对象、不进任何
``repr``，单独从环境变量读取，缺失时缓存禁用（宁可每请求回验）。

配置项与缺失行为
----------------
===========================================  ========  =====================
环境变量                                      必填      缺失 / 非法行为
===========================================  ========  =====================
``AJAIMGR_NEXTCLOUD_UPSTREAM_URL``            是        ``upstream_url_missing``
``AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS``         否（30）  非法 → 配置错误
``AJAIMGR_NEXTCLOUD_READ_RETRIES``            否（0）   非法 → 配置错误
``AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES``      否（512K）非法 → 配置错误
``AJAIMGR_NEXTCLOUD_RECHECK_SALT``            否        缺失 → 缓存禁用（秘密）
``AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS`` 否（30） 非法 / >60 → 配置错误
===========================================  ========  =====================

响应体量上限默认 512 KiB（:data:`~.config.DEFAULT_MAX_RESPONSE_BYTES`
注释写明依据：W3-38 §3.6 实测 ``tools/list`` 159 336 B、``mcp_guide``
（无参）107 989 B；超限映射为稳定错误码）。

公开接口
--------
见 :class:`~.client.NextcloudMcpAdapter`（``verify_identity`` /
``handshake_info`` / ``list_tools`` / ``tool_guide`` / ``call_tool``）、
:func:`~.transport.forwardable_headers`（响应头剥离）与
:func:`~.transport.append_forwarded_for`（XFF 追加）。测试一律使用
进程内 ASGI 假上游，不对真实 Nextcloud 发任何请求。
"""

from __future__ import annotations

from app.integrations.nextcloud.client import MCP_PROTOCOL_VERSION, NextcloudMcpAdapter
from app.integrations.nextcloud.config import (
    NextcloudAdapterConfig,
    config_from_env,
)
from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import (
    NextcloudConfigError,
    NextcloudUpstreamError,
)
from app.integrations.nextcloud.normalize import (
    HandshakeInfo,
    IdentityVerification,
    NormalizedTool,
    ToolCallOutcome,
)
from app.integrations.nextcloud.recheck_cache import (
    RecheckCache,
    recheck_cache_from_env,
)
from app.integrations.nextcloud.transport import (
    UpstreamTransport,
    append_forwarded_for,
    forwardable_headers,
)

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "HandshakeInfo",
    "IdentityVerification",
    "NextcloudAdapterConfig",
    "NextcloudConfigError",
    "NextcloudCredentials",
    "NextcloudMcpAdapter",
    "NextcloudUpstreamError",
    "NormalizedTool",
    "RecheckCache",
    "ToolCallOutcome",
    "UpstreamTransport",
    "append_forwarded_for",
    "config_from_env",
    "forwardable_headers",
    "recheck_cache_from_env",
]
