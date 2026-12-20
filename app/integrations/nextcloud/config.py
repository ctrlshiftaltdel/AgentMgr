"""Nextcloud MCP 上游适配器的本地配置（不读、不存任何凭据）。

配置只描述**非秘密**项：上游内部直连基址、超时、只读请求重试次数、响应
体量上限。全部从环境变量读取；缺失 / 非法一律 :class:`NextcloudConfigError`
fail closed（与 wechat 的 :class:`WeChatBridgeConfig` 同一惯例）。回验缓存的
HMAC 盐是部署注入的秘密，**不进**本配置——由 :mod:`.recheck_cache` 单独从
环境变量读取，避免出现在任何 ``repr`` 里。

上游事实与出处
--------------
上游是第三方应用「MCP for Cloud」1.4.0 的 MCP Streamable HTTP 端点
（JSON 模式，非 SSE）：``initialize`` 200（1428 B）、``tools/list`` 200
（102 工具实测 159 336 B）、``mcp_guide``（无参）实测 107 989 B、``mcp_status``
95 B；401 空 body + RFC 9728 Bearer 挑战；上游无会话状态（无
``Mcp-Session-Id``）。出处：``docs/research/W3-38-nextcloud-mcp-spike.md``
§3.1–§3.7 及「补测」节；冻结要求见 ``docs/architecture/ADR-011-...md``
§3.9（内部直连、不带 ``Origin``）、§3.10（体量预算）。
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.integrations.nextcloud.errors import NextcloudConfigError

__all__ = [
    "MAX_RESPONSE_BYTES_ENV",
    "READ_RETRIES_ENV",
    "TIMEOUT_ENV",
    "UPSTREAM_URL_ENV",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_READ_RETRIES",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_MAX_RESPONSE_BYTES",
    "MAX_READ_RETRIES",
    "MAX_TIMEOUT_SECONDS",
    "NextcloudAdapterConfig",
    "config_from_env",
]

UPSTREAM_URL_ENV = "AJAIMGR_NEXTCLOUD_UPSTREAM_URL"
TIMEOUT_ENV = "AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS"
READ_RETRIES_ENV = "AJAIMGR_NEXTCLOUD_READ_RETRIES"
MAX_RESPONSE_BYTES_ENV = "AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES"

#: 默认超时（秒）。读/写转发窗口远小于逐调用任务的 ``max_runtime_seconds``
#: 预算（ADR-011 §4 表：读 60 s / 写 300 s），30 s 只覆盖单次上游往返。
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 300.0

#: 只读请求（目录、guide、握手）的默认重试次数。默认 **0**：回验失败不重试
#: 是 ADR-011 §3.1 第 6 条的硬要求，适配器整体从"默认不重试"出发，部署方
#: 显式放行只读重试。写请求（``call_tool(readonly=False)``）永远不重试。
DEFAULT_READ_RETRIES = 0
MAX_READ_RETRIES = 5

#: 响应体量上限默认 512 KiB。依据（W3-38 §3.6，ADR-011 §3.10 第 5 条）：
#: 本期观测到的最大上游响应是 ``tools/list`` 159 336 B（102 工具）与
#: ``mcp_guide``（无参）107 989 B；512 KiB ≈ 最大观测值的 3.3 倍，既放行
#: 当前目录/ guide 全量响应，又把 ``files_list`` 这类随内容线性增长、无分页
#: 截断机制的响应面挡在上限内，防大响应拖垮治理面或被用作资源耗尽向量。
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
MAX_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class NextcloudAdapterConfig:
    """适配器运行所需的非秘密配置。

    * ``upstream_url``：上游 MCP 协议端点的**内部直连**基址（未经同源拦截
      的路径；ADR-011 §3.9 第 3 条——绝不经公网反向代理绕回，否则形成拦截
      环）。必须 http/https、有主机；拒绝带 userinfo（``user:pass@host``）
      的取值——凭据只经 ``Authorization`` 头，绝不进 URL。
    * ``timeout_seconds``：单次上游请求超时，(0, 300]。
    * ``read_retries``：只读请求重试次数上限，[0, 5]；写请求与身份回验
      永不重试。
    * ``max_response_bytes``：单响应体量上限，(0, 16 MiB]；超限即稳定错误码
      ``upstream_response_too_large``。

    本类**没有**凭据字段，也不从环境读取凭据；``repr`` 因此不含秘密。
    """

    upstream_url: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    read_retries: int = DEFAULT_READ_RETRIES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.upstream_url, str) or not self.upstream_url.strip():
            raise NextcloudConfigError("upstream_url_missing")
        parts = urlsplit(self.upstream_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise NextcloudConfigError("upstream_url_invalid")
        if "@" in parts.netloc:
            # 凭据绝不进 URL（ADR-011 §3.10：只经 Authorization 头透传）。
            raise NextcloudConfigError("upstream_url_userinfo_forbidden")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise NextcloudConfigError("timeout_invalid")
        if not 0 < self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise NextcloudConfigError("timeout_invalid")
        if isinstance(self.read_retries, bool) or not isinstance(self.read_retries, int):
            raise NextcloudConfigError("read_retries_invalid")
        if not 0 <= self.read_retries <= MAX_READ_RETRIES:
            raise NextcloudConfigError("read_retries_invalid")
        if isinstance(self.max_response_bytes, bool) or not isinstance(
            self.max_response_bytes, int
        ):
            raise NextcloudConfigError("max_response_bytes_invalid")
        if not 0 < self.max_response_bytes <= MAX_MAX_RESPONSE_BYTES:
            raise NextcloudConfigError("max_response_bytes_invalid")


def _int_from_env(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise NextcloudConfigError("value_not_an_integer") from exc


def _float_from_env(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise NextcloudConfigError("value_not_a_number") from exc


def config_from_env(
    environ: Mapping[str, str] | None = None,
) -> NextcloudAdapterConfig:
    """从环境变量构造配置；缺失 / 非法一律 :class:`NextcloudConfigError`。

    * ``AJAIMGR_NEXTCLOUD_UPSTREAM_URL``：**必填**——没有默认上游，未配置即
      失败关闭；
    * ``AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS``：可选，默认 30；
    * ``AJAIMGR_NEXTCLOUD_READ_RETRIES``：可选，默认 0；
    * ``AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES``：可选，默认 524288（依据见
      :data:`DEFAULT_MAX_RESPONSE_BYTES` 注释）。
    """
    env = os.environ if environ is None else environ

    raw_url = env.get(UPSTREAM_URL_ENV)
    if raw_url is None or not raw_url.strip():
        raise NextcloudConfigError("upstream_url_missing")

    return NextcloudAdapterConfig(
        upstream_url=raw_url.strip(),
        timeout_seconds=_float_from_env(env, TIMEOUT_ENV, DEFAULT_TIMEOUT_SECONDS),
        read_retries=_int_from_env(env, READ_RETRIES_ENV, DEFAULT_READ_RETRIES),
        max_response_bytes=_int_from_env(
            env, MAX_RESPONSE_BYTES_ENV, DEFAULT_MAX_RESPONSE_BYTES
        ),
    )
