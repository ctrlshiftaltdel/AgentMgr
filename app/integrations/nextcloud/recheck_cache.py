"""身份回验结果的进程内短 TTL 缓存（ADR-011 §3.10 第 2 条）。

不变式（全部 fail closed）：

* 缓存键 = HMAC-SHA256(盐, 凭据 ``Authorization`` 头值) 的十六进制串——
  缓存里**绝不**出现凭据或其可逆形式；
* 盐来自部署注入的专用环境变量 ``AJAIMGR_NEXTCLOUD_RECHECK_SALT``；
  **盐缺失时缓存禁用**（宁可每请求回验，不得退化出可被离线爆破的键）；
* 值只含 uid 与回验时间（不含连接资格以外将来扩展时的任何凭据派生）；
* TTL 默认 30 秒、硬上限 60 秒（ADR-011 §3.10 第 2 条；配置值越界即配置
  错误，不静默钳制）；
* 回验失败立即失效对应条目（:meth:`RecheckCache.invalidate`）；
* 不序列化到磁盘、不跨进程共享——纯进程内 ``dict``，进程重启即全失效。

与上游撤销的关系（W3-38 补测.2）：上游逐请求验证令牌、撤销即时生效；短
TTL 缓存只会让已撤销凭据在 TTL 内继续被受理，其后的转发被上游以 401
``invalid_token`` 拒绝，不产生上游副作用。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudConfigError
from app.integrations.nextcloud.normalize import IdentityVerification

__all__ = [
    "RECHECK_SALT_ENV",
    "RECHECK_CACHE_TTL_ENV",
    "DEFAULT_TTL_SECONDS",
    "MAX_TTL_SECONDS",
    "RecheckCache",
    "recheck_cache_from_env",
]

RECHECK_SALT_ENV = "AJAIMGR_NEXTCLOUD_RECHECK_SALT"
RECHECK_CACHE_TTL_ENV = "AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS"

#: 默认 TTL 30 秒（ADR-011 §3.10 第 2 条建议初始值）。
DEFAULT_TTL_SECONDS = 30.0
#: 硬上限 60 秒；配置超过即非法，不静默钳制。
MAX_TTL_SECONDS = 60.0

#: 缓存条目数默认上限：试点量级（20–100 人）的交互式 MCP 下，一个进程内
#: 同时活跃的凭据数远低于此；上限只是防"字典只增不减"的兜底。
DEFAULT_MAX_ENTRIES = 1024
#: 上限的防呆硬顶；超过即配置错误。
MAX_MAX_ENTRIES = 65536


@dataclass(frozen=True)
class _Entry:
    """缓存条目：uid + 回验时间 + 过期时间。

    ``verified_at`` 用墙钟（审计语义）；过期判定用 ``time.monotonic``
    （不受系统时钟跳变影响；进程内语义，重启即失效）。
    """

    uid: str
    verified_at: float
    expires_at_monotonic: float


class RecheckCache:
    """以凭据 HMAC 为键的回验结果缓存。

    ``salt`` 为 ``None`` / 空串时缓存**禁用**：:meth:`get` 恒 miss、
    :meth:`put` 恒忽略——调用方无需区分"没有缓存"与"缓存被禁用"。

    ``max_entries`` 是条目数上限（默认 :data:`DEFAULT_MAX_ENTRIES`）：
    缓存已满时 :meth:`put` 按插入序**淘汰最旧**条目（FIFO），字典不会
    随不同凭据无限增长；被淘汰的凭据下次回验重新打上游（安全方向）。
    """

    def __init__(
        self,
        *,
        salt: str | None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise NextcloudConfigError("recheck_cache_ttl_invalid")
        if not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise NextcloudConfigError("recheck_cache_ttl_invalid")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise NextcloudConfigError("recheck_cache_max_entries_invalid")
        if not 0 < max_entries <= MAX_MAX_ENTRIES:
            raise NextcloudConfigError("recheck_cache_max_entries_invalid")
        self._salt = salt if (isinstance(salt, str) and salt) else None
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = max_entries
        self._entries: dict[str, _Entry] = {}

    @property
    def enabled(self) -> bool:
        return self._salt is not None

    def _key(self, credentials: NextcloudCredentials) -> str:
        assert self._salt is not None
        return hmac.new(
            self._salt.encode("utf-8"),
            credentials.cache_key_material().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def get(self, credentials: NextcloudCredentials) -> IdentityVerification | None:
        if self._salt is None:
            return None
        entry = self._entries.get(self._key(credentials))
        if entry is None:
            return None
        if time.monotonic() > entry.expires_at_monotonic:
            del self._entries[self._key(credentials)]
            return None
        return IdentityVerification(
            uid=entry.uid, verified_at=entry.verified_at, from_cache=True
        )

    def put(self, credentials: NextcloudCredentials, uid: str) -> None:
        if self._salt is None:
            return
        if len(self._entries) >= self._max_entries:
            # FIFO 淘汰最旧条目（dict 保插入序）；被淘汰的凭据下次回验
            # 重新打上游，不会出现"无上限增长"。
            oldest = next(iter(self._entries))
            del self._entries[oldest]
        self._entries[self._key(credentials)] = _Entry(
            uid=uid,
            verified_at=time.time(),
            expires_at_monotonic=time.monotonic() + self._ttl_seconds,
        )

    def invalidate(self, credentials: NextcloudCredentials) -> None:
        """回验失败立即失效对应条目；禁用或无条目时静默。"""
        if self._salt is None:
            return
        self._entries.pop(self._key(credentials), None)

    def clear(self) -> None:
        """清空全部条目（测试与进程收尾用）。"""
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


def recheck_cache_from_env(
    environ: Mapping[str, str] | None = None,
) -> RecheckCache:
    """从环境变量构造缓存。

    * ``AJAIMGR_NEXTCLOUD_RECHECK_SALT``：缺失 / 空白 → 缓存禁用（不报错——
      禁用是**安全**形态，只是失去 30 秒内重复回验的节省）；
    * ``AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS``：可选，默认 30；
      非数字、≤0、>60 一律 :class:`NextcloudConfigError`（fail closed）。
    """
    env = os.environ if environ is None else environ
    raw_salt = env.get(RECHECK_SALT_ENV)
    salt = raw_salt if (raw_salt is not None and raw_salt.strip()) else None
    raw_ttl = env.get(RECHECK_CACHE_TTL_ENV)
    ttl: Any = DEFAULT_TTL_SECONDS
    if raw_ttl is not None and raw_ttl.strip():
        try:
            ttl = float(raw_ttl.strip())
        except ValueError as exc:
            raise NextcloudConfigError("recheck_cache_ttl_invalid") from exc
    return RecheckCache(salt=salt, ttl_seconds=ttl)
