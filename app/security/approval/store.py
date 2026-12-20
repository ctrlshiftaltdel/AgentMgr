"""进程内一次性、带 TTL 的短期存储（OAuth ``state``/PKCE verifier 与 CSRF 令牌）。

语义
----

* ``issue(value, ttl_seconds)`` 生成高熵随机令牌（``secrets.token_urlsafe(32)``，
  256 bit），保存 ``value`` 与其过期时刻，返回令牌本身；
* ``consume(token)`` **原子弹出**条目：无论调用方随后是否接受该值，条目都已
  删除——同一令牌**只能成功取出一次**（回调重放 / 决策 POST 重放都在此被拒）；
* 过期条目在每次操作时顺带清理；过期令牌返回 ``None``。

容量与失败模式
--------------

``max_entries`` 是硬上限，**满了就拒绝新条目**（``OneTimeStoreFull``，调用方
映射为稳定 503）而不是驱逐既有条目——避免匿名请求刷 ``/verify`` 把合法用户的
在途流程挤掉。条目本身只活在进程内存：**多进程 / 多实例部署需要粘性会话
（或把本存储替换为共享存储）**，进程重启后所有在途流程失效（fail closed）。
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

__all__ = ["DEFAULT_MAX_ENTRIES", "OneTimeStore", "OneTimeStoreFull"]

#: 默认容量上限：足够覆盖并发登录流程，同时限制匿名 ``/verify`` 造成的内存占用。
DEFAULT_MAX_ENTRIES = 10_000


class OneTimeStoreFull(Exception):
    """存储条目已达上限（fail closed；不驱逐既有在途条目）。"""


@dataclass
class _Entry:
    value: Any
    expires_at: float


class OneTimeStore:
    """线程安全的一次性带 TTL 存储。"""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._clock = clock
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _Entry] = OrderedDict()

    def _purge_expired(self, now: float) -> None:
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)

    def issue(self, value: Any, *, ttl_seconds: float) -> str:
        """保存 ``value`` 并返回一次性随机令牌；容量满时抛 :class:`OneTimeStoreFull`。"""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._purge_expired(now)
            if len(self._entries) >= self._max_entries:
                raise OneTimeStoreFull()
            self._entries[token] = _Entry(value=value, expires_at=now + ttl_seconds)
        return token

    def consume(self, token: object) -> Any | None:
        """原子取出并删除令牌对应的值；令牌不存在、格式不符或已过期返回 ``None``。"""
        if not isinstance(token, str) or not token:
            return None
        now = self._clock()
        with self._lock:
            self._purge_expired(now)
            entry = self._entries.pop(token, None)
        if entry is None or entry.expires_at <= now:
            return None
        return entry.value

    def __len__(self) -> int:
        now = self._clock()
        with self._lock:
            self._purge_expired(now)
            return len(self._entries)
