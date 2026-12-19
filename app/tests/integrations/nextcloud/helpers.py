"""契约测试的共享构造辅助（不依赖任何 conftest 夹具）。

测试一律通过 ``httpx2.ASGITransport`` 驱动进程内假上游，不发起任何真实
网络请求。异步用例用 :func:`run`（``asyncio.run``）包装，不依赖 async
pytest 插件——本目录必须能在 ``--noconftest`` 下独立运行。
"""

from __future__ import annotations

from typing import Any

import httpx2

from app.integrations.nextcloud.client import NextcloudMcpAdapter
from app.integrations.nextcloud.config import NextcloudAdapterConfig
from app.integrations.nextcloud.recheck_cache import RecheckCache
from app.integrations.nextcloud.transport import UpstreamTransport
from app.tests.integrations.nextcloud.fake_upstream import FakeUpstream, run

__all__ = [
    "FAKE_URL",
    "make_adapter",
    "make_cache",
    "make_config",
    "run",
]

#: ASGITransport 不真正建连；host 用回环保守值（仅测试）。
FAKE_URL = "http://127.0.0.1/apps/mcp/"


def make_config(**overrides: Any) -> NextcloudAdapterConfig:
    """合成基址 + 覆盖项的配置（全部非秘密）。"""
    kwargs: dict[str, Any] = {
        "upstream_url": FAKE_URL,
        "timeout_seconds": 5.0,
        "read_retries": 0,
        "max_response_bytes": NextcloudAdapterConfig.__dataclass_fields__[
            "max_response_bytes"
        ].default,
    }
    kwargs.update(overrides)
    return NextcloudAdapterConfig(**kwargs)


def make_adapter(
    fake: FakeUpstream,
    config: NextcloudAdapterConfig | None = None,
    *,
    cache: RecheckCache | None = None,
) -> NextcloudMcpAdapter:
    """把假上游挂进 ASGITransport，返回适配器（进程内，零真实网络）。

    注入的客户端与生产路径同一纪律：``trust_env=False``（N3）。
    """
    client = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=fake), trust_env=False
    )
    transport = UpstreamTransport(config or make_config(), http_client=client)
    return NextcloudMcpAdapter(config or make_config(), transport=transport, cache=cache)


def make_cache(**overrides: Any) -> RecheckCache:
    """带合成盐的缓存（盐是测试常量，非部署秘密）。"""
    kwargs: dict[str, Any] = {"salt": "synthetic-recheck-salt"}
    kwargs.update(overrides)
    return RecheckCache(**kwargs)
