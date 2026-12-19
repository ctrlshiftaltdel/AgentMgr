"""回验缓存的契约（ADR-011 §3.10 第 2 条）：HMAC 键、短 TTL、盐缺失禁用。"""

from __future__ import annotations

import time

import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudConfigError
from app.integrations.nextcloud.recheck_cache import (
    DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
    RECHECK_CACHE_TTL_ENV,
    RECHECK_SALT_ENV,
    RecheckCache,
    recheck_cache_from_env,
)

from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_BEARER,
)
from app.tests.integrations.nextcloud.helpers import make_cache


def _basic() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def test_cache_roundtrip_within_ttl() -> None:
    cache = make_cache()
    credentials = _basic()
    assert cache.get(credentials) is None
    cache.put(credentials, "uid-value")
    hit = cache.get(credentials)
    assert hit is not None
    assert hit.uid == "uid-value"
    assert hit.verified_at > 0
    assert hit.from_cache is True


def test_cache_key_is_hmac_not_credential() -> None:
    cache = make_cache()
    cache.put(_basic(), "uid-value")
    keys = list(cache._entries.keys())
    assert len(keys) == 1
    key = keys[0]
    # 键是 64 位十六进制（HMAC-SHA256 hex），不含凭据或其片段。
    assert len(key) == 64
    int(key, 16)
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in key


def test_cache_distinguishes_credentials() -> None:
    cache = make_cache()
    basic = NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)
    bearer = NextcloudCredentials.from_authorization_header(SYNTHETIC_BEARER)
    cache.put(basic, "uid-basic")
    cache.put(bearer, "uid-bearer")
    assert cache.get(basic).uid == "uid-basic"  # type: ignore[union-attr]
    assert cache.get(bearer).uid == "uid-bearer"  # type: ignore[union-attr]


def test_cache_disabled_without_salt() -> None:
    cache = make_cache(salt=None)
    credentials = _basic()
    cache.put(credentials, "uid-value")
    assert cache.get(credentials) is None
    assert len(cache) == 0


def test_cache_entry_expires_after_ttl() -> None:
    cache = make_cache(ttl_seconds=0.05)
    credentials = _basic()
    cache.put(credentials, "uid-value")
    assert cache.get(credentials) is not None
    time.sleep(0.2)
    assert cache.get(credentials) is None


def test_cache_invalidate_on_failure() -> None:
    cache = make_cache()
    credentials = _basic()
    cache.put(credentials, "uid-value")
    cache.invalidate(credentials)
    assert cache.get(credentials) is None
    # 幂等：再次失效不报错。
    cache.invalidate(credentials)


def test_cache_ttl_bounds_are_enforced() -> None:
    assert DEFAULT_TTL_SECONDS == 30.0
    assert MAX_TTL_SECONDS == 60.0
    with pytest.raises(NextcloudConfigError):
        make_cache(ttl_seconds=0)
    with pytest.raises(NextcloudConfigError):
        make_cache(ttl_seconds=-1)
    with pytest.raises(NextcloudConfigError):
        make_cache(ttl_seconds=61)
    with pytest.raises(NextcloudConfigError):
        make_cache(ttl_seconds="fast")  # type: ignore[arg-type]


def test_recheck_cache_from_env_salt_missing_disables() -> None:
    cache = recheck_cache_from_env({})
    assert cache.enabled is False
    cache = recheck_cache_from_env({RECHECK_SALT_ENV: "   "})
    assert cache.enabled is False


def test_recheck_cache_from_env_valid() -> None:
    cache = recheck_cache_from_env({RECHECK_SALT_ENV: "synthetic-salt"})
    assert cache.enabled is True
    cache = recheck_cache_from_env(
        {RECHECK_SALT_ENV: "synthetic-salt", RECHECK_CACHE_TTL_ENV: "45"}
    )
    assert cache.enabled is True


def test_recheck_cache_from_env_rejects_invalid_ttl() -> None:
    for ttl in ("zero", "-1", "61", "120"):
        with pytest.raises(NextcloudConfigError):
            recheck_cache_from_env(
                {RECHECK_SALT_ENV: "synthetic-salt", RECHECK_CACHE_TTL_ENV: ttl}
            )


def test_cache_rejects_invalid_max_entries() -> None:
    for bad in (0, -1, True, "many"):
        with pytest.raises(NextcloudConfigError):
            make_cache(max_entries=bad)  # type: ignore[arg-type]


def test_cache_evicts_oldest_beyond_max_entries() -> None:
    # N4：条目数上限——字典不得随不同凭据无限增长；FIFO 淘汰最旧条目，
    # 被淘汰的凭据下次回验重新打上游（安全方向）。
    cache = make_cache(max_entries=2)
    first = NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)
    second = NextcloudCredentials.from_authorization_header(SYNTHETIC_BEARER)
    third = NextcloudCredentials.from_authorization_header(
        "Bearer synthetic-third-token"
    )
    cache.put(first, "uid-1")
    cache.put(second, "uid-2")
    assert len(cache) == 2
    cache.put(third, "uid-3")
    assert len(cache) == 2
    assert cache.get(first) is None  # 最旧条目已被淘汰
    assert cache.get(second).uid == "uid-2"  # type: ignore[union-attr]
    assert cache.get(third).uid == "uid-3"  # type: ignore[union-attr]
