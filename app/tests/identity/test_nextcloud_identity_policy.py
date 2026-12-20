"""Issue #110 纯逻辑测试：Nextcloud 凭据的 assurance 映射与入口 fail closed。

不依赖数据库夹具（可 ``--noconftest`` 单独运行），只覆盖可在进程内验证的契约：

* ``identity_assurance`` 映射（ADR-011 §3.1 第 4 条）：Bearer →
  ``verified_signed_token``、Basic → ``verified_session``，且都是冻结枚举内的值、
  不新增枚举；
* ``channel_type`` 常量为 ``"nextcloud"``；
* 非法凭据（scheme 闭集之外）在任何适配器调用之前就被统一拒绝；
* 配置缺失在**请求期** fail closed（503），模块导入期不读环境变量——B1 路径的
  启动与运行不受 ``AJAIMGR_NEXTCLOUD_*`` 影响；
* 上游回验失败不重试（桩只被调用一次）。

凭据一律用合成值（RFC 5737 / ``synthetic`` 前缀），不对真实 Nextcloud 发任何请求。
"""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy.orm import Session

from app.api.errors import AuthError, ServiceUnavailableError
from app.api.rest.principal import (
    NEXTCLOUD_CHANNEL_TYPE,
    assurance_for_scheme,
    nextcloud_adapter_from_env,
    resolve_actor_from_nextcloud,
)
from app.governance.principal import VERIFIED_ASSURANCES
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudUpstreamError,
)

UPSTREAM_URL_ENV = "AJAIMGR_NEXTCLOUD_UPSTREAM_URL"

#: 合成 Basic 凭据（base64("synthetic-user:synthetic-password")）。
SYNTHETIC_BASIC = "Basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3N3b3Jk"
#: 合成 Bearer 凭据（不透明串形态）。
SYNTHETIC_BEARER = "Bearer synthetic-access-token"


def _run(coro):
    """在独立事件循环里跑协程（不依赖 async pytest 插件）。"""
    return asyncio.run(coro)


class _NeverAdapter:
    """一旦被调用就失败的桩：证明拒绝发生在任何上游交互之前。"""

    def __init__(self) -> None:
        self.calls = 0

    async def verify_identity(self, credentials, *, client_addr=None, forwarded_for=None):
        self.calls += 1
        raise AssertionError("adapter must not be consulted for invalid credentials")


class _FailingAdapter:
    """模拟上游回验失败的桩（401/超时/畸形响应在适配器内已归一为稳定错误码）。"""

    def __init__(self) -> None:
        self.calls = 0

    async def verify_identity(self, credentials, *, client_addr=None, forwarded_for=None):
        self.calls += 1
        raise NextcloudUpstreamError(
            "upstream_unauthorized", status=401, detail="status_401"
        )


# --- identity_assurance 映射（ADR-011 §3.1 第 4 条） --------------------------


def test_bearer_maps_to_verified_signed_token() -> None:
    assert assurance_for_scheme(NextcloudCredentials(SYNTHETIC_BEARER).scheme) == (
        "verified_signed_token"
    )


def test_basic_maps_to_verified_session() -> None:
    assert assurance_for_scheme(NextcloudCredentials(SYNTHETIC_BASIC).scheme) == (
        "verified_session"
    )


def test_mapped_assurances_stay_inside_frozen_enum() -> None:
    mapped = {
        assurance_for_scheme(NextcloudCredentials(SYNTHETIC_BEARER).scheme),
        assurance_for_scheme(NextcloudCredentials(SYNTHETIC_BASIC).scheme),
    }
    assert mapped <= VERIFIED_ASSURANCES, "no new enum values may be introduced"


def test_unknown_scheme_fails_closed() -> None:
    with pytest.raises(ValueError):
        assurance_for_scheme("Digest")


def test_channel_type_constant_is_nextcloud() -> None:
    assert NEXTCLOUD_CHANNEL_TYPE == "nextcloud"


# --- 非法凭据在任何上游交互之前被统一拒绝 --------------------------------------


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Digest c3ludGhldGlj",
        "Basic",
        "Basic   ",
        "bearer synthetic-token-lowercase-scheme",
    ],
)
def test_invalid_credentials_rejected_before_adapter(session, header) -> None:
    adapter = _NeverAdapter()
    with pytest.raises(AuthError) as excinfo:
        _run(
            resolve_actor_from_nextcloud(
                session, authorization=header, adapter=adapter
            )
        )
    assert adapter.calls == 0
    # 对外同一形态（401 unauthorized / 同一静态文案），不带任何凭据片段。
    assert excinfo.value.status_code == 401
    assert excinfo.value.code == "unauthorized"
    assert excinfo.value.message == "authentication required"
    assert "c3ludGhldGlj" not in str(excinfo.value)
    assert "synthetic" not in str(excinfo.value)


# --- 回验失败：不重试、统一拒绝 ------------------------------------------------


def test_verification_failure_is_not_retried(session) -> None:
    adapter = _FailingAdapter()
    with pytest.raises(AuthError) as excinfo:
        _run(
            resolve_actor_from_nextcloud(
                session, authorization=SYNTHETIC_BASIC, adapter=adapter
            )
        )
    assert adapter.calls == 1, "verification failure must not be retried"
    assert excinfo.value.status_code == 401
    assert excinfo.value.code == "unauthorized"
    assert "synthetic" not in str(excinfo.value)


# --- 配置缺失：请求期 fail closed，导入期无副作用 -------------------------------


def test_missing_config_fails_closed_at_call_time(
    session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(UPSTREAM_URL_ENV, raising=False)
    with pytest.raises(ServiceUnavailableError) as excinfo:
        _run(resolve_actor_from_nextcloud(session, authorization=SYNTHETIC_BASIC))
    assert excinfo.value.status_code == 503
    assert excinfo.value.code == "service_unavailable"


def test_adapter_factory_raises_config_error_when_env_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(UPSTREAM_URL_ENV, raising=False)
    with pytest.raises(NextcloudConfigError):
        nextcloud_adapter_from_env()


def test_module_import_does_not_read_nextcloud_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """删除全部 Nextcloud 环境变量后重新导入模块必须成功（B1 启动不受影响）。"""
    monkeypatch.delenv(UPSTREAM_URL_ENV, raising=False)
    import importlib

    import app.api.rest.principal as principal_module

    importlib.reload(principal_module)
    assert callable(principal_module.resolve_actor_from_nextcloud)


# --- 夹具：一个最小的内存 session（纯逻辑测试不连库） --------------------------


@pytest.fixture()
def session() -> Session:
    """未绑定数据库的 Session（纯逻辑路径不触发任何查询）。"""
    from sqlalchemy import create_engine

    engine = create_engine("sqlite://")
    try:
        with Session(engine) as unwired:
            yield unwired
    finally:
        engine.dispose()
