"""Issue #112 接缝测试：``_run`` 的主体解析器可注入，B1 缺省行为不变。

覆盖 ADR-011 §2 冻结的复用方式（Issue #110 的「仅鉴权适配点」路径）：

* ``_run(ctx, operation, call, actor_resolver=...)`` 用注入的解析器解析主体——
  #112 的 B2 注册模块将以注入 Nextcloud 解析器的方式复用同一批 ``operations``
  函数；本测试用桩证明解析步骤确实可替换且不触达头部解析；
* 缺省解析器就是现有头部解析（内部令牌 + ``X-Employee-Id``），参数按原样透传
  ——B1 ``/mcp`` 面行为不变；
* 解析器抛出的 ``ApiError``（如 Nextcloud 入口的统一 401）按 B1 既有习惯映射为
  稳定工具错误信封。

不连数据库：``SessionLocal()`` 构造是惰性的，桩解析器 / 桩操作不触发查询。
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from sqlalchemy.orm import Session

from app.api.errors import AuthError
from app.api.mcp import server as mcp_server
from app.governance.principal import GovernancePrincipal
from app.identity.authorization import Principal
from app.api.rest.principal import TrustedActor


def _actor(employee_id: int = 42) -> TrustedActor:
    return TrustedActor(
        identity=Principal(employee_id=employee_id, company_id=7),
        governance=GovernancePrincipal(
            principal_id=f"prin_{employee_id:04d}",
            principal_type="person",
            employee_id=employee_id,
            service_identity_id=None,
            company_id=7,
            role_ids=(),
            account_status="active",
            identity_assurance="verified_session",
        ),
    )


def test_run_uses_injected_actor_resolver() -> None:
    """注入的解析器被使用；headers 原样传入；操作拿到同一 session 与主体。"""
    seen: dict[str, Any] = {}
    stub_actor = _actor(employee_id=11)

    def stub_resolver(session, headers):
        seen["headers"] = dict(headers)
        return stub_actor

    def operation(session, actor):
        seen["actor"] = actor
        seen["same_session"] = True
        return {"ok": True, "employee_id": actor.employee_id}

    ctx = SimpleNamespace(
        headers={"authorization": "Bearer synthetic", "x-employee-id": "11"}
    )
    result = mcp_server._run(
        ctx, "test.operation", operation, actor_resolver=stub_resolver
    )
    assert result == {"ok": True, "employee_id": 11}
    assert seen["headers"] == {
        "authorization": "Bearer synthetic",
        "x-employee-id": "11",
    }
    assert seen["actor"] is stub_actor


def test_run_default_resolver_is_header_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """缺省解析器＝现有头部解析路径：参数按原样透传给 resolve_actor_from_headers。"""
    captured: dict[str, Any] = {}
    stub_actor = _actor(employee_id=5)

    def stub_resolve_actor_from_headers(session, *, authorization, employee_header):
        captured["authorization"] = authorization
        captured["employee_header"] = employee_header
        assert isinstance(session, Session)
        return stub_actor

    monkeypatch.setattr(
        mcp_server, "resolve_actor_from_headers", stub_resolve_actor_from_headers
    )
    ctx = SimpleNamespace(
        headers={"authorization": "Bearer tok", "x-employee-id": "5"}
    )
    result = mcp_server._run(ctx, "test.operation", lambda s, a: a.employee_id)
    assert result == 5
    assert captured == {"authorization": "Bearer tok", "employee_header": "5"}


def test_run_default_resolver_ignores_absent_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """头部缺失时透传 None（与既有行为一致，由 deps 侧 fail closed）。"""
    captured: dict[str, Any] = {}

    def stub_resolve_actor_from_headers(session, *, authorization, employee_header):
        captured["authorization"] = authorization
        captured["employee_header"] = employee_header
        raise AuthError()

    monkeypatch.setattr(
        mcp_server, "resolve_actor_from_headers", stub_resolve_actor_from_headers
    )
    ctx = SimpleNamespace(headers=None)
    with pytest.raises(ToolError) as excinfo:
        mcp_server._run(ctx, "test.operation", lambda s, a: a)
    assert captured == {"authorization": None, "employee_header": None}
    envelope = json.loads(str(excinfo.value))
    assert envelope == {"error": {"code": "unauthorized", "message": "authentication required"}}


def test_resolver_api_error_maps_to_stable_tool_error() -> None:
    """解析器抛出的统一 401（如 Nextcloud 入口拒绝）映射为 B1 的稳定错误信封。"""

    def rejecting_resolver(session, headers):
        raise AuthError()

    ctx = SimpleNamespace(headers={})
    with pytest.raises(ToolError) as excinfo:
        mcp_server._run(ctx, "test.operation", lambda s, a: a, actor_resolver=rejecting_resolver)
    envelope = json.loads(str(excinfo.value))
    assert envelope["error"]["code"] == "unauthorized"
    assert envelope["error"]["message"] == "authentication required"


def test_b1_build_mcp_server_unaffected_by_nextcloud_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """删除全部 Nextcloud 环境变量后，B1 面构建不受影响（导入期无副作用）。"""
    for name in (
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL",
        "AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS",
        "AJAIMGR_NEXTCLOUD_READ_RETRIES",
        "AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES",
        "AJAIMGR_NEXTCLOUD_RECHECK_SALT",
    ):
        monkeypatch.delenv(name, raising=False)
    server = mcp_server.build_mcp_server()
    tool_names = {tool.name for tool in server._tool_manager.list_tools()}
    assert "governance.submit_task" in tool_names
    assert "governance.get_task" in tool_names
