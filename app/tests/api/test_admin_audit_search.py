"""Integration tests for the audit search page (Issue #216).

覆盖 ``GET /admin/audit`` 的 P0 审计检索能力：

* 时间窗 / 操作主体 / 动作 / 资源标识 / 事件编号筛选与非法输入提示；
* 键集游标翻页：超过 200 条事件逐页走完，无重复、无遗漏，翻页期间新增事件
  也不造成错位；
* 筛选前后保持 ``audit/read`` 最宽 scope 的可见范围，跨公司事件与其标识绝不出现；
* ``details`` 白名单脱敏：原始 JSON、敏感键值与非 dict 形态都不渲染、不报错；
* 请求/任务关联链接必须同时满足 ``identity/manage/company`` 权限与本公司真实
  ``HubRequest`` / ``Task`` 记录；trace id 等虚构标识、跨公司记录只显示纯文本；
* ``authorized`` scope 占位语义保持「仅自身」；无权限 403；安全头保持。
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.identity.models import EmployeeRole, Role
from app.plans.models import HubRequest
from app.tasks.models import Task
from app.tests.api.conftest import TEST_TOKEN, TOKEN_ENV, World

_T0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
_PAGE_ACTION_RE = re.compile(r"bulk\.audit\.page\.\d{3}")
_ID_CELL_RE = re.compile(r"<td>(\d+)</td>")
_NEXT_LINK_RE = re.compile(
    r'<a[^>]*href="(/admin/audit\?[^"]*)"[^>]*>下一页</a>'
)


def _truncate_tables(engine: Engine) -> None:
    """清空本模块触碰的业务表（与 test_admin_console_batch2 同一隔离模式）。

    tasks / requests 被 task_events、plans 等子表以外键引用，单独截断会直接
    报外键错误；必须按 batch2 的整表清单在同一条 TRUNCATE 里用 CASCADE，让
    PostgreSQL 自行解析外键图。audit_events 日常只增不改（行级触发器只拦
    UPDATE/DELETE），TRUNCATE 不触发行级触发器，可以安全清空。
    """
    with Session(engine) as session:
        session.execute(
            text(
                "TRUNCATE TABLE "
                "audit_events, online_handoffs, step_outputs, plan_budget_ledger, "
                "plan_step_tasks, plan_steps, plans, clarification_questions, "
                "business_operation_tasks, business_operations, requests, "
                "task_events, task_attempts, task_leases, "
                "task_confirmations, tasks, "
                "execution_grants, governance_decisions, governance_delegations, "
                "governance_policy_versions, service_identity_roles, service_identities, "
                "dispatch_capability_companies, dispatch_capabilities, "
                "dispatch_service_companies, dispatch_services "
                "CASCADE"
            )
        )
        session.commit()


@pytest.fixture(autouse=True)
def _isolate_audit_search_tables(engine: Engine, world: World) -> Iterator[None]:
    """每个用例结束后清空审计账本与运行时表（与 test_admin_console_batch2 同型）。

    签名声明 world 依赖（与 batch2 一致），保证本清理先于 world 拆除公司执行，
    避免 requests / tasks 对 companies 的 RESTRICT 使夹具拆除失败；精确计数
    依赖的是每用例新建的公司与员工，历史账本行对本用例不可见。
    """
    yield
    _truncate_tables(engine)


@pytest.fixture()
def admin_app(api_token: str, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    return create_app()


@pytest.fixture()
def admin_client(admin_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(
        admin_app, base_url="http://127.0.0.1:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient, employee_no: str, *, token: str = TEST_TOKEN
) -> str:
    response = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert response.status_code == 303, response.text
    return employee_no


def _employee_with_roles(
    engine: Engine,
    world: World,
    employee_no: str,
    role_names: list[str],
) -> SimpleNamespace:
    """在测试公司创建员工并授予若干种子角色，返回已提交的编号视图。"""
    with Session(engine) as session:
        employee = Employee(
            company_id=world.company.id,
            employee_no=employee_no,
            status="active",
        )
        session.add(employee)
        session.flush()
        for role_name in role_names:
            role = session.scalar(select(Role).where(Role.name == role_name))
            assert role is not None, f"role {role_name!r} not seeded"
            session.add(EmployeeRole(employee_id=employee.id, role_id=role.id))
        session.commit()
        return SimpleNamespace(id=employee.id, employee_no=employee_no)


def _insert_event(
    engine: Engine,
    *,
    actor_id: int | None,
    action: str,
    resource_type: str = "probe",
    resource_id: str | None = None,
    request_id: str | None = None,
    details: object | None = None,
    created_at: datetime | None = None,
) -> int:
    with Session(engine) as session:
        event = AuditEvent(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            details=details,
            created_at=created_at or _T0,
        )
        session.add(event)
        session.commit()
        return int(event.id)


def _insert_request(
    engine: Engine,
    *,
    company_id: int,
    request_id: str,
    requester_principal_id: str,
) -> None:
    """构造最小合法 ``HubRequest`` 记录（对齐表上的格式 CHECK）。"""
    with Session(engine) as session:
        session.add(
            HubRequest(
                request_id=request_id,
                company_id=company_id,
                requester_principal_id=requester_principal_id,
                source="mcp",
                idempotency_key=f"idem-{request_id}",
                input_hash="a" * 64,
                normalized_input={"goal": "audit-search-probe"},
            )
        )
        session.commit()


def _insert_task(
    engine: Engine,
    *,
    company_id: int,
    task_id: str,
    requester_principal_id: str = "prin_w216_link",
) -> None:
    """构造最小合法 ``Task`` 记录（对齐表上的格式 CHECK）。"""
    with Session(engine) as session:
        session.add(
            Task(
                company_id=company_id,
                task_id=task_id,
                idempotency_key=f"idem_{task_id}",
                request_hash="sha256:" + "b" * 64,
                correlation_id=f"corr_{task_id}",
                requester_principal_id=requester_principal_id,
            )
        )
        session.commit()


# --- 1. 超过 200 条的键集翻页 ---------------------------------------------------


def test_pagination_over_200_events_is_complete_and_stable(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-page", ["finance_lead"])
    with Session(engine) as session:
        for i in range(205):
            session.add(
                AuditEvent(
                    actor_id=lead.id,
                    action=f"bulk.audit.page.{i:03d}",
                    resource_type="bulk_page",
                    resource_id=f"row-{i:03d}",
                    created_at=_T0 + timedelta(seconds=i),
                )
            )
        session.commit()
        expected_ids = list(
            session.scalars(
                select(AuditEvent.id)
                .where(AuditEvent.resource_type == "bulk_page")
                .order_by(AuditEvent.id.desc())
            )
        )

    _login(admin_client, lead.employee_no)
    seen_ids: list[int] = []
    seen_actions: list[str] = []
    page_sizes: list[int] = []
    # 用 resource_type=bulk_page 过滤：登录产生的 admin.login 事件与本筛选
    # 不相交，不会混入任何一页；翻页链接经 echo 自动携带该条件。
    url: str | None = "/admin/audit?page_size=50&resource_type=bulk_page"
    pages = 0
    while url:
        response = admin_client.get(url)
        assert response.status_code == 200, response.text
        page_ids = [int(m) for m in _ID_CELL_RE.findall(response.text)]
        page_actions = _PAGE_ACTION_RE.findall(response.text)
        assert len(page_ids) == len(page_actions)
        if pages == 0:
            assert "筛选范围内共 205 条记录" in response.text
            # 翻页中途插入一条新事件：它位于游标之前，绝不能把后续页挤出重复或遗漏。
            _insert_event(
                engine,
                actor_id=lead.id,
                action="bulk.audit.late.999",
                resource_type="bulk_page",
                created_at=_T0 + timedelta(hours=1),
            )
        else:
            assert "bulk.audit.late.999" not in response.text
            assert "筛选范围内共 206 条记录" in response.text
        seen_ids.extend(page_ids)
        seen_actions.extend(page_actions)
        page_sizes.append(len(page_ids))
        pages += 1
        match = _NEXT_LINK_RE.search(response.text)
        url = html.unescape(match.group(1)) if match else None

    assert pages == 5
    assert page_sizes == [50, 50, 50, 50, 5]
    assert len(seen_actions) == 205
    assert len(set(seen_actions)) == 205
    assert sorted(seen_actions) == [
        f"bulk.audit.page.{i:03d}" for i in range(205)
    ]
    assert seen_ids == expected_ids


# --- 2. 时间窗筛选与非法输入 ----------------------------------------------------


def test_time_window_filters_and_invalid_datetime_is_reported(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-time", ["finance_lead"])
    _insert_event(
        engine,
        actor_id=lead.id,
        action="tw.old",
        created_at=_T0 - timedelta(hours=2),
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="tw.mid",
        created_at=_T0 - timedelta(hours=1),
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="tw.new",
        created_at=_T0 + timedelta(hours=1),
    )
    _login(admin_client, lead.employee_no)

    response = admin_client.get(
        "/admin/audit", params={"created_from": "2026-06-01 11:00:00"}
    )
    assert response.status_code == 200
    assert "tw.old" not in response.text
    assert "tw.mid" in response.text
    assert "tw.new" in response.text

    response = admin_client.get(
        "/admin/audit", params={"created_to": "2026-06-01 11:00:00"}
    )
    assert response.status_code == 200
    assert "tw.old" in response.text
    assert "tw.mid" in response.text
    assert "tw.new" not in response.text

    response = admin_client.get(
        "/admin/audit",
        params={
            "created_from": "2026-06-01 11:00",
            "created_to": "2026-06-01 12:30",
        },
    )
    assert response.status_code == 200
    assert "tw.old" not in response.text
    assert "tw.mid" in response.text
    assert "tw.new" not in response.text

    # 仅填日期：「时间至」含当日全天（UTC），三条事件都在 2026-06-01。
    response = admin_client.get(
        "/admin/audit",
        params={"created_from": "2026-06-01", "created_to": "2026-06-01"},
    )
    assert response.status_code == 200
    assert "tw.old" in response.text
    assert "tw.mid" in response.text
    assert "tw.new" in response.text

    response = admin_client.get(
        "/admin/audit", params={"created_from": "not-a-date"}
    )
    assert response.status_code == 200
    assert "格式不正确" in response.text
    # 非法条件被忽略，其余结果仍按可见范围展示。
    assert "tw.old" in response.text
    assert "tw.mid" in response.text
    assert "tw.new" in response.text


# --- 3. 操作主体筛选与跨公司隔离 -------------------------------------------------


def test_actor_filter_and_cross_company_isolation(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-actor", ["finance_lead"])
    worker = _employee_with_roles(engine, world, "E-audit-worker", [])
    with Session(engine) as session:
        other_company = Company(name="W216 OTHER")
        session.add(other_company)
        session.flush()
        stranger = Employee(
            company_id=other_company.id,
            employee_no="OUT-216",
            status="active",
        )
        session.add(stranger)
        session.flush()
        other_company_id = other_company.id
        stranger_id = stranger.id
        session.commit()

    _insert_event(
        engine, actor_id=worker.id, action="af.worker", resource_id="af-worker"
    )
    _insert_event(engine, actor_id=lead.id, action="af.lead")
    _insert_event(
        engine,
        actor_id=stranger_id,
        action="af.stranger",
        resource_type="hub_request",
        resource_id="other-resource-216",
        request_id="req_stranger216",
        details={"employee_no": "OUT-216", "reason": "other-company-secret"},
    )
    _login(admin_client, lead.employee_no)

    # 不加筛选：只见本公司员工的事件，跨公司事件的任何字段都不出现。
    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert "af.worker" in response.text
    assert "af.lead" in response.text
    assert "af.stranger" not in response.text
    assert "OUT-216" not in response.text
    assert "req_stranger216" not in response.text
    assert "other-resource-216" not in response.text
    assert "other-company-secret" not in response.text

    # 工号筛选（精确匹配）。
    response = admin_client.get(
        "/admin/audit", params={"actor": worker.employee_no}
    )
    assert response.status_code == 200
    assert "af.worker" in response.text
    assert "af.lead" not in response.text

    # 员工编号筛选（纯数字）。
    response = admin_client.get(
        "/admin/audit", params={"actor": str(worker.id)}
    )
    assert response.status_code == 200
    assert "af.worker" in response.text
    assert "af.lead" not in response.text

    response = admin_client.get(
        "/admin/audit", params={"actor": lead.employee_no}
    )
    assert response.status_code == 200
    assert "af.lead" in response.text
    assert "af.worker" not in response.text

    # 跨公司员工的工号可以解析到员工记录，但与可见范围求交后为空：不泄露该员工事件。
    response = admin_client.get("/admin/audit", params={"actor": "OUT-216"})
    assert response.status_code == 200
    assert "没有符合条件的审计记录" in response.text
    assert "af.stranger" not in response.text
    assert "req_stranger216" not in response.text

    # 不存在的操作主体给出中文提示。
    response = admin_client.get("/admin/audit", params={"actor": "GHOST-216"})
    assert response.status_code == 200
    assert "未找到匹配的操作主体" in response.text
    assert "af.stranger" not in response.text


# --- 4. 动作 / 资源 / 事件编号筛选与 LIKE 转义 -----------------------------------


def test_action_resource_and_event_id_filters_with_like_escaping(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-filter", ["finance_lead"])
    percent_id = _insert_event(
        engine,
        actor_id=lead.id,
        action="wx.y%z.open",
        resource_type="contract",
        resource_id="R-100",
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="wx.yxz.open",
        resource_type="contract",
        resource_id="R-200",
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="task.link.demo",
        resource_type="task",
        resource_id="TSK-216",
        request_id="req_demo216",
    )
    _login(admin_client, lead.employee_no)

    # 「%」按字面量匹配，不能当通配符把 wx.yxz.open 也查出来。
    response = admin_client.get("/admin/audit", params={"action": "y%z"})
    assert response.status_code == 200
    assert "wx.y%z.open" in response.text
    assert "wx.yxz.open" not in response.text

    response = admin_client.get("/admin/audit", params={"action": ".open"})
    assert response.status_code == 200
    assert "wx.y%z.open" in response.text
    assert "wx.yxz.open" in response.text
    assert "task.link.demo" not in response.text

    response = admin_client.get(
        "/admin/audit", params={"resource_type": "task", "resource_id": "TSK-216"}
    )
    assert response.status_code == 200
    assert "task.link.demo" in response.text
    assert "wx.y%z.open" not in response.text
    assert "筛选范围内共 1 条记录" in response.text

    response = admin_client.get("/admin/audit", params={"resource_id": "TSK-216"})
    assert response.status_code == 200
    assert "task.link.demo" in response.text
    assert "wx.yxz.open" not in response.text

    response = admin_client.get(
        "/admin/audit", params={"resource_type": "contract", "resource_id": "TSK-216"}
    )
    assert response.status_code == 200
    assert "没有符合条件的审计记录" in response.text

    response = admin_client.get(
        "/admin/audit", params={"event_id": str(percent_id)}
    )
    assert response.status_code == 200
    assert "wx.y%z.open" in response.text
    assert "wx.yxz.open" not in response.text
    assert "task.link.demo" not in response.text
    assert "筛选范围内共 1 条记录" in response.text

    response = admin_client.get("/admin/audit", params={"event_id": "12x"})
    assert response.status_code == 200
    assert "必须是正整数" in response.text
    assert "wx.y%z.open" in response.text
    assert "task.link.demo" in response.text

    # 非法游标与每页条数：逐条提示，不报 500。
    response = admin_client.get(
        "/admin/audit", params={"before_id": "abc", "page_size": "-5"}
    )
    assert response.status_code == 200
    assert "「翻页游标」必须是正整数" in response.text
    assert "已按默认值处理" in response.text


# --- 5. details 白名单脱敏与非 dict 防御 ----------------------------------------


def test_details_are_sanitized_and_never_render_raw_json(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-details", ["finance_lead"])
    _insert_event(
        engine,
        actor_id=lead.id,
        action="details.secret",
        resource_type="lease",
        details={
            "fencing_token": "ft-secret-value-216",
            "worker_id": "worker-216",
            "nested": {"hidden": "nested-secret-216"},
            "reason": "approved",
            "employee_no": "E-216",
        },
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="details.none",
        resource_type="lease",
        details=None,
        created_at=_T0 + timedelta(seconds=1),
    )
    _login(admin_client, lead.employee_no)

    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert "ft-secret-value-216" not in response.text
    assert "fencing_token" not in response.text
    assert "worker-216" not in response.text
    assert "nested-secret-216" not in response.text
    # 白名单内的标量键保留，非白名单键与嵌套值折叠为省略计数。
    assert "reason: approved" in response.text
    assert "employee_no: E-216" in response.text
    assert "已省略 3 项详情" in response.text
    # 绝不渲染 JSON 原文花括号形态。
    assert '{"' not in response.text
    assert "details.none" in response.text


def test_details_non_dict_shapes_are_safely_omitted(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-json", ["finance_lead"])
    _insert_event(
        engine,
        actor_id=lead.id,
        action="details.list",
        resource_type="lease",
        details=["secret-list-item-216"],
    )
    _insert_event(
        engine,
        actor_id=lead.id,
        action="details.scalar",
        resource_type="lease",
        details=42,
        created_at=_T0 + timedelta(seconds=1),
    )
    _login(admin_client, lead.employee_no)

    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert "details.list" in response.text
    assert "details.scalar" in response.text
    assert "secret-list-item-216" not in response.text
    assert "已省略 1 项详情" in response.text


# --- 6. 受权关联链接：必须验证权限 + 本公司真实记录 -----------------------------


def test_links_require_permission_and_real_company_scoped_records(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead_admin = _employee_with_roles(
        engine, world, "E-audit-lead-links", ["finance_lead", "sysadmin"]
    )
    lead_plain = _employee_with_roles(
        engine, world, "E-audit-plain-links", ["finance_lead"]
    )
    with Session(engine) as session:
        other_company = Company(name="W216 OTHER LINKS")
        session.add(other_company)
        session.flush()
        other_company_id = other_company.id
        session.commit()

    # 本公司真实 HubRequest / Task。
    _insert_request(
        engine,
        company_id=world.company.id,
        request_id="req_link216a",
        requester_principal_id="prin_w216_link",
    )
    _insert_task(engine, company_id=world.company.id, task_id="task_link216a")
    # 跨公司真实记录（查看者无权打开）。
    _insert_request(
        engine,
        company_id=other_company_id,
        request_id="req_link216b",
        requester_principal_id="prin_w216_other",
    )
    _insert_task(
        engine,
        company_id=other_company_id,
        task_id="task_link216b",
        requester_principal_id="prin_w216_other",
    )

    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.real-request",
        resource_type="hub_request",
        resource_id="req_link216a",
        request_id="req_link216a",
    )
    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.trace-id",
        resource_type="http",
        request_id="trace-abc-216",
    )
    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.cross-request",
        resource_type="hub_request",
        request_id="req_link216b",
    )
    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.real-task",
        resource_type="task",
        resource_id="task_link216a",
    )
    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.ghost-task",
        resource_type="task",
        resource_id="task_ghost216",
    )
    _insert_event(
        engine,
        actor_id=lead_admin.id,
        action="link.cross-task",
        resource_type="task",
        resource_id="task_link216b",
    )

    _login(admin_client, lead_admin.employee_no)
    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert 'href="/admin/requests/req_link216a"' in response.text
    assert 'href="/admin/tasks/task_link216a"' in response.text
    # 跨公司真实记录不生成链接，仅保留纯文本标识。
    assert "/admin/requests/req_link216b" not in response.text
    assert "req_link216b" in response.text
    assert "/admin/tasks/task_link216b" not in response.text
    assert "task_link216b" in response.text
    # trace id 与虚构任务标识验证不到真实记录，绝不生成链接。
    assert "/admin/requests/trace-abc-216" not in response.text
    assert "trace-abc-216" in response.text
    assert "/admin/tasks/task_ghost216" not in response.text
    assert "task_ghost216" in response.text

    # 无 identity/manage/company：即便有真实本公司记录也不生成任何链接。
    admin_client.cookies.clear()
    _login(admin_client, lead_plain.employee_no)
    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert "/admin/requests/" not in response.text
    assert "/admin/tasks/" not in response.text
    assert "req_link216a" in response.text
    assert "task_link216a" in response.text


# --- 7. authorized scope 占位语义、403、安全头与空态 ----------------------------


def test_authorized_scope_placeholder_keeps_own_only_under_filters(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    auditor = _employee_with_roles(engine, world, "E-auditor-216", ["auditor"])
    other = _employee_with_roles(engine, world, "E-auditor-other-216", ["employee"])
    _insert_event(
        engine, actor_id=auditor.id, action="scope.own-216", resource_type="scope"
    )
    _insert_event(
        engine,
        actor_id=other.id,
        action="scope.other-216",
        resource_type="scope",
        created_at=_T0 + timedelta(seconds=1),
    )
    _login(admin_client, auditor.employee_no)

    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert "scope.own-216" in response.text
    assert "scope.other-216" not in response.text

    # 任何筛选都不得放宽 authorized（占位=仅自身）的可见范围。
    response = admin_client.get("/admin/audit", params={"action": "scope"})
    assert response.status_code == 200
    assert "scope.own-216" in response.text
    assert "scope.other-216" not in response.text


def test_audit_page_forbidden_without_audit_scope(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    plain = _employee_with_roles(engine, world, "E-plain-216", ["employee"])
    _login(admin_client, plain.employee_no)
    response = admin_client.get("/admin/audit")
    assert response.status_code == 403
    assert "筛选范围内共" not in response.text


def test_audit_page_security_headers_and_empty_state(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    lead = _employee_with_roles(engine, world, "E-audit-lead-headers", ["finance_lead"])
    _login(admin_client, lead.employee_no)

    response = admin_client.get("/admin/audit")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store, max-age=0"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    # 登录会写 admin.login 审计事件：它真实可见，且是本主体当前唯一事件。
    assert "admin.login" in response.text
    assert "筛选范围内共 1 条记录" in response.text

    # 条件回填：未命中时表单保留用户输入。
    response = admin_client.get(
        "/admin/audit", params={"resource_type": "no-such-type-216"}
    )
    assert response.status_code == 200
    assert "没有符合条件的审计记录" in response.text
    assert "筛选范围内共 0 条记录" in response.text
    assert 'value="no-such-type-216"' in response.text

    _insert_event(
        engine, actor_id=lead.id, action="empty.after", resource_type="no-such-type-216"
    )
    response = admin_client.get(
        "/admin/audit", params={"resource_type": "no-such-type-216"}
    )
    assert response.status_code == 200
    assert "empty.after" in response.text
    assert "筛选范围内共 1 条记录" in response.text
