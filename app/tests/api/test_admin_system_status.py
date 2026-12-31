"""Integration tests for the read-only system status page (Issue #216).

Covers:
- RBAC fail-closed: only identity/manage/company may view; denial writes admin.deny
- unauthenticated access redirects to login; POST is rejected (GET-only router)
- security headers on success
- empty-org defaults: admin entry responsive, Hub/model routing unknown,
  channels not-configured, empty service catalog
- service health rules: no check time -> unknown; disabled services hide health;
  recorded health shown with catalog check time only
- channel rules: active/unverified/revoked binding counts, recent failure ->
  error, historical failure -> unknown (no current anomaly), static whitelist
  for error codes, unknown channel types merged without echoing raw values
- strict company isolation and service visibility matching admin_services
  (registrar-only unbound, explicit binding, shared binding; fail-closed)
- masking: no token hashes/plaintext, channel external ids or endpoint config
- read-only GET: notification/binding rows unchanged after render
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_status import _fmt_dt
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.lifecycle import (
    publish_service,
    suspend_service,
    update_service_health,
    verify_service,
)
from app.dispatch.catalog.service import register_service
from app.identity.authorization import Principal
from app.identity.hub_tokens import hash_token, issue_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.tests.api.conftest import TOKEN_ENV, World
from app.tests.dispatch.helpers import FakeResolver, default_egress_policy
from app.workflow.models import Notification


@pytest.fixture(autouse=True)
def _cleanup_status_tables(engine: Engine, world: World) -> Iterator[None]:
    """Truncate tables with RESTRICT FKs or append-only triggers before world teardown."""
    yield
    with Session(engine) as session:
        session.execute(
            text(
                "TRUNCATE TABLE "
                "notifications, hub_tokens, employee_channel_bindings, "
                "dispatch_service_companies, dispatch_services "
                "CASCADE"
            )
        )
        session.commit()


@pytest.fixture()
def admin_client(
    api_token: str, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    with TestClient(
        create_app(), base_url="http://localhost:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient, employee_no: str, *, token: str = "w1-11-test-internal-token"
) -> None:
    response = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert response.status_code == 303, response.text


def _create_second_company(engine: Engine) -> tuple[int, int, str]:
    with Session(engine) as session:
        other_company = Company(name="Status Other Corp", status="active")
        session.add(other_company)
        session.flush()
        other_admin = Employee(
            company_id=other_company.id,
            employee_no="STS-OTHER-ADM",
            status="active",
        )
        session.add(other_admin)
        session.flush()
        sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin_role is not None
        session.add(
            EmployeeRole(employee_id=other_admin.id, role_id=sysadmin_role.id)
        )
        session.commit()
        return other_company.id, other_admin.id, other_admin.employee_no


def _service_decl(service_key: str) -> dict[str, object]:
    return {
        "service_key": service_key,
        "name": f"Service {service_key}",
        "transport_protocol": "https",
        "endpoint_url": "https://api.example.com/v1",
        "auth_mode": "oauth2_client_credentials",
        "driver_kind": "http_template",
        "egress_policy": default_egress_policy(),
    }


def _row_html(html: str, marker: str) -> str:
    """Return the first table row containing marker (data row, not header)."""
    for chunk in html.split("<tr>"):
        if marker in chunk:
            return chunk.split("</tr>", 1)[0]
    raise AssertionError(f"row containing {marker!r} not found")


def _card_html(html: str, title: str) -> str:
    for chunk in html.split('<div class="card">'):
        if f"<h2>{title}</h2>" in chunk:
            return chunk.split("</div>", 1)[0]
    raise AssertionError(f"card {title!r} not found")


def _first_body_row(html: str, section_marker: str) -> str:
    section = html.split(section_marker, 1)[1]
    tbody = section.split("<tbody>", 1)[1]
    return tbody.split("<tr>", 1)[1].split("</tr>", 1)[0]


# --- 1. RBAC, unauthenticated redirect, GET-only & security headers ----------


def test_system_status_requires_identity_manage_and_get_only(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    anon = admin_client.get("/admin/system-status")
    assert anon.status_code == 303
    assert anon.headers["location"] == "/admin/login"

    _login(admin_client, world.claimant.employee_no)
    denied = admin_client.get("/admin/system-status")
    assert denied.status_code == 403
    assert "无权限" in denied.text

    with Session(engine) as session:
        denies = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "admin.deny",
                AuditEvent.actor_id == world.claimant.id,
            )
        ).all()
    assert len(denies) == 1
    assert denies[0].resource_type == "admin_system_status"
    assert denies[0].details["attempted_action"] == "view"
    assert denies[0].details["reason"] == "missing_permission"

    admin_client.cookies.clear()
    _login(admin_client, world.sysadmin.employee_no)
    ok = admin_client.get("/admin/system-status")
    assert ok.status_code == 200
    assert "系统状态" in ok.text
    assert ok.headers.get("cache-control") == "no-store, max-age=0"
    assert ok.headers.get("pragma") == "no-cache"
    assert ok.headers.get("referrer-policy") == "no-referrer"

    # GET-only surface: mutating verbs are rejected.
    post = admin_client.post("/admin/system-status")
    assert post.status_code == 405


# --- 2. Empty org defaults & honest "unknown" signals ------------------------


def test_empty_org_defaults_unknown_unconfigured_and_empty_states(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    html = resp.text

    assert "本组织暂无渠道绑定与投递记录" in html
    assert "当前组织暂无可见服务记录" in html
    assert "本组织暂无 Hub 令牌记录（不代表未部署独立 Hub）" in html

    admin_card = _card_html(html, "管理入口")
    assert "运行中" in admin_card
    assert "本次请求" in admin_card
    assert "最近检查时间（UTC）" in admin_card

    hub_card = _card_html(html, "独立 Hub")
    assert "未知" in hub_card
    assert "不做网络探测" in hub_card
    assert "不代表进程健康" in hub_card

    channels_card = _card_html(html, "可选渠道")
    assert "未配置" in channels_card

    routing_card = _card_html(html, "模型路由")
    assert "未知" in routing_card
    assert "不做探测" in routing_card


# --- 3. Service health rules: no check time -> unknown, disabled hides health -


def test_service_health_rules_and_disabled_services_hide_health(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    resolver = FakeResolver()
    with Session(engine) as session:
        svc_ok = register_service(
            session, _service_decl("status.healthy"), actor_id=world.sysadmin.id
        )
        svc_ok = verify_service(
            session, svc_ok.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc_ok = publish_service(
            session,
            svc_ok.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[world.company.id],
            expected_contract_hash=svc_ok.contract_hash,
        )
        svc_ok = update_service_health(
            session, svc_ok.id, health_status="healthy", actor_id=world.sysadmin.id
        )
        assert svc_ok.health_checked_at is not None
        ok_checked_at = svc_ok.health_checked_at.astimezone(UTC).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        svc_bad = register_service(
            session, _service_decl("status.unhealthy"), actor_id=world.sysadmin.id
        )
        svc_bad = verify_service(
            session, svc_bad.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc_bad = publish_service(
            session,
            svc_bad.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[world.company.id],
            expected_contract_hash=svc_bad.contract_hash,
        )
        update_service_health(
            session, svc_bad.id, health_status="unhealthy", actor_id=world.sysadmin.id
        )

        # Legacy/inconsistent row: recorded healthy but never checked -> must be unknown.
        svc_no_check = register_service(
            session, _service_decl("status.nocheck"), actor_id=world.sysadmin.id
        )
        svc_no_check.health_status = "healthy"
        svc_no_check.health_checked_at = None

        # Disabled (suspended) service with a previously recorded healthy status.
        svc_suspended = register_service(
            session, _service_decl("status.suspended"), actor_id=world.sysadmin.id
        )
        svc_suspended = verify_service(
            session, svc_suspended.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc_suspended = publish_service(
            session,
            svc_suspended.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[world.company.id],
            expected_contract_hash=svc_suspended.contract_hash,
        )
        update_service_health(
            session, svc_suspended.id, health_status="healthy", actor_id=world.sysadmin.id
        )
        suspend_service(
            session, svc_suspended.id, actor_id=world.sysadmin.id, reason="manual"
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    html = resp.text

    # Only the checked healthy service may render a recorded healthy value.
    assert html.count("正常（目录记录）") == 1
    assert html.count("异常（目录记录）") == 1

    ok_row = _row_html(html, "status.healthy")
    assert "已发布" in ok_row
    assert "正常（目录记录）" in ok_row
    assert ok_checked_at in ok_row

    bad_row = _row_html(html, "status.unhealthy")
    assert "异常（目录记录）" in bad_row

    no_check_row = _row_html(html, "status.nocheck")
    assert "未知" in no_check_row
    assert "正常（目录记录）" not in no_check_row

    suspended_row = _row_html(html, "status.suspended")
    assert "已暂停（已禁用）" in suspended_row
    assert "正常（目录记录）" not in suspended_row
    assert "—" in suspended_row


# --- 4. Channel signals: recent failure, whitelist, masking, read-only -------


def test_channel_recent_failure_whitelist_masking_and_read_only(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    now = datetime.now(UTC)
    with Session(engine) as session:
        session.add_all(
            [
                EmployeeChannelBinding(
                    employee_id=world.claimant.id,
                    channel_type="weixin",
                    external_user_id="wx-status-active-verified",
                    status="active",
                    verified_at=now - timedelta(days=1),
                ),
                EmployeeChannelBinding(
                    employee_id=world.manager.id,
                    channel_type="weixin",
                    external_user_id="wx-status-active-unverified",
                    status="active",
                    verified_at=None,
                ),
                EmployeeChannelBinding(
                    employee_id=world.outsider.id,
                    channel_type="weixin",
                    external_user_id="wx-status-revoked",
                    status="revoked",
                    verified_at=now - timedelta(days=2),
                ),
                EmployeeChannelBinding(
                    employee_id=world.claimant.id,
                    channel_type="legacy_custom_channel",
                    external_user_id="wx-legacy-secret-01",
                    status="active",
                    verified_at=now,
                ),
                Notification(
                    recipient_id=world.claimant.id,
                    channel_type="weixin",
                    event_type="task.awaiting_confirmation",
                    dedup_key=f"status-recent-failed-{world.claimant.id}",
                    payload={},
                    delivery_status="failed",
                    attempt_count=3,
                    last_error="notification_content_invalid",
                    updated_at=now - timedelta(hours=1),
                ),
                Notification(
                    recipient_id=world.claimant.id,
                    channel_type="weixin",
                    event_type="task.awaiting_confirmation",
                    dedup_key=f"status-recent-sent-{world.claimant.id}",
                    payload={},
                    delivery_status="sent",
                    attempt_count=1,
                    last_error=None,
                    updated_at=now - timedelta(hours=2),
                ),
            ]
        )
        session.commit()

    def _counts() -> tuple[int, int]:
        with Session(engine) as session:
            notifications = session.scalar(
                select(func.count()).select_from(Notification)
            )
            bindings = session.scalar(
                select(func.count()).select_from(EmployeeChannelBinding)
            )
            return int(notifications or 0), int(bindings or 0)

    before = _counts()
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    assert _counts() == before
    html = resp.text

    weixin_row = _row_html(html, "微信")
    assert "异常" in weixin_row
    assert "badge revoked" in weixin_row
    assert "近 24 小时内存在失败投递" in weixin_row
    assert "notification_content_invalid" in weixin_row
    # Columns: active=2, revoked=1, verified=2, sent=1, pending=0, failed=1
    assert re.findall(r"<td>(\d+)</td>", weixin_row) == [
        "2",
        "1",
        "2",
        "1",
        "0",
        "1",
    ]

    # Unknown channel types are merged and never echoed verbatim.
    unknown_row = _row_html(html, "未识别渠道")
    assert "未知" in unknown_row
    assert "legacy_custom_channel" not in html
    assert "wx-legacy-secret-01" not in html
    assert "wx-status-active-verified" not in html
    assert "wx-status-active-unverified" not in html
    assert "wx-status-revoked" not in html


# --- 5. Historical failure is not a current anomaly; unlisted errors masked ---


def test_channel_historical_failure_and_unlisted_error_are_not_current_anomaly(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    now = datetime.now(UTC)
    with Session(engine) as session:
        session.add(
            EmployeeChannelBinding(
                employee_id=world.claimant.id,
                channel_type="weixin",
                external_user_id="wx-status-historical",
                status="active",
                verified_at=now - timedelta(days=1),
            )
        )
        session.add(
            Notification(
                recipient_id=world.claimant.id,
                channel_type="weixin",
                event_type="task.awaiting_confirmation",
                dedup_key=f"status-historical-failed-{world.claimant.id}",
                payload={},
                delivery_status="failed",
                attempt_count=1,
                last_error="wechat_sdk_errcode_45009",
                updated_at=now - timedelta(hours=48),
            )
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    html = resp.text

    weixin_row = _row_html(html, "微信")
    assert "未知" in weixin_row
    assert "badge revoked" not in weixin_row
    assert '<span class="badge neutral">未知</span>' in weixin_row
    assert "仅历史失败，不推断当前异常" in weixin_row
    # Arbitrary channel SDK error codes are never exported.
    assert "wechat_sdk_errcode_45009" not in html
    assert "notification_delivery_failed" in weixin_row


def test_channel_all_bindings_revoked_is_disabled(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    now = datetime.now(UTC)
    with Session(engine) as session:
        session.add(
            EmployeeChannelBinding(
                employee_id=world.claimant.id,
                channel_type="weixin",
                external_user_id="wx-status-only-revoked",
                status="revoked",
                verified_at=now - timedelta(days=1),
            )
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    html = resp.text
    weixin_row = _row_html(html, "微信")
    assert "已禁用" in weixin_row
    assert "渠道绑定记录" in weixin_row
    assert "已禁用" in _card_html(html, "可选渠道")


# --- 6. Company isolation, service visibility & Hub lifecycle masking --------


def test_system_status_company_isolation_visibility_and_hub_masking(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    other_co_id, other_admin_id, other_admin_no = _create_second_company(engine)
    resolver = FakeResolver()
    now = datetime.now(UTC)
    with Session(engine) as session:
        # Company-1 only: unbound but registered by company 1 (registrar rule).
        register_service(
            session, _service_decl("status.c1only"), actor_id=world.sysadmin.id
        )

        # Shared: explicitly published to both companies.
        svc_shared = register_service(
            session, _service_decl("status.shared"), actor_id=world.sysadmin.id
        )
        svc_shared = verify_service(
            session, svc_shared.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc_shared = publish_service(
            session,
            svc_shared.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[world.company.id, other_co_id],
            expected_contract_hash=svc_shared.contract_hash,
        )

        # Company-2 only: registered by company 1 but bound only to company 2;
        # fail-closed binding means company 1 must NOT see it.
        svc_c2 = register_service(
            session, _service_decl("status.c2only"), actor_id=world.sysadmin.id
        )
        svc_c2 = verify_service(
            session, svc_c2.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc_c2 = publish_service(
            session,
            svc_c2.id,
            approver_employee_id=other_admin_id,
            company_ids=[other_co_id],
            expected_contract_hash=svc_c2.contract_hash,
        )

        session.add(
            EmployeeChannelBinding(
                employee_id=world.claimant.id,
                channel_type="weixin",
                external_user_id="wx-c1-iso-01",
                status="active",
                verified_at=now,
            )
        )
        session.add(
            Notification(
                recipient_id=world.claimant.id,
                channel_type="weixin",
                event_type="task.awaiting_confirmation",
                dedup_key=f"status-iso-{world.claimant.id}",
                payload={},
                delivery_status="failed",
                attempt_count=2,
                last_error="notification_recipient_unresolved",
                updated_at=now - timedelta(minutes=30),
            )
        )
        issued = issue_token(
            session,
            principal=Principal(
                employee_id=world.sysadmin.id, company_id=world.company.id
            ),
            employee_id=world.claimant.id,
            scopes=["hub.read"],
            ttl=3600,
            now=now,
        )
        token_hash = hash_token(issued.plaintext_token)
        token_plaintext = issued.plaintext_token
        session.commit()

    # Company 1 sees its registrar-only service, the shared service, and its own
    # channel/token signals; company 2-only service is hidden.
    _login(admin_client, world.sysadmin.employee_no)
    c1_resp = admin_client.get("/admin/system-status")
    assert c1_resp.status_code == 200
    c1 = c1_resp.text
    assert "status.c1only" in c1
    assert "status.shared" in c1
    assert "status.c2only" not in c1
    assert "notification_recipient_unresolved" in c1
    assert "wx-c1-iso-01" not in c1
    assert token_hash not in c1
    assert token_plaintext not in c1
    assert "api.example.com" not in c1
    assert "oauth2_client_credentials" not in c1
    assert "异常" in _row_html(c1, "微信")
    # Hub lifecycle record: 1 active / 1 total, status still unknown.
    assert "未知" in _card_html(c1, "独立 Hub")
    hub_row = _first_body_row(c1, "独立 Hub 令牌生命周期记录（本组织）")
    assert re.findall(r"<td>(\d+)</td>", hub_row) == ["1", "1"]

    # Company 2 sees the shared service and its own bound service only.
    admin_client.cookies.clear()
    _login(admin_client, other_admin_no)
    c2_resp = admin_client.get("/admin/system-status")
    assert c2_resp.status_code == 200
    c2 = c2_resp.text
    assert "status.c2only" in c2
    assert "status.shared" in c2
    assert "status.c1only" not in c2
    assert "notification_recipient_unresolved" not in c2
    assert "wx-c1-iso-01" not in c2
    assert "本组织暂无渠道绑定与投递记录" in c2
    assert "本组织暂无 Hub 令牌记录（不代表未部署独立 Hub）" in c2
    assert "未配置" in _card_html(c2, "可选渠道")
    assert "正常（目录记录）" not in c2
    assert "异常（目录记录）" not in c2


# --- 7. Explicit binding visibility for another company ----------------------


def test_service_visible_only_via_explicit_binding_and_shared_guard(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    other_co_id, _other_admin_id, _other_admin_no = _create_second_company(engine)
    resolver = FakeResolver()
    with Session(engine) as session:
        svc = register_service(
            session, _service_decl("status.bound"), actor_id=world.sysadmin.id
        )
        svc = verify_service(
            session, svc.id, actor_id=world.sysadmin.id, resolver=resolver
        )
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[other_co_id],
            expected_contract_hash=svc.contract_hash,
        )
        session.commit()

    # Owner/registrar company does NOT see a service explicitly bound elsewhere.
    _login(admin_client, world.sysadmin.employee_no)
    c1 = admin_client.get("/admin/system-status")
    assert c1.status_code == 200
    assert "status.bound" not in c1.text
    assert "当前组织暂无可见服务记录" in c1.text


# --- 8. Rendered timestamps normalize non-UTC offsets to UTC -----------------


def test_rendered_timestamps_normalize_non_utc_offsets_to_utc(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    """A +08:00-aware failure time must render as the UTC wall clock."""
    now = datetime.now(UTC)
    failed_at = (now - timedelta(minutes=5)).astimezone(
        timezone(timedelta(hours=8))
    )
    utc_text = failed_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    offset_text = failed_at.strftime("%Y-%m-%d %H:%M:%S")
    assert utc_text != offset_text
    # 直接断言格式化函数本身：数据库 timestamptz 往返会把值规整为 UTC，
    # 页面级断言因此失去鉴别力，回归必须落在 _fmt_dt 上。
    assert _fmt_dt(failed_at) == utc_text
    assert _fmt_dt(failed_at) != offset_text
    with Session(engine) as session:
        session.add(
            EmployeeChannelBinding(
                employee_id=world.claimant.id,
                channel_type="weixin",
                external_user_id="wx-status-tz-01",
                status="active",
                verified_at=now,
            )
        )
        session.add(
            Notification(
                recipient_id=world.claimant.id,
                channel_type="weixin",
                event_type="task.awaiting_confirmation",
                dedup_key=f"status-tz-{world.claimant.id}",
                payload={},
                delivery_status="failed",
                attempt_count=1,
                last_error="notification_delivery_error",
                updated_at=failed_at,
            )
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/system-status")
    assert resp.status_code == 200
    html = resp.text
    weixin_row = _row_html(html, "微信")
    assert "最近失败（UTC）" in html
    assert utc_text in weixin_row
    assert offset_text not in weixin_row
    assert "异常" in weixin_row
    assert "notification_delivery_error" in weixin_row
