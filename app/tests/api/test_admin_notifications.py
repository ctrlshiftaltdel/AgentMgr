"""Integration tests for the read-only Notification Center (Issue #216).

Covers:
- company-level ``identity/manage/company`` gate (403 + ``admin.deny`` audit),
  unauthenticated redirect and security headers
- strict read-only behaviour: GET never mutates or re-delivers notifications
- delivery status coexisting with the verified business (task) status
- masked recipients, whitelisted labels, and untrusted payload/link/
  ``last_error``/channel values never echoed into the page
- cross-company isolation for recipients, tasks, and originating requests
- verified task/request entries; hidden when the underlying record is not
  visible to the caller's company
- whitelisted filters and keyset pagination over more than 200 rows, stable
  under concurrent inserts, and safe against malformed cursors/payloads
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_notifications import router as notifications_router
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.lifecycle import (
    publish_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.service import register_capability, register_service
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeRole, Role
from app.integrations.wechat.notification_content import (
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
    GATE_DECIDED,
)
from app.plans.models import Plan, PlanStep, PlanStepTask
from app.plans.service import register_or_get_request
from app.tasks.models import Task
from app.tests.api.conftest import TOKEN_ENV, World
from app.tests.dispatch.helpers import FakeResolver, default_egress_policy
from app.workflow.models import Notification, OutboxEvent

_TEST_EGRESS_RESOLVER = FakeResolver()


def _notification_ids(html_text: str) -> list[int]:
    return [
        int(value)
        for value in re.findall(
            r'data-notification-id="(\d+)"', html_text
        )
    ]


def _next_url(html_text: str) -> str:
    match = re.search(r'href="([^"]+)"[^>]*>\s*下一页', html_text)
    return html.unescape(match.group(1)) if match else ""


def _prev_url(html_text: str) -> str:
    match = re.search(
        r'href="([^"]+)"[^>]*>\s*← 上一页', html_text
    )
    return html.unescape(match.group(1)) if match else ""


@pytest.fixture(autouse=True)
def _cleanup_notification_tables(engine: Engine, world: World) -> Iterator[None]:
    """Truncate FK/RESTRICT tables before ``world`` teardown deletes employees."""
    yield
    with Session(engine) as session:
        session.execute(
            text(
                "TRUNCATE TABLE "
                "notifications, outbox_events, "
                "online_handoffs, step_outputs, plan_budget_ledger, "
                "plan_step_tasks, plan_steps, plans, clarification_questions, "
                "business_operation_tasks, business_operations, requests, "
                "task_events, task_attempts, task_leases, "
                "task_confirmations, tasks, "
                "dispatch_capability_companies, dispatch_capabilities, "
                "dispatch_service_companies, dispatch_services "
                "CASCADE"
            )
        )
        session.commit()


@pytest.fixture()
def admin_app(api_token: str, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    return create_app()


@pytest.fixture()
def admin_client(admin_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(
        admin_app, base_url="http://localhost:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient, employee_no: str, *, token: str = "w1-11-test-internal-token"
) -> None:
    resp = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert resp.status_code == 303, resp.text


def _create_second_company(engine: Engine) -> tuple[int, str, int]:
    """Create another company with a sysadmin and a recipient employee."""
    with Session(engine) as session:
        other_company = Company(name="Notif Other Corp", status="active")
        session.add(other_company)
        session.flush()
        other_admin = Employee(
            company_id=other_company.id,
            employee_no="NOTIF-OTHER-ADM",
            status="active",
        )
        other_recipient = Employee(
            company_id=other_company.id,
            employee_no="NOTIF-OTHER-USR",
            status="active",
        )
        session.add_all([other_admin, other_recipient])
        session.flush()
        sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin_role is not None
        session.add(
            EmployeeRole(employee_id=other_admin.id, role_id=sysadmin_role.id)
        )
        session.commit()
        return other_company.id, other_admin.employee_no, other_recipient.id


def _add_notification(
    session: Session,
    *,
    recipient_id: int,
    dedup_key: str,
    event_type: str = GATE_CONFIRMATION_REQUIRED,
    channel_type: str = "weixin",
    delivery_status: str = "pending",
    payload: object | None = None,
    attempt_count: int = 0,
    last_error: str | None = None,
) -> Notification:
    notification = Notification(
        recipient_id=recipient_id,
        channel_type=channel_type,
        event_type=event_type,
        dedup_key=dedup_key,
        payload=payload if payload is not None else {},
        delivery_status=delivery_status,
        attempt_count=attempt_count,
        last_error=last_error,
    )
    session.add(notification)
    session.flush()
    return notification


def _add_task(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    task_id: str,
    state: str = "succeeded",
) -> Task:
    principal = resolve_employee_principal(session, employee_id)
    attempt = 1 if state in {"succeeded", "failed"} else 0
    task = Task(
        company_id=company_id,
        task_id=task_id,
        idempotency_key=f"idem_{task_id}",
        request_hash="sha256:" + "a" * 64,
        correlation_id=f"corr_{task_id}",
        requester_principal_id=principal.principal_id,
        requester_employee_id=employee_id,
        owner_principal_id=principal.principal_id,
        owner_employee_id=employee_id,
        owner_account_status="active",
        summary=f"Notification center task {task_id}",
        state=state,
        state_revision=2 if attempt else 1,
        attempt=attempt,
        record_completeness="complete",
    )
    session.add(task)
    session.flush()
    return task


def _sample_service_decl(service_key: str) -> dict[str, object]:
    return {
        "service_key": service_key,
        "name": f"Service {service_key}",
        "transport_protocol": "https",
        "endpoint_url": "https://api.example.com/v1",
        "auth_mode": "oauth2_client_credentials",
        "driver_kind": "http_template",
        "egress_policy": default_egress_policy(),
    }


def _sample_capability_decl() -> dict[str, object]:
    return {
        "input_schema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
        "output_schema": {
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
        },
        "request_template": {"method": "POST", "path": "/v1/run"},
        "response_size_limit": {"max_bytes": 65536},
        "risk": {"level": "low", "side_effects": []},
        "required_permissions": ["identity/manage/company"],
        "confirmation_policy": "none",
        "timeout": {"seconds": 30},
        "budget": {"max_calls": 5},
        "hooks": {
            "idempotency": {"strategy": "key"},
            "reconciliation": {"strategy": "poll"},
            "verification": {"strategy": "status_code"},
        },
        "direct_bypass_risk": {
            "declared": False,
            "description": "none",
        },
    }


def _seed_linked_request(
    session: Session,
    *,
    company_id: int,
    employee_id: int,
    admin_employee_id: int,
    task: Task,
    suffix: str,
) -> int:
    """Create a valid HubRequest -> Plan -> PlanStep -> PlanStepTask chain."""
    now = datetime.now(UTC)
    principal = resolve_employee_principal(session, employee_id)
    service = register_service(
        session,
        _sample_service_decl("notif.ops"),
        actor_id=admin_employee_id,
    )
    service = verify_service(
        session,
        service.id,
        actor_id=admin_employee_id,
        resolver=_TEST_EGRESS_RESOLVER,
    )
    assert service.contract_hash is not None
    service = publish_service(
        session,
        service.id,
        approver_employee_id=admin_employee_id,
        company_ids=[company_id],
        expected_contract_hash=service.contract_hash,
    )
    capability = register_capability(
        session,
        service_id=service.id,
        tool_contract_id="notif.ops.write",
        tool_contract_version="1.0.0",
        declaration=_sample_capability_decl(),
        actor_id=admin_employee_id,
    )
    capability = verify_capability(
        session,
        capability.id,
        actor_id=admin_employee_id,
        resolver=_TEST_EGRESS_RESOLVER,
    )
    assert capability.tool_contract_hash is not None

    req_reg = register_or_get_request(
        session,
        company_id=company_id,
        requester_principal_id=principal.principal_id,
        requester_employee_id=employee_id,
        source="nextcloud_talk",
        idempotency_key=f"idem_notif_req_{suffix}",
        normalized_input={"action": "notif.ops.write", "id": "1"},
        now=now,
    )
    hub_request = req_reg.request
    hub_request.status = "in_progress"
    session.flush()

    plan = Plan(
        plan_id=f"plan_notif_{suffix}",
        company_id=company_id,
        request_id=hub_request.id,
        revision=1,
        input_revision=hub_request.input_revision,
        plan_hash="sha256:" + "b" * 64,
        canonical_plan={"steps": 1},
        requester_principal_id=principal.principal_id,
        requester_employee_id=employee_id,
        owner_principal_id=principal.principal_id,
        owner_employee_id=employee_id,
        budget_max_steps=5,
        budget_max_calls=10,
        budget_max_runtime_seconds=300,
        step_count=1,
        revision_state="active",
        status="running",
        activated_at=now,
        created_at=now,
        updated_at=now,
    )
    session.add(plan)
    session.flush()

    step = PlanStep(
        plan_row_id=plan.id,
        company_id=company_id,
        request_id=hub_request.id,
        plan_id=plan.plan_id,
        revision=1,
        step_id="step_write",
        step_order=0,
        action_id="notif.ops.write",
        call_role="primary_write",
        service_id=service.id,
        capability_id=capability.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
        depends_on=[],
        resource_scope={"scope_type": "self"},
        argument_template={"id": "1"},
        allowed_input_fields=[],
        allowed_output_fields=[],
        completion_condition={"criterion": "verified"},
        estimated_calls=1,
        timeout_seconds=30,
        created_at=now,
    )
    session.add(step)
    session.flush()

    session.add(
        PlanStepTask(
            company_id=company_id,
            request_id=hub_request.id,
            plan_row_id=plan.id,
            plan_id=plan.plan_id,
            revision=1,
            step_row_id=step.id,
            step_id=step.step_id,
            task_id=task.task_id,
            call_role="primary_write",
            binding_status="active",
        )
    )
    session.flush()
    return hub_request.request_id


# --- 1. RBAC, deny audit & security headers ----------------------------------


def test_notifications_require_identity_manage_and_set_security_headers(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    with Session(engine) as session:
        _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_rbac_deny_01",
            delivery_status="sent",
            attempt_count=1,
            payload={},
        )
        session.commit()

    unauth = admin_client.get("/admin/notifications")
    assert unauth.status_code == 303
    assert unauth.headers["location"] == "/admin/login"

    _login(admin_client, world.sysadmin.employee_no)
    allowed = admin_client.get("/admin/notifications")
    assert allowed.status_code == 200
    assert allowed.headers.get("cache-control") == "no-store, max-age=0"
    assert allowed.headers.get("pragma") == "no-cache"
    assert allowed.headers.get("referrer-policy") == "no-referrer"
    assert "通知中心" in allowed.text
    assert "只读视图" in allowed.text
    assert "已发送" in allowed.text
    assert "E***" in allowed.text
    assert "E-claimant" not in allowed.text

    admin_client.cookies.clear()
    _login(admin_client, world.claimant.employee_no)
    denied = admin_client.get("/admin/notifications")
    assert denied.status_code == 403
    assert "无权限" in denied.text
    assert "E***" not in denied.text
    assert "已发送" not in denied.text
    assert denied.headers.get("cache-control") == "no-store, max-age=0"
    assert denied.headers.get("pragma") == "no-cache"
    assert denied.headers.get("referrer-policy") == "no-referrer"

    with Session(engine) as session:
        denies = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "admin.deny",
                AuditEvent.actor_id == world.claimant.id,
                AuditEvent.resource_type == "notification",
            )
        ).all()
        assert denies
        assert denies[-1].details is not None
        assert denies[-1].details.get("attempted_action") == "list"


# --- 2. Read-only GET: refresh never reparses or resends ---------------------


def test_notifications_are_read_only_and_refresh_does_not_resend(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    with Session(engine) as session:
        _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_ro_01",
            delivery_status="pending",
            attempt_count=1,
            last_error="wechat_no_context",
            payload={"task_id": "task_notif_ro_01"},
        )
        session.add(
            OutboxEvent(
                event_type=GATE_CONFIRMATION_REQUIRED,
                aggregate_type="task",
                aggregate_id="task_notif_ro_01",
                idempotency_key="outbox_notif_ro_01",
                payload={"task_id": "task_notif_ro_01"},
                status="pending",
            )
        )
        session.commit()

    def snapshot() -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
        with Session(engine) as session:
            notifications = [
                (
                    row.id,
                    row.delivery_status,
                    row.attempt_count,
                    row.last_error,
                    row.locked_by,
                    row.lease_expires_at,
                    row.updated_at,
                )
                for row in session.scalars(
                    select(Notification).order_by(Notification.id)
                ).all()
            ]
            events = [
                (
                    row.id,
                    row.status,
                    row.attempt_count,
                    row.locked_by,
                    row.lease_expires_at,
                )
                for row in session.scalars(
                    select(OutboxEvent).order_by(OutboxEvent.id)
                ).all()
            ]
        return notifications, events

    before = snapshot()

    _login(admin_client, world.sysadmin.employee_no)
    for _ in range(2):
        resp = admin_client.get("/admin/notifications")
        assert resp.status_code == 200
        assert "待投递" in resp.text
        assert "微信会话不可用" in resp.text
        assert "已尝试 1 次" in resp.text

    assert snapshot() == before

    methods = {
        method
        for route in notifications_router.routes
        for method in getattr(route, "methods", set())
    }
    assert "GET" in methods
    assert methods.isdisjoint({"POST", "PUT", "PATCH", "DELETE"})
    assert {route.path for route in notifications_router.routes} == {
        "/notifications"
    }
    assert admin_client.post("/admin/notifications").status_code == 405


# --- 3. Delivery status coexists with real business status -------------------


def test_notifications_show_delivery_and_business_status_with_whitelists(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    with Session(engine) as session:
        task = _add_task(
            session,
            company_id=world.company.id,
            employee_id=world.claimant.id,
            task_id="task_notif_done_01",
            state="succeeded",
        )
        _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_done_failed_01",
            event_type=GATE_CONFIRMATION_REQUIRED,
            delivery_status="failed",
            attempt_count=2,
            last_error="wechat_no_context",
            payload={
                "task_id": task.task_id,
                "gate": "confirmation",
                "link": "https://evil.example/leak-link",
            },
        )
        _add_notification(
            session,
            recipient_id=world.manager.id,
            dedup_key="notif_done_pending_01",
            event_type=GATE_DECIDED,
            delivery_status="pending",
            attempt_count=0,
            payload=["not-a-mapping"],
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/notifications")
    assert resp.status_code == 200
    body = resp.text
    assert "投递失败" in body
    assert "已成功" in body
    assert "确认待处理" in body
    assert "门禁已决定" in body
    assert "微信" in body
    assert "微信会话不可用" in body
    assert "已尝试 2 次" in body
    assert "尚未尝试" in body
    assert "/admin/tasks/task_notif_done_01" in body
    assert "evil.example" not in body
    assert "leak-link" not in body
    assert "E***" in body
    assert "E-claimant" not in body
    assert "E-manager" not in body
    assert "/admin/requests/" not in body
    assert "无可见入口" in body


# --- 4. Cross-company isolation, verified filters ----------------------------


def test_notifications_isolate_companies_and_apply_whitelisted_filters(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    (
        other_company_id,
        other_admin_no,
        other_recipient_id,
    ) = _create_second_company(engine)

    with Session(engine) as session:
        task_a = _add_task(
            session,
            company_id=world.company.id,
            employee_id=world.claimant.id,
            task_id="task_notif_a_01",
            state="succeeded",
        )
        task_b = _add_task(
            session,
            company_id=other_company_id,
            employee_id=other_recipient_id,
            task_id="task_notif_b_01",
            state="failed",
        )
        n_a_done = _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_iso_a_01",
            event_type=GATE_DECIDED,
            delivery_status="sent",
            attempt_count=1,
            payload={"task_id": task_a.task_id},
        )
        n_a_pending = _add_notification(
            session,
            recipient_id=world.manager.id,
            dedup_key="notif_iso_a_02",
            event_type=GATE_APPROVAL_REQUIRED,
            delivery_status="pending",
            attempt_count=0,
            payload={},
        )
        n_b_failed = _add_notification(
            session,
            recipient_id=other_recipient_id,
            dedup_key="notif_iso_b_01",
            event_type=GATE_APPROVAL_REQUIRED,
            delivery_status="failed",
            attempt_count=3,
            last_error="notification_recipient_unresolved",
            payload={"task_id": task_b.task_id},
        )
        n_b_foreign = _add_notification(
            session,
            recipient_id=other_recipient_id,
            dedup_key="notif_iso_b_02",
            event_type=GATE_CONFIRMATION_REQUIRED,
            delivery_status="pending",
            attempt_count=0,
            payload={"task_id": task_a.task_id},
        )
        # Keep scalars alive: instances expire on commit and detach on close.
        task_a_id = task_a.task_id
        task_b_id = task_b.task_id
        n_a_done_id = n_a_done.id
        n_a_pending_id = n_a_pending.id
        n_b_failed_id = n_b_failed.id
        n_b_foreign_id = n_b_foreign.id
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    page = admin_client.get("/admin/notifications")
    assert page.status_code == 200
    assert "共 2 条" in page.text
    assert f'data-notification-id="{n_a_done_id}"' in page.text
    assert f'data-notification-id="{n_a_pending_id}"' in page.text
    assert f'data-notification-id="{n_b_failed_id}"' not in page.text
    assert "/admin/tasks/task_notif_a_01" in page.text
    assert "task_notif_b_01" not in page.text
    assert "NOTIF-OTHER-" not in page.text

    by_event = admin_client.get(
        "/admin/notifications", params={"event_type": GATE_APPROVAL_REQUIRED}
    )
    assert by_event.status_code == 200
    assert "共 1 条" in by_event.text
    assert f'data-notification-id="{n_a_pending_id}"' in by_event.text
    assert f'data-notification-id="{n_a_done_id}"' not in by_event.text

    by_status = admin_client.get(
        "/admin/notifications", params={"delivery_status": "sent"}
    )
    assert "共 1 条" in by_status.text
    assert f'data-notification-id="{n_a_done_id}"' in by_status.text

    by_recipient = admin_client.get(
        "/admin/notifications", params={"recipient_id": str(world.manager.id)}
    )
    assert "共 1 条" in by_recipient.text
    assert f'data-notification-id="{n_a_pending_id}"' in by_recipient.text

    by_task = admin_client.get(
        "/admin/notifications", params={"task_id": task_a_id}
    )
    assert "共 1 条" in by_task.text
    assert f'data-notification-id="{n_a_done_id}"' in by_task.text
    assert f'data-notification-id="{n_a_pending_id}"' not in by_task.text

    foreign_task = admin_client.get(
        "/admin/notifications", params={"task_id": task_b_id}
    )
    assert foreign_task.status_code == 200
    assert "共 0 条" in foreign_task.text
    assert f'/admin/tasks/{task_b_id}' not in foreign_task.text
    assert f'data-notification-id="{n_b_failed_id}"' not in foreign_task.text

    foreign_recipient = admin_client.get(
        "/admin/notifications",
        params={"recipient_id": str(other_recipient_id)},
    )
    assert foreign_recipient.status_code == 200
    assert "共 0 条" in foreign_recipient.text

    injected = admin_client.get(
        "/admin/notifications",
        params={
            "event_type": "<script>alert(1)</script>",
            "channel": "evil-channel",
            "delivery_status": "bogus-status",
            "task_id": "not-a-task-id",
            "recipient_id": "not-a-number",
        },
    )
    assert injected.status_code == 200
    assert "共 2 条" in injected.text
    for forbidden in (
        "alert(1)",
        "evil-channel",
        "bogus-status",
        "not-a-task-id",
        "not-a-number",
    ):
        assert forbidden not in injected.text

    admin_client.cookies.clear()
    _login(admin_client, other_admin_no)
    page_b = admin_client.get("/admin/notifications")
    assert page_b.status_code == 200
    assert "共 2 条" in page_b.text
    assert f'data-notification-id="{n_b_failed_id}"' in page_b.text
    assert f'data-notification-id="{n_b_foreign_id}"' in page_b.text
    assert f'data-notification-id="{n_a_done_id}"' not in page_b.text
    assert "/admin/tasks/task_notif_b_01" in page_b.text
    assert "已失败" in page_b.text
    # Company B cannot see company A's task referenced by its own payload.
    assert "task_notif_a_01" not in page_b.text
    assert "/admin/tasks/task_notif_a_01" not in page_b.text


# --- 5. Verified originating request entry -----------------------------------


def test_notifications_resolve_verified_request_entry_and_hide_foreign(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    (
        other_company_id,
        other_admin_no,
        other_recipient_id,
    ) = _create_second_company(engine)
    del other_company_id

    with Session(engine) as session:
        task_a = _add_task(
            session,
            company_id=world.company.id,
            employee_id=world.claimant.id,
            task_id="task_notif_req_01",
            state="succeeded",
        )
        request_id = _seed_linked_request(
            session,
            company_id=world.company.id,
            employee_id=world.claimant.id,
            admin_employee_id=world.sysadmin.id,
            task=task_a,
            suffix="01",
        )
        n_a = _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_req_a_01",
            delivery_status="failed",
            attempt_count=1,
            last_error="wechat_send_failed",
            payload={
                "task_id": task_a.task_id,
                "gate": "confirmation",
                "result": "decided",
            },
        )
        n_b = _add_notification(
            session,
            recipient_id=other_recipient_id,
            dedup_key="notif_req_b_01",
            delivery_status="pending",
            attempt_count=0,
            payload={"task_id": task_a.task_id},
        )
        # Keep scalars alive: instances expire on commit and detach on close.
        n_a_id = n_a.id
        n_b_id = n_b.id
        task_id = task_a.task_id
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    page_a = admin_client.get("/admin/notifications")
    assert page_a.status_code == 200
    assert f"/admin/tasks/{task_id}" in page_a.text
    assert f"/admin/requests/{request_id}" in page_a.text
    assert f"原请求 {request_id}" in page_a.text
    assert "已成功" in page_a.text
    assert "投递失败" in page_a.text

    admin_client.cookies.clear()
    _login(admin_client, other_admin_no)
    page_b = admin_client.get("/admin/notifications")
    assert page_b.status_code == 200
    assert f'data-notification-id="{n_b_id}"' in page_b.text
    assert f'data-notification-id="{n_a_id}"' not in page_b.text
    assert task_id not in page_b.text
    assert request_id not in page_b.text
    assert f"/admin/tasks/{task_id}" not in page_b.text
    assert f"/admin/requests/{request_id}" not in page_b.text
    assert "无可见任务" in page_b.text
    assert "无可见入口" in page_b.text


# --- 6. Untrusted values never echoed ----------------------------------------


def test_notifications_never_echo_untrusted_payload_link_error_or_channel(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    with Session(engine) as session:
        _add_notification(
            session,
            recipient_id=world.claimant.id,
            dedup_key="notif_untrusted_01",
            event_type="evil.event.type",
            channel_type="evil-channel",
            delivery_status="failed",
            attempt_count=3,
            last_error="<img src=x onerror=alert(1)> https://secret.example/token",
            payload={
                "task_id": "not-valid-task-id",
                "link": "https://leak.example/secret-token-abc",
                "secret": "TOP-SECRET-PAYLOAD",
            },
        )
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin/notifications")
    assert resp.status_code == 200
    for forbidden in (
        "evil.event.type",
        "evil-channel",
        "onerror",
        "secret.example",
        "leak.example",
        "secret-token-abc",
        "TOP-SECRET-PAYLOAD",
        "not-valid-task-id",
    ):
        assert forbidden not in resp.text
    assert "未知事件" in resp.text
    assert "未知渠道" in resp.text
    assert "其他失败" in resp.text
    assert "投递失败" in resp.text
    assert "已尝试 3 次" in resp.text
    assert "无可见任务" in resp.text
    assert "无可见入口" in resp.text


# --- 7. Stable pagination beyond 200 rows ------------------------------------


def test_notifications_stable_pagination_over_two_hundred_rows(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    total = 205
    with Session(engine) as session:
        created: list[int] = []
        failed_created: list[int] = []
        for index in range(total):
            notification = _add_notification(
                session,
                recipient_id=world.claimant.id,
                dedup_key=f"notif_page_{index:03d}",
                event_type=(
                    GATE_DECIDED if index % 2 else GATE_CONFIRMATION_REQUIRED
                ),
                delivery_status="failed" if index % 5 == 0 else "sent",
                attempt_count=1,
                payload={},
            )
            created.append(notification.id)
            if index % 5 == 0:
                failed_created.append(notification.id)
        session.commit()

    _login(admin_client, world.sysadmin.employee_no)
    first_page = admin_client.get(
        "/admin/notifications", params={"page_size": 40}
    )
    assert first_page.status_code == 200
    pages: list[str] = [first_page.text]
    seen = _notification_ids(first_page.text)
    assert len(seen) == 40
    assert seen == sorted(created, reverse=True)[:40]
    first_max_id = seen[0]

    next_url = _next_url(first_page.text)
    assert next_url
    assert f"before_id={seen[-1]}" in next_url
    assert f"max_id={first_max_id}" in next_url
    assert "page_size=40" in next_url
    while next_url:
        resp = admin_client.get(next_url)
        assert resp.status_code == 200
        pages.append(resp.text)
        seen.extend(_notification_ids(resp.text))
        next_url = _next_url(resp.text)
        if next_url:
            assert f"max_id={first_max_id}" in next_url
    assert len(pages) == 6
    assert [len(_notification_ids(page)) for page in pages] == [
        40, 40, 40, 40, 40, 5,
    ]

    assert len(seen) == total
    assert len(set(seen)) == total
    assert set(seen) == set(created)
    assert seen == sorted(created, reverse=True)
    assert "共 205 条" in pages[0]
    assert "第 1 / 6 页" in pages[0]
    assert "下一页" in pages[0]
    assert "上一页" in pages[-1]
    assert "第 6 / 6 页" in pages[-1]
    assert "下一页" not in pages[-1]
    assert "回到第一页" not in pages[0]
    assert "回到第一页" in pages[1]

    # Previous-page cursor (after_id) returns the exact prior slice.
    page_two = admin_client.get(_next_url(pages[0]))
    assert page_two.status_code == 200
    back_url = _prev_url(page_two.text)
    assert back_url
    assert "after_id=" in back_url
    assert f"after_id={_notification_ids(pages[1])[0]}" in back_url
    assert f"max_id={first_max_id}" in back_url
    back = admin_client.get(back_url)
    assert back.status_code == 200
    assert _notification_ids(back.text) == _notification_ids(pages[0])
    assert "第 1 / 6 页" in back.text

    failed_total = sum(1 for index in range(total) if index % 5 == 0)
    filtered = admin_client.get(
        "/admin/notifications",
        params={"delivery_status": "failed", "page_size": 10},
    )
    assert filtered.status_code == 200
    assert f"共 {failed_total} 条" in filtered.text
    assert "delivery_status=failed" in filtered.text
    filtered_ids: list[int] = []
    filtered_page = filtered
    filtered_pages = 0
    while True:
        assert filtered_page.status_code == 200
        filtered_pages += 1
        filtered_ids.extend(_notification_ids(filtered_page.text))
        next_filtered = _next_url(filtered_page.text)
        if not next_filtered:
            break
        assert "delivery_status=failed" in next_filtered
        assert "page_size=10" in next_filtered
        assert "before_id=" in next_filtered
        assert f"max_id={filtered_ids[0]}" in next_filtered
        filtered_page = admin_client.get(next_filtered)
    assert filtered_pages == 5
    assert len(filtered_ids) == failed_total
    assert len(set(filtered_ids)) == failed_total
    assert set(filtered_ids) == set(failed_created)
    assert filtered_ids == sorted(filtered_ids, reverse=True)


# --- 8. Keyset pagination remains stable under concurrent inserts ------------


def test_notifications_keyset_pagination_stable_under_concurrent_inserts(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    total = 120
    with Session(engine) as session:
        created: list[int] = []
        for index in range(total):
            notification = _add_notification(
                session,
                recipient_id=world.claimant.id,
                dedup_key=f"notif_concurrent_{index:03d}",
                event_type=(
                    GATE_DECIDED if index % 2 else GATE_CONFIRMATION_REQUIRED
                ),
                delivery_status="failed" if index % 4 == 0 else "sent",
                attempt_count=1,
                payload={},
            )
            created.append(notification.id)
        session.commit()
    expected = sorted(created, reverse=True)

    _login(admin_client, world.sysadmin.employee_no)
    first = admin_client.get(
        "/admin/notifications", params={"page_size": 50}
    )
    assert first.status_code == 200
    first_ids = _notification_ids(first.text)
    assert first_ids == expected[:50]
    assert "共 120 条" in first.text
    first_anchor = first_ids[0]

    # Three notifications arrive after the user opens page 1.
    with Session(engine) as session:
        inserted: list[int] = []
        for index in range(3):
            notification = _add_notification(
                session,
                recipient_id=world.claimant.id,
                dedup_key=f"notif_concurrent_new_{index:02d}",
                event_type=GATE_CONFIRMATION_REQUIRED,
                delivery_status="pending",
                payload={},
            )
            inserted.append(notification.id)
        session.commit()
    assert min(inserted) > max(created)

    # Following the cursor captured on page 1 must not repeat rows or leak
    # the newly inserted rows, which sit above the cursor upper bound.
    continuation: list[int] = []
    next_url = _next_url(first.text)
    assert next_url
    assert f"before_id={first_ids[-1]}" in next_url
    assert f"max_id={first_anchor}" in next_url
    pages = 1
    page_htmls: list[str] = [first.text]
    while next_url:
        resp = admin_client.get(next_url)
        assert resp.status_code == 200
        page_ids = _notification_ids(resp.text)
        assert all(pid < first_ids[-1] for pid in page_ids)
        continuation.extend(page_ids)
        pages += 1
        page_htmls.append(resp.text)
        next_url = _next_url(resp.text)
        if next_url:
            assert f"max_id={first_anchor}" in next_url
    assert pages == 3
    assert "共 120 条" in page_htmls[-1]
    assert "第 3 / 3 页" in page_htmls[-1]
    assert continuation == expected[50:]
    assert len(continuation) == total - 50
    assert set(continuation).isdisjoint(inserted)
    combined = first_ids + continuation
    assert combined == expected
    assert len(set(combined)) == total

    # Backward links stay inside the original first-screen window too.
    prev_from_last = _prev_url(page_htmls[-1])
    assert prev_from_last
    assert f"after_id={expected[100]}" in prev_from_last
    assert f"max_id={first_anchor}" in prev_from_last
    back_to_page_two = admin_client.get(prev_from_last)
    assert back_to_page_two.status_code == 200
    assert _notification_ids(back_to_page_two.text) == expected[50:100]
    assert "第 2 / 3 页" in back_to_page_two.text
    assert "共 120 条" in back_to_page_two.text

    prev_from_second = _prev_url(page_htmls[1])
    assert prev_from_second
    back_to_page_one = admin_client.get(prev_from_second)
    assert back_to_page_one.status_code == 200
    assert _notification_ids(back_to_page_one.text) == expected[:50]
    assert "第 1 / 3 页" in back_to_page_one.text

    # A fresh first page reflects the new arrivals, all 123 rows accounted for.
    fresh = admin_client.get(
        "/admin/notifications", params={"page_size": 50}
    )
    assert fresh.status_code == 200
    assert "共 123 条" in fresh.text
    fresh_ids = _notification_ids(fresh.text)
    assert fresh_ids[:3] == sorted(inserted, reverse=True)
    assert fresh_ids == sorted(created + inserted, reverse=True)[:50]
    assert f"max_id={max(inserted)}" in _next_url(fresh.text)


# --- 9. Malformed cursors and payloads degrade safely -----------------------


def test_notifications_invalid_cursor_and_malformed_payload_do_not_error(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    with Session(engine) as session:
        created: list[int] = []
        malformed_payloads: list[object] = [
            "TOP-SECRET-STRING",
            12345,
            ["task_id"],
            {"task_id": 123},
            {"task_id": {"deep": True}},
            {"task_id": ["x"]},
            {"task_id": "task_注入中文"},
            {"link": "https://leak.example/secret", "secret": "TOP-SECRET"},
        ]
        for index, payload in enumerate(malformed_payloads):
            notification = _add_notification(
                session,
                recipient_id=world.claimant.id,
                dedup_key=f"notif_malformed_{index:02d}",
                event_type="unknown.event",
                channel_type="unknown-channel",
                delivery_status="failed",
                attempt_count=1,
                last_error="raw-provider-error-secret",
                payload=payload,
            )
            created.append(notification.id)
        session.commit()
    expected = sorted(created, reverse=True)

    _login(admin_client, world.sysadmin.employee_no)
    for params in (
        {"before_id": "9" * 25},
        {"after_id": "9" * 25},
        {"max_id": "9" * 25},
        {"before_id": "abc"},
        {"after_id": "-1"},
        {"max_id": "-1"},
        {"before_id": "9223372036854775807"},
        {"max_id": "9223372036854775807"},
        # 2**63, one above the max signed bigint.
        {"before_id": "9223372036854775808"},
        {"max_id": "9223372036854775808"},
        {"before_id": "0"},
        {"before_id": ""},
    ):
        resp = admin_client.get("/admin/notifications", params=params)
        assert resp.status_code == 200, params
        assert _notification_ids(resp.text) == expected
        assert f"共 {len(expected)} 条" in resp.text

    huge_recipient = admin_client.get(
        "/admin/notifications",
        params={"recipient_id": "99999999999999999999"},
    )
    assert huge_recipient.status_code == 200
    assert _notification_ids(huge_recipient.text) == expected

    missing_recipient = admin_client.get(
        "/admin/notifications", params={"recipient_id": "2147483647"}
    )
    assert missing_recipient.status_code == 200
    assert _notification_ids(missing_recipient.text) == []
    assert "共 0 条" in missing_recipient.text
    assert "暂无匹配的通知记录" in missing_recipient.text

    page = admin_client.get("/admin/notifications")
    assert page.status_code == 200
    for forbidden in (
        "TOP-SECRET-STRING",
        "TOP-SECRET",
        "task_注入中文",
        "leak.example",
        "raw-provider-error-secret",
        "unknown.event",
        "unknown-channel",
        "deep",
    ):
        assert forbidden not in page.text
    assert "未知事件" in page.text
    assert "未知渠道" in page.text
    assert "其他失败" in page.text
    assert "无可见任务" in page.text
    assert "无可见入口" in page.text
