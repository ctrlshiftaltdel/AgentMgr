"""治理通知收件人解析的真实 PostgreSQL 测试（Issue #115）。

覆盖：按事件类型选取员工；绑定缺失/撤销/未核验/渠道类型不符/跨公司/停用员工/
歧义绑定 → ``wechat_binding_unavailable`` 且不发送；任务缺失或无员工 →
``notification_recipient_unresolved``；Worker 在无可用绑定时只落失败与审计。
"""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.integrations.wechat.notification_content import (
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
    GATE_DECIDED,
)
from app.integrations.wechat.notification_recipient import (
    BINDING_UNAVAILABLE_CODE,
    RECIPIENT_UNRESOLVED_CODE,
    RecipientResolutionError,
    resolve_recipient,
)
from app.integrations.wechat.notification_worker import (
    AUDIT_FAILED_ACTION,
    GovernanceNotificationWorker,
)
from app.tests.integrations.wechat.notification_test_helpers import (
    RecordingChannel,
    bind_channel,
    confirmation_payload,
    enqueue_gate_event,
    make_notification_task_world,
    submit_notification_task,
)
from app.tests.tasks.conftest import reset_task_state
from app.workflow.models import Notification, OutboxEvent


@pytest.fixture(autouse=True)
def _clean_state(engine):
    with engine.begin() as connection:
        connection.execute(
            text("TRUNCATE TABLE audit_events RESTART IDENTITY CASCADE")
        )
    reset_task_state(engine)
    try:
        yield
    finally:
        reset_task_state(engine)
        with engine.begin() as connection:
            connection.execute(
                text("TRUNCATE TABLE audit_events RESTART IDENTITY CASCADE")
            )


@pytest.fixture()
def simple_world(engine):
    with Session(engine) as session:
        world = make_notification_task_world(session)
        task = submit_notification_task(
            session, world, key="idem_notify_recipient_0001"
        )
        return world, task.task_id


def _resolve(engine, *, event_type, task_id, company_id, expected_code=None):
    with Session(engine) as session:
        if expected_code is not None:
            with pytest.raises(RecipientResolutionError) as excinfo:
                resolve_recipient(
                    session,
                    event_type=event_type,
                    task_id=task_id,
                    company_id=company_id,
                )
            assert excinfo.value.code == expected_code
            return None, excinfo.value
        return (
            resolve_recipient(
                session,
                event_type=event_type,
                task_id=task_id,
                company_id=company_id,
            ),
            None,
        )


# --- happy paths ---------------------------------------------------------------


def test_recipient_resolves_per_event_type(engine, simple_world) -> None:
    world, task_id = simple_world
    # Task with approver attached.
    with Session(engine) as session:
        task = submit_notification_task(
            session,
            world,
            key="idem_notify_recipient_approver_0002",
            with_approver=True,
        )
        approval_task_id = task.task_id
    bind_channel(
        engine,
        employee_id=world.requester_employee_id,
        external_user_id="wx-requester-bound",
    )
    bind_channel(
        engine,
        employee_id=world.approver_employee_id,
        external_user_id="wx-approver-bound",
    )

    confirmation, _ = _resolve(
        engine,
        event_type=GATE_CONFIRMATION_REQUIRED,
        task_id=task_id,
        company_id=world.company_id,
    )
    assert confirmation.employee_id == world.requester_employee_id
    assert confirmation.external_user_id == "wx-requester-bound"

    decided, _ = _resolve(
        engine,
        event_type=GATE_DECIDED,
        task_id=task_id,
        company_id=world.company_id,
    )
    assert decided.employee_id == world.requester_employee_id
    assert decided.external_user_id == "wx-requester-bound"

    approval, _ = _resolve(
        engine,
        event_type=GATE_APPROVAL_REQUIRED,
        task_id=approval_task_id,
        company_id=world.company_id,
    )
    assert approval.employee_id == world.approver_employee_id
    assert approval.external_user_id == "wx-approver-bound"


def test_confirmation_falls_back_to_owner_only_when_no_requester(
    engine, simple_world
) -> None:
    world, task_id = simple_world
    from app.tasks.models import Task

    with Session(engine) as session:
        row = session.scalar(select(Task).where(Task.task_id == task_id))
        row.requester_employee_id = None
        session.commit()
    bind_channel(
        engine,
        employee_id=world.owner_employee_id,
        external_user_id="wx-owner-bound",
    )

    confirmation, _ = _resolve(
        engine,
        event_type=GATE_CONFIRMATION_REQUIRED,
        task_id=task_id,
        company_id=world.company_id,
    )
    assert confirmation.employee_id == world.owner_employee_id
    assert confirmation.external_user_id == "wx-owner-bound"

    # gate_decided has no owner fallback: no requester → unresolved.
    _resolve(
        engine,
        event_type=GATE_DECIDED,
        task_id=task_id,
        company_id=world.company_id,
        expected_code=RECIPIENT_UNRESOLVED_CODE,
    )
    # approval_required with no configured approver → unresolved.
    _resolve(
        engine,
        event_type=GATE_APPROVAL_REQUIRED,
        task_id=task_id,
        company_id=world.company_id,
        expected_code=RECIPIENT_UNRESOLVED_CODE,
    )


def test_missing_task_is_recipient_unresolved(engine) -> None:
    resolution, error = _resolve(
        engine,
        event_type=GATE_CONFIRMATION_REQUIRED,
        task_id="task_MISSING1234",
        company_id=1,
        expected_code=RECIPIENT_UNRESOLVED_CODE,
    )
    assert resolution is None
    assert error.employee_id is None


# --- binding unavailability matrix --------------------------------------------


@pytest.mark.parametrize(
    "case",
    [
        "no_binding",
        "revoked",
        "unverified",
        "other_channel",
        "other_company",
        "inactive_employee",
        "ambiguous",
    ],
)
def test_unusable_channel_binding_is_binding_unavailable(
    engine, simple_world, case: str
) -> None:
    world, task_id = simple_world
    requester_id = world.requester_employee_id
    company_id = world.company_id
    if case == "revoked":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-revoked",
            status="revoked",
        )
    elif case == "unverified":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-unverified",
            verified=False,
        )
    elif case == "other_channel":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="nc-only-binding",
            channel_type="nextcloud",
        )
    elif case == "other_company":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-wrong-company",
        )
        company_id = world.company_id + 10_000
    elif case == "inactive_employee":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-inactive-emp",
        )
        with Session(engine) as session:
            employee = session.get(Employee, requester_id)
            employee.status = "inactive"
            session.commit()
    elif case == "ambiguous":
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-ambiguous-1",
        )
        bind_channel(
            engine,
            employee_id=requester_id,
            external_user_id="wx-ambiguous-2",
        )
    # "no_binding" leaves the employee without any binding.

    resolution, error = _resolve(
        engine,
        event_type=GATE_CONFIRMATION_REQUIRED,
        task_id=task_id,
        company_id=company_id,
        expected_code=BINDING_UNAVAILABLE_CODE,
    )
    assert resolution is None
    assert error.employee_id == requester_id


# --- worker paths --------------------------------------------------------------


def _channel() -> RecordingChannel:
    return RecordingChannel()


def test_worker_records_binding_unavailable_without_sending(engine, simple_world) -> None:
    world, task_id = simple_world
    bind_channel(
        engine,
        employee_id=world.requester_employee_id,
        external_user_id="wx-revoked-worker",
        status="revoked",
    )
    with Session(engine) as session:
        event = enqueue_gate_event(
            session,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id=task_id,
            payload=confirmation_payload(task_id),
            key_suffix="confirmation:binding-unavailable",
        )
        event_id = event.id

    channel = _channel()
    worker = GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=world.company_id,
        poll_seconds=0.1,
        batch_size=10,
    )

    assert asyncio.run(worker.run_once()) == 1
    assert channel.sent == []
    with Session(engine) as session:
        notifications = list(session.scalars(select(Notification)))
        assert len(notifications) == 1
        notification = notifications[0]
        event = session.get(OutboxEvent, event_id)
        assert notification.recipient_id == world.requester_employee_id
        assert notification.delivery_status == "pending"
        assert notification.attempt_count == 1
        assert notification.last_error == BINDING_UNAVAILABLE_CODE
        assert event.status == "pending"
        assert event.attempt_count == 1
        assert event.last_error == BINDING_UNAVAILABLE_CODE
        assert event.published_at is None
        audits = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == AUDIT_FAILED_ACTION
                )
            )
        )
        assert len(audits) == 1
        assert audits[0].details == {
            "event_type": GATE_CONFIRMATION_REQUIRED,
            "gate": "confirmation",
            "channel": "weixin",
            "code": BINDING_UNAVAILABLE_CODE,
            "attempt": 1,
        }
        assert audits[0].resource_id == task_id
        assert audits[0].actor_id is None


def test_worker_records_recipient_unresolved_without_notification(engine, simple_world) -> None:
    world, _task_id = simple_world
    missing_task_id = "task_MISSING1234"
    with Session(engine) as session:
        event = enqueue_gate_event(
            session,
            event_type=GATE_CONFIRMATION_REQUIRED,
            task_id=missing_task_id,
            payload=confirmation_payload(missing_task_id),
            key_suffix="confirmation:recipient-unresolved",
        )
        event_id = event.id

    channel = _channel()
    worker = GovernanceNotificationWorker(
        session_factory=lambda: Session(engine),
        channel=channel,
        company_id=world.company_id,
        poll_seconds=0.1,
        batch_size=10,
    )

    assert asyncio.run(worker.run_once()) == 1
    assert channel.sent == []
    with Session(engine) as session:
        assert list(session.scalars(select(Notification))) == []
        event = session.get(OutboxEvent, event_id)
        assert event.status == "pending"
        assert event.attempt_count == 1
        assert event.last_error == RECIPIENT_UNRESOLVED_CODE
        audits = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == AUDIT_FAILED_ACTION
                )
            )
        )
        assert len(audits) == 1
        assert audits[0].details["code"] == RECIPIENT_UNRESOLVED_CODE
        assert audits[0].resource_id == missing_task_id
