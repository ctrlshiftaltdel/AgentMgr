"""治理通知的服务层测试（Issue #115）：过滤抢占、幂等建通知、结算与回归钉住。

覆盖：

* ``claim_batch(event_types=...)`` 只认领指定事件类型；``event_types=None``
  保持原有行为；
* ``get_or_create_governance_notification`` 以
  ``dedup_key = f"{event_type}:{idempotency_key}"`` 去重、只落调用方投影好的
  白名单 payload、既有行原样返回；
* ``settle_governance_notification`` 成功置 ``sent``/``published``；失败按 Outbox
  退避，达 ``MAX_ATTEMPTS`` 时双方 ``failed`` 且 ``last_error`` 只含稳定码；
* ``process_event`` 对三个 ``governance.*`` 事件类型仍返回 ``None``（Delivery is
  #115，既有判定语义不变），``approval.requested`` 仍正常工作。
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Department, Employee
from app.workflow.models import (
    ApprovalStep,
    Notification,
    OutboxEvent,
    WorkflowInstance,
)
from app.workflow.service import (
    MAX_ATTEMPTS,
    claim_batch,
    enqueue_event,
    get_or_create_governance_notification,
    process_event,
    settle_governance_notification,
    start_approval,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

GATE_EVENT_TYPES = (
    "governance.confirmation_required",
    "governance.approval_required",
    "governance.gate_decided",
)


def _alembic_config() -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(REPO_ROOT))
    return config


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    command.upgrade(_alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


def _cleanup(session: Session) -> None:
    session.execute(delete(Notification))
    session.execute(delete(OutboxEvent))
    session.execute(delete(ApprovalStep))
    session.execute(delete(WorkflowInstance))
    session.execute(delete(Employee))
    session.execute(delete(Department))
    session.execute(delete(Company))


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            _cleanup(sess)
            sess.commit()


@dataclass
class World:
    company: Company
    requester: Employee
    approver: Employee


@pytest.fixture()
def world(session: Session) -> World:
    company = Company(name="Issue 115 治理通知服务层")
    session.add(company)
    session.flush()
    department = Department(company_id=company.id, name="治理部")
    session.add(department)
    session.flush()
    requester = Employee(
        company_id=company.id, department_id=department.id, employee_no="E-n115-requester"
    )
    approver = Employee(
        company_id=company.id, department_id=department.id, employee_no="E-n115-approver"
    )
    session.add_all([requester, approver])
    session.flush()
    session.commit()
    return World(company=company, requester=requester, approver=approver)


def _count(session: Session, model: type) -> int:
    return session.scalar(select(func.count()).select_from(model)) or 0


# --- claim_batch(event_types=...) ---------------------------------------------


def test_claim_batch_filters_event_types_and_none_is_unchanged(
    session: Session, world: World
) -> None:
    requested = enqueue_event(
        session,
        event_type="approval.requested",
        aggregate_type="workflow_instance",
        aggregate_id="1",
        idempotency_key="N115-CLAIM-APPROVAL",
        payload={"approver_id": world.approver.id},
    )
    confirmation = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key="governance.confirmation_required:task_ABC12345:confirmation:conf_A",
        payload={"task_id": "task_ABC12345"},
    )
    decided = enqueue_event(
        session,
        event_type="governance.gate_decided",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key="governance.gate_decided:task_ABC12345:confirmation:conf_A",
        payload={"task_id": "task_ABC12345"},
    )

    # Empty filter claims nothing and leaves every row pending.
    assert claim_batch(session, limit=10, event_types=()) == []
    assert requested.status == confirmation.status == decided.status == "pending"

    filtered = claim_batch(
        session,
        limit=10,
        event_types={"governance.confirmation_required"},
    )
    assert [event.id for event in filtered] == [confirmation.id]
    assert confirmation.status == "processing"
    assert requested.status == "pending"
    assert decided.status == "pending"

    # event_types=None keeps the default behaviour: claim all remaining pending.
    rest = claim_batch(session, limit=10, event_types=None)
    assert {event.id for event in rest} == {requested.id, decided.id}
    assert all(event.status == "processing" for event in rest)
    session.rollback()


def test_claim_batch_payload_key_excludes_task_transition_events(
    session: Session, world: World
) -> None:
    """Task transition outbox rows share the gate event_type but lack ``gate``."""
    transition = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key="task:governance.confirmation_required:task_ABC12345:3",
        payload={
            "task_id": "task_ABC12345",
            "state": "awaiting_confirmation",
            "state_revision": 3,
        },
    )
    gate = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key=(
            "governance.confirmation_required:"
            "task_ABC12345:confirmation:conf_CONF1234"
        ),
        payload={"task_id": "task_ABC12345", "gate": "confirmation"},
    )

    transition_id = transition.id
    gate_id = gate.id
    session.commit()

    # Without payload_key (default) both are claimed — unchanged behaviour.
    all_claimed = claim_batch(session, limit=10)
    assert {event.id for event in all_claimed} == {transition_id, gate_id}
    session.rollback()

    claimed = claim_batch(
        session,
        limit=10,
        event_types={"governance.confirmation_required"},
        payload_key="gate",
    )
    assert [event.id for event in claimed] == [gate_id]
    assert claimed[0].status == "processing"
    with Session(session.get_bind()) as verify:
        transition_row = verify.get(OutboxEvent, transition_id)
        assert transition_row.status == "pending"
        assert transition_row.attempt_count == 0
    session.rollback()


# --- get_or_create_governance_notification ------------------------------------


def test_get_or_create_governance_notification_dedupes_and_keeps_whitelist(
    session: Session, world: World
) -> None:
    event = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key=(
            "governance.confirmation_required:"
            "task_ABC12345:confirmation:conf_CONF1234"
        ),
        payload={"task_id": "task_ABC12345", "summary": "/secret/file.pdf"},
    )
    projection = {
        "task_id": "task_ABC12345",
        "gate": "confirmation",
        "link": "https://agentmgr.example/admin/governance/tasks/task_ABC12345",
        "operation": "files.create",
    }

    first, created = get_or_create_governance_notification(
        session,
        event,
        recipient_id=world.requester.id,
        payload=projection,
    )
    assert created is True
    assert first.recipient_id == world.requester.id
    assert first.channel_type == "weixin"
    assert first.event_type == "governance.confirmation_required"
    assert first.dedup_key == (
        f"{event.event_type}:{event.idempotency_key}"
    )
    assert first.payload == projection
    assert "summary" not in first.payload
    assert first.delivery_status == "pending"
    assert first.attempt_count == 0

    # Existing row is returned unchanged, even with different arguments.
    again, created_again = get_or_create_governance_notification(
        session,
        event,
        recipient_id=world.approver.id,
        payload={"task_id": "task_OTHER1234"},
    )
    assert created_again is False
    assert again.id == first.id
    assert again.recipient_id == world.requester.id
    assert again.payload == projection
    assert again.delivery_status == "pending"
    assert _count(session, Notification) == 1
    session.rollback()


# --- settle_governance_notification -------------------------------------------


def _create_notification(
    session: Session, event: OutboxEvent, employee_id: int
) -> Notification:
    notification, _created = get_or_create_governance_notification(
        session,
        event,
        recipient_id=employee_id,
        payload={"task_id": "task_ABC12345", "gate": "confirmation"},
    )
    return notification


def test_settle_governance_notification_sent_publishes_event(
    session: Session, world: World
) -> None:
    event = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key="governance.confirmation_required:task_ABC12345:confirmation:conf_SENT",
    )
    notification = _create_notification(session, event, world.requester.id)

    settle_governance_notification(
        session, event, notification, delivered=True, code="wechat_ok"
    )

    assert event.status == "published"
    assert event.published_at is not None
    assert event.attempt_count == 0
    assert event.last_error is None
    assert notification.delivery_status == "sent"
    assert notification.attempt_count == 1
    assert notification.last_error is None
    session.rollback()


def test_settle_governance_notification_failure_backs_off_then_fails(
    session: Session, world: World
) -> None:
    event = enqueue_event(
        session,
        event_type="governance.confirmation_required",
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key="governance.confirmation_required:task_ABC12345:confirmation:conf_FAIL",
    )
    notification = _create_notification(session, event, world.requester.id)
    before = datetime.now(UTC)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        settle_governance_notification(
            session,
            event,
            notification,
            delivered=False,
            code="wechat_no_context",
        )
        assert event.attempt_count == attempt
        assert notification.attempt_count == attempt
        assert event.last_error == "wechat_no_context"
        assert notification.last_error == "wechat_no_context"
        if attempt < MAX_ATTEMPTS:
            assert event.status == "pending"
            assert event.available_at > before
            assert notification.delivery_status == "pending"
        else:
            assert event.status == "failed"
            assert notification.delivery_status == "failed"
    session.rollback()


# --- process_event regression pin ---------------------------------------------


@pytest.mark.parametrize("event_type", GATE_EVENT_TYPES)
def test_process_event_still_returns_none_for_governance_events(
    session: Session, world: World, event_type: str
) -> None:
    event = enqueue_event(
        session,
        event_type=event_type,
        aggregate_type="task",
        aggregate_id="task_ABC12345",
        idempotency_key=f"{event_type}:task_ABC12345:probe",
        payload={
            "task_id": "task_ABC12345",
            "gate": "confirmation",
            "summary": "probe",
        },
    )
    assert process_event(session, event) is None
    assert _count(session, Notification) == 0
    session.rollback()


def test_process_event_still_creates_approval_notification(
    session: Session, world: World
) -> None:
    instance = start_approval(
        session,
        business_type="expense_claim",
        business_id=8115,
        workflow_type="expense_approval",
        approver_id=world.approver.id,
    )
    event = session.scalar(
        select(OutboxEvent).where(
            OutboxEvent.aggregate_id == str(instance.id)
        )
    )
    assert event is not None
    notification = process_event(session, event)
    assert notification is not None
    assert notification.recipient_id == world.approver.id
    assert notification.dedup_key == (
        f"approval.requested:{event.idempotency_key}"
    )
    session.rollback()
