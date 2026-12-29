"""DB regression tests for P3-3 Outbox/Notification leases and multi-channel dedup (Issue #196)."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.tasks.models import Task
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.workflow.models import Notification, OutboxEvent
from app.workflow.service import (
    DEFAULT_LEASE_SECONDS,
    LEGACY_PROCESSING_STALE_SECONDS,
    MAX_ATTEMPTS,
    LeaseLost,
    WorkflowError,
    claim_batch,
    claim_notification,
    enqueue_event,
    get_or_create_governance_notification,
    lock_claimed_event,
    mark_failed,
    mark_published,
    process_event,
    settle_governance_notification,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PREV_REVISION = "0024_clarification_questions"
TARGET_REVISION = "0025_outbox_leases"
TEST_EVENT_TYPE = "p3_3.test.notification"


def _alembic_config(*, stdout: io.StringIO | None = None) -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"), stdout=stdout or io.StringIO())
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(REPO_ROOT))
    return config


def _db_now(session: Session) -> datetime:
    return session.execute(select(func.clock_timestamp())).scalar_one()


def _unique_key(prefix: str = "p33") -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _make_employees(session: Session, count: int = 2) -> list[int]:
    company = Company(name=f"P3-3 {uuid.uuid4().hex[:8]}")
    session.add(company)
    session.flush()
    ids: list[int] = []
    for idx in range(count):
        emp = Employee(
            company_id=company.id,
            employee_no=f"E-p33-{idx}-{uuid.uuid4().hex[:6]}",
        )
        session.add(emp)
        session.flush()
        ids.append(emp.id)
    return ids


def _make_task(session: Session, *, company_id: int | None) -> Task:
    suffix = uuid.uuid4().hex[:12]
    task = Task(
        company_id=company_id,
        task_id=f"task_{suffix}",
        idempotency_key=f"idem_{suffix}",
        request_hash=f"sha256:{'a' * 64}",
        correlation_id=f"corr_{suffix}",
        requester_principal_id=f"prin_{suffix}",
    )
    session.add(task)
    session.flush()
    return task


def _expected_scoped_key(
    event_type: str,
    idempotency_key: str,
    channel: str,
    recipient_id: int,
) -> str:
    canonical = json.dumps(
        [event_type, idempotency_key, channel, recipient_id],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"notif_scoped_v1_{hashlib.sha256(canonical).hexdigest()}"


def _make_event(
    session: Session,
    *,
    key: str | None = None,
    event_type: str = TEST_EVENT_TYPE,
    aggregate_type: str = "task",
    aggregate_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> OutboxEvent:
    return enqueue_event(
        session,
        event_type=event_type,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id or f"task_{uuid.uuid4().hex[:8]}",
        idempotency_key=key or _unique_key("evt"),
        payload=payload if payload is not None else {"gate": "approval"},
    )


def _assert_valid_uuid(value: str | None) -> None:
    assert value is not None
    parsed = uuid.UUID(value)
    assert str(parsed) == value


def _table_columns(engine: Any, table_name: str) -> dict[str, dict[str, Any]]:
    return {col["name"]: col for col in inspect(engine).get_columns(table_name)}


def _table_indexes(engine: Any, table_name: str) -> set[str]:
    return {idx["name"] for idx in inspect(engine).get_indexes(table_name)}


def _table_checks(engine: Any, table_name: str) -> set[str]:
    return {ck["name"] for ck in inspect(engine).get_check_constraints(table_name)}


@pytest.fixture(autouse=True)
def _isolate_database(test_db_url: str) -> Iterator[None]:
    """Isolate each test in this file on the dedicated test database.

    Ensures the schema is migrated to ``head`` before each test (earlier
    migration tests may leave the database at ``base``), resets business tables
    and re-seeds the permission catalog before and after each test, and always
    disposes the engine.  Does not drop tables, including around the 0025
    migration round-trip test.
    """
    engine = create_engine(test_db_url)
    try:
        command.upgrade(_alembic_config(), "head")
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        yield
    finally:
        try:
            if reset_business_state(engine):
                seed_permission_catalog_if_schema_present(engine)
        finally:
            engine.dispose()


# --- Schema & pairing constraints ----------------------------------------------


def test_lease_schema_columns_constraints_and_indexes(test_db_url: str) -> None:
    engine = create_engine(test_db_url)
    try:
        for table, expected_index in (
            ("outbox_events", "ix_outbox_events_processing_lease_expires_at"),
            ("notifications", "ix_notifications_lease_expires_at"),
        ):
            cols = _table_columns(engine, table)
            assert "locked_by" in cols and cols["locked_by"]["nullable"] is True
            assert "lease_expires_at" in cols and cols["lease_expires_at"]["nullable"] is True
            assert f"ck_{table}_lease_pair" in _table_checks(engine, table)
            assert expected_index in _table_indexes(engine, table)
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "locked_by,with_expiry",
    [
        ("holder-1", False),
        (None, True),
        ("", True),
        ("   ", True),
        ("\t\n", True),
    ],
)
def test_lease_pair_constraint_rejects_half_or_blank_leases(
    test_db_url: str,
    locked_by: str | None,
    with_expiry: bool,
) -> None:
    engine = create_engine(test_db_url)
    try:
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            event = _make_event(session)
            notif, _ = get_or_create_governance_notification(
                session, event, recipient_id=emp_id, payload={"ok": True}
            )
            session.commit()
            event_id, notif_id = event.id, notif.id

        with Session(engine) as session:
            expires = _db_now(session) + timedelta(seconds=60) if with_expiry else None
            with pytest.raises(IntegrityError):
                session.execute(
                    text(
                        "UPDATE outbox_events "
                        "SET locked_by = :locked_by, lease_expires_at = :expires "
                        "WHERE id = :id"
                    ),
                    {"locked_by": locked_by, "expires": expires, "id": event_id},
                )
            session.rollback()

            with pytest.raises(IntegrityError):
                session.execute(
                    text(
                        "UPDATE notifications "
                        "SET locked_by = :locked_by, lease_expires_at = :expires "
                        "WHERE id = :id"
                    ),
                    {"locked_by": locked_by, "expires": expires, "id": notif_id},
                )
            session.rollback()
    finally:
        engine.dispose()


# --- claim_batch & expiry / legacy processing recovery -------------------------


def test_claim_batch_assigns_fresh_uuid_lease_and_validates_seconds(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("claim_basic")
        with Session(engine) as session:
            e1 = _make_event(session, event_type=event_type)
            e2 = _make_event(session, event_type=event_type)
            session.commit()
            ids = {e1.id, e2.id}

            for bad in (0, -5, True, False, float("nan"), float("inf")):
                with pytest.raises(ValueError):
                    claim_batch(session, lease_seconds=bad)

            now_before = _db_now(session)
            claimed = claim_batch(session, limit=10, event_types=[event_type])
            now_after = _db_now(session)
            assert {e.id for e in claimed} == ids
            for ev in claimed:
                assert ev.status == "processing"
                _assert_valid_uuid(ev.locked_by)
                assert ev.lease_expires_at is not None
                assert (
                    now_before + timedelta(seconds=DEFAULT_LEASE_SECONDS - 1)
                    <= ev.lease_expires_at
                    <= now_after + timedelta(seconds=DEFAULT_LEASE_SECONDS + 1)
                )
            assert claimed[0].locked_by != claimed[1].locked_by
            session.commit()
    finally:
        engine.dispose()


def test_claim_batch_reclaims_expired_and_only_stale_legacy_processing(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("reclaim")
        with Session(engine) as session:
            active = _make_event(session, event_type=event_type)
            expired = _make_event(session, event_type=event_type)
            legacy_fresh = _make_event(session, event_type=event_type)
            legacy_stale = _make_event(session, event_type=event_type)
            active_id = active.id
            expired_id = expired.id
            legacy_fresh_id = legacy_fresh.id
            legacy_stale_id = legacy_stale.id
            session.commit()
            db_now = _db_now(session)

            # Active lease: must NOT be reclaimed.
            session.execute(
                text(
                    "UPDATE outbox_events "
                    "SET status = 'processing', locked_by = :cid, lease_expires_at = :exp "
                    "WHERE id = :id"
                ),
                {
                    "cid": str(uuid.uuid4()),
                    "exp": db_now + timedelta(seconds=90),
                    "id": active_id,
                },
            )
            # Expired lease: MUST be reclaimed with a fresh UUID.
            old_expired_cid = str(uuid.uuid4())
            session.execute(
                text(
                    "UPDATE outbox_events "
                    "SET status = 'processing', locked_by = :cid, lease_expires_at = :exp "
                    "WHERE id = :id"
                ),
                {
                    "cid": old_expired_cid,
                    "exp": db_now - timedelta(seconds=1),
                    "id": expired_id,
                },
            )
            # Legacy unleased processing updated 60s ago: must NOT be reclaimed.
            session.execute(
                text(
                    "UPDATE outbox_events "
                    "SET status = 'processing', locked_by = NULL, lease_expires_at = NULL, "
                    "updated_at = :ts WHERE id = :id"
                ),
                {
                    "ts": db_now - timedelta(seconds=LEGACY_PROCESSING_STALE_SECONDS - 10),
                    "id": legacy_fresh_id,
                },
            )
            # Legacy unleased processing updated > 120s ago: MUST be reclaimed.
            session.execute(
                text(
                    "UPDATE outbox_events "
                    "SET status = 'processing', locked_by = NULL, lease_expires_at = NULL, "
                    "updated_at = :ts WHERE id = :id"
                ),
                {
                    "ts": db_now - timedelta(seconds=LEGACY_PROCESSING_STALE_SECONDS + 5),
                    "id": legacy_stale_id,
                },
            )
            session.commit()

        with Session(engine) as session:
            claimed = claim_batch(
                session, limit=10, event_types=[event_type], lease_seconds=30
            )
            by_id = {ev.id: ev for ev in claimed}
            assert set(by_id) == {expired_id, legacy_stale_id}
            assert by_id[expired_id].locked_by != old_expired_cid
            _assert_valid_uuid(by_id[expired_id].locked_by)
            _assert_valid_uuid(by_id[legacy_stale_id].locked_by)
            session.commit()
    finally:
        engine.dispose()


def test_claim_batch_skip_locked_concurrent_workers_no_double_claim(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("skiplock")
        with Session(engine) as session:
            ev = _make_event(session, event_type=event_type)
            session.commit()
            event_id = ev.id

        with Session(engine) as s1, Session(engine) as s2:
            c1 = claim_batch(s1, limit=5, event_types=[event_type])
            c2 = claim_batch(s2, limit=5, event_types=[event_type])
            assert [e.id for e in c1] == [event_id]
            assert c2 == []
            s1.commit()
            s2.commit()
    finally:
        engine.dispose()


# --- lock_claimed_event / claim_notification / stale holder fencing ------------


def test_lock_claimed_event_and_claim_notification_lifecycle(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("lock_notif")
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            ev = _make_event(session, event_type=event_type)
            session.commit()
            event_id = ev.id

        with Session(engine) as session:
            claimed = claim_batch(
                session, limit=1, event_types=[event_type], lease_seconds=60
            )
            assert len(claimed) == 1
            cid1 = claimed[0].locked_by
            exp1 = claimed[0].lease_expires_at
            assert cid1 is not None and exp1 is not None
            session.commit()

        # lock_claimed_event refreshes and verifies active lease.
        with Session(engine) as session:
            locked = lock_claimed_event(session, event_id, claim_id=cid1)
            assert locked.locked_by == cid1
            assert locked.lease_expires_at == exp1
            notif, created = get_or_create_governance_notification(
                session,
                locked,
                recipient_id=emp_id,
                payload={"task_id": "task_12345678"},
                channel_type="weixin",
            )
            assert created is True
            claim_notification(session, locked, notif, claim_id=cid1)
            assert notif.locked_by == cid1
            assert notif.lease_expires_at == exp1
            # Idempotent re-claim with same active claim_id.
            claim_notification(session, locked, notif, claim_id=cid1)
            assert notif.locked_by == cid1
            assert notif.lease_expires_at == exp1
            notif_id = notif.id
            session.commit()

        # Invalid/mismatched claim_ids fail without mutation.
        with Session(engine) as session:
            for bad_cid in ("", "   ", str(uuid.uuid4())):
                with pytest.raises(LeaseLost):
                    lock_claimed_event(session, event_id, claim_id=bad_cid)
            with pytest.raises(LeaseLost):
                lock_claimed_event(session, 999999999, claim_id=cid1)
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                claim_notification(
                    session, ev_ref, notif_ref, claim_id=str(uuid.uuid4())
                )
            session.rollback()

        # Expire both leases -> worker 2 reclaims event & notification.
        with Session(engine) as session:
            past = _db_now(session) - timedelta(seconds=5)
            session.execute(
                text("UPDATE outbox_events SET lease_expires_at = :p WHERE id = :id"),
                {"p": past, "id": event_id},
            )
            session.execute(
                text("UPDATE notifications SET lease_expires_at = :p WHERE id = :id"),
                {"p": past, "id": notif_id},
            )
            session.commit()

        with Session(engine) as session:
            reclaimed = claim_batch(
                session, limit=1, event_types=[event_type], lease_seconds=60
            )
            assert [e.id for e in reclaimed] == [event_id]
            cid2 = reclaimed[0].locked_by
            exp2 = reclaimed[0].lease_expires_at
            assert cid2 is not None and cid2 != cid1
            notif_ref = session.get(Notification, notif_id)
            assert notif_ref is not None
            claim_notification(session, reclaimed[0], notif_ref, claim_id=cid2)
            assert notif_ref.locked_by == cid2
            assert notif_ref.lease_expires_at == exp2
            session.commit()

        # Even if event lease matches cid2, an active notification lease held
        # by another holder must NOT be stolen.
        other_cid = str(uuid.uuid4())
        with Session(engine) as session:
            future = _db_now(session) + timedelta(seconds=90)
            session.execute(
                text(
                    "UPDATE notifications "
                    "SET locked_by = :cid, lease_expires_at = :exp WHERE id = :id"
                ),
                {"cid": other_cid, "exp": future, "id": notif_id},
            )
            session.commit()

        with Session(engine) as session:
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                claim_notification(session, ev_ref, notif_ref, claim_id=cid2)
            session.rollback()

        with Session(engine) as session:
            notif_check = session.get(Notification, notif_id)
            assert notif_check is not None
            assert notif_check.locked_by == other_cid

        # Same claim_id on notification but expired lease fails closed.
        with Session(engine) as session:
            past = _db_now(session) - timedelta(seconds=5)
            session.execute(
                text(
                    "UPDATE notifications "
                    "SET locked_by = :cid, lease_expires_at = :exp WHERE id = :id"
                ),
                {"cid": cid2, "exp": past, "id": notif_id},
            )
            session.commit()

        with Session(engine) as session:
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                claim_notification(session, ev_ref, notif_ref, claim_id=cid2)
            session.rollback()
    finally:
        engine.dispose()


def test_stale_holder_late_success_or_failure_and_unauth_cross_tx_rejected(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("fencing")
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            ev = _make_event(session, event_type=event_type)
            session.commit()
            event_id = ev.id

        # Worker 1 claims event + notification.
        with Session(engine) as session:
            claimed = claim_batch(
                session, limit=1, event_types=[event_type], lease_seconds=60
            )
            ev1 = claimed[0]
            cid1 = ev1.locked_by
            assert cid1 is not None
            notif, _ = get_or_create_governance_notification(
                session, ev1, recipient_id=emp_id, payload={"a": 1}, channel_type="weixin"
            )
            claim_notification(session, ev1, notif, claim_id=cid1)
            notif_id = notif.id
            session.commit()

            # Same session, NEW transaction after commit: no-arg calls MUST fail!
            with pytest.raises(LeaseLost):
                mark_published(session, ev1)
            session.rollback()
            with pytest.raises(LeaseLost):
                mark_failed(session, ev1, "should_not_write")
            session.rollback()
            with pytest.raises(LeaseLost):
                settle_governance_notification(
                    session, ev1, notif, delivered=True, code=None
                )
            session.rollback()

        # Different session, no claim_id: MUST fail and leave rows untouched.
        with Session(engine) as session:
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                mark_published(session, ev_ref)
            session.rollback()
            with pytest.raises(LeaseLost):
                mark_failed(session, ev_ref, "should_not_write")
            session.rollback()
            with pytest.raises(LeaseLost):
                mark_published(session, ev_ref, claim_id="")
            session.rollback()
            with pytest.raises(LeaseLost):
                settle_governance_notification(
                    session, ev_ref, notif_ref, delivered=False, code="bad"
                )
            session.rollback()

        # Expire & reclaim as Worker 2.
        with Session(engine) as session:
            past = _db_now(session) - timedelta(seconds=5)
            session.execute(
                text("UPDATE outbox_events SET lease_expires_at = :p WHERE id = :id"),
                {"p": past, "id": event_id},
            )
            session.execute(
                text("UPDATE notifications SET lease_expires_at = :p WHERE id = :id"),
                {"p": past, "id": notif_id},
            )
            session.commit()

        with Session(engine) as session:
            ev2 = claim_batch(
                session, limit=1, event_types=[event_type], lease_seconds=60
            )[0]
            cid2 = ev2.locked_by
            assert cid2 is not None and cid2 != cid1
            notif2 = session.get(Notification, notif_id)
            assert notif2 is not None
            claim_notification(session, ev2, notif2, claim_id=cid2)
            exp2 = ev2.lease_expires_at
            session.commit()

        # Stale Worker 1 late mark_published / mark_failed / settle MUST fail without writing.
        with Session(engine) as session:
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                mark_published(session, ev_ref, claim_id=cid1)
            session.rollback()
            with pytest.raises(LeaseLost):
                mark_failed(session, ev_ref, "stale_err", claim_id=cid1)
            session.rollback()
            with pytest.raises(LeaseLost):
                settle_governance_notification(
                    session, ev_ref, notif_ref, delivered=True, code=None, claim_id=cid1
                )
            session.rollback()
            with pytest.raises(LeaseLost):
                settle_governance_notification(
                    session,
                    ev_ref,
                    notif_ref,
                    delivered=False,
                    code="stale_fail",
                    claim_id=cid1,
                )
            session.rollback()

        # Verify Worker 2's state is completely untouched.
        with Session(engine) as session:
            ev_check = session.get(OutboxEvent, event_id)
            notif_check = session.get(Notification, notif_id)
            assert ev_check is not None and notif_check is not None
            assert ev_check.status == "processing"
            assert ev_check.locked_by == cid2
            assert ev_check.lease_expires_at == exp2
            assert ev_check.attempt_count == 0
            assert ev_check.published_at is None
            assert ev_check.last_error is None
            assert notif_check.delivery_status == "pending"
            assert notif_check.locked_by == cid2
            assert notif_check.attempt_count == 0
            assert notif_check.last_error is None

            # Worker 2 settles successfully and releases both leases.
            settle_governance_notification(
                session, ev_check, notif_check, delivered=True, code=None, claim_id=cid2
            )
            session.commit()

        with Session(engine) as session:
            ev_done = session.get(OutboxEvent, event_id)
            notif_done = session.get(Notification, notif_id)
            assert ev_done is not None and notif_done is not None
            assert ev_done.status == "published"
            assert ev_done.published_at is not None
            assert ev_done.locked_by is None
            assert ev_done.lease_expires_at is None
            assert notif_done.delivery_status == "sent"
            assert notif_done.attempt_count == 1
            assert notif_done.locked_by is None
            assert notif_done.lease_expires_at is None
    finally:
        engine.dispose()


def test_compat_unleased_pending_and_same_tx_claim_batch_and_backoff(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("compat")
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            # 1) Unleased pending compat + MAX_ATTEMPTS backoff.
            ev_backoff = _make_event(session, event_type=event_type)
            for attempt in range(1, MAX_ATTEMPTS + 1):
                mark_failed(session, ev_backoff, f"err_{attempt}")
                assert ev_backoff.attempt_count == attempt
                assert ev_backoff.locked_by is None
                assert ev_backoff.lease_expires_at is None
                if attempt < MAX_ATTEMPTS:
                    assert ev_backoff.status == "pending"
                else:
                    assert ev_backoff.status == "failed"

            # 2) Same-tx claim_batch + no-arg mark_published compat.
            ev_pub = _make_event(session, event_type=event_type)
            claimed = claim_batch(session, limit=5, event_types=[event_type])
            assert [e.id for e in claimed] == [ev_pub.id]
            mark_published(session, claimed[0])
            assert claimed[0].status == "published"
            assert claimed[0].locked_by is None
            assert claimed[0].lease_expires_at is None

            # 3) Same-tx claim_batch + no-arg settle_governance_notification compat.
            ev_settle = _make_event(session, event_type=event_type)
            claimed_s = claim_batch(session, limit=5, event_types=[event_type])
            assert [e.id for e in claimed_s] == [ev_settle.id]
            notif, _ = get_or_create_governance_notification(
                session, claimed_s[0], recipient_id=emp_id, payload={"k": "v"}
            )
            settle_governance_notification(
                session, claimed_s[0], notif, delivered=False, code="temp_err"
            )
            assert claimed_s[0].status == "pending"
            assert claimed_s[0].attempt_count == 1
            assert claimed_s[0].locked_by is None
            assert notif.delivery_status == "pending"
            assert notif.attempt_count == 1
            assert notif.last_error == "temp_err"
            session.commit()
    finally:
        engine.dispose()


def test_settle_requires_notification_lease_when_claim_id_supplied(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("notif_lease_req")
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            ev = _make_event(session, event_type=event_type)
            session.commit()
            event_id = ev.id

        with Session(engine) as session:
            claimed = claim_batch(
                session, limit=1, event_types=[event_type], lease_seconds=60
            )[0]
            cid = claimed.locked_by
            assert cid is not None
            notif, _ = get_or_create_governance_notification(
                session, claimed, recipient_id=emp_id, payload={"k": "v"}, channel_type="weixin"
            )
            notif_id = notif.id
            session.commit()

        # Notification is unleased while caller passes claim_id -> LeaseLost, no write.
        with Session(engine) as session:
            ev_ref = session.get(OutboxEvent, event_id)
            notif_ref = session.get(Notification, notif_id)
            assert ev_ref is not None and notif_ref is not None
            with pytest.raises(LeaseLost):
                settle_governance_notification(
                    session, ev_ref, notif_ref, delivered=True, code=None, claim_id=cid
                )
            session.rollback()

        with Session(engine) as session:
            ev_check = session.get(OutboxEvent, event_id)
            notif_check = session.get(Notification, notif_id)
            assert ev_check is not None and notif_check is not None
            assert ev_check.status == "processing"
            assert ev_check.locked_by == cid
            assert notif_check.delivery_status == "pending"
            assert notif_check.attempt_count == 0
    finally:
        engine.dispose()


# --- Multi-channel & recipient deduplication (incl. concurrency) ---------------


def test_multichannel_and_recipient_dedup_preserves_legacy_weixin_key(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        with Session(engine) as session:
            emp1, emp2 = _make_employees(session, 2)
            ev = _make_event(session)
            legacy_key = f"{ev.event_type}:{ev.idempotency_key}"

            for bad_channel in ("", "  ", "bad:chan", "has space", " lead"):
                with pytest.raises(ValueError):
                    get_or_create_governance_notification(
                        session,
                        ev,
                        recipient_id=emp1,
                        payload={},
                        channel_type=bad_channel,
                    )

            # First explicit weixin notification uses legacy dedup_key.
            n_wx1, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp1,
                payload={"m": 1},
                channel_type="weixin",
            )
            assert created is True
            assert n_wx1.dedup_key == legacy_key
            assert n_wx1.channel_type == "weixin"
            assert n_wx1.recipient_id == emp1

            # Mark sent -> replay protection returns same sent row for same recipient.
            n_wx1.delivery_status = "sent"
            session.flush()
            n_wx1_again, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp1,
                payload={"m": 999},
                channel_type="weixin",
            )
            assert created is False
            assert n_wx1_again.id == n_wx1.id
            assert n_wx1_again.delivery_status == "sent"
            assert n_wx1_again.payload == {"m": 1}

            # No-arg legacy compat still returns the first legacy row.
            n_legacy, created = get_or_create_governance_notification(
                session, ev, recipient_id=emp1, payload={"m": 2}
            )
            assert created is False
            assert n_legacy.id == n_wx1.id

            # Different recipient on weixin MUST NOT reuse emp1's row.
            n_wx2, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp2,
                payload={"m": 2},
                channel_type="weixin",
            )
            assert created is True
            assert n_wx2.id != n_wx1.id
            assert n_wx2.recipient_id == emp2
            assert n_wx2.channel_type == "weixin"
            assert n_wx2.delivery_status == "pending"
            assert ":" not in n_wx2.dedup_key
            assert n_wx2.dedup_key == _expected_scoped_key(
                ev.event_type, ev.idempotency_key, "weixin", emp2
            )

            # Repeat for emp2 deduplicates cleanly.
            n_wx2_again, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp2,
                payload={"m": 3},
                channel_type="weixin",
            )
            assert created is False
            assert n_wx2_again.id == n_wx2.id

            # Other channels deduplicate independently per (event, recipient, channel).
            n_wh1, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp1,
                payload={"m": "wh"},
                channel_type="webhook",
            )
            assert created is True
            assert n_wh1.id not in {n_wx1.id, n_wx2.id}
            assert n_wh1.channel_type == "webhook"
            assert n_wh1.dedup_key != legacy_key
            assert ":" not in n_wh1.dedup_key
            assert n_wh1.dedup_key == _expected_scoped_key(
                ev.event_type, ev.idempotency_key, "webhook", emp1
            )

            n_wh1_again, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp1,
                payload={"m": "wh2"},
                channel_type="webhook",
            )
            assert created is False
            assert n_wh1_again.id == n_wh1.id

            n_em1, created = get_or_create_governance_notification(
                session,
                ev,
                recipient_id=emp1,
                payload={"m": "em"},
                channel_type="email",
            )
            assert created is True
            assert n_em1.channel_type == "email"
            assert ":" not in n_em1.dedup_key
            assert n_em1.dedup_key == _expected_scoped_key(
                ev.event_type, ev.idempotency_key, "email", emp1
            )
            assert len({n_wx1.id, n_wx2.id, n_wh1.id, n_em1.id}) == 4
            session.commit()
    finally:
        engine.dispose()


def test_concurrent_get_or_create_dedup_same_and_different_recipients_channels(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        with Session(engine) as session:
            emp1, emp2 = _make_employees(session, 2)
            ev_same = _make_event(session)
            ev_multi = _make_event(session)
            ev_wh = _make_event(session)
            session.commit()
            ev_same_id, ev_multi_id, ev_wh_id = ev_same.id, ev_multi.id, ev_wh.id
            legacy_same_key = f"{ev_same.event_type}:{ev_same.idempotency_key}"

        def run_race(
            event_id: int, calls: list[tuple[int, str]]
        ) -> list[tuple[int, bool, str, int, str]]:
            barrier = threading.Barrier(len(calls))

            def worker(rcpt: int, ch: str) -> tuple[int, bool, str, int, str]:
                with Session(engine) as s:
                    ev = s.get(OutboxEvent, event_id)
                    assert ev is not None
                    barrier.wait(timeout=10)
                    notif, created = get_or_create_governance_notification(
                        s,
                        ev,
                        recipient_id=rcpt,
                        payload={"rcpt": rcpt, "ch": ch},
                        channel_type=ch,
                    )
                    res = (
                        notif.id,
                        created,
                        notif.dedup_key,
                        notif.recipient_id,
                        notif.channel_type,
                    )
                    s.commit()
                    return res

            with ThreadPoolExecutor(max_workers=len(calls)) as pool:
                futures = [pool.submit(worker, r, c) for r, c in calls]
                return [f.result(timeout=15) for f in futures]

        # 1) Same (event, emp1, weixin): exactly one row created, legacy key.
        same_results = run_race(ev_same_id, [(emp1, "weixin"), (emp1, "weixin"), (emp1, "weixin")])
        assert sum(1 for r in same_results if r[1]) == 1
        assert len({r[0] for r in same_results}) == 1
        assert {r[2] for r in same_results} == {legacy_same_key}

        # 2) Same event, different recipients + channels concurrently: all distinct!
        multi_results = run_race(
            ev_multi_id,
            [
                (emp1, "weixin"),
                (emp2, "weixin"),
                (emp1, "webhook"),
                (emp1, "email"),
            ],
        )
        assert len({r[0] for r in multi_results}) == 4
        assert {(r[3], r[4]) for r in multi_results} == {
            (emp1, "weixin"),
            (emp2, "weixin"),
            (emp1, "webhook"),
            (emp1, "email"),
        }

        # 3) Same (event, emp1, webhook): exactly one row created.
        wh_results = run_race(ev_wh_id, [(emp1, "webhook"), (emp1, "webhook"), (emp1, "webhook")])
        assert sum(1 for r in wh_results if r[1]) == 1
        assert len({r[0] for r in wh_results}) == 1
    finally:
        engine.dispose()


def test_scoped_dedup_key_no_legacy_collision_and_conflict_row_rejected(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        with Session(engine) as session:
            emp1, emp2 = _make_employees(session, 2)
            base_key = _unique_key("base")
            ev_base = _make_event(session, key=base_key)
            # Adversarial event whose legacy key mimics the old colon-delimited scoped format.
            ev_crafted = _make_event(
                session,
                event_type=ev_base.event_type,
                key=f"{base_key}:channel=webhook:recipient={emp1}",
            )

            n_wh, created = get_or_create_governance_notification(
                session,
                ev_base,
                recipient_id=emp1,
                payload={"src": "base"},
                channel_type="webhook",
            )
            assert created is True
            assert ":" not in n_wh.dedup_key

            n_crafted, created = get_or_create_governance_notification(
                session,
                ev_crafted,
                recipient_id=emp1,
                payload={"src": "crafted"},
                channel_type="weixin",
            )
            assert created is True
            assert n_crafted.id != n_wh.id
            assert n_crafted.dedup_key == f"{ev_crafted.event_type}:{ev_crafted.idempotency_key}"

            # Tampered conflict row at scoped webhook key MUST fail closed.
            ev_conflict_wh = _make_event(session)
            wh_scoped_key = _expected_scoped_key(
                ev_conflict_wh.event_type,
                ev_conflict_wh.idempotency_key,
                "webhook",
                emp1,
            )
            session.add(
                Notification(
                    recipient_id=emp2,
                    channel_type="webhook",
                    event_type=ev_conflict_wh.event_type,
                    dedup_key=wh_scoped_key,
                    payload={},
                    delivery_status="pending",
                )
            )
            session.flush()
            with pytest.raises(WorkflowError, match="conflict"):
                get_or_create_governance_notification(
                    session,
                    ev_conflict_wh,
                    recipient_id=emp1,
                    payload={"m": 1},
                    channel_type="webhook",
                )

            # Tampered conflict row at fallback weixin scoped key MUST fail closed.
            ev_conflict_wx = _make_event(session)
            legacy_wx, _ = get_or_create_governance_notification(
                session,
                ev_conflict_wx,
                recipient_id=emp1,
                payload={"m": 1},
                channel_type="weixin",
            )
            assert legacy_wx.recipient_id == emp1
            wx_scoped_key = _expected_scoped_key(
                ev_conflict_wx.event_type,
                ev_conflict_wx.idempotency_key,
                "weixin",
                emp2,
            )
            session.add(
                Notification(
                    recipient_id=emp1,
                    channel_type="email",
                    event_type=ev_conflict_wx.event_type,
                    dedup_key=wx_scoped_key,
                    payload={},
                    delivery_status="pending",
                )
            )
            session.flush()
            with pytest.raises(WorkflowError, match="conflict"):
                get_or_create_governance_notification(
                    session,
                    ev_conflict_wx,
                    recipient_id=emp2,
                    payload={"m": 2},
                    channel_type="weixin",
                )
            session.rollback()
    finally:
        engine.dispose()


def test_process_event_concurrent_insert_creates_single_notification(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            ev = _make_event(
                session,
                event_type="approval.requested",
                aggregate_type="workflow_instance",
                aggregate_id="1",
                payload={"approver_id": emp_id},
            )
            event_id = ev.id
            expected_key = f"{ev.event_type}:{ev.idempotency_key}"
            session.commit()

        barrier = threading.Barrier(4)

        def worker() -> tuple[int, str, int, str]:
            with Session(engine) as s:
                loaded = s.get(OutboxEvent, event_id)
                assert loaded is not None
                barrier.wait(timeout=10)
                notif = process_event(s, loaded)
                assert notif is not None
                result = (
                    notif.id,
                    notif.dedup_key,
                    notif.recipient_id,
                    notif.channel_type,
                )
                s.commit()
                return result

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = [f.result(timeout=15) for f in [pool.submit(worker) for _ in range(4)]]

        assert len({r[0] for r in results}) == 1
        assert {r[1] for r in results} == {expected_key}
        assert {r[2] for r in results} == {emp_id}
        assert {r[3] for r in results} == {"weixin"}
    finally:
        engine.dispose()


def test_claim_and_settle_reject_mismatched_event_recipient_channel_and_sent(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        et_a = _unique_key("bind_a")
        et_b = _unique_key("bind_b")
        with Session(engine) as session:
            emp1, emp2 = _make_employees(session, 2)
            ev_a = _make_event(session, event_type=et_a)
            ev_a_other = _make_event(session, event_type=et_a)
            ev_b = _make_event(session, event_type=et_b)
            ev_a_id, ev_a_other_id, ev_b_id = ev_a.id, ev_a_other.id, ev_b.id
            session.commit()

        with Session(engine) as session:
            claimed_a = claim_batch(session, limit=2, event_types=[et_a], lease_seconds=60)
            by_id_a = {ev.id: ev for ev in claimed_a}
            ev_a = by_id_a[ev_a_id]
            ev_a_other = by_id_a[ev_a_other_id]
            ev_b = claim_batch(session, limit=1, event_types=[et_b], lease_seconds=60)[0]
            cid_a = ev_a.locked_by
            cid_a_other = ev_a_other.locked_by
            cid_b = ev_b.locked_by
            assert cid_a is not None and cid_a_other is not None and cid_b is not None

            n_a_wx, _ = get_or_create_governance_notification(
                session, ev_a, recipient_id=emp1, payload={"e": "a"}, channel_type="weixin"
            )
            n_a_wh, _ = get_or_create_governance_notification(
                session, ev_a, recipient_id=emp1, payload={"e": "a_wh"}, channel_type="webhook"
            )
            n_a_wx2, _ = get_or_create_governance_notification(
                session, ev_a, recipient_id=emp2, payload={"e": "a_wx2"}, channel_type="weixin"
            )
            n_b_wx, _ = get_or_create_governance_notification(
                session, ev_b, recipient_id=emp1, payload={"e": "b"}, channel_type="weixin"
            )
            n_a_wx_id = n_a_wx.id
            n_a_wh_id = n_a_wh.id
            n_a_wx2_id = n_a_wx2.id
            n_b_wx_id = n_b_wx.id
            session.commit()

        # 1) Cross-event claim & settle rejected (both different event_type and same event_type / different key).
        with Session(engine) as session:
            ev_a_ref = session.get(OutboxEvent, ev_a_id)
            n_b_ref = session.get(Notification, n_b_wx_id)
            assert ev_a_ref is not None and n_b_ref is not None
            with pytest.raises(LeaseLost, match="event_mismatch"):
                claim_notification(session, ev_a_ref, n_b_ref, claim_id=cid_a)
            session.rollback()

            ev_a_ref = session.get(OutboxEvent, ev_a_id)
            n_b_ref = session.get(Notification, n_b_wx_id)
            assert ev_a_ref is not None and n_b_ref is not None
            with pytest.raises(LeaseLost, match="event_mismatch"):
                settle_governance_notification(
                    session, ev_a_ref, n_b_ref, delivered=True, code=None, claim_id=cid_a
                )
            session.rollback()

            ev_a_other_ref = session.get(OutboxEvent, ev_a_other_id)
            n_a_ref = session.get(Notification, n_a_wx_id)
            assert ev_a_other_ref is not None and n_a_ref is not None
            with pytest.raises(LeaseLost, match="event_mismatch"):
                claim_notification(session, ev_a_other_ref, n_a_ref, claim_id=cid_a_other)
            session.rollback()

            ev_a_other_ref = session.get(OutboxEvent, ev_a_other_id)
            n_a_ref = session.get(Notification, n_a_wx_id)
            assert ev_a_other_ref is not None and n_a_ref is not None
            with pytest.raises(LeaseLost, match="event_mismatch"):
                settle_governance_notification(
                    session,
                    ev_a_other_ref,
                    n_a_ref,
                    delivered=True,
                    code=None,
                    claim_id=cid_a_other,
                )
            session.rollback()

        with Session(engine) as session:
            n_b_check = session.get(Notification, n_b_wx_id)
            ev_a_check = session.get(OutboxEvent, ev_a_id)
            assert n_b_check is not None and ev_a_check is not None
            assert n_b_check.locked_by is None
            assert n_b_check.delivery_status == "pending"
            assert n_b_check.attempt_count == 0
            assert ev_a_check.status == "processing"
            assert ev_a_check.locked_by == cid_a

        # 2) Tampered channel_type on legacy row & scoped row rejected.
        with Session(engine) as session:
            session.execute(
                text("UPDATE notifications SET channel_type = 'webhook' WHERE id = :id"),
                {"id": n_a_wx_id},
            )
            session.execute(
                text("UPDATE notifications SET channel_type = 'email' WHERE id = :id"),
                {"id": n_a_wh_id},
            )
            session.execute(
                text("UPDATE notifications SET recipient_id = :rid WHERE id = :id"),
                {"rid": emp1, "id": n_a_wx2_id},
            )
            session.commit()

        for tampered_id in (n_a_wx_id, n_a_wh_id, n_a_wx2_id):
            with Session(engine) as session:
                ev_a_ref = session.get(OutboxEvent, ev_a_id)
                n_ref = session.get(Notification, tampered_id)
                assert ev_a_ref is not None and n_ref is not None
                with pytest.raises(LeaseLost, match="event_mismatch"):
                    claim_notification(session, ev_a_ref, n_ref, claim_id=cid_a)
                session.rollback()

                ev_a_ref = session.get(OutboxEvent, ev_a_id)
                n_ref = session.get(Notification, tampered_id)
                assert ev_a_ref is not None and n_ref is not None
                with pytest.raises(LeaseLost, match="event_mismatch"):
                    settle_governance_notification(
                        session,
                        ev_a_ref,
                        n_ref,
                        delivered=False,
                        code="bad",
                        claim_id=cid_a,
                    )
                session.rollback()

        # 3) Tampered event_type on notification rejected.
        with Session(engine) as session:
            session.execute(
                text("UPDATE notifications SET event_type = :et WHERE id = :id"),
                {"et": et_a, "id": n_b_wx_id},
            )
            session.commit()

        with Session(engine) as session:
            ev_b_ref = session.get(OutboxEvent, ev_b_id)
            n_b_ref = session.get(Notification, n_b_wx_id)
            assert ev_b_ref is not None and n_b_ref is not None
            with pytest.raises(LeaseLost, match="event_mismatch"):
                claim_notification(session, ev_b_ref, n_b_ref, claim_id=cid_b)
            session.rollback()

        # 4) Terminal 'sent' notification MUST NOT be re-claimed or overwritten.
        with Session(engine) as session:
            session.execute(
                text("UPDATE notifications SET event_type = :et, delivery_status = 'sent', attempt_count = 1 WHERE id = :id"),
                {"et": et_b, "id": n_b_wx_id},
            )
            session.commit()

        with Session(engine) as session:
            ev_b_ref = session.get(OutboxEvent, ev_b_id)
            n_b_ref = session.get(Notification, n_b_wx_id)
            assert ev_b_ref is not None and n_b_ref is not None
            with pytest.raises(LeaseLost, match="already_sent"):
                claim_notification(session, ev_b_ref, n_b_ref, claim_id=cid_b)
            session.rollback()

            ev_b_ref = session.get(OutboxEvent, ev_b_id)
            n_b_ref = session.get(Notification, n_b_wx_id)
            assert ev_b_ref is not None and n_b_ref is not None
            with pytest.raises(LeaseLost, match="already_sent"):
                settle_governance_notification(
                    session,
                    ev_b_ref,
                    n_b_ref,
                    delivered=False,
                    code="must_not_overwrite",
                    claim_id=cid_b,
                )
            session.rollback()

        with Session(engine) as session:
            n_b_check = session.get(Notification, n_b_wx_id)
            ev_b_check = session.get(OutboxEvent, ev_b_id)
            assert n_b_check is not None and ev_b_check is not None
            assert n_b_check.delivery_status == "sent"
            assert n_b_check.attempt_count == 1
            assert n_b_check.last_error is None
            assert n_b_check.locked_by is None
            assert ev_b_check.status == "processing"
            assert ev_b_check.locked_by == cid_b
            assert ev_b_check.attempt_count == 0
    finally:
        engine.dispose()


def test_claim_batch_task_company_id_filters_before_limit_without_locking_task(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    try:
        event_type = _unique_key("company_filter")
        with Session(engine) as session:
            company_a = Company(name=f"P3-3-A {uuid.uuid4().hex[:8]}")
            company_b = Company(name=f"P3-3-B {uuid.uuid4().hex[:8]}")
            session.add_all([company_a, company_b])
            session.flush()
            company_a_id = company_a.id
            company_b_id = company_b.id

            task_b = _make_task(session, company_id=company_b_id)
            task_null = _make_task(session, company_id=None)
            task_a = _make_task(session, company_id=company_a_id)
            missing_task_id = f"task_missing_{uuid.uuid4().hex[:8]}"

            # Insert mismatched / NULL task events FIRST so a naive post-LIMIT filter would starve A.
            ev_b = _make_event(
                session,
                event_type=event_type,
                aggregate_type="task",
                aggregate_id=task_b.task_id,
            )
            ev_null = _make_event(
                session,
                event_type=event_type,
                aggregate_type="task",
                aggregate_id=task_null.task_id,
            )
            ev_a = _make_event(
                session,
                event_type=event_type,
                aggregate_type="task",
                aggregate_id=task_a.task_id,
            )
            ev_missing = _make_event(
                session,
                event_type=event_type,
                aggregate_type="task",
                aggregate_id=missing_task_id,
            )
            ev_non_task = _make_event(
                session,
                event_type=event_type,
                aggregate_type="workflow_instance",
                aggregate_id=task_b.task_id,
            )
            ev_b_id = ev_b.id
            ev_null_id = ev_null.id
            ev_a_id = ev_a.id
            ev_missing_id = ev_missing.id
            ev_non_task_id = ev_non_task.id
            task_a_public_id = task_a.task_id
            session.commit()

            for bad_company in (0, -1, True, False):
                with pytest.raises(ValueError):
                    claim_batch(session, task_company_id=bad_company)

        # Hold FOR UPDATE on task_a in s1; claim_batch in s2 MUST NOT block/lock Task.
        with Session(engine) as s1, Session(engine) as s2:
            s1.execute(
                select(Task).where(Task.task_id == task_a_public_id).with_for_update()
            ).scalar_one()
            s2.execute(text("SET LOCAL lock_timeout = '1s'"))

            first = claim_batch(
                s2,
                limit=1,
                event_types=[event_type],
                task_company_id=company_a_id,
            )
            assert [e.id for e in first] == [ev_a_id]

            rest = claim_batch(
                s2,
                limit=10,
                event_types=[event_type],
                task_company_id=company_a_id,
            )
            assert {e.id for e in rest} == {ev_missing_id, ev_non_task_id}
            s2.commit()
            s1.rollback()

        # Verify excluded events (other company & NULL company) remained pending and untouched.
        with Session(engine) as session:
            for excluded_id in (ev_b_id, ev_null_id):
                ev = session.get(OutboxEvent, excluded_id)
                assert ev is not None
                assert ev.status == "pending"
                assert ev.locked_by is None
                assert ev.lease_expires_at is None
    finally:
        engine.dispose()


# --- Migration 0025 frozen check, legacy compat & active-lease downgrade guard -


def test_0025_migration_is_frozen_without_app_imports() -> None:
    source = (
        REPO_ROOT / "migrations" / "versions" / "0025_outbox_leases.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [n for n in imported if n == "app" or n.startswith("app.")]
    assert offenders == [], f"0025 must not import app code: {offenders}"


def test_0025_downgrade_offline_sql_contains_lock_and_guards(
    capsys: pytest.CaptureFixture[str],
) -> None:
    buf = io.StringIO()
    config = _alembic_config(stdout=buf)
    config.output_buffer = buf
    command.downgrade(config, f"{TARGET_REVISION}:{PREV_REVISION}", sql=True)
    sql_text = f"{buf.getvalue()}\n{capsys.readouterr().out}"
    assert "LOCK TABLE public.outbox_events, public.notifications IN ACCESS EXCLUSIVE MODE" in sql_text
    assert "public.outbox_events" in sql_text
    assert "public.notifications" in sql_text
    assert "lease_expires_at > now()" in sql_text


def test_0025_upgrade_preserves_legacy_rows_and_downgrade_guards_active_leases(
    test_db_url: str,
) -> None:
    engine = create_engine(test_db_url)
    config = _alembic_config()
    try:
        # Ensure clean tables before downgrading to 0024 so no active lease blocks setup.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE outbox_events SET locked_by = NULL, lease_expires_at = NULL; "
                    "UPDATE notifications SET locked_by = NULL, lease_expires_at = NULL;"
                )
            )
        command.downgrade(config, PREV_REVISION)
        assert "locked_by" not in _table_columns(engine, "outbox_events")
        assert "locked_by" not in _table_columns(engine, "notifications")

        # Insert legacy rows under 0024 schema.
        legacy_key = _unique_key("legacy_0024")
        with Session(engine) as session:
            emp_id = _make_employees(session, 1)[0]
            event_id = session.execute(
                text(
                    "INSERT INTO outbox_events "
                    "(event_type, aggregate_type, aggregate_id, idempotency_key, payload, status) "
                    "VALUES (:et, 'task', 'task_legacy01', :key, '{}'::jsonb, 'processing') "
                    "RETURNING id"
                ),
                {"et": TEST_EVENT_TYPE, "key": legacy_key},
            ).scalar_one()
            notif_id = session.execute(
                text(
                    "INSERT INTO notifications "
                    "(recipient_id, channel_type, event_type, dedup_key, payload, delivery_status) "
                    "VALUES (:rid, 'weixin', :et, :dkey, '{}'::jsonb, 'pending') "
                    "RETURNING id"
                ),
                {"rid": emp_id, "et": TEST_EVENT_TYPE, "dkey": f"legacy:{legacy_key}"},
            ).scalar_one()
            session.commit()

        # Upgrade to 0025: legacy rows untouched with NULL lease columns.
        command.upgrade(config, TARGET_REVISION)
        with Session(engine) as session:
            ev_row = session.get(OutboxEvent, event_id)
            n_row = session.get(Notification, notif_id)
            assert ev_row is not None and n_row is not None
            assert ev_row.status == "processing"
            assert ev_row.locked_by is None
            assert ev_row.lease_expires_at is None
            assert n_row.delivery_status == "pending"
            assert n_row.locked_by is None
            assert n_row.lease_expires_at is None

            # Active lease on outbox_events MUST block downgrade.
            future = _db_now(session) + timedelta(seconds=120)
            ev_row.locked_by = str(uuid.uuid4())
            ev_row.lease_expires_at = future
            session.commit()

        with pytest.raises(RuntimeError, match="active leases"):
            command.downgrade(config, PREV_REVISION)

        # Clear outbox lease, put active lease on notifications -> MUST block downgrade.
        with Session(engine) as session:
            future = _db_now(session) + timedelta(seconds=120)
            session.execute(
                text(
                    "UPDATE outbox_events SET locked_by = NULL, lease_expires_at = NULL "
                    "WHERE id = :id"
                ),
                {"id": event_id},
            )
            session.execute(
                text(
                    "UPDATE notifications SET locked_by = :cid, lease_expires_at = :exp "
                    "WHERE id = :id"
                ),
                {"cid": str(uuid.uuid4()), "exp": future, "id": notif_id},
            )
            session.commit()

        with pytest.raises(RuntimeError, match="active leases"):
            command.downgrade(config, PREV_REVISION)

        # Expired lease MUST NOT block downgrade.
        with Session(engine) as session:
            past = _db_now(session) - timedelta(seconds=10)
            session.execute(
                text(
                    "UPDATE notifications SET lease_expires_at = :exp WHERE id = :id"
                ),
                {"exp": past, "id": notif_id},
            )
            session.commit()

        command.downgrade(config, PREV_REVISION)
        assert "locked_by" not in _table_columns(engine, "outbox_events")
        assert "locked_by" not in _table_columns(engine, "notifications")

        # Re-upgrade cleanly.
        command.upgrade(config, TARGET_REVISION)
        assert "locked_by" in _table_columns(engine, "outbox_events")
        assert "locked_by" in _table_columns(engine, "notifications")
    finally:
        with engine.begin() as conn:
            cols = _table_columns(engine, "outbox_events")
            if "locked_by" in cols:
                conn.execute(
                    text(
                        "UPDATE outbox_events SET locked_by = NULL, lease_expires_at = NULL"
                    )
                )
            ncols = _table_columns(engine, "notifications")
            if "locked_by" in ncols:
                conn.execute(
                    text(
                        "UPDATE notifications SET locked_by = NULL, lease_expires_at = NULL"
                    )
                )
        command.upgrade(config, "head")
        engine.dispose()
