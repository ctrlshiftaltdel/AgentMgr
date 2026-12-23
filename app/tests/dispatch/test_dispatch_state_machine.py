"""Lifecycle state machine: pure 5x5 matrix and database enforcement."""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.dispatch.catalog import (
    LEGAL_TRANSITIONS,
    SERVICE_STATES,
    CatalogError,
    get_capability,
    get_service,
    is_legal_transition,
    publish_capability,
    publish_service,
    remove_capability,
    remove_service,
    resume_capability,
    resume_service,
    suspend_capability,
    suspend_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.lifecycle import _atomic_update
from app.dispatch.catalog.models import DispatchCapability, DispatchService
from app.tests.dispatch.helpers import (
    FakeResolver,
    published_capability,
    published_service,
    register_capability_row,
    register_service_row,
    verified_capability,
    verified_service,
)

_LEGAL_PAIRS = {
    ("REGISTERED", "VERIFIED"),
    ("VERIFIED", "PUBLISHED"),
    ("PUBLISHED", "SUSPENDED"),
    ("SUSPENDED", "PUBLISHED"),
    ("REGISTERED", "REMOVED"),
    ("VERIFIED", "REMOVED"),
    ("PUBLISHED", "REMOVED"),
    ("SUSPENDED", "REMOVED"),
}

_ILLEGAL_DISTINCT_PAIRS = [
    (from_status, to_status)
    for from_status in SERVICE_STATES
    for to_status in SERVICE_STATES
    if from_status != to_status
    and (from_status, to_status) not in _LEGAL_PAIRS
]


def test_state_machine_5x5_matrix_pure() -> None:
    assert set(LEGAL_TRANSITIONS) == set(SERVICE_STATES)
    for from_status in SERVICE_STATES:
        for to_status in SERVICE_STATES:
            expected = (from_status, to_status) in _LEGAL_PAIRS
            assert (
                is_legal_transition(from_status, to_status) is expected
            ), f"{from_status}->{to_status}"


def _service_in_state(session: Session, org, resolver, state: str) -> DispatchService:
    if state == "REGISTERED":
        service = register_service_row(session, actor_id=org.approver.id)
    elif state == "VERIFIED":
        service = verified_service(session, org, resolver)
    elif state == "PUBLISHED":
        service = published_service(session, org, resolver)
    elif state == "SUSPENDED":
        service = published_service(session, org, resolver)
        service = suspend_service(session, service.id, actor_id=org.approver.id)
    elif state == "REMOVED":
        service = register_service_row(session, actor_id=org.approver.id)
        service = remove_service(session, service.id, actor_id=org.approver.id)
    else:  # pragma: no cover - guard for typo
        raise AssertionError(state)
    session.commit()
    return service


@pytest.mark.parametrize(
    ("from_status", "to_status"), _ILLEGAL_DISTINCT_PAIRS
)
def test_illegal_transition_rejected_by_database_trigger(
    from_status, to_status, session, org, resolver, engine
) -> None:
    service = _service_in_state(session, org, resolver, from_status)
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET lifecycle_status = :target "
                        "WHERE id = :id"
                    ),
                    {"target": to_status, "id": service.id},
                )
    session.expire_all()
    row = session.get(DispatchService, service.id, populate_existing=True)
    assert row.lifecycle_status == from_status


def test_registered_to_published_is_rejected(session, org, resolver) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        publish_service(
            session,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=service.contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"
    session.rollback()
    row = session.get(DispatchService, service.id, populate_existing=True)
    assert row.lifecycle_status == "REGISTERED"
    assert row.contract_hash is None
    assert row.approved_at is None
    published = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "dispatch.service.published",
            AuditEvent.resource_id == service.service_key,
        )
    ).all()
    assert published == []


def test_removed_service_rejects_every_transition(session, org, resolver) -> None:
    service = published_service(session, org, resolver)
    service = remove_service(session, service.id, actor_id=org.approver.id)
    session.commit()
    observed = service.contract_hash

    attempts = [
        lambda: verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver),
        lambda: publish_service(
            session,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=observed,
        ),
        lambda: suspend_service(session, service.id, actor_id=org.approver.id, reason="manual"),
        lambda: resume_service(
            session, service.id, actor_id=org.approver.id, observed_contract_hash=observed
        ),
        lambda: remove_service(session, service.id, actor_id=org.approver.id),
    ]
    for attempt in attempts:
        with pytest.raises(CatalogError) as excinfo:
            attempt()
        assert excinfo.value.code == "invalid_transition"
        session.rollback()
    row = session.get(DispatchService, service.id, populate_existing=True)
    assert row.lifecycle_status == "REMOVED"
    assert row.contract_hash == observed


def test_removed_capability_rejects_every_transition(session, org, resolver) -> None:
    service, capability = published_capability(session, org, resolver)
    capability = remove_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    lock = capability.tool_contract_hash

    attempts = [
        lambda: verify_capability(session, capability.id, actor_id=org.approver.id),
        lambda: publish_capability(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=lock,
        ),
        lambda: suspend_capability(session, capability.id, actor_id=org.approver.id, reason="manual"),
        lambda: resume_capability(
            session, capability.id, actor_id=org.approver.id, observed_contract_hash=lock
        ),
        lambda: remove_capability(session, capability.id, actor_id=org.approver.id),
    ]
    for attempt in attempts:
        with pytest.raises(CatalogError) as excinfo:
            attempt()
        assert excinfo.value.code == "invalid_transition"
        session.rollback()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "REMOVED"
    assert row.tool_contract_hash == lock


def test_api_rejects_examples_of_illegal_transitions(
    session, org, resolver
) -> None:
    verified = verified_service(session, org, resolver)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        verify_service(session, verified.id, actor_id=org.approver.id, resolver=resolver)
    assert excinfo.value.code == "invalid_transition"
    with pytest.raises(CatalogError) as excinfo:
        suspend_service(session, verified.id, actor_id=org.approver.id, reason="manual")
    assert excinfo.value.code == "invalid_transition"

    published = published_service(session, org, resolver)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        resume_service(
            session,
            published.id,
            actor_id=org.approver.id,
            observed_contract_hash=published.contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"

    suspended = suspend_service(session, published.id, actor_id=org.approver.id, reason="manual")
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        publish_service(
            session,
            suspended.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=suspended.contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"
    session.rollback()
    row = session.get(DispatchService, published.id, populate_existing=True)
    assert row.lifecycle_status == "SUSPENDED"


def test_reloaded_verify_state_is_rejected(session, org, resolver, engine) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    with Session(engine) as stale, Session(engine) as fresh:
        stale_row = stale.get(DispatchService, service.id)
        assert stale_row.lifecycle_status == "REGISTERED"
        verified = verify_service(fresh, service.id, actor_id=org.approver.id, resolver=resolver)
        fresh.commit()
        assert verified.lifecycle_status == "VERIFIED"
        with pytest.raises(CatalogError) as excinfo:
            verify_service(stale, service.id, actor_id=org.approver.id, resolver=resolver)
        assert excinfo.value.code == "invalid_transition"
        stale.rollback()
        row = stale.get(DispatchService, service.id, populate_existing=True)
        assert row.lifecycle_status == "VERIFIED"


def test_concurrent_verify_exactly_one_wins(session, org, engine) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    barrier = threading.Barrier(2)
    results: list[tuple[str, str]] = []
    lock = threading.Lock()

    class BarrierResolver(FakeResolver):
        def __call__(self, host: str):
            barrier.wait(timeout=10)
            return super().__call__(host)

    def worker() -> None:
        with Session(engine) as worker_session:
            try:
                row = verify_service(
                    worker_session,
                    service.id,
                    actor_id=org.approver.id,
                    resolver=BarrierResolver(),
                )
                worker_session.commit()
                outcome = ("ok", row.lifecycle_status)
            except CatalogError as exc:
                worker_session.rollback()
                outcome = ("error", exc.code)
            with lock:
                results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert sorted(results) == [("error", "invalid_transition"), ("ok", "VERIFIED")]
    session.expire_all()
    row = session.get(DispatchService, service.id, populate_existing=True)
    assert row.lifecycle_status == "VERIFIED"
    audits = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "dispatch.service.verified",
            AuditEvent.resource_id == service.service_key,
        )
    ).all()
    assert len(audits) == 1


def test_reloaded_publish_state_is_rejected(session, org, resolver, engine) -> None:
    service = verified_service(session, org, resolver)
    session.commit()
    with Session(engine) as stale, Session(engine) as fresh:
        stale.get(DispatchService, service.id)
        published = publish_service(
            fresh,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=service.contract_hash,
        )
        fresh.commit()
        assert published.lifecycle_status == "PUBLISHED"
        with pytest.raises(CatalogError) as excinfo:
            publish_service(
                stale,
                service.id,
                approver_employee_id=org.approver.id,
                company_ids=[org.company.id],
                expected_contract_hash=service.contract_hash,
            )
        assert excinfo.value.code == "invalid_transition"
        stale.rollback()
        row = stale.get(DispatchService, service.id, populate_existing=True)
        assert row.lifecycle_status == "PUBLISHED"
        assert row.approver_employee_id == org.approver.id


def _capability_in_state(session: Session, org, resolver, state: str):
    if state == "REGISTERED":
        service = verified_service(session, org, resolver)
        capability = register_capability_row(session, service, actor_id=org.approver.id)
    elif state == "VERIFIED":
        service = verified_service(session, org, resolver)
        capability = verified_capability(
            session, service, actor_id=org.approver.id
        )
    elif state == "PUBLISHED":
        _, capability = published_capability(session, org, resolver)
    elif state == "SUSPENDED":
        _, capability = published_capability(session, org, resolver)
        capability = suspend_capability(
            session, capability.id, actor_id=org.approver.id
        )
    elif state == "REMOVED":
        service = verified_service(session, org, resolver)
        capability = register_capability_row(session, service, actor_id=org.approver.id)
        capability = remove_capability(
            session, capability.id, actor_id=org.approver.id
        )
    else:  # pragma: no cover - guard for typo
        raise AssertionError(state)
    session.commit()
    return capability


@pytest.mark.parametrize(
    ("from_status", "to_status"), _ILLEGAL_DISTINCT_PAIRS
)
def test_illegal_capability_transition_rejected_by_database_trigger(
    from_status, to_status, session, org, resolver, engine
) -> None:
    capability = _capability_in_state(session, org, resolver, from_status)
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_capabilities SET lifecycle_status = :target "
                        "WHERE id = :id"
                    ),
                    {"target": to_status, "id": capability.id},
                )
    session.expire_all()
    row = session.get(DispatchCapability, capability.id, populate_existing=True)
    assert row.lifecycle_status == from_status


def test_atomic_update_rowcount_zero_rolls_back_service(
    session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        _atomic_update(
            session,
            DispatchService,
            service.id,
            expected_status="REGISTERED",
            new_status="VERIFIED",
            values={},
            entity="service",
        )
    assert excinfo.value.code == "invalid_transition"
    assert excinfo.value.context["reason"] == "stale_or_concurrent_state"
    session.expire_all()
    row = get_service(session, service.id)
    assert row.lifecycle_status == "VERIFIED"


def test_atomic_update_rowcount_zero_rolls_back_capability(
    session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    capability = verified_capability(
        session, service, actor_id=org.approver.id
    )
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        _atomic_update(
            session,
            DispatchCapability,
            capability.id,
            expected_status="REGISTERED",
            new_status="VERIFIED",
            values={},
            entity="capability",
        )
    assert excinfo.value.code == "invalid_transition"
    assert excinfo.value.context["reason"] == "stale_or_concurrent_state"
    session.expire_all()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "VERIFIED"
