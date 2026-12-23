"""Integration and concurrency tests for three-layer deduplication (Issue #168)."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    publish_service,
    register_service,
    verify_service,
)
from app.governance.principal import resolve_employee_principal
from app.plans import (
    BusinessOperationTask,
    PlanError,
    claim_operation_writer,
    list_operation_tasks,
    register_or_get_request,
    register_or_resolve_business_operation,
    release_operation_writer,
)
from app.tasks import service as task_service
from app.tasks.errors import TaskError
from app.tests.catalog_helpers import publish_catalog_capability
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import FakeResolver, service_declaration
from app.tests.governance.helpers import make_org, publish_policy, scope
from app.tests.tasks.helpers import goal

READ_CAP = "expense.read@1.0.0"


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _publish_service(session: Session, *, company_id: int, approver_id: int, key_prefix: str) -> int:
    resolver = FakeResolver()
    svc = register_service(
        session,
        service_declaration(service_key=f"{key_prefix}_{uuid.uuid4().hex[:8]}"),
        actor_id=approver_id,
    )
    svc = verify_service(session, svc.id, actor_id=approver_id, resolver=resolver)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=approver_id,
        company_ids=[company_id],
        expected_contract_hash=svc.contract_hash,
    )
    return svc.id


def _world(session: Session):
    org = make_org(session)
    other_org = make_org(session)
    policy = publish_policy(session, org)
    publish_catalog_capability(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capability=READ_CAP,
    )
    svc_a = _publish_service(
        session, company_id=org.company.id, approver_id=org.admin.id, key_prefix="svc_a"
    )
    svc_b = _publish_service(
        session, company_id=org.company.id, approver_id=org.admin.id, key_prefix="svc_b"
    )
    other_svc = _publish_service(
        session,
        company_id=other_org.company.id,
        approver_id=other_org.admin.id,
        key_prefix="svc_other",
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()
    return org, other_org, policy, svc_a, svc_b, other_svc, requester, owner


def test_request_idempotency_replay_conflict_and_company_isolation(session: Session) -> None:
    org, other_org, _policy, _svc_a, _svc_b, _other_svc, requester, _owner = _world(session)

    r1 = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        source="hub_mcp",
        idempotency_key="req_idem_1",
        normalized_input={"action": "archive", "amount": 100},
        requester_employee_id=org.employee.id,
    )
    session.commit()
    assert r1.created is True

    # Identical replay returns the existing row.
    r2 = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        source="hub_mcp",
        idempotency_key="req_idem_1",
        normalized_input={"amount": 100, "action": "archive"},
        requester_employee_id=org.employee.id,
    )
    assert r2.created is False
    assert r2.request.request_id == r1.request.request_id

    # Same key with different input conflicts.
    with pytest.raises(PlanError) as exc_info:
        register_or_get_request(
            session,
            company_id=org.company.id,
            requester_principal_id=requester.principal_id,
            source="hub_mcp",
            idempotency_key="req_idem_1",
            normalized_input={"action": "archive", "amount": 200},
        )
    assert exc_info.value.reason_code == "request_idempotency_conflict"
    session.rollback()

    # Different company is completely isolated.
    other = register_or_get_request(
        session,
        company_id=other_org.company.id,
        requester_principal_id=requester.principal_id,
        source="hub_mcp",
        idempotency_key="req_idem_1",
        normalized_input={"action": "archive", "amount": 200},
    )
    assert other.created is True
    assert other.request.request_id != r1.request.request_id


def test_concurrent_request_registration_serializes_cleanly(
    engine: Engine, session: Session
) -> None:
    org, _other_org, _policy, _svc_a, _svc_b, _other_svc, requester, _owner = _world(session)
    barrier = threading.Barrier(2)
    results: list[tuple[bool, str]] = []
    lock = threading.Lock()

    def _worker() -> None:
        with Session(engine) as s:
            barrier.wait(timeout=5)
            reg = register_or_get_request(
                s,
                company_id=org.company.id,
                requester_principal_id=requester.principal_id,
                source="hub_mcp",
                idempotency_key="req_concurrent_1",
                normalized_input={"doc": "inv_1"},
            )
            s.commit()
            with lock:
                results.append((reg.created, reg.request.request_id))

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert len(results) == 2
    assert sorted(flag for flag, _ in results) == [False, True]
    assert len({rid for _, rid in results}) == 1


def test_natural_key_cross_service_conflict_and_generated_key(
    engine: Engine, session: Session
) -> None:
    org, _other_org, _policy, svc_a, svc_b, other_svc, _requester, _owner = _world(session)

    # Company mismatch on service is rejected.
    with pytest.raises(PlanError) as mismatch:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=other_svc,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-100",
            business_content={"amount": 1000, "currency": "CNY"},
        )
    assert mismatch.value.reason_code == "business_operation_company_mismatch"
    session.rollback()

    op1 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-100",
        business_content={"amount": 1000, "currency": "CNY", "plan_revision": 1},
    )
    session.commit()
    assert op1.created is True
    assert op1.operation.key_origin == "natural"

    # Re-resolving same service + key with different execution metadata succeeds.
    op1_again = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-100",
        business_content={"amount": 1000, "currency": "CNY", "plan_revision": 2, "call_id": "c2"},
    )
    assert op1_again.created is False
    assert op1_again.operation.id == op1.operation.id

    # Cross-service conflict on the SAME natural key with different content fails closed.
    with pytest.raises(PlanError) as conflict:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-100",
            business_content={"amount": 9999, "currency": "CNY"},
        )
    assert conflict.value.reason_code == "business_operation_conflict"
    session.rollback()

    # Generated durable key works without a natural id.
    gen = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="memo.create",
        business_content={"note": "manual"},
    )
    session.commit()
    assert gen.created is True
    assert gen.operation.key_origin == "generated"
    assert gen.operation.natural_business_key is None
    assert gen.operation.operation_key.startswith("biz_")

    # Concurrent cross-service registrations with conflicting content serialize
    # on pg_advisory_xact_lock so exactly one succeeds and one conflicts.
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    out_lock = threading.Lock()

    def _race(service_id: int, amount: int) -> None:
        with Session(engine) as s:
            try:
                barrier.wait(timeout=5)
                register_or_resolve_business_operation(
                    s,
                    company_id=org.company.id,
                    service_id=service_id,
                    business_domain="finance",
                    action="draft.create",
                    natural_id="INV-RACE-1",
                    business_content={"amount": amount, "currency": "CNY"},
                )
                s.commit()
                with out_lock:
                    outcomes.append("created")
            except PlanError as exc:
                s.rollback()
                with out_lock:
                    outcomes.append(exc.reason_code)

    t1 = threading.Thread(target=_race, args=(svc_a, 100))
    t2 = threading.Thread(target=_race, args=(svc_b, 200))
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)
    assert sorted(outcomes) == ["business_operation_conflict", "created"]


def test_submit_task_layered_dedup_exclusive_writer_and_history(session: Session) -> None:
    org, _other_org, policy, svc_a, _svc_b, _other_svc, requester, owner = _world(session)

    req = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        source="hub_mcp",
        idempotency_key="req_layer_1",
        normalized_input={"invoice": "INV-200"},
    ).request
    op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-200",
        business_content={"amount": 500, "currency": "CNY"},
        first_request_id=req.id,
    ).operation
    session.commit()

    # Preview task coexists with primary_write and does not claim exclusive writer slot.
    preview_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_op_preview_1",
        goal=goal(summary="Preview draft INV-200"),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        request_record_id=req.id,
        business_operation_id=op.id,
        call_role="preview",
        target_object_version="v1",
    )
    session.commit()
    session.refresh(op)
    assert op.status == "open"
    assert op.active_writer_task_id is None

    # First primary_write claims the exclusive writer slot.
    write_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_op_write_1",
        goal=goal(summary="Write draft INV-200"),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        request_record_id=req.id,
        business_operation_id=op.id,
        call_role="primary_write",
        target_object_version="v1",
    )
    session.commit()
    session.refresh(op)
    assert op.status == "in_flight"
    assert op.active_writer_task_id == write_task.task_id

    # Second primary_write while first is in_flight is rejected cleanly.
    with pytest.raises(TaskError) as dup_write:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_op_write_2",
            goal=goal(summary="Duplicate write draft INV-200"),
            resource_scope=scope(),
            requested_capabilities=[READ_CAP],
            policy_set_id=policy.policy_set_id,
            request_record_id=req.id,
            business_operation_id=op.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert dup_write.value.reason_code == "task_duplicate"
    session.rollback()

    # classify_necessity detects both fingerprint conflict and in-flight duplicate.
    conflict_nec = task_service.classify_necessity(
        session,
        requester=requester,
        goal=goal(summary="Check conflict"),
        operation_key=op.operation_key,
        operation_fingerprint="f" * 64,
        call_role="primary_write",
        service_id=svc_a,
    )
    assert conflict_nec.reason_code == "task_idempotency_conflict"

    # Replacement operation cannot be registered while parent is in_flight.
    with pytest.raises(PlanError) as repl_err:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-200-R1",
            business_content={"amount": 600, "currency": "CNY"},
            parent_operation_id=op.id,
            relation_kind="replacement",
        )
    assert repl_err.value.reason_code == "business_operation_in_flight"
    session.rollback()

    # Independent verify_readback task coexists with in_flight write.
    readback_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_op_rb_1",
        goal=goal(summary="Readback INV-200"),
        resource_scope=scope(),
        requested_capabilities=[READ_CAP],
        policy_set_id=policy.policy_set_id,
        request_record_id=req.id,
        business_operation_id=op.id,
        call_role="verify_readback",
        target_object_version="v1",
        verification_target="draft_001",
        verification_round=1,
    )
    session.commit()

    # Marking writer unknown blocks replacement and keeps exclusive writer link.
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=write_task.task_id,
        outcome_status="unknown",
    )
    session.commit()
    with pytest.raises(PlanError) as unk_repl:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-200-R2",
            business_content={"amount": 600, "currency": "CNY"},
            parent_operation_id=op.id,
            relation_kind="replacement",
        )
    assert unk_repl.value.reason_code == "business_operation_unknown"
    session.rollback()

    # Historical append-only linkage preserves all 3 tasks in order.
    links = list_operation_tasks(session, company_id=org.company.id, operation_id=op.id)
    assert [(item.task_id, item.call_role) for item in links] == [
        (preview_task.task_id, "preview"),
        (write_task.task_id, "primary_write"),
        (readback_task.task_id, "verify_readback"),
    ]
    assert len(
        session.scalars(
            select(BusinessOperationTask).where(BusinessOperationTask.operation_id == op.id)
        ).all()
    ) == 3

    # Marking succeeded via writer release blocks future primary writes.
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=write_task.task_id,
        outcome_status="succeeded",
    )
    session.commit()
    satisfied = task_service.classify_necessity(
        session,
        requester=requester,
        goal=goal(summary="Check already succeeded"),
        operation_key=op.operation_key,
        operation_fingerprint=op.operation_fingerprint,
        call_role="primary_write",
        service_id=svc_a,
    )
    assert satisfied.reason_code == "task_already_satisfied"

    # Existing preview link returns idempotently.
    relinked = claim_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=preview_task.task_id,
        call_role="preview",
    )
    assert relinked.task_id == preview_task.task_id

    # A new primary_write against a succeeded operation fails closed.
    with pytest.raises(TaskError) as already_ok:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_op_write_after_ok",
            goal=goal(summary="Write after succeeded"),
            resource_scope=scope(),
            requested_capabilities=[READ_CAP],
            policy_set_id=policy.policy_set_id,
            business_operation_id=op.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert already_ok.value.reason_code == "task_already_satisfied"
    session.rollback()

    # Compensation operation linked to the succeeded parent is permitted.
    comp = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.reverse",
        natural_id="INV-200-COMP-1",
        business_content={"reverses": op.operation_id, "amount": 500, "currency": "CNY"},
        parent_operation_id=op.id,
        relation_kind="compensation",
    )
    assert comp.created is True
    assert comp.operation.relation_kind == "compensation"
