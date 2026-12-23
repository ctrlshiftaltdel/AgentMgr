"""Integration and concurrency tests for three-layer deduplication (Issue #168)."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.plans import (
    BusinessOperation,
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
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import make_org, publish_policy, scope
from app.tests.tasks.helpers import goal

SVC_A_READ = "svc_a.read@1.0.0"
SVC_A_WRITE = "svc_a.write@1.0.0"
SVC_B_READ = "svc_b.read@1.0.0"
SVC_B_WRITE = "svc_b.write@1.0.0"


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


def _publish_service_with_caps(
    session: Session,
    *,
    company_id: int,
    approver_id: int,
    key_prefix: str,
    caps: tuple[tuple[str, bool], ...],
) -> int:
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
    for cap_name, is_read_only in caps:
        contract_id, version = cap_name.rsplit("@", 1)
        decl = capability_declaration(
            request_template={
                "method": "GET" if is_read_only else "POST",
                "path": "/items/{claim_id}",
            },
            risk={
                "level": "low" if is_read_only else "medium",
                "side_effects": ["read_only"] if is_read_only else ["write"],
            },
        )
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=contract_id,
            tool_contract_version=version,
            declaration=decl,
            actor_id=approver_id,
        )
        cap = verify_capability(session, cap.id, actor_id=approver_id, resolver=resolver)
        publish_capability(
            session,
            cap.id,
            approver_employee_id=approver_id,
            company_ids=[company_id],
            expected_contract_hash=cap.tool_contract_hash,
        )
    return svc.id


def _world(session: Session):
    org = make_org(session)
    other_org = make_org(session)
    policy = publish_policy(session, org)
    svc_a = _publish_service_with_caps(
        session,
        company_id=org.company.id,
        approver_id=org.admin.id,
        key_prefix="svc_a",
        caps=((SVC_A_READ, True), (SVC_A_WRITE, False)),
    )
    svc_b = _publish_service_with_caps(
        session,
        company_id=org.company.id,
        approver_id=org.admin.id,
        key_prefix="svc_b",
        caps=((SVC_B_READ, True), (SVC_B_WRITE, False)),
    )
    other_svc = _publish_service_with_caps(
        session,
        company_id=other_org.company.id,
        approver_id=other_org.admin.id,
        key_prefix="svc_other",
        caps=(),
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    requester_2 = resolve_employee_principal(session, employee_id=org.finance.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()
    return org, other_org, policy, svc_a, svc_b, other_svc, requester, requester_2, owner


def test_request_idempotency_replay_conflict_and_company_isolation(session: Session) -> None:
    org, other_org, _policy, _svc_a, _svc_b, _other_svc, requester, _req2, _owner = _world(session)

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
    org, _other_org, _policy, _svc_a, _svc_b, _other_svc, requester, _req2, _owner = _world(session)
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
    org, _other_org, _policy, svc_a, svc_b, other_svc, _req1, _req2, _owner = _world(session)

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

    # Concurrent cross-service registrations with conflicting content serialize.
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


def test_cross_service_same_content_single_writer_and_stale_cache_refresh(
    engine: Engine, session: Session
) -> None:
    org, _other_org, policy, svc_a, svc_b, _other_svc, req1, req2, owner = _world(session)
    content = {"amount": 750, "currency": "CNY", "target_object_version": "v1"}

    op_a = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-SAME-1",
        business_content=content,
    ).operation
    op_b = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_b,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-SAME-1",
        business_content=content,
    ).operation
    session.commit()

    # Finding [1]: Two services, two different requesters, SAME natural key &
    # SAME content racing concurrently -> strictly AT MOST ONE active writer.
    barrier = threading.Barrier(2)
    results: list[tuple[str, str]] = []
    lock = threading.Lock()

    def _submit(op_id: int, cap: str, who, idem: str) -> None:
        with Session(engine, expire_on_commit=False) as s:
            try:
                barrier.wait(timeout=5)
                task = task_service.submit_task(
                    s,
                    requester=who,
                    owner=owner,
                    executor=who,
                    idempotency_key=idem,
                    goal=goal(summary=f"Write {idem}"),
                    resource_scope=scope(),
                    requested_capabilities=[cap],
                    policy_set_id=policy.policy_set_id,
                    payload=content,
                    business_operation_id=op_id,
                    call_role="primary_write",
                    target_object_version="v1",
                )
                s.commit()
                with lock:
                    results.append(("ok", task.task_id))
            except TaskError as exc:
                s.rollback()
                with lock:
                    results.append(("err", exc.reason_code))

    t1 = threading.Thread(target=_submit, args=(op_a.id, SVC_A_WRITE, req1, "idem_xsvc_a"))
    t2 = threading.Thread(target=_submit, args=(op_b.id, SVC_B_WRITE, req2, "idem_xsvc_b"))
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    winners = [val for kind, val in results if kind == "ok"]
    losers = [val for kind, val in results if kind == "err"]
    assert len(winners) == 1, results
    assert losers == ["task_duplicate"], results

    # Mark winning operation succeeded -> the other service MUST see
    # task_already_satisfied referencing the winning task.
    winner_task_id = winners[0]
    in_flight_ops = list(
        session.scalars(
            select(BusinessOperation)
            .where(BusinessOperation.natural_business_key == "finance:draft.create:INV-SAME-1")
            .execution_options(populate_existing=True)
        )
    )
    active = [op for op in in_flight_ops if op.status == "in_flight"]
    assert len(active) == 1
    assert active[0].active_writer_task_id == winner_task_id
    loser_op = [op for op in in_flight_ops if op.id != active[0].id][0]
    loser_cap = SVC_B_WRITE if loser_op.service_id == svc_b else SVC_A_WRITE

    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=active[0].id,
        task_id=winner_task_id,
        outcome_status="succeeded",
    )
    session.commit()

    with pytest.raises(TaskError) as satisfied_exc:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_xsvc_after_ok",
            goal=goal(summary="Write after cross-service success"),
            resource_scope=scope(),
            requested_capabilities=[loser_cap],
            policy_set_id=policy.policy_set_id,
            payload=content,
            business_operation_id=loser_op.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert satisfied_exc.value.reason_code == "task_already_satisfied"
    assert satisfied_exc.value.context["existing_task_id"] == winner_task_id
    session.rollback()

    # Finding [2]: Stale cached ORM object with expire_on_commit=False across
    # two PostgreSQL sessions must refresh after FOR UPDATE lock.
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    fresh_content = {"amount": 321, "currency": "CNY"}
    op_stale = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-STALE-1",
        business_content=fresh_content,
    ).operation
    session.commit()

    sess_a = factory()
    sess_b = factory()
    try:
        # Session A caches the operation while it is still "open".
        cached = sess_a.get(BusinessOperation, op_stale.id)
        assert cached is not None and cached.status == "open"

        # Session B claims the writer slot and commits.
        task_b = task_service.submit_task(
            sess_b,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_stale_b",
            goal=goal(summary="Session B write"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=fresh_content,
            business_operation_id=op_stale.id,
            call_role="primary_write",
        )
        sess_b.commit()

        # Session A still holds cached.status == "open" before locking, yet MUST
        # see B's in_flight writer after FOR UPDATE + populate_existing=True.
        assert cached.status == "open"
        with pytest.raises(TaskError) as dup_exc:
            task_service.submit_task(
                sess_a,
                requester=req2,
                owner=owner,
                executor=req2,
                idempotency_key="idem_stale_a",
                goal=goal(summary="Session A stale write"),
                resource_scope=scope(),
                requested_capabilities=[SVC_A_WRITE],
                policy_set_id=policy.policy_set_id,
                payload=fresh_content,
                business_operation_id=op_stale.id,
                call_role="primary_write",
            )
        assert dup_exc.value.reason_code == "task_duplicate"
        assert dup_exc.value.context["existing_task_id"] == task_b.task_id
        sess_a.rollback()
    finally:
        sess_a.close()
        sess_b.close()


def test_submit_task_layered_dedup_exclusive_writer_state_machine_and_compensation(
    session: Session,
) -> None:
    org, other_org, policy, svc_a, _svc_b, _other_svc, requester, req2, owner = _world(session)
    content = {"amount": 500, "currency": "CNY", "target_object_version": "v1"}

    req = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=requester.principal_id,
        source="hub_mcp",
        idempotency_key="req_layer_1",
        normalized_input={"invoice": "INV-200"},
        requester_employee_id=org.employee.id,
    ).request
    other_req = register_or_get_request(
        session,
        company_id=other_org.company.id,
        requester_principal_id=resolve_employee_principal(
            session, employee_id=other_org.employee.id
        ).principal_id,
        source="hub_mcp",
        idempotency_key="req_other_co_1",
        normalized_input={"invoice": "INV-OTHER"},
        requester_employee_id=other_org.employee.id,
    ).request
    op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-200",
        business_content=content,
        first_request_id=req.id,
    ).operation
    session.commit()

    # Finding [5]: Cross-company first_request_id & request_id & mismatched
    # request attribution MUST fail closed without persisting rows.
    with pytest.raises(PlanError) as xreq_op:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-XREQ",
            business_content=content,
            first_request_id=other_req.id,
        )
    assert xreq_op.value.reason_code == "business_operation_company_mismatch"
    session.rollback()

    other_tok = issue_token(
        session,
        principal=Principal(employee_id=other_org.admin.id, company_id=other_org.company.id),
        employee_id=other_org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    other_binding = EmployeeChannelBinding(
        employee_id=other_org.employee.id,
        channel_type="nextcloud",
        external_user_id="nc-other-co",
        status="active",
    )
    session.add(other_binding)
    session.flush()
    with pytest.raises(PlanError) as bad_emp:
        register_or_get_request(
            session,
            company_id=org.company.id,
            requester_principal_id=requester.principal_id,
            source="hub_mcp",
            idempotency_key="req_bad_emp",
            normalized_input={"x": 1},
            requester_employee_id=other_org.employee.id,
        )
    assert bad_emp.value.reason_code == "business_operation_company_mismatch"
    with pytest.raises(PlanError) as bad_tok:
        register_or_get_request(
            session,
            company_id=org.company.id,
            requester_principal_id=requester.principal_id,
            source="hub_mcp",
            idempotency_key="req_bad_tok",
            normalized_input={"x": 1},
            source_token_id=other_tok.token_id,
        )
    assert bad_tok.value.reason_code == "business_operation_company_mismatch"
    with pytest.raises(PlanError) as bad_bind:
        register_or_get_request(
            session,
            company_id=org.company.id,
            requester_principal_id=requester.principal_id,
            source="hub_mcp",
            idempotency_key="req_bad_bind",
            normalized_input={"x": 1},
            source_channel_binding_id=other_binding.id,
        )
    assert bad_bind.value.reason_code == "business_operation_company_mismatch"
    session.rollback()

    # Cross-company request_record_id on submit_task leaves op untouched.
    with pytest.raises(TaskError) as xreq_task:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_xreq_task",
            goal=goal(summary="Cross company request link"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            request_record_id=other_req.id,
            business_operation_id=op.id,
            call_role="primary_write",
        )
    assert xreq_task.value.reason_code == "identity_unverified"
    session.rollback()
    session.refresh(op)
    assert op.status == "open" and op.active_writer_task_id is None

    # Finding [4]: Preview & verify_readback MUST reject non-read-only contracts.
    with pytest.raises(TaskError) as write_preview:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_write_preview_rejected",
            goal=goal(summary="Write cap as preview"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            request_record_id=req.id,
            business_operation_id=op.id,
            call_role="preview",
        )
    assert write_preview.value.reason_code == "capability_not_granted"
    session.rollback()

    # Finding [6]: Capability from a DIFFERENT service, changed amount, or
    # mismatched target_object_version MUST all fail closed.
    with pytest.raises(TaskError) as wrong_svc:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_wrong_svc",
            goal=goal(summary="Wrong service capability"),
            resource_scope=scope(),
            requested_capabilities=[SVC_B_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            business_operation_id=op.id,
            call_role="primary_write",
        )
    assert wrong_svc.value.reason_code == "capability_not_granted"
    session.rollback()

    with pytest.raises(TaskError) as wrong_amt:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_wrong_amt",
            goal=goal(summary="Changed amount"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload={"amount": 600, "currency": "CNY", "target_object_version": "v1"},
            business_operation_id=op.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert wrong_amt.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    with pytest.raises(TaskError) as wrong_ver:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_wrong_ver",
            goal=goal(summary="Changed version"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            business_operation_id=op.id,
            call_role="primary_write",
            target_object_version="v2",
        )
    assert wrong_ver.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    # Proven read-only preview coexists with primary_write and leaves slot open.
    preview_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_op_preview_1",
        goal=goal(summary="Preview draft INV-200"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_READ],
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
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=content,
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
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            request_record_id=req.id,
            business_operation_id=op.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert dup_write.value.reason_code == "task_duplicate"
    session.rollback()

    # Independent verify_readback with proven read-only contract coexists.
    readback_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_op_rb_1",
        goal=goal(summary="Readback INV-200"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_READ],
        policy_set_id=policy.policy_set_id,
        request_record_id=req.id,
        business_operation_id=op.id,
        call_role="verify_readback",
        target_object_version="v1",
        verification_target="draft_001",
        verification_round=1,
    )
    session.commit()

    # Finding [3]: unknown requires reconciled=True before resolving;
    # succeeded rejects late callbacks (open / failed_no_side_effects).
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=write_task.task_id,
        outcome_status="unknown",
    )
    session.commit()
    with pytest.raises(PlanError) as unrec:
        release_operation_writer(
            session,
            company_id=org.company.id,
            operation_id=op.id,
            task_id=write_task.task_id,
            outcome_status="failed_no_side_effects",
        )
    assert unrec.value.reason_code == "business_operation_unknown"
    session.rollback()

    # Reconcile unknown -> succeeded (allowed with reconciled=True).
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=write_task.task_id,
        outcome_status="succeeded",
        reconciled=True,
    )
    session.commit()

    # Idempotent replay of succeeded is accepted and preserves writer task.
    replayed = release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=write_task.task_id,
        outcome_status="succeeded",
    )
    assert replayed.status == "succeeded"
    assert replayed.active_writer_task_id == write_task.task_id

    # Late callback attempting to reopen succeeded -> open is rejected.
    for bad_status in ("open", "failed_no_side_effects", "unknown", "superseded"):
        with pytest.raises(PlanError) as late_cb:
            release_operation_writer(
                session,
                company_id=org.company.id,
                operation_id=op.id,
                task_id=write_task.task_id,
                outcome_status=bad_status,
            )
        assert late_cb.value.reason_code == "business_operation_already_succeeded"
        session.rollback()

    # Superseded operation rejects new writer claims.
    sup_content = {"amount": 90, "currency": "CNY"}
    sup_op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-SUP-1",
        business_content=sup_content,
    ).operation
    sup_task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_sup_1",
        goal=goal(summary="Superseded op task"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=sup_content,
        business_operation_id=sup_op.id,
        call_role="primary_write",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=sup_op.id,
        task_id=sup_task.task_id,
        outcome_status="superseded",
    )
    session.commit()
    with pytest.raises(TaskError) as sup_claim:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_sup_2",
            goal=goal(summary="Retry superseded op"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=sup_content,
            business_operation_id=sup_op.id,
            call_role="primary_write",
        )
    assert sup_claim.value.reason_code == "task_idempotency_conflict"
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

    # Existing preview link returns idempotently.
    relinked = claim_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op.id,
        task_id=preview_task.task_id,
        call_role="preview",
    )
    assert relinked.task_id == preview_task.task_id

    # Finding [4]: Compensation operation enforces single writer slot on its
    # own business key and requires succeeded parent linkage.
    comp_content = {"reverses": op.operation_id, "amount": 500, "currency": "CNY"}
    comp = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.reverse",
        natural_id="INV-200-COMP-1",
        business_content=comp_content,
        parent_operation_id=op.id,
        relation_kind="compensation",
    ).operation
    session.commit()

    comp_task_1 = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_comp_1",
        goal=goal(summary="Compensate INV-200"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=comp_content,
        business_operation_id=comp.id,
        call_role="compensation",
    )
    session.commit()
    session.refresh(comp)
    assert comp.status == "in_flight"
    assert comp.active_writer_task_id == comp_task_1.task_id

    # Second compensation write MUST be rejected while first is in_flight.
    with pytest.raises(TaskError) as dup_comp:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_comp_2",
            goal=goal(summary="Duplicate compensation INV-200"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=comp_content,
            business_operation_id=comp.id,
            call_role="compensation",
        )
    assert dup_comp.value.reason_code == "task_duplicate"
    session.rollback()


def test_submit_task_payload_and_business_content_single_source_of_truth(
    session: Session,
) -> None:
    """Finding 5034604270: persisted Task.payload cannot diverge from validated business_content."""
    org, _other_org, policy, svc_a, _svc_b, _other_svc, requester, _req2, owner = _world(session)
    registered_content = {"amount": 500, "currency": "CNY"}
    op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-PAYLOAD-1",
        business_content=registered_content,
    ).operation
    session.commit()

    # Case 1: business_content=500 + payload=600 -> rejected, no Task, slot stays open.
    with pytest.raises(TaskError) as conflict_1:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_pl_conflict_1",
            goal=goal(summary="Conflict business_content vs payload"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            business_content=registered_content,
            payload={"amount": 600, "currency": "CNY"},
            business_operation_id=op.id,
            call_role="primary_write",
        )
    assert conflict_1.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    # Case 2: nested payload.business_content=500 + extra top-level amount=600 -> rejected.
    with pytest.raises(TaskError) as conflict_2:
        task_service.submit_task(
            session,
            requester=requester,
            owner=owner,
            executor=requester,
            idempotency_key="idem_pl_conflict_2",
            goal=goal(summary="Conflict extra top-level key"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload={"business_content": registered_content, "amount": 600},
            business_operation_id=op.id,
            call_role="primary_write",
        )
    assert conflict_2.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    session.refresh(op)
    assert op.status == "open" and op.active_writer_task_id is None
    assert list_operation_tasks(session, company_id=org.company.id, operation_id=op.id) == []

    # Case 3: only business_content supplied -> persisted Task.payload carries amount=500.
    task = task_service.submit_task(
        session,
        requester=requester,
        owner=owner,
        executor=requester,
        idempotency_key="idem_pl_only_bc",
        goal=goal(summary="Only business_content"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        business_content=registered_content,
        business_operation_id=op.id,
        call_role="primary_write",
    )
    session.commit()
    assert task.payload == registered_content
    session.refresh(op)
    assert op.status == "in_flight" and op.active_writer_task_id == task.task_id


def test_explicit_operation_key_reuse_preserves_natural_identity_across_services(
    engine: Engine, session: Session
) -> None:
    """Finding 5034604282: passing A's operation_key as explicit_operation_key on B keeps natural identity."""
    org, _other_org, policy, svc_a, svc_b, _other_svc, req1, req2, owner = _world(session)
    content = {"amount": 800, "currency": "CNY"}

    op_a = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-REUSE-1",
        business_content=content,
    ).operation
    session.commit()
    assert op_a.key_origin == "natural"

    # Mismatched prefix fails closed.
    with pytest.raises(PlanError) as bad_prefix:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="hr",
            action="draft.create",
            explicit_operation_key=op_a.operation_key,
            business_content=content,
        )
    assert bad_prefix.value.reason_code == "invalid_business_operation"
    session.rollback()

    # Service B passes A's returned operation_key as explicit_operation_key:
    # natural identity MUST be preserved and cross-service single-writer enforced.
    op_b = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_b,
        business_domain="finance",
        action="draft.create",
        explicit_operation_key=op_a.operation_key,
        business_content=content,
    ).operation
    session.commit()
    assert op_b.operation_key == op_a.operation_key
    assert op_b.natural_business_key == op_a.natural_business_key
    assert op_b.key_origin == "natural"

    # Service A claims the writer slot.
    task_a = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_reuse_a",
        goal=goal(summary="Service A writer"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=content,
        business_operation_id=op_a.id,
        call_role="primary_write",
    )
    session.commit()

    # Service B MUST be rejected while A holds the writer slot.
    with pytest.raises(TaskError) as dup_b:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_reuse_b",
            goal=goal(summary="Service B writer"),
            resource_scope=scope(),
            requested_capabilities=[SVC_B_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            business_operation_id=op_b.id,
            call_role="primary_write",
        )
    assert dup_b.value.reason_code == "task_duplicate"
    assert dup_b.value.context["existing_task_id"] == task_a.task_id
    session.rollback()

    # Also verify cross-service reuse when a generated key (biz_...) is passed to B.
    gen_a = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="memo.create",
        business_content={"note": "single"},
    ).operation
    gen_b = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_b,
        business_domain="finance",
        action="memo.create",
        explicit_operation_key=gen_a.operation_key,
        business_content={"note": "single"},
    ).operation
    session.commit()
    task_gen_a = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_gen_reuse_a",
        goal=goal(summary="Gen A"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload={"note": "single"},
        business_operation_id=gen_a.id,
        call_role="primary_write",
    )
    session.commit()
    with pytest.raises(TaskError) as gen_dup_b:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_gen_reuse_b",
            goal=goal(summary="Gen B"),
            resource_scope=scope(),
            requested_capabilities=[SVC_B_WRITE],
            policy_set_id=policy.policy_set_id,
            payload={"note": "single"},
            business_operation_id=gen_b.id,
            call_role="primary_write",
        )
    assert gen_dup_b.value.reason_code == "task_duplicate"
    assert gen_dup_b.value.context["existing_task_id"] == task_gen_a.task_id
    session.rollback()


def test_replacement_supersedes_parent_and_rejects_inflight_or_unknown(
    session: Session,
) -> None:
    """Finding 5034604296: replacement atomically supersedes parent and rejects in_flight/unknown."""
    org, _other_org, policy, svc_a, _svc_b, _other_svc, req1, req2, owner = _world(session)

    # 1) Replacing an in_flight or unknown parent MUST fail closed.
    inflight_content = {"amount": 400, "currency": "CNY"}
    op_active = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-REP-ACTIVE",
        business_content=inflight_content,
    ).operation
    active_task = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_rep_active_1",
        goal=goal(summary="Active op"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=inflight_content,
        business_operation_id=op_active.id,
        call_role="primary_write",
    )
    session.commit()

    with pytest.raises(PlanError) as rep_in_flight:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-REP-ACTIVE-V2",
            business_content={"amount": 450, "currency": "CNY"},
            parent_operation_id=op_active.id,
            relation_kind="replacement",
        )
    assert rep_in_flight.value.reason_code == "business_operation_in_flight"
    session.rollback()

    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_active.id,
        task_id=active_task.task_id,
        outcome_status="unknown",
    )
    session.commit()
    with pytest.raises(PlanError) as rep_unknown:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create",
            natural_id="INV-REP-ACTIVE-V2",
            business_content={"amount": 450, "currency": "CNY"},
            parent_operation_id=op_active.id,
            relation_kind="replacement",
        )
    assert rep_unknown.value.reason_code == "business_operation_unknown"
    session.rollback()

    # 2) Replacing an open parent atomically transitions parent to superseded,
    # blocking old op writes while allowing the replacement to claim its slot.
    old_content = {"amount": 300, "currency": "CNY"}
    rep_content = {"amount": 350, "currency": "CNY"}
    old_op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-REP-OPEN-V1",
        business_content=old_content,
    ).operation
    rep_op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-REP-OPEN-V2",
        business_content=rep_content,
        parent_operation_id=old_op.id,
        relation_kind="replacement",
    ).operation
    session.commit()

    session.refresh(old_op)
    assert old_op.status == "superseded"
    assert old_op.active_writer_task_id is None

    # Idempotent replay of the replacement succeeds even though parent is now superseded.
    rep_replay = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-REP-OPEN-V2",
        business_content=rep_content,
        parent_operation_id=old_op.id,
        relation_kind="replacement",
    )
    assert rep_replay.created is False
    assert rep_replay.operation.id == rep_op.id

    # Old operation can NO LONGER claim a writer slot.
    with pytest.raises(TaskError) as old_retry:
        task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_rep_old_retry",
            goal=goal(summary="Old op retry after replacement"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=old_content,
            business_operation_id=old_op.id,
            call_role="primary_write",
        )
    assert old_retry.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    # Replacement claims its own writer slot cleanly.
    rep_task = task_service.submit_task(
        session,
        requester=req2,
        owner=owner,
        executor=req2,
        idempotency_key="idem_rep_new_write",
        goal=goal(summary="Replacement write"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=rep_content,
        business_operation_id=rep_op.id,
        call_role="primary_write",
    )
    session.commit()
    session.refresh(rep_op)
    assert rep_op.status == "in_flight" and rep_op.active_writer_task_id == rep_task.task_id


def test_concurrent_compensation_replay_and_submit_no_deadlock(
    engine: Engine, session: Session
) -> None:
    """Finding 5034604309: replaying compensation registration concurrently with submit cannot deadlock."""
    org, _other_org, policy, svc_a, _svc_b, _other_svc, req1, req2, owner = _world(session)
    parent_content = {"amount": 650, "currency": "CNY"}
    parent_op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-DL-PARENT",
        business_content=parent_content,
    ).operation
    parent_task = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_dl_parent",
        goal=goal(summary="Parent op"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=parent_content,
        business_operation_id=parent_op.id,
        call_role="primary_write",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=parent_op.id,
        task_id=parent_task.task_id,
        outcome_status="succeeded",
    )
    comp_content = {"reverses": parent_op.operation_id, "amount": 650, "currency": "CNY"}
    comp_op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.reverse",
        natural_id="INV-DL-COMP-1",
        business_content=comp_content,
        parent_operation_id=parent_op.id,
        relation_kind="compensation",
    ).operation
    session.commit()

    barrier = threading.Barrier(2)
    errors: list[Exception] = []
    outcomes: list[str] = []
    lock = threading.Lock()

    def _replay_comp() -> None:
        with Session(engine) as s:
            try:
                barrier.wait(timeout=5)
                res = register_or_resolve_business_operation(
                    s,
                    company_id=org.company.id,
                    service_id=svc_a,
                    business_domain="finance",
                    action="draft.reverse",
                    natural_id="INV-DL-COMP-1",
                    business_content=comp_content,
                    parent_operation_id=parent_op.id,
                    relation_kind="compensation",
                )
                s.commit()
                with lock:
                    outcomes.append(f"replay:{res.created}")
            except Exception as exc:  # noqa: BLE001
                s.rollback()
                with lock:
                    errors.append(exc)

    def _submit_comp() -> None:
        with Session(engine) as s:
            try:
                barrier.wait(timeout=5)
                t = task_service.submit_task(
                    s,
                    requester=req2,
                    owner=owner,
                    executor=req2,
                    idempotency_key="idem_dl_comp_submit",
                    goal=goal(summary="Submit comp concurrently"),
                    resource_scope=scope(),
                    requested_capabilities=[SVC_A_WRITE],
                    policy_set_id=policy.policy_set_id,
                    payload=comp_content,
                    business_operation_id=comp_op.id,
                    call_role="compensation",
                )
                s.commit()
                with lock:
                    outcomes.append(f"submit:{t.task_id}")
            except Exception as exc:  # noqa: BLE001
                s.rollback()
                with lock:
                    errors.append(exc)

    t1 = threading.Thread(target=_replay_comp)
    t2 = threading.Thread(target=_submit_comp)
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert errors == [], errors
    assert any(item == "replay:False" for item in outcomes), outcomes
    assert any(item.startswith("submit:") for item in outcomes), outcomes


def test_superseded_key_blocked_across_services_for_natural_and_generated_keys(
    session: Session,
) -> None:
    """Finding 5034943979: superseded keys stay closed across all services (natural & generated)."""
    org, _other_org, policy, svc_a, svc_b, _other_svc, req1, req2, owner = _world(session)

    cases = (
        ("natural", "INV-SUP-XSVC-1", "draft.create"),
        ("generated", None, "memo.create"),
    )
    for label, nat_id, action in cases:
        old_content = {"amount": 250, "currency": "CNY", "case": label}
        rep_content = {"amount": 275, "currency": "CNY", "case": label}
        old_a = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action=action,
            natural_id=nat_id,
            business_content=old_content,
        ).operation
        rep_a = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action=action,
            natural_id=f"{nat_id}-V2" if nat_id else None,
            business_content=rep_content,
            parent_operation_id=old_a.id,
            relation_kind="replacement",
        ).operation
        session.commit()
        session.refresh(old_a)
        assert old_a.status == "superseded"

        rep_task = task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key=f"idem_sup_xsvc_rep_{label}",
            goal=goal(summary=f"Replacement writer {label}"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=rep_content,
            business_operation_id=rep_a.id,
            call_role="primary_write",
        )
        session.commit()
        session.refresh(rep_a)
        assert rep_a.status == "in_flight" and rep_a.active_writer_task_id == rep_task.task_id

        # Service B tries to register old_a's superseded key for the first time.
        with pytest.raises(PlanError) as reg_exc:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=svc_b,
                business_domain="finance",
                action=action,
                explicit_operation_key=old_a.operation_key,
                business_content=old_content,
            )
        assert reg_exc.value.reason_code == "business_operation_conflict"
        session.rollback()

        if nat_id is not None:
            with pytest.raises(PlanError) as nat_exc:
                register_or_resolve_business_operation(
                    session,
                    company_id=org.company.id,
                    service_id=svc_b,
                    business_domain="finance",
                    action=action,
                    natural_id=nat_id,
                    business_content=old_content,
                )
            assert nat_exc.value.reason_code == "business_operation_conflict"
            session.rollback()

        # No row may have been created on service B for the superseded old key.
        assert (
            session.scalar(
                select(BusinessOperation).where(
                    BusinessOperation.company_id == org.company.id,
                    BusinessOperation.service_id == svc_b,
                    BusinessOperation.operation_key == old_a.operation_key,
                )
            )
            is None
        )

        # Direct classify_necessity check for service B also blocks superseded keys.
        nec = task_service.classify_necessity(
            session,
            requester=req2,
            goal=goal(summary=f"Service B check {label}"),
            operation_key=old_a.operation_key,
            operation_fingerprint=old_a.operation_fingerprint,
            call_role="primary_write",
            service_id=svc_b,
            natural_business_key=old_a.natural_business_key,
        )
        assert nec.outcome == task_service.NecessityDecision.DUPLICATE
        assert nec.reason_code == "task_idempotency_conflict"

        # Replacement replay stays idempotent and remains the sole in_flight writer.
        rep_replay = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action=action,
            natural_id=f"{nat_id}-V2" if nat_id else None,
            explicit_operation_key=None if nat_id else rep_a.operation_key,
            business_content=rep_content,
            parent_operation_id=old_a.id,
            relation_kind="replacement",
        )
        assert rep_replay.created is False
        assert rep_replay.operation.id == rep_a.id
        session.refresh(rep_a)
        assert rep_a.status == "in_flight" and rep_a.active_writer_task_id == rep_task.task_id

    # Defense-in-depth: pre-existing sibling on service B cannot claim writer
    # once service A's row on the same key is marked superseded.
    pre_content = {"amount": 180, "currency": "CNY"}
    pre_a = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-SUP-PRE-1",
        business_content=pre_content,
    ).operation
    pre_b = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_b,
        business_domain="finance",
        action="draft.create",
        natural_id="INV-SUP-PRE-1",
        business_content=pre_content,
    ).operation
    pre_task_a = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_sup_pre_a",
        goal=goal(summary="Pre-existing A"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=pre_content,
        business_operation_id=pre_a.id,
        call_role="primary_write",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=pre_a.id,
        task_id=pre_task_a.task_id,
        outcome_status="superseded",
    )
    session.commit()

    with pytest.raises(TaskError) as pre_b_submit:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_sup_pre_b",
            goal=goal(summary="Pre-existing B after A superseded"),
            resource_scope=scope(),
            requested_capabilities=[SVC_B_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=pre_content,
            business_operation_id=pre_b.id,
            call_role="primary_write",
        )
    assert pre_b_submit.value.reason_code == "task_idempotency_conflict"
    session.rollback()

    with pytest.raises(PlanError) as pre_b_claim:
        claim_operation_writer(
            session,
            company_id=org.company.id,
            operation_id=pre_b.id,
            task_id=pre_task_a.task_id,
            call_role="primary_write",
        )
    assert pre_b_claim.value.reason_code == "business_operation_conflict"
    session.rollback()


def test_cross_service_replacement_reusing_parent_key_rejected_without_superseding_parent(
    session: Session,
) -> None:
    """Finding 5035155192: replacement reusing parent's key must fail closed before superseding parent."""
    org, _other_org, policy, svc_a, svc_b, _other_svc, _req1, req2, owner = _world(session)

    cases = (
        ("natural", "INV-REP-SAMEKEY-1", "draft.create"),
        ("generated", None, "memo.create"),
    )
    for label, nat_id, action in cases:
        content = {"amount": 320, "currency": "CNY", "case": label}
        old_a = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action=action,
            natural_id=nat_id,
            business_content=content,
        ).operation
        session.commit()
        assert old_a.status == "open"

        # Service B tries to replace A while reusing A's exact business key.
        with pytest.raises(PlanError) as same_key_exc:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=svc_b,
                business_domain="finance",
                action=action,
                explicit_operation_key=old_a.operation_key,
                business_content=content,
                parent_operation_id=old_a.id,
                relation_kind="replacement",
            )
        assert same_key_exc.value.reason_code == "invalid_business_operation"
        session.rollback()

        if nat_id is not None:
            with pytest.raises(PlanError) as same_nat_exc:
                register_or_resolve_business_operation(
                    session,
                    company_id=org.company.id,
                    service_id=svc_b,
                    business_domain="finance",
                    action=action,
                    natural_id=nat_id,
                    business_content=content,
                    parent_operation_id=old_a.id,
                    relation_kind="replacement",
                )
            assert same_nat_exc.value.reason_code == "invalid_business_operation"
            session.rollback()

        # Parent A MUST stay open and zero row may exist for B on A's key.
        session.refresh(old_a)
        assert old_a.status == "open"
        assert old_a.active_writer_task_id is None
        assert (
            session.scalar(
                select(BusinessOperation).where(
                    BusinessOperation.company_id == org.company.id,
                    BusinessOperation.service_id == svc_b,
                    BusinessOperation.operation_key == old_a.operation_key,
                )
            )
            is None
        )

        # Registering a legitimate replacement with a DISTINCT new key succeeds.
        rep_nat = f"{nat_id}-V2" if nat_id is not None else None
        rep_b_reg = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="finance",
            action=action,
            natural_id=rep_nat,
            business_content=content,
            parent_operation_id=old_a.id,
            relation_kind="replacement",
        )
        assert rep_b_reg.created is True
        rep_b = rep_b_reg.operation
        session.commit()

        session.refresh(old_a)
        assert old_a.status == "superseded"
        assert rep_b.status == "open"

        # Idempotent replay of the valid replacement stays intact.
        rep_b_replay = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="finance",
            action=action,
            natural_id=rep_nat,
            explicit_operation_key=None if rep_nat is not None else rep_b.operation_key,
            business_content=content,
            parent_operation_id=old_a.id,
            relation_kind="replacement",
        )
        assert rep_b_replay.created is False
        assert rep_b_replay.operation.id == rep_b.id

        # Service B's replacement claims its own writer slot cleanly.
        rep_task = task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key=f"idem_rep_samekey_ok_{label}",
            goal=goal(summary=f"Distinct key replacement {label}"),
            resource_scope=scope(),
            requested_capabilities=[SVC_B_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            business_operation_id=rep_b.id,
            call_role="primary_write",
        )
        session.commit()
        session.refresh(rep_b)
        assert rep_b.status == "in_flight" and rep_b.active_writer_task_id == rep_task.task_id
