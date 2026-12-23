"""P1D-2 regression suite: conflicts, cross-channel dedup, cross-period isolation,
replacement/compensation lifecycles, legacy B1/Hub compatibility and immutable
historical evidence readability (Issue #169).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from app.api.app import create_app
from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.audit.models import AuditEvent
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.models import ExecutionGrant
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.plans import (
    BusinessOperation,
    BusinessOperationTask,
    HubRequest,
    PlanError,
    claim_operation_writer,
    list_operation_tasks,
    register_or_get_request,
    register_or_resolve_business_operation,
    release_operation_writer,
)
from app.tasks import service as task_service
from app.tasks import worker
from app.tasks.errors import IdempotencyConflict, TaskError
from app.tasks.models import Task, TaskEvent
from app.tests.catalog_helpers import publish_catalog_capabilities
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
from app.tests.tasks.helpers import EVIDENCE_REF, evidence, goal

SVC_A_READ = "p1d2_a.read@1.0.0"
SVC_A_WRITE = "p1d2_a.write@1.0.0"
SVC_B_WRITE = "p1d2_b.write@1.0.0"

INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest-p1d2", "version": "1.0.0"},
    },
}
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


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
            required_permissions=[],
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
    policy = publish_policy(session, org)
    svc_a = _publish_service_with_caps(
        session,
        company_id=org.company.id,
        approver_id=org.admin.id,
        key_prefix="p1d2_a",
        caps=((SVC_A_READ, True), (SVC_A_WRITE, False)),
    )
    svc_b = _publish_service_with_caps(
        session,
        company_id=org.company.id,
        approver_id=org.admin.id,
        key_prefix="p1d2_b",
        caps=((SVC_B_WRITE, False),),
    )
    publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=("expense.read@1.0.0",),
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    requester_2 = resolve_employee_principal(session, employee_id=org.finance.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()
    return org, policy, svc_a, svc_b, requester, requester_2, owner


def _parse_mcp_json(res) -> dict:
    if "text/event-stream" in res.headers.get("content-type", ""):
        data_lines = [
            line[len("data:") :].strip()
            for line in res.text.splitlines()
            if line.startswith("data:") and line[len("data:") :].strip()
        ]
        assert data_lines, res.text
        return json.loads(data_lines[-1])
    return res.json()


def test_same_key_same_content_metadata_invariance_and_writer_gates(
    session: Session,
) -> None:
    org, policy, svc_a, _svc_b, req1, req2, owner = _world(session)

    base_content = {
        "amount": 1200,
        "currency": "CNY",
        "payee": "vendor_alpha",
        "directory": "/expenses/2026-12",
        "target_object_version": "v1",
    }
    first = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-META-2026-12",
        business_content={
            **base_content,
            "plan_revision": 1,
            "plan_id": "plan_001",
            "step_id": "step_draft",
            "call_id": "call_001",
            "request_id": "req_001",
            "execution_order": 1,
            "step_order": 2,
            "handoff_url": "https://example.invalid/handoff/1",
        },
    )
    session.commit()
    assert first.created is True

    replay = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-META-2026-12",
        business_content={
            **base_content,
            "plan_revision": 7,
            "plan_id": "plan_999",
            "step_id": "step_draft_v2",
            "call_id": "call_999",
            "request_id": "req_999",
            "execution_order": 5,
            "step_order": 9,
            "handoff_url": "https://example.invalid/handoff/9",
        },
    )
    assert replay.created is False
    assert replay.operation.id == first.operation.id
    assert replay.operation.operation_fingerprint == first.operation.operation_fingerprint

    # Claim active writer slot.
    task = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_meta_write_1",
        goal=goal(summary="Meta invariance write 1"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=base_content,
        business_operation_id=first.operation.id,
        call_role="primary_write",
        target_object_version="v1",
    )
    session.commit()

    # Duplicate write while in_flight -> task_duplicate.
    with pytest.raises(TaskError) as dup_exc:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_meta_write_2",
            goal=goal(summary="Meta invariance write 2"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload={**base_content, "call_id": "call_retry"},
            business_operation_id=first.operation.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert dup_exc.value.reason_code == "task_duplicate"
    assert dup_exc.value.context["existing_task_id"] == task.task_id
    session.rollback()

    # After succeeded -> task_already_satisfied referencing original task.
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=first.operation.id,
        task_id=task.task_id,
        outcome_status="succeeded",
    )
    session.commit()

    with pytest.raises(TaskError) as sat_exc:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_meta_write_3",
            goal=goal(summary="Meta invariance write 3"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=base_content,
            business_operation_id=first.operation.id,
            call_role="primary_write",
            target_object_version="v1",
        )
    assert sat_exc.value.reason_code == "task_already_satisfied"
    assert sat_exc.value.context["existing_task_id"] == task.task_id
    session.rollback()


def test_same_key_different_content_conflicts_leave_state_clean(
    session: Session,
) -> None:
    org, policy, svc_a, _svc_b, req1, _req2, owner = _world(session)

    registered = {
        "amount": 500,
        "currency": "CNY",
        "payee": "vendor_a",
        "directory": "/expenses/2026-12",
        "target_object_version": "v1",
        "invoice": {"order": {"amount": 500}},
    }
    op = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-CONFLICT-1",
        business_content=registered,
    ).operation
    session.commit()

    # Registration-level conflicts across business-effect fields.
    for variant in (
        {**registered, "amount": 501},
        {**registered, "payee": "vendor_b"},
        {**registered, "directory": "/expenses/2026-11"},
        {**registered, "target_object_version": "v2"},
        {**registered, "invoice": {"order": {"amount": 999}}},
    ):
        with pytest.raises(PlanError) as exc_info:
            register_or_resolve_business_operation(
                session,
                company_id=org.company.id,
                service_id=svc_a,
                business_domain="finance",
                action="voucher.create_draft",
                natural_id="INV-CONFLICT-1",
                business_content=variant,
            )
        assert exc_info.value.reason_code == "business_operation_conflict"
        session.rollback()

    # Submit-level conflicts: divergent payload, business_content vs payload,
    # and extra top-level non-excluded field alongside payload.business_content.
    conflict_calls = [
        {"payload": {**registered, "payee": "vendor_c"}},
        {"business_content": registered, "payload": {**registered, "amount": 600}},
        {"payload": {"business_content": registered, "amount": 600}},
    ]
    for idx, kwargs in enumerate(conflict_calls):
        with pytest.raises(TaskError) as task_exc:
            task_service.submit_task(
                session,
                requester=req1,
                owner=owner,
                executor=req1,
                idempotency_key=f"idem_conflict_sub_{idx}",
                goal=goal(summary=f"Conflict submit {idx}"),
                resource_scope=scope(),
                requested_capabilities=[SVC_A_WRITE],
                policy_set_id=policy.policy_set_id,
                business_operation_id=op.id,
                call_role="primary_write",
                target_object_version="v1",
                **kwargs,
            )
        assert task_exc.value.reason_code == "task_idempotency_conflict"
        session.rollback()

    # Zero tasks created; original operation stays open & unlinked.
    session.refresh(op)
    assert op.status == "open"
    assert op.active_writer_task_id is None
    assert list_operation_tasks(session, company_id=org.company.id, operation_id=op.id) == []
    assert session.scalars(select(Task)).all() == []


def test_cross_channel_duplicate_submission_natural_and_generated_keys(
    session: Session,
) -> None:
    org, policy, svc_a, svc_b, req1, req2, owner = _world(session)
    channels = ("hub_mcp", "wechat", "rest", "nextcloud")

    for mode in ("natural", "generated"):
        content = {"amount": 880, "currency": "CNY", "mode": mode}
        nat_id = "INV-XCHAN-1" if mode == "natural" else None

        # Layer 1 records distinct per-channel requests cleanly.
        channel_reqs = []
        for idx, source in enumerate(channels):
            reg = register_or_get_request(
                session,
                company_id=org.company.id,
                requester_principal_id=(req1 if idx % 2 == 0 else req2).principal_id,
                source=source,
                idempotency_key=f"req_xchan_{mode}_{source}",
                normalized_input={"mode": mode, "source": source, "amount": 880},
                requester_employee_id=(org.employee if idx % 2 == 0 else org.finance).id,
            )
            assert reg.created is True
            channel_reqs.append(reg.request)
        session.commit()

        op_a = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="draft.create" if mode == "natural" else "memo.create",
            natural_id=nat_id,
            business_content=content,
            first_request_id=channel_reqs[0].id,
        ).operation
        op_b = register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="finance",
            action="draft.create" if mode == "natural" else "memo.create",
            explicit_operation_key=op_a.operation_key,
            business_content=content,
            first_request_id=channel_reqs[1].id,
        ).operation
        session.commit()

        # First channel acquires the sole writer slot.
        winner = task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key=f"idem_xchan_{mode}_0",
            goal=goal(summary=f"Cross-channel winner {mode}"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=content,
            request_record_id=channel_reqs[0].id,
            business_operation_id=op_a.id,
            call_role="primary_write",
        )
        session.commit()

        # Subsequent channels (wechat / rest / nextcloud) are blocked while in_flight.
        with pytest.raises(TaskError) as dup_exc:
            task_service.submit_task(
                session,
                requester=req2,
                owner=owner,
                executor=req2,
                idempotency_key=f"idem_xchan_{mode}_1",
                goal=goal(summary=f"Cross-channel dup {mode}"),
                resource_scope=scope(),
                requested_capabilities=[SVC_B_WRITE],
                policy_set_id=policy.policy_set_id,
                payload=content,
                request_record_id=channel_reqs[1].id,
                business_operation_id=op_b.id,
                call_role="primary_write",
            )
        assert dup_exc.value.reason_code == "task_duplicate"
        assert dup_exc.value.context["existing_task_id"] == winner.task_id
        session.rollback()

        # Changed content over another channel conflicts even while in_flight.
        with pytest.raises(TaskError) as diff_exc:
            task_service.submit_task(
                session,
                requester=req1,
                owner=owner,
                executor=req1,
                idempotency_key=f"idem_xchan_{mode}_2",
                goal=goal(summary=f"Cross-channel conflict {mode}"),
                resource_scope=scope(),
                requested_capabilities=[SVC_A_WRITE],
                policy_set_id=policy.policy_set_id,
                payload={**content, "amount": 999},
                request_record_id=channel_reqs[2].id,
                business_operation_id=op_a.id,
                call_role="primary_write",
            )
        assert diff_exc.value.reason_code == "task_idempotency_conflict"
        session.rollback()

        # Once succeeded, later channels receive task_already_satisfied.
        release_operation_writer(
            session,
            company_id=org.company.id,
            operation_id=op_a.id,
            task_id=winner.task_id,
            outcome_status="succeeded",
        )
        session.commit()

        with pytest.raises(TaskError) as sat_exc:
            task_service.submit_task(
                session,
                requester=req2,
                owner=owner,
                executor=req2,
                idempotency_key=f"idem_xchan_{mode}_3",
                goal=goal(summary=f"Cross-channel post-success {mode}"),
                resource_scope=scope(),
                requested_capabilities=[SVC_B_WRITE],
                policy_set_id=policy.policy_set_id,
                payload=content,
                request_record_id=channel_reqs[3].id,
                business_operation_id=op_b.id,
                call_role="primary_write",
            )
        assert sat_exc.value.reason_code == "task_already_satisfied"
        assert sat_exc.value.context["existing_task_id"] == winner.task_id
        session.rollback()


def test_cross_period_identical_content_runs_independently(session: Session) -> None:
    org, policy, svc_a, _svc_b, req1, req2, owner = _world(session)
    shared_payload = {"amount": 450, "currency": "CNY", "payee": "vendor_monthly"}

    op_nov = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-2026-11-001",
        business_content=shared_payload,
    ).operation
    op_dec = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-2026-12-001",
        business_content=shared_payload,
    ).operation
    session.commit()

    assert op_nov.id != op_dec.id
    assert op_nov.operation_key != op_dec.operation_key
    assert op_nov.operation_fingerprint == op_dec.operation_fingerprint

    task_nov = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_period_nov",
        goal=goal(summary="Monthly voucher 2026-11"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=shared_payload,
        business_operation_id=op_nov.id,
        call_role="primary_write",
    )
    task_dec = task_service.submit_task(
        session,
        requester=req2,
        owner=owner,
        executor=req2,
        idempotency_key="idem_period_dec",
        goal=goal(summary="Monthly voucher 2026-12"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=shared_payload,
        business_operation_id=op_dec.id,
        call_role="primary_write",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_nov.id,
        task_id=task_nov.task_id,
        outcome_status="succeeded",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_dec.id,
        task_id=task_dec.task_id,
        outcome_status="succeeded",
    )
    session.commit()

    session.refresh(op_nov)
    session.refresh(op_dec)
    assert op_nov.status == "succeeded" and op_nov.active_writer_task_id == task_nov.task_id
    assert op_dec.status == "succeeded" and op_dec.active_writer_task_id == task_dec.task_id


def test_replacement_and_compensation_full_history_and_guards(
    session: Session,
) -> None:
    org, policy, svc_a, svc_b, req1, req2, owner = _world(session)

    # 1) failed_no_side_effects operation can be replaced with a distinct new key,
    #    and cannot be replaced again once superseded or succeeded.
    v1_content = {"amount": 200, "currency": "CNY"}
    v2_content = {"amount": 220, "currency": "CNY"}
    op_v1 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-HIST-V1",
        business_content=v1_content,
    ).operation
    failed_task = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_hist_v1_fail",
        goal=goal(summary="Failed attempt on V1"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=v1_content,
        business_operation_id=op_v1.id,
        call_role="primary_write",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_v1.id,
        task_id=failed_task.task_id,
        outcome_status="failed_no_side_effects",
    )
    session.commit()

    # Compensation of non-succeeded parent MUST fail closed.
    with pytest.raises(PlanError) as bad_comp:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="voucher.reverse",
            natural_id="INV-HIST-BAD-COMP",
            business_content={"reverses": op_v1.operation_id},
            parent_operation_id=op_v1.id,
            relation_kind="compensation",
        )
    assert bad_comp.value.reason_code == "business_operation_conflict"
    session.rollback()

    # Valid replacement atomically supersedes v1 and blocks v1 on service B too.
    op_v2 = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-HIST-V2",
        business_content=v2_content,
        parent_operation_id=op_v1.id,
        relation_kind="replacement",
    ).operation
    session.commit()
    session.refresh(op_v1)
    assert op_v1.status == "superseded" and op_v1.active_writer_task_id is None

    # Replacing an already-superseded parent fails closed.
    with pytest.raises(PlanError) as re_rep:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_b,
            business_domain="finance",
            action="voucher.create_draft",
            natural_id="INV-HIST-V3",
            business_content=v2_content,
            parent_operation_id=op_v1.id,
            relation_kind="replacement",
        )
    assert re_rep.value.reason_code == "business_operation_conflict"
    session.rollback()

    # Full role history on op_v2: preview -> primary_write -> verify_readback (r1, r2).
    t_prev = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_hist_v2_prev",
        goal=goal(summary="Preview V2"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_READ],
        policy_set_id=policy.policy_set_id,
        business_operation_id=op_v2.id,
        call_role="preview",
    )
    t_write = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_hist_v2_write",
        goal=goal(summary="Write V2"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=v2_content,
        business_operation_id=op_v2.id,
        call_role="primary_write",
    )
    t_rb1 = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_hist_v2_rb1",
        goal=goal(summary="Readback V2 round 1"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_READ],
        policy_set_id=policy.policy_set_id,
        business_operation_id=op_v2.id,
        call_role="verify_readback",
        verification_target="voucher_v2",
        verification_round=1,
    )
    t_rb2 = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_hist_v2_rb2",
        goal=goal(summary="Readback V2 round 2"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_READ],
        policy_set_id=policy.policy_set_id,
        business_operation_id=op_v2.id,
        call_role="verify_readback",
        verification_target="voucher_v2",
        verification_round=2,
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_v2.id,
        task_id=t_write.task_id,
        outcome_status="succeeded",
    )
    session.commit()

    # Replacing a succeeded parent MUST fail closed.
    with pytest.raises(PlanError) as rep_ok:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="voucher.create_draft",
            natural_id="INV-HIST-V2-NEW",
            business_content={"amount": 240, "currency": "CNY"},
            parent_operation_id=op_v2.id,
            relation_kind="replacement",
        )
    assert rep_ok.value.reason_code == "business_operation_already_succeeded"
    session.rollback()

    # Append-only operation task links preserve exact chronological order.
    links = list_operation_tasks(session, company_id=org.company.id, operation_id=op_v2.id)
    assert [(row.task_id, row.call_role, row.verification_round) for row in links] == [
        (t_prev.task_id, "preview", None),
        (t_write.task_id, "primary_write", None),
        (t_rb1.task_id, "verify_readback", 1),
        (t_rb2.task_id, "verify_readback", 2),
    ]

    # Independent compensation on succeeded op_v2.
    comp_content = {"reverses": op_v2.operation_id, "amount": 220, "currency": "CNY"}
    comp = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="voucher.reverse",
        natural_id="INV-HIST-V2-COMP",
        business_content=comp_content,
        parent_operation_id=op_v2.id,
        relation_kind="compensation",
    ).operation
    session.commit()

    # primary_write on a compensation operation MUST fail closed.
    with pytest.raises(TaskError) as wrong_role:
        task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_hist_comp_wrong_role",
            goal=goal(summary="Wrong role on comp"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=comp_content,
            business_operation_id=comp.id,
            call_role="primary_write",
        )
    assert wrong_role.value.reason_code == "required_input_missing"
    session.rollback()

    t_comp = task_service.submit_task(
        session,
        requester=req2,
        owner=owner,
        executor=req2,
        idempotency_key="idem_hist_comp_write",
        goal=goal(summary="Execute compensation for V2"),
        resource_scope=scope(),
        requested_capabilities=[SVC_A_WRITE],
        policy_set_id=policy.policy_set_id,
        payload=comp_content,
        business_operation_id=comp.id,
        call_role="compensation",
    )
    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=comp.id,
        task_id=t_comp.task_id,
        outcome_status="succeeded",
    )
    # Parent transitions succeeded -> compensated ONLY when reconciled=True.
    with pytest.raises(PlanError) as unrec_comp:
        release_operation_writer(
            session,
            company_id=org.company.id,
            operation_id=op_v2.id,
            task_id=t_write.task_id,
            outcome_status="compensated",
            reconciled=False,
        )
    assert unrec_comp.value.reason_code == "business_operation_already_succeeded"
    session.rollback()

    release_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_v2.id,
        task_id=t_write.task_id,
        outcome_status="compensated",
        reconciled=True,
    )
    session.commit()

    # Duplicate compensation after parent is already compensated fails closed.
    with pytest.raises(TaskError) as dup_comp_after:
        task_service.submit_task(
            session,
            requester=req2,
            owner=owner,
            executor=req2,
            idempotency_key="idem_hist_comp_after",
            goal=goal(summary="Second compensation after compensated"),
            resource_scope=scope(),
            requested_capabilities=[SVC_A_WRITE],
            policy_set_id=policy.policy_set_id,
            payload=comp_content,
            business_operation_id=comp.id,
            call_role="compensation",
        )
    assert dup_comp_after.value.reason_code == "task_already_satisfied"
    session.rollback()

    # Compensating a compensated parent with a brand new key also fails closed.
    with pytest.raises(PlanError) as new_comp_after:
        register_or_resolve_business_operation(
            session,
            company_id=org.company.id,
            service_id=svc_a,
            business_domain="finance",
            action="voucher.reverse",
            natural_id="INV-HIST-V2-COMP-2",
            business_content=comp_content,
            parent_operation_id=op_v2.id,
            relation_kind="compensation",
        )
    assert new_comp_after.value.reason_code == "business_operation_conflict"
    session.rollback()


def test_legacy_b1_semantics_historical_evidence_and_entry_coexistence(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, policy, svc_a, _svc_b, req1, _req2, owner = _world(session)

    # 1) Legacy B1 submit_task (without request_record_id / business_operation_id)
    #    retains idempotency replay, conflict, live-goal dedup and full evidence.
    legacy_goal = goal(summary="Legacy B1 read expense")
    legacy_task = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_legacy_b1_1",
        goal=legacy_goal,
        resource_scope=scope(),
        requested_capabilities=["expense.read@1.0.0"],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    session.commit()

    # Exact replay returns the same task row.
    legacy_replay = task_service.submit_task(
        session,
        requester=req1,
        owner=owner,
        executor=req1,
        idempotency_key="idem_legacy_b1_1",
        goal=legacy_goal,
        resource_scope=scope(),
        requested_capabilities=["expense.read@1.0.0"],
        policy_set_id=policy.policy_set_id,
        execution_mode="advisory",
    )
    assert legacy_replay.task_id == legacy_task.task_id

    # Same idempotency_key with changed goal raises IdempotencyConflict.
    with pytest.raises(IdempotencyConflict):
        task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_legacy_b1_1",
            goal=goal(summary="Legacy B1 changed goal"),
            resource_scope=scope(),
            requested_capabilities=["expense.read@1.0.0"],
            policy_set_id=policy.policy_set_id,
            execution_mode="advisory",
        )
    session.rollback()

    # Distinct idempotency_key with same live goal triggers Layer-3 duplicate.
    with pytest.raises(TaskError) as live_dup:
        task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_legacy_b1_2",
            goal=legacy_goal,
            resource_scope=scope(),
            requested_capabilities=["expense.read@1.0.0"],
            policy_set_id=policy.policy_set_id,
            execution_mode="advisory",
        )
    assert live_dup.value.reason_code == "task_duplicate"
    session.rollback()

    # Complete the legacy task through the full governance/worker lifecycle.
    assert legacy_task.state == "queued"
    claim_res = worker.claim_task(session, worker_id="w-p1d2", actor=req1)
    assert claim_res is not None and claim_res.task.task_id == legacy_task.task_id
    task_service.start_attempt(
        session,
        task_id=legacy_task.task_id,
        actor=req1,
        worker_id="w-p1d2",
        fencing_token=claim_res.lease.fencing_token,
        execution_ref="exec_p1d2_0001",
    )
    task_service.mark_running(
        session,
        task_id=legacy_task.task_id,
        actor=req1,
        worker_id="w-p1d2",
        fencing_token=claim_res.lease.fencing_token,
        evidence_ref="evidence:p1d2_started",
    )
    task_service.record_attempt_result(
        session,
        task_id=legacy_task.task_id,
        actor=req1,
        outcome="completed",
        result_ref="result_p1d2_0001",
        evidence_refs=[EVIDENCE_REF],
    )
    task_service.complete_task(
        session,
        task_id=legacy_task.task_id,
        actor=owner,
        result_ref="result_p1d2_0001",
        evidence_refs=[EVIDENCE_REF],
        evidence=[evidence()],
    )
    session.commit()

    # Re-submitting the succeeded legacy goal yields task_already_satisfied.
    with pytest.raises(TaskError) as leg_sat:
        task_service.submit_task(
            session,
            requester=req1,
            owner=owner,
            executor=req1,
            idempotency_key="idem_legacy_b1_after_ok",
            goal=legacy_goal,
            resource_scope=scope(),
            requested_capabilities=["expense.read@1.0.0"],
            policy_set_id=policy.policy_set_id,
            execution_mode="advisory",
        )
    assert leg_sat.value.reason_code == "task_already_satisfied"
    session.rollback()

    # Verify historical evidence rows remain readable alongside layered rows.
    assert session.scalar(select(Task).where(Task.task_id == legacy_task.task_id)) is not None
    assert len(session.scalars(select(TaskEvent).where(TaskEvent.task_id == legacy_task.task_id)).all()) >= 4
    assert len(session.scalars(select(ExecutionGrant).where(ExecutionGrant.task_id == legacy_task.task_id)).all()) == 1
    assert len(session.scalars(select(AuditEvent).where(AuditEvent.resource_id == legacy_task.task_id)).all()) >= 1

    # 2) Layered rows created in the same company remain immutable under DB triggers.
    req_row = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=req1.principal_id,
        source="hub_mcp",
        idempotency_key="req_hist_imm_1",
        normalized_input={"note": "immutable"},
        requester_employee_id=org.employee.id,
    ).request
    op_row = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc_a,
        business_domain="finance",
        action="memo.create",
        natural_id="INV-HIST-IMM-1",
        business_content={"note": "immutable"},
        first_request_id=req_row.id,
    ).operation
    link_row = claim_operation_writer(
        session,
        company_id=org.company.id,
        operation_id=op_row.id,
        task_id=legacy_task.task_id,
        call_role="preview",
        request_id=req_row.id,
    )
    session.commit()

    # Deleting from any of the three layered tables or mutating immutable keys fails.
    with pytest.raises((ProgrammingError, IntegrityError)):
        session.execute(
            text("DELETE FROM business_operation_tasks WHERE id = :lid"),
            {"lid": link_row.id},
        )
        session.flush()
    session.rollback()

    with pytest.raises((ProgrammingError, IntegrityError)):
        session.execute(
            text(
                "UPDATE business_operations SET operation_key = :new_key WHERE id = :oid"
            ),
            {"new_key": "finance:memo.create:MUTATED", "oid": op_row.id},
        )
        session.flush()
    session.rollback()

    with pytest.raises((ProgrammingError, IntegrityError)):
        session.execute(
            text("DELETE FROM requests WHERE id = :rid"),
            {"rid": req_row.id},
        )
        session.flush()
    session.rollback()

    assert session.get(HubRequest, req_row.id) is not None
    assert session.get(BusinessOperation, op_row.id) is not None
    assert session.get(BusinessOperationTask, link_row.id) is not None

    # 3) Hub independent entry (2 discovery tools) and B1 entry (8 governance.*
    #    tools) both coexist cleanly with layered records in the same DB.
    admin_principal = Principal(employee_id=org.admin.id, company_id=org.company.id)
    ro_token = issue_token(
        session,
        principal=admin_principal,
        employee_id=org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()

    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
    )
    with TestClient(hub_app, base_url="http://127.0.0.1:8100", follow_redirects=False) as hub_client:
        hub_headers = {**JSON_HEADERS, "Authorization": f"Bearer {ro_token.plaintext_token}"}
        hub_init = hub_client.post("/mcp", json=INIT_BODY, headers=hub_headers)
        assert hub_init.status_code == 200, hub_init.text
        hub_tools = hub_client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=hub_headers,
        )
        assert hub_tools.status_code == 200, hub_tools.text
        hub_names = {t["name"] for t in _parse_mcp_json(hub_tools)["result"]["tools"]}
        assert hub_names == {"hub.services.list", "hub.capabilities.search"}

    monkeypatch.setenv("AJAIMGR_INTERNAL_TOKEN", "p1d2-b1-internal-token")
    b1_app = create_app()
    with TestClient(b1_app, base_url="http://127.0.0.1:8000", follow_redirects=False) as b1_client:
        b1_headers = {**JSON_HEADERS, "Authorization": "Bearer p1d2-b1-internal-token"}
        init_res = b1_client.post("/mcp/", json=INIT_BODY, headers=b1_headers)
        assert init_res.status_code == 200, init_res.text
        b1_tools = b1_client.post(
            "/mcp/",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=b1_headers,
        )
        assert b1_tools.status_code == 200, b1_tools.text
        b1_names = {t["name"] for t in _parse_mcp_json(b1_tools)["result"]["tools"]}
        assert len(b1_names) == 8
        assert all(name.startswith("governance.") for name in b1_names)
