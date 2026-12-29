"""Real PostgreSQL integration tests for ClarificationQuestion & T11 (Issue #194 / P3-2).

Covers:
* DB-level CHECK constraints (scope coherence, answered coherence, result
  revision coherence, TTL bounds, naming format);
* Strict field naming & forbidden authority/credential field blocking;
* Strict value whitelist (enum, string max_length/allowed_values/forbidden
  pattern/control chars, bearer secrets, integer bounds/strict parsing,
  boolean, extra/missing keys);
* Plan-level clarification (pre-Task): versioned input snapshot, atomic
  ``input_revision`` / ``plan_revision`` bump, preserved original
  ``input_hash`` & ``normalized_input``, ``dag_activated=False``, refusing
  plan-level after Task exists, and preventing revision bump from bypassing
  sibling pending todos;
* Task-level clarification (T11): real ``BusinessOperationTask`` linkage,
  fill-missing-only enforcement (top-level & nested ``arguments``),
  revision/payload_hash binding, rollback safety, concurrent double-answer
  (exactly one wins), TTL expiry, cross-company/wrong-user/channel rejections,
  and sanitized audit trail (zero raw answer strings).
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import DispatchService
from app.governance.models import GovernanceDecisionRecord
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.plans.clarifications import (
    AUDIT_CLARIFICATION_ANSWERED,
    AUDIT_CLARIFICATION_CANCELLED,
    AUDIT_CLARIFICATION_CREATED,
    AUDIT_CLARIFICATION_EXPIRED,
    ClarificationError,
    answer_clarification_question,
    cancel_clarification_question,
    create_clarification_question,
    validate_clarification_answers,
    validate_field_schema,
)
from app.plans.models import BusinessOperationTask, ClarificationQuestion, HubRequest
from app.plans.service import (
    claim_operation_writer,
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.security.decisions.identity import hub_channel_identity_ref_for_binding
from app.tasks.models import Task
from app.tasks.service import submit_task
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy, scope as gov_scope
from app.tests.tasks.helpers import goal as task_goal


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


def _policy_rules() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": "hub_clar_rule",
            "capability": "internal.action.execute@1.0.0",
            "allowed_execution_modes": ["governed_resource_access"],
            "allowed_scope_types": ["connector"],
            "allowed_connector_ids": ["conn_internal_ops"],
            "allowed_data_classifications": ["public", "internal"],
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
            "max_calls": 1,
            "max_runtime_seconds": 300,
        }
    ]


def _seed(session: Session) -> dict[str, Any]:
    now = datetime.now(UTC)
    org = make_org(session)
    policy = publish_policy(
        session, org, version="2.0.0", rules=_policy_rules(), hard_denies=[]
    )
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=("internal.action.execute@1.0.0",),
    )
    service_id = caps["internal.action.execute@1.0.0"].service_id
    assert session.get(DispatchService, service_id) is not None

    co_b = Company(name="Clar Co B", status="active")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(company_id=co_b.id, employee_no="CL-B", status="active")
    peer_a = Employee(company_id=org.company.id, employee_no="CL-P", status="active")
    session.add_all([outsider_b, peer_a])
    session.flush()

    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert emp_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=outsider_b.id, role_id=emp_role.id),
            EmployeeRole(employee_id=peer_a.id, role_id=emp_role.id),
        ]
    )
    b_req = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="oidc",
        external_user_id="oidc-clar-req",
        status="active",
        verified_at=now,
    )
    session.add(b_req)
    session.flush()

    req_p = resolve_employee_principal(session, employee_id=org.employee.id)
    app_p = resolve_employee_principal(session, employee_id=org.finance.id)
    peer_p = resolve_employee_principal(session, employee_id=peer_a.id)
    out_p = resolve_employee_principal(session, employee_id=outsider_b.id)
    session.commit()
    return {
        "org": org,
        "policy": policy,
        "service_id": service_id,
        "co_b": co_b,
        "req_emp": org.employee,
        "req_p": req_p,
        "app_p": app_p,
        "peer_p": peer_p,
        "out_p": out_p,
        "binding_req": b_req,
        "req_channel_ref": hub_channel_identity_ref_for_binding(b_req.id),
    }


def _make_request(session: Session, world: dict[str, Any], *, key: str) -> HubRequest:
    reg = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=world["req_p"].principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key=f"idem_clar_{key}",
        normalized_input={"action": "archive_and_draft", "invoice_ref": f"inv_{key}"},
    )
    session.flush()
    return reg.request


def _make_awaiting_clarification_task(
    session: Session,
    world: dict[str, Any],
    req: HubRequest,
    *,
    key: str,
    link_to_request: bool = True,
    required_inputs: list[str] | None = None,
    now: datetime,
) -> Task:
    req_inputs = list(required_inputs or ["cost_center"])
    task = submit_task(
        session,
        requester=world["req_p"],
        owner=world["req_p"],
        executor=world["req_p"],
        assignee=world["req_p"],
        approver=world["app_p"],
        idempotency_key=f"idem_clartask_{key}",
        goal=task_goal(
            summary=f"澄清任务 {key}",
            required_inputs=req_inputs,
        ),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        provided_inputs=req_inputs,
        payload={
            "tool": "internal_execute",
            "operation": "execute",
            "arguments": {"target": f"doc/{key}"},
        },
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now,
    )
    session.flush()
    # Move task into awaiting_clarification matching T04 schema invariants.
    task.state = "awaiting_clarification"
    task.decision_type = "needs_clarification"
    task.workflow_instance_id = None
    task.result = {
        **dict(task.result or {}),
        "inputs_satisfied": False,
        "missing_inputs": ["cost_center"],
    }
    rec = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )
    assert rec is not None
    rec.decision_type = "needs_clarification"
    session.flush()

    if link_to_request:
        op_res = register_or_resolve_business_operation(
            session,
            company_id=world["org"].company.id,
            service_id=world["service_id"],
            business_domain="finance",
            action="execute",
            business_content={"target": f"doc/{key}"},
            natural_id=f"nat-{key}",
            first_request_id=req.id,
            now=now,
        )
        claim_operation_writer(
            session,
            company_id=world["org"].company.id,
            operation_id=op_res.operation.id,
            task_id=task.task_id,
            call_role="primary_write",
            request_id=req.id,
            now=now,
        )
    session.flush()
    return task


def test_schema_and_value_whitelist_rejections() -> None:
    for bad_name in (
        "permission",
        "role",
        "roles",
        "resource_scope",
        "api_token",
        "auth_note",
        "secret_ref",
        "payload_hash",
        "tool_contract_hash",
        "bypass_gate",
        "admin_flag",
        "UpperCase",
        "has-dash",
        "1starts_num",
    ):
        with pytest.raises(ClarificationError):
            validate_field_schema(
                {bad_name: {"label": "bad", "type": "string", "required": True}}
            )

    # Custom regex patterns are explicitly forbidden in both schema and answer validation.
    with pytest.raises(ClarificationError) as exc_pat:
        validate_field_schema(
            {
                "memo": {
                    "label": "备注",
                    "type": "string",
                    "required": False,
                    "max_length": 40,
                    "pattern": r"^[A-Za-z0-9_-]+$",
                }
            }
        )
    assert exc_pat.value.reason_code == "clarification_invalid_schema"
    assert "custom regex patterns are forbidden" in str(exc_pat.value)

    with pytest.raises(ClarificationError) as exc_ans_pat:
        validate_clarification_answers(
            {
                "memo": {
                    "label": "备注",
                    "type": "string",
                    "required": True,
                    "max_length": 40,
                    "pattern": r"^[A-Za-z0-9_-]+$",
                }
            },
            {"memo": "INV_01"},
        )
    assert exc_ans_pat.value.reason_code == "clarification_invalid_schema"
    assert "custom regex patterns are forbidden" in str(exc_ans_pat.value)

    schema, fields = validate_field_schema(
        {
            "directory_ref": {
                "label": "目标目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_2026_12", "dir_2027_01"],
            },
            "page_count": {
                "label": "页数",
                "type": "integer",
                "required": True,
                "min_value": 1,
                "max_value": 20,
            },
            "memo": {
                "label": "备注",
                "type": "string",
                "required": False,
                "max_length": 40,
                "allowed_values": ["INV_01", "INV_02"],
            },
            "urgent": {
                "label": "加急",
                "type": "boolean",
                "required": False,
            },
        }
    )
    assert fields == ["directory_ref", "memo", "page_count", "urgent"]

    ok = validate_clarification_answers(
        schema,
        {"directory_ref": "dir_2026_12", "page_count": "3", "memo": "INV_01", "urgent": "true"},
        coerce_strings=True,
    )
    assert ok == {
        "directory_ref": "dir_2026_12",
        "page_count": 3,
        "memo": "INV_01",
        "urgent": True,
    }

    for bad_answers in (
        {"directory_ref": "dir_evil", "page_count": 3},
        {"directory_ref": "dir_2026_12", "page_count": 99},
        {"directory_ref": "dir_2026_12", "page_count": "3.5", },
        {"directory_ref": "dir_2026_12", "page_count": True},
        {"directory_ref": "dir_2026_12", "page_count": 3, "memo": "INV_99"},
        {"directory_ref": "dir_2026_12", "page_count": 3, "extra": "x"},
        {"directory_ref": "dir_2026_12", "page_count": 3, "permission": "all"},
        {"directory_ref": "dir_2026_12", "page_count": 3, "memo": "Bearer secret123"},
        {"directory_ref": "dir_2026_12", "page_count": 3, "memo": "bad\nline"},
        {"directory_ref": "dir_2026_12"},
    ):
        with pytest.raises(ClarificationError):
            validate_clarification_answers(schema, bad_answers, coerce_strings=True)


def test_db_check_constraints_enforce_frozen_invariants(session: Session) -> None:
    world = _seed(session)
    req = _make_request(session, world, key="chk1")
    now = datetime.now(UTC)

    # plan-scope row with task_id populated must violate scope_binding_coherence.
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            session.add(
                ClarificationQuestion(
                    question_id="clarq_bad_scope_0001",
                    company_id=world["org"].company.id,
                    request_id=req.id,
                    requester_principal_id=world["req_p"].principal_id,
                    requester_employee_id=world["req_emp"].id,
                    scope="plan",
                    plan_revision=1,
                    task_id="task_forbidden_0001",
                    task_state_revision=1,
                    task_payload_hash="sha256:" + "a" * 64,
                    prompt="bad",
                    field_schema={"directory_ref": {"label": "d", "type": "string", "required": True}},
                    allowed_fields=["directory_ref"],
                    status="pending",
                    issued_at=now,
                    expires_at=now + timedelta(minutes=10),
                )
            )
            session.flush()

    # expires_at <= issued_at must violate expires_after_issued.
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            session.add(
                ClarificationQuestion(
                    question_id="clarq_bad_ttl_0001",
                    company_id=world["org"].company.id,
                    request_id=req.id,
                    requester_principal_id=world["req_p"].principal_id,
                    requester_employee_id=world["req_emp"].id,
                    scope="plan",
                    plan_revision=1,
                    prompt="bad ttl",
                    field_schema={"directory_ref": {"label": "d", "type": "string", "required": True}},
                    allowed_fields=["directory_ref"],
                    status="pending",
                    issued_at=now,
                    expires_at=now,
                )
            )
            session.flush()


def test_plan_level_clarification_versioning_no_dag_and_pending_todo_guard(
    session: Session,
) -> None:
    world = _seed(session)
    req = _make_request(session, world, key="plan1")
    orig_hash = req.input_hash
    orig_input = dict(req.normalized_input)
    now = datetime.now(UTC)

    # Non-requester creation (approver, peer, cross-company) is strictly rejected.
    for bad_actor, expected_reason in (
        (world["app_p"], "clarification_actor_invalid"),
        (world["peer_p"], "clarification_actor_invalid"),
        (world["out_p"], "clarification_company_mismatch"),
    ):
        with pytest.raises(ClarificationError) as exc_creator:
            create_clarification_question(
                session,
                actor=bad_actor,
                request_id=req.request_id,
                scope="plan",
                step_id="archive",
                prompt="请选择归档目录",
                field_schema={
                    "directory_ref": {
                        "label": "归档目录",
                        "type": "enum",
                        "required": True,
                        "allowed_values": ["dir_2026_12", "dir_2027_01"],
                    }
                },
                ttl_seconds=600,
                now=now,
            )
        assert exc_creator.value.reason_code == expected_reason

    q1 = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="plan",
        step_id="archive",
        prompt="请选择归档目录",
        field_schema={
            "directory_ref": {
                "label": "归档目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_2026_12", "dir_2027_01"],
            }
        },
        ttl_seconds=600,
        channel_binding={"channel": "web", "channel_identity_ref": world["req_channel_ref"]},
        now=now,
    )
    # Coexisting second pending clarification on the same request is rejected at creation time.
    with pytest.raises(ClarificationError) as exc_pending:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="plan",
            step_id="draft",
            prompt="请填写成本中心",
            field_schema={
                "cost_center": {
                    "label": "成本中心",
                    "type": "string",
                    "required": True,
                    "max_length": 32,
                }
            },
            ttl_seconds=600,
            now=now,
        )
    assert exc_pending.value.reason_code == "clarification_pending_exists"
    assert exc_pending.value.context.get("question_id") == q1.question_id
    session.commit()
    assert req.status == "awaiting_input"
    assert req.input_revision == 1
    assert req.plan_revision == 1

    # Wrong user / cross-company / wrong channel rejected.
    with pytest.raises(ClarificationError) as exc_actor:
        answer_clarification_question(
            session,
            question_id=q1.question_id,
            actor=world["peer_p"],
            answers={"directory_ref": "dir_2026_12"},
            channel="web",
            expected_channel_identity_ref=world["req_channel_ref"],
            now=now,
        )
    assert exc_actor.value.reason_code == "clarification_actor_invalid"

    with pytest.raises(ClarificationError) as exc_co:
        answer_clarification_question(
            session,
            question_id=q1.question_id,
            actor=world["out_p"],
            answers={"directory_ref": "dir_2026_12"},
            channel="web",
            now=now,
        )
    assert exc_co.value.reason_code == "clarification_company_mismatch"

    with pytest.raises(ClarificationError) as exc_ch:
        answer_clarification_question(
            session,
            question_id=q1.question_id,
            actor=world["req_p"],
            answers={"directory_ref": "dir_2026_12"},
            channel="wechat",
            now=now,
        )
    assert exc_ch.value.reason_code == "clarification_channel_mismatch"

    # Answering q1 bumps input_revision/plan_revision atomically, keeps orig
    # input_hash untouched, does NOT activate DAG, and returns request to accepted
    # because only one active pending clarification is permitted per request.
    res = answer_clarification_question(
        session,
        question_id=q1.question_id,
        actor=world["req_p"],
        answers={"directory_ref": "dir_2026_12"},
        channel="web",
        expected_channel_identity_ref=world["req_channel_ref"],
        expected_revision=1,
        now=now + timedelta(seconds=5),
    )
    session.commit()
    assert res.dag_activated is False
    assert res.input_revision == 2
    assert res.plan_revision == 2
    assert res.request.input_hash == orig_hash
    assert res.request.normalized_input == orig_input
    assert res.request.status == "accepted"
    assert len(res.request.input_versions) == 1
    assert res.request.input_versions[0]["dag_activation_blocked"] is True
    assert session.scalar(
        select(BusinessOperationTask.id).where(BusinessOperationTask.request_id == req.id)
    ) is None

    # Replay of q1 is rejected.
    with pytest.raises(ClarificationError) as exc_rep:
        answer_clarification_question(
            session,
            question_id=q1.question_id,
            actor=world["req_p"],
            answers={"directory_ref": "dir_2026_12"},
            channel="web",
            expected_channel_identity_ref=world["req_channel_ref"],
            now=now + timedelta(seconds=10),
        )
    assert exc_rep.value.reason_code == "replay_detected"

    # Creating a new clarification targeting superseded plan_revision=1 is rejected.
    with pytest.raises(ClarificationError) as exc_old_create:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="plan",
            plan_revision=1,
            step_id="draft",
            prompt="旧版本问题",
            field_schema={
                "cost_center": {
                    "label": "成本中心",
                    "type": "string",
                    "required": True,
                    "max_length": 32,
                }
            },
            ttl_seconds=600,
            now=now + timedelta(seconds=10),
        )
    assert exc_old_create.value.reason_code == "clarification_revision_mismatch"

    # A stale pending question stuck at old plan_revision=1 cannot be submitted
    # after bump; attempting to answer cancels it and emits cancellation audit.
    q_stale = ClarificationQuestion(
        question_id="clarq_stale_rev_000001",
        company_id=world["org"].company.id,
        request_id=req.id,
        requester_principal_id=world["req_p"].principal_id,
        requester_employee_id=world["req_emp"].id,
        scope="plan",
        plan_revision=1,
        step_id="draft",
        prompt="旧版本成本中心",
        field_schema={
            "cost_center": {
                "label": "成本中心",
                "type": "string",
                "required": True,
                "max_length": 32,
            }
        },
        allowed_fields=["cost_center"],
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    session.add(q_stale)
    session.commit()

    with pytest.raises(ClarificationError) as exc_stale:
        answer_clarification_question(
            session,
            question_id=q_stale.question_id,
            actor=world["req_p"],
            answers={"cost_center": "CC-100"},
            expected_revision=1,
            now=now + timedelta(seconds=10),
        )
    assert exc_stale.value.reason_code == "clarification_revision_mismatch"
    session.commit()
    session.refresh(q_stale)
    assert q_stale.status == "cancelled"

    with pytest.raises(ClarificationError) as exc_cancelled_retry:
        answer_clarification_question(
            session,
            question_id=q_stale.question_id,
            actor=world["req_p"],
            answers={"cost_center": "CC-100"},
            expected_revision=1,
            now=now + timedelta(seconds=11),
        )
    assert exc_cancelled_retry.value.reason_code == "clarification_cancelled"

    # Fresh q2 at current plan_revision=2 can be created after prior pending is resolved.
    q2 = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="plan",
        step_id="draft",
        prompt="请填写成本中心",
        field_schema={
            "cost_center": {
                "label": "成本中心",
                "type": "string",
                "required": True,
                "max_length": 32,
            }
        },
        ttl_seconds=600,
        now=now + timedelta(seconds=11),
    )
    assert q2.plan_revision == 2
    session.commit()

    # Non-requester cancel rejected; requester cancel succeeds and writes audit.
    with pytest.raises(ClarificationError) as exc_cancel_actor:
        cancel_clarification_question(
            session,
            question_id=q2.question_id,
            actor=world["peer_p"],
            now=now + timedelta(seconds=12),
        )
    assert exc_cancel_actor.value.reason_code == "clarification_actor_invalid"

    cancel_clarification_question(
        session,
        question_id=q2.question_id,
        actor=world["req_p"],
        now=now + timedelta(seconds=12),
    )
    session.commit()
    session.refresh(q2)
    assert q2.status == "cancelled"

    audits = list(session.scalars(select(AuditEvent)))
    actions = {a.action for a in audits}
    assert AUDIT_CLARIFICATION_CREATED in actions
    assert AUDIT_CLARIFICATION_ANSWERED in actions
    assert AUDIT_CLARIFICATION_CANCELLED in actions
    cancelled_audits = [a for a in audits if a.action == AUDIT_CLARIFICATION_CANCELLED]
    assert any(
        a.resource_id == q_stale.question_id
        and (a.details or {}).get("reason") == "superseded_by_plan_revision"
        for a in cancelled_audits
    )
    assert any(a.resource_id == q2.question_id for a in cancelled_audits)
    dump = json.dumps([a.details or {} for a in audits])
    assert "dir_2026_12" not in dump
    assert "CC-100" not in dump
    assert "请选择归档目录" not in dump


def test_task_level_t11_fill_missing_only_linkage_expiry_and_rollback(
    session: Session,
) -> None:
    world = _seed(session)
    now = datetime.now(UTC)
    req = _make_request(session, world, key="taskflow1")
    unlinked_task = _make_awaiting_clarification_task(
        session, world, req, key="unlinked1", link_to_request=False, now=now
    )
    linked_task = _make_awaiting_clarification_task(
        session,
        world,
        req,
        key="linked1",
        link_to_request=True,
        required_inputs=["cost_center", "operation", "target"],
        now=now,
    )
    session.commit()
    assert linked_task.goal["required_inputs"] == ["cost_center", "operation", "target"]

    # Non-requester task-level creation is strictly rejected.
    for bad_actor, expected_reason in (
        (world["app_p"], "clarification_actor_invalid"),
        (world["peer_p"], "clarification_actor_invalid"),
        (world["out_p"], "clarification_company_mismatch"),
    ):
        with pytest.raises(ClarificationError) as exc_creator:
            create_clarification_question(
                session,
                actor=bad_actor,
                request_id=req.request_id,
                scope="task",
                task_id=linked_task.task_id,
                prompt="should fail actor",
                field_schema={"cost_center": {"label": "cc", "type": "string", "required": True}},
                now=now,
            )
        assert exc_creator.value.reason_code == expected_reason

    # Plan-level clarification forbidden once a task exists on request.
    with pytest.raises(ClarificationError) as exc_exists:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="plan",
            prompt="should fail",
            field_schema={"memo": {"label": "memo", "type": "string", "required": True}},
            now=now,
        )
    assert exc_exists.value.reason_code == "clarification_task_already_exists"

    # Unlinked task_id must be rejected.
    with pytest.raises(ClarificationError) as exc_link:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="task",
            task_id=unlinked_task.task_id,
            prompt="should fail unlinked",
            field_schema={"cost_center": {"label": "cc", "type": "string", "required": True}},
            now=now,
        )
    assert exc_link.value.reason_code == "clarification_task_link_missing"

    # Forbidden field, non-required field, and overwriting top-level or nested payload keys.
    with pytest.raises(ClarificationError) as exc_forb:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="task",
            task_id=linked_task.task_id,
            prompt="forbidden field attempt",
            field_schema={"tool": {"label": "tool", "type": "string", "required": True}},
            now=now,
        )
    assert exc_forb.value.reason_code == "clarification_forbidden_field"

    with pytest.raises(ClarificationError) as exc_nonreq:
        create_clarification_question(
            session,
            actor=world["req_p"],
            request_id=req.request_id,
            scope="task",
            task_id=linked_task.task_id,
            prompt="non-required field attempt",
            field_schema={"unrelated_note": {"label": "note", "type": "string", "required": True}},
            now=now,
        )
    assert exc_nonreq.value.reason_code == "clarification_invalid_field"

    for existing_key in ("operation", "target"):
        with pytest.raises(ClarificationError) as exc_ow:
            create_clarification_question(
                session,
                actor=world["req_p"],
                request_id=req.request_id,
                scope="task",
                task_id=linked_task.task_id,
                prompt="overwrite attempt",
                field_schema={existing_key: {"label": existing_key, "type": "string", "required": True}},
                now=now,
            )
        assert exc_ow.value.reason_code == "clarification_payload_overwrite_forbidden"

    q_exp = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="task",
        task_id=linked_task.task_id,
        prompt="填写成本中心（会过期）",
        field_schema={"cost_center": {"label": "成本中心", "type": "string", "required": True}},
        ttl_seconds=60,
        now=now,
    )
    session.commit()

    # After TTL: wrong actor rejected BEFORE expiry transition leaks!
    with pytest.raises(ClarificationError) as exc_wrong_exp:
        answer_clarification_question(
            session,
            question_id=q_exp.question_id,
            actor=world["peer_p"],
            answers={"cost_center": "CC-999"},
            now=now + timedelta(seconds=61),
        )
    assert exc_wrong_exp.value.reason_code == "clarification_actor_invalid"
    session.refresh(q_exp)
    assert q_exp.status == "pending"

    # Requester after TTL marks question expired cleanly.
    with pytest.raises(ClarificationError) as exc_exp:
        answer_clarification_question(
            session,
            question_id=q_exp.question_id,
            actor=world["req_p"],
            answers={"cost_center": "CC-999"},
            now=now + timedelta(seconds=61),
        )
    assert exc_exp.value.reason_code == "clarification_expired"
    session.commit()
    assert q_exp.status == "expired"
    assert any(
        ev.action == AUDIT_CLARIFICATION_EXPIRED for ev in session.scalars(select(AuditEvent))
    )

    # Fresh question for T11 advancement; keeps existing payload keys intact.
    orig_plan_rev = req.plan_revision
    orig_input_hash = req.input_hash
    q_ok = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="task",
        task_id=linked_task.task_id,
        prompt="填写成本中心",
        field_schema={"cost_center": {"label": "成本中心", "type": "string", "required": True}},
        ttl_seconds=300,
        channel_binding={"channel": "web", "channel_identity_ref": world["req_channel_ref"]},
        now=now + timedelta(seconds=70),
    )
    session.commit()

    res = answer_clarification_question(
        session,
        question_id=q_ok.question_id,
        actor=world["req_p"],
        answers={"cost_center": "CC-SECRET-MARKER-42"},
        channel="web",
        expected_channel_identity_ref=world["req_channel_ref"],
        expected_revision=req.plan_revision,
        expected_task_revision=linked_task.state_revision,
        expected_task_payload_hash=linked_task.payload_hash,
        now=now + timedelta(seconds=80),
    )
    session.commit()
    assert res.task is not None
    assert res.task.state == "awaiting_approval"
    assert res.task.payload["tool"] == "internal_execute"
    assert res.task.payload["operation"] == "execute"
    assert res.task.payload["arguments"]["target"] == "doc/linked1"
    assert res.task.payload["cost_center"] == "CC-SECRET-MARKER-42"
    assert res.request.plan_revision == orig_plan_rev
    assert res.request.input_hash == orig_input_hash
    assert res.question.result_task_revision == res.task.state_revision

    # Raw answer string must NOT appear in audit_events or answer_summary.
    audit_dump = json.dumps([ev.details or {} for ev in session.scalars(select(AuditEvent))])
    assert "CC-SECRET-MARKER-42" not in audit_dump
    assert "CC-SECRET-MARKER-42" not in json.dumps(res.question.answer_summary or {})


def test_concurrent_plan_level_answers_only_one_bumps_revision(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    req = _make_request(session, world, key="race_plan")
    now = datetime.now(UTC)
    q = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="plan",
        prompt="并发选择目录",
        field_schema={
            "directory_ref": {
                "label": "目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_a", "dir_b"],
            }
        },
        now=now,
    )
    session.commit()

    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(val: str) -> None:
        with Session(engine) as s:
            actor = resolve_employee_principal(s, employee_id=world["req_emp"].id)
            barrier.wait(timeout=5)
            try:
                answer_clarification_question(
                    s,
                    question_id=q.question_id,
                    actor=actor,
                    answers={"directory_ref": val},
                    expected_revision=1,
                    now=now + timedelta(seconds=1),
                )
                s.commit()
                with lock:
                    outcomes.append("ok")
            except ClarificationError as exc:
                s.rollback()
                with lock:
                    outcomes.append(exc.reason_code)

    t1 = threading.Thread(target=worker, args=("dir_a",))
    t2 = threading.Thread(target=worker, args=("dir_b",))
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert sorted(outcomes) == ["ok", "replay_detected"]
    session.expire_all()
    reloaded = session.get(HubRequest, req.id)
    assert reloaded is not None
    assert reloaded.input_revision == 2
    assert reloaded.plan_revision == 2
    assert len(reloaded.input_versions) == 1


def test_answer_clarification_clock_samples_after_lock_past_ttl(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    req = _make_request(session, world, key="clock_ttl")
    t0 = datetime.now(UTC)
    q = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="plan",
        prompt="锁等待过期测试",
        field_schema={
            "directory_ref": {
                "label": "目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_a", "dir_b"],
            }
        },
        ttl_seconds=60,
        now=t0,
    )
    session.commit()

    # Passing both now and clock must be rejected explicitly.
    with pytest.raises(ValueError, match="now or clock"):
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["req_p"],
            answers={"directory_ref": "dir_a"},
            now=t0,
            clock=lambda: t0,
        )

    current_time = [t0 + timedelta(seconds=10)]
    clock_calls: list[datetime] = []
    answer_started = threading.Event()
    outcomes: list[str] = []

    def dynamic_clock() -> datetime:
        ts = current_time[0]
        clock_calls.append(ts)
        return ts

    def answer_worker() -> None:
        with Session(engine) as s:
            actor = resolve_employee_principal(s, employee_id=world["req_emp"].id)
            answer_started.set()
            try:
                answer_clarification_question(
                    s,
                    question_id=q.question_id,
                    actor=actor,
                    answers={"directory_ref": "dir_a"},
                    expected_revision=1,
                    clock=dynamic_clock,
                )
                s.commit()
                outcomes.append("ok")
            except ClarificationError as exc:
                if exc.reason_code == "clarification_expired":
                    s.commit()
                else:
                    s.rollback()
                outcomes.append(exc.reason_code)

    with Session(engine) as lock_s:
        locked_req = lock_s.scalar(
            select(HubRequest)
            .where(HubRequest.id == req.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        assert locked_req is not None

        t = threading.Thread(target=answer_worker)
        t.start()
        assert answer_started.wait(timeout=5)

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            waiting = lock_s.scalar(
                text(
                    "SELECT count(*) FROM pg_locks "
                    "WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
                    "AND NOT granted"
                )
            )
            if waiting and waiting > 0:
                break
            time.sleep(0.02)

        # Clock must not have been sampled while still blocked on the lock.
        assert clock_calls == []
        # Advance clock past TTL before releasing the lock.
        expired_ts = t0 + timedelta(seconds=61)
        current_time[0] = expired_ts
        lock_s.rollback()

    t.join(timeout=10)
    assert not t.is_alive()
    assert outcomes == ["clarification_expired"]
    assert clock_calls == [expired_ts]

    session.expire_all()
    reloaded_q = session.get(ClarificationQuestion, q.id)
    assert reloaded_q is not None
    assert reloaded_q.status == "expired"
    reloaded_req = session.get(HubRequest, req.id)
    assert reloaded_req is not None
    assert reloaded_req.input_revision == 1
    assert reloaded_req.plan_revision == 1
    assert any(
        ev.action == AUDIT_CLARIFICATION_EXPIRED
        and ev.resource_id == q.question_id
        for ev in session.scalars(select(AuditEvent))
    )


def test_validate_clarification_answers_optional_empty_strings() -> None:
    optional_schema, _ = validate_field_schema(
        {
            "opt_enum": {
                "label": "可选目录",
                "type": "enum",
                "required": False,
                "allowed_values": ["dir_a", "dir_b"],
            },
            "opt_bool": {
                "label": "可选开关",
                "type": "boolean",
                "required": False,
            },
            "opt_int": {
                "label": "可选数量",
                "type": "integer",
                "required": False,
                "min_value": 1,
                "max_value": 10,
            },
            "opt_str": {
                "label": "可选备注",
                "type": "string",
                "required": False,
                "max_length": 32,
            },
        }
    )
    mixed_schema, _ = validate_field_schema(
        {
            "req_enum": {
                "label": "必选目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_a", "dir_b"],
            },
            **optional_schema,
        }
    )

    # Positive: HTML form blank optional fields ("") are treated as omitted when coerce_strings=True.
    assert (
        validate_clarification_answers(
            mixed_schema,
            {
                "req_enum": "dir_a",
                "opt_enum": "",
                "opt_bool": "",
                "opt_int": "",
                "opt_str": "",
            },
            coerce_strings=True,
        )
        == {"req_enum": "dir_a"}
    )
    for submitted, expected in (
        (
            {"opt_enum": "dir_a", "opt_bool": "", "opt_int": "", "opt_str": ""},
            {"opt_enum": "dir_a"},
        ),
        (
            {"opt_enum": "", "opt_bool": "false", "opt_int": "", "opt_str": ""},
            {"opt_bool": False},
        ),
        (
            {"opt_enum": "", "opt_bool": "", "opt_int": "7", "opt_str": ""},
            {"opt_int": 7},
        ),
        (
            {"opt_enum": "", "opt_bool": "", "opt_int": "", "opt_str": "note_ok"},
            {"opt_str": "note_ok"},
        ),
    ):
        assert (
            validate_clarification_answers(
                optional_schema, submitted, coerce_strings=True
            )
            == expected
        )

    # Negative: all-empty answers must be rejected.
    with pytest.raises(ClarificationError) as exc_all_empty:
        validate_clarification_answers(
            optional_schema,
            {"opt_enum": "", "opt_bool": "", "opt_int": "", "opt_str": ""},
            coerce_strings=True,
        )
    assert exc_all_empty.value.reason_code == "clarification_invalid_value"

    # Negative: coerce_strings=False must NOT treat "" as omitted for any optional type.
    for opt_field in ("opt_enum", "opt_bool", "opt_int", "opt_str"):
        with pytest.raises(ClarificationError) as exc_no_coerce:
            validate_clarification_answers(
                mixed_schema,
                {"req_enum": "dir_a", opt_field: ""},
                coerce_strings=False,
            )
        assert exc_no_coerce.value.reason_code == "clarification_invalid_value"
        assert exc_no_coerce.value.context.get("field") == opt_field

    # Negative: whitespace-only values are NOT "" and must be rejected even with coerce_strings=True.
    for opt_field in ("opt_enum", "opt_bool", "opt_int", "opt_str"):
        with pytest.raises(ClarificationError) as exc_ws:
            validate_clarification_answers(
                mixed_schema,
                {"req_enum": "dir_a", opt_field: "   "},
                coerce_strings=True,
            )
        assert exc_ws.value.reason_code == "clarification_invalid_value"
        assert exc_ws.value.context.get("field") == opt_field

    # Negative: required fields set to "" must be rejected for all four types.
    for req_field, spec in (
        ("req_enum", {"label": "e", "type": "enum", "required": True, "allowed_values": ["a"]}),
        ("req_bool", {"label": "b", "type": "boolean", "required": True}),
        ("req_int", {"label": "i", "type": "integer", "required": True}),
        ("req_str", {"label": "s", "type": "string", "required": True}),
    ):
        req_schema, _ = validate_field_schema({req_field: spec})
        with pytest.raises(ClarificationError) as exc_req:
            validate_clarification_answers(
                req_schema, {req_field: ""}, coerce_strings=True
            )
        assert exc_req.value.reason_code == "clarification_invalid_value"
        assert exc_req.value.context.get("field") == req_field

    # Negative: unknown and forbidden empty fields must be rejected even with coerce_strings=True.
    for bad_payload, expected_code in (
        ({"opt_str": "note_ok", "unknown_field": ""}, "clarification_invalid_field"),
        ({"unknown_field": ""}, "clarification_invalid_field"),
        ({"opt_str": "note_ok", "permission": ""}, "clarification_forbidden_field"),
    ):
        with pytest.raises(ClarificationError) as exc_extra:
            validate_clarification_answers(
                optional_schema, bad_payload, coerce_strings=True
            )
        assert exc_extra.value.reason_code == expected_code
