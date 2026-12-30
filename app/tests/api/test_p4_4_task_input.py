"""P4-4 task-level clarification (T11) tests for `provide_task_input`.

Split by execution owner:

* **Pure unit tests** (no database): stable error translation buckets,
  next-step guidance, safe question projection, envelope shape, required
  `question_id`/`expected_revision` arguments, and the guarantee
  that payload shape validation precedes any session access.
* **Database integration tests**: full task-level answer flow against the
  isolated test database (module-scoped alembic upgrade + per-test business
  state reset).  Per the P4-4 verification protocol these are executed by the
  responsible owner; the authoring agent does not run them locally.

Contract (svc core v1): the core request service
(`app/api/hub_requests.py`) calls `provide_task_input` for
task-scope questions; plan-scope questions never reach this module.  Channel
and channel identity are resolved server-side; clients cannot supply them.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_auth import HubActor, HubAuthorizationSource
from app.api.hub_request_input import (
    build_input_response,
    next_guidance_for_task,
    pending_question_projection,
    provide_task_input,
    translate_clarification_error,
    translate_task_error,
)
from app.db.models.organization import Company, Employee
from app.governance.models import GovernanceDecisionRecord
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.plans.clarifications import (
    ClarificationError,
    create_clarification_question,
    get_clarification_question,
)
from app.plans.models import ClarificationQuestion, HubRequest
from app.plans.service import (
    claim_operation_writer,
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task as TaskModel
from app.tasks.service import submit_task
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy
from app.tests.governance.helpers import scope as gov_scope
from app.tests.tasks.helpers import goal as task_goal


# ---------------------------------------------------------------------------
# Pure unit tests (no database)
# ---------------------------------------------------------------------------


def test_clarification_error_translation_buckets() -> None:
    expected = {
        "clarification_not_found": 404,
        "clarification_company_mismatch": 403,
        "clarification_actor_invalid": 403,
        "clarification_channel_mismatch": 403,
        "replay_detected": 409,
        "clarification_expired": 409,
        "clarification_cancelled": 409,
        "clarification_revision_mismatch": 409,
        "clarification_task_link_missing": 409,
        "clarification_task_state_invalid": 409,
        "clarification_pending_exists": 409,
        "clarification_request_terminal": 409,
        "clarification_payload_overwrite_forbidden": 409,
        "clarification_invalid_value": 400,
        "clarification_invalid_schema": 400,
        "clarification_invalid_field": 400,
        "clarification_forbidden_field": 400,
    }
    for code, status in expected.items():
        err = translate_clarification_error(ClarificationError(code))
        assert err.status_code == status
        assert err.code == code


def test_task_error_translation_buckets() -> None:
    cases = {
        "task_not_found": 404,
        "grant_missing": 404,
        "task_unauthorized_actor": 403,
        "task_invalid_transition": 409,
        "task_state_revision_conflict": 409,
        "task_terminal_state_immutable": 409,
    }
    for code, status in cases.items():
        err = translate_task_error(TaskError(code))
        assert err.status_code == status
        assert err.code == code


def test_next_guidance_for_task_states() -> None:
    decision = TaskModel(task_id="t1", state="awaiting_confirmation", state_revision=3)
    guidance = next_guidance_for_task(decision)
    assert guidance["action"] == "decision_required"
    assert guidance["decision_state"] == "awaiting_confirmation"

    queued = TaskModel(task_id="t2", state="queued", state_revision=4)
    assert next_guidance_for_task(queued)["action"] == "await_execution"

    still_clarifying = TaskModel(
        task_id="t3", state="awaiting_clarification", state_revision=5
    )
    assert (
        next_guidance_for_task(still_clarifying)["action"] == "clarification_required"
    )

    done = TaskModel(task_id="t4", state="succeeded", state_revision=6)
    assert next_guidance_for_task(done)["action"] == "completed"

    dead = TaskModel(task_id="t5", state="denied", state_revision=7)
    assert next_guidance_for_task(dead)["action"] == "failed"


def test_projection_never_exposes_answer_material() -> None:
    now = datetime.now(UTC)
    question = ClarificationQuestion(
        question_id="qq-1",
        scope="task",
        plan_revision=1,
        task_id="t-1",
        prompt="please provide cost center",
        field_schema={"cost_center": {"label": "cc", "type": "string"}},
        allowed_fields=["cost_center"],
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(seconds=60),
        answer_summary="SHOULD-NOT-LEAK",
        answer_hash="hash-SHOULD-NOT-LEAK",
    )
    proj = pending_question_projection(question)
    assert set(proj) == {
        "question_id",
        "scope",
        "plan_revision",
        "step_id",
        "task_id",
        "prompt",
        "field_schema",
        "allowed_fields",
        "status",
        "issued_at",
        "expires_at",
    }
    flat = json.dumps(proj, default=str)
    assert "SHOULD-NOT-LEAK" not in flat


def test_build_input_response_envelope_shape() -> None:
    request = HubRequest(request_id="req-1", status="in_progress")
    question = ClarificationQuestion(question_id="qq-2", scope="task")
    task = TaskModel(task_id="t-9", state="queued", state_revision=11)
    resp = build_input_response(
        request=request,
        question=question,
        task=task,
        plan_revision=1,
        input_revision=1,
        next_action={"action": "await_execution"},
    )
    assert set(resp) == {
        "request_id",
        "status",
        "question_id",
        "scope",
        "task",
        "plan_revision",
        "input_revision",
        "next",
    }
    assert resp["task"] == {
        "task_id": "t-9",
        "state": "queued",
        "state_revision": 11,
    }


def test_required_arguments_are_keyword_enforced() -> None:
    with pytest.raises(TypeError):
        provide_task_input(  # type: ignore[call-arg]
            None,  # type: ignore[arg-type]
            actor=None,  # type: ignore[arg-type]
            request_id="r",
            answers={"a": 1},
        )
    with pytest.raises(TypeError):
        provide_task_input(  # type: ignore[call-arg]
            None,  # type: ignore[arg-type]
            actor=None,  # type: ignore[arg-type]
            request_id="r",
            answers={"a": 1},
            question_id="q",
        )


def test_shape_validation_precedes_any_session_access() -> None:
    # session=None proves malformed payloads never touch the database.
    for bad_answers in ("not-a-mapping", ["x"], None):
        with pytest.raises(ApiError) as exc_answers:
            provide_task_input(
                None,  # type: ignore[arg-type]
                actor=None,  # type: ignore[arg-type]
                request_id="whatever",
                answers=bad_answers,  # type: ignore[arg-type]
                question_id="q-ok",
                expected_revision=1,
            )
        assert exc_answers.value.status_code == 400
        assert exc_answers.value.code == "invalid_request"

    with pytest.raises(ApiError) as exc_fields:
        provide_task_input(
            None,  # type: ignore[arg-type]
            actor=None,  # type: ignore[arg-type]
            request_id="whatever",
            answers={f"f{i}": "x" for i in range(21)},
            question_id="q-ok",
            expected_revision=1,
        )
    assert exc_fields.value.status_code == 400
    assert exc_fields.value.code == "clarification_invalid_schema"

    for bad_question_id in ("", "x" * 129, 42):  # type: ignore[list-item]
        with pytest.raises(ApiError) as exc_qid:
            provide_task_input(
                None,  # type: ignore[arg-type]
                actor=None,  # type: ignore[arg-type]
                request_id="whatever",
                answers={"cost_center": "CC"},
                question_id=bad_question_id,
                expected_revision=1,
            )
        assert exc_qid.value.status_code == 400
        assert exc_qid.value.code == "invalid_request"

    for bad_revision in ("1", True, -1, 1.5):  # type: ignore[list-item]
        with pytest.raises(ApiError) as exc_rev:
            provide_task_input(
                None,  # type: ignore[arg-type]
                actor=None,  # type: ignore[arg-type]
                request_id="whatever",
                answers={"cost_center": "CC"},
                question_id="q-ok",
                expected_revision=bad_revision,
            )
        assert exc_rev.value.status_code == 400
        assert exc_rev.value.code == "invalid_request"


# ---------------------------------------------------------------------------
# Database integration tests (executed by the responsible owner)
# ---------------------------------------------------------------------------


def _policy_rules() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": "p44_input_rule",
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


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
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


@pytest.fixture()
def now() -> datetime:
    return datetime.now(UTC)


def _build_hub_actor(
    session: Session,
    *,
    company_id: int,
    admin_id: int,
    employee_id: int,
    governance: Any,
    now: datetime,
) -> HubActor:
    issued = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=employee_id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
        now=now,
    )
    return HubActor(
        identity=Principal(employee_id=employee_id, company_id=company_id),
        governance=governance,
        auth_source=HubAuthorizationSource(
            source_kind="hub_token",
            company_id=company_id,
            employee_id=employee_id,
            token_id=issued.token_id,
            audience="hub",
            scopes=tuple(issued.scopes),
            expires_at=issued.expires_at,
        ),
        request_id=f"hubreq_{uuid.uuid4().hex[:16]}",
    )


def _seed_world(session: Session, *, now: datetime) -> dict[str, Any]:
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

    co_b = Company(name="P44 Input Co B", status="active")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(company_id=co_b.id, employee_no="P44-B", status="active")
    admin_b = Employee(company_id=co_b.id, employee_no="P44-ADM-B", status="active")
    session.add_all([outsider_b, admin_b])
    session.flush()

    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    assert emp_role is not None and sysadmin_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=outsider_b.id, role_id=emp_role.id),
            EmployeeRole(employee_id=admin_b.id, role_id=sysadmin_role.id),
        ]
    )
    binding = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="oidc",
        external_user_id="oidc-p44-input",
        status="active",
        verified_at=now,
    )
    session.add(binding)
    session.flush()

    req_p = resolve_employee_principal(session, employee_id=org.employee.id)
    app_p = resolve_employee_principal(session, employee_id=org.finance.id)
    out_p = resolve_employee_principal(session, employee_id=outsider_b.id)
    session.commit()

    actor = _build_hub_actor(
        session,
        company_id=org.company.id,
        admin_id=org.admin.id,
        employee_id=org.employee.id,
        governance=req_p,
        now=now,
    )
    actor_b = _build_hub_actor(
        session,
        company_id=co_b.id,
        admin_id=admin_b.id,
        employee_id=outsider_b.id,
        governance=out_p,
        now=now,
    )
    return {
        "org": org,
        "policy": policy,
        "service_id": service_id,
        "req_emp": org.employee,
        "req_p": req_p,
        "app_p": app_p,
        "out_p": out_p,
        "actor": actor,
        "co_b": co_b,
        "out_emp": outsider_b,
        "actor_b": actor_b,
        "binding": binding,
    }


@pytest.fixture()
def world(session: Session, now: datetime) -> dict[str, Any]:
    return _seed_world(session, now=now)


def _make_request(
    session: Session, world: dict[str, Any], *, key: str
) -> HubRequest:
    reg = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=world["req_p"].principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key=f"idem_p44in_{key}",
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
    now: datetime,
) -> TaskModel:
    task = submit_task(
        session,
        requester=world["req_p"],
        owner=world["req_p"],
        executor=world["req_p"],
        assignee=world["req_p"],
        approver=world["app_p"],
        idempotency_key=f"idem_p44intask_{key}",
        goal=task_goal(summary=f"澄清任务 {key}", required_inputs=["cost_center"]),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        provided_inputs=["cost_center"],
        payload={
            "tool": "internal_execute",
            "operation": "execute",
            "arguments": {"target": f"doc/{key}"},
        },
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now,
    )
    session.flush()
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


def _make_task_question(
    session: Session,
    world: dict[str, Any],
    req: HubRequest,
    task: TaskModel,
    *,
    now: datetime,
    channel_binding: dict[str, str] | None = None,
) -> ClarificationQuestion:
    kwargs: dict[str, Any] = {}
    if channel_binding is not None:
        kwargs["channel_binding"] = channel_binding
    question = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="task",
        task_id=task.task_id,
        prompt="please provide the cost center",
        field_schema={
            "cost_center": {"label": "cc", "type": "string", "required": True}
        },
        now=now,
        **kwargs,
    )
    session.flush()
    return question


def test_task_level_input_answers_pending_question_and_advances_t11(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11ok")
    task = _make_awaiting_clarification_task(session, world, req, key="t11ok", now=now)
    question = _make_task_question(session, world, req, task, now=now)

    resp = provide_task_input(
        session,
        actor=world["actor"],
        request_id=req.request_id,
        question_id=question.question_id,
        expected_revision=question.plan_revision,
        answers={"cost_center": "CC-2044"},
    )

    assert resp["scope"] == "task"
    assert resp["question_id"] == question.question_id
    assert resp["request_id"] == req.request_id
    assert resp["task"] is not None
    assert resp["task"]["task_id"] == task.task_id
    assert resp["task"]["state"] != "awaiting_clarification"
    assert resp["next"] is not None
    assert isinstance(resp["next"]["action"], str)
    assert resp["plan_revision"] == question.plan_revision

    # The response envelope never echoes raw answer values.
    assert "CC-2044" not in json.dumps(resp, default=str)

    session.commit()
    fresh = get_clarification_question(session, question_id=question.question_id)
    assert fresh is not None and fresh.status == "answered"
    assert fresh.result_task_revision == resp["task"]["state_revision"]


def test_task_level_input_replay_is_rejected_409(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11replay")
    task = _make_awaiting_clarification_task(
        session, world, req, key="t11replay", now=now
    )
    question = _make_task_question(session, world, req, task, now=now)
    provide_task_input(
        session,
        actor=world["actor"],
        request_id=req.request_id,
        question_id=question.question_id,
        expected_revision=question.plan_revision,
        answers={"cost_center": "CC-R1"},
    )
    session.commit()

    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req.request_id,
            question_id=question.question_id,
            expected_revision=question.plan_revision,
            answers={"cost_center": "CC-R2"},
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "replay_detected"


def test_task_level_input_question_from_other_request_is_404(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req_a = _make_request(session, world, key="t11xa")
    task_a = _make_awaiting_clarification_task(
        session, world, req_a, key="t11xa", now=now
    )
    question_a = _make_task_question(session, world, req_a, task_a, now=now)

    req_b = _make_request(session, world, key="t11xb")
    task_b = _make_awaiting_clarification_task(
        session, world, req_b, key="t11xb", now=now
    )
    _make_task_question(session, world, req_b, task_b, now=now)

    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req_b.request_id,
            question_id=question_a.question_id,
            expected_revision=question_a.plan_revision,
            answers={"cost_center": "CC-X"},
        )
    assert exc.value.status_code == 404
    assert exc.value.code == "clarification_not_found"


def test_wrong_expected_revision_is_409(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11rev")
    task = _make_awaiting_clarification_task(session, world, req, key="t11rev", now=now)
    question = _make_task_question(session, world, req, task, now=now)

    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req.request_id,
            question_id=question.question_id,
            expected_revision=question.plan_revision + 5,
            answers={"cost_center": "CC-V"},
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "clarification_revision_mismatch"


def test_cross_company_actor_cannot_resolve_request_404(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11peer")
    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor_b"],
            request_id=req.request_id,
            question_id="whatever",
            expected_revision=1,
            answers={"cost_center": "CC-Y"},
        )
    assert exc.value.status_code == 404
    assert exc.value.code == "request_not_found"


def test_missing_question_is_404(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11none")
    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req.request_id,
            question_id="qq_missing",
            expected_revision=1,
            answers={"memo": "hello"},
        )
    assert exc.value.status_code == 404
    assert exc.value.code == "clarification_not_found"


def test_plan_scope_question_is_scope_mismatch_409(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11plan")
    question = create_clarification_question(
        session,
        actor=world["req_p"],
        request_id=req.request_id,
        scope="plan",
        prompt="please provide memo",
        field_schema={"memo": {"label": "memo", "type": "string", "required": True}},
        now=now,
    )
    session.flush()

    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req.request_id,
            question_id=question.question_id,
            expected_revision=question.plan_revision,
            answers={"memo": "hello"},
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "clarification_scope_mismatch"


def test_channel_bound_question_from_hub_token_fails_closed_403(
    session: Session, world: dict[str, Any], now: datetime
) -> None:
    req = _make_request(session, world, key="t11chan")
    task = _make_awaiting_clarification_task(session, world, req, key="t11chan", now=now)
    question = _make_task_question(
        session,
        world,
        req,
        task,
        now=now,
        channel_binding={
            "channel": "rest",
            "channel_identity_ref": "chan_hub_123456",
        },
    )

    with pytest.raises(ApiError) as exc:
        provide_task_input(
            session,
            actor=world["actor"],
            request_id=req.request_id,
            question_id=question.question_id,
            expected_revision=question.plan_revision,
            answers={"cost_center": "CC-Z"},
        )
    assert exc.value.status_code == 403
    assert exc.value.code == "clarification_channel_mismatch"
