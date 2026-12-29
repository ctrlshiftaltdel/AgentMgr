"""Regression tests for P3-2 ClarificationQuestion security guardrails (Issue #194).

Covers all High & Medium findings on ``app/plans/clarifications.py`` against a
real isolated PostgreSQL test database (zero mocking of DB, PDP, or auth source):
* Create requires bound requester (person + principal + employee + company);
* Answer & cancel re-verify ``req.requester_*``, question/request/task bindings,
  and exact ``allowed_fields == field_schema`` equivalence (no schema expansion);
* Task-level clarifications allow only missing ``goal.required_inputs`` fields
  and verify the real JCS hash of raw ``task.payload`` (not cached hash);
* ``_lock_request_then_task`` verifies request-scoped ``BusinessOperationTask``
  linkage and delegates auth-source locking/liveness/concurrent-change checks to
  ``app.tasks.auth_source.load_task_with_locked_auth_source``;
* Plan-level clarifications forbid overwriting ``normalized_input`` or prior
  ``input_versions`` supplements while preserving ``input_hash``;
* Single active pending clarification per request with lock-scoped cleanup of
  TTL-expired and revision-superseded todos (no mutual blocking or dead todos);
* Arbitrary regex ``pattern`` specs are rejected (zero ReDoS surface);
* Audit events and answer summaries remain redacted.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg.errors
import pytest
from sqlalchemy import create_engine, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.plans.clarifications as clarifications_mod
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.governance.policies import payload_hash
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
    system_recovery_principal,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.plans.clarifications import (
    AUDIT_CLARIFICATION_CANCELLED,
    AUDIT_CLARIFICATION_EXPIRED,
    ClarificationError,
    answer_clarification_question,
    cancel_clarification_question,
    create_clarification_question,
    validate_clarification_answers,
    validate_field_schema,
)
from app.plans.models import (
    ClarificationQuestion,
    HubRequest,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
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


def _seed_org(session: Session) -> dict[str, Any]:
    org = make_org(session)
    policy = publish_policy(session, org)
    published = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=(READ_CAP,),
    )
    co_b = Company(name=f"Other Co {uuid.uuid4().hex[:6]}", status="active")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(
        company_id=co_b.id,
        employee_no="OUT-B",
        status="active",
    )
    session.add(outsider_b)
    session.flush()

    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    bystander = resolve_employee_principal(session, employee_id=org.manager.id)
    admin = resolve_employee_principal(session, employee_id=org.admin.id)
    outsider = resolve_employee_principal(session, employee_id=outsider_b.id)
    hub_tok = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    return {
        "org": org,
        "policy": policy,
        "cap": published[READ_CAP],
        "requester": requester,
        "bystander": bystander,
        "admin": admin,
        "outsider": outsider,
        "co_b": co_b,
        "outsider_b": outsider_b,
        "hub_tok": hub_tok,
    }


def _create_request(
    session: Session,
    world: dict[str, Any],
    *,
    key: str | None = None,
    normalized_input: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> HubRequest:
    reg = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=world["requester"].principal_id,
        requester_employee_id=world["requester"].employee_id,
        source="hub_rest",
        idempotency_key=key or f"idem_req_{uuid.uuid4().hex[:12]}",
        normalized_input=normalized_input or {"summary": "archive invoice", "amount": "100.00"},
        source_token_id=world["hub_tok"].token_id,
        now=now,
    )
    session.commit()
    return reg.request


def _create_task_for_request(
    session: Session,
    world: dict[str, Any],
    req: HubRequest,
    *,
    required_inputs: list[str] | None = None,
    payload: dict[str, Any] | None = None,
    with_auth_source: bool = True,
    now: datetime | None = None,
) -> Task:
    ts = now or datetime.now(UTC)
    req_inputs = required_inputs if required_inputs is not None else ["cost_center", "project_code"]
    task_payload = payload if payload is not None else {"project_code": "PRJ-INIT"}
    op_res = register_or_resolve_business_operation(
        session,
        company_id=world["org"].company.id,
        service_id=world["cap"].service_id,
        business_domain="expense",
        action="read",
        business_content={"doc_id": f"doc_{uuid.uuid4().hex[:8]}"},
        first_request_id=req.id,
        now=ts,
    )
    auth_source = (
        {
            "source_kind": "hub_token",
            "company_id": world["org"].company.id,
            "employee_id": world["requester"].employee_id,
            "token_id": world["hub_tok"].token_id,
            "audience": "hub",
            "scopes": ["hub.read", "hub.write"],
        }
        if with_auth_source
        else None
    )
    task = submit_task(
        session,
        requester=world["requester"],
        owner=world["requester"],
        executor=world["requester"],
        approver=resolve_employee_principal(session, employee_id=world["org"].finance.id),
        idempotency_key=f"idem_clar_{uuid.uuid4().hex[:12]}",
        goal=task_goal(
            summary=f"Clarify {uuid.uuid4().hex[:8]}",
            required_inputs=req_inputs,
        ),
        resource_scope=gov_scope(
            "undetermined",
            resource_ids=(),
            classifications=(),
        ),
        requested_capabilities=[READ_CAP],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="advisory",
        payload=task_payload,
        provided_inputs=req_inputs,
        request_record_id=req.id,
        business_operation_id=op_res.operation.id,
        call_role="preview",
        auth_source=auth_source,
        now=ts,
    )
    assert task.state == "awaiting_clarification"
    session.commit()
    return task


def _simple_schema(field_name: str = "cost_center", *, label: str = "Cost Center") -> dict[str, Any]:
    return {
        field_name: {
            "label": label,
            "type": "string",
            "required": True,
            "max_length": 64,
        }
    }


def test_create_requires_exact_bound_person_requester(session: Session) -> None:
    world = _seed_org(session)
    req = _create_request(session, world)

    # Same-company bystander and sysadmin must NOT create questions for someone else.
    for other_actor in (world["bystander"], world["admin"]):
        with pytest.raises(ClarificationError) as exc:
            create_clarification_question(
                session,
                actor=other_actor,
                request_id=req.request_id,
                scope="plan",
                prompt="Need cost center",
                field_schema=_simple_schema(),
            )
        assert exc.value.reason_code == "clarification_actor_invalid"

    # Cross-company employee rejected.
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["outsider"],
            request_id=req.request_id,
            scope="plan",
            prompt="Need cost center",
            field_schema=_simple_schema(),
        )
    assert exc.value.reason_code == "clarification_company_mismatch"

    # Service principal rejected.
    svc_actor = system_recovery_principal(world["org"].company.id)
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=svc_actor,
            request_id=req.request_id,
            scope="plan",
            prompt="Need cost center",
            field_schema=_simple_schema(),
        )
    assert exc.value.reason_code == "clarification_actor_invalid"

    # Spoofed principal_id mismatched with employee_id rejected.
    spoofed = GovernancePrincipal(
        principal_id="prin_999999",
        principal_type="person",
        employee_id=world["requester"].employee_id,
        service_identity_id=None,
        company_id=world["org"].company.id,
        role_ids=world["requester"].role_ids,
        account_status="active",
        identity_assurance="verified_session",
    )
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=spoofed,
            request_id=req.request_id,
            scope="plan",
            prompt="Need cost center",
            field_schema=_simple_schema(),
        )
    assert exc.value.reason_code == "clarification_actor_invalid"

    # Bound requester succeeds.
    q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Need cost center",
        field_schema=_simple_schema(),
    )
    session.commit()
    assert q.status == "pending"

    # Cancel also rejects non-requester same-company actor and service principal.
    with pytest.raises(ClarificationError) as exc:
        cancel_clarification_question(
            session, question_id=q.question_id, actor=world["bystander"]
        )
    assert exc.value.reason_code == "clarification_actor_invalid"
    with pytest.raises(ClarificationError) as exc:
        cancel_clarification_question(
            session, question_id=q.question_id, actor=svc_actor
        )
    assert exc.value.reason_code == "clarification_actor_invalid"

    # Disabling requester employee blocks answer under lock.
    emp = session.get(Employee, world["requester"].employee_id)
    assert emp is not None
    emp.status = "inactive"
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100"},
        )
    assert exc.value.reason_code == "clarification_actor_invalid"


def test_answer_rechecks_request_requester_and_schema_equivalence(session: Session) -> None:
    world = _seed_org(session)
    req = _create_request(session, world)
    q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Need cost center",
        field_schema=_simple_schema("cost_center"),
        channel_binding={"channel": "web", "channel_identity_ref": "chan_hub_1"},
    )
    session.commit()

    # Channel mismatch rejected.
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100"},
            channel="mcp",
        )
    assert exc.value.reason_code == "clarification_channel_mismatch"

    # Schema expansion: field_schema has extra field not in allowed_fields.
    q_row = session.get(ClarificationQuestion, q.id)
    assert q_row is not None
    orig_schema = dict(q_row.field_schema)
    orig_allowed = list(q_row.allowed_fields)
    q_row.field_schema = {**orig_schema, **_simple_schema("extra_field", label="Extra")}
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100", "extra_field": "evil"},
            channel="web",
            expected_channel_identity_ref="chan_hub_1",
        )
    assert exc.value.reason_code == "clarification_invalid_schema"

    # allowed_fields mismatch (extra entry) rejected.
    q_row.field_schema = orig_schema
    q_row.allowed_fields = [*orig_allowed, "extra_field"]
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100"},
            channel="web",
            expected_channel_identity_ref="chan_hub_1",
        )
    assert exc.value.reason_code == "clarification_invalid_schema"

    # Duplicate allowed_fields entry rejected.
    q_row.allowed_fields = ["cost_center", "cost_center"]
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100"},
            channel="web",
            expected_channel_identity_ref="chan_hub_1",
        )
    assert exc.value.reason_code == "clarification_invalid_schema"

    # Restore whitelist; verify DB immutability trigger rejects mutating req.requester_principal_id.
    q_row.allowed_fields = orig_allowed
    session.commit()
    with pytest.raises(IntegrityError) as db_exc:
        with session.begin_nested():
            session.execute(
                update(HubRequest)
                .where(HubRequest.id == req.id)
                .values(requester_principal_id=world["bystander"].principal_id)
            )
    assert isinstance(db_exc.value.orig, psycopg.errors.RestrictViolation)
    assert "immutable" in str(db_exc.value.orig).lower()

    # Tamper question requester binding -> rejected after lock for both original requester and mismatched actor.
    q_row.requester_employee_id = world["bystander"].employee_id
    q_row.requester_principal_id = world["bystander"].principal_id
    session.commit()
    for candidate_actor in (world["requester"], world["bystander"]):
        with pytest.raises(ClarificationError) as exc:
            answer_clarification_question(
                session,
                question_id=q.question_id,
                actor=candidate_actor,
                answers={"cost_center": "CC-100"},
                channel="web",
                expected_channel_identity_ref="chan_hub_1",
            )
        assert exc.value.reason_code == "clarification_actor_invalid"
        if candidate_actor is world["bystander"]:
            assert "does not match request requester" in str(exc.value)


def test_task_scope_required_inputs_fill_missing_and_raw_payload_hash(
    session: Session,
) -> None:
    world = _seed_org(session)
    now = datetime.now(UTC)
    req = _create_request(session, world, now=now)
    task = _create_task_for_request(
        session,
        world,
        req,
        required_inputs=["cost_center", "project_code"],
        payload={"project_code": "PRJ-INIT", "arguments": {"nested_val": "keep"}},
        now=now,
    )

    # Field outside goal.required_inputs rejected on create.
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req.request_id,
            scope="task",
            task_id=task.task_id,
            prompt="Extra field",
            field_schema=_simple_schema("notes", label="Notes"),
            now=now,
        )
    assert exc.value.reason_code == "clarification_invalid_field"

    # Already-populated required_inputs field rejected on create.
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req.request_id,
            scope="task",
            task_id=task.task_id,
            prompt="Overwrite project_code",
            field_schema=_simple_schema("project_code", label="Project Code"),
            now=now,
        )
    assert exc.value.reason_code == "clarification_payload_overwrite_forbidden"

    # Valid question for missing required input succeeds.
    q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="task",
        task_id=task.task_id,
        prompt="Provide cost center",
        field_schema=_simple_schema("cost_center"),
        now=now,
    )
    session.commit()

    # Tamper raw task.payload WITHOUT changing cached task.payload_hash!
    task_row = session.get(Task, task.id)
    assert task_row is not None
    orig_payload = dict(task_row.payload)
    assert task_row.payload_hash == payload_hash(orig_payload)
    task_row.payload = {**orig_payload, "tampered": True}
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100"},
            expected_task_payload_hash=q.task_payload_hash,
            now=now + timedelta(seconds=5),
        )
    assert exc.value.reason_code == "clarification_revision_mismatch"

    # Restore real payload; expand BOTH field_schema & allowed_fields in DB outside required_inputs.
    task_row.payload = orig_payload
    q_row = session.get(ClarificationQuestion, q.id)
    assert q_row is not None
    orig_schema = dict(q_row.field_schema)
    orig_allowed = list(q_row.allowed_fields)
    q_row.field_schema = {**orig_schema, **_simple_schema("extra_note", label="Extra Note")}
    q_row.allowed_fields = sorted(q_row.field_schema.keys())
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-100", "extra_note": "sneaky"},
            now=now + timedelta(seconds=5),
        )
    assert exc.value.reason_code == "clarification_invalid_field"

    # Restore valid question; valid answer fills missing field only and leaves plan_revision unchanged.
    q_row.field_schema = orig_schema
    q_row.allowed_fields = orig_allowed
    session.commit()
    res = answer_clarification_question(
        session,
        question_id=q.question_id,
        actor=world["requester"],
        answers={"cost_center": "CC-100"},
        expected_task_revision=task.state_revision,
        expected_task_payload_hash=q.task_payload_hash,
        now=now + timedelta(seconds=5),
    )
    session.commit()
    assert res.scope == "task"
    assert res.dag_activated is False
    assert res.plan_revision == 1
    assert res.input_revision == 1
    assert res.task is not None
    assert res.task.payload["cost_center"] == "CC-100"
    assert res.task.payload["project_code"] == "PRJ-INIT"
    assert res.task.payload["arguments"] == {"nested_val": "keep"}
    assert res.question.status == "answered"
    assert res.question.result_task_revision == res.task.state_revision
    assert res.question.result_plan_revision is None
    assert res.question.result_input_revision is None

    # No raw answer value leaks into audit events or answer_summary.
    audits = list(session.scalars(select(AuditEvent)))
    assert "CC-100" not in json.dumps([ev.details or {} for ev in audits])
    assert "CC-100" not in json.dumps(res.question.answer_summary or {})


def test_task_linkage_and_auth_source_liveness_and_concurrent_change(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _seed_org(session)
    now = datetime.now(UTC)
    req_a = _create_request(session, world, now=now)
    req_b = _create_request(session, world, now=now)
    task_a = _create_task_for_request(session, world, req_a, now=now)

    # Task linked to req_a must NOT be usable from req_b (no grab-latest-link bypass).
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req_b.request_id,
            scope="task",
            task_id=task_a.task_id,
            prompt="Cross-request task hijack",
            field_schema=_simple_schema("cost_center"),
            now=now,
        )
    assert exc.value.reason_code == "clarification_task_link_missing"

    # Task with NO BusinessOperationTask linkage is rejected too.
    unlinked_task = submit_task(
        session,
        requester=world["requester"],
        owner=world["requester"],
        executor=world["requester"],
        approver=resolve_employee_principal(session, employee_id=world["org"].finance.id),
        idempotency_key=f"idem_unlinked_{uuid.uuid4().hex[:12]}",
        goal=task_goal(
            summary=f"Unlinked {uuid.uuid4().hex[:8]}",
            required_inputs=["cost_center"],
        ),
        resource_scope=gov_scope(
            "undetermined",
            resource_ids=(),
            classifications=(),
        ),
        requested_capabilities=[READ_CAP],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="advisory",
        payload={},
        provided_inputs=["cost_center"],
        now=now,
    )
    assert unlinked_task.state == "awaiting_clarification"
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req_b.request_id,
            scope="task",
            task_id=unlinked_task.task_id,
            prompt="Unlinked task",
            field_schema=_simple_schema("cost_center"),
            now=now,
        )
    assert exc.value.reason_code == "clarification_task_link_missing"

    # Create valid question on req_a/task_a.
    q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req_a.request_id,
        scope="task",
        task_id=task_a.task_id,
        prompt="Cost center",
        field_schema=_simple_schema("cost_center"),
        now=now,
    )
    session.commit()

    # Concurrent auth_source change detected by load_task_with_locked_auth_source.
    orig_loader = clarifications_mod.load_task_with_locked_auth_source

    def _simulate_concurrent_auth_change(sess: Session, **kwargs: Any) -> Task:
        from app.tasks.errors import TaskError

        raise TaskError(
            "identity_unverified",
            "task authorization source changed concurrently",
            context={"reason": "auth_source_changed_concurrently"},
        )

    monkeypatch.setattr(
        clarifications_mod,
        "load_task_with_locked_auth_source",
        _simulate_concurrent_auth_change,
    )
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-200"},
            now=now + timedelta(seconds=5),
        )
    assert exc.value.reason_code == "clarification_actor_invalid"
    assert exc.value.context.get("reason") == "auth_source_changed_concurrently"

    monkeypatch.setattr(
        clarifications_mod, "load_task_with_locked_auth_source", orig_loader
    )

    # Revoking the bound HubToken fails closed via load_task_with_locked_auth_source.
    revoke_token(
        session,
        principal=Principal(
            employee_id=world["org"].admin.id, company_id=world["org"].company.id
        ),
        token_id=world["hub_tok"].token_id,
        reason="revoked",
        now=now + timedelta(seconds=6),
    )
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "CC-200"},
            now=now + timedelta(seconds=10),
        )
    assert exc.value.reason_code == "clarification_actor_invalid"
    assert exc.value.context.get("reason") == "token_revoked"


def test_plan_level_forbids_overwriting_existing_or_supplemental_inputs(
    session: Session,
) -> None:
    world = _seed_org(session)
    now = datetime.now(UTC)
    req = _create_request(
        session,
        world,
        normalized_input={"vendor": "Acme", "arguments": {"currency": "USD"}},
        now=now,
    )
    orig_input_hash = req.input_hash

    # Cannot create plan question overwriting top-level or nested normalized_input.
    for field_name in ("vendor", "currency"):
        with pytest.raises(ClarificationError) as exc:
            create_clarification_question(
                session,
                actor=world["requester"],
                request_id=req.request_id,
                scope="plan",
                prompt=f"Overwrite {field_name}",
                field_schema=_simple_schema(field_name, label=field_name),
                now=now,
            )
        assert exc.value.reason_code == "clarification_payload_overwrite_forbidden"

    # Q1 fills missing cost_center.
    q1 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Cost center",
        field_schema=_simple_schema("cost_center"),
        now=now,
    )
    session.commit()
    r1 = answer_clarification_question(
        session,
        question_id=q1.question_id,
        actor=world["requester"],
        answers={"cost_center": "CC-100"},
        now=now + timedelta(seconds=5),
    )
    session.commit()
    assert r1.input_revision == 2
    assert r1.plan_revision == 2
    assert r1.dag_activated is False
    assert r1.request.input_hash == orig_input_hash
    assert r1.request.normalized_input == {"vendor": "Acme", "arguments": {"currency": "USD"}}
    assert r1.request.status == "accepted"

    # Cannot overwrite previously supplied supplemental field cost_center.
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req.request_id,
            scope="plan",
            prompt="Overwrite cost_center",
            field_schema=_simple_schema("cost_center"),
            now=now + timedelta(seconds=10),
        )
    assert exc.value.reason_code == "clarification_payload_overwrite_forbidden"

    # Answering a new missing field succeeds and appends a second immutable version entry.
    q2 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Project code",
        field_schema=_simple_schema("project_code", label="Project Code"),
        now=now + timedelta(seconds=10),
    )
    session.commit()
    # Even if DB schema is expanded to include prior cost_center, answer rejects overwrite.
    q2_row = session.get(ClarificationQuestion, q2.id)
    assert q2_row is not None
    orig_schema = dict(q2_row.field_schema)
    orig_allowed = list(q2_row.allowed_fields)
    q2_row.field_schema = {**orig_schema, **_simple_schema("cost_center")}
    q2_row.allowed_fields = sorted(q2_row.field_schema.keys())
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q2.question_id,
            actor=world["requester"],
            answers={"project_code": "PRJ-2", "cost_center": "CC-999"},
            now=now + timedelta(seconds=15),
        )
    assert exc.value.reason_code == "clarification_payload_overwrite_forbidden"

    # Restore valid q2 and answer -> succeeds cleanly.
    q2_row.field_schema = orig_schema
    q2_row.allowed_fields = orig_allowed
    session.commit()
    r2 = answer_clarification_question(
        session,
        question_id=q2.question_id,
        actor=world["requester"],
        answers={"project_code": "PRJ-2"},
        now=now + timedelta(seconds=15),
    )
    session.commit()
    assert r2.input_revision == 3
    assert r2.plan_revision == 3
    assert r2.request.input_hash == orig_input_hash
    assert len(r2.request.input_versions) == 2
    assert r2.request.input_versions[0]["answers"] == {"cost_center": "CC-100"}
    assert r2.request.input_versions[1]["answers"] == {"project_code": "PRJ-2"}


def test_single_pending_and_stale_ttl_or_revision_cleanup(session: Session) -> None:
    world = _seed_org(session)
    now = datetime.now(UTC)
    req = _create_request(session, world, now=now)

    q1 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="First pending",
        field_schema=_simple_schema("cost_center"),
        ttl_seconds=60,
        now=now,
    )
    session.commit()

    # Second pending question while q1 is active is rejected (no mutual blocking).
    with pytest.raises(ClarificationError) as exc:
        create_clarification_question(
            session,
            actor=world["requester"],
            request_id=req.request_id,
            scope="plan",
            prompt="Duplicate pending",
            field_schema=_simple_schema("project_code", label="Project Code"),
            ttl_seconds=60,
            now=now + timedelta(seconds=10),
        )
    assert exc.value.reason_code == "clarification_pending_exists"

    # After q1 expires, creating q_bump expires q1; answering q_bump legitimately
    # advances input_revision and plan_revision to 2 before creating q2.
    q_bump = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Replacement after expiry",
        field_schema=_simple_schema("bump_field", label="Bump Field"),
        ttl_seconds=120,
        now=now + timedelta(seconds=61),
    )
    session.commit()
    session.expire_all()
    q1_reloaded = session.get(ClarificationQuestion, q1.id)
    assert q1_reloaded is not None and q1_reloaded.status == "expired"
    assert q_bump.status == "pending"

    r_bump = answer_clarification_question(
        session,
        question_id=q_bump.question_id,
        actor=world["requester"],
        answers={"bump_field": "v1"},
        now=now + timedelta(seconds=62),
    )
    session.commit()
    assert r_bump.input_revision == 2
    assert r_bump.plan_revision == 2

    q2 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Current revision question",
        field_schema=_simple_schema("cost_center"),
        ttl_seconds=120,
        now=now + timedelta(seconds=63),
    )
    session.commit()
    assert q2.status == "pending"
    assert q2.plan_revision == 2

    # Legacy/DB-injected superseded-revision and expired pending rows are cleaned up and never block q2.
    stale_rev_q = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=1,
        prompt="Stale revision todo",
        field_schema=_simple_schema("dept_code", label="Dept"),
        allowed_fields=["dept_code"],
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        created_at=now,
        updated_at=now,
    )
    expired_sibling_q = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=2,
        prompt="Already expired sibling",
        field_schema=_simple_schema("region_code", label="Region"),
        allowed_fields=["region_code"],
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(seconds=65),
        created_at=now,
        updated_at=now,
    )
    session.add_all([stale_rev_q, expired_sibling_q])
    session.commit()

    # Answering q2 succeeds and cleans up both stale_rev_q (cancelled) and expired_sibling_q (expired).
    r2 = answer_clarification_question(
        session,
        question_id=q2.question_id,
        actor=world["requester"],
        answers={"cost_center": "CC-300"},
        now=now + timedelta(seconds=70),
    )
    session.commit()
    session.expire_all()
    stale_reloaded = session.get(ClarificationQuestion, stale_rev_q.id)
    exp_sib_reloaded = session.get(ClarificationQuestion, expired_sibling_q.id)
    assert stale_reloaded is not None and stale_reloaded.status == "cancelled"
    assert exp_sib_reloaded is not None and exp_sib_reloaded.status == "expired"
    assert r2.request.status == "accepted"

    # A live unexpired sibling blocks answering until cancelled or expired.
    q_live_a = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Live A",
        field_schema=_simple_schema("live_a", label="Live A"),
        ttl_seconds=300,
        now=now + timedelta(seconds=72),
    )
    q_live_b = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=r2.plan_revision,
        prompt="Live B",
        field_schema=_simple_schema("live_b", label="Live B"),
        allowed_fields=["live_b"],
        status="pending",
        issued_at=now + timedelta(seconds=72),
        expires_at=now + timedelta(seconds=372),
        created_at=now + timedelta(seconds=72),
        updated_at=now + timedelta(seconds=72),
    )
    session.add(q_live_b)
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q_live_a.question_id,
            actor=world["requester"],
            answers={"live_a": "x"},
            now=now + timedelta(seconds=75),
        )
    assert exc.value.reason_code == "clarification_pending_exists"
    cancel_clarification_question(
        session,
        question_id=q_live_b.question_id,
        actor=world["requester"],
        now=now + timedelta(seconds=76),
    )
    cancel_clarification_question(
        session,
        question_id=q_live_a.question_id,
        actor=world["requester"],
        now=now + timedelta(seconds=77),
    )
    session.commit()

    # Verify answering a superseded-revision question directly cancels it and raises revision mismatch.
    old_q = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=1,
        prompt="Old revision question",
        field_schema=_simple_schema("note_code", label="Note Code"),
        allowed_fields=["note_code"],
        status="pending",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        created_at=now,
        updated_at=now,
    )
    session.add(old_q)
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=old_q.question_id,
            actor=world["requester"],
            answers={"note_code": "N1"},
            now=now + timedelta(seconds=80),
        )
    assert exc.value.reason_code == "clarification_revision_mismatch"
    session.commit()
    session.expire_all()
    assert session.get(ClarificationQuestion, old_q.id).status == "cancelled"  # type: ignore[union-attr]

    # Cancelling an already-expired question marks it expired and raises clarification_expired.
    exp_q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Will expire",
        field_schema=_simple_schema("note_code", label="Note Code"),
        ttl_seconds=60,
        now=now + timedelta(seconds=90),
    )
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        cancel_clarification_question(
            session,
            question_id=exp_q.question_id,
            actor=world["requester"],
            now=now + timedelta(seconds=160),
        )
    assert exc.value.reason_code == "clarification_expired"
    session.commit()
    session.expire_all()
    assert session.get(ClarificationQuestion, exp_q.id).status == "expired"  # type: ignore[union-attr]

    actions = {ev.action for ev in session.scalars(select(AuditEvent))}
    assert AUDIT_CLARIFICATION_EXPIRED in actions
    assert AUDIT_CLARIFICATION_CANCELLED in actions


def test_custom_regex_patterns_are_rejected_without_redos(session: Session) -> None:
    world = _seed_org(session)
    req = _create_request(session, world)

    for bad_pat in ("(a+)+$", "^[a-z]+$"):
        schema_with_pattern = {
            "cost_center": {
                "label": "Cost Center",
                "type": "string",
                "required": True,
                "pattern": bad_pat,
            }
        }
        with pytest.raises(ClarificationError) as exc:
            validate_field_schema(schema_with_pattern)
        assert exc.value.reason_code == "clarification_invalid_schema"

        with pytest.raises(ClarificationError) as exc:
            create_clarification_question(
                session,
                actor=world["requester"],
                request_id=req.request_id,
                scope="plan",
                prompt="Pattern test",
                field_schema=schema_with_pattern,
            )
        assert exc.value.reason_code == "clarification_invalid_schema"

        # Direct call to validate_clarification_answers must reject immediately without re.fullmatch.
        with pytest.raises(ClarificationError) as exc:
            validate_clarification_answers(
                schema_with_pattern,
                {"cost_center": "a" * 40 + "!"},
            )
        assert exc.value.reason_code == "clarification_invalid_schema"

    # DB-tampered question with ReDoS pattern is also rejected immediately on answer.
    q = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        prompt="Normal question",
        field_schema=_simple_schema("cost_center"),
    )
    session.commit()
    q_row = session.get(ClarificationQuestion, q.id)
    assert q_row is not None
    q_row.field_schema = {
        "cost_center": {
            "label": "Cost Center",
            "type": "string",
            "required": True,
            "max_length": 64,
            "pattern": "(a+)+$",
        }
    }
    session.commit()
    with pytest.raises(ClarificationError) as exc:
        answer_clarification_question(
            session,
            question_id=q.question_id,
            actor=world["requester"],
            answers={"cost_center": "a" * 40 + "!"},
        )
    assert exc.value.reason_code == "clarification_invalid_schema"


def _assert_requests_update_rejected(
    session: Session,
    *,
    request_db_id: int,
    values: dict[str, Any],
    match: str | None = None,
) -> None:
    with pytest.raises(IntegrityError) as db_exc:
        with session.begin_nested():
            session.execute(
                update(HubRequest)
                .where(HubRequest.id == request_db_id)
                .values(**values)
            )
    assert isinstance(db_exc.value.orig, psycopg.errors.RestrictViolation)
    if match is not None:
        assert match.lower() in str(db_exc.value.orig).lower()


def test_requests_guard_enforces_versioning_history_and_immutability(
    session: Session,
) -> None:
    world = _seed_org(session)
    now = datetime.now(UTC)
    req = _create_request(session, world, now=now)
    other_plan_req = _create_request(session, world, now=now)
    other_req = _create_request(session, world, now=now)
    task_other = _create_task_for_request(session, world, other_req, now=now)

    # First round via real service advances both revisions 1 -> 2 and records entry 0.
    q1 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        step_id="step_prepare",
        prompt="Cost center",
        field_schema=_simple_schema("cost_center"),
        now=now,
    )
    session.commit()
    r1 = answer_clarification_question(
        session,
        question_id=q1.question_id,
        actor=world["requester"],
        answers={"cost_center": "CC-100"},
        now=now + timedelta(seconds=5),
    )
    session.commit()
    assert r1.input_revision == 2
    assert r1.plan_revision == 2
    entry_0 = dict(r1.request.input_versions[0])
    orig_input_hash = r1.request.input_hash
    orig_normalized = dict(r1.request.normalized_input)
    orig_idem_key = r1.request.idempotency_key
    orig_source = r1.request.source

    # Status / updated_at only updates keep original 0019 mutability semantics.
    session.execute(
        update(HubRequest)
        .where(HubRequest.id == req.id)
        .values(status="in_progress", updated_at=now + timedelta(seconds=6))
    )
    session.commit()
    session.execute(
        update(HubRequest)
        .where(HubRequest.id == req.id)
        .values(status="accepted", updated_at=now + timedelta(seconds=7))
    )
    session.commit()

    # Pending plan question q2 on current revision 2 and a task-scoped question on other_req.
    q2 = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=req.request_id,
        scope="plan",
        step_id="step_review",
        prompt="Project code",
        field_schema=_simple_schema("project_code", label="Project Code"),
        now=now + timedelta(seconds=10),
    )
    q_other_plan = create_clarification_question(
        session,
        actor=world["requester"],
        request_id=other_plan_req.request_id,
        scope="plan",
        prompt="Other request question",
        field_schema=_simple_schema("other_note", label="Other Note"),
        now=now + timedelta(seconds=10),
    )
    q_task = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=other_req.company_id,
        request_id=other_req.id,
        requester_principal_id=other_req.requester_principal_id,
        requester_employee_id=other_req.requester_employee_id,
        scope="task",
        plan_revision=1,
        task_id=task_other.task_id,
        task_state_revision=task_other.state_revision,
        task_payload_hash=task_other.payload_hash,
        prompt="Task scope question",
        field_schema=_simple_schema("cost_center"),
        allowed_fields=["cost_center"],
        status="pending",
        issued_at=now + timedelta(seconds=10),
        expires_at=now + timedelta(seconds=610),
        created_at=now + timedelta(seconds=10),
        updated_at=now + timedelta(seconds=10),
    )
    q_cancelled = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=2,
        prompt="Cancelled question",
        field_schema=_simple_schema("cancel_note", label="Cancel Note"),
        allowed_fields=["cancel_note"],
        status="cancelled",
        issued_at=now + timedelta(seconds=10),
        expires_at=now + timedelta(seconds=610),
        created_at=now + timedelta(seconds=10),
        updated_at=now + timedelta(seconds=10),
    )
    session.add_all([q_task, q_cancelled])
    session.commit()

    valid_dt = (now + timedelta(seconds=15)).replace(microsecond=0)
    valid_ts = valid_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    valid_answers = {"project_code": "PRJ-2"}
    valid_answer_hash = payload_hash(valid_answers)
    valid_summary = {
        "fields": ["project_code"],
        "field_count": 1,
        "field_types": {"project_code": "string"},
        "answer_hash": valid_answer_hash,
        "redacted": True,
    }
    q_expired = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=2,
        prompt="Expired question",
        field_schema=_simple_schema("project_code", label="Project Code"),
        allowed_fields=["project_code"],
        status="expired",
        issued_at=valid_dt - timedelta(seconds=5),
        expires_at=valid_dt - timedelta(seconds=1),
        created_at=valid_dt - timedelta(seconds=5),
        updated_at=valid_dt - timedelta(seconds=1),
    )
    q_answered_late = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=2,
        step_id="step_review",
        prompt="Answered at expiry",
        field_schema=_simple_schema("project_code", label="Project Code"),
        allowed_fields=["project_code"],
        status="answered",
        issued_at=valid_dt - timedelta(seconds=5),
        expires_at=valid_dt,
        answered_by_principal_id=world["requester"].principal_id,
        answered_at=valid_dt,
        answer_summary=valid_summary,
        answer_hash=valid_answer_hash,
        result_input_revision=3,
        result_plan_revision=3,
        result_task_revision=None,
        created_at=valid_dt - timedelta(seconds=5),
        updated_at=valid_dt,
    )
    q_answered_mismatch = ClarificationQuestion(
        question_id=f"clarq_{uuid.uuid4().hex[:24]}",
        company_id=req.company_id,
        request_id=req.id,
        requester_principal_id=req.requester_principal_id,
        requester_employee_id=req.requester_employee_id,
        scope="plan",
        plan_revision=2,
        step_id="step_review",
        prompt="Answered record for mismatch checks",
        field_schema=_simple_schema("project_code", label="Project Code"),
        allowed_fields=["project_code"],
        status="answered",
        issued_at=valid_dt - timedelta(seconds=5),
        expires_at=valid_dt + timedelta(seconds=600),
        answered_by_principal_id=world["requester"].principal_id,
        answered_at=valid_dt,
        answer_summary=valid_summary,
        answer_hash=valid_answer_hash,
        result_input_revision=3,
        result_plan_revision=3,
        result_task_revision=None,
        created_at=valid_dt - timedelta(seconds=5),
        updated_at=valid_dt,
    )
    session.add_all([q_expired, q_answered_late, q_answered_mismatch])
    session.commit()

    valid_entry_2: dict[str, Any] = {
        "input_revision": 3,
        "plan_revision": 3,
        "question_id": q2.question_id,
        "step_id": "step_review",
        "answers": valid_answers,
        "answer_hash": valid_answer_hash,
        "answered_by_principal_id": world["requester"].principal_id,
        "answered_at": valid_ts,
        "dag_activation_blocked": True,
    }

    # 1. Version column tampering / uncoupled updates.
    _assert_requests_update_rejected(
        session, request_db_id=req.id, values={"plan_revision": 3}
    )
    _assert_requests_update_rejected(
        session, request_db_id=req.id, values={"input_revision": 3}
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={"input_versions": [entry_0, valid_entry_2]},
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 4,
            "plan_revision": 4,
            "input_versions": [
                entry_0,
                {**valid_entry_2, "input_revision": 4, "plan_revision": 4},
            ],
        },
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 1,
            "plan_revision": 1,
            "input_versions": [],
        },
    )

    # 2. History tampering (append > 1, mutate prior entry, truncate, replay q1).
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [entry_0, valid_entry_2, {**valid_entry_2}],
        },
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [
                {**entry_0, "answers": {"cost_center": "TAMPERED"}},
                valid_entry_2,
            ],
        },
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [valid_entry_2],
        },
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [
                entry_0,
                {**valid_entry_2, "question_id": q1.question_id, "step_id": q1.step_id},
            ],
        },
    )

    # 3. Canonical version_entry and question binding violations.
    bad_entries: list[tuple[dict[str, Any], str]] = [
        ({**valid_entry_2, "dag_activation_blocked": False}, "dag_activation_blocked"),
        ({**valid_entry_2, "dag_activation_blocked": "true"}, "dag_activation_blocked"),
        ({**valid_entry_2, "bypass": True}, "exact canonical keys"),
        (
            {k: v for k, v in valid_entry_2.items() if k != "step_id"},
            "exact canonical keys",
        ),
        ({**valid_entry_2, "input_revision": 2}, "entry input_revision"),
        ({**valid_entry_2, "plan_revision": "3"}, "entry plan_revision"),
        ({**valid_entry_2, "plan_revision": 3.0}, "entry plan_revision"),
        ({**valid_entry_2, "answers": {}}, "non-empty json object"),
        (
            {**valid_entry_2, "answers": {"project_code": "PRJ-2", "extra": "x"}},
            "disallowed field",
        ),
        (
            {
                **valid_entry_2,
                "answered_by_principal_id": world["bystander"].principal_id,
            },
            "bound requester",
        ),
        ({**valid_entry_2, "answer_hash": "not-a-sha256"}, "answer_hash is invalid"),
        ({**valid_entry_2, "answered_at": "2026-99-99T99:99:99Z"}, "not a valid timestamp"),
        (
            {**valid_entry_2, "answered_at": "2026-12-29T11:00:00+08:00"},
            "rfc3339 utc timestamp",
        ),
        ({**valid_entry_2, "step_id": "wrong_step"}, "entry step_id must match"),
        (
            {**valid_entry_2, "question_id": f"clarq_{uuid.uuid4().hex[:24]}"},
            "existing clarification_questions row",
        ),
        (
            {**valid_entry_2, "question_id": q_other_plan.question_id, "step_id": None},
            "different request",
        ),
        (
            valid_entry_2,
            "requires an answered clarification_questions row",
        ),
        (
            {
                **valid_entry_2,
                "question_id": q_cancelled.question_id,
                "step_id": None,
                "answers": {"cancel_note": "x"},
                "answer_hash": payload_hash({"cancel_note": "x"}),
            },
            "requires an answered clarification_questions row",
        ),
        (
            {**valid_entry_2, "question_id": q_expired.question_id, "step_id": None},
            "requires an answered clarification_questions row",
        ),
        (
            {**valid_entry_2, "question_id": q_answered_late.question_id},
            "answered before expiration",
        ),
        (
            {
                **valid_entry_2,
                "question_id": q_answered_mismatch.question_id,
                "answer_hash": "sha256:" + "a" * 64,
            },
            "does not match answered clarification record",
        ),
        (
            {
                **valid_entry_2,
                "question_id": q_answered_mismatch.question_id,
                "answered_at": (valid_dt + timedelta(seconds=1))
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
            },
            "does not match answered clarification record",
        ),
    ]
    for bad_entry, expected_msg in bad_entries:
        _assert_requests_update_rejected(
            session,
            request_db_id=req.id,
            values={
                "input_revision": 3,
                "plan_revision": 3,
                "input_versions": [entry_0, bad_entry],
            },
            match=expected_msg,
        )

    # Task-scoped question on its own request must still be rejected by the plan-scope guard.
    _assert_requests_update_rejected(
        session,
        request_db_id=other_req.id,
        values={
            "input_revision": 2,
            "plan_revision": 2,
            "input_versions": [
                {
                    **valid_entry_2,
                    "input_revision": 2,
                    "plan_revision": 2,
                    "question_id": q_task.question_id,
                    "step_id": None,
                    "answers": {"cost_center": "CC-100"},
                    "answer_hash": payload_hash({"cost_center": "CC-100"}),
                }
            ],
        },
        match="plan-scoped clarification_questions row",
    )

    # Answered question metadata mismatches (result revisions / answered_by) are rejected too.
    mismatch_entry = {**valid_entry_2, "question_id": q_answered_mismatch.question_id}
    q_mismatch_id = q_answered_mismatch.id
    q_mismatch_orig = {
        "result_input_revision": q_answered_mismatch.result_input_revision,
        "result_plan_revision": q_answered_mismatch.result_plan_revision,
        "answered_by_principal_id": q_answered_mismatch.answered_by_principal_id,
    }
    for bad_q_values in (
        {"result_input_revision": 2},
        {"result_plan_revision": 2},
        {"answered_by_principal_id": world["bystander"].principal_id},
    ):
        restore_q_values = {k: q_mismatch_orig[k] for k in bad_q_values}
        session.execute(
            update(ClarificationQuestion)
            .where(ClarificationQuestion.id == q_mismatch_id)
            .values(**bad_q_values)
        )
        session.commit()
        _assert_requests_update_rejected(
            session,
            request_db_id=req.id,
            values={
                "input_revision": 3,
                "plan_revision": 3,
                "input_versions": [entry_0, mismatch_entry],
            },
            match="does not match answered clarification record",
        )
        session.execute(
            update(ClarificationQuestion)
            .where(ClarificationQuestion.id == q_mismatch_id)
            .values(**restore_q_values)
        )
        session.commit()

    # 4. Legacy idempotency and identity columns stay frozen alone and with version bump.
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={"idempotency_key": "idem_tampered"},
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={"input_hash": "0" * 64},
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={"normalized_input": {"tampered": True}},
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={"source": "tampered_source"},
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [entry_0, valid_entry_2],
            "input_hash": "1" * 64,
        },
    )
    _assert_requests_update_rejected(
        session,
        request_db_id=req.id,
        values={
            "input_revision": 3,
            "plan_revision": 3,
            "input_versions": [entry_0, valid_entry_2],
            "requester_principal_id": world["bystander"].principal_id,
        },
    )

    # Real service answer still succeeds cleanly and preserves legacy immutable columns.
    r2 = answer_clarification_question(
        session,
        question_id=q2.question_id,
        actor=world["requester"],
        answers=valid_answers,
        now=now + timedelta(seconds=15),
    )
    session.commit()
    session.expire_all()
    reloaded = session.get(HubRequest, req.id)
    assert reloaded is not None
    assert r2.input_revision == 3
    assert r2.plan_revision == 3
    assert reloaded.input_revision == 3
    assert reloaded.plan_revision == 3
    assert len(reloaded.input_versions) == 2
    assert reloaded.input_versions[0] == entry_0
    assert reloaded.input_versions[1]["question_id"] == q2.question_id
    assert reloaded.input_versions[1]["step_id"] == "step_review"
    assert reloaded.input_versions[1]["dag_activation_blocked"] is True
    assert reloaded.input_hash == orig_input_hash
    assert reloaded.normalized_input == orig_normalized
    assert reloaded.idempotency_key == orig_idem_key
    assert reloaded.source == orig_source
