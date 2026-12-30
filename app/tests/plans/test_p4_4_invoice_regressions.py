"""P4-4 section 5.3 regression battery on the real svc lifecycle (v3).

All request-side operations go through app.api.hub_requests (submit /
provide_input / get / cancel).  Execution-side rejections (dual gate,
terminal handoff immutability) go through the real task engine.  There are
no probes and no skips: a missing contract piece fails the test.

Database tests for the verification lead only (flock + uv run --no-sync +
AJAIMGR_TEST_DB_URL).
"""

from __future__ import annotations

import inspect
import uuid
from collections.abc import Iterator

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api import hub_requests
from app.api.errors import ApiError
from app.api.hub_request_input import provide_task_input
from app.api.hub_service import execute_hub_task
from app.dispatch.registry import scoped_connector_registry
from app.plans.coordinator import summarize_plan_status
from app.plans.dispatch import dispatch_step_task
from app.plans.handoffs import authorize_call, close_handoff
from app.tasks.errors import TaskError
from app.tasks.models import TaskAttempt
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_invoice_support import (
    answer_invoice_clarification,
    answer_via_svc,
    dispatch_finance_step,
    execute_finance_step,
    finance_drafts,
    get_invoice_request,
    open_ambiguity_question,
    request_db_id,
    run_archive_online_handoff,
    submit_invoice_request,
    setup_invoice_world,
)
from app.tests.plans.test_p4_1_flow import (
    _build_hub_actor,
    _hub_goal,
    _pass_dual_gate,
)
from app.tests.plans.test_p4_3_execution import _PLAN_STATE
from app.workflow.models import Notification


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


def _archive_ops(ctx: dict) -> dict:
    return {
        "archive_args": {"path": ctx["directory"]},
        "read_args": {"path": ctx["directory"]},
    }


def _attempt_count(session: Session, task_id: str) -> int:
    return int(
        session.scalar(
            select(func.count(TaskAttempt.id)).where(TaskAttempt.task_id == task_id)
        )
    )


def test_svc_fill_input_negatives_replay_and_acceptance(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(session, world, with_finance=True)
    assert ctx["view"]["status"] == "awaiting_input"
    # The HTTP submit endpoint commits; negative-path rollbacks below must
    # not discard the accepted request itself.
    session.commit()
    question = open_ambiguity_question(session, world, ctx)
    plan_rev = question.plan_revision
    good_answers = {"invoice_file": ctx["files"][0]}

    with pytest.raises(ApiError) as not_found:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id="clar_missing_" + uuid.uuid4().hex[:8],
            expected_revision=plan_rev,
            answers=good_answers,
        )
    assert not_found.value.status_code == 404
    assert not_found.value.code == "clarification_not_found"
    session.rollback()

    with pytest.raises(ApiError) as rev_mismatch:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id=question.question_id,
            expected_revision=plan_rev + 3,
            answers=good_answers,
        )
    assert rev_mismatch.value.status_code == 409
    assert rev_mismatch.value.code == "clarification_revision_mismatch"
    session.rollback()

    other_actor, _token = _build_hub_actor(
        session,
        org=world["org"],
        employee_id=world["org"].manager.id,
        now=world["now"],
    )
    with pytest.raises(ApiError) as cross_user:
        hub_requests.provide_input(
            session,
            actor=other_actor,
            request_id=ctx["request_id"],
            answers=good_answers,
            question_id=question.question_id,
            expected_revision=plan_rev,
            now=world["now"],
        )
    assert cross_user.value.status_code == 403
    assert cross_user.value.code == "forbidden"
    session.rollback()

    with pytest.raises(ApiError) as outside_whitelist:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id=question.question_id,
            expected_revision=plan_rev,
            answers={"invoice_file": ctx["files"][0], "amount": "1.00"},
        )
    assert outside_whitelist.value.status_code == 400
    assert outside_whitelist.value.code == "clarification_invalid_field"
    session.rollback()

    # The server-derived fill question validates values strictly: blank
    # answers fail closed just like non-whitelisted fields.
    with pytest.raises(ApiError) as blank_value:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id=question.question_id,
            expected_revision=plan_rev,
            answers={"invoice_file": "   "},
        )
    assert blank_value.value.status_code == 400
    assert blank_value.value.code == "clarification_invalid_value"
    session.rollback()

    envelope = answer_via_svc(
        session,
        world,
        ctx,
        question_id=question.question_id,
        expected_revision=plan_rev,
        answers=good_answers,
    )
    session.commit()
    assert envelope["scope"] == "plan"
    assert envelope["input_revision"] == 2

    with pytest.raises(ApiError) as replay:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id=question.question_id,
            expected_revision=plan_rev,
            answers=good_answers,
        )
    assert replay.value.status_code == 409


def test_svc_decision_validation_and_abort(session: Session) -> None:
    world = setup_invoice_world(session, finance_published=False)
    ctx = submit_invoice_request(session, world, with_finance=True)
    assert ctx["view"]["status"] == "awaiting_input"
    # The HTTP submit endpoint commits; a negative-path rollback must not
    # discard the accepted request itself.
    session.commit()

    view = get_invoice_request(session, world, ctx)
    pending = view["pending_clarifications"]
    assert len(pending) == 1
    decision_question = pending[0]

    with pytest.raises(ApiError) as invalid_decision:
        answer_via_svc(
            session,
            world,
            ctx,
            question_id=decision_question["question_id"],
            expected_revision=decision_question["plan_revision"],
            answers={"decision": "abort_all"},
        )
    assert invalid_decision.value.status_code == 422
    assert invalid_decision.value.code == "clarification_invalid_schema"
    session.rollback()

    envelope = answer_via_svc(
        session,
        world,
        ctx,
        question_id=decision_question["question_id"],
        expected_revision=decision_question["plan_revision"],
        answers={"decision": "abort"},
    )
    session.commit()
    assert envelope["next"] == "request_cancelled"

    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "cancelled"


def test_finance_dual_gate_blocks_ungated_execution(session: Session) -> None:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(session, world, with_finance=True)
    fill_question = open_ambiguity_question(session, world, ctx)
    assert fill_question.status == "pending"
    answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"

    run_archive_online_handoff(session, world, view, _archive_ops(ctx))
    session.commit()

    policy = world["finance_policy"]
    with scoped_connector_registry(world["finance_registry"]):
        disp = dispatch_step_task(
            session,
            plan_id=view["plan_id"],
            revision=view["revision"],
            step_id="step_draft",
            actor=world["actor"],
            goal=_hub_goal("P4-4 ungated dispatch regression", test_double=True),
            approver=world["approver_p"],
            policy_set_id=policy.policy_set_id,
            policy_version=policy.version,
        )
        ungated = disp.task
        assert ungated.state == "awaiting_approval"
        with pytest.raises(ApiError) as exec_exc:
            execute_hub_task(
                session,
                actor=world["actor"],
                task_id=ungated.task_id,
                registry=world["finance_registry"],
            )
    assert exec_exc.value.status_code == 409
    assert exec_exc.value.code == "task_not_executable"
    assert len(world["finance_adapter"].call_history) == 0

    with scoped_connector_registry(world["finance_registry"]):
        gated = _pass_dual_gate(
            session,
            task=ungated,
            actor=world["actor"],
            approver=world["approver_p"],
            now=world["now"],
        )
    assert gated.state == "queued"
    res = execute_finance_step(session, world, gated)
    session.commit()
    assert res["state"] == "succeeded"
    assert len(world["finance_adapter"].call_history) == 1
    assert len(finance_drafts(world)) == 1


def test_completed_handoff_close_and_reauthorize_rejected(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(session, world, with_finance=True)
    fill_question = open_ambiguity_question(session, world, ctx)
    assert fill_question.status == "pending"
    answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    archive = run_archive_online_handoff(session, world, view, _archive_ops(ctx))
    session.commit()
    handoff = archive["handoff"]
    write_task = archive["write_task"]
    # Reuse the trusted frozen business args the handoff itself used.
    write_args = archive["write_args"]

    with pytest.raises(TaskError) as close_exc:
        close_handoff(
            session,
            actor=world["requester_p"],
            handoff_id=handoff.handoff_id,
        )
    assert close_exc.value.reason_code == "task_terminal_state_immutable"

    with pytest.raises(TaskError) as auth_exc:
        authorize_call(
            session,
            actor=world["requester_p"],
            handoff=handoff,
            phase="write",
            task=write_task,
            call_id=archive["write_call_id"],
            tool_name=archive["write_tool"],
            arguments=write_args,
        )
    assert auth_exc.value.reason_code == "task_invalid_transition"

    assert _attempt_count(session, write_task.task_id) == 1


def test_request_queryable_with_failed_notification(session: Session) -> None:
    world = setup_invoice_world(session, finance_published=False)
    ctx = submit_invoice_request(session, world, with_finance=True)
    assert ctx["view"]["status"] == "awaiting_input"
    # The HTTP submit endpoint commits; a negative-path rollback must not
    # discard the accepted request itself.
    session.commit()

    view = get_invoice_request(session, world, ctx)
    decision_question = view["pending_clarifications"][0]
    envelope = answer_via_svc(
        session,
        world,
        ctx,
        question_id=decision_question["question_id"],
        expected_revision=decision_question["plan_revision"],
        answers={"decision": "continue_subset"},
    )
    session.commit()
    # The kept archive steps still defer the ambiguous file choice: the
    # subset decision is followed by the server fill question.
    assert envelope["next"] == "provide_input"

    fill_question = open_ambiguity_question(session, world, ctx)
    assert fill_question.status == "pending"
    answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()

    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    run_archive_online_handoff(session, world, view, _archive_ops(ctx))
    session.commit()

    notification = Notification(
        recipient_id=world["org"].employee.id,
        channel_type="weixin",
        event_type="plan_status.changed",
        dedup_key="p44-failed-" + uuid.uuid4().hex[:16],
        payload={"request_id": ctx["request_id"]},
        delivery_status="failed",
    )
    session.add(notification)
    session.commit()

    view = get_invoice_request(session, world, ctx)
    assert view["request_id"] == ctx["request_id"]

    summary = summarize_plan_status(
        session,
        actor=world["requester_p"],
        company_id=world["org"].company.id,
        request_id=request_db_id(session, ctx),
        revision=view["revision"],
    )
    assert summary.status == "succeeded"


def test_unified_entry_contract_lock_v3() -> None:
    """Signature-level contract lock v3: required kwargs, no client channel."""

    submit_params = inspect.signature(hub_requests.submit_request).parameters
    assert submit_params["actor"].kind is inspect.Parameter.KEYWORD_ONLY
    assert submit_params["body"].kind is inspect.Parameter.KEYWORD_ONLY

    provide_params = inspect.signature(hub_requests.provide_input).parameters
    for required in ("question_id", "expected_revision"):
        param = provide_params[required]
        assert param.kind is inspect.Parameter.KEYWORD_ONLY
        assert param.default is inspect.Parameter.empty

    cancel_params = inspect.signature(hub_requests.cancel_request).parameters
    assert cancel_params["request_id"].kind is inspect.Parameter.KEYWORD_ONLY

    task_input_params = inspect.signature(provide_task_input).parameters
    for required in ("question_id", "expected_revision"):
        param = task_input_params[required]
        assert param.kind is inspect.Parameter.KEYWORD_ONLY
        assert param.default is inspect.Parameter.empty
    for forbidden in (
        "channel",
        "channel_identity_ref",
        "expected_channel_identity_ref",
        "company_id",
        "employee_id",
    ):
        assert forbidden not in task_input_params
