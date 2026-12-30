"""P4-4 section 5.3 invoice end-to-end flow, driven by the real svc lifecycle.

Every scenario submits through app.api.hub_requests.submit_request,
answers clarifications through provide_input, reads state through
get_request and cancels through cancel_request.  Only the actual step
execution (online handoff phases, dispatch gates, hub task execution) is
driven by the task engine, exactly like the production runtime.

Missing contract pieces must fail these tests against the real
implementation -- there are no probes and no skips.

Database tests for the verification lead only, run under flock with
"uv run --no-sync" against AJAIMGR_TEST_DB_URL.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import uuid

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_requests import submit_request
from app.api.hub_service import execute_hub_task
from app.dispatch.fakes.finance import FakeFinanceScenario
from app.dispatch.registry import scoped_connector_registry
from app.plans.coordinator import summarize_plan_status
from app.tasks.models import Task, TaskAttempt, TaskConfirmation
from app.tasks.service import confirm_task, record_approval
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_invoice_support import (
    answer_invoice_clarification,
    answer_via_svc,
    cancel_invoice_request,
    FINANCE_CONTRACT_ID,
    FINANCE_CONTRACT_VERSION,
    dispatch_finance_step,
    execute_finance_step,
    INVOICE_ARCHIVE_DIR,
    finance_drafts,
    get_invoice_request,
    INVOICE_PAYEE,
    ledger_rows,
    open_ambiguity_question,
    run_archive_online_handoff,
    step_cost_map,
    step_operation_key,
    submit_invoice_request,
    setup_invoice_world,
)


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


def _attempt_count(session: Session, task_id: str) -> int:
    return int(
        session.scalar(
            select(func.count(TaskAttempt.id)).where(TaskAttempt.task_id == task_id)
        )
    )


def _archive_ops(ctx: dict) -> dict:
    return {
        "archive_args": {"path": ctx["directory"]},
        "read_args": {"path": ctx["directory"]},
    }


def _assert_step_contract(view: dict, *, with_finance: bool) -> None:
    """The server-frozen plan must carry the section 5.3 step roles verbatim."""

    steps = {entry["step_id"]: entry for entry in view["steps"]}
    expected = {
        "step_preview": "preview",
        "step_write": "primary_write",
        "step_readback": "verify_readback",
    }
    if with_finance:
        expected["step_draft"] = "primary_write"
        expected["step_draft_read"] = "verify_readback"
    assert set(steps) == set(expected)
    for step_id, role in expected.items():
        assert steps[step_id]["call_role"] == role, (
            step_id + " must freeze call_role=" + role + " for the 5.3 contract"
        )


def _assert_ledger_matches_steps(
    session: Session,
    ctx: dict,
    expected_sequence: list[tuple[str, str]],
) -> None:
    costs = step_cost_map(session, ctx)
    rows = ledger_rows(session, ctx)
    assert [(r[0], r[1]) for r in rows] == expected_sequence
    for step_id, _role, cost_units in rows:
        assert cost_units == costs[step_id]


def test_full_invoice_flow_step_output_file_id_and_finance_readback(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(session, world)
    view = ctx["view"]
    assert view["status"] == "awaiting_input"

    question = open_ambiguity_question(session, world, ctx)
    assert question.status == "pending"
    envelope = answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    assert envelope["scope"] == "plan"
    assert envelope["input_revision"] == 2
    assert envelope["next"] == "get_request"

    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    assert view["revision_state"] == "active"
    _assert_step_contract(view, with_finance=True)

    archive = run_archive_online_handoff(session, world, view, _archive_ops(ctx))
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    assert archive["write_task"].state == "succeeded"
    assert _attempt_count(session, archive["write_task"].task_id) == 1

    view = get_invoice_request(session, world, ctx)
    steps = {entry["step_id"]: entry for entry in view["steps"]}
    write_outputs = steps["step_write"].get("outputs") or []
    assert write_outputs, "step_write must issue a user-visible StepOutput snapshot"
    file_values = write_outputs[0]["values"]
    assert "file_id" in file_values, "file_id must be whitelisted for step_write"
    issued_file_id = file_values["file_id"]

    draft_task = dispatch_finance_step(session, world, view, "step_draft")
    assert draft_task.state == "queued"
    session.commit()
    draft_res = execute_finance_step(session, world, draft_task)
    session.commit()
    assert draft_res["state"] == "succeeded"

    drafts = finance_drafts(world)
    assert len(drafts) == 1
    draft = drafts[0]
    assert draft["invoice_ref"] == ctx["invoice_ref"]
    assert draft["amount"] == ctx["amount"]
    assert draft["currency"] == "CNY"
    assert draft["is_test_double"] is True
    assert draft["invoice_file_id"] == issued_file_id, (
        "the finance double must consume invoice_file_id strictly from the "
        "verified step_write StepOutput snapshot"
    )

    read_task = dispatch_finance_step(
        session, world, view, "step_draft_read", dual_gate=False
    )
    assert read_task.state == "queued"
    session.commit()
    read_res = execute_finance_step(session, world, read_task)
    session.commit()
    assert read_res["state"] == "succeeded"

    _assert_ledger_matches_steps(
        session,
        ctx,
        [
            ("step_preview", "preview"),
            ("step_write", "primary_write"),
            ("step_readback", "verify_readback"),
            ("step_draft", "primary_write"),
            ("step_draft_read", "verify_readback"),
        ],
    )

    summary = summarize_plan_status(
        session,
        actor=world["requester_p"],
        company_id=world["org"].company.id,
        request_id=_request_db_id(session, ctx),
        revision=view["revision"],
    )
    assert summary.status == "succeeded"
    assert summary.used_calls == 5
    assert summary.has_side_effects is True

    final_view = get_invoice_request(session, world, ctx)
    assert final_view["request_id"] == ctx["request_id"]


def _request_db_id(session: Session, ctx: dict) -> int:
    from app.plans.models import HubRequest

    req_id = session.scalar(
        select(HubRequest.id).where(HubRequest.request_id == ctx["request_id"])
    )
    assert req_id is not None
    return int(req_id)


def test_archive_only_after_explicit_user_decision(session: Session) -> None:
    """Finance unpublished: full plan first, explicit subset decision, archive."""

    world = setup_invoice_world(session, finance_published=False)
    ctx = submit_invoice_request(session, world, with_finance=True)
    view = ctx["view"]
    assert view["status"] == "awaiting_input"
    assert view.get("next") == "provide_input"

    view = get_invoice_request(session, world, ctx)
    pending = view["pending_clarifications"]
    assert len(pending) == 1
    decision_question = pending[0]
    assert decision_question["scope"] == "plan"

    envelope = answer_via_svc(
        session,
        world,
        ctx,
        question_id=decision_question["question_id"],
        expected_revision=decision_question["plan_revision"],
        answers={"decision": "continue_subset"},
    )
    session.commit()
    # The kept archive steps still defer the ambiguous file choice, so the
    # explicit subset decision is followed by the server fill question.
    assert envelope["next"] == "provide_input"

    fill_question = open_ambiguity_question(session, world, ctx)
    assert fill_question.status == "pending"
    answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()

    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    assert view["revision_state"] == "active"
    _assert_step_contract(view, with_finance=False)

    archive = run_archive_online_handoff(session, world, view, _archive_ops(ctx))
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    assert _attempt_count(session, archive["write_task"].task_id) == 1
    _assert_ledger_matches_steps(
        session,
        ctx,
        [
            ("step_preview", "preview"),
            ("step_write", "primary_write"),
            ("step_readback", "verify_readback"),
        ],
    )

    final_view = get_invoice_request(session, world, ctx)
    assert final_view["request_id"] == ctx["request_id"]


def test_timeout_unknown_blocks_retry_and_conflicting_resubmit(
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
    write_task_id = archive["write_task"].task_id

    draft_task = dispatch_finance_step(session, world, view, "step_draft")
    session.commit()
    draft_key = step_operation_key(session, ctx, "step_draft")
    unknown_res = execute_finance_step(
        session,
        world,
        draft_task,
        scenario=FakeFinanceScenario.TIMEOUT_AFTER_WRITE,
        operation_key=draft_key,
    )
    session.commit()
    assert unknown_res["state"] == "unknown"
    assert len(finance_drafts(world)) == 1

    with scoped_connector_registry(world["finance_registry"]):
        with pytest.raises(ApiError) as retry_exc:
            execute_hub_task(
                session,
                actor=world["actor"],
                task_id=draft_task.task_id,
                registry=world["finance_registry"],
            )
    assert retry_exc.value.status_code == 409
    assert retry_exc.value.code == "task_not_executable"

    with pytest.raises(ApiError) as idem_conflict:
        submit_invoice_request(
            session,
            world,
            with_finance=True,
            idempotency_key=ctx["idempotency_key"],
            invoice_ref=ctx["invoice_ref"],
            amount="999.99",
        )
    assert idem_conflict.value.status_code == 409

    # Section 7.1-6 identity matrix.  The plan entry derives per-request
    # operation keys on the server, so the deterministic caller-owned
    # business identity lives on the unified single-step entry's
    # natural_id.  Both contract families are driven through the real
    # submit/gate/execute services with explicit natural keys: identical
    # business content under a fresh idempotency key replays the original
    # request at the idempotency layer, the same business key with changed
    # content is rejected at submit from a different channel, and a
    # same-key write from another channel is blocked while the first
    # outcome is unresolved.

    def _unified_submit(
        *,
        source: str,
        contract_id: str,
        contract_version: str,
        payload: dict[str, Any],
        natural_id: str,
    ) -> dict[str, Any]:
        return submit_request(
            session,
            actor=world["actor"],
            body={
                "idempotency_key": f"idem-p44-neg-{uuid.uuid4().hex[:12]}",
                "action": {
                    "tool_contract_id": contract_id,
                    "tool_contract_version": contract_version,
                    "payload": payload,
                },
                "natural_id": natural_id,
                "summary": f"P4-4 section 7.1-6 negative matrix {natural_id}",
            },
            source=source,
            registry=world.get("finance_registry"),
            now=world["now"],
        )

    def _gate_and_execute(
        task: Any,
        *,
        scenario: FakeFinanceScenario,
        operation_key: str,
    ) -> dict[str, Any]:
        with scoped_connector_registry(world["finance_registry"]):
            if task.state == "awaiting_approval":
                task = record_approval(
                    session,
                    task_id=task.task_id,
                    actor=world["approver_p"],
                    decision="approve",
                    now=world["now"],
                )
            assert task.state == "awaiting_confirmation", task.state
            conf = session.scalar(
                select(TaskConfirmation)
                .where(
                    TaskConfirmation.task_id == task.task_id,
                    TaskConfirmation.status == "pending",
                )
                .order_by(TaskConfirmation.id.desc())
            )
            assert conf is not None
            task = confirm_task(
                session,
                task_id=task.task_id,
                actor=world["actor"].governance,
                confirmation_id=conf.confirmation_id,
                channel="web",
                now=world["now"],
            )
        assert task.state == "queued"
        session.commit()
        return execute_finance_step(
            session,
            world,
            task,
            scenario=scenario,
            operation_key=operation_key,
        )

    neg_ref = f"INV-P44-NEG-{uuid.uuid4().hex[:8].upper()}"
    fin_payload = {
        "invoice_ref": neg_ref,
        "amount": "128.50",
        "currency": "CNY",
        "payee": INVOICE_PAYEE,
        "memo": "P4-4 section 7.1-6 negative matrix",
    }
    fin_first = _unified_submit(
        source="hub_api",
        contract_id=FINANCE_CONTRACT_ID,
        contract_version=FINANCE_CONTRACT_VERSION,
        payload=dict(fin_payload),
        natural_id=neg_ref,
    )
    assert fin_first["replayed"] is False
    session.commit()

    # Same business key, changed amount, submitted from the MCP channel:
    # rejected with the same-key different-content conflict.
    with pytest.raises(ApiError) as fin_amount_conflict:
        _unified_submit(
            source="hub_mcp",
            contract_id=FINANCE_CONTRACT_ID,
            contract_version=FINANCE_CONTRACT_VERSION,
            payload={**fin_payload, "amount": "999.99"},
            natural_id=neg_ref,
        )
    assert fin_amount_conflict.value.status_code == 409
    assert fin_amount_conflict.value.code == "business_operation_conflict"

    neg_file = f"INV-P44-NEG-{uuid.uuid4().hex[:8].upper()}"
    nc_payload = {"path": INVOICE_ARCHIVE_DIR, "invoice_file": neg_file}
    nc_first = _unified_submit(
        source="hub_mcp",
        contract_id="nextcloud.files.create",
        contract_version="1.4.0",
        payload=dict(nc_payload),
        natural_id=neg_file,
    )
    assert nc_first["replayed"] is False
    session.commit()

    # Same business key, changed archive directory, submitted from the
    # REST-channel source: rejected with the same-key different-content
    # conflict on the archive write contract.
    with pytest.raises(ApiError) as nc_dir_conflict:
        _unified_submit(
            source="hub_api",
            contract_id="nextcloud.files.create",
            contract_version="1.4.0",
            payload={**nc_payload, "path": "/Team/Reimburse/2026-12-CHANGED"},
            natural_id=neg_file,
        )
    assert nc_dir_conflict.value.status_code == 409
    assert nc_dir_conflict.value.code == "business_operation_conflict"

    # Cross-channel in-flight blocking: the finance write submitted from
    # hub_api times out with unresolved side effects; a same-key,
    # same-content write from the MCP channel may open a request but is
    # rejected before any execution can claim the writer slot again.
    fin_task = session.scalar(
        select(Task).where(Task.task_id == fin_first["task_id"])
    )
    assert fin_task is not None
    fin_unknown = _gate_and_execute(
        fin_task,
        scenario=FakeFinanceScenario.TIMEOUT,
        operation_key=fin_first["operation_key"],
    )
    session.commit()
    assert fin_unknown["state"] == "unknown"

    with pytest.raises(ApiError) as second_unknown_block:
        _unified_submit(
            source="hub_mcp",
            contract_id=FINANCE_CONTRACT_ID,
            contract_version=FINANCE_CONTRACT_VERSION,
            payload=dict(fin_payload),
            natural_id=neg_ref,
        )
    assert second_unknown_block.value.status_code == 409

    # Identical business content under a fresh idempotency key replays
    # the ORIGINAL plan request instead of minting duplicate work.
    replay_view = submit_invoice_request(
        session,
        world,
        with_finance=True,
        invoice_ref=ctx["invoice_ref"],
        amount=ctx["amount"],
    )
    assert replay_view["request_id"] == ctx["request_id"]

    # No hidden side effects: the only voucher draft remains the plan's.
    assert len(finance_drafts(world)) == 1

    assert _attempt_count(session, write_task_id) == 1
    rows = ledger_rows(session, ctx)
    assert [r[0] for r in rows] == [
        "step_preview",
        "step_write",
        "step_readback",
        "step_draft",
    ]

    final_view = get_invoice_request(session, world, ctx)
    assert final_view["request_id"] == ctx["request_id"]


def test_cancel_via_svc_preserves_archive_and_freezes_queued_finance(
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
    write_task_id = archive["write_task"].task_id

    draft_task = dispatch_finance_step(session, world, view, "step_draft")
    session.commit()
    assert draft_task.state == "queued"

    cancel_view = cancel_invoice_request(session, world, ctx)
    session.commit()
    assert cancel_view["cancelled"] is True
    assert cancel_view["side_effects"] is True
    assert set(cancel_view["completed_steps"]) == {
        "step_preview",
        "step_write",
        "step_readback",
    }
    assert cancel_view["pending_reconciliation"] == []

    frozen_view = get_invoice_request(session, world, ctx)
    assert frozen_view["status"] == "cancelled"

    assert _attempt_count(session, draft_task.task_id) == 0
    assert _attempt_count(session, write_task_id) == 1
    _assert_ledger_matches_steps(
        session,
        ctx,
        [
            ("step_preview", "preview"),
            ("step_write", "primary_write"),
            ("step_readback", "verify_readback"),
        ],
    )
    assert len(finance_drafts(world)) == 0
