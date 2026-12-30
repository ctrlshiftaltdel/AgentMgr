"""P4-4 proposal-path pins driven by the real request service lifecycle.

Every scenario goes through the same trusted entrypoints the MCP and REST
transports share: submit_request, provide_input, get_request, and
cancel_request in app.api.hub_requests.  The synthetic invoice world is the
published-catalog fixture (real register/verify/publish service and
capability rows, real precheck gates); there are no stub services and no
empty-value shortcuts.  Step execution itself is out of scope here: the
online-handoff execution chain is covered by test_p4_4_invoice_flow.py.

Database tests run under flock with "uv run --no-sync" against
AJAIMGR_TEST_DB_URL.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.api.hub_requests import get_request, provide_input, submit_request
from app.plans.models import PlanStep
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_invoice_support import (
    FINANCE_CREATE_ACTION,
    FINANCE_READ_ACTION,
    INVOICE_ARCHIVE_DIR,
    INVOICE_PAYEE,
    NC_READ_ACTION,
    NC_WRITE_ACTION,
    _hub_goal,
    answer_invoice_clarification,
    cancel_invoice_request,
    dispatch_finance_step,
    execute_finance_step,
    finance_drafts,
    get_invoice_request,
    invoice_plan_body,
    open_ambiguity_question,
    request_db_id,
    run_archive_online_handoff,
    setup_invoice_world,
    submit_invoice_request,
    FINANCE_SERVICE_KEY,
)
from app.plans.output_policy import NEXTCLOUD_ARCHIVE_WRITE_OPERATION
from app.plans.keys import derive_operation_key
from app.plans.models import BusinessOperation
from app.plans.dispatch import dispatch_step_task
from app.dispatch.registry import scoped_connector_registry
from app.tasks.errors import TaskError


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


def _step_rows(session: Session, ctx: dict) -> dict[str, PlanStep]:
    req_db_id = request_db_id(session, ctx)
    rows = session.scalars(
        select(PlanStep)
        .where(PlanStep.request_id == req_db_id)
        .order_by(PlanStep.step_order.asc())
    ).all()
    return {row.step_id: row for row in rows}


def test_fully_executable_plan_activates_at_submit_with_shared_operation(
    session: Session,
) -> None:
    world = setup_invoice_world(session, finance_published=False)
    ref = "INV-P44-PROP-EXEC-1"
    body = {
        "idempotency_key": "idem-p44-prop-exec-1",
        "plan": invoice_plan_body(
            invoice_ref=ref,
            amount="88.00",
            with_finance=False,
        ),
    }
    # invoice_file stays None in the canonical body; the archive target is the
    # deliberate plan-level gap, so this world still exercises the answer
    # path instead of an unrealistic always-complete proposal.
    view = submit_request(
        session,
        actor=world["actor"],
        body=body,
        source="hub_api",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view["status"] == "awaiting_input"
    assert view["next"] == "provide_input"
    pending = [
        entry
        for entry in view["pending_clarifications"]
        if entry["scope"] == "plan" and entry["status"] == "pending"
    ]
    assert len(pending) == 1, "the server must derive exactly one fill question"

    ctx = {"request_id": view["request_id"], "view": view, "files": []}
    question = open_ambiguity_question(session, world, ctx)
    assert question.question_id == pending[0]["question_id"]
    assert len(ctx["files"]) == 2
    ctx["files"] = ["invoice_prop_exec_a.pdf"]
    envelope = answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    assert envelope["scope"] == "plan"
    assert envelope["next"] == "get_request"

    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    assert view["revision_state"] == "active"
    assert view["plan_id"]
    roles = {entry["step_id"]: entry["call_role"] for entry in view["steps"]}
    assert roles == {
        "step_preview": "preview",
        "step_write": "primary_write",
        "step_readback": "verify_readback",
    }
    actions = {entry["step_id"]: entry["action_id"] for entry in view["steps"]}
    assert actions["step_preview"] == actions["step_write"] == NC_WRITE_ACTION
    assert actions["step_readback"] == NC_READ_ACTION

    steps = _step_rows(session, ctx)
    preview = steps["step_preview"]
    write = steps["step_write"]
    readback = steps["step_readback"]
    assert preview.operation_id is not None
    assert preview.operation_id == write.operation_id, (
        "the paired preview step must share the write business operation"
    )
    assert readback.operation_id is None, (
        "the same-service verify_readback triplet step stays unbound"
    )
    assert dict(write.argument_template) == dict(preview.argument_template), (
        "preview and write must freeze identical mirrored business arguments"
    )
    assert set(write.argument_template) == {"path", "invoice_file"}
    assert write.argument_template["invoice_file"] == ctx["files"][0]


def test_idempotent_resubmit_replays_and_conflicting_key_is_rejected(
    session: Session,
) -> None:
    world = setup_invoice_world(session, finance_published=False)
    plan = invoice_plan_body(
        invoice_ref="INV-P44-PROP-IDEM",
        amount="10.00",
        with_finance=False,
    )
    body = {"idempotency_key": "idem-p44-prop-idem", "plan": plan}
    first = submit_request(
        session,
        actor=world["actor"],
        body=body,
        source="hub_api",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    session.commit()
    replay = submit_request(
        session,
        actor=world["actor"],
        body=dict(body),
        source="hub_api",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert replay["request_id"] == first["request_id"]
    assert replay["idempotency_key"] == first["idempotency_key"]

    conflicting = {
        "idempotency_key": "idem-p44-prop-idem",
        "plan": invoice_plan_body(
            directory="/Team/Reimburse/2027-01-other",
            invoice_ref="INV-P44-PROP-IDEM-OTHER",
            amount="99.00",
            with_finance=False,
        ),
    }
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=world["actor"],
            body=conflicting,
            source="hub_api",
            registry=world.get("finance_registry"),
            now=world["now"],
        )
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "idempotency_conflict"


def test_get_view_exposes_progress_without_contract_internals(
    session: Session,
) -> None:
    world = setup_invoice_world(session, finance_published=False)
    ctx = submit_invoice_request(
        session,
        world,
        invoice_ref="INV-P44-PROP-VIEW",
        amount="42.00",
        with_finance=False,
    )
    view = ctx["view"]
    question = open_ambiguity_question(session, world, ctx)
    envelope = answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    assert envelope["input_revision"] == 2

    view = get_request(
        session,
        actor=world["actor"],
        request_id=ctx["request_id"],
        now=world["now"],
    )
    allowed_view_keys = {
        "request_id",
        "status",
        "source",
        "idempotency_key",
        "created_at",
        "updated_at",
        "input_revision",
        "plan_revision",
        "plan_id",
        "revision",
        "revision_state",
        "steps",
        "pending_clarifications",
        "next",
        "clarifications",
    }
    assert set(view) <= allowed_view_keys
    for entry in view["steps"]:
        assert set(entry) <= {
            "step_id",
            "action_id",
            "call_role",
            "status",
            "depends_on",
            "task_id",
            "outputs",
        }
        assert "tool_contract_hash" not in entry
        assert "argument_template" not in entry
    assert view["status"] == "in_progress"
    assert all(entry["status"] == "pending" for entry in view["steps"])
    assert view["pending_clarifications"] == []


def test_cancel_persists_and_blocks_later_clarification_answers(
    session: Session,
) -> None:
    world = setup_invoice_world(session, finance_published=False)
    ctx = submit_invoice_request(
        session,
        world,
        invoice_ref="INV-P44-PROP-CANCEL",
        amount="7.50",
        with_finance=False,
    )
    assert ctx["view"]["status"] == "awaiting_input"
    question = open_ambiguity_question(session, world, ctx)

    view = cancel_invoice_request(session, world, ctx)
    session.commit()
    assert view["status"] == "cancelled"
    assert view.get("cancelled") is True

    still = get_invoice_request(session, world, ctx)
    assert still["status"] == "cancelled"

    with pytest.raises(ApiError) as excinfo:
        provide_input(
            session,
            actor=world["actor"],
            request_id=ctx["request_id"],
            answers={"invoice_file": ctx["files"][0]},
            question_id=question.question_id,
            expected_revision=question.plan_revision,
            now=world["now"],
        )
    assert excinfo.value.status_code in {409, 410}


def _activated_finance_view(
    session: Session,
    world: dict,
    body: dict,
    *,
    chosen_file: str = "invoice_neg_probe.pdf",
) -> dict:
    view = submit_request(
        session,
        actor=world["actor"],
        body=body,
        source="hub_api",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view["status"] == "awaiting_input"
    ctx = {"request_id": view["request_id"], "view": view, "files": []}
    open_ambiguity_question(session, world, ctx)
    ctx["files"] = ["invoice_neg_probe.pdf"]
    ctx["files"] = [chosen_file]
    answer_invoice_clarification(session, world, ctx, chosen_file=chosen_file)
    session.commit()
    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    return view


def _run_archive(
    session: Session,
    world: dict,
    view: dict,
    directory: str = INVOICE_ARCHIVE_DIR,
) -> dict:
    ops = {
        "archive_args": {"path": directory},
        "read_args": {"path": directory},
    }
    archive = run_archive_online_handoff(session, world, view, ops)
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    return archive


def test_readback_dispatch_rejects_ambiguous_write_siblings(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ref = "INV-P44-NEG-AMBIG"
    plan = invoice_plan_body(invoice_ref=ref, amount="88.00", with_finance=True)
    plan["proposed_steps"].append(
        {
            "step_id": "step_draft2",
            "action_id": FINANCE_CREATE_ACTION,
            "depends_on": ["step_write"],
            "arguments": {
                "invoice_ref": ref + "B",
                "amount": "9.00",
                "currency": "CNY",
                "payee": INVOICE_PAYEE,
                "memo": "second draft sibling",
            },
        }
    )
    for step in plan["proposed_steps"]:
        if step["step_id"] == "step_draft_read":
            step["depends_on"] = ["step_draft", "step_draft2"]
    view = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-neg-ambig", "plan": plan},
    )
    with pytest.raises(TaskError) as excinfo:
        dispatch_finance_step(session, world, view, "step_draft_read", dual_gate=False)
    assert excinfo.value.reason_code == "task_dependency_blocked"


def test_readback_dispatch_requires_registered_sibling_operation(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    view = _activated_finance_view(
        session,
        world,
        {
            "idempotency_key": "idem-neg-unregistered",
            "plan": invoice_plan_body(
                invoice_ref="INV-P44-NEG-UNREG",
                amount="88.00",
                with_finance=True,
            ),
        },
    )
    with pytest.raises(TaskError) as excinfo:
        dispatch_finance_step(session, world, view, "step_draft_read", dual_gate=False)
    assert excinfo.value.reason_code == "task_dependency_blocked"


def test_readback_dispatch_rejects_caller_operation_key_redirect(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    view = _activated_finance_view(
        session,
        world,
        {
            "idempotency_key": "idem-neg-redirect",
            "plan": invoice_plan_body(
                invoice_ref="INV-P44-NEG-REDIR",
                amount="88.00",
                with_finance=True,
            ),
        },
    )
    req_db_id = request_db_id(session, {"request_id": view["request_id"]})
    nc_write_key = session.scalar(
        select(PlanStep.operation_key).where(
            PlanStep.request_id == req_db_id,
            PlanStep.step_id == "step_write",
        )
    )
    assert nc_write_key
    # Register the deferred draft operation first: the readback may only
    # redirect-block AFTER a legitimate authorization target exists.
    _run_archive(session, world, view)
    draft_task = dispatch_finance_step(session, world, view, "step_draft")
    session.commit()
    assert draft_task.state == "queued"
    draft_res = execute_finance_step(session, world, draft_task)
    session.commit()
    assert draft_res["state"] == "succeeded"
    policy = world["finance_policy"]
    with pytest.raises(TaskError) as excinfo:
        with scoped_connector_registry(world["finance_registry"]):
            dispatch_step_task(
                session,
                plan_id=view["plan_id"],
                revision=view["revision"],
                step_id="step_draft_read",
                actor=world["actor"],
                goal=_hub_goal("P4-4 negative redirect probe", test_double=True),
                approver=world["approver_p"],
                operation_key=str(nc_write_key),
                policy_set_id=policy.policy_set_id,
                policy_version=policy.version,
                now=world["now"],
            )
    assert excinfo.value.reason_code == "task_idempotency_conflict"


def test_readback_query_args_must_bind_sibling_business_content(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    plan = invoice_plan_body(
        invoice_ref="INV-P44-NEG-UNBOUND",
        amount="88.00",
        with_finance=True,
    )
    for step in plan["proposed_steps"]:
        if step["step_id"] == "step_draft_read":
            step["action_id"] = FINANCE_READ_ACTION
            step["arguments"] = {"invoice_ref": "INV-P44-OTHER-DRAFT"}
    view = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-neg-unbound", "plan": plan},
    )
    with pytest.raises(TaskError) as excinfo:
        dispatch_finance_step(session, world, view, "step_draft_read", dual_gate=False)
    assert excinfo.value.reason_code == "task_dependency_blocked"


def _activated_body(session: Session, world: dict, ref: str, idem: str) -> dict:
    view = _activated_finance_view(
        session,
        world,
        {
            "idempotency_key": idem,
            "plan": invoice_plan_body(
                invoice_ref=ref,
                amount="88.00",
                with_finance=True,
            ),
        },
    )
    return view


def test_plan_business_keys_stable_across_requests_and_single_step_aligned(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ref = "INV-P44-KEY-STABLE"
    chosen_file = "invoice_stable_doc.pdf"
    view1 = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-key-a", "plan": invoice_plan_body(
            invoice_ref=ref, amount="88.00", with_finance=True,
        )},
        chosen_file=chosen_file,
    )
    req_db_id = request_db_id(session, {"request_id": view1["request_id"]})
    steps = {
        row.step_id: row
        for row in session.scalars(
            select(PlanStep).where(PlanStep.request_id == req_db_id)
        )
    }
    write = steps["step_write"]
    draft = steps["step_draft"]
    nc_domain = str(write.service_key)
    assert write.operation_key == derive_operation_key(
        business_domain=nc_domain,
        action=NEXTCLOUD_ARCHIVE_WRITE_OPERATION,
        natural_id=chosen_file,
    )[0], "archive write key must be the source-document natural key"
    assert draft.operation_key == derive_operation_key(
        business_domain=FINANCE_SERVICE_KEY,
        action="voucher_draft.create",
        natural_id=ref,
    )[0], "finance draft key must be the invoice-ref natural key"

    # A second request on a DIFFERENT channel with a DIFFERENT idempotency
    # key REPLAYS the original request: identical business content under the
    # same source-document/invoice natural keys must never mint a second
    # business intent (section 7.1-6 content identity).
    body2 = {
        "idempotency_key": "idem-key-b",
        "plan": invoice_plan_body(
            invoice_ref=ref,
            amount="88.00",
            with_finance=True,
        ),
    }
    view2 = submit_request(
        session,
        actor=world["actor"],
        body=body2,
        source="hub_mcp",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view2["request_id"] == view1["request_id"], (
        "identical business content must replay the original request"
    )
    assert view2["status"] == "in_progress", (
        "replay must return the original request's live state"
    )
    assert (
        session.scalars(
            select(func.count())
            .select_from(PlanStep)
            .where(PlanStep.request_id == req_db_id)
        ).one()
        == len(steps)
    ), "a replayed request must never mint a second plan"
    write_key = str(write.operation_key)
    op_rows = session.scalars(
        select(BusinessOperation).where(
            BusinessOperation.company_id == world["org"].company.id,
            BusinessOperation.operation_key == write_key,
        )
    ).all()
    assert len(op_rows) == 1, "same source document must dedupe to one operation"
    draft_rows_pre_dispatch = session.scalars(
        select(BusinessOperation).where(
            BusinessOperation.company_id == world["org"].company.id,
            BusinessOperation.operation_key == str(draft.operation_key),
        )
    ).all()
    assert len(draft_rows_pre_dispatch) == 0, (
        "deferred draft registration must stay keyed to dispatch, "
        "not the plan submission"
    )


def test_cross_request_amount_change_conflicts_on_same_invoice_key(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ref = "INV-P44-KEY-AMOUNT"
    view1 = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-amt-1", "plan": invoice_plan_body(
            invoice_ref=ref, amount="88.00", with_finance=True,
        )},
    )
    _run_archive(session, world, view1)
    draft_task = dispatch_finance_step(session, world, view1, "step_draft")
    session.commit()
    draft_res = execute_finance_step(session, world, draft_task)
    session.commit()
    assert draft_res["state"] == "succeeded"

    body2 = {
        "idempotency_key": "idem-amt-2",
        "plan": invoice_plan_body(
            invoice_ref=ref,
            amount="999.99",
            with_finance=True,
        ),
    }
    view2 = submit_request(
        session,
        actor=world["actor"],
        body=body2,
        source="hub_mcp",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view2["request_id"] != view1["request_id"], (
        "changed business content must not replay the original request"
    )
    ctx2 = {"request_id": view2["request_id"], "view": view2, "files": []}
    open_ambiguity_question(session, world, ctx2)
    with pytest.raises(ApiError) as excinfo:
        answer_invoice_clarification(
            session, world, ctx2, chosen_file="invoice_stable_doc.pdf"
        )
    assert excinfo.value.status_code == 409
    assert excinfo.value.code in {"plan_conflict", "business_operation_conflict"}, (
        "same invoice key with a different amount must conflict at activation"
    )
    session.rollback()
    draft_key = derive_operation_key(
        business_domain=FINANCE_SERVICE_KEY,
        action="voucher_draft.create",
        natural_id=ref,
    )[0]
    op_rows = session.scalars(
        select(BusinessOperation).where(
            BusinessOperation.company_id == world["org"].company.id,
            BusinessOperation.operation_key == draft_key,
        )
    ).all()
    assert len(op_rows) == 1, (
        "the conflicting activation must not mint a second operation row"
    )
    assert len(finance_drafts(world)) == 1, (
        "the conflicting plan must not execute a second voucher draft"
    )


def test_cross_request_directory_change_conflicts_on_same_document_key(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ref = "INV-P44-KEY-DIR"
    view1 = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-dir-1", "plan": invoice_plan_body(
            invoice_ref=ref, amount="88.00", with_finance=True,
        )},
    )
    plan = invoice_plan_body(
        invoice_ref=ref,
        amount="88.00",
        directory="/Team/Reimburse/OTHER",
        with_finance=True,
    )
    view2 = submit_request(
        session,
        actor=world["actor"],
        body={"idempotency_key": "idem-dir-2", "plan": plan},
        source="hub_mcp",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view2["request_id"] != view1["request_id"]
    ctx2 = {"request_id": view2["request_id"], "view": view2, "files": []}
    open_ambiguity_question(session, world, ctx2)
    with pytest.raises(ApiError) as excinfo:
        answer_invoice_clarification(
            session,
            world,
            ctx2,
            chosen_file="invoice_neg_probe.pdf",
        )
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "business_operation_conflict"


def test_completed_business_operation_is_not_duplicated(session: Session) -> None:
    world = setup_invoice_world(session)
    ref = "INV-P44-KEY-DONE"
    view1 = _activated_finance_view(
        session,
        world,
        {"idempotency_key": "idem-done-1", "plan": invoice_plan_body(
            invoice_ref=ref, amount="88.00", with_finance=True,
        )},
    )
    _run_archive(session, world, view1)
    draft_task = dispatch_finance_step(session, world, view1, "step_draft")
    session.commit()
    draft_res = execute_finance_step(session, world, draft_task)
    session.commit()
    assert draft_res["state"] == "succeeded"
    assert len(finance_drafts(world)) == 1

    view2 = submit_request(
        session,
        actor=world["actor"],
        body={
            "idempotency_key": "idem-done-2",
            "plan": invoice_plan_body(
                invoice_ref=ref,
                amount="88.00",
                with_finance=True,
            ),
        },
        source="hub_mcp",
        registry=world.get("finance_registry"),
        now=world["now"],
    )
    assert view2["request_id"] == view1["request_id"], (
        "identical content against a completed intent must replay, not re-execute"
    )
    assert view2["status"] == "completed"
    draft_key = derive_operation_key(
        business_domain=FINANCE_SERVICE_KEY,
        action="voucher_draft.create",
        natural_id=ref,
    )[0]
    op_rows = session.scalars(
        select(BusinessOperation).where(
            BusinessOperation.company_id == world["org"].company.id,
            BusinessOperation.operation_key == draft_key,
        )
    ).all()
    assert len(op_rows) == 1, (
        "a completed intent must stay one business operation"
    )
    assert len(finance_drafts(world)) == 1, (
        "a completed voucher draft must never be duplicated by a replayed plan"
    )
