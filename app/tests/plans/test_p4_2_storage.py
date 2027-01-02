"""Real-PostgreSQL storage and migration tests for P4-2 (#200) ``StepOutput``."""

from __future__ import annotations

import ast
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, delete, func, inspect, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.api.hub_service import (
    HUB_IN_PROCESS_EVIDENCE_REF,
    HUB_IN_PROCESS_VERIFIER_ID,
    HUB_IN_PROCESS_VERIFIER_VERSION,
    execute_hub_task,
)
from app.dispatch.catalog import DispatchCapability
from app.expense.models import ExpenseClaim
from app.plans import outputs as plan_outputs
from app.plans.dispatch import dispatch_step_task
from app.plans.models import PlanBudgetLedger, StepOutput
from app.plans.output_policy import compute_step_output_hash
from app.tasks.models import Task
from app.tests.conftest import (
    REPO_ROOT,
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.test_p4_2_flow import (
    _build_write_step,
    _hub_goal,
    _make_req_and_op,
    _pass_dual_gate,
    _setup_p4_2_world,
    _submit_and_activate,
)

CLAIM_OUTPUT_SCHEMA: dict[str, Any] = {
    "claim_id": {"type": "integer", "minimum": 1},
}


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


def _dispatch_claim_step(
    session: Session,
    *,
    allowed_output_fields: tuple[str, ...] = ("claim_id",),
    description: str = "P4-2 claim",
    amount: str = "99.00",
) -> dict[str, Any]:
    """Set up a real reimbursement plan step and return its dispatched context."""
    w = _setup_p4_2_world(session)
    actor = w["actor"]
    now = w["now"]
    req_reg, op_res, cleaned, op_fp = _make_req_and_op(
        session, w, description=description, amount=amount
    )
    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
        allowed_output_fields=allowed_output_fields,
    )
    plan, step_rows = _submit_and_activate(
        session,
        w,
        req_reg=req_reg,
        plan_id=plan_id,
        steps=(write_spec,),
        operation_bindings={"step_write": op_res.operation.id},
    )
    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=_hub_goal("P4-2 storage test"),
        approver=w["approver"],
        policy_set_id=w["policy"].policy_set_id,
        policy_version=w["policy"].version,
        now=now,
    )
    return {
        "world": w,
        "request": req_reg.request,
        "plan": plan,
        "step": step_rows["step_write"],
        "disp": disp,
    }


def _execute_succeeded_claim_step(
    session: Session,
    *,
    allowed_output_fields: tuple[str, ...] = ("claim_id",),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run one real reimbursement step and return valid ``StepOutput`` kwargs + ctx."""
    ctx = _dispatch_claim_step(session, allowed_output_fields=allowed_output_fields)
    w = ctx["world"]
    actor = w["actor"]
    now = w["now"]
    cap = w["write_cap"]
    queued = _pass_dual_gate(
        session,
        task=ctx["disp"].task,
        actor=actor,
        approver=w["approver"],
        now=now,
    )
    session.commit()

    exec_out = execute_hub_task(
        session,
        actor=actor,
        task_id=queued.task_id,
        expected_revision=queued.state_revision,
        now=now + timedelta(seconds=1),
    )
    session.commit()
    assert exec_out["state"] == "succeeded"

    ledger = session.scalar(
        select(PlanBudgetLedger).where(PlanBudgetLedger.task_id == queued.task_id)
    )
    task_row = session.scalar(
        select(Task)
        .where(Task.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert ledger is not None and task_row is not None
    claim_id = int(exec_out["result"]["adapter_output"]["claim_id"])
    values = {"claim_id": claim_id} if "claim_id" in allowed_output_fields else {}
    classifications = {"claim_id": "internal"} if values else {}
    output_schema = CLAIM_OUTPUT_SCHEMA if values else {}
    evidence_refs = list(task_row.result["verification"]["evidence_refs"])
    result_ref = str(task_row.result["result_ref"])
    kwargs: dict[str, Any] = {
        "company_id": w["org"].company.id,
        "request_id": ctx["request"].id,
        "plan_row_id": ctx["plan"].id,
        "step_row_id": ctx["step"].id,
        "plan_id": ctx["plan"].plan_id,
        "revision": ctx["plan"].revision,
        "step_id": ctx["step"].step_id,
        "task_id": queued.task_id,
        "call_id": ledger.call_id,
        "requester_principal_id": actor.governance.principal_id,
        "plan_hash": ctx["plan"].plan_hash,
        "tool_contract_hash": cap.tool_contract_hash,
        "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
        "verifier_version": HUB_IN_PROCESS_VERIFIER_VERSION,
        "result_ref": result_ref,
        "evidence_refs": evidence_refs,
        "output_schema": output_schema,
        "classifications": classifications,
        "values_json": values,
        "output_hash": compute_step_output_hash(
            company_id=w["org"].company.id,
            request_id=ctx["request"].id,
            plan_row_id=ctx["plan"].id,
            step_row_id=ctx["step"].id,
            plan_id=ctx["plan"].plan_id,
            revision=ctx["plan"].revision,
            step_id=ctx["step"].step_id,
            task_id=queued.task_id,
            call_id=ledger.call_id,
            requester_principal_id=actor.governance.principal_id,
            plan_hash=ctx["plan"].plan_hash,
            tool_contract_hash=cap.tool_contract_hash,
            verifier_id=HUB_IN_PROCESS_VERIFIER_ID,
            verifier_version=HUB_IN_PROCESS_VERIFIER_VERSION,
            result_ref=result_ref,
            evidence_refs=evidence_refs,
            output_schema=output_schema,
            classifications=classifications,
            values_json=values,
        ),
    }
    ctx["task"] = task_row
    ctx["ledger"] = ledger
    return kwargs, ctx


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)


def _assert_insert_rejected(
    session: Session,
    kwargs: dict[str, Any],
    *,
    expect_unique: bool = False,
    forbid_unique: bool = False,
) -> None:
    with pytest.raises((IntegrityError, DBAPIError)) as exc_info:
        with session.begin_nested():
            session.add(StepOutput(**kwargs))
            session.flush()
    code = _sqlstate(exc_info.value)
    if expect_unique:
        assert code == "23505"
    if forbid_unique:
        assert code != "23505"
        assert "duplicate key" not in str(exc_info.value).lower()


def test_0027_migration_metadata_and_self_contained() -> None:
    script = ScriptDirectory.from_config(alembic_config())
    assert script.get_heads() == ["0032_upstream_oauth_connections"]
    rev_0029 = script.get_revision("0029_step_outputs_invoice")
    assert rev_0029 is not None and rev_0029.down_revision == "0028_online_handoffs"
    rev_0028 = script.get_revision("0028_online_handoffs")
    assert rev_0028 is not None and rev_0028.down_revision == "0027_step_outputs"
    rev = script.get_revision("0027_step_outputs")
    assert rev is not None and rev.down_revision == "0026_static_dag"

    mig_path: Path = REPO_ROOT / "migrations" / "versions" / "0027_step_outputs.py"
    tree = ast.parse(mig_path.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert [n for n in imported if n == "app" or n.startswith("app.")] == []

    mig_0029_path: Path = (
        REPO_ROOT / "migrations" / "versions" / "0029_step_outputs_invoice.py"
    )
    tree_0029 = ast.parse(mig_0029_path.read_text(encoding="utf-8"))
    imported_0029: list[str] = []
    for node in ast.walk(tree_0029):
        if isinstance(node, ast.Import):
            imported_0029.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_0029.append(node.module)
    assert [n for n in imported_0029 if n == "app" or n.startswith("app.")] == []


def test_step_output_persists_immutable_and_rejects_duplicates(
    session: Session,
) -> None:
    valid, ctx = _execute_succeeded_claim_step(session)

    # execute_hub_task auto-issues the immutable StepOutput row.
    row = session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == ctx["step"].id)
        .execution_options(populate_existing=True)
    )
    assert row is not None
    assert row.id > 0
    assert row.created_at is not None
    assert row.task_id == valid["task_id"]
    assert row.call_id == valid["call_id"]
    assert row.output_hash == valid["output_hash"]

    # Immutability: UPDATE and DELETE are denied by row-level trigger.
    with pytest.raises(DBAPIError, match="immutable"):
        with session.begin_nested():
            session.execute(
                update(StepOutput)
                .where(StepOutput.id == row.id)
                .values(result_ref="result_tampered_0001")
            )
    with pytest.raises(DBAPIError, match="immutable"):
        with session.begin_nested():
            session.execute(delete(StepOutput).where(StepOutput.id == row.id))

    # Uniqueness on step_row_id / task_id / call_id.
    _assert_insert_rejected(session, dict(valid), expect_unique=True)


def _with_rehashed(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    row = {**base, **patch}
    if (
        "output_hash" not in patch
        and isinstance(row["evidence_refs"], list)
        and isinstance(row["output_schema"], dict)
        and isinstance(row["classifications"], dict)
        and isinstance(row["values_json"], dict)
    ):
        row["output_hash"] = compute_step_output_hash(
            company_id=row["company_id"],
            request_id=row["request_id"],
            plan_row_id=row["plan_row_id"],
            step_row_id=row["step_row_id"],
            plan_id=row["plan_id"],
            revision=row["revision"],
            step_id=row["step_id"],
            task_id=row["task_id"],
            call_id=row["call_id"],
            requester_principal_id=row["requester_principal_id"],
            plan_hash=row["plan_hash"],
            tool_contract_hash=row["tool_contract_hash"],
            verifier_id=row["verifier_id"],
            verifier_version=row["verifier_version"],
            result_ref=row["result_ref"],
            evidence_refs=row["evidence_refs"],
            output_schema=row["output_schema"],
            classifications=row["classifications"],
            values_json=row["values_json"],
        )
    return row


def test_step_output_rejects_bad_json_extra_keys_and_tampered_provenance(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Intercept auto-issuance only in this test so no existing row can mask
    # provenance/constraint errors via unique violation (production triggers stay intact).
    monkeypatch.setattr(
        plan_outputs, "issue_step_output", lambda *_args, **_kwargs: None
    )
    valid, ctx = _execute_succeeded_claim_step(session)
    assert session.scalar(select(func.count(StepOutput.id))) == 0

    real_claim_id = valid["values_json"]["claim_id"]
    other_claim_id = real_claim_id + 1
    non_verified_refs = [
        ref for ref in valid["evidence_refs"] if ref != HUB_IN_PROCESS_EVIDENCE_REF
    ]
    assert non_verified_refs
    bad_hash = "a" * 64
    cases: list[dict[str, Any]] = [
        {"output_hash": bad_hash},
        {"evidence_refs": []},
        {"evidence_refs": ["evidence:forged:not_verified"]},
        {"evidence_refs": ["evidence:test_double:hub:in_process:verified"]},
        {"evidence_refs": non_verified_refs},
        {"output_schema": {}},
        {"output_schema": ["not_an_object"]},
        {
            "output_schema": {
                "type": "object",
                "properties": {"claim_id": {"type": "integer", "minimum": 1}},
            }
        },
        {"output_schema": {"claim_id": {"type": "integer", "minimum": 0}}},
        {"output_schema": {"claim_id": {"type": "integer", "minimum": 1.0}}},
        {"output_schema": {"claim_id": {"type": "integer", "minimum": 1, "extra": True}}},
        {
            "output_schema": {
                "claim_id": {"type": "integer", "minimum": 1},
                "extra": {"type": "string"},
            }
        },
        {"output_schema": {"claim_id": {"type": "string"}}},
        {"classifications": ["not_an_object"]},
        {"classifications": {"claim_id": "top_secret"}},
        {"classifications": {"claim_id": "public"}},
        {"classifications": {}},
        {"classifications": {"claim_id": "internal", "extra": "internal"}},
        {"values_json": ["not_an_object"]},
        {"values_json": {}},
        {"values_json": {"claim_id": str(real_claim_id)}},
        {"values_json": {"claim_id": True}},
        {"values_json": {"claim_id": float(real_claim_id)}},
        {"values_json": {"claim_id": 0}},
        {"values_json": {"claim_id": other_claim_id}},
        {
            "values_json": {"claim_id": other_claim_id},
            "result_ref": f"result_claim_{other_claim_id}",
        },
        {
            "values_json": {"claim_id": real_claim_id, "claim_no": "X"},
            "classifications": {"claim_id": "internal", "claim_no": "internal"},
        },
        {
            "values_json": {
                "claim_id": real_claim_id,
                "adapter_output": {"claim_id": real_claim_id},
            }
        },
        {"plan_hash": f"sha256:{bad_hash}"},
        {"tool_contract_hash": bad_hash},
        {"requester_principal_id": "prin_999999"},
        {"verifier_id": "ver_tampered_0001"},
        {"verifier_version": "2.0.0"},
        {"result_ref": "result_tampered_0001"},
        {"call_id": "call_missing_0001"},
    ]
    for patch in cases:
        _assert_insert_rejected(session, _with_rehashed(valid, patch), forbid_unique=True)

    # DB-state tampering (unpublished source capability, non-submitted claim, owner mismatch).
    w = ctx["world"]
    for mutate in (
        lambda: session.execute(
            update(ExpenseClaim)
            .where(ExpenseClaim.id == real_claim_id)
            .values(status="draft", submitted_at=None)
        ),
        lambda: session.execute(
            update(ExpenseClaim)
            .where(ExpenseClaim.id == real_claim_id)
            .values(employee_id=w["org"].manager.id)
        ),
        lambda: session.execute(
            update(DispatchCapability)
            .where(DispatchCapability.id == w["write_cap"].id)
            .values(
                lifecycle_status="SUSPENDED",
                suspension_reason="storage guard test",
                suspended_at=w["now"],
            )
        ),
    ):
        sp = session.begin_nested()
        try:
            mutate()
            session.flush()
            _assert_insert_rejected(session, dict(valid), forbid_unique=True)
        finally:
            sp.rollback()

    assert session.scalar(select(func.count(StepOutput.id))) == 0
    # Positive control: the untampered snapshot (exact field-mapping schema + real claim_id) inserts cleanly.
    control = StepOutput(**valid)
    session.add(control)
    session.commit()
    assert control.id > 0
    assert control.created_at is not None
    assert session.scalar(select(func.count(StepOutput.id))) == 1


def test_step_output_rejects_non_succeeded_task(session: Session) -> None:
    ctx = _dispatch_claim_step(session, description="Pending task", amount="12.00")
    w = ctx["world"]
    session.commit()

    call_id = f"call_nosuc_{uuid.uuid4().hex[:8]}"
    values = {"claim_id": 9999}
    classifications = {"claim_id": "internal"}
    evidence_refs = ["evidence:hub:in_process:verified"]
    _assert_insert_rejected(
        session,
        {
            "company_id": w["org"].company.id,
            "request_id": ctx["request"].id,
            "plan_row_id": ctx["plan"].id,
            "step_row_id": ctx["step"].id,
            "plan_id": ctx["plan"].plan_id,
            "revision": ctx["plan"].revision,
            "step_id": ctx["step"].step_id,
            "task_id": ctx["disp"].task.task_id,
            "call_id": call_id,
            "requester_principal_id": w["actor"].governance.principal_id,
            "plan_hash": ctx["plan"].plan_hash,
            "tool_contract_hash": w["write_cap"].tool_contract_hash,
            "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
            "verifier_version": HUB_IN_PROCESS_VERIFIER_VERSION,
            "result_ref": "result_claim_9999",
            "evidence_refs": evidence_refs,
            "output_schema": CLAIM_OUTPUT_SCHEMA,
            "classifications": classifications,
            "values_json": values,
            "output_hash": compute_step_output_hash(
                company_id=w["org"].company.id,
                request_id=ctx["request"].id,
                plan_row_id=ctx["plan"].id,
                step_row_id=ctx["step"].id,
                plan_id=ctx["plan"].plan_id,
                revision=ctx["plan"].revision,
                step_id=ctx["step"].step_id,
                task_id=ctx["disp"].task.task_id,
                call_id=call_id,
                requester_principal_id=w["actor"].governance.principal_id,
                plan_hash=ctx["plan"].plan_hash,
                tool_contract_hash=w["write_cap"].tool_contract_hash,
                verifier_id=HUB_IN_PROCESS_VERIFIER_ID,
                verifier_version=HUB_IN_PROCESS_VERIFIER_VERSION,
                result_ref="result_claim_9999",
                evidence_refs=evidence_refs,
                output_schema=CLAIM_OUTPUT_SCHEMA,
                classifications=classifications,
                values_json=values,
            ),
        },
        forbid_unique=True,
    )


def test_0027_downgrade_blocked_when_non_empty_and_roundtrips_when_empty(
    engine: Engine,
    session: Session,
) -> None:
    _valid, ctx = _execute_succeeded_claim_step(session)
    assert (
        session.scalar(
            select(StepOutput.id)
            .where(StepOutput.step_row_id == ctx["step"].id)
            .execution_options(populate_existing=True)
        )
        is not None
    )
    # Release read locks before Alembic acquires ACCESS EXCLUSIVE on another connection.
    session.rollback()

    config = alembic_config()
    try:
        with pytest.raises(RuntimeError, match="step_outputs"):
            command.downgrade(config, "0026_static_dag")
        assert session.scalar(select(StepOutput.id)) is not None

        session.rollback()
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)

        command.downgrade(config, "0026_static_dag")
        assert "step_outputs" not in set(inspect(engine).get_table_names())

        command.upgrade(config, "head")
        assert "step_outputs" in set(inspect(engine).get_table_names())
    finally:
        session.rollback()
        command.upgrade(config, "head")
