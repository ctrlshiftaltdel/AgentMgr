"""Real-PostgreSQL storage and migration tests for P4-3 (#202) ``OnlineHandoff``."""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, delete, inspect, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.plans.dag import PlanStepSpec
from app.plans.models import (
    ONLINE_HANDOFF_ID_PREFIX,
    OnlineHandoff,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.tasks.models import Task
from app.tests.conftest import (
    REPO_ROOT,
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.test_p4_1_flow import (
    REIMB_CONNECTOR_ID,
    _connector_scope,
    _hub_completion_condition,
)
from app.tests.plans.test_p4_2_flow import (
    _build_read_step,
    _build_write_step,
    _make_req_and_op,
    _setup_p4_2_world,
    _submit_and_activate,
)


def _sha256(label: str) -> str:
    return f"sha256:{hashlib.sha256(label.encode('utf-8')).hexdigest()}"


def _new_hof_id() -> str:
    return f"{ONLINE_HANDOFF_ID_PREFIX}{uuid.uuid4().hex}"


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)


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


def _make_plan_in_world(
    session: Session,
    w: dict[str, Any],
    *,
    with_readback: bool = True,
    description: str = "P4-3 handoff storage",
    amount: str = "50.00",
) -> dict[str, Any]:
    req_reg, op_res, cleaned, op_fp = _make_req_and_op(
        session, w, description=description, amount=amount
    )
    read_cap = w["read_cap"]
    preview_spec = PlanStepSpec(
        step_id="step_preview",
        action_id="claim.read",
        call_role="preview",
        service_key=w["service"].service_key,
        tool_contract_id=read_cap.tool_contract_id,
        tool_contract_version=read_cap.tool_contract_version,
        tool_contract_hash=read_cap.tool_contract_hash,
        resource_scope=_connector_scope(REIMB_CONNECTOR_ID),
        argument_template={"claim_id": 1},
        allowed_output_fields=(),
        completion_condition=_hub_completion_condition(),
        operation_key=op_res.operation.operation_key,
        operation_fingerprint=op_fp,
        estimated_calls=1,
        estimated_cost_units=Decimal("5"),
        timeout_seconds=120,
    )
    write_spec = _build_write_step(
        w,
        cleaned_content=cleaned,
        op_key=op_res.operation.operation_key,
        op_fp=op_fp,
    )
    write_spec = dataclasses.replace(write_spec, depends_on=("step_preview",))
    steps: tuple[PlanStepSpec, ...] = (preview_spec, write_spec)
    op_bindings = {
        "step_preview": op_res.operation.id,
        "step_write": op_res.operation.id,
    }
    if with_readback:
        read_spec = _build_read_step(
            w,
            op_key=op_res.operation.operation_key,
            op_fp=op_fp,
            argument_template={"claim_id": 1},
            allowed_input_fields=(),
            depends_on=("step_write",),
        )
        steps = (preview_spec, write_spec, read_spec)
        op_bindings["step_read"] = op_res.operation.id

    plan, step_rows = _submit_and_activate(
        session,
        w,
        req_reg=req_reg,
        plan_id=f"plan_{uuid.uuid4().hex[:12]}",
        steps=steps,
        operation_bindings=op_bindings,
        max_calls=10,
        max_cost_units=Decimal("100"),
    )
    session.flush()
    return {
        "world": w,
        "request": req_reg.request,
        "op": op_res.operation,
        "plan": plan,
        "steps": step_rows,
    }


def _make_plan_ctx(
    session: Session,
    *,
    with_readback: bool = True,
) -> dict[str, Any]:
    return _make_plan_in_world(
        session, _setup_p4_2_world(session), with_readback=with_readback
    )


def _handoff_kwargs(
    ctx: dict[str, Any],
    *,
    with_readback: bool = True,
    **overrides: Any,
) -> dict[str, Any]:
    w = ctx["world"]
    now = w["now"]
    plan = ctx["plan"]
    steps: dict[str, PlanStep] = ctx["steps"]
    write_step = steps["step_write"]
    kwargs: dict[str, Any] = {
        "handoff_id": _new_hof_id(),
        "status": "PENDING",
        "company_id": w["org"].company.id,
        "request_id": ctx["request"].id,
        "plan_row_id": plan.id,
        "step_row_id": write_step.id,
        "preview_step_row_id": steps["step_preview"].id,
        "readback_step_row_id": steps["step_read"].id if with_readback else None,
        "employee_id": w["org"].employee.id,
        "operation_id": ctx["op"].id,
        "plan_id": plan.plan_id,
        "revision": plan.revision,
        "step_id": write_step.step_id,
        "requester_principal_id": w["actor"].governance.principal_id,
        "tool_name": "files_write",
        "object_version": "etag-v1",
        "intent_hash": _sha256("intent-v1"),
        "created_at": now,
        "expires_at": now + timedelta(minutes=5),
        "updated_at": now,
    }
    kwargs.update(overrides)
    return kwargs


def _attach_task_and_call(
    session: Session,
    ctx: dict[str, Any],
    step: PlanStep,
    *,
    task_payload_hash: str | None = None,
    state: str = "draft",
    created_at: datetime | None = None,
    replaces_binding_id: int | None = None,
) -> tuple[Task, PlanBudgetLedger]:
    w = ctx["world"]
    ts = created_at or w["now"]
    plan = ctx["plan"]
    org = w["org"]
    actor = w["actor"]
    task_id = f"task_{uuid.uuid4().hex[:12]}"
    call_id = f"call_{uuid.uuid4().hex[:12]}"
    ph = task_payload_hash or _sha256(f"payload-{task_id}")
    task = Task(
        company_id=org.company.id,
        task_id=task_id,
        idempotency_key=f"idem_{uuid.uuid4().hex[:12]}",
        request_hash=_sha256(f"req-{task_id}"),
        correlation_id=f"corr_{uuid.uuid4().hex[:12]}",
        requester_principal_id=actor.governance.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=actor.governance.principal_id,
        owner_employee_id=org.employee.id,
        owner_account_status="active",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        record_completeness="complete",
        payload_hash=ph,
        state=state,
        attempt=1 if state in {"running", "succeeded", "failed", "timed_out"} else 0,
        created_at=ts,
        completed_at=ts if state == "succeeded" else None,
    )
    session.add(task)
    session.flush()
    session.add(
        PlanStepTask(
            company_id=org.company.id,
            request_id=ctx["request"].id,
            plan_row_id=plan.id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            step_row_id=step.id,
            step_id=step.step_id,
            task_id=task_id,
            call_role=step.call_role,
            binding_status="active",
            replaces_binding_id=replaces_binding_id,
            bound_at=ts,
            created_at=ts,
            updated_at=ts,
        )
    )
    session.flush()
    ledger = PlanBudgetLedger(
        call_id=call_id,
        company_id=org.company.id,
        request_id=ctx["request"].id,
        plan_row_id=plan.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task_id,
        call_role=step.call_role,
        attempt=1,
        cost_units=Decimal("1"),
        recorded_at=ts,
    )
    session.add(ledger)
    session.flush()
    return task, ledger


def _assert_rejected(
    session: Session,
    fn: Any,
    *,
    expect_unique: bool = False,
) -> None:
    with pytest.raises((IntegrityError, DBAPIError)) as exc_info:
        with session.begin_nested():
            fn()
            session.flush()
    if expect_unique:
        assert _sqlstate(exc_info.value) == "23505"


def test_0028_migration_metadata_and_self_contained() -> None:
    script = ScriptDirectory.from_config(alembic_config())
    assert script.get_heads() == ["0032_upstream_oauth_connections"]
    rev_0029 = script.get_revision("0029_step_outputs_invoice")
    assert rev_0029 is not None and rev_0029.down_revision == "0028_online_handoffs"
    rev = script.get_revision("0028_online_handoffs")
    assert rev is not None and rev.down_revision == "0027_step_outputs"

    mig_path: Path = REPO_ROOT / "migrations" / "versions" / "0028_online_handoffs.py"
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


def test_online_handoff_full_lifecycle_with_readback(session: Session) -> None:
    ctx = _make_plan_ctx(session, with_readback=True)
    now = ctx["world"]["now"]
    steps = ctx["steps"]

    # 1. Initial PENDING without preview_task_id; evidence_refs defaults to [].
    hof = OnlineHandoff(**_handoff_kwargs(ctx))
    session.add(hof)
    session.flush()
    assert hof.id > 0
    assert hof.status == "PENDING"
    assert hof.preview_task_id is None
    assert hof.evidence_refs == []

    # 2. Preview submit binds preview_task_id and preview_call_id.
    prev_task, prev_ledger = _attach_task_and_call(session, ctx, steps["step_preview"])
    hof.preview_task_id = prev_task.task_id
    hof.preview_call_id = prev_ledger.call_id
    hof.updated_at = now + timedelta(seconds=10)
    session.flush()

    # 3. Preview result fills preview_hash and preview_expires_at (requires succeeded preview).
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof.id)
            .values(
                preview_hash=_sha256("preview-with-plan-state"),
                preview_expires_at=now + timedelta(minutes=10),
            )
        ),
    )
    prev_task.state = "succeeded"
    prev_task.attempt = 1
    prev_task.completed_at = now + timedelta(seconds=15)
    session.flush()
    hof.preview_hash = _sha256("preview-with-plan-state")
    hof.preview_expires_at = now + timedelta(minutes=10)
    hof.evidence_refs = ["evidence:nc:preview:ok"]
    hof.updated_at = now + timedelta(seconds=20)
    session.flush()

    # 4. Bind write task and original B2 payload_hash -> BOUND.
    write_payload_hash = _sha256("b2-write-payload")
    write_task, write_ledger = _attach_task_and_call(
        session,
        ctx,
        steps["step_write"],
        task_payload_hash=write_payload_hash,
        created_at=now + timedelta(seconds=25),
    )
    hof.status = "BOUND"
    hof.task_id = write_task.task_id
    hof.payload_hash = write_payload_hash
    hof.bound_at = now + timedelta(seconds=30)
    hof.updated_at = now + timedelta(seconds=30)
    session.flush()

    # 5. BOUND submission writes write_call_id; readback binds later.
    hof.write_call_id = write_ledger.call_id
    hof.updated_at = now + timedelta(seconds=40)
    session.flush()

    rb_task, rb_ledger = _attach_task_and_call(
        session, ctx, steps["step_read"], state="succeeded"
    )
    hof.readback_task_id = rb_task.task_id
    hof.readback_call_id = rb_ledger.call_id
    hof.updated_at = now + timedelta(seconds=50)
    session.flush()

    # 6. COMPLETED requires succeeded write task (and readback task when configured).
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof.id)
            .values(
                status="COMPLETED",
                completed_at=now + timedelta(seconds=60),
                closed_at=now + timedelta(seconds=60),
                evidence_refs=["evidence:nc:preview:ok", "evidence:nc:readback:ok"],
            )
        ),
    )
    write_task.state = "succeeded"
    write_task.attempt = 1
    write_task.completed_at = now + timedelta(seconds=55)
    session.flush()

    hof.status = "COMPLETED"
    hof.completed_at = now + timedelta(seconds=60)
    hof.closed_at = now + timedelta(seconds=60)
    hof.evidence_refs = ["evidence:nc:preview:ok", "evidence:nc:readback:ok"]
    hof.updated_at = now + timedelta(seconds=60)
    session.commit()

    # Terminal row is immutable and cannot be deleted.
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof.id)
            .values(updated_at=now + timedelta(seconds=70))
        ),
    )
    _assert_rejected(
        session,
        lambda: session.execute(delete(OnlineHandoff).where(OnlineHandoff.id == hof.id)),
    )


def test_online_handoff_constraints_and_guards(session: Session) -> None:
    ctx = _make_plan_ctx(session, with_readback=False)
    w = ctx["world"]
    now = w["now"]
    steps = ctx["steps"]

    # Bad inserts: lowercase status, bad id/hash, non-PENDING initial, wrong step roles/identity.
    bad_hash = "a" * 64
    bad_cases = [
        {"handoff_id": "bad_12345"},
        {"status": "pending"},
        {"status": "EXPIRED", "closed_at": now, "close_reason": "expired"},
        {"intent_hash": bad_hash},
        {"tool_name": "Invalid Tool!"},
        {"object_version": "   "},
        {"requester_principal_id": "prin_999999"},
        {"employee_id": w["org"].manager.id},
        {"preview_step_row_id": steps["step_write"].id},
        {"step_row_id": steps["step_preview"].id, "step_id": "step_preview"},
        {"evidence_refs": ["not-an-evidence-ref"]},
        {"expires_at": now},
    ]
    for patch in bad_cases:
        _assert_rejected(
            session, lambda p=patch: session.add(OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False, **p)))
        )

    # First open handoff succeeds; second open handoff on same write step fails (23505).
    hof1 = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))
    session.add(hof1)
    session.flush()
    _assert_rejected(
        session,
        lambda: session.add(OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))),
        expect_unique=True,
    )

    # Immutable & invalid transition checks on PENDING.
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof1.id)
            .values(intent_hash=_sha256("tampered"))
        ),
    )
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof1.id)
            .values(
                status="COMPLETED",
                completed_at=now + timedelta(seconds=10),
                closed_at=now + timedelta(seconds=10),
                evidence_refs=["evidence:nc:ok"],
            )
        ),
    )
    _assert_rejected(
        session,
        lambda: session.execute(delete(OnlineHandoff).where(OnlineHandoff.id == hof1.id)),
    )

    # Close hof1 as CANCELLED; new handoff on same write step is then allowed.
    hof1.status = "CANCELLED"
    hof1.closed_at = now + timedelta(seconds=10)
    hof1.close_reason = "user_cancelled"
    session.flush()

    prev_task, prev_ledger = _attach_task_and_call(
        session, ctx, steps["step_preview"], state="succeeded"
    )
    hof2 = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))
    session.add(hof2)
    session.flush()

    # Bind preview result on hof2.
    hof2.preview_task_id = prev_task.task_id
    hof2.preview_call_id = prev_ledger.call_id
    hof2.preview_hash = _sha256("preview-ok")
    hof2.preview_expires_at = now + timedelta(minutes=10)
    hof2.evidence_refs = ["evidence:nc:preview:2"]
    session.flush()

    # Expired pre-binding refuses PENDING -> BOUND.
    write_ph = _sha256("write-ph-2")
    write_task, write_ledger = _attach_task_and_call(
        session,
        ctx,
        steps["step_write"],
        task_payload_hash=write_ph,
        state="succeeded",
    )
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof2.id)
            .values(
                status="BOUND",
                task_id=write_task.task_id,
                payload_hash=write_ph,
                bound_at=hof2.expires_at,
            )
        ),
    )

    # Valid bind (PENDING -> BOUND), then write_call_id while BOUND.
    hof2.status = "BOUND"
    hof2.task_id = write_task.task_id
    hof2.payload_hash = write_ph
    hof2.bound_at = now + timedelta(seconds=20)
    session.flush()

    hof2.write_call_id = write_ledger.call_id
    session.flush()

    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff).where(OnlineHandoff.id == hof2.id).values(status="PENDING")
        ),
    )
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff).where(OnlineHandoff.id == hof2.id).values(evidence_refs=[])
        ),
    )

    # Readback-optional handoff completes cleanly without readback task/call.
    hof2.status = "COMPLETED"
    hof2.completed_at = now + timedelta(seconds=30)
    hof2.closed_at = now + timedelta(seconds=30)
    session.flush()

    # Duplicate task/call binding across rows rejected (23505).
    hof3 = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))
    session.add(hof3)
    session.flush()
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof3.id)
            .values(preview_task_id=prev_task.task_id)
        ),
        expect_unique=True,
    )
    session.commit()


def test_0028_downgrade_blocked_when_non_empty_and_roundtrips_when_empty(
    engine: Engine,
    session: Session,
) -> None:
    ctx = _make_plan_ctx(session, with_readback=False)
    hof = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))
    session.add(hof)
    session.commit()
    session.rollback()

    config = alembic_config()
    try:
        with pytest.raises(RuntimeError, match="online_handoffs"):
            command.downgrade(config, "0027_step_outputs")
        assert session.scalar(select(OnlineHandoff.id)) is not None

        session.rollback()
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)

        command.downgrade(config, "0027_step_outputs")
        assert "online_handoffs" not in set(inspect(engine).get_table_names())

        command.upgrade(config, "head")
        assert "online_handoffs" in set(inspect(engine).get_table_names())
    finally:
        session.rollback()
        command.upgrade(config, "head")


def test_online_handoff_model_and_0028_schema_parity(engine: Engine) -> None:
    insp = inspect(engine)
    db_cols = {col["name"]: col for col in insp.get_columns("online_handoffs")}
    orm_cols = {col.name: col for col in OnlineHandoff.__table__.columns}
    assert set(db_cols.keys()) == set(orm_cols.keys())
    for name, orm_col in orm_cols.items():
        assert db_cols[name]["nullable"] == orm_col.nullable, name

    db_pk = insp.get_pk_constraint("online_handoffs")
    assert db_pk["name"] == "pk_online_handoffs"
    assert db_pk["constrained_columns"] == ["id"]

    db_fks = {fk["name"]: fk for fk in insp.get_foreign_keys("online_handoffs")}
    orm_fks = {
        fk.name: fk
        for fk in OnlineHandoff.__table__.constraints
        if fk.__class__.__name__ == "ForeignKeyConstraint"
    }
    assert set(db_fks.keys()) == set(orm_fks.keys())
    deferred_fk_names = {
        "fk_online_handoffs_preview_call_id_ledger",
        "fk_online_handoffs_write_call_id_ledger",
        "fk_online_handoffs_readback_call_id_ledger",
    }
    with engine.connect() as conn:
        for fk_name in deferred_fk_names:
            row = conn.execute(
                text(
                    "SELECT condeferrable, condeferred "
                    "FROM pg_constraint "
                    "WHERE conrelid = 'public.online_handoffs'::regclass "
                    "AND conname = :name"
                ),
                {"name": fk_name},
            ).one()
            assert tuple(row) == (True, True), fk_name

        db_cks = set(
            conn.scalars(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE conrelid = 'public.online_handoffs'::regclass "
                    "AND contype = 'c'"
                )
            )
        )
        db_uqs = set(
            conn.scalars(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE conrelid = 'public.online_handoffs'::regclass "
                    "AND contype = 'u'"
                )
            )
        )
        trg_row = conn.execute(
            text(
                "SELECT tgdeferrable, tginitdeferred "
                "FROM pg_trigger "
                "WHERE tgrelid = 'public.online_handoffs'::regclass "
                "AND tgname = 'trg_online_handoffs_ledger_binding_guard'"
            )
        ).one()
        assert tuple(trg_row) == (True, True)

        secdef_rows = conn.execute(
            text(
                "SELECT proname, prosecdef FROM pg_proc "
                "WHERE pronamespace = 'public'::regnamespace "
                "AND proname = ANY(:names)"
            ),
            {
                "names": [
                    "online_handoffs_insert_guard",
                    "online_handoffs_update_guard",
                    "online_handoffs_delete_guard",
                    "online_handoffs_ledger_binding_guard",
                ]
            },
        ).all()
        assert len(secdef_rows) == 4
        assert all(not row.prosecdef for row in secdef_rows)

    orm_cks = {
        c.name
        for c in OnlineHandoff.__table__.constraints
        if c.__class__.__name__ == "CheckConstraint"
    }
    orm_uqs = {
        c.name
        for c in OnlineHandoff.__table__.constraints
        if c.__class__.__name__ == "UniqueConstraint"
    }
    assert db_cks == orm_cks
    assert db_uqs == orm_uqs

    db_indexes = {
        idx["name"]
        for idx in insp.get_indexes("online_handoffs")
        if not idx.get("duplicates_constraint")
    }
    orm_indexes = {idx.name for idx in OnlineHandoff.__table__.indexes}
    assert db_indexes == orm_indexes


def _make_task_and_binding_without_ledger(
    session: Session,
    ctx: dict[str, Any],
    step: PlanStep,
    *,
    task_payload_hash: str | None = None,
    state: str = "draft",
    created_at: datetime | None = None,
) -> tuple[Task, str]:
    w = ctx["world"]
    ts = created_at or w["now"]
    plan = ctx["plan"]
    org = w["org"]
    actor = w["actor"]
    task_id = f"task_{uuid.uuid4().hex[:12]}"
    call_id = f"call_{uuid.uuid4().hex[:12]}"
    ph = task_payload_hash or _sha256(f"payload-{task_id}")
    task = Task(
        company_id=org.company.id,
        task_id=task_id,
        idempotency_key=f"idem_{uuid.uuid4().hex[:12]}",
        request_hash=_sha256(f"req-{task_id}"),
        correlation_id=f"corr_{uuid.uuid4().hex[:12]}",
        requester_principal_id=actor.governance.principal_id,
        requester_employee_id=org.employee.id,
        owner_principal_id=actor.governance.principal_id,
        owner_employee_id=org.employee.id,
        owner_account_status="active",
        execution_mode="governed_resource_access",
        dispatch_mode="online",
        record_completeness="complete",
        payload_hash=ph,
        state=state,
        attempt=1 if state == "succeeded" else 0,
        created_at=ts,
        completed_at=ts if state == "succeeded" else None,
    )
    session.add(task)
    session.flush()
    session.add(
        PlanStepTask(
            company_id=org.company.id,
            request_id=ctx["request"].id,
            plan_row_id=plan.id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            step_row_id=step.id,
            step_id=step.step_id,
            task_id=task_id,
            call_role=step.call_role,
            binding_status="active",
            bound_at=ts,
            created_at=ts,
            updated_at=ts,
        )
    )
    session.flush()
    return task, call_id


def _insert_ledger(
    session: Session,
    ctx: dict[str, Any],
    step: PlanStep,
    task: Task,
    call_id: str,
) -> PlanBudgetLedger:
    ledger = PlanBudgetLedger(
        call_id=call_id,
        company_id=ctx["world"]["org"].company.id,
        request_id=ctx["request"].id,
        plan_row_id=ctx["plan"].id,
        plan_id=ctx["plan"].plan_id,
        revision=ctx["plan"].revision,
        step_row_id=step.id,
        step_id=step.step_id,
        task_id=task.task_id,
        call_role=step.call_role,
        attempt=1,
        cost_units=Decimal("1"),
        recorded_at=ctx["world"]["now"],
    )
    session.add(ledger)
    session.flush()
    return ledger


def test_online_handoff_prewrite_call_ids_deferred_until_commit(
    session: Session,
) -> None:
    ctx = _make_plan_ctx(session, with_readback=True)
    now = ctx["world"]["now"]
    steps = ctx["steps"]

    hof = OnlineHandoff(**_handoff_kwargs(ctx))
    session.add(hof)
    session.flush()

    # Pre-write all three *_call_id BEFORE PlanBudgetLedger rows exist in same tx.
    prev_task, prev_call_id = _make_task_and_binding_without_ledger(
        session, ctx, steps["step_preview"], state="succeeded"
    )
    hof.preview_task_id = prev_task.task_id
    hof.preview_call_id = prev_call_id
    hof.preview_hash = _sha256("preview-deferred")
    hof.preview_expires_at = now + timedelta(minutes=10)
    hof.evidence_refs = ["evidence:nc:preview:deferred"]
    session.flush()

    write_ph = _sha256("write-deferred")
    write_task, write_call_id = _make_task_and_binding_without_ledger(
        session, ctx, steps["step_write"], task_payload_hash=write_ph, state="succeeded"
    )
    hof.status = "BOUND"
    hof.task_id = write_task.task_id
    hof.payload_hash = write_ph
    hof.bound_at = now + timedelta(seconds=10)
    hof.write_call_id = write_call_id
    session.flush()

    rb_task, rb_call_id = _make_task_and_binding_without_ledger(
        session, ctx, steps["step_read"], state="succeeded"
    )
    hof.readback_task_id = rb_task.task_id
    hof.readback_call_id = rb_call_id
    # COMPLETED with closed_at=None matches app.plans.handoffs.settle_call.
    hof.status = "COMPLETED"
    hof.completed_at = now + timedelta(seconds=20)
    hof.evidence_refs = [
        "evidence:nc:preview:deferred",
        "evidence:nc:readback:deferred",
    ]
    session.flush()

    # Now insert matching ledger entries in the same transaction, then commit.
    _insert_ledger(session, ctx, steps["step_preview"], prev_task, prev_call_id)
    _insert_ledger(session, ctx, steps["step_write"], write_task, write_call_id)
    _insert_ledger(session, ctx, steps["step_read"], rb_task, rb_call_id)
    session.commit()


@pytest.mark.parametrize("phase", ["preview", "write", "readback"])
def test_online_handoff_missing_ledger_rejected_at_commit(
    session: Session,
    phase: str,
) -> None:
    ctx = _make_plan_ctx(session, with_readback=True)
    now = ctx["world"]["now"]
    steps = ctx["steps"]

    hof = OnlineHandoff(**_handoff_kwargs(ctx))
    session.add(hof)
    session.flush()

    if phase == "preview":
        prev_task, prev_call_id = _make_task_and_binding_without_ledger(
            session, ctx, steps["step_preview"]
        )
        hof.preview_task_id = prev_task.task_id
        hof.preview_call_id = prev_call_id
        session.flush()  # deferred: allowed before commit
    elif phase == "write":
        prev_task, prev_ledger = _attach_task_and_call(
            session, ctx, steps["step_preview"], state="succeeded"
        )
        write_ph = _sha256("write-missing-ledger")
        write_task, write_call_id = _make_task_and_binding_without_ledger(
            session, ctx, steps["step_write"], task_payload_hash=write_ph
        )
        hof.preview_task_id = prev_task.task_id
        hof.preview_call_id = prev_ledger.call_id
        hof.preview_hash = _sha256("preview-ok")
        hof.preview_expires_at = now + timedelta(minutes=10)
        hof.status = "BOUND"
        hof.task_id = write_task.task_id
        hof.payload_hash = write_ph
        hof.bound_at = now + timedelta(seconds=10)
        hof.write_call_id = write_call_id
        session.flush()  # deferred: allowed before commit
    else:
        prev_task, prev_ledger = _attach_task_and_call(
            session, ctx, steps["step_preview"], state="succeeded"
        )
        write_ph = _sha256("write-ok-rb-missing")
        write_task, write_ledger = _attach_task_and_call(
            session, ctx, steps["step_write"], task_payload_hash=write_ph
        )
        rb_task, rb_call_id = _make_task_and_binding_without_ledger(
            session, ctx, steps["step_read"]
        )
        hof.preview_task_id = prev_task.task_id
        hof.preview_call_id = prev_ledger.call_id
        hof.preview_hash = _sha256("preview-ok")
        hof.preview_expires_at = now + timedelta(minutes=10)
        hof.status = "BOUND"
        hof.task_id = write_task.task_id
        hof.payload_hash = write_ph
        hof.bound_at = now + timedelta(seconds=10)
        hof.write_call_id = write_ledger.call_id
        hof.readback_task_id = rb_task.task_id
        hof.readback_call_id = rb_call_id
        session.flush()  # deferred: allowed before commit

    with pytest.raises((IntegrityError, DBAPIError)):
        session.commit()
    session.rollback()


def test_online_handoff_mismatched_ledger_rejected_at_commit(
    session: Session,
) -> None:
    # 1. Wrong task / step / call_role within the same plan.
    ctx = _make_plan_ctx(session, with_readback=True)
    steps = ctx["steps"]
    hof = OnlineHandoff(**_handoff_kwargs(ctx))
    session.add(hof)
    session.flush()

    prev_task, _prev_call = _make_task_and_binding_without_ledger(
        session, ctx, steps["step_preview"]
    )
    _write_task, write_ledger = _attach_task_and_call(
        session, ctx, steps["step_write"]
    )
    hof.preview_task_id = prev_task.task_id
    hof.preview_call_id = write_ledger.call_id
    session.flush()  # deferred: not checked until commit

    with pytest.raises((IntegrityError, DBAPIError), match="plan_budget_ledger"):
        session.commit()
    session.rollback()

    # 2. Wrong plan_row_id / plan_id / revision (ledger belongs to another plan in same world).
    w = ctx["world"]
    ctx_a = _make_plan_in_world(
        session,
        w,
        with_readback=False,
        description="P4-3 first plan",
        amount="50.00",
    )
    ctx_b = _make_plan_in_world(
        session,
        w,
        with_readback=False,
        description="P4-3 second plan",
        amount="60.00",
    )
    hof_a = OnlineHandoff(**_handoff_kwargs(ctx_a, with_readback=False))
    session.add(hof_a)
    session.flush()

    prev_a, _prev_call_a = _make_task_and_binding_without_ledger(
        session, ctx_a, ctx_a["steps"]["step_preview"]
    )
    _prev_b, prev_ledger_b = _attach_task_and_call(
        session, ctx_b, ctx_b["steps"]["step_preview"]
    )
    hof_a.preview_task_id = prev_a.task_id
    hof_a.preview_call_id = prev_ledger_b.call_id
    session.flush()  # deferred: not checked until commit

    with pytest.raises((IntegrityError, DBAPIError), match="plan_budget_ledger"):
        session.commit()
    session.rollback()


def test_online_handoff_cannot_close_after_write_call_id(session: Session) -> None:
    ctx = _make_plan_ctx(session, with_readback=False)
    now = ctx["world"]["now"]
    steps = ctx["steps"]

    hof = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=False))
    session.add(hof)
    session.flush()

    prev_task, prev_ledger = _attach_task_and_call(
        session, ctx, steps["step_preview"], state="succeeded"
    )
    write_ph = _sha256("write-no-close")
    write_task, write_ledger = _attach_task_and_call(
        session, ctx, steps["step_write"], task_payload_hash=write_ph
    )
    hof.preview_task_id = prev_task.task_id
    hof.preview_call_id = prev_ledger.call_id
    hof.preview_hash = _sha256("preview-no-close")
    hof.preview_expires_at = now + timedelta(minutes=10)
    hof.status = "BOUND"
    hof.task_id = write_task.task_id
    hof.payload_hash = write_ph
    hof.bound_at = now + timedelta(seconds=10)
    hof.write_call_id = write_ledger.call_id
    session.flush()

    for target in ("EXPIRED", "CANCELLED"):
        _assert_rejected(
            session,
            lambda t=target: session.execute(
                update(OnlineHandoff)
                .where(OnlineHandoff.id == hof.id)
                .values(
                    status=t,
                    closed_at=now + timedelta(seconds=20),
                    close_reason="should_fail",
                )
            ),
        )
    session.commit()


def test_online_handoff_readback_retry_and_pre_preview_and_close_guards(
    session: Session,
) -> None:
    ctx = _make_plan_ctx(session, with_readback=True)
    now = ctx["world"]["now"]
    steps = ctx["steps"]

    hof = OnlineHandoff(**_handoff_kwargs(ctx, with_readback=True))
    session.add(hof)
    session.flush()

    prev_task, prev_ledger = _attach_task_and_call(
        session,
        ctx,
        steps["step_preview"],
        state="succeeded",
        created_at=now + timedelta(seconds=15),
    )
    hof.preview_task_id = prev_task.task_id
    hof.preview_call_id = prev_ledger.call_id
    hof.preview_hash = _sha256("preview-guards")
    hof.preview_expires_at = now + timedelta(minutes=10)
    hof.evidence_refs = ["evidence:nc:preview:guards"]
    session.flush()

    # 1. Pre-preview write task (created_at < preview_completed_at) is rejected.
    stale_ph = _sha256("stale-write")
    stale_write_task, _stale_ledger = _attach_task_and_call(
        session,
        ctx,
        steps["step_write"],
        task_payload_hash=stale_ph,
        created_at=now + timedelta(seconds=5),
    )
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof.id)
            .values(
                status="BOUND",
                task_id=stale_write_task.task_id,
                payload_hash=stale_ph,
                bound_at=now + timedelta(seconds=20),
            )
        ),
    )

    # Supersede stale binding and create a fresh post-preview write task.
    stale_binding = session.scalar(
        select(PlanStepTask).where(PlanStepTask.task_id == stale_write_task.task_id)
    )
    assert stale_binding is not None
    stale_binding.binding_status = "superseded"
    stale_binding.deactivation_reason = "replaced"
    stale_binding.deactivated_at = now + timedelta(seconds=21)
    session.flush()

    write_ph = _sha256("fresh-write")
    write_task, write_ledger = _attach_task_and_call(
        session,
        ctx,
        steps["step_write"],
        task_payload_hash=write_ph,
        created_at=now + timedelta(seconds=22),
        replaces_binding_id=stale_binding.id,
    )
    hof.status = "BOUND"
    hof.task_id = write_task.task_id
    hof.payload_hash = write_ph
    hof.bound_at = now + timedelta(seconds=25)
    session.flush()

    # 2. Closing BOUND handoff when write_task is timed_out or needs_human is rejected.
    for blocked_state in ("timed_out", "needs_human"):
        write_task.state = blocked_state
        write_task.stop_confirmed = True
        write_task.completed_at = now + timedelta(seconds=26)
        session.flush()
        _assert_rejected(
            session,
            lambda: session.execute(
                update(OnlineHandoff)
                .where(OnlineHandoff.id == hof.id)
                .values(
                    status="CANCELLED",
                    closed_at=now + timedelta(seconds=26),
                    close_reason="should_fail",
                )
            ),
        )

    write_task.state = "succeeded"
    write_task.attempt = 1
    write_task.completed_at = now + timedelta(seconds=28)
    hof.write_call_id = write_ledger.call_id
    session.flush()

    # 3. Readback retry: rejected while prior readback is running, allowed once failed/timed_out.
    rb_task_1, rb_ledger_1 = _attach_task_and_call(
        session,
        ctx,
        steps["step_read"],
        state="running",
        created_at=now + timedelta(seconds=30),
    )
    hof.readback_task_id = rb_task_1.task_id
    hof.readback_call_id = rb_ledger_1.call_id
    session.flush()

    rb_binding_1 = session.scalar(
        select(PlanStepTask).where(PlanStepTask.task_id == rb_task_1.task_id)
    )
    assert rb_binding_1 is not None
    rb_binding_1.binding_status = "superseded"
    rb_binding_1.deactivation_reason = "readback_retry"
    rb_binding_1.deactivated_at = now + timedelta(seconds=32)
    session.flush()

    rb_task_2, rb_ledger_2 = _attach_task_and_call(
        session,
        ctx,
        steps["step_read"],
        state="succeeded",
        created_at=now + timedelta(seconds=33),
        replaces_binding_id=rb_binding_1.id,
    )
    _assert_rejected(
        session,
        lambda: session.execute(
            update(OnlineHandoff)
            .where(OnlineHandoff.id == hof.id)
            .values(
                readback_task_id=rb_task_2.task_id,
                readback_call_id=rb_ledger_2.call_id,
            )
        ),
    )

    rb_task_1.state = "timed_out"
    rb_task_1.stop_confirmed = True
    rb_task_1.completed_at = now + timedelta(seconds=34)
    session.flush()

    hof.readback_task_id = rb_task_2.task_id
    hof.readback_call_id = rb_ledger_2.call_id
    hof.updated_at = now + timedelta(seconds=35)
    session.flush()

    hof.status = "COMPLETED"
    hof.completed_at = now + timedelta(seconds=36)
    hof.evidence_refs = ["evidence:nc:preview:guards", "evidence:nc:readback:retry"]
    hof.updated_at = now + timedelta(seconds=36)
    session.commit()
