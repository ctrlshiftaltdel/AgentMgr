"""Migration 0029 dedicated tests (P4-4 / Issue #204).

Migration ``0029_step_outputs_invoice`` widens the
``step_outputs_insert_guard`` trigger function so the immutable
``step_outputs`` table accepts the archive `file_id` family next to the
frozen reimbursement `claim_id` family from 0027.  Unlike 0027/0028 it
creates no tables and drops nothing: `upgrade` and `downgrade` each only
run `CREATE OR REPLACE FUNCTION` (the downgrade restores the 0027 guard
verbatim), so the migration is reversible regardless of table contents and
existing `step_outputs` rows must survive both directions untouched.

Covered here against the real isolated PostgreSQL database:
* single Alembic head, revision chain 0028 -> 0029, frozen module
  (zero `app.*` imports, so the trigger can never drift with app code);
* upgrade / downgrade / upgrade round trip with guard-function identity,
  trigger attachment, and zero autogenerate model drift at head;
* runtime-role separation: a least-privilege NOLOGIN role may SELECT the
  table but cannot ALTER it or drop the insert-guard trigger;
* downgrade with a real (non-empty) `step_outputs` row: succeeds, the row
  is preserved verbatim, the restored 0027 guard no longer admits the
  archive family, and re-upgrading re-arms the 0029 guard;
* historical upgrade compatibility: head -> 0025 with the P4 tables empty,
  then stepwise re-upgrade through 0026/0027/0028 back to head.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Any

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.plans.models import StepOutput
from app.tests.conftest import (
    REPO_ROOT,
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.test_p4_2_storage import (
    _execute_succeeded_claim_step,
    _sqlstate,
)

PREV_REV = "0028_online_handoffs"
TARGET_REV = "0029_step_outputs_invoice"
HEAD_REV = "0032_upstream_oauth_connections"
MIGRATION_PATH = REPO_ROOT / "migrations" / "versions" / "0029_step_outputs_invoice.py"
RUNTIME_ROLE = "p44_migration_runtime_probe"

# Markers that distinguish the 0029 guard function (both output families)
# from the verbatim 0027 guard restored by downgrade (claim family only).
GUARD_0029_MARKERS = ("nextcloud_archive_file", "ver_nextcloud_b2")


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


def _guard_source(engine: Engine) -> str:
    with engine.connect() as conn:
        return str(
            conn.execute(
                text(
                    "SELECT p.prosrc FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "WHERE p.proname = 'step_outputs_insert_guard' "
                    "AND n.nspname = 'public'"
                )
            ).scalar_one()
        )


def _trigger_attached(engine: Engine, trigger: str) -> bool:
    with engine.connect() as conn:
        return (
            conn.execute(
                text(
                    "SELECT 1 FROM pg_trigger "
                    "WHERE tgrelid = 'public.step_outputs'::regclass "
                    "AND tgname = :trigger AND NOT tgisinternal"
                ),
                {"trigger": trigger},
            ).first()
            is not None
        )


def _alembic_version(engine: Engine) -> str:
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).fetchall()
    assert len(rows) == 1, f"alembic_version must hold exactly one row: {rows}"
    return str(rows[0][0])


def _truncate_plan_tables(engine: Engine) -> None:
    """Empty every P4 table so 0026-0028 downgrade guards permit rollback."""
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE online_handoffs, step_outputs, plan_budget_ledger, "
                "plan_step_tasks, plan_steps, plans RESTART IDENTITY CASCADE"
            )
        )


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names())


def test_0029_single_head_chain_and_frozen_module() -> None:
    script = ScriptDirectory.from_config(alembic_config())
    assert script.get_heads() == [HEAD_REV]
    rev = script.get_revision(TARGET_REV)
    assert rev is not None and rev.down_revision == PREV_REV
    rev_prev = script.get_revision(PREV_REV)
    assert rev_prev is not None and rev_prev.down_revision == "0027_step_outputs"

    # Frozen migration: like 0026-0028 it must never import application code.
    tree = ast.parse(MIGRATION_PATH.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert [n for n in imported if n == "app" or n.startswith("app.")] == []


def test_0029_roundtrip_and_model_drift(engine: Engine) -> None:
    cfg = alembic_config()
    try:
        command.upgrade(cfg, "head")
        assert _alembic_version(engine) == HEAD_REV
        assert _trigger_attached(engine, "trg_step_outputs_insert_guard")
        source = _guard_source(engine)
        for marker in GUARD_0029_MARKERS:
            assert marker in source, "0029 archive family must be active at head"

        command.downgrade(cfg, PREV_REV)
        assert _alembic_version(engine) == PREV_REV
        assert _trigger_attached(engine, "trg_step_outputs_insert_guard")
        reverted = _guard_source(engine)
        for marker in GUARD_0029_MARKERS:
            assert marker not in reverted, "downgrade must restore the 0027 guard"
        assert "internal.reimbursement" in reverted

        command.upgrade(cfg, "head")
        assert _alembic_version(engine) == HEAD_REV
        reactivated = _guard_source(engine)
        for marker in GUARD_0029_MARKERS:
            assert marker in reactivated
        # Zero autogenerate drift between models and migrated schema.
        command.check(cfg)
    finally:
        command.upgrade(cfg, "head")


def test_0029_runtime_role_alter_rejected(engine: Engine) -> None:
    cfg = alembic_config()
    command.upgrade(cfg, "head")
    role_created = False
    try:
        with engine.begin() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
                {"role": RUNTIME_ROLE},
            ).first()
            if exists is None:
                conn.execute(text(f"CREATE ROLE {RUNTIME_ROLE} NOLOGIN"))
                role_created = True
            conn.execute(
                text(
                    f"GRANT USAGE ON SCHEMA public TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT ON public.step_outputs TO {RUNTIME_ROLE};"
                )
            )

        # Sanity: the least-privilege role may read the governed table.
        with engine.begin() as conn:
            conn.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
            conn.execute(text("SELECT count(*) FROM public.step_outputs"))

        # Runtime roles must never be able to change the table or remove the
        # insert guard that 0029 re-arms: both DDL statements fail closed.
        with pytest.raises(ProgrammingError):
            with engine.begin() as conn:
                conn.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
                conn.execute(
                    text(
                        "DROP TRIGGER trg_step_outputs_insert_guard "
                        "ON public.step_outputs"
                    )
                )
        with pytest.raises(ProgrammingError):
            with engine.begin() as conn:
                conn.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
                conn.execute(
                    text(
                        "ALTER TABLE public.step_outputs "
                        "ALTER COLUMN result_ref DROP NOT NULL"
                    )
                )
        # The trigger survives the denied drop attempts.
        assert _trigger_attached(engine, "trg_step_outputs_insert_guard")
    finally:
        with engine.begin() as conn:
            conn.execute(
                text(
                    f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public "
                    f"FROM {RUNTIME_ROLE}; "
                    f"REVOKE USAGE ON SCHEMA public FROM {RUNTIME_ROLE};"
                )
            )
            if role_created:
                conn.execute(text(f"DROP ROLE {RUNTIME_ROLE}"))
        command.upgrade(cfg, "head")


def test_0029_downgrade_preserves_step_outputs_rows(
    engine: Engine,
    session: Session,
) -> None:
    kwargs, ctx = _execute_succeeded_claim_step(session)
    row = session.scalar(
        select(StepOutput)
        .where(StepOutput.task_id == kwargs["task_id"])
        .execution_options(populate_existing=True)
    )
    assert row is not None, "execute_hub_task must auto-issue the StepOutput row"
    output_id = row.id
    # Release row/table locks before Alembic takes ACCESS EXCLUSIVE locks.
    session.rollback()

    cfg = alembic_config()
    try:
        # 0029 is a function-only swap: unlike 0027/0028 its downgrade must
        # not be blocked by non-empty tables and must preserve every row.
        command.downgrade(cfg, PREV_REV)
        with engine.connect() as conn:
            preserved = conn.execute(
                text(
                    "SELECT task_id, call_id, output_hash FROM public.step_outputs "
                    "WHERE id = :id"
                ),
                {"id": output_id},
            ).first()
        assert preserved is not None, "downgrade must preserve existing rows"
        assert preserved[0] == kwargs["task_id"]
        assert preserved[1] == kwargs["call_id"]
        assert preserved[2] == kwargs["output_hash"]
        reverted = _guard_source(engine)
        for marker in GUARD_0029_MARKERS:
            assert marker not in reverted

        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            still_there = conn.execute(
                text("SELECT 1 FROM public.step_outputs WHERE id = :id"),
                {"id": output_id},
            ).first()
        assert still_there is not None
        assert _alembic_version(engine) == HEAD_REV
        for marker in GUARD_0029_MARKERS:
            assert marker in _guard_source(engine)

        # The re-armed 0029 guard still enforces plan provenance on new rows.
        tampered = dict(kwargs)
        tampered["plan_hash"] = "sha256:" + "f" * 64
        with pytest.raises(IntegrityError, match="plan provenance mismatch"):
            with session.begin_nested():
                session.add(StepOutput(**tampered))
                session.flush()
        # ... and the 0027-era uniqueness contract still holds.
        with pytest.raises(IntegrityError) as exc_info:
            with session.begin_nested():
                session.add(StepOutput(**dict(kwargs)))
                session.flush()
        assert _sqlstate(exc_info.value) == "23505"
    finally:
        session.rollback()
        _truncate_plan_tables(engine)
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        command.upgrade(cfg, "head")


def test_0029_history_upgrade_compatibility(engine: Engine) -> None:
    cfg = alembic_config()
    try:
        command.upgrade(cfg, "head")
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        _truncate_plan_tables(engine)

        # Walk back below the whole P4 chain with the newer tables empty.
        command.downgrade(cfg, "0025_outbox_leases")
        assert _alembic_version(engine) == "0025_outbox_leases"
        tables = _tables(engine)
        assert "step_outputs" not in tables
        assert "online_handoffs" not in tables
        assert {"plans", "plan_steps", "plan_step_tasks", "plan_budget_ledger"}.isdisjoint(tables)

        # Stepwise historical re-upgrade re-creates the full P4 chain.
        command.upgrade(cfg, "0026_static_dag")
        assert {"plans", "plan_steps", "plan_step_tasks", "plan_budget_ledger"}.issubset(_tables(engine))
        assert "step_outputs" not in _tables(engine)

        command.upgrade(cfg, "0027_step_outputs")
        assert "step_outputs" in _tables(engine)
        assert "online_handoffs" not in _tables(engine)
        assert "nextcloud_archive_file" not in _guard_source(engine)

        command.upgrade(cfg, PREV_REV)
        assert "online_handoffs" in _tables(engine)

        command.upgrade(cfg, "head")
        assert _alembic_version(engine) == HEAD_REV
        for marker in GUARD_0029_MARKERS:
            assert marker in _guard_source(engine)
        assert _trigger_attached(engine, "trg_step_outputs_insert_guard")
        command.check(cfg)
    finally:
        command.upgrade(cfg, "head")
