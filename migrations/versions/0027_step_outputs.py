"""Create immutable verified step output snapshots table (P4-2 / Issue #200).

Adds ``step_outputs`` anchored to ``requests``, ``plans``, ``plan_steps``,
``plan_step_tasks``, ``tasks``, and ``plan_budget_ledger``:
* one immutable snapshot per ``step_row_id``, ``task_id``, and ``call_id``;
* ``BEFORE INSERT`` trigger validates provenance, active step-task binding,
  succeeded task + matching verification evidence, one billed call in
  ``plan_budget_ledger`` with matching succeeded ``task_attempts`` row,
  JSON shapes/classifications, and ``values_json`` keys restricted to
  ``plan_steps.allowed_output_fields``;
* ``BEFORE UPDATE OR DELETE`` trigger enforces strict immutability.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.step_outputs`` in ``ACCESS EXCLUSIVE MODE`` and
refuses rollback if any row exists (both online and offline modes).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027_step_outputs"
down_revision: str | None = "0026_static_dag"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_PLAN_ID_PATTERN = r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_TASK_ID_PATTERN = r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_CALL_ID_PATTERN = r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_REQUESTER_PRINCIPAL_PATTERN = r"^(prin|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_VERIFIER_ID_PATTERN = r"^ver_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_RESULT_REF_PATTERN = r"^result_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_SHA256_HEX = r"^[a-f0-9]{64}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"

_STEP_OUTPUTS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.step_outputs_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    plan_row record;
    step_row record;
    binding_row record;
    task_row record;
    ledger_row record;
    attempt_row record;
    ev_elem jsonb;
    ev_text text;
    cls_key text;
    cls_val jsonb;
    cls_text text;
    val_key text;
BEGIN
    SELECT
        p.company_id,
        p.request_id,
        p.plan_id,
        p.revision,
        p.plan_hash,
        p.requester_principal_id
    INTO plan_row
    FROM public.plans AS p
    WHERE p.id = NEW.plan_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing plan row %', NEW.plan_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF plan_row.company_id IS DISTINCT FROM NEW.company_id
       OR plan_row.request_id IS DISTINCT FROM NEW.request_id
       OR plan_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR plan_row.revision IS DISTINCT FROM NEW.revision
       OR plan_row.plan_hash IS DISTINCT FROM NEW.plan_hash
       OR plan_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'step_outputs plan provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        s.plan_row_id,
        s.company_id,
        s.request_id,
        s.plan_id,
        s.revision,
        s.step_id,
        s.tool_contract_hash,
        s.allowed_output_fields
    INTO step_row
    FROM public.plan_steps AS s
    WHERE s.id = NEW.step_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing plan_step row %', NEW.step_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR step_row.company_id IS DISTINCT FROM NEW.company_id
       OR step_row.request_id IS DISTINCT FROM NEW.request_id
       OR step_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR step_row.revision IS DISTINCT FROM NEW.revision
       OR step_row.step_id IS DISTINCT FROM NEW.step_id
       OR step_row.tool_contract_hash IS DISTINCT FROM NEW.tool_contract_hash THEN
        RAISE EXCEPTION
            'step_outputs step provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        b.company_id,
        b.request_id,
        b.plan_row_id,
        b.plan_id,
        b.revision,
        b.step_row_id,
        b.step_id,
        b.binding_status
    INTO binding_row
    FROM public.plan_step_tasks AS b
    WHERE b.task_id = NEW.task_id;

    IF NOT FOUND
       OR binding_row.company_id IS DISTINCT FROM NEW.company_id
       OR binding_row.request_id IS DISTINCT FROM NEW.request_id
       OR binding_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR binding_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR binding_row.revision IS DISTINCT FROM NEW.revision
       OR binding_row.step_row_id IS DISTINCT FROM NEW.step_row_id
       OR binding_row.step_id IS DISTINCT FROM NEW.step_id
       OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION
            'step_outputs requires active matching plan_step_tasks binding'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        t.company_id,
        t.requester_principal_id,
        t.state,
        t.attempt,
        t.result
    INTO task_row
    FROM public.tasks AS t
    WHERE t.task_id = NEW.task_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing task: %', NEW.task_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF task_row.company_id IS DISTINCT FROM NEW.company_id
       OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'step_outputs task provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.state IS DISTINCT FROM 'succeeded' OR task_row.attempt < 1 THEN
        RAISE EXCEPTION
            'step_outputs requires succeeded task with at least one attempt (got state=%, attempt=%)',
            task_row.state, task_row.attempt
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.result->>'result_ref' IS DISTINCT FROM NEW.result_ref THEN
        RAISE EXCEPTION
            'step_outputs result_ref does not match task result_ref'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.result->'verification'->>'result' IS DISTINCT FROM 'passed'
       OR task_row.result->'verification'->>'verifier_id' IS DISTINCT FROM NEW.verifier_id
       OR jsonb_typeof(task_row.result->'verification'->'evidence_refs') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION
            'step_outputs requires passing task verification matching verifier_id'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        l.company_id,
        l.request_id,
        l.plan_row_id,
        l.plan_id,
        l.revision,
        l.step_row_id,
        l.step_id,
        l.task_id,
        l.attempt
    INTO ledger_row
    FROM public.plan_budget_ledger AS l
    WHERE l.call_id = NEW.call_id;

    IF NOT FOUND
       OR ledger_row.company_id IS DISTINCT FROM NEW.company_id
       OR ledger_row.request_id IS DISTINCT FROM NEW.request_id
       OR ledger_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR ledger_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR ledger_row.revision IS DISTINCT FROM NEW.revision
       OR ledger_row.step_row_id IS DISTINCT FROM NEW.step_row_id
       OR ledger_row.step_id IS DISTINCT FROM NEW.step_id
       OR ledger_row.task_id IS DISTINCT FROM NEW.task_id THEN
        RAISE EXCEPTION
            'step_outputs requires matching billed call in plan_budget_ledger'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        a.attempt_number,
        a.state,
        a.ended_at,
        a.stop_confirmed,
        a.call_id,
        a.result_ref
    INTO attempt_row
    FROM public.task_attempts AS a
    WHERE a.task_id = NEW.task_id
      AND a.attempt_number = ledger_row.attempt;

    IF NOT FOUND
       OR attempt_row.attempt_number IS DISTINCT FROM task_row.attempt
       OR attempt_row.state IS DISTINCT FROM 'succeeded'
       OR attempt_row.ended_at IS NULL
       OR attempt_row.stop_confirmed IS NOT TRUE
       OR attempt_row.call_id IS DISTINCT FROM NEW.call_id
       OR attempt_row.result_ref IS DISTINCT FROM NEW.result_ref THEN
        RAISE EXCEPTION
            'step_outputs requires matching succeeded task_attempts call evidence'
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR ev_elem IN SELECT value FROM jsonb_array_elements(NEW.evidence_refs) LOOP
        IF jsonb_typeof(ev_elem) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'step_outputs evidence_refs entries must be strings'
                USING ERRCODE = 'restrict_violation';
        END IF;
        ev_text := ev_elem #>> '{}';
        IF ev_text !~ '^evidence:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' THEN
            RAISE EXCEPTION
                'step_outputs evidence_refs entry has invalid format: %', ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1
            FROM jsonb_array_elements(task_row.result->'verification'->'evidence_refs') AS ve(val)
            WHERE jsonb_typeof(ve.val) = 'string'
              AND (ve.val #>> '{}') = ev_text
        ) THEN
            RAISE EXCEPTION
                'step_outputs evidence_ref is not present in task verification evidence: %',
                ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    FOR cls_key, cls_val IN SELECT key, value FROM jsonb_each(NEW.classifications) LOOP
        IF jsonb_typeof(cls_val) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'step_outputs classifications values must be strings: %', cls_key
                USING ERRCODE = 'restrict_violation';
        END IF;
        cls_text := cls_val #>> '{}';
        IF cls_text NOT IN ('public', 'internal', 'confidential', 'restricted') THEN
            RAISE EXCEPTION
                'step_outputs classification is not allowed for field %: %',
                cls_key, cls_text
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NOT (NEW.values_json ? cls_key) THEN
            RAISE EXCEPTION
                'step_outputs classification key not present in values_json: %', cls_key
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    FOR val_key IN SELECT key FROM jsonb_object_keys(NEW.values_json) AS k(key) LOOP
        IF NOT (NEW.classifications ? val_key) THEN
            RAISE EXCEPTION
                'step_outputs values_json key missing classification: %', val_key
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1
            FROM jsonb_array_elements(step_row.allowed_output_fields) AS af(val)
            WHERE jsonb_typeof(af.val) = 'string'
              AND (af.val #>> '{}') = val_key
        ) THEN
            RAISE EXCEPTION
                'step_outputs values_json key not declared in allowed_output_fields: %',
                val_key
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    RETURN NEW;
END;
$$;
"""

_STEP_OUTPUTS_IMMUTABLE_FN = r"""
CREATE OR REPLACE FUNCTION public.step_outputs_immutable_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'step_outputs rows are immutable (% denied)', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""


def upgrade() -> None:
    op.create_table(
        "step_outputs",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("call_id", sa.Text(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("plan_hash", sa.Text(), nullable=False),
        sa.Column("tool_contract_hash", sa.Text(), nullable=False),
        sa.Column("verifier_id", sa.Text(), nullable=False),
        sa.Column("verifier_version", sa.Text(), nullable=False),
        sa.Column("result_ref", sa.Text(), nullable=False),
        sa.Column(
            "evidence_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "output_schema",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "classifications",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "values_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("output_hash", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_step_outputs"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["plan_row_id", "company_id", "request_id", "plan_id", "revision"],
            [
                "plans.id",
                "plans.company_id",
                "plans.request_id",
                "plans.plan_id",
                "plans.revision",
            ],
            ondelete="RESTRICT",
            name="fk_step_outputs_plan_identity",
        ),
        sa.ForeignKeyConstraint(
            ["step_row_id", "company_id", "request_id", "plan_id", "revision", "step_id"],
            [
                "plan_steps.id",
                "plan_steps.company_id",
                "plan_steps.request_id",
                "plan_steps.plan_id",
                "plan_steps.revision",
                "plan_steps.step_id",
            ],
            ondelete="RESTRICT",
            name="fk_step_outputs_step_identity",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["plan_step_tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_task_binding",
        ),
        sa.ForeignKeyConstraint(
            ["call_id"],
            ["plan_budget_ledger.call_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_call_id_ledger",
        ),
        sa.UniqueConstraint("step_row_id", name="uq_step_outputs_step_row_id"),
        sa.UniqueConstraint("task_id", name="uq_step_outputs_task_id"),
        sa.UniqueConstraint("call_id", name="uq_step_outputs_call_id"),
        sa.UniqueConstraint(
            "plan_id",
            "revision",
            "step_id",
            name="uq_step_outputs_plan_rev_step",
        ),
        sa.CheckConstraint(
            f"plan_id ~ '{_PLAN_ID_PATTERN}'",
            name=op.f("ck_step_outputs_plan_id_format"),
        ),
        sa.CheckConstraint(
            "revision >= 1",
            name=op.f("ck_step_outputs_revision_positive"),
        ),
        sa.CheckConstraint(
            f"step_id ~ '{_STEP_ID_PATTERN}'",
            name=op.f("ck_step_outputs_step_id_format"),
        ),
        sa.CheckConstraint(
            f"task_id ~ '{_TASK_ID_PATTERN}'",
            name=op.f("ck_step_outputs_task_id_format"),
        ),
        sa.CheckConstraint(
            f"call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_step_outputs_call_id_format"),
        ),
        sa.CheckConstraint(
            f"requester_principal_id ~ '{_REQUESTER_PRINCIPAL_PATTERN}'",
            name=op.f("ck_step_outputs_requester_principal_format"),
        ),
        sa.CheckConstraint(
            f"plan_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_step_outputs_plan_hash_format"),
        ),
        sa.CheckConstraint(
            f"tool_contract_hash ~ '{_SHA256_HEX}'",
            name=op.f("ck_step_outputs_tool_contract_hash_format"),
        ),
        sa.CheckConstraint(
            f"verifier_id ~ '{_VERIFIER_ID_PATTERN}'",
            name=op.f("ck_step_outputs_verifier_id_format"),
        ),
        sa.CheckConstraint(
            f"verifier_version ~ '{_SEMVER_PATTERN}'",
            name=op.f("ck_step_outputs_verifier_version_format"),
        ),
        sa.CheckConstraint(
            f"result_ref ~ '{_RESULT_REF_PATTERN}'",
            name=op.f("ck_step_outputs_result_ref_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' "
            "AND jsonb_array_length(evidence_refs) >= 1 "
            "AND jsonb_array_length(evidence_refs) <= 100",
            name=op.f("ck_step_outputs_evidence_refs_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(output_schema) = 'object' "
            "AND output_schema <> '{}'::jsonb",
            name=op.f("ck_step_outputs_output_schema_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(classifications) = 'object'",
            name=op.f("ck_step_outputs_classifications_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(values_json) = 'object'",
            name=op.f("ck_step_outputs_values_json_object"),
        ),
        sa.CheckConstraint(
            f"output_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_step_outputs_output_hash_format"),
        ),
    )
    op.create_index("ix_step_outputs_company_id", "step_outputs", ["company_id"])
    op.create_index(
        "ix_step_outputs_company_request",
        "step_outputs",
        ["company_id", "request_id"],
    )
    op.create_index("ix_step_outputs_plan_row_id", "step_outputs", ["plan_row_id"])

    op.execute(_STEP_OUTPUTS_INSERT_GUARD_FN)
    op.execute(_STEP_OUTPUTS_IMMUTABLE_FN)
    op.execute(
        "CREATE TRIGGER trg_step_outputs_insert_guard "
        "BEFORE INSERT ON public.step_outputs "
        "FOR EACH ROW EXECUTE FUNCTION public.step_outputs_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_step_outputs_immutable_guard "
        "BEFORE UPDATE OR DELETE ON public.step_outputs "
        "FOR EACH ROW EXECUTE FUNCTION public.step_outputs_immutable_guard()"
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.step_outputs IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.step_outputs) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0027_step_outputs while step_outputs rows exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        count = int(
            bind.execute(sa.text("SELECT count(*) FROM public.step_outputs")).scalar_one()
        )
        if count > 0:
            raise RuntimeError(
                "cannot downgrade 0027_step_outputs while step_outputs data exists "
                f"(count={count})"
            )

    op.execute(
        "DROP TRIGGER IF EXISTS trg_step_outputs_immutable_guard ON public.step_outputs"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_step_outputs_insert_guard ON public.step_outputs"
    )
    op.execute("DROP FUNCTION IF EXISTS public.step_outputs_immutable_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.step_outputs_insert_guard()")

    op.drop_index("ix_step_outputs_plan_row_id", table_name="step_outputs")
    op.drop_index("ix_step_outputs_company_request", table_name="step_outputs")
    op.drop_index("ix_step_outputs_company_id", table_name="step_outputs")
    op.drop_table("step_outputs")
