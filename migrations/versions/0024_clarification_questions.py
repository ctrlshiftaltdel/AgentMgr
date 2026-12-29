"""Create ``clarification_questions`` and versioned input columns on ``requests``.

Phase 3 · P3-2 (Issue #194):
* Adds ``input_revision``, ``plan_revision``, and ``input_versions`` columns to
  ``requests`` (preserving original ``input_hash`` and ``normalized_input``);
* Creates frozen ``clarification_questions`` table supporting both plan-level
  (pre-Task) and task-level (T11) clarifications with strict CHECK invariants;
* Replaces ``public.requests_guard()`` (preserving ``trg_requests_guard``) so
  every existing and future column stays frozen while permitting only a
  coupled, append-only ``+1`` version bump backed by a matching plan-level
  ``clarification_questions`` row and canonical ``version_entry`` payload.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.requests`` and ``public.clarification_questions``
in ``ACCESS EXCLUSIVE`` mode (parent before child), refuses rollback if any
``clarification_questions`` row exists or any ``requests`` row has non-initial
``input_revision`` / ``plan_revision`` or non-empty ``input_versions``
(pre-adoption rollback only, compatible with both online and offline modes),
and restores the frozen ``0019_requests_and_ops`` ``public.requests_guard()``
definition before dropping the new table and columns.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0024_clarification_questions"
down_revision: str | None = "0023_p3_1_reconfirm_event"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_QUESTION_ID_PATTERN = r"^clarq_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_PRINCIPAL_PERSON_PATTERN = r"^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"

# Frozen copy of public.requests_guard() from 0019_requests_and_ops for downgrade.
_ORIGINAL_REQUESTS_GUARD_FN = """
CREATE OR REPLACE FUNCTION public.requests_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (ARRAY['status', 'updated_at']::text[])
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'requests column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;
"""

# Frozen P3-2 public.requests_guard(). Allows status/updated_at updates as in
# 0019, keeps every other existing and future column immutable, and allows
# input_revision / plan_revision / input_versions to advance only together by
# +1 with one strictly appended canonical version_entry bound to a matching
# answered plan-scoped clarification_questions row flushed first.
_REQUESTS_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.requests_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
    input_rev_changed boolean;
    plan_rev_changed boolean;
    versions_changed boolean;
    old_len integer;
    new_len integer;
    idx integer;
    new_entry jsonb;
    entry_keys text[];
    entry_step_id text;
    entry_answered_at timestamptz;
    expected_principal_id text;
    q_row record;
BEGIN
    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (
              ARRAY[
                  'status',
                  'updated_at',
                  'input_revision',
                  'plan_revision',
                  'input_versions'
              ]::text[]
          )
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'requests column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    input_rev_changed := NEW.input_revision IS DISTINCT FROM OLD.input_revision;
    plan_rev_changed := NEW.plan_revision IS DISTINCT FROM OLD.plan_revision;
    versions_changed := NEW.input_versions IS DISTINCT FROM OLD.input_versions;

    IF NOT input_rev_changed AND NOT plan_rev_changed AND NOT versions_changed THEN
        RETURN NEW;
    END IF;

    IF NOT (input_rev_changed AND plan_rev_changed AND versions_changed) THEN
        RAISE EXCEPTION
            'requests version columns must advance together'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.input_revision IS DISTINCT FROM (OLD.input_revision + 1)
       OR NEW.plan_revision IS DISTINCT FROM (OLD.plan_revision + 1) THEN
        RAISE EXCEPTION
            'requests input_revision and plan_revision must each increment by exactly 1'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(OLD.input_versions) IS DISTINCT FROM 'array'
       OR jsonb_typeof(NEW.input_versions) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION
            'requests input_versions must be a JSON array'
            USING ERRCODE = 'restrict_violation';
    END IF;

    old_len := jsonb_array_length(OLD.input_versions);
    new_len := jsonb_array_length(NEW.input_versions);
    IF new_len IS DISTINCT FROM (old_len + 1) THEN
        RAISE EXCEPTION
            'requests input_versions must append exactly one entry'
            USING ERRCODE = 'restrict_violation';
    END IF;

    new_entry := NEW.input_versions -> old_len;
    IF jsonb_typeof(new_entry) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION
            'requests input_versions appended entry must be a JSON object'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT ARRAY(
        SELECT k
        FROM jsonb_object_keys(new_entry) AS k
        ORDER BY k COLLATE "C"
    )
    INTO entry_keys;

    IF entry_keys IS DISTINCT FROM ARRAY[
        'answer_hash',
        'answered_at',
        'answered_by_principal_id',
        'answers',
        'dag_activation_blocked',
        'input_revision',
        'plan_revision',
        'question_id',
        'step_id'
    ]::text[] THEN
        RAISE EXCEPTION
            'requests input_versions entry must contain exact canonical keys'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'input_revision') IS DISTINCT FROM 'number'
       OR (new_entry ->> 'input_revision') !~ '^[1-9][0-9]*$'
       OR (new_entry -> 'input_revision') IS DISTINCT FROM to_jsonb(NEW.input_revision) THEN
        RAISE EXCEPTION
            'requests input_versions entry input_revision must match new input_revision'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'plan_revision') IS DISTINCT FROM 'number'
       OR (new_entry ->> 'plan_revision') !~ '^[1-9][0-9]*$'
       OR (new_entry -> 'plan_revision') IS DISTINCT FROM to_jsonb(NEW.plan_revision) THEN
        RAISE EXCEPTION
            'requests input_versions entry plan_revision must match new plan_revision'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF (new_entry -> 'dag_activation_blocked') IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION
            'requests input_versions entry dag_activation_blocked must be boolean true'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'question_id') IS DISTINCT FROM 'string'
       OR (new_entry ->> 'question_id') !~ '^clarq_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$' THEN
        RAISE EXCEPTION
            'requests input_versions entry question_id is invalid'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'step_id') = 'null' THEN
        entry_step_id := NULL;
    ELSIF jsonb_typeof(new_entry -> 'step_id') = 'string'
          AND (new_entry ->> 'step_id') ~ '^[a-z][a-z0-9_-]{0,63}$' THEN
        entry_step_id := new_entry ->> 'step_id';
    ELSE
        RAISE EXCEPTION
            'requests input_versions entry step_id is invalid'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'answers') IS DISTINCT FROM 'object'
       OR (new_entry -> 'answers') = '{}'::jsonb THEN
        RAISE EXCEPTION
            'requests input_versions entry answers must be a non-empty JSON object'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'answer_hash') IS DISTINCT FROM 'string'
       OR (new_entry ->> 'answer_hash') !~ '^sha256:[a-f0-9]{64}$' THEN
        RAISE EXCEPTION
            'requests input_versions entry answer_hash is invalid'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'answered_by_principal_id') IS DISTINCT FROM 'string'
       OR (new_entry ->> 'answered_by_principal_id') !~ '^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$' THEN
        RAISE EXCEPTION
            'requests input_versions entry answered_by_principal_id is invalid'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(new_entry -> 'answered_at') IS DISTINCT FROM 'string'
       OR (new_entry ->> 'answered_at') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$' THEN
        RAISE EXCEPTION
            'requests input_versions entry answered_at must be an RFC3339 UTC timestamp'
            USING ERRCODE = 'restrict_violation';
    END IF;

    BEGIN
        entry_answered_at := (new_entry ->> 'answered_at')::timestamptz;
    EXCEPTION
        WHEN invalid_datetime_format OR datetime_field_overflow THEN
            RAISE EXCEPTION
                'requests input_versions entry answered_at is not a valid timestamp'
                USING ERRCODE = 'restrict_violation';
    END;

    IF old_len > 0 THEN
        FOR idx IN 0 .. (old_len - 1) LOOP
            IF (NEW.input_versions -> idx) IS DISTINCT FROM (OLD.input_versions -> idx) THEN
                RAISE EXCEPTION
                    'requests input_versions historical entry is immutable at index %', idx
                    USING ERRCODE = 'restrict_violation';
            END IF;
            IF ((OLD.input_versions -> idx) ->> 'question_id') = (new_entry ->> 'question_id') THEN
                RAISE EXCEPTION
                    'requests input_versions question_id is already recorded'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END LOOP;
    END IF;

    SELECT
        q.company_id,
        q.request_id,
        q.requester_principal_id,
        q.requester_employee_id,
        q.scope,
        q.plan_revision,
        q.step_id,
        q.task_id,
        q.task_state_revision,
        q.task_payload_hash,
        q.status,
        q.expires_at,
        q.answered_by_principal_id,
        q.answered_at,
        q.answer_hash,
        q.result_input_revision,
        q.result_plan_revision,
        q.result_task_revision,
        q.allowed_fields
    INTO q_row
    FROM public.clarification_questions AS q
    WHERE q.question_id = (new_entry ->> 'question_id');

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'requests version bump requires an existing clarification_questions row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.company_id IS DISTINCT FROM OLD.company_id
       OR q_row.request_id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION
            'requests version bump clarification_questions row belongs to a different request'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.scope IS DISTINCT FROM 'plan'
       OR q_row.task_id IS NOT NULL
       OR q_row.task_state_revision IS NOT NULL
       OR q_row.task_payload_hash IS NOT NULL THEN
        RAISE EXCEPTION
            'requests version bump requires a plan-scoped clarification_questions row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.plan_revision IS DISTINCT FROM OLD.plan_revision THEN
        RAISE EXCEPTION
            'requests version bump clarification_questions row must match current plan_revision'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.step_id IS DISTINCT FROM entry_step_id THEN
        RAISE EXCEPTION
            'requests input_versions entry step_id must match clarification_questions row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.requester_employee_id IS NULL THEN
        RAISE EXCEPTION
            'requests version bump requires requester_employee_id binding'
            USING ERRCODE = 'restrict_violation';
    END IF;

    expected_principal_id := 'prin_' || CASE
        WHEN length(OLD.requester_employee_id::text) < 4
            THEN lpad(OLD.requester_employee_id::text, 4, '0')
        ELSE OLD.requester_employee_id::text
    END;

    IF q_row.requester_employee_id IS DISTINCT FROM OLD.requester_employee_id
       OR q_row.requester_principal_id IS DISTINCT FROM OLD.requester_principal_id
       OR OLD.requester_principal_id IS DISTINCT FROM expected_principal_id
       OR (new_entry ->> 'answered_by_principal_id') IS DISTINCT FROM OLD.requester_principal_id THEN
        RAISE EXCEPTION
            'requests version bump identity does not match bound requester'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(q_row.allowed_fields) IS DISTINCT FROM 'array'
       OR EXISTS (
           SELECT 1
           FROM jsonb_object_keys(new_entry -> 'answers') AS ak
           WHERE NOT EXISTS (
               SELECT 1
               FROM jsonb_array_elements_text(q_row.allowed_fields) AS af
               WHERE af = ak
           )
       ) THEN
        RAISE EXCEPTION
            'requests input_versions entry answers contains disallowed field'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.status IS DISTINCT FROM 'answered' THEN
        RAISE EXCEPTION
            'requests version bump requires an answered clarification_questions row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF (q_row.answered_at < q_row.expires_at) IS NOT TRUE THEN
        RAISE EXCEPTION
            'requests version bump clarification_questions row must be answered before expiration'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF q_row.answered_at IS DISTINCT FROM entry_answered_at
       OR q_row.answered_by_principal_id IS DISTINCT FROM (new_entry ->> 'answered_by_principal_id')
       OR q_row.answer_hash IS DISTINCT FROM (new_entry ->> 'answer_hash')
       OR q_row.result_input_revision IS DISTINCT FROM NEW.input_revision
       OR q_row.result_plan_revision IS DISTINCT FROM NEW.plan_revision
       OR q_row.result_task_revision IS NOT NULL THEN
        RAISE EXCEPTION
            'requests input_versions entry does not match answered clarification record'
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""


def upgrade() -> None:
    op.add_column(
        "requests",
        sa.Column(
            "input_revision",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
    )
    op.add_column(
        "requests",
        sa.Column(
            "plan_revision",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
    )
    op.add_column(
        "requests",
        sa.Column(
            "input_versions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.create_check_constraint(
        op.f("ck_requests_input_revision_positive"),
        "requests",
        "input_revision >= 1",
    )
    op.create_check_constraint(
        op.f("ck_requests_plan_revision_positive"),
        "requests",
        "plan_revision >= 1",
    )
    op.create_check_constraint(
        op.f("ck_requests_input_versions_array"),
        "requests",
        "jsonb_typeof(input_versions) = 'array'",
    )

    op.create_table(
        "clarification_questions",
        sa.Column(
            "id",
            sa.BigInteger(),
            autoincrement=True,
            nullable=False,
        ),
        sa.Column("question_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("requester_employee_id", sa.BigInteger(), nullable=False),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("plan_revision", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=True),
        sa.Column("task_id", sa.Text(), nullable=True),
        sa.Column("task_state_revision", sa.Integer(), nullable=True),
        sa.Column("task_payload_hash", sa.Text(), nullable=True),
        sa.Column("prompt", sa.Text(), nullable=False),
        sa.Column(
            "field_schema",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "allowed_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "channel_binding",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("answered_by_principal_id", sa.Text(), nullable=True),
        sa.Column("answered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "answer_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("answer_hash", sa.Text(), nullable=True),
        sa.Column("result_input_revision", sa.Integer(), nullable=True),
        sa.Column("result_plan_revision", sa.Integer(), nullable=True),
        sa.Column("result_task_revision", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_clarification_questions"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_clarification_questions_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["requester_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_clarification_questions_requester_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_clarification_questions_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_clarification_questions_request_company",
        ),
        sa.UniqueConstraint(
            "question_id",
            name="uq_clarification_questions_question_id",
        ),
        sa.UniqueConstraint(
            "id",
            "company_id",
            name="uq_clarification_questions_id_company",
        ),
        sa.CheckConstraint(
            f"question_id ~ '{_QUESTION_ID_PATTERN}'",
            name=op.f("ck_clarification_questions_question_id_format"),
        ),
        sa.CheckConstraint(
            f"requester_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name=op.f("ck_clarification_questions_requester_principal_format"),
        ),
        sa.CheckConstraint(
            "scope IN ('plan', 'task')",
            name=op.f("ck_clarification_questions_scope_allowed"),
        ),
        sa.CheckConstraint(
            "plan_revision >= 1",
            name=op.f("ck_clarification_questions_plan_revision_positive"),
        ),
        sa.CheckConstraint(
            f"step_id IS NULL OR step_id ~ '{_STEP_ID_PATTERN}'",
            name=op.f("ck_clarification_questions_step_id_format"),
        ),
        sa.CheckConstraint(
            "task_state_revision IS NULL OR task_state_revision >= 1",
            name=op.f("ck_clarification_questions_task_state_revision_positive"),
        ),
        sa.CheckConstraint(
            f"task_payload_hash IS NULL OR task_payload_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_clarification_questions_task_payload_hash_format"),
        ),
        sa.CheckConstraint(
            "(scope = 'plan' AND task_id IS NULL AND task_state_revision IS NULL "
            "AND task_payload_hash IS NULL) OR "
            "(scope = 'task' AND task_id IS NOT NULL AND task_state_revision IS NOT NULL "
            "AND task_payload_hash IS NOT NULL)",
            name=op.f("ck_clarification_questions_scope_binding_coherence"),
        ),
        sa.CheckConstraint(
            "length(trim(prompt)) > 0 AND length(prompt) <= 1000",
            name=op.f("ck_clarification_questions_prompt_bounds"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(field_schema) = 'object' AND field_schema <> '{}'::jsonb",
            name=op.f("ck_clarification_questions_field_schema_nonempty_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(allowed_fields) = 'array' "
            "AND jsonb_array_length(allowed_fields) >= 1 "
            "AND jsonb_array_length(allowed_fields) <= 20",
            name=op.f("ck_clarification_questions_allowed_fields_bounds"),
        ),
        sa.CheckConstraint(
            "channel_binding IS NULL OR jsonb_typeof(channel_binding) = 'object'",
            name=op.f("ck_clarification_questions_channel_binding_object"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'answered', 'expired', 'cancelled')",
            name=op.f("ck_clarification_questions_status_allowed"),
        ),
        sa.CheckConstraint(
            "expires_at > issued_at",
            name=op.f("ck_clarification_questions_expires_after_issued"),
        ),
        sa.CheckConstraint(
            f"answered_by_principal_id IS NULL OR answered_by_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name=op.f("ck_clarification_questions_answered_by_format"),
        ),
        sa.CheckConstraint(
            "answer_summary IS NULL OR jsonb_typeof(answer_summary) = 'object'",
            name=op.f("ck_clarification_questions_answer_summary_object"),
        ),
        sa.CheckConstraint(
            f"answer_hash IS NULL OR answer_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_clarification_questions_answer_hash_format"),
        ),
        sa.CheckConstraint(
            "result_input_revision IS NULL OR result_input_revision >= 1",
            name=op.f("ck_clarification_questions_result_input_revision_positive"),
        ),
        sa.CheckConstraint(
            "result_plan_revision IS NULL OR result_plan_revision >= 1",
            name=op.f("ck_clarification_questions_result_plan_revision_positive"),
        ),
        sa.CheckConstraint(
            "result_task_revision IS NULL OR result_task_revision >= 1",
            name=op.f("ck_clarification_questions_result_task_revision_positive"),
        ),
        sa.CheckConstraint(
            "status <> 'answered' OR ("
            "answered_by_principal_id IS NOT NULL "
            "AND answered_at IS NOT NULL "
            "AND answer_hash IS NOT NULL "
            "AND answer_summary IS NOT NULL)",
            name=op.f("ck_clarification_questions_answered_fields_required"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('pending', 'expired', 'cancelled') OR ("
            "answered_by_principal_id IS NULL "
            "AND answered_at IS NULL "
            "AND answer_hash IS NULL)",
            name=op.f("ck_clarification_questions_unanswered_fields_null"),
        ),
        sa.CheckConstraint(
            "status <> 'answered' OR scope <> 'plan' OR ("
            "result_input_revision IS NOT NULL "
            "AND result_plan_revision IS NOT NULL "
            "AND result_task_revision IS NULL)",
            name=op.f("ck_clarification_questions_answered_plan_result_coherence"),
        ),
        sa.CheckConstraint(
            "status <> 'answered' OR scope <> 'task' OR ("
            "result_task_revision IS NOT NULL "
            "AND result_input_revision IS NULL "
            "AND result_plan_revision IS NULL)",
            name=op.f("ck_clarification_questions_answered_task_result_coherence"),
        ),
    )

    op.create_index(
        "ix_clarification_questions_company_request",
        "clarification_questions",
        ["company_id", "request_id", "status"],
    )
    op.create_index(
        "ix_clarification_questions_task_status",
        "clarification_questions",
        ["task_id", "status"],
        postgresql_where=sa.text("task_id IS NOT NULL"),
    )
    op.create_index(
        "ix_clarification_questions_expires_at",
        "clarification_questions",
        ["expires_at"],
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index(
        "ix_clarification_questions_requester",
        "clarification_questions",
        ["company_id", "requester_employee_id", "status"],
    )

    op.execute(_REQUESTS_GUARD_FN)


def downgrade() -> None:
    op.execute(
        "LOCK TABLE public.requests, public.clarification_questions "
        "IN ACCESS EXCLUSIVE MODE"
    )

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.clarification_questions) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0024_clarification_questions while clarification_questions rows exist';
                END IF;
                IF EXISTS (
                    SELECT 1 FROM public.requests
                    WHERE input_revision <> 1
                       OR plan_revision <> 1
                       OR input_versions <> '[]'::jsonb
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0024_clarification_questions while requests carry non-initial input/plan revisions or input_versions';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        question_count = int(
            bind.execute(
                sa.text("SELECT count(*) FROM public.clarification_questions")
            ).scalar_one()
        )
        versioned_request_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.requests "
                    "WHERE input_revision <> 1 "
                    "   OR plan_revision <> 1 "
                    "   OR input_versions <> '[]'::jsonb"
                )
            ).scalar_one()
        )
        if question_count > 0 or versioned_request_count > 0:
            raise RuntimeError(
                "cannot downgrade 0024_clarification_questions while adopted data exists "
                f"(clarification_questions={question_count}, "
                f"versioned_requests={versioned_request_count}); "
                "pre-adoption rollback requires no clarification questions and only "
                "initial request revisions with empty input_versions"
            )

    op.execute(_ORIGINAL_REQUESTS_GUARD_FN)

    op.drop_index(
        "ix_clarification_questions_requester",
        table_name="clarification_questions",
    )
    op.drop_index(
        "ix_clarification_questions_expires_at",
        table_name="clarification_questions",
    )
    op.drop_index(
        "ix_clarification_questions_task_status",
        table_name="clarification_questions",
    )
    op.drop_index(
        "ix_clarification_questions_company_request",
        table_name="clarification_questions",
    )
    op.drop_table("clarification_questions")

    op.drop_constraint(
        op.f("ck_requests_input_versions_array"),
        "requests",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_requests_plan_revision_positive"),
        "requests",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_requests_input_revision_positive"),
        "requests",
        type_="check",
    )
    op.drop_column("requests", "input_versions")
    op.drop_column("requests", "plan_revision")
    op.drop_column("requests", "input_revision")
