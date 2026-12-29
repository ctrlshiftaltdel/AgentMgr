"""Create ``clarification_questions`` and versioned input columns on ``requests``.

Phase 3 · P3-2 (Issue #194):
* Adds ``input_revision``, ``plan_revision``, and ``input_versions`` columns to
  ``requests`` (preserving original ``input_hash`` and ``normalized_input``);
* Creates frozen ``clarification_questions`` table supporting both plan-level
  (pre-Task) and task-level (T11) clarifications with strict CHECK invariants.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.requests`` and ``public.clarification_questions``
in ``ACCESS EXCLUSIVE`` mode (parent before child) and refuses rollback if any
``clarification_questions`` row exists or any ``requests`` row has non-initial
``input_revision`` / ``plan_revision`` or non-empty ``input_versions``
(pre-adoption rollback only, compatible with both online and offline modes).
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
