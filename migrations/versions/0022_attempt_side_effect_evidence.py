"""per-attempt side-effect evidence contract columns and constraints

Revision ID: 0022_attempt_side_effect_ev
Revises: 0021_task_lease_fencing
Create Date: 2026-12-27

Implements Phase 2 / ``P2-3``:

* ``task_attempts``:
  - adds ``call_id`` (``TEXT NULL``) binding the attempt to the enforced tool
    call identifier;
  - adds ``side_effect_conclusion`` (``TEXT NOT NULL DEFAULT 'UNKNOWN'``) with
    CHECK constraint ``ck_task_attempts_side_effect_conclusion_allowed``
    restricting values to ``('NONE', 'PRESENT', 'UNKNOWN')``;
  - adds ``side_effect_evidence_refs`` (``JSONB NOT NULL DEFAULT '[]'::jsonb``)
    with CHECK constraint ``ck_task_attempts_side_effect_evidence_refs_array``;
  - adds ``side_effect_evidence_source`` (``TEXT NULL``),
    ``side_effect_reconciled_by`` (``TEXT NULL``),
    ``side_effect_reconciled_at`` (``TIMESTAMPTZ NULL``),
    ``side_effect_operation_key`` (``TEXT NULL``), and
    ``side_effect_operation_fingerprint`` (``TEXT NULL``);
  - adds CHECK constraints enforcing that ``NONE`` and ``PRESENT`` conclusions
    always carry non-empty ``side_effect_evidence_refs`` and a non-blank
    ``side_effect_evidence_source``, and that ``NONE`` requires a closed,
    stop-confirmed attempt;
  - adds index ``ix_task_attempts_task_id_conclusion`` on
    ``(task_id, side_effect_conclusion)``.

``downgrade`` locks ``public.task_attempts`` in ``ACCESS EXCLUSIVE`` mode and
refuses rollback if any post-0022 side-effect evidence or ``call_id`` data
exists (pre-adoption rollback only).  When only pre-0022 rows exist, it cleanly
drops the index, CHECK constraints, and columns so ``upgrade / downgrade /
upgrade`` stays drift-free.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "0022_attempt_side_effect_ev"
down_revision = "0021_task_lease_fencing"
branch_labels = None
depends_on = None

_CONCLUSIONS = "'NONE', 'PRESENT', 'UNKNOWN'"


def upgrade() -> None:
    op.add_column(
        "task_attempts",
        sa.Column("call_id", sa.Text(), nullable=True),
    )
    op.add_column(
        "task_attempts",
        sa.Column(
            "side_effect_conclusion",
            sa.Text(),
            server_default=sa.text("'UNKNOWN'"),
            nullable=False,
        ),
    )
    op.add_column(
        "task_attempts",
        sa.Column(
            "side_effect_evidence_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "task_attempts",
        sa.Column("side_effect_evidence_source", sa.Text(), nullable=True),
    )
    op.add_column(
        "task_attempts",
        sa.Column("side_effect_reconciled_by", sa.Text(), nullable=True),
    )
    op.add_column(
        "task_attempts",
        sa.Column(
            "side_effect_reconciled_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )
    op.add_column(
        "task_attempts",
        sa.Column("side_effect_operation_key", sa.Text(), nullable=True),
    )
    op.add_column(
        "task_attempts",
        sa.Column("side_effect_operation_fingerprint", sa.Text(), nullable=True),
    )

    op.create_check_constraint(
        op.f("ck_task_attempts_side_effect_conclusion_allowed"),
        "task_attempts",
        f"side_effect_conclusion IN ({_CONCLUSIONS})",
    )
    op.create_check_constraint(
        op.f("ck_task_attempts_side_effect_evidence_refs_array"),
        "task_attempts",
        "jsonb_typeof(side_effect_evidence_refs) = 'array'",
    )
    op.create_check_constraint(
        op.f("ck_task_attempts_side_effect_conclusion_evidence_required"),
        "task_attempts",
        "side_effect_conclusion = 'UNKNOWN' OR ("
        "jsonb_array_length(side_effect_evidence_refs) >= 1 "
        "AND side_effect_evidence_source IS NOT NULL "
        "AND btrim(side_effect_evidence_source) <> ''"
        ")",
    )
    op.create_check_constraint(
        op.f("ck_task_attempts_side_effect_none_requires_stop"),
        "task_attempts",
        "side_effect_conclusion <> 'NONE' OR (ended_at IS NOT NULL AND stop_confirmed)",
    )
    op.create_index(
        "ix_task_attempts_task_id_conclusion",
        "task_attempts",
        ["task_id", "side_effect_conclusion"],
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.task_attempts IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM public.task_attempts
                    WHERE side_effect_conclusion <> 'UNKNOWN'
                       OR call_id IS NOT NULL
                       OR side_effect_evidence_refs <> '[]'::jsonb
                       OR side_effect_evidence_source IS NOT NULL
                       OR side_effect_reconciled_by IS NOT NULL
                       OR side_effect_reconciled_at IS NOT NULL
                       OR side_effect_operation_key IS NOT NULL
                       OR side_effect_operation_fingerprint IS NOT NULL
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0022_attempt_side_effect_ev while per-attempt side-effect evidence exists';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        adopted_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.task_attempts "
                    "WHERE side_effect_conclusion <> 'UNKNOWN' "
                    "   OR call_id IS NOT NULL "
                    "   OR side_effect_evidence_refs <> '[]'::jsonb "
                    "   OR side_effect_evidence_source IS NOT NULL "
                    "   OR side_effect_reconciled_by IS NOT NULL "
                    "   OR side_effect_reconciled_at IS NOT NULL "
                    "   OR side_effect_operation_key IS NOT NULL "
                    "   OR side_effect_operation_fingerprint IS NOT NULL"
                )
            ).scalar_one()
        )
        if adopted_count > 0:
            raise RuntimeError(
                "cannot downgrade 0022_attempt_side_effect_ev while "
                f"per-attempt side-effect evidence exists (rows={adopted_count}); "
                "pre-adoption rollback requires no populated side-effect evidence"
            )

    op.drop_index(
        "ix_task_attempts_task_id_conclusion",
        table_name="task_attempts",
    )
    op.drop_constraint(
        op.f("ck_task_attempts_side_effect_none_requires_stop"),
        "task_attempts",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_task_attempts_side_effect_conclusion_evidence_required"),
        "task_attempts",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_task_attempts_side_effect_evidence_refs_array"),
        "task_attempts",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_task_attempts_side_effect_conclusion_allowed"),
        "task_attempts",
        type_="check",
    )
    op.drop_column("task_attempts", "side_effect_operation_fingerprint")
    op.drop_column("task_attempts", "side_effect_operation_key")
    op.drop_column("task_attempts", "side_effect_reconciled_at")
    op.drop_column("task_attempts", "side_effect_reconciled_by")
    op.drop_column("task_attempts", "side_effect_evidence_source")
    op.drop_column("task_attempts", "side_effect_evidence_refs")
    op.drop_column("task_attempts", "side_effect_conclusion")
    op.drop_column("task_attempts", "call_id")
