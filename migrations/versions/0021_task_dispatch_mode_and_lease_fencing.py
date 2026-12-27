"""task dispatch_mode isolation and lease fencing index

Revision ID: 0021_task_lease_fencing
Revises: 0020_dispatch_drivers_gates
Create Date: 2026-12-26

Implements Phase 2 / ``P2-2``:

* ``tasks``:
  - adds ``dispatch_mode`` (``TEXT NOT NULL DEFAULT 'background'``) with CHECK
    constraint ``ck_tasks_dispatch_mode_allowed`` restricting values to
    ``('background', 'online')`` so background worker polling strictly isolates
    online tasks (claimed exclusively via ``claim_specific_task``);
  - adds composite index ``ix_tasks_dispatch_mode_state_priority_due`` on
    ``(dispatch_mode, state, priority, due_at)`` to keep background queue scans
    indexed after filtering out online tasks.

``downgrade`` locks ``public.tasks`` in ``ACCESS EXCLUSIVE`` mode and refuses
rollback if any ``dispatch_mode <> 'background'`` row exists (pre-adoption
rollback only, avoiding silent loss of online/background isolation).  When only
pre-0021 data exists, it cleanly drops the index, CHECK constraint, and column
so ``upgrade / downgrade / upgrade`` stays drift-free.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0021_task_lease_fencing"
down_revision = "0020_dispatch_drivers_gates"
branch_labels = None
depends_on = None

_DISPATCH_MODES = "'background', 'online'"


def upgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column(
            "dispatch_mode",
            sa.Text(),
            server_default=sa.text("'background'"),
            nullable=False,
        ),
    )
    # Deterministic backfill for pre-existing in-flight Nextcloud B2 and Hub
    # online tasks so background worker polling immediately isolates them.
    op.execute(
        """
        UPDATE public.tasks
        SET dispatch_mode = 'online'
        WHERE dispatch_mode = 'background'
          AND execution_mode = 'governed_resource_access'
          AND (
              (policy_set_id = 'polset_nextcloud' AND result->>'boundary' = 'b2_pep')
              OR (sla->>'decision_auth_source' = 'hub' AND result ? 'hub_authorization')
          )
        """
    )
    op.create_check_constraint(
        op.f("ck_tasks_dispatch_mode_allowed"),
        "tasks",
        f"dispatch_mode IN ({_DISPATCH_MODES})",
    )
    op.create_index(
        "ix_tasks_dispatch_mode_state_priority_due",
        "tasks",
        ["dispatch_mode", "state", "priority", "due_at"],
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.tasks IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM public.tasks
                    WHERE dispatch_mode <> 'background'
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0021_task_lease_fencing while online tasks exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        online_task_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.tasks WHERE dispatch_mode <> 'background'"
                )
            ).scalar_one()
        )
        if online_task_count > 0:
            raise RuntimeError(
                "cannot downgrade 0021_task_lease_fencing while "
                f"online tasks exist (online_tasks={online_task_count}); "
                "pre-adoption rollback requires no online dispatch_mode rows"
            )

    op.drop_index(
        "ix_tasks_dispatch_mode_state_priority_due",
        table_name="tasks",
    )
    op.drop_constraint(
        op.f("ck_tasks_dispatch_mode_allowed"),
        "tasks",
        type_="check",
    )
    op.drop_column("tasks", "dispatch_mode")
