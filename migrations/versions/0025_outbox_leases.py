"""Add lease columns, pairing constraints, and recovery indexes to outbox/notifications.

Phase 3 · P3-3 (Issue #196):
* Adds nullable ``locked_by TEXT`` and ``lease_expires_at timestamptz`` to
  ``outbox_events`` and ``notifications`` without mutating existing rows;
* Adds pairing CHECK constraints (``ck_outbox_events_lease_pair`` and
  ``ck_notifications_lease_pair``) ensuring both lease columns are NULL or both
  populated with a non-blank ``locked_by``;
* Adds partial recovery indexes for expired / legacy-unleased ``processing``
  outbox events and leased notifications.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.outbox_events`` and ``public.notifications`` in
``ACCESS EXCLUSIVE`` mode (event before notification) and refuses rollback if
either table carries an active lease (``lease_expires_at > now()``).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0025_outbox_leases"
down_revision: str | None = "0024_clarification_questions"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_LEASE_PAIR_EXPR = (
    "(locked_by IS NULL AND lease_expires_at IS NULL) OR "
    "(locked_by IS NOT NULL AND locked_by ~ '[^[:space:]]' "
    "AND lease_expires_at IS NOT NULL)"
)


def upgrade() -> None:
    op.add_column(
        "outbox_events",
        sa.Column("locked_by", sa.Text(), nullable=True),
    )
    op.add_column(
        "outbox_events",
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_outbox_events_lease_pair"),
        "outbox_events",
        _LEASE_PAIR_EXPR,
    )
    op.create_index(
        "ix_outbox_events_processing_lease_expires_at",
        "outbox_events",
        ["lease_expires_at", "updated_at"],
        postgresql_where=sa.text("status = 'processing'"),
    )

    op.add_column(
        "notifications",
        sa.Column("locked_by", sa.Text(), nullable=True),
    )
    op.add_column(
        "notifications",
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_notifications_lease_pair"),
        "notifications",
        _LEASE_PAIR_EXPR,
    )
    op.create_index(
        "ix_notifications_lease_expires_at",
        "notifications",
        ["lease_expires_at"],
        postgresql_where=sa.text("lease_expires_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.execute(
        "LOCK TABLE public.outbox_events, public.notifications "
        "IN ACCESS EXCLUSIVE MODE"
    )

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM public.outbox_events
                    WHERE lease_expires_at IS NOT NULL
                      AND lease_expires_at > now()
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0025_outbox_leases while outbox_events holds active leases';
                END IF;
                IF EXISTS (
                    SELECT 1 FROM public.notifications
                    WHERE lease_expires_at IS NOT NULL
                      AND lease_expires_at > now()
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0025_outbox_leases while notifications holds active leases';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        active_outbox = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.outbox_events "
                    "WHERE lease_expires_at IS NOT NULL "
                    "AND lease_expires_at > now()"
                )
            ).scalar_one()
        )
        active_notifications = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.notifications "
                    "WHERE lease_expires_at IS NOT NULL "
                    "AND lease_expires_at > now()"
                )
            ).scalar_one()
        )
        if active_outbox > 0 or active_notifications > 0:
            raise RuntimeError(
                "cannot downgrade 0025_outbox_leases while active leases exist "
                f"(outbox_events={active_outbox}, "
                f"notifications={active_notifications})"
            )

    op.drop_index(
        "ix_notifications_lease_expires_at",
        table_name="notifications",
    )
    op.drop_constraint(
        op.f("ck_notifications_lease_pair"),
        "notifications",
        type_="check",
    )
    op.drop_column("notifications", "lease_expires_at")
    op.drop_column("notifications", "locked_by")

    op.drop_index(
        "ix_outbox_events_processing_lease_expires_at",
        table_name="outbox_events",
    )
    op.drop_constraint(
        op.f("ck_outbox_events_lease_pair"),
        "outbox_events",
        type_="check",
    )
    op.drop_column("outbox_events", "lease_expires_at")
    op.drop_column("outbox_events", "locked_by")
