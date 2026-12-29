"""add confirmation.reissue_required to task_events event_type constraint

Revision ID: 0023_p3_1_reconfirm_event
Revises: 0022_attempt_side_effect_ev
Create Date: 2026-12-27

Implements Phase 3 / ``P3-1`` (state machine ``v1.1.0``):

* ``task_events``:
  - updates ``ck_task_events_event_type_allowed`` to permit
    ``confirmation.reissue_required`` (``T74: queued -> awaiting_confirmation``).

``downgrade`` locks ``public.task_events`` in ``ACCESS EXCLUSIVE`` mode and
refuses rollback if any ``confirmation.reissue_required`` rows already exist
(pre-adoption rollback only).  When no such rows exist, it cleanly restores
the 50-event ``CHECK`` constraint so ``upgrade / downgrade / upgrade`` stays
drift-free.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0023_p3_1_reconfirm_event"
down_revision = "0022_attempt_side_effect_ev"
branch_labels = None
depends_on = None

_OLD_EVENT_TYPES: tuple[str, ...] = (
    "task.created",
    "task.evaluated",
    "task.queued",
    "task.cancel_requested",
    "task.cancelled",
    "task.deadline_exceeded",
    "task.retry_authorized",
    "task.retry_exhausted",
    "governance.denied",
    "governance.clarification_required",
    "governance.confirmation_required",
    "governance.approval_required",
    "clarification.provided",
    "confirmation.recorded",
    "confirmation.rejected",
    "approval.recorded",
    "approval.rejected",
    "worker.leased",
    "worker.lease_expired",
    "dispatch.accepted",
    "dispatch.rejected",
    "dispatch.unsupported",
    "dispatch.unavailable",
    "dispatch.timeout",
    "dispatch.unknown",
    "dispatch.deadline_exceeded",
    "execution.started",
    "execution.completed",
    "execution.failed",
    "execution.timed_out",
    "execution.lost",
    "execution.stopped",
    "verification.passed",
    "verification.partial",
    "verification.failed",
    "verification.inconclusive",
    "verification.evidence_unavailable",
    "reconcile.running",
    "reconcile.completed",
    "reconcile.failed",
    "reconcile.not_found",
    "reconcile.stopped",
    "reconcile.timed_out",
    "reconcile.unresolved",
    "human.escalation_required",
    "human.takeover.running",
    "human.result.submitted",
    "human.redispatch",
    "human.authorization_revoked",
    "human.stop_confirmed",
    "human.declared_failed",
)

_NEW_EVENT_TYPES: tuple[str, ...] = (
    "task.created",
    "task.evaluated",
    "task.queued",
    "task.cancel_requested",
    "task.cancelled",
    "task.deadline_exceeded",
    "task.retry_authorized",
    "task.retry_exhausted",
    "governance.denied",
    "governance.clarification_required",
    "governance.confirmation_required",
    "governance.approval_required",
    "clarification.provided",
    "confirmation.recorded",
    "confirmation.rejected",
    "confirmation.reissue_required",
    "approval.recorded",
    "approval.rejected",
    "worker.leased",
    "worker.lease_expired",
    "dispatch.accepted",
    "dispatch.rejected",
    "dispatch.unsupported",
    "dispatch.unavailable",
    "dispatch.timeout",
    "dispatch.unknown",
    "dispatch.deadline_exceeded",
    "execution.started",
    "execution.completed",
    "execution.failed",
    "execution.timed_out",
    "execution.lost",
    "execution.stopped",
    "verification.passed",
    "verification.partial",
    "verification.failed",
    "verification.inconclusive",
    "verification.evidence_unavailable",
    "reconcile.running",
    "reconcile.completed",
    "reconcile.failed",
    "reconcile.not_found",
    "reconcile.stopped",
    "reconcile.timed_out",
    "reconcile.unresolved",
    "human.escalation_required",
    "human.takeover.running",
    "human.result.submitted",
    "human.redispatch",
    "human.authorization_revoked",
    "human.stop_confirmed",
    "human.declared_failed",
)

_OLD_EVENT_SQL = ", ".join(f"'{event}'" for event in _OLD_EVENT_TYPES)
_NEW_EVENT_SQL = ", ".join(f"'{event}'" for event in _NEW_EVENT_TYPES)


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_task_events_event_type_allowed"),
        "task_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_task_events_event_type_allowed"),
        "task_events",
        f"event_type IN ({_NEW_EVENT_SQL})",
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.task_events IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM public.task_events
                    WHERE event_type = 'confirmation.reissue_required'
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0023_p3_1_reconfirm_event while confirmation.reissue_required events exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        adopted_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.task_events "
                    "WHERE event_type = 'confirmation.reissue_required'"
                )
            ).scalar_one()
        )
        if adopted_count > 0:
            raise RuntimeError(
                "cannot downgrade 0023_p3_1_reconfirm_event while "
                f"confirmation.reissue_required events exist (rows={adopted_count}); "
                "pre-adoption rollback requires no confirmation.reissue_required rows"
            )

    op.drop_constraint(
        op.f("ck_task_events_event_type_allowed"),
        "task_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_task_events_event_type_allowed"),
        "task_events",
        f"event_type IN ({_OLD_EVENT_SQL})",
    )
