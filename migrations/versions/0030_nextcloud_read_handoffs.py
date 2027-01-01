"""One-time Nextcloud read handoffs (#229).

Adds one standalone table.  No existing table, constraint, trigger or grant is
changed.  Frozen: no app.* imports.  Downgrade refuses while rows exist.
A claimed row records the exact Nextcloud binding that performed the read.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0030_nextcloud_read_handoffs"
down_revision: str | None = "0029_step_outputs_invoice"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "nextcloud_read_handoffs"

_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_handoffs_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM 'PENDING' THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs rows must start PENDING'
            USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM public.requests AS r
    WHERE r.id = NEW.request_id
      AND r.company_id = NEW.company_id
      AND r.requester_principal_id = NEW.requester_principal_id
      AND r.requester_employee_id = NEW.employee_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs request provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM public.dispatch_capabilities AS c
    WHERE c.id = NEW.capability_row_id
      AND c.tool_contract_id = NEW.tool_contract_id
      AND c.tool_contract_version = NEW.tool_contract_version;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs capability mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$
"""

_UPDATE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_handoffs_update_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['status','task_id','result','reason_code',
                              'claimed_at','settled_at','arguments',
                              'read_binding_id','read_binding_verified_at',
                              'read_binding_digest'])
       IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['status','task_id','result','reason_code',
                              'claimed_at','settled_at','arguments',
                              'read_binding_id','read_binding_verified_at',
                              'read_binding_digest']) THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs identity is immutable'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT (
        (OLD.status = 'PENDING'
         AND NEW.status IN ('CLAIMED', 'EXPIRED', 'CANCELLED'))
        OR (OLD.status = 'CLAIMED' AND NEW.status IN ('COMPLETED', 'FAILED'))
    ) THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs transition % -> % is not allowed',
            OLD.status, NEW.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.status = 'PENDING' AND NEW.status = 'CLAIMED' THEN
        PERFORM 1 FROM public.employee_channel_bindings AS b
        WHERE b.id = NEW.read_binding_id
          AND b.employee_id = NEW.employee_id
          AND b.channel_type = 'nextcloud'
          AND b.status = 'active'
          AND b.verified_at = NEW.read_binding_verified_at;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'nextcloud_read_handoffs binding provenance mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;
    ELSIF NEW.read_binding_id IS DISTINCT FROM OLD.read_binding_id
       OR NEW.read_binding_verified_at
          IS DISTINCT FROM OLD.read_binding_verified_at
       OR NEW.read_binding_digest IS DISTINCT FROM OLD.read_binding_digest THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs binding is write-once'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.arguments IS DISTINCT FROM OLD.arguments
       AND NEW.arguments <> '{}'::jsonb THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs arguments can only be cleared'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.claimed_at IS NOT NULL
       AND NEW.claimed_at IS DISTINCT FROM OLD.claimed_at THEN
        RAISE EXCEPTION 'nextcloud_read_handoffs claim is write-once'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.task_id IS NOT NULL THEN
        PERFORM 1 FROM public.tasks AS t
        WHERE t.task_id = NEW.task_id
          AND t.company_id = NEW.company_id
          AND t.requester_employee_id = NEW.employee_id
          AND (NEW.status <> 'COMPLETED' OR t.state = 'succeeded');
        IF NOT FOUND THEN
            RAISE EXCEPTION 'nextcloud_read_handoffs task provenance mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$
"""

_DELETE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_handoffs_delete_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'nextcloud_read_handoffs rows cannot be deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("handoff_id", sa.Text(), nullable=False),
        sa.Column(
            "status", sa.Text(), nullable=False, server_default=sa.text("'PENDING'")
        ),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("capability_row_id", sa.BigInteger(), nullable=False),
        sa.Column("tool_contract_id", sa.Text(), nullable=False),
        sa.Column("tool_contract_version", sa.Text(), nullable=False),
        sa.Column("hub_tool_name", sa.Text(), nullable=False),
        sa.Column("upstream_tool_name", sa.Text(), nullable=False),
        sa.Column("mapping_version", sa.Text(), nullable=False),
        sa.Column("arguments", postgresql.JSONB(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=True),
        sa.Column("result", postgresql.JSONB(), nullable=True),
        sa.Column("reason_code", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("read_binding_id", sa.BigInteger(), nullable=True),
        sa.Column(
            "read_binding_verified_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column("read_binding_digest", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_nextcloud_read_handoffs"),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["capability_row_id"],
            ["dispatch_capabilities.id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_capability",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_task_id_tasks",
        ),
        sa.UniqueConstraint(
            "handoff_id", name="uq_nextcloud_read_handoffs_handoff_id"
        ),
        sa.UniqueConstraint("task_id", name="uq_nextcloud_read_handoffs_task_id"),
        sa.CheckConstraint(
            "handoff_id ~ '^rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$'",
            name=op.f("ck_nextcloud_read_handoffs_handoff_id_format"),
        ),
        sa.CheckConstraint(
            "status IN ('PENDING', 'CLAIMED', 'COMPLETED', 'FAILED', "
            "'EXPIRED', 'CANCELLED')",
            name=op.f("ck_nextcloud_read_handoffs_status_allowed"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(arguments) = 'object'",
            name=op.f("ck_nextcloud_read_handoffs_arguments_object"),
        ),
        sa.CheckConstraint(
            "status = 'PENDING' OR arguments = '{}'::jsonb",
            name=op.f("ck_nextcloud_read_handoffs_arguments_temporary"),
        ),
        sa.CheckConstraint(
            "result IS NULL OR (jsonb_typeof(result) = 'object' "
            "AND octet_length(result::text) <= 16384)",
            name=op.f("ck_nextcloud_read_handoffs_result_bounds"),
        ),
        sa.CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$'",
            name=op.f("ck_nextcloud_read_handoffs_reason_code_format"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_nextcloud_read_handoffs_expires_after_created"),
        ),
        sa.CheckConstraint(
            "(status <> 'PENDING' OR claimed_at IS NULL) "
            "AND (status NOT IN ('CLAIMED', 'COMPLETED', 'FAILED') "
            "OR claimed_at IS NOT NULL) "
            "AND ((status IN ('PENDING', 'CLAIMED')) = (settled_at IS NULL))",
            name=op.f("ck_nextcloud_read_handoffs_state_times"),
        ),
        sa.CheckConstraint(
            "(status = 'COMPLETED' OR result IS NULL) "
            "AND (status <> 'COMPLETED' OR task_id IS NOT NULL) "
            "AND (status IN ('COMPLETED', 'FAILED') OR task_id IS NULL) "
            "AND (status <> 'FAILED' OR reason_code IS NOT NULL)",
            name=op.f("ck_nextcloud_read_handoffs_state_outcome"),
        ),
        sa.ForeignKeyConstraint(
            ["read_binding_id"],
            ["employee_channel_bindings.id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_read_binding",
        ),
        sa.CheckConstraint(
            "(claimed_at IS NULL) = (read_binding_id IS NULL) "
            "AND (claimed_at IS NULL) = (read_binding_verified_at IS NULL) "
            "AND (claimed_at IS NULL) = (read_binding_digest IS NULL)",
            name=op.f("ck_nextcloud_read_handoffs_read_binding_recorded"),
        ),
        sa.CheckConstraint(
            "read_binding_digest IS NULL OR read_binding_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_nextcloud_read_handoffs_read_binding_digest_format"),
        ),
    )
    op.create_index(
        "uq_nextcloud_read_handoffs_one_open_per_request",
        _TABLE,
        ["request_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('PENDING', 'CLAIMED')"),
    )
    op.create_index(
        "ix_nextcloud_read_handoffs_company_request",
        _TABLE,
        ["company_id", "request_id"],
    )
    for function, event, body in (
        ("insert_guard", "INSERT", _INSERT_GUARD_FN),
        ("update_guard", "UPDATE", _UPDATE_GUARD_FN),
        ("delete_guard", "DELETE", _DELETE_GUARD_FN),
    ):
        op.execute(body)
        op.execute(
            f"CREATE TRIGGER trg_{_TABLE}_{function} "
            f"BEFORE {event} ON public.{_TABLE} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{_TABLE}_{function}()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE public.{_TABLE} IN ACCESS EXCLUSIVE MODE")
    # Checked in SQL so that offline (--sql) downgrades are guarded too.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM public.nextcloud_read_handoffs) THEN
                RAISE EXCEPTION
                    'cannot downgrade 0030 while nextcloud_read_handoffs rows exist';
            END IF;
        END $$;
        """
    )
    op.drop_table(_TABLE)
    for function in ("insert_guard", "update_guard", "delete_guard"):
        op.execute(f"DROP FUNCTION IF EXISTS public.{_TABLE}_{function}()")
