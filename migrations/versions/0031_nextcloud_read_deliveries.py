"""Authorized Nextcloud read deliveries (#245).

Adds one standalone table linked to ``nextcloud_read_handoffs``.  No existing
table, constraint, trigger or grant is changed.  Frozen: no ``app.*`` imports.
Downgrade refuses while rows exist.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0031_nextcloud_read_deliveries"
down_revision: str | None = "0030_nextcloud_read_handoffs"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "nextcloud_read_deliveries"

_STATE_SHAPE_SQL = (
    "(status = 'AVAILABLE' "
    "AND payload IS NOT NULL "
    "AND jsonb_typeof(payload) = 'object' "
    "AND octet_length(payload::text) <= 81920 "
    "AND content_bytes >= 1 "
    "AND content_bytes <= 65536 "
    "AND expires_at IS NOT NULL "
    "AND expires_at > created_at "
    "AND expires_at <= created_at + INTERVAL '300 seconds' "
    "AND purged_at IS NULL "
    "AND reason_code IS NULL) "
    "OR (status IN ('EXPIRED', 'PURGED') "
    "AND payload IS NULL "
    "AND content_bytes >= 1 "
    "AND content_bytes <= 65536 "
    "AND expires_at IS NOT NULL "
    "AND expires_at > created_at "
    "AND expires_at <= created_at + INTERVAL '300 seconds' "
    "AND purged_at IS NOT NULL "
    "AND purged_at >= created_at "
    "AND reason_code IS NULL) "
    "OR (status = 'DECLINED' "
    "AND payload IS NULL "
    "AND content_bytes = 0 "
    "AND expires_at IS NULL "
    "AND purged_at IS NULL "
    "AND reason_code IS NOT NULL "
    "AND reason_code = 'user_declined') "
    "OR (status = 'REFUSED' "
    "AND payload IS NULL "
    "AND content_bytes = 0 "
    "AND expires_at IS NULL "
    "AND purged_at IS NULL "
    "AND reason_code IS NOT NULL "
    "AND reason_code IN ("
    "'unsupported_content_shape', 'invalid_metadata_json', 'unsupported_mime', "
    "'unsupported_extension', 'path_mismatch', 'invalid_path', "
    "'text_layer_missing', 'text_invalid_control', 'invalid_string_value', "
    "'invalid_item_shape', 'file_too_large', 'text_too_large', "
    "'payload_too_large'))"
)

_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_deliveries_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    h public.nextcloud_read_handoffs%ROWTYPE;
    r public.requests%ROWTYPE;
BEGIN
    IF NEW.status IN ('EXPIRED', 'PURGED') THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries cannot start expired or purged'
            USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT * INTO h
    FROM public.nextcloud_read_handoffs
    WHERE handoff_id = NEW.handoff_id;
    IF NOT FOUND
       OR h.status IS DISTINCT FROM 'COMPLETED'
       OR h.settled_at IS NULL
       OR h.task_id IS NULL
       OR h.read_binding_id IS NULL
       OR h.read_binding_verified_at IS NULL
       OR h.upstream_tool_name IS DISTINCT FROM NEW.payload_kind THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries handoff provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM public.tasks AS t
    WHERE t.task_id = h.task_id
      AND t.company_id = h.company_id
      AND t.requester_employee_id = h.employee_id
      AND t.state = 'succeeded';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries task provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT * INTO r
    FROM public.requests
    WHERE id = h.request_id
      AND company_id = h.company_id
      AND requester_principal_id = h.requester_principal_id
      AND requester_employee_id = h.employee_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries request provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.status = 'AVAILABLE' THEN
        IF r.status = 'cancelled'
           OR r.source_channel_binding_id IS NOT NULL
           OR r.source_token_id IS NULL THEN
            RAISE EXCEPTION 'nextcloud_read_deliveries request not eligible'
                USING ERRCODE = 'restrict_violation';
        END IF;
        PERFORM 1 FROM public.hub_tokens AS tok
        WHERE tok.token_id = r.source_token_id
          AND tok.company_id = h.company_id
          AND tok.employee_id = h.employee_id
          AND tok.audience = 'hub'
          AND tok.revoked_at IS NULL
          AND tok.expires_at > NEW.created_at
          AND tok.scopes = '["hub.read"]'::jsonb;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'nextcloud_read_deliveries token not eligible'
                USING ERRCODE = 'restrict_violation';
        END IF;
        PERFORM 1 FROM public.employee_channel_bindings AS b
        WHERE b.id = h.read_binding_id
          AND b.employee_id = h.employee_id
          AND b.channel_type = 'nextcloud'
          AND b.status = 'active'
          AND b.verified_at IS NOT NULL
          AND b.verified_at = h.read_binding_verified_at;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'nextcloud_read_deliveries binding not eligible'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.created_at < h.settled_at
           OR NEW.created_at >= h.settled_at + INTERVAL '120 seconds'
           OR NEW.expires_at > h.settled_at + INTERVAL '300 seconds' THEN
            RAISE EXCEPTION 'nextcloud_read_deliveries window out of bounds'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$
"""

_UPDATE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_deliveries_update_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['status', 'payload', 'purged_at'])
       IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['status', 'payload', 'purged_at']) THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries immutable columns cannot change'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT (
        OLD.status = 'AVAILABLE'
        AND NEW.status IN ('EXPIRED', 'PURGED')
        AND NEW.payload IS NULL
        AND NEW.purged_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'nextcloud_read_deliveries transition % -> % is not allowed',
            OLD.status, NEW.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$
"""

_DELETE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_read_deliveries_delete_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'nextcloud_read_deliveries rows cannot be deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("handoff_id", sa.Text(), nullable=False),
        sa.Column("payload_kind", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(none_as_null=True), nullable=True),
        sa.Column("reason_code", sa.Text(), nullable=True),
        sa.Column("content_bytes", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_nextcloud_read_deliveries"),
        sa.ForeignKeyConstraint(
            ["handoff_id"],
            ["nextcloud_read_handoffs.handoff_id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_deliveries_handoff_id",
        ),
        sa.UniqueConstraint(
            "handoff_id", name="uq_nextcloud_read_deliveries_handoff_id"
        ),
        sa.CheckConstraint(
            "payload_kind IN ('files_list', 'files_search', 'files_read')",
            name=op.f("ck_nextcloud_read_deliveries_payload_kind_allowed"),
        ),
        sa.CheckConstraint(
            "status IN ('AVAILABLE', 'EXPIRED', 'PURGED', 'DECLINED', 'REFUSED')",
            name=op.f("ck_nextcloud_read_deliveries_status_allowed"),
        ),
        sa.CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$'",
            name=op.f("ck_nextcloud_read_deliveries_reason_code_format"),
        ),
        sa.CheckConstraint(
            "content_bytes >= 0 AND content_bytes <= 65536",
            name=op.f("ck_nextcloud_read_deliveries_content_bytes_bounds"),
        ),
        sa.CheckConstraint(
            _STATE_SHAPE_SQL,
            name=op.f("ck_nextcloud_read_deliveries_state_shape"),
        ),
    )
    op.create_index(
        "ix_nextcloud_read_deliveries_available_expires_at",
        _TABLE,
        ["expires_at"],
        postgresql_where=sa.text("status = 'AVAILABLE'"),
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
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM public.nextcloud_read_deliveries) THEN
                RAISE EXCEPTION
                    'cannot downgrade 0031 while nextcloud_read_deliveries rows exist';
            END IF;
        END $$;
        """
    )
    op.drop_table(_TABLE)
    for function in ("insert_guard", "update_guard", "delete_guard"):
        op.execute(f"DROP FUNCTION IF EXISTS public.{_TABLE}_{function}()")
