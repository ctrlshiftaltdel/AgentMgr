"""Upstream OAuth connections, connect handoffs & direct-read outcomes (#245).

Adds three standalone tables supporting one-time 90-day Nextcloud OAuth
connections and zero-body direct-read outcome ledgers.  No existing table,
constraint, trigger or grant is changed.  Frozen: no ``app.*`` imports.
Downgrade refuses under ``ACCESS EXCLUSIVE`` lock while any new table has rows.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0032_upstream_oauth_connections"
down_revision: str | None = "0031_nextcloud_read_deliveries"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_CONN_TABLE = "upstream_oauth_connections"
_HANDOFF_TABLE = "upstream_oauth_connect_handoffs"
_OUTCOME_TABLE = "nextcloud_direct_read_outcomes"

_REVOKED_REASONS = (
    "user_revoked",
    "member_deactivated",
    "member_removed",
    "channel_binding_revoked",
    "channel_binding_changed",
    "replaced_by_new_connection",
    "upstream_refresh_rejected",
    "upstream_token_rejected_after_refresh",
    "refresh_outcome_uncertain",
    "refresh_abandoned",
    "config_or_identity_drift",
    "connection_expired",
    "refresh_token_expired",
)
_REVOKED_REASONS_SQL = ", ".join(f"'{code}'" for code in _REVOKED_REASONS)

_REFUSED_REASONS = (
    # 13 validation codes carried over from 0031
    "unsupported_content_shape",
    "invalid_metadata_json",
    "unsupported_mime",
    "unsupported_extension",
    "path_mismatch",
    "invalid_path",
    "text_layer_missing",
    "text_invalid_control",
    "invalid_string_value",
    "invalid_item_shape",
    "file_too_large",
    "text_too_large",
    "payload_too_large",
    # 6 post-execution authorization refusal codes
    "connection_revoked",
    "connection_expired",
    "direct_read_not_eligible",
    "capability_not_granted",
    "identity_unverified",
    "authorization_revoked_before_delivery",
)
_REFUSED_REASONS_SQL = ", ".join(f"'{code}'" for code in _REFUSED_REASONS)

_CONN_STATE_SHAPE_SQL = (
    "(status = 'ACTIVE' "
    "AND access_token_enc IS NOT NULL AND octet_length(access_token_enc) >= 29 "
    "AND refresh_token_enc IS NOT NULL AND octet_length(refresh_token_enc) >= 29 "
    "AND refresh_started_at IS NULL "
    "AND revoked_at IS NULL "
    "AND revoked_reason IS NULL) "
    "OR (status = 'REFRESH_UNCERTAIN' "
    "AND access_token_enc IS NULL "
    "AND refresh_token_enc IS NULL "
    "AND refresh_started_at IS NOT NULL "
    "AND revoked_at IS NULL "
    "AND revoked_reason IS NULL) "
    "OR (status IN ('REVOKED', 'EXPIRED') "
    "AND access_token_enc IS NULL "
    "AND refresh_token_enc IS NULL "
    "AND refresh_started_at IS NULL "
    "AND revoked_at IS NOT NULL "
    "AND revoked_at >= authorized_at "
    "AND revoked_reason IS NOT NULL)"
)

_HANDOFF_STATE_SHAPE_SQL = (
    "(status = 'PENDING' "
    "AND connection_id IS NULL "
    "AND reason_code IS NULL "
    "AND settled_at IS NULL) "
    "OR (status = 'COMPLETED' "
    "AND connection_id IS NOT NULL "
    "AND reason_code IS NULL "
    "AND settled_at IS NOT NULL) "
    "OR (status IN ('EXPIRED', 'FAILED') "
    "AND connection_id IS NULL "
    "AND reason_code IS NOT NULL "
    "AND settled_at IS NOT NULL)"
)

_OUTCOME_STATE_SHAPE_SQL = (
    "(outcome_status = 'RELEASE_COMMITTED' "
    "AND connection_id IS NOT NULL "
    "AND payload_kind IS NOT NULL "
    "AND content_bytes IS NOT NULL "
    "AND content_bytes >= 0 "
    "AND content_bytes <= 65536 "
    "AND reason_code IS NULL) "
    "OR (outcome_status = 'REFUSED' "
    "AND connection_id IS NOT NULL "
    "AND payload_kind IS NOT NULL "
    "AND content_bytes IS NULL "
    "AND reason_code IS NOT NULL "
    f"AND reason_code IN ({_REFUSED_REASONS_SQL})) "
    "OR (outcome_status = 'OUTCOME_UNKNOWN' "
    "AND connection_id IS NULL "
    "AND payload_kind IS NOT NULL "
    "AND content_bytes IS NULL "
    "AND reason_code IS NOT NULL)"
)

_CONN_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connections_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM 'ACTIVE'
       OR NEW.key_version IS DISTINCT FROM 1
       OR NEW.rotation_version IS DISTINCT FROM 1
       OR NEW.refresh_seq IS DISTINCT FROM 0
       OR NEW.access_token_enc IS NULL
       OR octet_length(NEW.access_token_enc) < 29
       OR NEW.refresh_token_enc IS NULL
       OR octet_length(NEW.refresh_token_enc) < 29
       OR NEW.refresh_started_at IS NOT NULL
       OR NEW.last_refreshed_at IS NOT NULL
       OR NEW.last_used_at IS NOT NULL
       OR NEW.revoked_at IS NOT NULL
       OR NEW.revoked_reason IS NOT NULL
       OR NEW.created_at IS DISTINCT FROM NEW.authorized_at
       OR NEW.updated_at IS DISTINCT FROM NEW.authorized_at THEN
        RAISE EXCEPTION 'upstream_oauth_connections invalid initial state'
            USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM public.employees AS e
    WHERE e.id = NEW.employee_id
      AND e.company_id = NEW.company_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'upstream_oauth_connections employee company mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM public.employee_channel_bindings AS b
    WHERE b.id = NEW.binding_id
      AND b.employee_id = NEW.employee_id
      AND b.channel_type = 'nextcloud';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'upstream_oauth_connections binding owner mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$
"""

_CONN_UPDATE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connections_update_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- Lock all 13 immutable columns explicitly (IS DISTINCT FROM handles NULLs).
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
       OR NEW.company_id IS DISTINCT FROM OLD.company_id
       OR NEW.employee_id IS DISTINCT FROM OLD.employee_id
       OR NEW.service_key IS DISTINCT FROM OLD.service_key
       OR NEW.binding_id IS DISTINCT FROM OLD.binding_id
       OR NEW.binding_verified_at IS DISTINCT FROM OLD.binding_verified_at
       OR NEW.external_user_digest IS DISTINCT FROM OLD.external_user_digest
       OR NEW.upstream_origin IS DISTINCT FROM OLD.upstream_origin
       OR NEW.client_id_hash IS DISTINCT FROM OLD.client_id_hash
       OR NEW.authorized_at IS DISTINCT FROM OLD.authorized_at
       OR NEW.authorized_until IS DISTINCT FROM OLD.authorized_until
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'upstream_oauth_connections immutable columns cannot change'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'upstream_oauth_connections updated_at cannot move backwards'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.status IN ('REVOKED', 'EXPIRED') THEN
        RAISE EXCEPTION 'upstream_oauth_connections terminal state % cannot change',
            OLD.status
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- 1. ACTIVE -> ACTIVE (touch last_used_at only)
    IF OLD.status = 'ACTIVE' AND NEW.status = 'ACTIVE' THEN
        IF NEW.access_token_enc IS NOT DISTINCT FROM OLD.access_token_enc
           AND NEW.refresh_token_enc IS NOT DISTINCT FROM OLD.refresh_token_enc
           AND NEW.rotation_version = OLD.rotation_version
           AND NEW.refresh_seq = OLD.refresh_seq
           AND NEW.refresh_started_at IS NULL
           AND NEW.revoked_at IS NULL
           AND NEW.revoked_reason IS NULL
           AND NEW.access_expires_at IS NOT DISTINCT FROM OLD.access_expires_at
           AND NEW.refresh_expires_at IS NOT DISTINCT FROM OLD.refresh_expires_at
           AND NEW.last_refreshed_at IS NOT DISTINCT FROM OLD.last_refreshed_at
           AND NEW.last_used_at IS NOT NULL
           AND NEW.last_used_at >= OLD.authorized_at
           AND (OLD.last_used_at IS NULL OR NEW.last_used_at >= OLD.last_used_at)
           AND NEW.key_version = OLD.key_version
           AND NEW.granted_scope = OLD.granted_scope THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'upstream_oauth_connections invalid ACTIVE -> ACTIVE update'
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- 2. ACTIVE -> REFRESH_UNCERTAIN (Phase 1 write-ahead fence)
    IF OLD.status = 'ACTIVE' AND NEW.status = 'REFRESH_UNCERTAIN' THEN
        IF NEW.access_token_enc IS NULL
           AND NEW.refresh_token_enc IS NULL
           AND NEW.rotation_version = OLD.rotation_version + 1
           AND NEW.refresh_seq = OLD.refresh_seq
           AND NEW.refresh_started_at IS NOT NULL
           AND NEW.revoked_at IS NULL
           AND NEW.revoked_reason IS NULL
           AND NEW.access_expires_at IS NOT DISTINCT FROM OLD.access_expires_at
           AND NEW.refresh_expires_at IS NOT DISTINCT FROM OLD.refresh_expires_at
           AND NEW.last_refreshed_at IS NOT DISTINCT FROM OLD.last_refreshed_at
           AND NEW.last_used_at IS NOT DISTINCT FROM OLD.last_used_at
           AND NEW.key_version = OLD.key_version
           AND NEW.granted_scope = OLD.granted_scope THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION
            'upstream_oauth_connections invalid ACTIVE -> REFRESH_UNCERTAIN update'
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- 3 & 4. REFRESH_UNCERTAIN -> ACTIVE (200 OK refresh OR unsent restore)
    IF OLD.status = 'REFRESH_UNCERTAIN' AND NEW.status = 'ACTIVE' THEN
        IF NEW.access_token_enc IS NOT NULL
           AND octet_length(NEW.access_token_enc) >= 29
           AND NEW.refresh_token_enc IS NOT NULL
           AND octet_length(NEW.refresh_token_enc) >= 29
           AND NEW.rotation_version = OLD.rotation_version + 1
           AND NEW.refresh_started_at IS NULL
           AND NEW.revoked_at IS NULL
           AND NEW.revoked_reason IS NULL
           AND NEW.last_used_at IS NOT DISTINCT FROM OLD.last_used_at
           AND NEW.key_version >= OLD.key_version THEN
            -- 3. 200 OK refresh (refresh_seq + 1)
            IF NEW.refresh_seq = OLD.refresh_seq + 1
               AND NEW.last_refreshed_at IS NOT NULL
               AND NEW.last_refreshed_at >= OLD.authorized_at
               AND (OLD.last_refreshed_at IS NULL
                    OR NEW.last_refreshed_at >= OLD.last_refreshed_at)
               AND NEW.access_expires_at > NEW.last_refreshed_at
               AND NEW.access_expires_at <= NEW.last_refreshed_at + INTERVAL '86400 seconds'
               AND NEW.refresh_expires_at > NEW.last_refreshed_at
               AND NEW.refresh_expires_at >= OLD.refresh_expires_at
               AND btrim(NEW.granted_scope) <> '' THEN
                RETURN NEW;
            END IF;
            -- 4. Definitive unsent restore (refresh_seq unchanged)
            IF NEW.refresh_seq = OLD.refresh_seq
               AND NEW.access_expires_at IS NOT DISTINCT FROM OLD.access_expires_at
               AND NEW.refresh_expires_at IS NOT DISTINCT FROM OLD.refresh_expires_at
               AND NEW.last_refreshed_at IS NOT DISTINCT FROM OLD.last_refreshed_at
               AND NEW.granted_scope = OLD.granted_scope THEN
                RETURN NEW;
            END IF;
        END IF;
        RAISE EXCEPTION
            'upstream_oauth_connections invalid REFRESH_UNCERTAIN -> ACTIVE update'
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- 5. ACTIVE | REFRESH_UNCERTAIN -> REVOKED | EXPIRED
    IF OLD.status IN ('ACTIVE', 'REFRESH_UNCERTAIN')
       AND NEW.status IN ('REVOKED', 'EXPIRED') THEN
        IF NEW.access_token_enc IS NULL
           AND NEW.refresh_token_enc IS NULL
           AND NEW.rotation_version = OLD.rotation_version + 1
           AND NEW.refresh_seq = OLD.refresh_seq
           AND NEW.refresh_started_at IS NULL
           AND NEW.revoked_at IS NOT NULL
           AND NEW.revoked_at >= OLD.authorized_at
           AND NEW.revoked_reason IS NOT NULL
           AND NEW.access_expires_at IS NOT DISTINCT FROM OLD.access_expires_at
           AND NEW.refresh_expires_at IS NOT DISTINCT FROM OLD.refresh_expires_at
           AND NEW.last_refreshed_at IS NOT DISTINCT FROM OLD.last_refreshed_at
           AND NEW.last_used_at IS NOT DISTINCT FROM OLD.last_used_at
           AND NEW.key_version = OLD.key_version
           AND NEW.granted_scope = OLD.granted_scope THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION
            'upstream_oauth_connections invalid % -> % update',
            OLD.status, NEW.status
            USING ERRCODE = 'restrict_violation';
    END IF;

    RAISE EXCEPTION 'upstream_oauth_connections transition % -> % is not allowed',
        OLD.status, NEW.status
        USING ERRCODE = 'restrict_violation';
END;
$$
"""

_CONN_DELETE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connections_delete_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'upstream_oauth_connections rows cannot be deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""

_HANDOFF_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connect_handoffs_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM 'PENDING'
       OR NEW.settled_at IS NOT NULL
       OR NEW.connection_id IS NOT NULL
       OR NEW.reason_code IS NOT NULL THEN
        RAISE EXCEPTION 'upstream_oauth_connect_handoffs must start PENDING'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$
"""

_HANDOFF_UPDATE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connect_handoffs_update_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.handoff_id IS DISTINCT FROM OLD.handoff_id
       OR NEW.company_id IS DISTINCT FROM OLD.company_id
       OR NEW.employee_id IS DISTINCT FROM OLD.employee_id
       OR NEW.requester_principal_id IS DISTINCT FROM OLD.requester_principal_id
       OR NEW.service_key IS DISTINCT FROM OLD.service_key
       OR NEW.source_token_id IS DISTINCT FROM OLD.source_token_id
       OR NEW.source_channel_binding_id IS DISTINCT FROM OLD.source_channel_binding_id
       OR NEW.binding_id IS DISTINCT FROM OLD.binding_id
       OR NEW.binding_verified_at IS DISTINCT FROM OLD.binding_verified_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'upstream_oauth_connect_handoffs immutable columns cannot change'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT (
        OLD.status = 'PENDING'
        AND NEW.status IN ('COMPLETED', 'EXPIRED', 'FAILED')
    ) THEN
        RAISE EXCEPTION 'upstream_oauth_connect_handoffs transition % -> % is not allowed',
            OLD.status, NEW.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$
"""

_HANDOFF_DELETE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.upstream_oauth_connect_handoffs_delete_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'upstream_oauth_connect_handoffs rows cannot be deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""

_OUTCOME_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_direct_read_outcomes_validate_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    h public.nextcloud_read_handoffs%ROWTYPE;
    r public.requests%ROWTYPE;
    c public.upstream_oauth_connections%ROWTYPE;
BEGIN
    SELECT * INTO h
    FROM public.nextcloud_read_handoffs
    WHERE handoff_id = NEW.handoff_id;
    IF NOT FOUND
       OR h.company_id IS DISTINCT FROM NEW.company_id
       OR h.employee_id IS DISTINCT FROM NEW.employee_id
       OR h.upstream_tool_name NOT IN ('files_list', 'files_search', 'files_read')
       OR NEW.payload_kind IS DISTINCT FROM h.upstream_tool_name THEN
        RAISE EXCEPTION 'nextcloud_direct_read_outcomes handoff provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT * INTO r
    FROM public.requests
    WHERE id = h.request_id
      AND company_id = h.company_id
      AND requester_employee_id = h.employee_id;
    IF NOT FOUND
       OR r.source IS DISTINCT FROM 'hub_mcp'
       OR COALESCE(
            jsonb_typeof(r.normalized_input -> 'direct_read') = 'boolean'
            AND (r.normalized_input -> 'direct_read') = 'true'::jsonb,
            false
          ) IS NOT TRUE THEN
        RAISE EXCEPTION 'nextcloud_direct_read_outcomes request is not a direct read'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.outcome_status IN ('RELEASE_COMMITTED', 'REFUSED') THEN
        IF r.status IS DISTINCT FROM 'completed'
           OR h.status IS DISTINCT FROM 'COMPLETED'
           OR h.task_id IS NULL
           OR h.read_binding_id IS NULL
           OR h.read_binding_verified_at IS NULL THEN
            RAISE EXCEPTION 'nextcloud_direct_read_outcomes handoff not completed'
                USING ERRCODE = 'restrict_violation';
        END IF;

        PERFORM 1 FROM public.tasks AS t
        WHERE t.task_id = h.task_id
          AND t.company_id = NEW.company_id
          AND t.requester_employee_id = NEW.employee_id
          AND t.state = 'succeeded';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'nextcloud_direct_read_outcomes task not succeeded'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT * INTO c
        FROM public.upstream_oauth_connections
        WHERE connection_id = NEW.connection_id
          AND company_id = NEW.company_id
          AND employee_id = NEW.employee_id
          AND service_key = NEW.service_key;
        IF NOT FOUND
           OR c.binding_id IS DISTINCT FROM h.read_binding_id
           OR c.binding_verified_at IS DISTINCT FROM h.read_binding_verified_at THEN
            RAISE EXCEPTION 'nextcloud_direct_read_outcomes connection binding mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.outcome_status = 'RELEASE_COMMITTED'
           AND c.status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'nextcloud_direct_read_outcomes release requires ACTIVE connection'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.outcome_status = 'OUTCOME_UNKNOWN' THEN
        IF h.status IS DISTINCT FROM 'FAILED'
           OR h.reason_code IS NULL
           OR NEW.reason_code IS DISTINCT FROM h.reason_code
           OR NEW.connection_id IS NOT NULL
           OR NEW.payload_kind IS DISTINCT FROM h.upstream_tool_name
           OR NEW.content_bytes IS NOT NULL
           OR NOT (
               (r.status = 'failed' AND NEW.reason_code = 'read_interrupted_timeout')
               OR (r.status = 'cancelled' AND NEW.reason_code = 'read_interrupted_after_cancel')
           ) THEN
            RAISE EXCEPTION 'nextcloud_direct_read_outcomes unknown outcome mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'nextcloud_direct_read_outcomes invalid outcome_status'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""

_OUTCOME_IMMUTABLE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.nextcloud_direct_read_outcomes_immutable_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'nextcloud_direct_read_outcomes is append-only'
        USING ERRCODE = 'restrict_violation';
END;
$$
"""


def upgrade() -> None:
    op.create_table(
        _CONN_TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("connection_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column("service_key", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("binding_id", sa.BigInteger(), nullable=False),
        sa.Column("binding_verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("external_user_digest", sa.Text(), nullable=False),
        sa.Column("upstream_origin", sa.Text(), nullable=False),
        sa.Column("client_id_hash", sa.Text(), nullable=False),
        sa.Column("granted_scope", sa.Text(), nullable=False),
        sa.Column(
            "key_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "rotation_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "refresh_seq",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("access_token_enc", sa.LargeBinary(), nullable=True),
        sa.Column("refresh_token_enc", sa.LargeBinary(), nullable=True),
        sa.Column("access_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("refresh_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("refresh_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorized_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_refreshed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_upstream_oauth_connections"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_company_id",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_employee_id",
        ),
        sa.ForeignKeyConstraint(
            ["binding_id"],
            ["employee_channel_bindings.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_binding_id",
        ),
        sa.UniqueConstraint(
            "connection_id",
            name="uq_upstream_oauth_connections_connection_id",
        ),
        sa.UniqueConstraint(
            "connection_id",
            "company_id",
            "employee_id",
            "service_key",
            name="uq_upstream_oauth_connections_subject",
        ),
        sa.CheckConstraint(
            "connection_id ~ '^uoc_[0-9a-f]{32}$'",
            name=op.f("ck_upstream_oauth_connections_connection_id_format"),
        ),
        sa.CheckConstraint(
            "service_key = 'nextcloud'",
            name=op.f("ck_upstream_oauth_connections_service_key_allowed"),
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'REFRESH_UNCERTAIN', 'REVOKED', 'EXPIRED')",
            name=op.f("ck_upstream_oauth_connections_status_allowed"),
        ),
        sa.CheckConstraint(
            "external_user_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_upstream_oauth_connections_external_user_digest_format"),
        ),
        sa.CheckConstraint(
            "upstream_origin ~ '^https://'",
            name=op.f("ck_upstream_oauth_connections_upstream_origin_https"),
        ),
        sa.CheckConstraint(
            "client_id_hash ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_upstream_oauth_connections_client_id_hash_format"),
        ),
        sa.CheckConstraint(
            "btrim(granted_scope) <> ''",
            name=op.f("ck_upstream_oauth_connections_granted_scope_nonempty"),
        ),
        sa.CheckConstraint(
            "key_version >= 1",
            name=op.f("ck_upstream_oauth_connections_key_version_positive"),
        ),
        sa.CheckConstraint(
            "rotation_version >= 1",
            name=op.f("ck_upstream_oauth_connections_rotation_version_positive"),
        ),
        sa.CheckConstraint(
            "refresh_seq >= 0",
            name=op.f("ck_upstream_oauth_connections_refresh_seq_nonnegative"),
        ),
        sa.CheckConstraint(
            "access_expires_at > authorized_at",
            name=op.f("ck_upstream_oauth_connections_access_expiry_after_auth"),
        ),
        sa.CheckConstraint(
            "refresh_expires_at > authorized_at",
            name=op.f("ck_upstream_oauth_connections_refresh_expiry_after_auth"),
        ),
        sa.CheckConstraint(
            "authorized_until > authorized_at "
            "AND authorized_until <= authorized_at + INTERVAL '90 days'",
            name=op.f("ck_upstream_oauth_connections_authorized_until_bounds"),
        ),
        sa.CheckConstraint(
            f"revoked_reason IS NULL OR revoked_reason IN ({_REVOKED_REASONS_SQL})",
            name=op.f("ck_upstream_oauth_connections_revoked_reason_allowed"),
        ),
        sa.CheckConstraint(
            _CONN_STATE_SHAPE_SQL,
            name=op.f("ck_upstream_oauth_connections_state_shape"),
        ),
    )
    op.create_index(
        "uq_upstream_oauth_connections_live_one",
        _CONN_TABLE,
        ["company_id", "employee_id", "service_key"],
        unique=True,
        postgresql_where=sa.text("status IN ('ACTIVE', 'REFRESH_UNCERTAIN')"),
    )
    op.create_index(
        "ix_upstream_oauth_connections_maintenance",
        _CONN_TABLE,
        ["status", "authorized_until", "refresh_expires_at", "refresh_started_at"],
    )

    op.create_table(
        _HANDOFF_TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("handoff_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("service_key", sa.Text(), nullable=False),
        sa.Column("source_token_id", sa.BigInteger(), nullable=True),
        sa.Column("source_channel_binding_id", sa.BigInteger(), nullable=True),
        sa.Column("binding_id", sa.BigInteger(), nullable=False),
        sa.Column("binding_verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("connection_id", sa.Text(), nullable=True),
        sa.Column("reason_code", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_upstream_oauth_connect_handoffs"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_company_id",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_employee_id",
        ),
        sa.ForeignKeyConstraint(
            ["source_token_id"],
            ["hub_tokens.token_id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_source_token_id",
        ),
        sa.ForeignKeyConstraint(
            ["source_channel_binding_id"],
            ["employee_channel_bindings.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_source_channel_binding_id",
        ),
        sa.ForeignKeyConstraint(
            ["binding_id"],
            ["employee_channel_bindings.id"],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_binding_id",
        ),
        sa.ForeignKeyConstraint(
            ["connection_id", "company_id", "employee_id", "service_key"],
            [
                f"{_CONN_TABLE}.connection_id",
                f"{_CONN_TABLE}.company_id",
                f"{_CONN_TABLE}.employee_id",
                f"{_CONN_TABLE}.service_key",
            ],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_connection_subject",
        ),
        sa.UniqueConstraint(
            "handoff_id",
            name="uq_upstream_oauth_connect_handoffs_handoff_id",
        ),
        sa.CheckConstraint(
            "handoff_id ~ '^ncc_[0-9a-f]{32}$'",
            name=op.f("ck_upstream_oauth_connect_handoffs_handoff_id_format"),
        ),
        sa.CheckConstraint(
            "btrim(requester_principal_id) <> ''",
            name=op.f("ck_upstream_oauth_connect_handoffs_requester_nonempty"),
        ),
        sa.CheckConstraint(
            "service_key = 'nextcloud'",
            name=op.f("ck_upstream_oauth_connect_handoffs_service_key_allowed"),
        ),
        sa.CheckConstraint(
            "num_nonnulls(source_token_id, source_channel_binding_id) = 1",
            name=op.f("ck_upstream_oauth_connect_handoffs_source_xor"),
        ),
        sa.CheckConstraint(
            "status IN ('PENDING', 'COMPLETED', 'EXPIRED', 'FAILED')",
            name=op.f("ck_upstream_oauth_connect_handoffs_status_allowed"),
        ),
        sa.CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{2,63}$'",
            name=op.f("ck_upstream_oauth_connect_handoffs_reason_code_format"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at "
            "AND expires_at <= created_at + INTERVAL '15 minutes'",
            name=op.f("ck_upstream_oauth_connect_handoffs_expires_bounds"),
        ),
        sa.CheckConstraint(
            _HANDOFF_STATE_SHAPE_SQL,
            name=op.f("ck_upstream_oauth_connect_handoffs_state_shape"),
        ),
    )
    op.create_index(
        "ix_upstream_oauth_connect_handoffs_reuse",
        _HANDOFF_TABLE,
        ["company_id", "employee_id", "service_key", "status", "expires_at"],
    )
    op.create_index(
        "ix_upstream_oauth_connect_handoffs_pending_expiry",
        _HANDOFF_TABLE,
        ["status", "expires_at"],
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    op.create_table(
        _OUTCOME_TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("handoff_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column(
            "service_key",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'nextcloud'"),
        ),
        sa.Column("connection_id", sa.Text(), nullable=True),
        sa.Column("outcome_status", sa.Text(), nullable=False),
        sa.Column("payload_kind", sa.Text(), nullable=False),
        sa.Column("reason_code", sa.Text(), nullable=True),
        sa.Column("content_bytes", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_nextcloud_direct_read_outcomes"),
        sa.ForeignKeyConstraint(
            ["handoff_id"],
            ["nextcloud_read_handoffs.handoff_id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_handoff_id",
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_company_id",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_employee_id",
        ),
        sa.ForeignKeyConstraint(
            ["connection_id", "company_id", "employee_id", "service_key"],
            [
                f"{_CONN_TABLE}.connection_id",
                f"{_CONN_TABLE}.company_id",
                f"{_CONN_TABLE}.employee_id",
                f"{_CONN_TABLE}.service_key",
            ],
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_connection_subject",
        ),
        sa.UniqueConstraint(
            "handoff_id",
            name="uq_nextcloud_direct_read_outcomes_handoff_id",
        ),
        sa.CheckConstraint(
            "service_key = 'nextcloud'",
            name=op.f("ck_nextcloud_direct_read_outcomes_service_key_allowed"),
        ),
        sa.CheckConstraint(
            "outcome_status IN ('RELEASE_COMMITTED', 'REFUSED', 'OUTCOME_UNKNOWN')",
            name=op.f("ck_nextcloud_direct_read_outcomes_outcome_status_allowed"),
        ),
        sa.CheckConstraint(
            "payload_kind IN ('files_list', 'files_search', 'files_read')",
            name=op.f("ck_nextcloud_direct_read_outcomes_payload_kind_allowed"),
        ),
        sa.CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{2,63}$'",
            name=op.f("ck_nextcloud_direct_read_outcomes_reason_code_format"),
        ),
        sa.CheckConstraint(
            "content_bytes IS NULL OR (content_bytes >= 0 AND content_bytes <= 65536)",
            name=op.f("ck_nextcloud_direct_read_outcomes_content_bytes_bounds"),
        ),
        sa.CheckConstraint(
            _OUTCOME_STATE_SHAPE_SQL,
            name=op.f("ck_nextcloud_direct_read_outcomes_state_shape"),
        ),
    )

    for table, fn_name, event, body in (
        (_CONN_TABLE, f"{_CONN_TABLE}_insert_guard", "INSERT", _CONN_INSERT_GUARD_FN),
        (_CONN_TABLE, f"{_CONN_TABLE}_update_guard", "UPDATE", _CONN_UPDATE_GUARD_FN),
        (_CONN_TABLE, f"{_CONN_TABLE}_delete_guard", "DELETE", _CONN_DELETE_GUARD_FN),
        (
            _HANDOFF_TABLE,
            f"{_HANDOFF_TABLE}_insert_guard",
            "INSERT",
            _HANDOFF_INSERT_GUARD_FN,
        ),
        (
            _HANDOFF_TABLE,
            f"{_HANDOFF_TABLE}_update_guard",
            "UPDATE",
            _HANDOFF_UPDATE_GUARD_FN,
        ),
        (
            _HANDOFF_TABLE,
            f"{_HANDOFF_TABLE}_delete_guard",
            "DELETE",
            _HANDOFF_DELETE_GUARD_FN,
        ),
        (
            _OUTCOME_TABLE,
            f"{_OUTCOME_TABLE}_validate_insert",
            "INSERT",
            _OUTCOME_INSERT_GUARD_FN,
        ),
        (
            _OUTCOME_TABLE,
            f"{_OUTCOME_TABLE}_immutable_guard",
            "UPDATE OR DELETE",
            _OUTCOME_IMMUTABLE_GUARD_FN,
        ),
    ):
        op.execute(body)
        op.execute(
            f"CREATE TRIGGER trg_{fn_name} "
            f"BEFORE {event} ON public.{table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{fn_name}()"
        )


def downgrade() -> None:
    op.execute(
        f"LOCK TABLE public.{_OUTCOME_TABLE}, public.{_HANDOFF_TABLE}, "
        f"public.{_CONN_TABLE} IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM public.nextcloud_direct_read_outcomes)
               OR EXISTS (SELECT 1 FROM public.upstream_oauth_connect_handoffs)
               OR EXISTS (SELECT 1 FROM public.upstream_oauth_connections) THEN
                RAISE EXCEPTION
                    'cannot downgrade 0032 while rows exist in upstream OAuth or direct-read outcome tables';
            END IF;
        END $$;
        """
    )
    op.drop_table(_OUTCOME_TABLE)
    op.drop_table(_HANDOFF_TABLE)
    op.drop_table(_CONN_TABLE)
    for fn_name in (
        f"{_OUTCOME_TABLE}_immutable_guard",
        f"{_OUTCOME_TABLE}_validate_insert",
        f"{_HANDOFF_TABLE}_delete_guard",
        f"{_HANDOFF_TABLE}_update_guard",
        f"{_HANDOFF_TABLE}_insert_guard",
        f"{_CONN_TABLE}_delete_guard",
        f"{_CONN_TABLE}_update_guard",
        f"{_CONN_TABLE}_insert_guard",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS public.{fn_name}()")
