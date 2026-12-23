"""pluggable dispatch service catalog tables and lifecycle

Revision ID: 0017_dispatch_service_catalog
Revises: 0016_company_scope
Create Date: 2026-12-23

Implements Phase 1B / ``P1B-1`` (Issue #156):

* ``dispatch_services`` -- service modules (natural key ``service_key``,
  globally unique across live and retired rows) with lifecycle state, locked
  service contract hash, observed drift hash, approval binding and timestamps;
* ``dispatch_capabilities`` -- capabilities of a service module with
  ``(service_id, tool_contract_id, tool_contract_version)`` unique across live
  and retired rows, normalized declaration, locked ``tool_contract_hash``
  (64 lowercase hex, directly comparable with ``execution_grants``), risk /
  permission / confirmation / timeout / budget / hooks / compensation /
  bypass-risk fields, lifecycle state, observed drift hash, approval binding;
* ``dispatch_service_companies`` / ``dispatch_capability_companies`` --
  explicit applicable-company associations (no implicit all-company scope).

All foreign keys use ``ON DELETE RESTRICT``; a trigger rejects row DELETE on
both catalog main tables outright (no delete path, no cascade).  Applicable
company association rows are intentionally mutable so the audited
``set_*_applicable_companies`` operation can replace scope without deleting
catalog history.  A second trigger per table enforces the legal
state-transition matrix, freezes the identity / declaration / all
contract-derived columns / locked hash once a row has left ``REGISTERED``
(explicit allow-list of mutable lifecycle/observation/approval/timestamp
columns), and prevents ``REGISTERED -> REMOVED`` from mutating contract
columns or writing a locked hash (only ``REGISTERED -> VERIFIED`` may lock it).

``downgrade`` drops the triggers, functions, association tables, catalog
tables and indexes in reverse order and leaves the ``0016_company_scope``
schema intact.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "0017_dispatch_service_catalog"
down_revision = "0016_company_scope"
branch_labels = None
depends_on = None

_JSONB = postgresql.JSONB(astext_type=sa.Text())

_SERVICE_KEY = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
_SEMVER = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_SHA256_HEX = r"^[a-f0-9]{64}$"
_RISK_LEVELS = "'critical', 'high', 'low', 'medium'"
_TRANSPORT = "'https', 'http', 'mcp_streamable_http'"
_AUTH = (
    "'none', 'oauth2_client_credentials', 'oauth2_authorization_code', "
    "'api_key_header', 'signed_request'"
)
_DRIVER = "'http_template', 'mcp_streamable_http'"
_CONFIRMATION = "'none', 'confirm', 'approve'"
_STATES = "'REGISTERED', 'VERIFIED', 'PUBLISHED', 'SUSPENDED', 'REMOVED'"

_DELETE_FUNCTION = """
CREATE OR REPLACE FUNCTION public.dispatch_catalog_reject_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        '% rows cannot be deleted (logical retirement only)', TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_SERVICE_DELETE_TRIGGER = """
CREATE TRIGGER trg_dispatch_services_reject_delete
BEFORE DELETE ON public.dispatch_services
FOR EACH ROW EXECUTE FUNCTION public.dispatch_catalog_reject_delete();
"""

_CAPABILITY_DELETE_TRIGGER = """
CREATE TRIGGER trg_dispatch_capabilities_reject_delete
BEFORE DELETE ON public.dispatch_capabilities
FOR EACH ROW EXECUTE FUNCTION public.dispatch_catalog_reject_delete();
"""

# NOTE: applicable-company association rows are intentionally mutable (and may
# be deleted/replaced) by the audited ``set_*_applicable_companies`` operation;
# only the two catalog main tables reject row DELETE outright.

# Guard trigger column policy (集中常量):
#   * _MUTABLE_COLUMNS is the allow-list of columns that may change after a
#     row leaves REGISTERED (lifecycle/observation/approval/timestamp state).
#   * Every other schema column is frozen by default via pg_attribute at
#     trigger time; identity columns are additionally frozen in every state.
#   * The two guards are bound to one table each and report only the offending
#     column name (never column values or declaration contents).
_MUTABLE_COLUMNS = (
    "lifecycle_status",
    "suspension_reason",
    "suspended_at",
    "observed_contract_hash",
    "approver_employee_id",
    "approved_at",
    "approved_contract_hash",
    "verified_at",
    "published_at",
    "removed_at",
    "updated_at",
)
_SERVICE_IDENTITY_COLUMNS = ("id", "service_key", "created_at")
_CAPABILITY_IDENTITY_COLUMNS = (
    "id",
    "service_id",
    "tool_contract_id",
    "tool_contract_version",
    "created_at",
)


def _text_array_sql(columns: tuple[str, ...]) -> str:
    return "ARRAY[" + ", ".join(f"'{column}'" for column in columns) + "]::text[]"


_MUTABLE_ARRAY_SQL = _text_array_sql(_MUTABLE_COLUMNS)
_SERVICE_IDENTITY_ARRAY_SQL = _text_array_sql(_SERVICE_IDENTITY_COLUMNS)
_CAPABILITY_IDENTITY_ARRAY_SQL = _text_array_sql(_CAPABILITY_IDENTITY_COLUMNS)

_SERVICE_GUARD_TEMPLATE = """
CREATE OR REPLACE FUNCTION public.dispatch_services_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    -- Mutable allow-list (only these columns may change after REGISTERED):
    --   lifecycle_status, suspension_reason, suspended_at, observed_contract_hash,
    --   approver_employee_id, approved_at, approved_contract_hash,
    --   verified_at, published_at, removed_at, updated_at.
    -- Every other table column is frozen by default.  Identity columns
    -- (__IDENTITY__) are immutable in every state; all remaining columns are
    -- contract columns and may change only on REGISTERED -> VERIFIED (or while
    -- staying REGISTERED except contract_hash, which stays NULL until verified).
    IF NEW.lifecycle_status IS DISTINCT FROM OLD.lifecycle_status THEN
        IF NOT (
            (OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status IN ('VERIFIED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'VERIFIED' AND NEW.lifecycle_status IN ('PUBLISHED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'PUBLISHED' AND NEW.lifecycle_status IN ('SUSPENDED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'SUSPENDED' AND NEW.lifecycle_status IN ('PUBLISHED', 'REMOVED'))
        ) THEN
            RAISE EXCEPTION
                'illegal dispatch service transition: % -> %',
                OLD.lifecycle_status, NEW.lifecycle_status
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (__MUTABLE__)
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF NOT changed THEN
            CONTINUE;
        END IF;
        IF col_name = ANY (__IDENTITY__) THEN
            RAISE EXCEPTION
                'dispatch service identity column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'VERIFIED' THEN
            CONTINUE;
        END IF;
        IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'REGISTERED' THEN
            CONTINUE;
        END IF;
        RAISE EXCEPTION
            'dispatch service contract column is immutable: %', col_name
            USING ERRCODE = 'restrict_violation';
    END LOOP;

    IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'REGISTERED' THEN
        IF NEW.contract_hash IS NOT NULL
           OR NEW.contract_hash IS DISTINCT FROM OLD.contract_hash
        THEN
            RAISE EXCEPTION
                'dispatch service contract column cannot be locked while REGISTERED: %',
                'contract_hash'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
"""

_SERVICE_GUARD_FUNCTION = (
    _SERVICE_GUARD_TEMPLATE.replace("__MUTABLE__", _MUTABLE_ARRAY_SQL).replace(
        "__IDENTITY__", _SERVICE_IDENTITY_ARRAY_SQL
    )
)

_SERVICE_GUARD_TRIGGER = """
CREATE TRIGGER trg_dispatch_services_guard
BEFORE UPDATE ON public.dispatch_services
FOR EACH ROW EXECUTE FUNCTION public.dispatch_services_guard();
"""

_CAPABILITY_GUARD_TEMPLATE = """
CREATE OR REPLACE FUNCTION public.dispatch_capabilities_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    -- Mutable allow-list (only these columns may change after REGISTERED):
    --   lifecycle_status, suspension_reason, suspended_at, observed_contract_hash,
    --   approver_employee_id, approved_at, approved_contract_hash,
    --   verified_at, published_at, removed_at, updated_at.
    -- Every other table column is frozen by default.  Identity columns
    -- (__IDENTITY__) are immutable in every state; all remaining columns are
    -- contract columns and may change only on REGISTERED -> VERIFIED (or while
    -- staying REGISTERED except tool_contract_hash, which stays NULL until verified).
    IF NEW.lifecycle_status IS DISTINCT FROM OLD.lifecycle_status THEN
        IF NOT (
            (OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status IN ('VERIFIED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'VERIFIED' AND NEW.lifecycle_status IN ('PUBLISHED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'PUBLISHED' AND NEW.lifecycle_status IN ('SUSPENDED', 'REMOVED'))
            OR (OLD.lifecycle_status = 'SUSPENDED' AND NEW.lifecycle_status IN ('PUBLISHED', 'REMOVED'))
        ) THEN
            RAISE EXCEPTION
                'illegal dispatch capability transition: % -> %',
                OLD.lifecycle_status, NEW.lifecycle_status
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (__MUTABLE__)
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF NOT changed THEN
            CONTINUE;
        END IF;
        IF col_name = ANY (__IDENTITY__) THEN
            RAISE EXCEPTION
                'dispatch capability identity column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'VERIFIED' THEN
            CONTINUE;
        END IF;
        IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'REGISTERED' THEN
            CONTINUE;
        END IF;
        RAISE EXCEPTION
            'dispatch capability contract column is immutable: %', col_name
            USING ERRCODE = 'restrict_violation';
    END LOOP;

    IF OLD.lifecycle_status = 'REGISTERED' AND NEW.lifecycle_status = 'REGISTERED' THEN
        IF NEW.tool_contract_hash IS NOT NULL
           OR NEW.tool_contract_hash IS DISTINCT FROM OLD.tool_contract_hash
        THEN
            RAISE EXCEPTION
                'dispatch capability contract column cannot be locked while REGISTERED: %',
                'tool_contract_hash'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
"""

_CAPABILITY_GUARD_FUNCTION = (
    _CAPABILITY_GUARD_TEMPLATE.replace("__MUTABLE__", _MUTABLE_ARRAY_SQL).replace(
        "__IDENTITY__", _CAPABILITY_IDENTITY_ARRAY_SQL
    )
)

_CAPABILITY_GUARD_TRIGGER = """
CREATE TRIGGER trg_dispatch_capabilities_guard
BEFORE UPDATE ON public.dispatch_capabilities
FOR EACH ROW EXECUTE FUNCTION public.dispatch_capabilities_guard();
"""

_DROP_TRIGGERS_AND_FUNCTIONS = (
    # Defensive cleanup for pre-release draft databases that still carried the
    # removed association-row delete triggers (0017 is not yet published).
    "DROP TRIGGER IF EXISTS trg_dispatch_capability_companies_reject_delete "
    "ON public.dispatch_capability_companies;",
    "DROP TRIGGER IF EXISTS trg_dispatch_service_companies_reject_delete "
    "ON public.dispatch_service_companies;",
    "DROP TRIGGER IF EXISTS trg_dispatch_capabilities_guard "
    "ON public.dispatch_capabilities;",
    "DROP TRIGGER IF EXISTS trg_dispatch_capabilities_reject_delete "
    "ON public.dispatch_capabilities;",
    "DROP TRIGGER IF EXISTS trg_dispatch_services_guard "
    "ON public.dispatch_services;",
    "DROP TRIGGER IF EXISTS trg_dispatch_services_reject_delete "
    "ON public.dispatch_services;",
    "DROP FUNCTION IF EXISTS public.dispatch_capabilities_guard();",
    "DROP FUNCTION IF EXISTS public.dispatch_services_guard();",
    "DROP FUNCTION IF EXISTS public.dispatch_catalog_reject_delete();",
)


def upgrade() -> None:
    op.create_table(
        "dispatch_services",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("service_key", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=True),
        sa.Column("transport_protocol", sa.Text(), nullable=True),
        sa.Column("endpoint_url", sa.Text(), nullable=True),
        sa.Column("oauth_discovery_url", sa.Text(), nullable=True),
        sa.Column("callback_url", sa.Text(), nullable=True),
        sa.Column("webhook_url", sa.Text(), nullable=True),
        sa.Column("auth_mode", sa.Text(), nullable=True),
        sa.Column("driver_kind", sa.Text(), nullable=True),
        sa.Column("egress_policy", _JSONB, nullable=True),
        sa.Column("declaration", _JSONB, nullable=False),
        sa.Column(
            "lifecycle_status",
            sa.Text(),
            server_default=sa.text("'REGISTERED'"),
            nullable=False,
        ),
        sa.Column("suspension_reason", sa.Text(), nullable=True),
        sa.Column("contract_hash", sa.Text(), nullable=True),
        sa.Column(
            "contract_hash_algorithm",
            sa.Text(),
            server_default=sa.text("'sha256'"),
            nullable=False,
        ),
        sa.Column(
            "canonicalization_version",
            sa.Text(),
            server_default=sa.text("'dispatch-contract-v1'"),
            nullable=False,
        ),
        sa.Column("observed_contract_hash", sa.Text(), nullable=True),
        sa.Column("approver_employee_id", sa.BigInteger(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_contract_hash", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["approver_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_services_approver_employee_id_employees",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_dispatch_services"),
        sa.UniqueConstraint(
            "service_key", name="uq_dispatch_services_service_key"
        ),
        sa.CheckConstraint(
            f"service_key ~ '{_SERVICE_KEY}'", name="service_key_format"
        ),
        sa.CheckConstraint(
            f"lifecycle_status IN ({_STATES})",
            name="lifecycle_status_allowed",
        ),
        sa.CheckConstraint(
            f"transport_protocol IS NULL OR transport_protocol IN ({_TRANSPORT})",
            name="transport_protocol_allowed",
        ),
        sa.CheckConstraint(
            f"auth_mode IS NULL OR auth_mode IN ({_AUTH})",
            name="auth_mode_allowed",
        ),
        sa.CheckConstraint(
            f"driver_kind IS NULL OR driver_kind IN ({_DRIVER})",
            name="driver_kind_allowed",
        ),
        sa.CheckConstraint(
            f"contract_hash IS NULL OR contract_hash ~ '{_SHA256_HEX}'",
            name="contract_hash_format",
        ),
        sa.CheckConstraint(
            "observed_contract_hash IS NULL OR "
            f"observed_contract_hash ~ '{_SHA256_HEX}'",
            name="observed_contract_hash_format",
        ),
        sa.CheckConstraint(
            "approved_contract_hash IS NULL OR "
            f"approved_contract_hash ~ '{_SHA256_HEX}'",
            name="approved_contract_hash_format",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspension_reason IS NOT NULL",
            name="suspension_reason_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status = 'SUSPENDED' OR suspension_reason IS NULL",
            name="suspension_reason_only_when_suspended",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspended_at IS NOT NULL",
            name="suspended_at_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR "
            "(name IS NOT NULL AND transport_protocol IS NOT NULL AND "
            "endpoint_url IS NOT NULL AND auth_mode IS NOT NULL AND "
            "driver_kind IS NOT NULL AND egress_policy IS NOT NULL AND "
            "contract_hash IS NOT NULL AND verified_at IS NOT NULL)",
            name="verified_fields_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status NOT IN ('PUBLISHED', 'SUSPENDED') OR "
            "(approver_employee_id IS NOT NULL AND approved_at IS NOT NULL AND "
            "approved_contract_hash IS NOT NULL AND "
            "approved_contract_hash = contract_hash AND published_at IS NOT NULL)",
            name="published_fields_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'REMOVED' OR removed_at IS NOT NULL",
            name="removed_at_required",
        ),
    )

    op.create_table(
        "dispatch_service_companies",
        sa.Column("service_id", sa.BigInteger(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["service_id"],
            ["dispatch_services.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_service_companies_service_id_dispatch_services",
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_service_companies_company_id_companies",
        ),
        sa.PrimaryKeyConstraint(
            "service_id", "company_id", name="pk_dispatch_service_companies"
        ),
    )

    op.create_table(
        "dispatch_capabilities",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("service_id", sa.BigInteger(), nullable=False),
        sa.Column("tool_contract_id", sa.Text(), nullable=False),
        sa.Column("tool_contract_version", sa.Text(), nullable=False),
        sa.Column("declaration", _JSONB, nullable=False),
        sa.Column("risk_level", sa.Text(), nullable=True),
        sa.Column("required_permissions", _JSONB, nullable=True),
        sa.Column("confirmation_policy", sa.Text(), nullable=True),
        sa.Column("timeout_seconds", sa.Integer(), nullable=True),
        sa.Column("budget", _JSONB, nullable=True),
        sa.Column("hooks", _JSONB, nullable=True),
        sa.Column("compensation", _JSONB, nullable=True),
        sa.Column("direct_bypass_risk", _JSONB, nullable=True),
        sa.Column("tool_contract_hash", sa.Text(), nullable=True),
        sa.Column(
            "contract_hash_algorithm",
            sa.Text(),
            server_default=sa.text("'sha256'"),
            nullable=False,
        ),
        sa.Column(
            "canonicalization_version",
            sa.Text(),
            server_default=sa.text("'dispatch-contract-v1'"),
            nullable=False,
        ),
        sa.Column(
            "lifecycle_status",
            sa.Text(),
            server_default=sa.text("'REGISTERED'"),
            nullable=False,
        ),
        sa.Column("suspension_reason", sa.Text(), nullable=True),
        sa.Column("observed_contract_hash", sa.Text(), nullable=True),
        sa.Column("approver_employee_id", sa.BigInteger(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_contract_hash", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["service_id"],
            ["dispatch_services.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_capabilities_service_id_dispatch_services",
        ),
        sa.ForeignKeyConstraint(
            ["approver_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_capabilities_approver_employee_id_employees",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_dispatch_capabilities"),
        sa.UniqueConstraint(
            "service_id",
            "tool_contract_id",
            "tool_contract_version",
            name="uq_dispatch_capabilities_service_tool_version",
        ),
        sa.CheckConstraint(
            f"tool_contract_id ~ '{_SERVICE_KEY}'",
            name="tool_contract_id_format",
        ),
        sa.CheckConstraint(
            f"tool_contract_version ~ '{_SEMVER}'",
            name="tool_contract_version_format",
        ),
        sa.CheckConstraint(
            f"lifecycle_status IN ({_STATES})",
            name="lifecycle_status_allowed",
        ),
        sa.CheckConstraint(
            f"risk_level IS NULL OR risk_level IN ({_RISK_LEVELS})",
            name="risk_level_allowed",
        ),
        sa.CheckConstraint(
            f"confirmation_policy IS NULL OR confirmation_policy IN ({_CONFIRMATION})",
            name="confirmation_policy_allowed",
        ),
        sa.CheckConstraint(
            "timeout_seconds IS NULL OR timeout_seconds > 0",
            name="timeout_seconds_positive",
        ),
        sa.CheckConstraint(
            f"tool_contract_hash IS NULL OR tool_contract_hash ~ '{_SHA256_HEX}'",
            name="tool_contract_hash_format",
        ),
        sa.CheckConstraint(
            "observed_contract_hash IS NULL OR "
            f"observed_contract_hash ~ '{_SHA256_HEX}'",
            name="observed_contract_hash_format",
        ),
        sa.CheckConstraint(
            "approved_contract_hash IS NULL OR "
            f"approved_contract_hash ~ '{_SHA256_HEX}'",
            name="approved_contract_hash_format",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspension_reason IS NOT NULL",
            name="suspension_reason_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status = 'SUSPENDED' OR suspension_reason IS NULL",
            name="suspension_reason_only_when_suspended",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspended_at IS NOT NULL",
            name="suspended_at_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR "
            "(risk_level IS NOT NULL AND required_permissions IS NOT NULL AND "
            "confirmation_policy IS NOT NULL AND timeout_seconds IS NOT NULL AND "
            "budget IS NOT NULL AND hooks IS NOT NULL AND "
            "direct_bypass_risk IS NOT NULL AND tool_contract_hash IS NOT NULL AND "
            "verified_at IS NOT NULL)",
            name="verified_fields_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status NOT IN ('PUBLISHED', 'SUSPENDED') OR "
            "(approver_employee_id IS NOT NULL AND approved_at IS NOT NULL AND "
            "approved_contract_hash IS NOT NULL AND "
            "approved_contract_hash = tool_contract_hash AND "
            "published_at IS NOT NULL)",
            name="published_fields_required",
        ),
        sa.CheckConstraint(
            "lifecycle_status <> 'REMOVED' OR removed_at IS NOT NULL",
            name="removed_at_required",
        ),
    )

    op.create_table(
        "dispatch_capability_companies",
        sa.Column("capability_id", sa.BigInteger(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["capability_id"],
            ["dispatch_capabilities.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_dispatch_capability_companies_company_id_companies",
        ),
        sa.PrimaryKeyConstraint(
            "capability_id", "company_id", name="pk_dispatch_capability_companies"
        ),
    )

    op.create_index(
        "ix_dispatch_services_lifecycle_status",
        "dispatch_services",
        ["lifecycle_status"],
    )
    op.create_index(
        "ix_dispatch_service_companies_company_id",
        "dispatch_service_companies",
        ["company_id"],
    )
    op.create_index(
        "ix_dispatch_capabilities_service_id",
        "dispatch_capabilities",
        ["service_id"],
    )
    op.create_index(
        "ix_dispatch_capabilities_lifecycle_status",
        "dispatch_capabilities",
        ["lifecycle_status"],
    )
    op.create_index(
        "ix_dispatch_capabilities_tool_contract_id",
        "dispatch_capabilities",
        ["tool_contract_id"],
    )
    op.create_index(
        "ix_dispatch_capabilities_service_status",
        "dispatch_capabilities",
        ["service_id", "lifecycle_status"],
    )
    op.create_index(
        "ix_dispatch_capability_companies_company_id",
        "dispatch_capability_companies",
        ["company_id"],
    )

    op.execute(_DELETE_FUNCTION)
    op.execute(_SERVICE_DELETE_TRIGGER)
    op.execute(_CAPABILITY_DELETE_TRIGGER)
    op.execute(_SERVICE_GUARD_FUNCTION)
    op.execute(_SERVICE_GUARD_TRIGGER)
    op.execute(_CAPABILITY_GUARD_FUNCTION)
    op.execute(_CAPABILITY_GUARD_TRIGGER)


def downgrade() -> None:
    for statement in _DROP_TRIGGERS_AND_FUNCTIONS:
        op.execute(statement)
    for index_name, table_name in (
        ("ix_dispatch_capability_companies_company_id", "dispatch_capability_companies"),
        ("ix_dispatch_capabilities_service_status", "dispatch_capabilities"),
        ("ix_dispatch_capabilities_tool_contract_id", "dispatch_capabilities"),
        ("ix_dispatch_capabilities_lifecycle_status", "dispatch_capabilities"),
        ("ix_dispatch_capabilities_service_id", "dispatch_capabilities"),
        ("ix_dispatch_service_companies_company_id", "dispatch_service_companies"),
        ("ix_dispatch_services_lifecycle_status", "dispatch_services"),
    ):
        op.drop_index(index_name, table_name=table_name)
    op.drop_table("dispatch_capability_companies")
    op.drop_table("dispatch_capabilities")
    op.drop_table("dispatch_service_companies")
    op.drop_table("dispatch_services")
