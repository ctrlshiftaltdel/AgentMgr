"""requests, business_operations, and business_operation_tasks tables

Revision ID: 0019_requests_and_ops
Revises: 0018_hub_tokens
Create Date: 2026-12-23

Implements Phase 1D / ``P1D-1`` (Issue #168): three-layer deduplication keys
(Request key -> BusinessOperation key/fingerprint -> Task goal binding):

* ``requests`` -- idempotent client request records uniquely keyed by
  ``(company_id, requester_principal_id, source, idempotency_key)``.  Freezes
  every identity/input column via ``trg_requests_guard``; only ``status`` and
  ``updated_at`` may change.
* ``business_operations`` -- company/service-scoped business operation records
  uniquely keyed by ``(company_id, service_id, operation_key)``, locking
  ``operation_fingerprint`` and canonical business content permanently.  A
  partial index on ``(company_id, natural_business_key)`` supports serialized
  cross-service/cross-revision conflict detection.  Freezes every column except
  ``active_writer_task_id``, ``status`` and ``updated_at`` via
  ``trg_business_operations_guard``.
* ``business_operation_tasks`` -- append-only historical linkage between a
  ``BusinessOperation`` and every associated ``Task`` across call roles
  (``preview``, ``primary_write``, ``verify_readback``, ``compensation``).
  Rejects both ``UPDATE`` and ``DELETE`` via
  ``trg_business_operation_tasks_append_only``.

All foreign keys use ``ON DELETE RESTRICT``.  Row ``DELETE`` is rejected on all
three tables.

Operational note:
* **Role separation is a deployment prerequisite.**  The runtime application
  role must not own these tables or trigger functions and must not hold DDL
  privileges; otherwise it could ``TRUNCATE`` or ``DISABLE TRIGGER`` to bypass
  immutability guards (hard rule 3).
* **Future columns are frozen by default.**  Both ``trg_requests_guard`` and
  ``trg_business_operations_guard`` inspect ``pg_attribute`` at trigger time
  and freeze every column not in the explicit mutable list.
* ``downgrade`` drops all triggers, functions, indexes and tables in reverse
  order, leaving ``0018_hub_tokens`` intact.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "0019_requests_and_ops"
down_revision = "0018_hub_tokens"
branch_labels = None
depends_on = None

_JSONB = postgresql.JSONB(astext_type=sa.Text())

_REQUEST_ID_PATTERN = r"^req_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_OPERATION_ID_PATTERN = r"^op_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SOURCE_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_DOMAIN_PATTERN = r"^[a-z][a-z0-9_.-]{0,63}$"
_ACTION_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_SHA256_HEX = r"^[a-f0-9]{64}$"

_REQUESTS_DELETE_FN = """
CREATE OR REPLACE FUNCTION public.requests_reject_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'requests rows cannot be deleted (audit history is retained permanently)'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_REQUESTS_DELETE_TRG = """
CREATE TRIGGER trg_requests_reject_delete
BEFORE DELETE ON public.requests
FOR EACH ROW EXECUTE FUNCTION public.requests_reject_delete();
"""

_REQUESTS_GUARD_FN = """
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

_REQUESTS_GUARD_TRG = """
CREATE TRIGGER trg_requests_guard
BEFORE UPDATE ON public.requests
FOR EACH ROW EXECUTE FUNCTION public.requests_guard();
"""

_BIZOP_DELETE_FN = """
CREATE OR REPLACE FUNCTION public.business_operations_reject_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'business_operations rows cannot be deleted (history is retained permanently)'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_BIZOP_DELETE_TRG = """
CREATE TRIGGER trg_business_operations_reject_delete
BEFORE DELETE ON public.business_operations
FOR EACH ROW EXECUTE FUNCTION public.business_operations_reject_delete();
"""

_BIZOP_GUARD_FN = """
CREATE OR REPLACE FUNCTION public.business_operations_guard()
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
          AND a.attname <> ALL (
              ARRAY['active_writer_task_id', 'status', 'updated_at']::text[]
          )
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'business_operations column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;
"""

_BIZOP_GUARD_TRG = """
CREATE TRIGGER trg_business_operations_guard
BEFORE UPDATE ON public.business_operations
FOR EACH ROW EXECUTE FUNCTION public.business_operations_guard();
"""

_BIZOP_TASK_APPEND_ONLY_FN = """
CREATE OR REPLACE FUNCTION public.business_operation_tasks_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'business_operation_tasks is append-only (historical linkage is immutable)'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_BIZOP_TASK_APPEND_ONLY_TRG = """
CREATE TRIGGER trg_business_operation_tasks_append_only
BEFORE UPDATE OR DELETE ON public.business_operation_tasks
FOR EACH ROW EXECUTE FUNCTION public.business_operation_tasks_append_only();
"""

_DROP_TRIGGERS_AND_FUNCTIONS = (
    "DROP TRIGGER IF EXISTS trg_business_operation_tasks_append_only ON public.business_operation_tasks;",
    "DROP FUNCTION IF EXISTS public.business_operation_tasks_append_only();",
    "DROP TRIGGER IF EXISTS trg_business_operations_guard ON public.business_operations;",
    "DROP TRIGGER IF EXISTS trg_business_operations_reject_delete ON public.business_operations;",
    "DROP FUNCTION IF EXISTS public.business_operations_guard();",
    "DROP FUNCTION IF EXISTS public.business_operations_reject_delete();",
    "DROP TRIGGER IF EXISTS trg_requests_guard ON public.requests;",
    "DROP TRIGGER IF EXISTS trg_requests_reject_delete ON public.requests;",
    "DROP FUNCTION IF EXISTS public.requests_guard();",
    "DROP FUNCTION IF EXISTS public.requests_reject_delete();",
)


def upgrade() -> None:
    op.create_table(
        "requests",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("request_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("requester_employee_id", sa.BigInteger(), nullable=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("source_channel_binding_id", sa.BigInteger(), nullable=True),
        sa.Column("source_token_id", sa.BigInteger(), nullable=True),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("input_hash", sa.Text(), nullable=False),
        sa.Column("normalized_input", _JSONB, nullable=False),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'accepted'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_requests_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["requester_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_requests_requester_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["source_channel_binding_id"],
            ["employee_channel_bindings.id"],
            ondelete="RESTRICT",
            name="fk_requests_source_channel_binding_id_bindings",
        ),
        sa.ForeignKeyConstraint(
            ["source_token_id"],
            ["hub_tokens.token_id"],
            ondelete="RESTRICT",
            name="fk_requests_source_token_id_hub_tokens",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_requests"),
        sa.UniqueConstraint("request_id", name="uq_requests_request_id"),
        sa.UniqueConstraint(
            "id",
            "company_id",
            name="uq_requests_id_company",
        ),
        sa.UniqueConstraint(
            "company_id",
            "requester_principal_id",
            "source",
            "idempotency_key",
            name="uq_requests_company_principal_source_idem",
        ),
        sa.CheckConstraint(
            f"request_id ~ '{_REQUEST_ID_PATTERN}'",
            name="request_id_format",
        ),
        sa.CheckConstraint(
            "length(trim(requester_principal_id)) > 0",
            name="requester_principal_nonempty",
        ),
        sa.CheckConstraint(
            f"source ~ '{_SOURCE_PATTERN}'",
            name="source_format",
        ),
        sa.CheckConstraint(
            "length(trim(idempotency_key)) > 0 AND length(idempotency_key) <= 128",
            name="idempotency_key_bounds",
        ),
        sa.CheckConstraint(
            f"input_hash ~ '{_SHA256_HEX}'",
            name="input_hash_format",
        ),
        sa.CheckConstraint(
            "status IN ('accepted', 'awaiting_input', 'in_progress', 'completed', 'failed', 'cancelled')",
            name="status_allowed",
        ),
    )
    op.create_index("ix_requests_company_id", "requests", ["company_id"])
    op.create_index(
        "ix_requests_company_requester",
        "requests",
        ["company_id", "requester_principal_id"],
    )
    op.create_index(
        "ix_requests_source_channel_binding_id",
        "requests",
        ["source_channel_binding_id"],
    )
    op.create_index("ix_requests_source_token_id", "requests", ["source_token_id"])

    op.create_table(
        "business_operations",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("operation_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("service_id", sa.BigInteger(), nullable=False),
        sa.Column("operation_key", sa.Text(), nullable=False),
        sa.Column("natural_business_key", sa.Text(), nullable=True),
        sa.Column("key_origin", sa.Text(), nullable=False),
        sa.Column("business_domain", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("operation_fingerprint", sa.Text(), nullable=False),
        sa.Column("canonical_content", _JSONB, nullable=False),
        sa.Column("parent_operation_id", sa.BigInteger(), nullable=True),
        sa.Column("relation_kind", sa.Text(), nullable=True),
        sa.Column("first_request_id", sa.BigInteger(), nullable=True),
        sa.Column("active_writer_task_id", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'open'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_business_operations_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["service_id"],
            ["dispatch_services.id"],
            ondelete="RESTRICT",
            name="fk_business_operations_service_id_dispatch_services",
        ),
        sa.ForeignKeyConstraint(
            ["parent_operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operations_parent_company",
        ),
        sa.ForeignKeyConstraint(
            ["first_request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operations_first_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["active_writer_task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_business_operations_active_writer_task_id_tasks",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_business_operations"),
        sa.UniqueConstraint("operation_id", name="uq_business_operations_operation_id"),
        sa.UniqueConstraint(
            "id",
            "company_id",
            name="uq_business_operations_id_company",
        ),
        sa.UniqueConstraint(
            "company_id",
            "service_id",
            "operation_key",
            name="uq_business_operations_company_service_key",
        ),
        sa.CheckConstraint(
            f"operation_id ~ '{_OPERATION_ID_PATTERN}'",
            name="operation_id_format",
        ),
        sa.CheckConstraint(
            "length(trim(operation_key)) > 0 AND length(operation_key) <= 255",
            name="operation_key_bounds",
        ),
        sa.CheckConstraint(
            "natural_business_key IS NULL OR "
            "(length(trim(natural_business_key)) > 0 AND length(natural_business_key) <= 255)",
            name="natural_business_key_bounds",
        ),
        sa.CheckConstraint(
            "key_origin IN ('natural', 'generated')",
            name="key_origin_allowed",
        ),
        sa.CheckConstraint(
            f"business_domain ~ '{_DOMAIN_PATTERN}'",
            name="business_domain_format",
        ),
        sa.CheckConstraint(
            f"action ~ '{_ACTION_PATTERN}'",
            name="action_format",
        ),
        sa.CheckConstraint(
            f"operation_fingerprint ~ '{_SHA256_HEX}'",
            name="operation_fingerprint_format",
        ),
        sa.CheckConstraint(
            "(parent_operation_id IS NULL AND relation_kind IS NULL) OR "
            "(parent_operation_id IS NOT NULL AND relation_kind IN ('replacement', 'compensation'))",
            name="relation_paired",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_flight', 'succeeded', 'failed_no_side_effects', "
            "'unknown', 'superseded', 'compensated')",
            name="status_allowed",
        ),
    )
    op.create_index(
        "ix_business_operations_company_id",
        "business_operations",
        ["company_id"],
    )
    op.create_index(
        "ix_business_operations_company_natural_key",
        "business_operations",
        ["company_id", "natural_business_key"],
        postgresql_where=sa.text("natural_business_key IS NOT NULL"),
    )
    op.create_index(
        "ix_business_operations_active_writer_task_id",
        "business_operations",
        ["active_writer_task_id"],
    )
    op.create_index(
        "ix_business_operations_parent_operation_id",
        "business_operations",
        ["parent_operation_id"],
    )
    op.create_index(
        "ix_business_operations_first_request_id",
        "business_operations",
        ["first_request_id"],
    )

    op.create_table(
        "business_operation_tasks",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("operation_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=True),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("call_role", sa.Text(), nullable=False),
        sa.Column("target_object_version", sa.Text(), nullable=True),
        sa.Column("verification_round", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_operation_company",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_task_id_tasks",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_business_operation_tasks"),
        sa.UniqueConstraint("task_id", name="uq_business_operation_tasks_task_id"),
        sa.UniqueConstraint(
            "operation_id",
            "task_id",
            name="uq_business_operation_tasks_operation_task",
        ),
        sa.CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name="call_role_allowed",
        ),
        sa.CheckConstraint(
            "verification_round IS NULL OR verification_round >= 1",
            name="verification_round_positive",
        ),
    )
    op.create_index(
        "ix_business_operation_tasks_company_id",
        "business_operation_tasks",
        ["company_id"],
    )
    op.create_index(
        "ix_business_operation_tasks_operation_id",
        "business_operation_tasks",
        ["operation_id"],
    )
    op.create_index(
        "ix_business_operation_tasks_request_id",
        "business_operation_tasks",
        ["request_id"],
    )

    op.execute(_REQUESTS_DELETE_FN)
    op.execute(_REQUESTS_DELETE_TRG)
    op.execute(_REQUESTS_GUARD_FN)
    op.execute(_REQUESTS_GUARD_TRG)
    op.execute(_BIZOP_DELETE_FN)
    op.execute(_BIZOP_DELETE_TRG)
    op.execute(_BIZOP_GUARD_FN)
    op.execute(_BIZOP_GUARD_TRG)
    op.execute(_BIZOP_TASK_APPEND_ONLY_FN)
    op.execute(_BIZOP_TASK_APPEND_ONLY_TRG)


def downgrade() -> None:
    for statement in _DROP_TRIGGERS_AND_FUNCTIONS:
        op.execute(statement)

    op.drop_index(
        "ix_business_operation_tasks_request_id",
        table_name="business_operation_tasks",
    )
    op.drop_index(
        "ix_business_operation_tasks_operation_id",
        table_name="business_operation_tasks",
    )
    op.drop_index(
        "ix_business_operation_tasks_company_id",
        table_name="business_operation_tasks",
    )
    op.drop_table("business_operation_tasks")

    op.drop_index(
        "ix_business_operations_first_request_id",
        table_name="business_operations",
    )
    op.drop_index(
        "ix_business_operations_parent_operation_id",
        table_name="business_operations",
    )
    op.drop_index(
        "ix_business_operations_active_writer_task_id",
        table_name="business_operations",
    )
    op.drop_index(
        "ix_business_operations_company_natural_key",
        table_name="business_operations",
    )
    op.drop_index(
        "ix_business_operations_company_id",
        table_name="business_operations",
    )
    op.drop_table("business_operations")

    op.drop_index("ix_requests_source_token_id", table_name="requests")
    op.drop_index("ix_requests_source_channel_binding_id", table_name="requests")
    op.drop_index("ix_requests_company_requester", table_name="requests")
    op.drop_index("ix_requests_company_id", table_name="requests")
    op.drop_table("requests")
