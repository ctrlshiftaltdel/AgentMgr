"""hub opaque tokens table and database-level immutability guards

Revision ID: 0018_hub_tokens
Revises: 0017_dispatch_service_catalog
Create Date: 2026-12-23

Implements Phase 1C / ``P1C-1`` (Issue #160):

* ``hub_tokens`` -- database-hosted opaque Hub tokens.  The table stores only
  the independent ``token_id``, the SHA-256 hex digest ``token_hash`` (64
  lowercase hex, globally unique), the explicit binding to
  ``company_id`` / ``employee_id`` / ``audience`` (fixed to ``'hub'`` by a
  database CHECK) / ``scopes`` (non-empty, de-duplicated, sorted JSONB string
  array, 1..32 entries) / ``issued_by_employee_id`` / ``issued_at`` /
  ``expires_at``, the rotation link ``rotated_from_token_id`` (nullable,
  unique) and the revocation columns ``revoked_at`` / ``revocation_reason`` /
  ``revoked_by_employee_id``.  The plaintext token is never stored here.

All foreign keys use ``ON DELETE RESTRICT`` (no cascade, no delete path).  A
row-level ``BEFORE DELETE`` trigger rejects any row delete outright.  A
row-level ``BEFORE UPDATE`` guard freezes every identity / binding / issuance
column (``token_hash``, ``company_id``, ``employee_id``, ``audience``,
``scopes``, ``issued_by_employee_id``, ``issued_at``, ``expires_at``,
``rotated_from_token_id``) and only allows one write of the revocation
columns: once ``revoked_at`` is non-null any further update is rejected, and
an update of a non-revoked row must set ``revoked_at`` (revocation is write
once and irreversible; there is no cleanup/delete path).

``downgrade`` drops the triggers, functions, indexes and the ``hub_tokens``
table in reverse order, leaving the ``0017_dispatch_service_catalog`` schema
intact.  Dropping the table discards any token rows (no production data exists
before merge).

Operational notes:

* **Future columns are frozen by default.**  ``hub_tokens_guard`` inspects
  ``pg_attribute`` at trigger time and freezes *every* schema column except the
  three revocation columns.  Any column added to ``hub_tokens`` by a later
  migration is therefore automatically immutable; if a future migration needs
  a mutable column it must update the exclusion list in ``hub_tokens_guard``
  in that same migration.
* **Role separation is a deployment prerequisite.**  The runtime application
  role must not own ``hub_tokens`` / the trigger functions and must not hold
  DDL privileges; otherwise it could ``TRUNCATE`` the table (which does not
  fire the row-level ``BEFORE DELETE`` trigger) or ``DISABLE TRIGGER`` to
  bypass both guards (hard rule 3: runtime and DDL roles are separate).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "0018_hub_tokens"
down_revision = "0017_dispatch_service_catalog"
branch_labels = None
depends_on = None

_JSONB = postgresql.JSONB(astext_type=sa.Text())

_SHA256_HEX = r"^[a-f0-9]{64}$"
_REVOCATION_REASON = r"^[a-z][a-z0-9_]{0,63}$"

_DELETE_FUNCTION = """
CREATE OR REPLACE FUNCTION public.hub_tokens_reject_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'hub_tokens rows cannot be deleted (tokens are retained permanently)'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_DELETE_TRIGGER = """
CREATE TRIGGER trg_hub_tokens_reject_delete
BEFORE DELETE ON public.hub_tokens
FOR EACH ROW EXECUTE FUNCTION public.hub_tokens_reject_delete();
"""

# Guard trigger column policy:
#   * Only the three revocation columns may ever change, and only once.
#   * Every other schema column is frozen via pg_attribute at trigger time.
#   * Already-revoked rows reject any update (revocation is irreversible).
#   * Updates to a non-revoked row must write revoked_at (the sole legal write).
_GUARD_FUNCTION = """
CREATE OR REPLACE FUNCTION public.hub_tokens_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION
            'hub_tokens row is already revoked and cannot be updated'
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (
              ARRAY['revoked_at', 'revocation_reason', 'revoked_by_employee_id']::text[]
          )
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'hub_tokens column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION
            'hub_tokens update must write the revocation columns'
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_TRIGGER = """
CREATE TRIGGER trg_hub_tokens_guard
BEFORE UPDATE ON public.hub_tokens
FOR EACH ROW EXECUTE FUNCTION public.hub_tokens_guard();
"""

_DROP_TRIGGERS_AND_FUNCTIONS = (
    "DROP TRIGGER IF EXISTS trg_hub_tokens_guard ON public.hub_tokens;",
    "DROP TRIGGER IF EXISTS trg_hub_tokens_reject_delete ON public.hub_tokens;",
    "DROP FUNCTION IF EXISTS public.hub_tokens_guard();",
    "DROP FUNCTION IF EXISTS public.hub_tokens_reject_delete();",
)

_INDEXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("ix_hub_tokens_company_employee", ("company_id", "employee_id")),
    ("ix_hub_tokens_company_id", ("company_id",)),
    ("ix_hub_tokens_employee_id", ("employee_id",)),
    ("ix_hub_tokens_issued_by_employee_id", ("issued_by_employee_id",)),
    ("ix_hub_tokens_revoked_by_employee_id", ("revoked_by_employee_id",)),
)


def upgrade() -> None:
    op.create_table(
        "hub_tokens",
        sa.Column("token_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column("audience", sa.Text(), nullable=False),
        sa.Column("scopes", _JSONB, nullable=False),
        sa.Column("issued_by_employee_id", sa.BigInteger(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rotated_from_token_id", sa.BigInteger(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.Text(), nullable=True),
        sa.Column("revoked_by_employee_id", sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_hub_tokens_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_hub_tokens_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["issued_by_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_hub_tokens_issued_by_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["rotated_from_token_id"],
            ["hub_tokens.token_id"],
            ondelete="RESTRICT",
            name="fk_hub_tokens_rotated_from_token_id_hub_tokens",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_hub_tokens_revoked_by_employee_id_employees",
        ),
        sa.PrimaryKeyConstraint("token_id", name="pk_hub_tokens"),
        sa.UniqueConstraint("token_hash", name="uq_hub_tokens_token_hash"),
        sa.UniqueConstraint(
            "rotated_from_token_id",
            name="uq_hub_tokens_rotated_from_token_id",
        ),
        sa.CheckConstraint(
            f"token_hash ~ '{_SHA256_HEX}'",
            name="token_hash_format",
        ),
        sa.CheckConstraint("audience = 'hub'", name="audience_hub"),
        sa.CheckConstraint(
            "jsonb_typeof(scopes) = 'array'",
            name="scopes_array",
        ),
        sa.CheckConstraint(
            "NOT jsonb_path_exists(scopes, "
            "'$[*] ? (@.type() != \"string\")')",
            name="scopes_strings",
        ),
        sa.CheckConstraint(
            "jsonb_array_length(scopes) BETWEEN 1 AND 32",
            name="scopes_count",
        ),
        sa.CheckConstraint(
            "expires_at > issued_at",
            name="expires_after_issued",
        ),
        sa.CheckConstraint(
            f"revocation_reason IS NULL OR revocation_reason ~ '{_REVOCATION_REASON}'",
            name="revocation_reason_format",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revocation_reason IS NULL)",
            name="revocation_reason_paired",
        ),
        sa.CheckConstraint(
            "revoked_by_employee_id IS NULL OR revoked_at IS NOT NULL",
            name="revoked_by_requires_revoked",
        ),
    )

    for index_name, columns in _INDEXES:
        op.create_index(index_name, "hub_tokens", list(columns))

    op.execute(_DELETE_FUNCTION)
    op.execute(_DELETE_TRIGGER)
    op.execute(_GUARD_FUNCTION)
    op.execute(_GUARD_TRIGGER)


def downgrade() -> None:
    for statement in _DROP_TRIGGERS_AND_FUNCTIONS:
        op.execute(statement)
    for index_name, _columns in reversed(_INDEXES):
        op.drop_index(index_name, table_name="hub_tokens")
    op.drop_table("hub_tokens")
