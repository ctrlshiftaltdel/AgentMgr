"""dispatch driver kinds, tool mapping, health status, and dual confirmation gate

Revision ID: 0020_dispatch_drivers_gates
Revises: 0019_requests_and_ops
Create Date: 2026-12-24

Implements Phase 1H / ``P1H-2`` (Issue #167):

* ``dispatch_services``:
  - adds ``internal_adapter_id``, ``internal_adapter_version``,
    ``health_status`` (default ``'unknown'``) and ``health_checked_at``;
  - extends ``transport_protocol`` and ``driver_kind`` CHECK lists with
    ``'internal_in_process'``;
  - enforces strict separation between ``internal_in_process`` and network
    drivers in ``ck_dispatch_services_verified_fields_required``;
  - updates ``public.dispatch_services_guard()`` so ``health_status`` and
    ``health_checked_at`` remain mutable after ``REGISTERED`` while
    ``internal_adapter_id`` and ``internal_adapter_version`` stay frozen.
* ``dispatch_capabilities``:
  - adds ``internal_operation``, ``hub_tool_name``, ``upstream_tool_name``,
    and ``mapping_version``;
  - extends ``confirmation_policy`` CHECK list with ``'confirm_and_approve'``;
  - enforces tool-mapping consistency and identifier formats;
  - adds partial index ``ix_dispatch_capabilities_hub_tool_name``.

``downgrade`` checks that no ``internal_in_process`` service rows or
``confirm_and_approve`` capability rows exist before modifying schema (pre-adoption
rollback only, to avoid weakening gates or dropping history). When the database
contains only pre-0020 data, it restores the exact ``0017_dispatch_service_catalog``
constraints and guard function so ``upgrade / downgrade / upgrade`` stays drift-free.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0020_dispatch_drivers_gates"
down_revision = "0019_requests_and_ops"
branch_labels = None
depends_on = None

_SERVICE_KEY = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
_SEMVER = r"^[0-9]+\.[0-9]+\.[0-9]+$"

_TRANSPORT_0017 = "'https', 'http', 'mcp_streamable_http'"
_DRIVER_0017 = "'http_template', 'mcp_streamable_http'"
_CONFIRMATION_0017 = "'none', 'confirm', 'approve'"

_TRANSPORT_0020 = "'https', 'http', 'mcp_streamable_http', 'internal_in_process'"
_DRIVER_0020 = "'http_template', 'mcp_streamable_http', 'internal_in_process'"
_CONFIRMATION_0020 = "'none', 'confirm', 'approve', 'confirm_and_approve'"
_HEALTH_STATUSES = "'healthy', 'degraded', 'unhealthy', 'unknown'"

_VERIFIED_FIELDS_0017 = (
    "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR "
    "(name IS NOT NULL AND transport_protocol IS NOT NULL AND "
    "endpoint_url IS NOT NULL AND auth_mode IS NOT NULL AND "
    "driver_kind IS NOT NULL AND egress_policy IS NOT NULL AND "
    "contract_hash IS NOT NULL AND verified_at IS NOT NULL)"
)

_VERIFIED_FIELDS_0020 = (
    "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR ("
    "name IS NOT NULL AND transport_protocol IS NOT NULL AND "
    "auth_mode IS NOT NULL AND driver_kind IS NOT NULL AND "
    "contract_hash IS NOT NULL AND verified_at IS NOT NULL AND ("
    "(driver_kind = 'internal_in_process' "
    "AND transport_protocol = 'internal_in_process' "
    "AND auth_mode = 'none' "
    "AND internal_adapter_id IS NOT NULL "
    "AND internal_adapter_version IS NOT NULL "
    "AND endpoint_url IS NULL "
    "AND oauth_discovery_url IS NULL "
    "AND callback_url IS NULL "
    "AND webhook_url IS NULL "
    "AND egress_policy IS NULL) "
    "OR "
    "(driver_kind IN ('http_template', 'mcp_streamable_http') "
    "AND transport_protocol IN ('https', 'http', 'mcp_streamable_http') "
    "AND endpoint_url IS NOT NULL "
    "AND egress_policy IS NOT NULL "
    "AND internal_adapter_id IS NULL "
    "AND internal_adapter_version IS NULL)"
    "))"
)

_MUTABLE_0017 = (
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
_MUTABLE_0020 = _MUTABLE_0017 + ("health_status", "health_checked_at")
_SERVICE_IDENTITY_COLUMNS = ("id", "service_key", "created_at")


def _text_array_sql(columns: tuple[str, ...]) -> str:
    return "ARRAY[" + ", ".join(f"'{column}'" for column in columns) + "]::text[]"


_SERVICE_GUARD_TEMPLATE = """
CREATE OR REPLACE FUNCTION public.dispatch_services_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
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

_SERVICE_GUARD_0017 = (
    _SERVICE_GUARD_TEMPLATE.replace("__MUTABLE__", _text_array_sql(_MUTABLE_0017)).replace(
        "__IDENTITY__", _text_array_sql(_SERVICE_IDENTITY_COLUMNS)
    )
)
_SERVICE_GUARD_0020 = (
    _SERVICE_GUARD_TEMPLATE.replace("__MUTABLE__", _text_array_sql(_MUTABLE_0020)).replace(
        "__IDENTITY__", _text_array_sql(_SERVICE_IDENTITY_COLUMNS)
    )
)


def upgrade() -> None:
    op.add_column(
        "dispatch_services",
        sa.Column("internal_adapter_id", sa.Text(), nullable=True),
    )
    op.add_column(
        "dispatch_services",
        sa.Column("internal_adapter_version", sa.Text(), nullable=True),
    )
    op.add_column(
        "dispatch_services",
        sa.Column(
            "health_status",
            sa.Text(),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
    )
    op.add_column(
        "dispatch_services",
        sa.Column("health_checked_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.drop_constraint(
        op.f("ck_dispatch_services_transport_protocol_allowed"),
        "dispatch_services",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_dispatch_services_driver_kind_allowed"),
        "dispatch_services",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_dispatch_services_verified_fields_required"),
        "dispatch_services",
        type_="check",
    )

    op.create_check_constraint(
        op.f("ck_dispatch_services_transport_protocol_allowed"),
        "dispatch_services",
        f"transport_protocol IS NULL OR transport_protocol IN ({_TRANSPORT_0020})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_driver_kind_allowed"),
        "dispatch_services",
        f"driver_kind IS NULL OR driver_kind IN ({_DRIVER_0020})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_health_status_allowed"),
        "dispatch_services",
        f"health_status IN ({_HEALTH_STATUSES})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_internal_adapter_pair"),
        "dispatch_services",
        "(internal_adapter_id IS NULL) = (internal_adapter_version IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_internal_adapter_id_format"),
        "dispatch_services",
        f"internal_adapter_id IS NULL OR internal_adapter_id ~ '{_SERVICE_KEY}'",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_internal_adapter_version_format"),
        "dispatch_services",
        f"internal_adapter_version IS NULL OR internal_adapter_version ~ '{_SEMVER}'",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_verified_fields_required"),
        "dispatch_services",
        _VERIFIED_FIELDS_0020,
    )

    op.execute(_SERVICE_GUARD_0020)

    op.add_column(
        "dispatch_capabilities",
        sa.Column("internal_operation", sa.Text(), nullable=True),
    )
    op.add_column(
        "dispatch_capabilities",
        sa.Column("hub_tool_name", sa.Text(), nullable=True),
    )
    op.add_column(
        "dispatch_capabilities",
        sa.Column("upstream_tool_name", sa.Text(), nullable=True),
    )
    op.add_column(
        "dispatch_capabilities",
        sa.Column("mapping_version", sa.Text(), nullable=True),
    )

    op.drop_constraint(
        op.f("ck_dispatch_capabilities_confirmation_policy_allowed"),
        "dispatch_capabilities",
        type_="check",
    )

    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_confirmation_policy_allowed"),
        "dispatch_capabilities",
        f"confirmation_policy IS NULL OR confirmation_policy IN ({_CONFIRMATION_0020})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_internal_operation_format"),
        "dispatch_capabilities",
        f"internal_operation IS NULL OR internal_operation ~ '{_SERVICE_KEY}'",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_hub_tool_name_format"),
        "dispatch_capabilities",
        f"hub_tool_name IS NULL OR hub_tool_name ~ '{_SERVICE_KEY}'",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_mapping_version_format"),
        "dispatch_capabilities",
        f"mapping_version IS NULL OR mapping_version ~ '{_SEMVER}'",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_tool_mapping_consistency"),
        "dispatch_capabilities",
        "(upstream_tool_name IS NULL AND mapping_version IS NULL) "
        "OR (upstream_tool_name IS NOT NULL AND mapping_version IS NOT NULL "
        "AND hub_tool_name IS NOT NULL)",
    )

    op.create_index(
        "ix_dispatch_capabilities_hub_tool_name",
        "dispatch_capabilities",
        ["hub_tool_name"],
        postgresql_where=sa.text("hub_tool_name IS NOT NULL"),
    )


def downgrade() -> None:
    # Lock both catalog tables in fixed order before precheck so no concurrent
    # transaction can commit 0020-only health/mapping state between precheck and
    # DROP COLUMN.  ACCESS EXCLUSIVE matches the subsequent ALTER TABLE lock so
    # no lock upgrade cycle can occur.
    op.execute("LOCK TABLE public.dispatch_services IN ACCESS EXCLUSIVE MODE")
    op.execute("LOCK TABLE public.dispatch_capabilities IN ACCESS EXCLUSIVE MODE")

    # Precheck before running any DDL so rollback fails loudly when 0020-only
    # records/state already exist (history and health gates are preserved; never
    # weaken gates or lose mappings silently).  Offline SQL emits an equivalent
    # PL/pgSQL guard block.
    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM dispatch_services
                    WHERE driver_kind = 'internal_in_process'
                       OR transport_protocol = 'internal_in_process'
                       OR internal_adapter_id IS NOT NULL
                       OR health_status <> 'unknown'
                       OR health_checked_at IS NOT NULL
                ) OR EXISTS (
                    SELECT 1 FROM dispatch_capabilities
                    WHERE confirmation_policy = 'confirm_and_approve'
                       OR internal_operation IS NOT NULL
                       OR hub_tool_name IS NOT NULL
                       OR upstream_tool_name IS NOT NULL
                       OR mapping_version IS NOT NULL
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0020_dispatch_drivers_gates while 0020-only catalog rows or state exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        internal_service_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM dispatch_services "
                    "WHERE driver_kind = 'internal_in_process' "
                    "OR transport_protocol = 'internal_in_process' "
                    "OR internal_adapter_id IS NOT NULL"
                )
            ).scalar_one()
        )
        health_service_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM dispatch_services "
                    "WHERE health_status <> 'unknown' "
                    "OR health_checked_at IS NOT NULL"
                )
            ).scalar_one()
        )
        dual_gate_cap_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM dispatch_capabilities "
                    "WHERE confirmation_policy = 'confirm_and_approve'"
                )
            ).scalar_one()
        )
        mapping_cap_count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM dispatch_capabilities "
                    "WHERE internal_operation IS NOT NULL "
                    "OR hub_tool_name IS NOT NULL "
                    "OR upstream_tool_name IS NOT NULL "
                    "OR mapping_version IS NOT NULL"
                )
            ).scalar_one()
        )
        if (
            internal_service_count > 0
            or health_service_count > 0
            or dual_gate_cap_count > 0
            or mapping_cap_count > 0
        ):
            raise RuntimeError(
                "cannot downgrade 0020_dispatch_drivers_gates while 0020-only rows or state exist "
                f"(internal_services={internal_service_count}, "
                f"health_tracked_services={health_service_count}, "
                f"confirm_and_approve_capabilities={dual_gate_cap_count}, "
                f"mapped_or_internal_capabilities={mapping_cap_count}); "
                "pre-adoption rollback requires no incompatible catalog records or state"
            )

    op.drop_index(
        "ix_dispatch_capabilities_hub_tool_name",
        table_name="dispatch_capabilities",
    )

    for name in (
        "ck_dispatch_capabilities_tool_mapping_consistency",
        "ck_dispatch_capabilities_mapping_version_format",
        "ck_dispatch_capabilities_hub_tool_name_format",
        "ck_dispatch_capabilities_internal_operation_format",
        "ck_dispatch_capabilities_confirmation_policy_allowed",
    ):
        op.drop_constraint(op.f(name), "dispatch_capabilities", type_="check")

    op.create_check_constraint(
        op.f("ck_dispatch_capabilities_confirmation_policy_allowed"),
        "dispatch_capabilities",
        f"confirmation_policy IS NULL OR confirmation_policy IN ({_CONFIRMATION_0017})",
    )

    for column in (
        "mapping_version",
        "upstream_tool_name",
        "hub_tool_name",
        "internal_operation",
    ):
        op.drop_column("dispatch_capabilities", column)

    op.execute(_SERVICE_GUARD_0017)

    for name in (
        "ck_dispatch_services_verified_fields_required",
        "ck_dispatch_services_internal_adapter_version_format",
        "ck_dispatch_services_internal_adapter_id_format",
        "ck_dispatch_services_internal_adapter_pair",
        "ck_dispatch_services_health_status_allowed",
        "ck_dispatch_services_driver_kind_allowed",
        "ck_dispatch_services_transport_protocol_allowed",
    ):
        op.drop_constraint(op.f(name), "dispatch_services", type_="check")

    op.create_check_constraint(
        op.f("ck_dispatch_services_transport_protocol_allowed"),
        "dispatch_services",
        f"transport_protocol IS NULL OR transport_protocol IN ({_TRANSPORT_0017})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_driver_kind_allowed"),
        "dispatch_services",
        f"driver_kind IS NULL OR driver_kind IN ({_DRIVER_0017})",
    )
    op.create_check_constraint(
        op.f("ck_dispatch_services_verified_fields_required"),
        "dispatch_services",
        _VERIFIED_FIELDS_0017,
    )

    for column in (
        "health_checked_at",
        "health_status",
        "internal_adapter_version",
        "internal_adapter_id",
    ):
        op.drop_column("dispatch_services", column)
