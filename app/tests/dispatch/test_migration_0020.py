"""Migration 0020: driver kinds, tool mapping, health status, dual gate."""

from __future__ import annotations

import ast
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    publish_service,
    register_service,
    update_service_health,
    verify_service,
)
from app.dispatch.contracts import InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry
from app.tests.dispatch.conftest import truncate_dispatch_state
from app.tests.governance.helpers import alembic_config

REPO_ROOT = Path(__file__).resolve().parents[3]

SERVICE_NEW_COLS = {
    "internal_adapter_id",
    "internal_adapter_version",
    "health_status",
    "health_checked_at",
}
CAPABILITY_NEW_COLS = {
    "internal_operation",
    "hub_tool_name",
    "upstream_tool_name",
    "mapping_version",
}
SERVICE_NEW_CHECKS = {
    "ck_dispatch_services_health_status_allowed",
    "ck_dispatch_services_internal_adapter_pair",
    "ck_dispatch_services_internal_adapter_id_format",
    "ck_dispatch_services_internal_adapter_version_format",
}
CAPABILITY_NEW_CHECKS = {
    "ck_dispatch_capabilities_internal_operation_format",
    "ck_dispatch_capabilities_hub_tool_name_format",
    "ck_dispatch_capabilities_mapping_version_format",
    "ck_dispatch_capabilities_tool_mapping_consistency",
}


def _assert_0020_schema(engine: Engine) -> None:
    inspector = inspect(engine)
    svc_cols = {c["name"] for c in inspector.get_columns("dispatch_services")}
    cap_cols = {c["name"] for c in inspector.get_columns("dispatch_capabilities")}
    assert SERVICE_NEW_COLS <= svc_cols
    assert CAPABILITY_NEW_COLS <= cap_cols

    svc_checks = {
        r["name"] for r in inspector.get_check_constraints("dispatch_services")
    }
    cap_checks = {
        r["name"] for r in inspector.get_check_constraints("dispatch_capabilities")
    }
    assert SERVICE_NEW_CHECKS <= svc_checks
    assert CAPABILITY_NEW_CHECKS <= cap_checks

    cap_indexes = {r["name"] for r in inspector.get_indexes("dispatch_capabilities")}
    assert "ix_dispatch_capabilities_hub_tool_name" in cap_indexes

    with engine.connect() as conn:
        transport_def = conn.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_transport_protocol_allowed'"
            )
        )
        driver_def = conn.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_driver_kind_allowed'"
            )
        )
        conf_def = conn.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_capabilities_confirmation_policy_allowed'"
            )
        )
    assert transport_def is not None and "'internal_in_process'" in transport_def
    assert driver_def is not None and "'internal_in_process'" in driver_def
    assert conf_def is not None and "'confirm_and_approve'" in conf_def


def test_0020_migration_is_self_contained() -> None:
    source = (
        REPO_ROOT / "migrations" / "versions" / "0020_dispatch_drivers_gates.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [name for name in imported if name == "app" or name.startswith("app.")]
    assert offenders == [], f"0020 must not import application code: {offenders}"


def test_0020_upgrade_downgrade_upgrade_and_guards(engine: Engine) -> None:
    config = alembic_config()
    command.upgrade(config, "head")
    _assert_0020_schema(engine)
    # Zero schema drift between ORM models and migrated head.
    command.check(config)

    # Downgrade to 0019 removes all 0020 objects and restores 0017 constraints.
    command.downgrade(config, "0019_requests_and_ops")
    inspector = inspect(engine)
    svc_cols = {c["name"] for c in inspector.get_columns("dispatch_services")}
    cap_cols = {c["name"] for c in inspector.get_columns("dispatch_capabilities")}
    assert SERVICE_NEW_COLS.isdisjoint(svc_cols)
    assert CAPABILITY_NEW_COLS.isdisjoint(cap_cols)
    with engine.connect() as conn:
        transport_def = conn.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_transport_protocol_allowed'"
            )
        )
        conf_def = conn.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_capabilities_confirmation_policy_allowed'"
            )
        )
        guard_src = conn.scalar(
            text(
                "SELECT prosrc FROM pg_proc WHERE proname = 'dispatch_services_guard'"
            )
        )
    assert transport_def is not None and "'internal_in_process'" not in transport_def
    assert conf_def is not None and "'confirm_and_approve'" not in conf_def
    assert guard_src is not None and "health_status" not in guard_src

    # Re-upgrade to head and verify zero drift + guard behavior.
    command.upgrade(config, "head")
    _assert_0020_schema(engine)
    command.check(config)

    truncate_dispatch_state(engine)
    session = Session(engine)
    try:
        token = uuid.uuid4().hex[:8]
        company_id = session.execute(
            text("INSERT INTO companies (name) VALUES (:name) RETURNING id"),
            {"name": f"Mig0020 Co {token}"},
        ).scalar_one()
        actor_id = session.execute(
            text(
                "INSERT INTO employees (company_id, employee_no, status) "
                "VALUES (:company_id, :no, 'active') RETURNING id"
            ),
            {"company_id": company_id, "no": f"E-m20-{token}"},
        ).scalar_one()
        session.commit()

        reg = ConnectorRegistry()
        reg.register(
            InProcessAdapterSpec(
                adapter_id="core.mig_check",
                version="1.0.0",
                operations=frozenset({"item.read"}),
            )
        )
        svc = register_service(
            session,
            {
                "service_key": f"internal_mig_{token}",
                "name": "Internal Mig Service",
                "transport_protocol": "internal_in_process",
                "auth_mode": "none",
                "driver_kind": "internal_in_process",
                "internal_adapter_id": "core.mig_check",
                "internal_adapter_version": "1.0.0",
            },
            actor_id=actor_id,
            registry=reg,
        )
        svc = verify_service(session, svc.id, actor_id=actor_id, registry=reg)
        session.flush()
        # Verify SQL-level NULL (not JSON null) for internal_in_process egress_policy.
        egress_is_sql_null = session.execute(
            text("SELECT egress_policy IS NULL FROM dispatch_services WHERE id = :id"),
            {"id": svc.id},
        ).scalar_one()
        assert egress_is_sql_null is True
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=actor_id,
            company_ids=[company_id],
            expected_contract_hash=svc.contract_hash,
            registry=reg,
        )
        session.commit()

        # Pre-adoption downgrade precheck blocks loudly when 0020-only rows exist.
        with pytest.raises(RuntimeError, match="cannot downgrade 0020_dispatch_drivers_gates"):
            command.downgrade(config, "0019_requests_and_ops")
        # Schema remains intact at head after blocked downgrade.
        _assert_0020_schema(engine)

        # Health status remains mutable on PUBLISHED services.
        svc = update_service_health(
            session, svc.id, health_status="healthy", actor_id=actor_id
        )
        assert svc.health_status == "healthy"
        assert svc.health_checked_at is not None
        session.commit()

        # internal_adapter_id remains frozen once row has left REGISTERED.
        with pytest.raises(DBAPIError, match="immutable"):
            session.execute(
                text(
                    "UPDATE dispatch_services "
                    "SET internal_adapter_id = 'core.other', updated_at = :now "
                    "WHERE id = :id"
                ),
                {"id": svc.id, "now": datetime.now(UTC)},
            )
            session.flush()
        session.rollback()

        # Verify HTTP-only unhealthy state ALSO blocks downgrade precheck.
        truncate_dispatch_state(engine)
        session.expunge_all()
        http_svc = register_service(
            session,
            {
                "service_key": f"http_health_{token}",
                "name": "HTTP Health Service",
                "transport_protocol": "https",
                "endpoint_url": "https://api.example.com/v1",
                "auth_mode": "oauth2_client_credentials",
                "driver_kind": "http_template",
                "egress_policy": {
                    "allowed_schemes": ["https"],
                    "allowed_ports": [],
                    "allowed_hosts": ["api.example.com"],
                    "allowed_networks": [],
                    "allow_redirects": False,
                },
            },
            actor_id=actor_id,
        )
        from app.tests.dispatch.helpers import FakeResolver

        http_svc = verify_service(
            session, http_svc.id, actor_id=actor_id, resolver=FakeResolver()
        )
        http_svc = publish_service(
            session,
            http_svc.id,
            approver_employee_id=actor_id,
            company_ids=[company_id],
            expected_contract_hash=http_svc.contract_hash,
        )
        update_service_health(
            session, http_svc.id, health_status="unhealthy", actor_id=actor_id
        )
        session.commit()
        with pytest.raises(RuntimeError, match="health_tracked_services=1"):
            command.downgrade(config, "0019_requests_and_ops")
    finally:
        session.close()
        truncate_dispatch_state(engine)
