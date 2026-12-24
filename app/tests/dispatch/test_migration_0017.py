"""Migration 0017: objects, rollback to 0016 and re-upgrade with catalog flow."""

from __future__ import annotations

import ast
import uuid
from pathlib import Path

from alembic import command
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    check_dispatch_gate,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.tests.dispatch.conftest import truncate_dispatch_state
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import alembic_config

REPO_ROOT = Path(__file__).resolve().parents[3]
DISPATCH_TABLES = {
    "dispatch_services",
    "dispatch_service_companies",
    "dispatch_capabilities",
    "dispatch_capability_companies",
}
SERVICE_CHECKS = {
    "ck_dispatch_services_approved_contract_hash_format",
    "ck_dispatch_services_auth_mode_allowed",
    "ck_dispatch_services_contract_hash_format",
    "ck_dispatch_services_driver_kind_allowed",
    "ck_dispatch_services_lifecycle_status_allowed",
    "ck_dispatch_services_observed_contract_hash_format",
    "ck_dispatch_services_published_fields_required",
    "ck_dispatch_services_removed_at_required",
    "ck_dispatch_services_service_key_format",
    "ck_dispatch_services_suspended_at_required",
    "ck_dispatch_services_suspension_reason_only_when_suspended",
    "ck_dispatch_services_suspension_reason_required",
    "ck_dispatch_services_transport_protocol_allowed",
    "ck_dispatch_services_verified_fields_required",
}
CAPABILITY_CHECKS = {
    "ck_dispatch_capabilities_approved_contract_hash_format",
    "ck_dispatch_capabilities_confirmation_policy_allowed",
    "ck_dispatch_capabilities_lifecycle_status_allowed",
    "ck_dispatch_capabilities_observed_contract_hash_format",
    "ck_dispatch_capabilities_published_fields_required",
    "ck_dispatch_capabilities_removed_at_required",
    "ck_dispatch_capabilities_risk_level_allowed",
    "ck_dispatch_capabilities_suspended_at_required",
    "ck_dispatch_capabilities_suspension_reason_only_when_suspended",
    "ck_dispatch_capabilities_suspension_reason_required",
    "ck_dispatch_capabilities_timeout_seconds_positive",
    "ck_dispatch_capabilities_tool_contract_hash_format",
    "ck_dispatch_capabilities_tool_contract_id_format",
    "ck_dispatch_capabilities_tool_contract_version_format",
    "ck_dispatch_capabilities_verified_fields_required",
}
INDEXES = {
    "ix_dispatch_services_lifecycle_status",
    "ix_dispatch_service_companies_company_id",
    "ix_dispatch_capabilities_service_id",
    "ix_dispatch_capabilities_lifecycle_status",
    "ix_dispatch_capabilities_tool_contract_id",
    "ix_dispatch_capabilities_service_status",
    "ix_dispatch_capability_companies_company_id",
}
TRIGGERS = {
    "trg_dispatch_services_reject_delete",
    "trg_dispatch_services_guard",
    "trg_dispatch_capabilities_reject_delete",
    "trg_dispatch_capabilities_guard",
}
FUNCTIONS = {
    "dispatch_catalog_reject_delete",
    "dispatch_services_guard",
    "dispatch_capabilities_guard",
}
FOREIGN_KEYS = {
    ("dispatch_services", "fk_dispatch_services_approver_employee_id_employees"),
    (
        "dispatch_service_companies",
        "fk_dispatch_service_companies_service_id_dispatch_services",
    ),
    (
        "dispatch_service_companies",
        "fk_dispatch_service_companies_company_id_companies",
    ),
    (
        "dispatch_capabilities",
        "fk_dispatch_capabilities_service_id_dispatch_services",
    ),
    (
        "dispatch_capabilities",
        "fk_dispatch_capabilities_approver_employee_id_employees",
    ),
    (
        "dispatch_capability_companies",
        "fk_dispatch_capability_companies_capability_id_dispatch_f091",
    ),
    (
        "dispatch_capability_companies",
        "fk_dispatch_capability_companies_company_id_companies",
    ),
}


def _trigger_names(engine: Engine) -> set[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT tgname FROM pg_trigger "
                "WHERE NOT tgisinternal AND tgname LIKE 'trg_dispatch_%'"
            )
        )
        return {row[0] for row in rows}


def _function_names(engine: Engine) -> set[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT proname FROM pg_proc WHERE proname IN "
                "('dispatch_catalog_reject_delete', 'dispatch_services_guard', "
                "'dispatch_capabilities_guard')"
            )
        )
        return {row[0] for row in rows}


def _assert_objects_present(engine: Engine) -> None:
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert DISPATCH_TABLES <= tables

    service_checks = {
        row["name"] for row in inspector.get_check_constraints("dispatch_services")
    }
    assert service_checks == SERVICE_CHECKS
    capability_checks = {
        row["name"] for row in inspector.get_check_constraints("dispatch_capabilities")
    }
    assert capability_checks == CAPABILITY_CHECKS

    with engine.connect() as connection:
        lifecycle_def = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_lifecycle_status_allowed'"
            )
        )
        hash_def = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_capabilities_tool_contract_hash_format'"
            )
        )
        transport_def = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_transport_protocol_allowed'"
            )
        )
        driver_def = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_dispatch_services_driver_kind_allowed'"
            )
        )
    assert lifecycle_def is not None
    for state in ("REGISTERED", "VERIFIED", "PUBLISHED", "SUSPENDED", "REMOVED"):
        assert state in lifecycle_def
    assert hash_def is not None
    assert "a-f0-9" in hash_def and "{64}" in hash_def
    assert transport_def is not None
    assert "mcp_stdio" not in transport_def
    for value in ("https", "http", "mcp_streamable_http"):
        assert f"'{value}'" in transport_def
    assert driver_def is not None
    assert "mcp_stdio" not in driver_def
    for value in ("http_template", "mcp_streamable_http"):
        assert f"'{value}'" in driver_def

    unique_names = {
        row["name"] for row in inspector.get_unique_constraints("dispatch_services")
    }
    assert "uq_dispatch_services_service_key" in unique_names
    capability_uniques = {
        row["name"]
        for row in inspector.get_unique_constraints("dispatch_capabilities")
    }
    assert "uq_dispatch_capabilities_service_tool_version" in capability_uniques

    for table in DISPATCH_TABLES:
        indexes = {row["name"] for row in inspector.get_indexes(table)}
        if table == "dispatch_services":
            assert "ix_dispatch_services_lifecycle_status" in indexes
        elif table == "dispatch_capabilities":
            assert {
                "ix_dispatch_capabilities_service_id",
                "ix_dispatch_capabilities_lifecycle_status",
                "ix_dispatch_capabilities_tool_contract_id",
                "ix_dispatch_capabilities_service_status",
            } <= indexes
        elif table == "dispatch_service_companies":
            assert "ix_dispatch_service_companies_company_id" in indexes
        elif table == "dispatch_capability_companies":
            assert "ix_dispatch_capability_companies_company_id" in indexes

    fks = set()
    for table in DISPATCH_TABLES:
        for fk in inspector.get_foreign_keys(table):
            assert fk["options"].get("ondelete") == "RESTRICT"
            fks.add((table, fk["name"]))
    assert fks == FOREIGN_KEYS

    assert TRIGGERS == _trigger_names(engine)
    assert FUNCTIONS == _function_names(engine)


def _run_catalog_flow(engine: Engine) -> None:
    session = Session(engine)
    try:
        token = uuid.uuid4().hex[:10]
        company_id = session.execute(
            text(
                "INSERT INTO companies (name) VALUES (:name) RETURNING id"
            ),
            {"name": f"Migration Flow Co {token}"},
        ).scalar_one()
        approver_id = session.execute(
            text(
                "INSERT INTO employees (company_id, employee_no, status) "
                "VALUES (:company_id, :no, 'active') RETURNING id"
            ),
            {"company_id": company_id, "no": f"E-mig-{token}"},
        ).scalar_one()
        session.commit()

        resolver = FakeResolver()
        service = register_service(
            session,
            service_declaration(service_key=f"migration_service_{token}"),
            actor_id=approver_id,
        )
        service = verify_service(
            session, service.id, actor_id=approver_id, resolver=resolver
        )
        service = publish_service(
            session,
            service.id,
            approver_employee_id=approver_id,
            company_ids=[company_id],
            expected_contract_hash=service.contract_hash,
        )
        capability = register_capability(
            session,
            service_id=service.id,
            tool_contract_id="expense.read",
            tool_contract_version="1.0.0",
            declaration=capability_declaration(),
            actor_id=approver_id,
        )
        capability = verify_capability(
            session, capability.id, actor_id=approver_id
        )
        capability = publish_capability(
            session,
            capability.id,
            approver_employee_id=approver_id,
            company_ids=[company_id],
            expected_contract_hash=capability.tool_contract_hash,
        )
        session.commit()
        decision = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=service.service_key,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            tool_contract_hash=capability.tool_contract_hash,
        )
        assert decision.allowed is True
        assert decision.reason_code is None
    finally:
        session.rollback()
        session.execute(
            text(
                "TRUNCATE TABLE dispatch_capability_companies, dispatch_capabilities, "
                "dispatch_service_companies, dispatch_services RESTART IDENTITY CASCADE"
            )
        )
        session.execute(
            text("DELETE FROM employees WHERE employee_no LIKE 'E-mig-%'")
        )
        session.execute(
            text("DELETE FROM companies WHERE name LIKE 'Migration Flow Co %'")
        )
        session.commit()
        session.close()


def test_0017_upgrade_downgrade_upgrade_and_catalog_flow(engine: Engine) -> None:
    config = alembic_config()
    # Verify exact 0017 snapshot (before 0020 extends constraints/columns).
    command.downgrade(config, "0017_dispatch_service_catalog")
    _assert_objects_present(engine)

    command.downgrade(config, "0016_company_scope")
    remaining_tables = set(inspect(engine).get_table_names())
    assert DISPATCH_TABLES.isdisjoint(remaining_tables)
    assert _trigger_names(engine) == set()
    assert _function_names(engine) == set()

    command.upgrade(config, "0017_dispatch_service_catalog")
    _assert_objects_present(engine)

    command.upgrade(config, "head")
    truncate_dispatch_state(engine)
    _run_catalog_flow(engine)


def test_0017_migration_is_self_contained() -> None:
    source = (
        REPO_ROOT
        / "migrations"
        / "versions"
        / "0017_dispatch_service_catalog.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [
        name for name in imported if name == "app" or name.startswith("app.")
    ]
    assert offenders == [], f"0017 must not import application code: {offenders}"
