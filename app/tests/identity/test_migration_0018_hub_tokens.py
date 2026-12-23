"""Migration 0018: objects, rollback to 0017 and re-upgrade with lifecycle flow."""

from __future__ import annotations

import ast
import secrets
from datetime import timedelta
from pathlib import Path

from alembic import command
from sqlalchemy import delete, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Department, Employee
from app.identity.authorization import Principal
from app.identity.hub_tokens import (
    issue_token,
    revoke_token,
    rotate_token,
    verify_token,
)
from app.identity.models import EmployeeRole, Role
from app.identity.seed import seed_permission_catalog
from app.tests.identity.hub_token_support import (
    BASE_NOW,
    alembic_config,
    assert_verify_decision,
    engine,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

COLUMNS = {
    "token_id",
    "token_hash",
    "company_id",
    "employee_id",
    "audience",
    "scopes",
    "issued_by_employee_id",
    "issued_at",
    "expires_at",
    "rotated_from_token_id",
    "revoked_at",
    "revocation_reason",
    "revoked_by_employee_id",
}
CHECKS = {
    "ck_hub_tokens_token_hash_format",
    "ck_hub_tokens_audience_hub",
    "ck_hub_tokens_scopes_array",
    "ck_hub_tokens_scopes_strings",
    "ck_hub_tokens_scopes_count",
    "ck_hub_tokens_expires_after_issued",
    "ck_hub_tokens_revocation_reason_format",
    "ck_hub_tokens_revocation_reason_paired",
    "ck_hub_tokens_revoked_by_requires_revoked",
}
UNIQUES = {
    "uq_hub_tokens_token_hash",
    "uq_hub_tokens_rotated_from_token_id",
}
INDEXES = {
    "ix_hub_tokens_company_employee",
    "ix_hub_tokens_company_id",
    "ix_hub_tokens_employee_id",
    "ix_hub_tokens_issued_by_employee_id",
    "ix_hub_tokens_revoked_by_employee_id",
}
FOREIGN_KEYS = {
    "fk_hub_tokens_company_id_companies",
    "fk_hub_tokens_employee_id_employees",
    "fk_hub_tokens_issued_by_employee_id_employees",
    "fk_hub_tokens_rotated_from_token_id_hub_tokens",
    "fk_hub_tokens_revoked_by_employee_id_employees",
}
TRIGGERS = {"trg_hub_tokens_reject_delete", "trg_hub_tokens_guard"}
FUNCTIONS = {"hub_tokens_reject_delete", "hub_tokens_guard"}


def _trigger_names(engine: Engine) -> set[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT tgname FROM pg_trigger "
                "WHERE NOT tgisinternal AND tgname LIKE 'trg_hub_tokens_%'"
            )
        )
        return {row[0] for row in rows}


def _function_names(engine: Engine) -> set[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT proname FROM pg_proc WHERE proname IN "
                "('hub_tokens_reject_delete', 'hub_tokens_guard')"
            )
        )
        return {row[0] for row in rows}


def _assert_objects_present(engine: Engine) -> None:
    inspector = inspect(engine)
    assert "hub_tokens" in set(inspector.get_table_names())

    columns = {row["name"] for row in inspector.get_columns("hub_tokens")}
    assert columns == COLUMNS
    by_name = {row["name"]: row for row in inspector.get_columns("hub_tokens")}
    assert by_name["token_id"]["nullable"] is False
    for not_null in (
        "token_hash",
        "company_id",
        "employee_id",
        "audience",
        "scopes",
        "issued_by_employee_id",
        "issued_at",
        "expires_at",
    ):
        assert by_name[not_null]["nullable"] is False
    for nullable in (
        "rotated_from_token_id",
        "revoked_at",
        "revocation_reason",
        "revoked_by_employee_id",
    ):
        assert by_name[nullable]["nullable"] is True

    checks = {
        row["name"] for row in inspector.get_check_constraints("hub_tokens")
    }
    assert checks == CHECKS
    uniques = {
        row["name"] for row in inspector.get_unique_constraints("hub_tokens")
    }
    assert uniques == UNIQUES
    indexes = {row["name"] for row in inspector.get_indexes("hub_tokens")}
    assert INDEXES <= indexes

    fks = {
        fk["name"]: fk for fk in inspector.get_foreign_keys("hub_tokens")
    }
    assert set(fks) == FOREIGN_KEYS
    for fk in fks.values():
        assert fk["options"].get("ondelete") == "RESTRICT"

    with engine.connect() as connection:
        defs = {
            name: connection.scalar(
                text("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = :name"),
                {"name": name},
            )
            for name in CHECKS
        }
    assert defs["ck_hub_tokens_token_hash_format"] is not None
    assert "a-f0-9" in defs["ck_hub_tokens_token_hash_format"]
    assert "{64}" in defs["ck_hub_tokens_token_hash_format"]
    assert "'hub'" in (defs["ck_hub_tokens_audience_hub"] or "")
    assert "jsonb_typeof" in (defs["ck_hub_tokens_scopes_array"] or "")
    assert "jsonb_array_length" in (defs["ck_hub_tokens_scopes_count"] or "")
    assert "> " in (defs["ck_hub_tokens_expires_after_issued"] or "")
    paired = defs["ck_hub_tokens_revocation_reason_paired"] or ""
    assert "revoked_at IS NULL" in paired and "revocation_reason IS NULL" in paired
    revoked_by = defs["ck_hub_tokens_revoked_by_requires_revoked"] or ""
    assert "revoked_by_employee_id IS NULL" in revoked_by
    assert "revoked_at IS NOT NULL" in revoked_by

    assert _trigger_names(engine) == TRIGGERS
    assert _function_names(engine) == FUNCTIONS


def _assert_objects_removed(engine: Engine) -> None:
    inspector = inspect(engine)
    assert "hub_tokens" not in set(inspector.get_table_names())
    assert _trigger_names(engine) == set()
    assert _function_names(engine) == set()


def _run_lifecycle_flow(engine: Engine) -> None:
    suffix = secrets.token_hex(6)
    with Session(engine) as session:
        seed_permission_catalog(session)
        company = Company(name=f"P1C-1 migration Co {suffix}")
        session.add(company)
        session.flush()
        department = Department(company_id=company.id, name=f"P1C-1 migration Dept {suffix}")
        session.add(department)
        session.flush()
        admin = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-mig-admin-{suffix}",
            status="active",
        )
        target = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-mig-target-{suffix}",
            status="active",
        )
        session.add_all([admin, target])
        session.flush()
        role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert role is not None
        session.add(EmployeeRole(employee_id=admin.id, role_id=role.id))
        session.commit()

        principal = Principal(employee_id=admin.id, company_id=company.id)
        issued = issue_token(
            session,
            principal=principal,
            employee_id=target.id,
            scopes=["hub.read"],
            ttl=3600,
            now=BASE_NOW,
        )
        session.commit()
        allowed = verify_token(
            session,
            presented_token=issued.plaintext_token,
            audience="hub",
            used_audit="caller",
            now=BASE_NOW + timedelta(seconds=10),
        )
        assert_verify_decision(allowed)
        assert allowed.allowed is True
        assert allowed.token_id == issued.token_id
        session.commit()

        rotated = rotate_token(
            session,
            presented_token=issued.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=20),
        )
        session.commit()
        assert rotated.rotated_from_token_id == issued.token_id

        revoked = revoke_token(
            session,
            principal=principal,
            token_id=rotated.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=30),
        )
        session.commit()
        assert revoked.revoked_at is not None
        denied = verify_token(
            session,
            presented_token=rotated.plaintext_token,
            audience="hub",
            used_audit="caller",
            now=BASE_NOW + timedelta(seconds=40),
        )
        assert_verify_decision(denied)
        assert denied.allowed is False
        assert denied.reason_code == "revoked"
        session.commit()

        company_id = company.id
        try:
            session.execute(text("TRUNCATE TABLE hub_tokens CASCADE"))
            session.execute(delete(Employee).where(Employee.company_id == company_id))
            session.execute(delete(Department).where(Department.company_id == company_id))
            session.execute(delete(Company).where(Company.id == company_id))
            session.commit()
        finally:
            session.rollback()


def test_0018_upgrade_downgrade_upgrade_and_lifecycle_flow(engine: Engine) -> None:
    config = alembic_config()
    command.upgrade(config, "head")
    _assert_objects_present(engine)
    try:
        command.downgrade(config, "0017_dispatch_service_catalog")
        _assert_objects_removed(engine)

        command.upgrade(config, "head")
        _assert_objects_present(engine)
        _run_lifecycle_flow(engine)
        _assert_objects_present(engine)
    finally:
        command.upgrade(config, "head")


def test_0018_migration_is_self_contained() -> None:
    source = (
        REPO_ROOT / "migrations" / "versions" / "0018_hub_tokens.py"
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
    assert offenders == [], f"0018 must not import application code: {offenders}"
