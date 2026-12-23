"""Shared fixtures and helpers for P1C-1 Hub Opaque Token tests.

Not a ``conftest.py``: fixtures are imported explicitly by each new test module
so the behaviour of the existing ``app/tests/identity`` tests is unchanged.
Every test builds its own company / department / employees; teardown truncates
``hub_tokens`` (row DELETE is rejected by the database trigger) and deletes the
organisation rows it created.  ``audit_events`` is append-only and is left to
the session-level conftest reset.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Department, Employee
from app.identity.authorization import Principal
from app.identity.hub_tokens import (
    REJECTION_REASON_CODES,
    VERIFY_REASON_CODES,
    HubTokenRejectedError,
    IssuedHubToken,
    TokenVerificationDecision,
    issue_token,
)
from app.identity.models import EmployeeRole, Role
from app.identity.seed import seed_permission_catalog

REPO_ROOT = Path(__file__).resolve().parents[3]

#: Fixed, injected clock used by service tests (never sleep; deterministic).
BASE_NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def alembic_config() -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(REPO_ROOT))
    return config


@pytest.fixture()
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@dataclass
class Org:
    company_id: int
    other_company_id: int
    suspended_company_id: int
    department_id: int
    admin_id: int
    no_perm_id: int
    inactive_admin_id: int
    other_admin_id: int
    suspended_admin_id: int
    target_id: int
    target_inactive_id: int
    foreign_target_id: int

    @property
    def admin(self) -> Principal:
        return Principal(employee_id=self.admin_id, company_id=self.company_id)

    @property
    def no_perm(self) -> Principal:
        return Principal(employee_id=self.no_perm_id, company_id=self.company_id)

    @property
    def other_admin(self) -> Principal:
        return Principal(
            employee_id=self.other_admin_id, company_id=self.other_company_id
        )

    @property
    def suspended_admin(self) -> Principal:
        return Principal(
            employee_id=self.suspended_admin_id,
            company_id=self.suspended_company_id,
        )

    @property
    def target(self) -> Principal:
        return Principal(employee_id=self.target_id, company_id=self.company_id)


@pytest.fixture()
def org(engine: Engine) -> Iterator[Org]:
    suffix = secrets.token_hex(6)
    with Session(engine, expire_on_commit=False) as session:
        seed_permission_catalog(session)
        company = Company(name=f"P1C-1 Co {suffix}")
        other = Company(name=f"P1C-1 Other {suffix}")
        suspended = Company(name=f"P1C-1 Suspended {suffix}", status="suspended")
        session.add_all([company, other, suspended])
        session.flush()
        department = Department(company_id=company.id, name=f"P1C-1 Dept {suffix}")
        session.add(department)
        session.flush()

        admin = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-admin-{suffix}",
            status="active",
        )
        no_perm = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-noperm-{suffix}",
            status="active",
        )
        inactive_admin = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-inactive-{suffix}",
            status="inactive",
        )
        target = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-target-{suffix}",
            status="active",
        )
        target_inactive = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no=f"P1C1-target-inactive-{suffix}",
            status="inactive",
        )
        other_admin = Employee(
            company_id=other.id,
            employee_no=f"P1C1-other-admin-{suffix}",
            status="active",
        )
        foreign_target = Employee(
            company_id=other.id,
            employee_no=f"P1C1-foreign-{suffix}",
            status="active",
        )
        suspended_admin = Employee(
            company_id=suspended.id,
            employee_no=f"P1C1-suspended-admin-{suffix}",
            status="active",
        )
        session.add_all(
            [
                admin,
                no_perm,
                inactive_admin,
                target,
                target_inactive,
                other_admin,
                foreign_target,
                suspended_admin,
            ]
        )
        session.flush()

        sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin_role is not None
        for employee in (admin, inactive_admin, other_admin, suspended_admin):
            session.add(
                EmployeeRole(employee_id=employee.id, role_id=sysadmin_role.id)
            )
        session.commit()

        built = Org(
            company_id=company.id,
            other_company_id=other.id,
            suspended_company_id=suspended.id,
            department_id=department.id,
            admin_id=admin.id,
            no_perm_id=no_perm.id,
            inactive_admin_id=inactive_admin.id,
            other_admin_id=other_admin.id,
            suspended_admin_id=suspended_admin.id,
            target_id=target.id,
            target_inactive_id=target_inactive.id,
            foreign_target_id=foreign_target.id,
        )

    company_ids = [built.company_id, built.other_company_id, built.suspended_company_id]
    try:
        yield built
    finally:
        with Session(engine) as session:
            # TRUNCATE does not fire the row-level DELETE trigger and (without
            # RESTART IDENTITY) keeps token_id monotonic across tests.
            session.execute(text("TRUNCATE TABLE hub_tokens CASCADE"))
            session.execute(delete(Employee).where(Employee.company_id.in_(company_ids)))
            session.execute(
                delete(Department).where(Department.company_id.in_(company_ids))
            )
            session.execute(delete(Company).where(Company.id.in_(company_ids)))
            session.commit()


def issue(
    engine: Engine,
    org: Org,
    *,
    principal: Principal | None = None,
    employee_id: int | None = None,
    scopes: tuple[str, ...] = ("hub.read",),
    ttl: int = 3600,
    now: datetime = BASE_NOW,
    request_id: str | None = None,
    commit: bool = True,
) -> IssuedHubToken:
    """Issue a token through the service and commit by default."""

    with Session(engine) as session:
        result = issue_token(
            session,
            principal=principal or org.admin,
            employee_id=org.target_id if employee_id is None else employee_id,
            scopes=scopes,
            ttl=ttl,
            now=now,
            request_id=request_id,
        )
        if commit:
            session.commit()
        return result


def assert_rejection_code(err: HubTokenRejectedError) -> str:
    """Assert a captured rejection uses a declared stable reason code."""

    assert isinstance(err, HubTokenRejectedError)
    assert err.code in REJECTION_REASON_CODES, err.code
    return err.code


def assert_verify_decision(
    decision: TokenVerificationDecision,
) -> TokenVerificationDecision:
    """Assert a verification decision is internally consistent and uses a declared code."""

    assert isinstance(decision, TokenVerificationDecision)
    if decision.allowed:
        assert decision.reason_code is None
    else:
        assert decision.reason_code in VERIFY_REASON_CODES, decision.reason_code
    return decision
