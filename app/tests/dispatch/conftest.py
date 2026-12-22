"""Fixtures for dispatch-catalog tests (real PostgreSQL test database)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from alembic import command
from sqlalchemy import create_engine, delete, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.tests.dispatch.helpers import FakeResolver, TestOrg, make_org
from app.tests.governance.helpers import alembic_config

_TRUNCATE_DISPATCH = (
    "TRUNCATE TABLE dispatch_capability_companies, dispatch_capabilities, "
    "dispatch_service_companies, dispatch_services RESTART IDENTITY CASCADE"
)


def truncate_dispatch_state(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text(_TRUNCATE_DISPATCH))


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    truncate_dispatch_state(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            truncate_dispatch_state(engine)


@pytest.fixture()
def org(session: Session) -> Iterator[TestOrg]:
    world = make_org(session)
    try:
        yield world
    finally:
        session.rollback()
        session.execute(text(_TRUNCATE_DISPATCH))
        session.execute(
            delete(Employee).where(
                Employee.id.in_(
                    [
                        world.approver.id,
                        world.other_approver.id,
                        world.inactive_employee.id,
                    ]
                )
            )
        )
        session.execute(
            delete(Company).where(
                Company.id.in_([world.company.id, world.other_company.id])
            )
        )
        session.commit()


@pytest.fixture()
def resolver() -> FakeResolver:
    return FakeResolver()
