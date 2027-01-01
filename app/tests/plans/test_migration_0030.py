"""Migration 0030: round trip and non-empty downgrade guard (#229)."""

from __future__ import annotations

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    READ_TOOL,
    _body,
    _client,
    _schema,  # noqa: F401 - fixture
    _submit,
    _token,
    _world,
    session,  # noqa: F401 - fixture
)
from app.tests.conftest import alembic_config
from app.tests.plans.test_nextcloud_read_handoffs import (
    _reads_enabled,  # noqa: F401 - autouse fixture
)

TABLE = "nextcloud_read_handoffs"


def test_0030_roundtrip(engine: Engine, session: Session) -> None:  # noqa: F811
    config = alembic_config()
    assert ScriptDirectory.from_config(config).get_heads() == [
        "0030_nextcloud_read_handoffs"
    ]
    session.commit()
    try:
        command.downgrade(config, "0029_step_outputs_invoice")
        assert TABLE not in inspect(engine).get_table_names()
        command.upgrade(config, "head")
        assert TABLE in inspect(engine).get_table_names()
        command.check(config)
    finally:
        command.upgrade(config, "head")


def test_0030_downgrade_refuses_rows(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _body("read-migration", tool=READ_TOOL)
        assert _submit(client, issued, body).status_code == 200
    session.commit()
    with pytest.raises(Exception, match="cannot downgrade 0030"):
        command.downgrade(alembic_config(), "0029_step_outputs_invoice")
    assert TABLE in inspect(engine).get_table_names()
