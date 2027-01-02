"""Migration 0030: round trip and non-empty downgrade guard (#229)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.plans import read_handoffs
from app.plans.models import NextcloudReadHandoff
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
    _actor,
    _bind,
    _reads_enabled,  # noqa: F401 - autouse fixture
)

TABLE = "nextcloud_read_handoffs"


def test_0030_roundtrip(engine: Engine, session: Session) -> None:  # noqa: F811
    config = alembic_config()
    assert ScriptDirectory.from_config(config).get_heads() == [
        "0032_upstream_oauth_connections"
    ]
    session.commit()
    try:
        command.downgrade(config, "0029_step_outputs_invoice")
        assert TABLE not in inspect(engine).get_table_names()
        command.upgrade(config, "0030_nextcloud_read_handoffs")
        assert TABLE in inspect(engine).get_table_names()
        command.upgrade(config, "head")
        assert TABLE in inspect(engine).get_table_names()
        command.check(config)
    finally:
        command.upgrade(config, "head")


def test_0030_guards_the_recorded_read_binding(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    body = _body("read-guard", tool=READ_TOOL)
    handoff_id = _submit(_client(engine), issued, body).json()["read"]["handoff_id"]
    binding = _bind(session, org)
    actor = _actor(session, org)
    this_row = NextcloudReadHandoff.handoff_id == handoff_id

    forged = update(NextcloudReadHandoff).where(this_row).values(
        status="CLAIMED",
        claimed_at=datetime.now(UTC),
        arguments={},
        read_binding_id=binding.binding_id,
        read_binding_verified_at=datetime.now(UTC),
        read_binding_digest="0" * 64,
    )
    with pytest.raises(DBAPIError, match="binding provenance mismatch"):
        session.execute(forged)
    session.rollback()

    read_handoffs.claim(
        session, handoff_id=handoff_id, actor=actor, binding=binding
    )
    session.commit()
    rewritten = update(NextcloudReadHandoff).where(this_row).values(
        status="FAILED",
        reason_code="synthetic_failure",
        settled_at=datetime.now(UTC),
        read_binding_digest="0" * 64,
    )
    with pytest.raises(DBAPIError, match="binding is write-once"):
        session.execute(rewritten)
    session.rollback()


def test_0030_downgrade_refuses_rows(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _body("read-migration", tool=READ_TOOL)
        assert _submit(client, issued, body).status_code == 200
    session.commit()
    config = alembic_config()
    try:
        with pytest.raises(Exception, match="cannot downgrade 0030"):
            command.downgrade(config, "0029_step_outputs_invoice")
        assert TABLE in inspect(engine).get_table_names()
    finally:
        command.upgrade(config, "head")
