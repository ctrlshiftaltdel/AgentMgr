"""Argument minimization and cancel-after-claim for one-time reads (#229).

Drives the real Hub app and B2 relay with the synthetic upstream against the
isolated test database.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.governance.policies import payload_hash
from app.integrations.nextcloud_b2 import read_relay
from app.integrations.nextcloud_b2.factory import ENABLE_NEXTCLOUD_AWEB_READ_ENV
from app.plans.models import NextcloudReadHandoff
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.tasks.models import Task
from app.tasks.sealed_payload import is_sealed, payload_intact
from app.tests.api.test_nextcloud_requests import (
    PATH,
    _auth,
    _body,
    _get,
    _schema,  # noqa: F401 - pytest fixture
    _submit,
    session,  # noqa: F401 - pytest fixture
)
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    ORIGIN,
    RESULT_HEADER,
    _hub_and_relay,
    _open_relay,
)
from app.tests.mcp.test_nextcloud_write_gates import _forwarded_calls


def _tables_containing(engine: Engine, value: str) -> list[str]:
    with engine.connect() as connection:
        names = connection.scalars(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
            )
        ).all()
        return [
            name
            for name in names
            if connection.scalar(
                text(
                    f'SELECT count(*) FROM public."{name}" AS r '
                    "WHERE strpos(r::text, :value) > 0"
                ),
                {"value": value},
            )
        ]


def _enable_reads(monkeypatch) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")


def _submit_read(hub, issued, key: str) -> dict:
    configure_nextcloud_relay(
        NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
    )
    response = _submit(hub, issued, _body(key, tool="nextcloud.files.list"))
    assert response.status_code == 200, response.text
    return response.json()


def test_completed_read_leaves_no_raw_arguments(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    _enable_reads(monkeypatch)
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        upstream,
        _access_token,
    ):
        body = _submit_read(hub, issued, "nc-read-minimal")
        opened = _open_relay(browser, body["read"]["url"])

    assert opened.headers[RESULT_HEADER] == "completed", opened.text
    assert len(_forwarded_calls(upstream)) == 1
    assert _tables_containing(engine, PATH) == []
    with Session(engine) as db:
        [task] = db.scalars(select(Task)).all()
        assert task.state == "succeeded"
        assert is_sealed(task) and payload_intact(task)
        # The task hash still covers the exact call that was authorized.
        full = {**task.payload, "arguments": {"path": PATH}}
        assert task.payload_hash == payload_hash(full)


def test_cancel_after_claim_stores_no_projection(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
) -> None:
    _enable_reads(monkeypatch)
    execute = read_relay.connector.execute_read_call
    cancelled: list[dict] = []
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        _upstream,
        _access_token,
    ):
        body = _submit_read(hub, issued, "nc-read-cancel-claimed")

        async def cancel_during_read(**kwargs):
            # The claim is committed and the settlement has not happened yet.
            executed = await execute(**kwargs)
            response = hub.post(
                f"/api/v1/requests/{body['request_id']}/cancel",
                headers=_auth(issued),
            )
            assert response.status_code == 200, response.text
            cancelled.append(response.json())
            return executed

        monkeypatch.setattr(
            read_relay.connector, "execute_read_call", cancel_during_read
        )
        opened = _open_relay(browser, body["read"]["url"])
        queried = _get(hub, issued, body["request_id"]).json()

    [view] = cancelled
    assert opened.status_code == 409, opened.text
    assert opened.headers[RESULT_HEADER] == "request_cancelled"
    assert "synthetic ok" not in opened.text
    assert view["pending_reconciliation"] == [
        f"{body['read']['handoff_id']}:read_in_flight"
    ]
    assert queried["status"] == "cancelled"
    assert "result" not in queried["read"]
    with Session(engine) as db:
        [row] = db.scalars(select(NextcloudReadHandoff)).all()
        assert row.status == "COMPLETED"
        assert row.result is None
        assert row.arguments == {}
    assert _tables_containing(engine, PATH) == []


@pytest.mark.parametrize("cancel", [False, True], ids=["open", "cancelled"])
def test_unrecorded_read_still_rechecks_cancellation(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch,
    cancel: bool,
) -> None:
    _enable_reads(monkeypatch)
    execute = read_relay.connector.execute_read_call

    def fail_settle(*_args, **_kwargs):
        raise RuntimeError("synthetic settle failure")

    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        issued,
        _upstream,
        _access_token,
    ):
        body = _submit_read(hub, issued, "nc-read-unrecorded")

        async def read_then_maybe_cancel(**kwargs):
            executed = await execute(**kwargs)
            if cancel:
                response = hub.post(
                    f"/api/v1/requests/{body['request_id']}/cancel",
                    headers=_auth(issued),
                )
                assert response.status_code == 200, response.text
            return executed

        monkeypatch.setattr(
            read_relay.connector, "execute_read_call", read_then_maybe_cancel
        )
        monkeypatch.setattr(read_relay.read_handoffs, "settle", fail_settle)
        opened = _open_relay(browser, body["read"]["url"])

    if cancel:
        assert opened.status_code == 409, opened.text
        assert opened.headers[RESULT_HEADER] == "request_cancelled"
        assert "synthetic ok" not in opened.text
    else:
        assert opened.status_code == 200, opened.text
        assert opened.headers[RESULT_HEADER] == "result_not_recorded"
        assert "synthetic ok" in opened.text
    with Session(engine) as db:
        [row] = db.scalars(select(NextcloudReadHandoff)).all()
        assert (row.status, row.result) == ("CLAIMED", None)
