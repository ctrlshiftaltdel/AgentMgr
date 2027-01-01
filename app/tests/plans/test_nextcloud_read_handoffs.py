"""One-time Nextcloud read handoff: Hub submit, replay, query, cancel (#229).

Synthetic catalog, tokens and projections against the isolated test database.
No upstream or B2 process is involved, so successful completion (which needs a
succeeded governed task) belongs to the B2 bridge tests.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.identity.authorization import Principal
from app.identity.hub_tokens import revoke_token
from app.plans import read_handoffs
from app.plans.errors import PlanError
from app.plans.models import HubRequest, NextcloudReadHandoff, OnlineHandoff
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    PATH,
    PREVIEW_TOOL,
    READ_TOOL,
    RELAY_BASE,
    _body,
    _client,
    _count,
    _get,
    _schema,  # noqa: F401 - fixture
    _stored_request,
    _submit,
    _token,
    _world,
    session,  # noqa: F401 - fixture
)


@pytest.fixture(autouse=True)
def _reads_enabled():
    configure_nextcloud_relay(
        NextcloudRelayConfig(enabled=True, base_url=RELAY_BASE, read_enabled=True)
    )
    try:
        yield
    finally:
        configure_nextcloud_relay(None)


def _stored_arguments(session: Session, handoff_id: str) -> dict:
    value = session.scalar(
        select(NextcloudReadHandoff.arguments).where(
            NextcloudReadHandoff.handoff_id == handoff_id
        )
    )
    session.commit()
    return value


def _read_body(key: str, path: str = PATH) -> dict:
    body = _body(key, tool=READ_TOOL)
    body["payload"] = {"path": path}
    return body


def _actor(session: Session, org):
    from app.governance.principal import resolve_employee_principal

    return resolve_employee_principal(
        session,
        employee_id=org.employee.id,
        identity_assurance="verified_signed_token",
        principal_type="person",
    )


def test_submit_creates_only_a_read_handoff_and_replays(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        first = _submit(client, issued, _read_body("read-1"))
        replay = _submit(client, issued, _read_body("read-1"))
        again = _submit(client, issued, _read_body("read-2"))
        conflict = _submit(client, issued, _read_body("read-1", "/synthetic/other"))
        preview = _submit(client, issued, _body("read-preview", tool=PREVIEW_TOOL))

    assert first.status_code == 200, first.text
    entry = first.json()["read"]
    assert entry["status"] == "PENDING"
    assert entry["url"] == f"{RELAY_BASE}/aweb/nextcloud/reads/{entry['handoff_id']}"
    assert replay.json()["replayed"] is True
    assert replay.json()["read"] == entry
    # A new key is a new read, even with identical content.
    assert again.json()["request_id"] != first.json()["request_id"]
    assert conflict.status_code == 409
    assert preview.status_code == 409
    assert _count(session, NextcloudReadHandoff) == 2
    assert _count(session, OnlineHandoff) == 0
    assert _count(session, Task) == 0
    stored = _stored_request(session, first.json()["request_id"])
    assert PATH not in str(stored.normalized_input)


def test_claim_is_single_use_and_failure_closes_the_request(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-claim")).json()
        handoff_id = body["read"]["handoff_id"]
        actor = _actor(session, org)
        claimed = read_handoffs.claim(session, handoff_id=handoff_id, actor=actor)
        session.commit()
        assert claimed.status == "CLAIMED"
        assert claimed.arguments == {"path": PATH}
        assert _stored_arguments(session, handoff_id) == {}
        with pytest.raises(PlanError) as second:
            read_handoffs.claim(session, handoff_id=handoff_id, actor=actor)
        session.rollback()
        assert second.value.reason_code == "handoff_closed"
        with pytest.raises(PlanError):
            read_handoffs.settle(
                session,
                handoff_id=handoff_id,
                status="COMPLETED",
                task_id=None,
                result={},
                reason_code=None,
            )
        session.rollback()
        read_handoffs.settle(
            session,
            handoff_id=handoff_id,
            status="FAILED",
            task_id=None,
            result=None,
            reason_code="upstream_timeout",
        )
        session.commit()
        queried = _get(client, issued, body["request_id"]).json()

    assert queried["status"] == "failed"
    assert queried["read"]["reason_code"] == "upstream_timeout"
    assert "url" not in queried["read"]
    assert "result" not in queried["read"]


def test_revoked_origin_and_expiry_refuse_the_claim(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-revoke")).json()
    handoff_id = body["read"]["handoff_id"]
    actor = _actor(session, org)

    with pytest.raises(PlanError) as late:
        read_handoffs.claim(
            session,
            handoff_id=handoff_id,
            actor=actor,
            now=datetime.now(UTC) + timedelta(seconds=read_handoffs.TTL_SECONDS + 1),
        )
    session.rollback()
    assert late.value.reason_code == "handoff_expired"

    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=issued.token_id,
        reason="synthetic_test",
    )
    session.commit()
    with pytest.raises(TaskError) as revoked:
        read_handoffs.claim(session, handoff_id=handoff_id, actor=actor)
    session.rollback()
    assert revoked.value.reason_code == "identity_unverified"


def test_cancel_closes_a_pending_read(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-cancel")).json()
        cancelled = client.post(
            f"/api/v1/requests/{body['request_id']}/cancel",
            headers={"Authorization": f"Bearer {issued.plaintext_token}"},
        )

    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["cancelled"] is True
    assert cancelled.json()["read"]["status"] == "CANCELLED"
    assert "url" not in cancelled.json()["read"]
    assert _stored_arguments(session, body["read"]["handoff_id"]) == {}
    assert _count(session, HubRequest) == 1


def test_read_switch_is_separate_and_off_by_default(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    assert NextcloudRelayConfig().read_enabled is False
    configure_nextcloud_relay(NextcloudRelayConfig(enabled=True, base_url=RELAY_BASE))
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        response = _submit(client, issued, _read_body("read-off"))

    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "nextcloud_relay_unsupported"
    assert _count(session, HubRequest) == 0


def test_revoked_authorization_refuses_queries(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    origin = _token(session, org)
    other = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, origin, _read_body("read-query-revoke")).json()
        assert _get(client, other, body["request_id"]).status_code == 200
        revoke_token(
            session,
            principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
            token_id=origin.token_id,
            reason="synthetic_test",
        )
        session.commit()
        refused = _get(client, other, body["request_id"])

    assert refused.status_code == 403, refused.text
    assert "read" not in refused.json()


def test_expiry_sweep_clears_arguments(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-sweep")).json()
    later = datetime.now(UTC) + timedelta(seconds=read_handoffs.TTL_SECONDS + 1)
    swept = read_handoffs.expire_stale(session, company_id=org.company.id, now=later)
    session.commit()
    assert swept == 1
    assert _stored_arguments(session, body["read"]["handoff_id"]) == {}
