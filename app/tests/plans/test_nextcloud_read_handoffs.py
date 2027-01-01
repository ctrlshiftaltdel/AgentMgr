"""One-time Nextcloud read handoff: Hub submit, replay, query, cancel (#229).

Synthetic catalog, tokens and projections against the isolated test database.
No upstream or B2 process is involved, so successful completion (which needs a
succeeded governed task) belongs to the B2 bridge tests.
"""

from __future__ import annotations

import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api import hub_app
from app.governance import read_release
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.identity.authorization import Principal
from app.identity.channel_routing import VerifiedBinding
from app.identity.hub_tokens import revoke_token
from app.identity.models import EmployeeChannelBinding
from app.plans import read_handoffs
from app.plans.errors import PlanError
from app.plans.models import HubRequest, NextcloudReadHandoff, OnlineHandoff
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.tasks.connectors import nextcloud as connector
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


def _bind(session: Session, org) -> VerifiedBinding:
    uid = "synthetic-" + uuid.uuid4().hex
    row = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="nextcloud",
        external_user_id=uid,
        verified_at=datetime.now(UTC),
        status="active",
    )
    session.add(row)
    session.commit()
    binding = VerifiedBinding(
        binding_id=row.id, external_user_id=uid, verified_at=row.verified_at
    )
    session.commit()
    return binding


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


@pytest.mark.parametrize("random_byte", [b"\xfb", b"\xff"])
def test_read_submit_accepts_any_random_bytes(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    random_byte: bytes,
) -> None:
    org = _world(session)
    issued = _token(session, org)
    # In URL-safe base64 these bytes lead with "-" and "_".
    monkeypatch.setattr(
        read_handoffs.secrets, "token_bytes", lambda size=32: random_byte * size
    )
    response = _submit(_client(engine), issued, _read_body("read-id"))

    assert response.status_code == 200, response.text
    handoff_id = response.json()["read"]["handoff_id"]
    assert read_handoffs.load(session, handoff_id) is not None
    session.commit()


_MARKER = "synthetic-sensitive-argument"


def _flush_error() -> IntegrityError:
    return IntegrityError(
        "INSERT INTO nextcloud_read_handoffs",
        {"arguments": _MARKER},
        Exception(f"Failing row contains ({_MARKER})"),
    )


def test_create_flush_error_drops_parameters_from_the_traceback() -> None:
    def fail_flush() -> None:
        raise _flush_error()

    stub = SimpleNamespace(add=lambda _row: None, flush=fail_flush)
    request = SimpleNamespace(
        id=1,
        company_id=1,
        requester_employee_id=1,
        requester_principal_id="synthetic-principal",
    )
    capability = SimpleNamespace(
        id=1,
        tool_contract_id="synthetic.read",
        tool_contract_version="1",
        hub_tool_name="synthetic.read",
        upstream_tool_name="synthetic_read",
        mapping_version="1",
    )

    with pytest.raises(TaskError) as caught:
        read_handoffs.create(
            stub,
            request=request,
            capability=capability,
            arguments={"path": _MARKER},
        )

    assert caught.value.reason_code == "task_guard_rejected"
    assert _MARKER not in "".join(traceback.format_exception(caught.value))


def test_submit_flush_error_is_masked_and_rolled_back(
    engine: Engine,
    session: Session,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    org = _world(session)
    issued = _token(session, org)

    def fail_insert(_mapper, _connection, _row) -> None:
        raise _flush_error()

    event.listen(NextcloudReadHandoff, "before_insert", fail_insert)
    try:
        with _client(engine) as client:
            response = _submit(
                client, issued, _read_body("read-flush", f"/{_MARKER}")
            )
    finally:
        event.remove(NextcloudReadHandoff, "before_insert", fail_insert)

    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "task_guard_rejected"
    assert _MARKER not in response.text
    assert _MARKER not in caplog.text
    assert _count(session, NextcloudReadHandoff) == 0
    assert _count(session, HubRequest) == 0


def test_claim_is_single_use_and_failure_closes_the_request(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-claim")).json()
        handoff_id = body["read"]["handoff_id"]
        actor = _actor(session, org)
        binding = _bind(session, org)
        claimed = read_handoffs.claim(
            session, handoff_id=handoff_id, actor=actor, binding=binding
        )
        session.commit()
        assert claimed.status == "CLAIMED"
        assert claimed.arguments == {"path": PATH}
        assert _stored_arguments(session, handoff_id) == {}
        with pytest.raises(PlanError) as second:
            read_handoffs.claim(
                session, handoff_id=handoff_id, actor=actor, binding=binding
            )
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
    binding = _bind(session, org)

    with pytest.raises(PlanError) as late:
        read_handoffs.claim(
            session,
            handoff_id=handoff_id,
            actor=actor,
            binding=binding,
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
        read_handoffs.claim(
            session, handoff_id=handoff_id, actor=actor, binding=binding
        )
    session.rollback()
    assert revoked.value.reason_code == "identity_unverified"


@pytest.mark.parametrize("change", ["missing", "revoked", "rebound", "reassigned"])
def test_claim_refuses_a_binding_that_changed_after_authentication(
    engine: Engine, session: Session, change: str  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    body = _submit(_client(engine), issued, _read_body("read-stale")).json()
    handoff_id = body["read"]["handoff_id"]
    actor = _actor(session, org)
    binding = _bind(session, org)
    row = session.get(EmployeeChannelBinding, binding.binding_id)
    if change == "revoked":
        row.status = "revoked"
    elif change == "rebound":
        row.verified_at = datetime.now(UTC) + timedelta(seconds=1)
    elif change == "reassigned":
        row.employee_id = org.admin.id
    session.commit()

    with pytest.raises(TaskError) as refused:
        read_handoffs.claim(
            session,
            handoff_id=handoff_id,
            actor=actor,
            binding=None if change == "missing" else binding,
        )
    session.rollback()

    assert refused.value.reason_code == "identity_unverified"
    assert read_handoffs.load(session, handoff_id).status == "PENDING"
    session.commit()


def test_release_rules_use_the_connector_identifiers() -> None:
    # The core module repeats these as literals to respect layer boundaries.
    assert read_release._POLICY_SET_ID == NEXTCLOUD_POLICY_SET_ID
    assert read_release._EXECUTION_MODE == connector.B2_EXECUTION_MODE
    assert read_release._CONNECTOR_ID == connector.B2_CONNECTOR_ID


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
        response = _submit(client, issued, _read_body("read-sweep"))
    assert response.status_code == 200, response.text
    body = response.json()
    later = datetime.now(UTC) + timedelta(seconds=read_handoffs.TTL_SECONDS + 1)
    swept = read_handoffs.expire_stale(session, company_id=org.company.id, now=later)
    session.commit()
    assert swept == 1
    assert _stored_arguments(session, body["read"]["handoff_id"]) == {}


def _await_cleared(session: Session, handoff_id: str) -> None:
    deadline = time.monotonic() + 10
    while _stored_arguments(session, handoff_id) != {}:
        assert time.monotonic() < deadline, "idle sweep did not clear arguments"
        time.sleep(0.05)


def test_idle_hub_clears_overdue_arguments(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 1)
    monkeypatch.setattr(hub_app, "_READ_SWEEP_SECONDS", 0.05)
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        body = _submit(client, issued, _read_body("read-idle")).json()
        handoff_id = body["read"]["handoff_id"]
        # No further request arrives.
        _await_cleared(session, handoff_id)

    status = session.scalar(
        select(NextcloudReadHandoff.status).where(
            NextcloudReadHandoff.handoff_id == handoff_id
        )
    )
    session.commit()
    assert status == "EXPIRED"


def test_hub_startup_clears_overdue_arguments_with_reads_off(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 1)
    org = _world(session)
    issued = _token(session, org)
    # Without the context manager no lifespan, and so no sweeper, runs.
    body = _submit(_client(engine), issued, _read_body("read-restart")).json()
    handoff_id = body["read"]["handoff_id"]
    time.sleep(1.1)
    assert _stored_arguments(session, handoff_id) == {"path": PATH}

    configure_nextcloud_relay(NextcloudRelayConfig())
    with _client(engine):
        _await_cleared(session, handoff_id)


def _lock_handoff_nowait(session: Session, handoff_id: str) -> None:
    """Fails at once if another transaction holds the handoff row."""
    session.execute(
        select(NextcloudReadHandoff.id)
        .where(NextcloudReadHandoff.handoff_id == handoff_id)
        .with_for_update(nowait=True)
    )


@pytest.mark.parametrize("operation", ["cancel", "settle"])
def test_request_row_is_locked_before_the_handoff(
    engine: Engine, session: Session, operation: str  # noqa: F811
) -> None:
    org = _world(session)
    issued = _token(session, org)
    client = _client(engine)
    body = _submit(client, issued, _read_body("read-order")).json()
    handoff_id = body["read"]["handoff_id"]
    if operation == "settle":
        read_handoffs.claim(
            session,
            handoff_id=handoff_id,
            actor=_actor(session, org),
            binding=_bind(session, org),
        )
        session.commit()

    def run() -> None:
        if operation == "cancel":
            response = client.post(
                f"/api/v1/requests/{body['request_id']}/cancel",
                headers={"Authorization": f"Bearer {issued.plaintext_token}"},
            )
            assert response.status_code == 200, response.text
            return
        with Session(engine) as db:
            read_handoffs.settle(
                db,
                handoff_id=handoff_id,
                status="FAILED",
                task_id=None,
                result=None,
                reason_code="upstream_timeout",
            )
            db.commit()

    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as replay:
        # Stands in for a replay, which holds the request row first.
        replay.execute(
            select(HubRequest.id)
            .where(HubRequest.request_id == body["request_id"])
            .with_for_update()
        )
        try:
            pending = pool.submit(run)
            with pytest.raises(FutureTimeoutError):
                pending.result(timeout=0.5)
            _lock_handoff_nowait(replay, handoff_id)
        finally:
            replay.commit()
        pending.result(timeout=10)


def test_replay_waiting_on_its_handoff_holds_no_other_handoff(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 1)
    org = _world(session)
    issued = _token(session, org)
    client = _client(engine)
    first = _submit(client, issued, _read_body("read-own")).json()
    other = _submit(client, issued, _read_body("read-other")).json()
    time.sleep(1.1)
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 300)

    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        Session(engine) as holder,
        Session(engine) as probe,
    ):
        _lock_handoff_nowait(holder, first["read"]["handoff_id"])
        try:
            pending = pool.submit(_submit, client, issued, _read_body("read-own"))
            with pytest.raises(FutureTimeoutError):
                pending.result(timeout=0.5)
            _lock_handoff_nowait(probe, other["read"]["handoff_id"])
            probe.rollback()
        finally:
            holder.commit()
        assert pending.result(timeout=10).json()["read"]["status"] == "PENDING"


def test_resubmit_waits_for_a_sweep_holding_the_expired_handoff(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 1)
    org = _world(session)
    issued = _token(session, org)
    client = _client(engine)
    first = _submit(client, issued, _read_body("read-race")).json()
    time.sleep(1.1)
    monkeypatch.setattr(read_handoffs, "TTL_SECONDS", 300)

    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as sweeper:
        assert read_handoffs.expire_stale(sweeper, company_id=None) == 1
        try:
            pending = pool.submit(_submit, client, issued, _read_body("read-race"))
            with pytest.raises(FutureTimeoutError):
                pending.result(timeout=0.5)
        finally:
            sweeper.commit()
        renewed = pending.result(timeout=10).json()

    assert renewed["read"]["status"] == "PENDING"
    assert renewed["read"]["handoff_id"] != first["read"]["handoff_id"]
