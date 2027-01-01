"""Hub-side Nextcloud online relay requests (#171).

Real catalog lifecycle, real Hub Opaque Tokens and the real Hub application
against the isolated test database.  No Nextcloud upstream, credential or B2
process is involved: the Hub must only plan and create the online handoff.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api import hub_service
from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.plans.models import HubRequest, OnlineHandoff
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    complete_relay_request,
    configure_nextcloud_relay,
    find_schema_violation,
    get_nextcloud_relay_config,
)
from app.tasks.models import Task
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.governance.helpers import Org, make_org
from app.tests.plans.p4_4_support import build_hub_actor

HUB_BASE = "http://127.0.0.1:8100"
RELAY_BASE = "https://relay.example.com"
WRITE_TOOL = "nextcloud.files.mkdir"
PREVIEW_TOOL = WRITE_TOOL + ".preview"
READ_TOOL = "nextcloud.files.list"
PATH = "/synthetic/target-dir"


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def session(engine: Engine, _schema: None) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine, expire_on_commit=False) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


@pytest.fixture(autouse=True)
def _relay_enabled() -> Iterator[None]:
    configure_nextcloud_relay(NextcloudRelayConfig(enabled=True, base_url=RELAY_BASE))
    try:
        yield
    finally:
        configure_nextcloud_relay(None)


def _publish_online_service(
    session: Session,
    org: Org,
    *,
    with_preview: bool = True,
    read_permissions: tuple[str, ...] = (),
) -> None:
    resolver = FakeResolver()
    admin_id = org.admin.id
    service = register_service(
        session,
        service_declaration(
            service_key="nc_hub_" + uuid.uuid4().hex[:8],
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
        ),
        actor_id=admin_id,
    )
    service = verify_service(session, service.id, actor_id=admin_id, resolver=resolver)
    service = publish_service(
        session,
        service.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    tools = [
        ("nextcloud.files.create", WRITE_TOOL, "files_mkdir", True),
        ("nextcloud.files.read", READ_TOOL, "files_list", False),
    ]
    if with_preview:
        tools.append(
            ("nextcloud.files.create.preview", PREVIEW_TOOL, "files_mkdir", False)
        )
    for contract_id, hub_name, upstream, writes in tools:
        capability = register_capability(
            session,
            service_id=service.id,
            tool_contract_id=contract_id,
            tool_contract_version="1.4.0",
            declaration=capability_declaration(
                input_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                    "additionalProperties": False,
                },
                request_template={"method": "POST", "path": "/files"},
                risk={
                    "level": "medium" if writes else "low",
                    "side_effects": ["write" if writes else "read_only"],
                },
                confirmation_policy="confirm" if writes else "none",
                required_permissions=(
                    list(read_permissions) if upstream == "files_list" else []
                ),
                hooks={
                    "idempotency": {"strategy": "key_fields", "fields": ["path"]},
                    "reconciliation": {"strategy": "record_lookup"},
                    "verification": {"strategy": "response_schema"},
                },
                tool_mapping={
                    "hub_tool_name": hub_name,
                    "upstream_tool_name": upstream,
                    "mapping_version": "1.0.0",
                },
            ),
            actor_id=admin_id,
        )
        capability = verify_capability(
            session, capability.id, actor_id=admin_id, resolver=resolver
        )
        publish_capability(
            session,
            capability.id,
            approver_employee_id=admin_id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )


def _world(
    session: Session,
    *,
    with_preview: bool = True,
    read_permissions: tuple[str, ...] = (),
) -> Org:
    org = make_org(session)
    _publish_online_service(
        session, org, with_preview=with_preview, read_permissions=read_permissions
    )
    session.commit()
    return org


def _token(
    session: Session,
    org: Org,
    *,
    employee_id: int | None = None,
    scopes: tuple[str, ...] = ("hub.read", "hub.write"),
) -> Any:
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id if employee_id is None else employee_id,
        scopes=scopes,
        ttl=3600,
    )
    session.commit()
    return issued


def _client(engine: Engine) -> TestClient:
    app = create_hub_app(
        session_factory=sessionmaker(bind=engine, expire_on_commit=False),
        security_config=load_entry_security_config("hub", env={}),
    )
    return TestClient(app, base_url=HUB_BASE, follow_redirects=False)


def _auth(issued: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {issued.plaintext_token}"}


def _body(key: str, *, tool: str = WRITE_TOOL, **payload: Any) -> dict[str, Any]:
    return {
        "idempotency_key": key,
        "hub_tool_name": tool,
        "payload": {"path": PATH, **payload},
    }


def _submit(client: TestClient, issued: Any, body: dict[str, Any]) -> Any:
    return client.post("/api/v1/requests", json=body, headers=_auth(issued))


def _get(client: TestClient, issued: Any, request_id: str) -> Any:
    return client.get(f"/api/v1/requests/{request_id}", headers=_auth(issued))


def _count(session: Session, model: Any) -> int:
    value = int(session.scalar(select(func.count()).select_from(model)) or 0)
    session.commit()
    return value


def _stored_request(session: Session, request_id: str) -> HubRequest:
    row = session.scalar(
        select(HubRequest)
        .where(HubRequest.request_id == request_id)
        .execution_options(populate_existing=True)
    )
    assert row is not None
    session.commit()
    return row


def test_submit_creates_plan_and_handoff_without_executing(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        response = _submit(client, issued, _body("nc-submit"))
        assert response.status_code == 200, response.text
        body = response.json()
        queried = _get(client, issued, body["request_id"])

    assert body["replayed"] is False
    assert body["status"] == "in_progress"
    assert [step["call_role"] for step in body["steps"]] == [
        "preview",
        "primary_write",
    ]
    assert {step["action_id"] for step in body["steps"]} == {"files_mkdir"}
    assert all("task_id" not in step for step in body["steps"])
    [relay] = body["relays"]
    assert relay["status"] == "PENDING"
    assert relay["url"] == (
        f"{RELAY_BASE}/aweb/nextcloud/handoffs/{relay['handoff_id']}"
    )
    assert body["direct_access_bypass_possible"] is True

    assert queried.status_code == 200, queried.text
    assert queried.json()["relays"] == body["relays"]
    assert _count(session, OnlineHandoff) == 1
    assert _count(session, Task) == 0

    stored = _stored_request(session, body["request_id"])
    assert stored.source_token_id == issued.token_id
    marker = stored.normalized_input["nextcloud_relay"]
    assert marker["hub_tool_name"] == WRITE_TOOL
    assert marker["upstream_tool_name"] == "files_mkdir"
    assert issued.plaintext_token not in str(stored.normalized_input)


def test_replay_is_idempotent_and_keeps_original_authorization(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    first_token = _token(session, org)
    second_token = _token(session, org)
    with _client(engine) as client:
        first = _submit(client, first_token, _body("nc-idem")).json()
        same_key = _submit(client, second_token, _body("nc-idem"))
        same_content = _submit(client, first_token, _body("nc-idem-other-key"))
        conflict_body = _body("nc-idem")
        conflict_body["payload"] = {"path": "/synthetic/another-dir"}
        conflict = _submit(client, first_token, conflict_body)

    for replay in (same_key, same_content):
        assert replay.status_code == 200, replay.text
        assert replay.json()["replayed"] is True
        assert replay.json()["request_id"] == first["request_id"]
        assert replay.json()["relays"] == first["relays"]
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"]["code"] == "request_idempotency_conflict"
    assert _count(session, HubRequest) == 1
    assert _count(session, OnlineHandoff) == 1
    stored = _stored_request(session, first["request_id"])
    assert stored.source_token_id == first_token.token_id


def test_revoked_origin_token_withholds_the_link(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    origin = _token(session, org)
    later = _token(session, org)
    with _client(engine) as client:
        first = _submit(client, origin, _body("nc-revoke")).json()
        revoke_token(
            session,
            principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
            token_id=origin.token_id,
            reason="test_revocation",
        )
        session.commit()
        with_revoked = _get(client, origin, first["request_id"])
        with_later = _get(client, later, first["request_id"])
        replay = _submit(client, later, _body("nc-revoke"))

    assert with_revoked.status_code == 401, with_revoked.text
    for response in (with_later, replay):
        assert response.status_code == 200, response.text
        [relay] = response.json()["relays"]
        assert "url" not in relay
        assert relay["reason_code"]


def test_write_requires_write_scope(engine: Engine, session: Session) -> None:
    org = _world(session)
    read_only = _token(session, org, scopes=("hub.read",))
    with _client(engine) as client:
        response = _submit(client, read_only, _body("nc-scope"))

    assert response.status_code == 403, response.text
    assert _count(session, HubRequest) == 0
    assert _count(session, OnlineHandoff) == 0


def test_other_company_and_other_employee_are_refused(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    other = make_org(session)
    session.commit()
    owner = _token(session, org)
    peer = _token(session, org, employee_id=org.manager.id)
    foreign = _token(session, other)
    with _client(engine) as client:
        first = _submit(client, owner, _body("nc-isolation")).json()
        peer_view = _get(client, peer, first["request_id"])
        foreign_view = _get(client, foreign, first["request_id"])
        foreign_submit = _submit(client, foreign, _body("nc-isolation-foreign"))

    assert peer_view.status_code == 403, peer_view.text
    assert foreign_view.status_code == 404, foreign_view.text
    assert foreign_submit.status_code == 404, foreign_submit.text
    handoff_id = first["relays"][0]["handoff_id"]
    for response in (peer_view, foreign_view, foreign_submit):
        assert handoff_id not in response.text
    assert _count(session, HubRequest) == 1


def test_switch_off_refuses_and_persists_nothing(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    issued = _token(session, org)
    configure_nextcloud_relay(NextcloudRelayConfig())
    with _client(engine) as client:
        response = _submit(client, issued, _body("nc-off"))

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "driver_not_supported"
    assert _count(session, HubRequest) == 0
    assert _count(session, OnlineHandoff) == 0


@pytest.mark.parametrize(
    ("change", "status", "code"),
    [
        ({"payload": {"path": PATH, "relay_url": RELAY_BASE}}, 400, "invalid_request"),
        ({"payload": {"path": PATH, "handoff_id": "hof_x"}}, 400, "invalid_request"),
        ({"payload": {"path": PATH, "confirm": True}}, 400, "invalid_request"),
        ({"payload": {"path": PATH, "plan_state": "x"}}, 400, "invalid_request"),
        ({"payload": {"path": " "}}, 422, "invalid_request"),
        ({"operation_key": "caller-key"}, 422, "invalid_request"),
        ({"relay_url": RELAY_BASE}, 422, "validation_error"),
        ({"hub_tool_name": READ_TOOL}, 409, "nextcloud_relay_unsupported"),
    ],
)
def test_refused_submissions_persist_nothing(
    engine: Engine,
    session: Session,
    change: dict[str, Any],
    status: int,
    code: str,
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        response = _submit(client, issued, {**_body("nc-refused"), **change})

    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code
    assert _count(session, HubRequest) == 0
    assert _count(session, OnlineHandoff) == 0


def test_write_without_published_preview_is_refused(
    engine: Engine, session: Session
) -> None:
    org = _world(session, with_preview=False)
    issued = _token(session, org)
    with _client(engine) as client:
        response = _submit(client, issued, _body("nc-no-preview"))

    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "nextcloud_relay_unsupported"
    assert _count(session, HubRequest) == 0


def test_explicit_plan_gets_the_same_handoff(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    issued = _token(session, org)
    plan = {
        "proposed_steps": [
            {
                "step_id": "preview",
                "action_id": PREVIEW_TOOL,
                "depends_on": [],
                "arguments": {"path": PATH},
            },
            {
                "step_id": "write",
                "action_id": WRITE_TOOL,
                "depends_on": ["preview"],
                "arguments": {"path": PATH},
            },
        ]
    }
    with _client(engine) as client:
        body = {"idempotency_key": "nc-plan", "plan": plan}
        first = _submit(client, issued, body)
        replay = _submit(client, issued, body)

    assert first.status_code == 200, first.text
    assert replay.status_code == 200, replay.text
    assert first.json()["relays"][0]["status"] == "PENDING"
    assert replay.json()["relays"] == first.json()["relays"]
    assert _count(session, OnlineHandoff) == 1
    stored = _stored_request(session, first.json()["request_id"])
    assert stored.normalized_input["nextcloud_relay"] == {"origin": "plan"}


def test_cancel_closes_the_handoff(engine: Engine, session: Session) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        first = _submit(client, issued, _body("nc-cancel")).json()
        cancelled = client.post(
            f"/api/v1/requests/{first['request_id']}/cancel", headers=_auth(issued)
        )
        queried = _get(client, issued, first["request_id"])

    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["cancelled"] is True
    assert cancelled.json()["pending_reconciliation"] == []
    assert queried.json()["status"] == "cancelled"
    [relay] = queried.json()["relays"]
    assert relay["status"] == "CANCELLED"
    assert "url" not in relay


def test_expired_handoff_is_renewed_only_by_resubmission(session: Session) -> None:
    org = _world(session)
    now = datetime.now(UTC)
    actor, _token_id = build_hub_actor(
        session, org=org, employee_id=org.employee.id, now=now
    )
    session.commit()

    def _service_submit(at: datetime) -> dict[str, Any]:
        view = hub_service.submit_request(
            session, actor=actor, body=_body("nc-expiry"), source="hub_api", now=at
        )
        session.commit()
        return view

    first = _service_submit(now)
    later = now + timedelta(seconds=301)
    queried = hub_service.get_request(
        session, actor=actor, request_id=first["request_id"], now=later
    )
    session.commit()
    [expired] = queried["relays"]
    assert expired["status"] == "EXPIRED"
    assert "url" not in expired
    assert _count(session, OnlineHandoff) == 1

    [renewed] = _service_submit(later)["relays"]
    assert renewed["status"] == "PENDING"
    assert renewed["handoff_id"] != expired["handoff_id"]
    assert _count(session, OnlineHandoff) == 2


@pytest.mark.parametrize(
    "base_url",
    [
        None,
        "http://relay.example.com",
        "https://" + "@".join(("user", "relay.example.com")),
        "https://relay.example.com/?next=x",
        "https://relay.example.com/#x",
    ],
)
def test_enabled_config_rejects_unsafe_base_url(base_url: str | None) -> None:
    with pytest.raises(ValueError):
        NextcloudRelayConfig(enabled=True, base_url=base_url)


def test_relay_is_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED", raising=False)
    monkeypatch.delenv("AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL", raising=False)
    configure_nextcloud_relay(None)

    assert get_nextcloud_relay_config().enabled is False


def _step(
    step_id: str, tool: str, *depends_on: str, **arguments: Any
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "action_id": tool,
        "depends_on": list(depends_on),
        "arguments": arguments or {"path": PATH},
    }


def _assert_nothing_persisted(session: Session) -> None:
    for model in (HubRequest, OnlineHandoff, Task):
        assert _count(session, model) == 0


@pytest.mark.parametrize(
    "steps",
    [
        [_step("read", READ_TOOL)],
        [_step("write", WRITE_TOOL)],
        [_step("preview", PREVIEW_TOOL)],
        [
            _step("preview", PREVIEW_TOOL),
            _step("write", WRITE_TOOL, "preview"),
            _step("read", READ_TOOL, "write"),
        ],
    ],
    ids=["read_only", "lone_write", "lone_preview", "readback"],
)
def test_explicit_plan_that_could_never_finish_is_refused(
    engine: Engine, session: Session, steps: list[dict[str, Any]]
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        response = _submit(
            client,
            issued,
            {"idempotency_key": "nc-stuck", "plan": {"proposed_steps": steps}},
        )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "nextcloud_plan_unsupported"
    _assert_nothing_persisted(session)


def test_explicit_online_plan_is_refused_while_switched_off(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    issued = _token(session, org)
    configure_nextcloud_relay(NextcloudRelayConfig())
    steps = [_step("preview", PREVIEW_TOOL), _step("write", WRITE_TOOL, "preview")]
    with _client(engine) as client:
        response = _submit(
            client,
            issued,
            {"idempotency_key": "nc-plan-off", "plan": {"proposed_steps": steps}},
        )

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "driver_not_supported"
    _assert_nothing_persisted(session)


@pytest.mark.parametrize(
    "payload",
    [{}, {"path": 7}, {"path": PATH, "unexpected": "x"}],
    ids=["missing", "wrong_type", "unknown_field"],
)
@pytest.mark.parametrize("explicit_plan", [False, True])
def test_arguments_outside_the_input_schema_are_refused(
    engine: Engine,
    session: Session,
    payload: dict[str, Any],
    explicit_plan: bool,
) -> None:
    org = _world(session)
    issued = _token(session, org)
    body: dict[str, Any] = {"idempotency_key": "nc-schema"}
    if explicit_plan:
        preview = {**_step("preview", PREVIEW_TOOL), "arguments": payload}
        write = {**_step("write", WRITE_TOOL, "preview"), "arguments": payload}
        body["plan"] = {"proposed_steps": [preview, write]}
    else:
        body.update(hub_tool_name=WRITE_TOOL, payload=payload)
    with _client(engine) as client:
        response = _submit(client, issued, body)

    # An explicit plan with no arguments may be refused by the proposal parser.
    assert response.status_code in {400, 422}, response.text
    _assert_nothing_persisted(session)


def test_relay_needs_read_and_write_scope(engine: Engine, session: Session) -> None:
    org = _world(session)
    write_only = _token(session, org, scopes=("hub.write",))
    with _client(engine) as client:
        response = _submit(client, write_only, _body("nc-write-only"))

    assert response.status_code == 403, response.text
    _assert_nothing_persisted(session)


def test_completion_callback_ignores_unfinished_relays(
    engine: Engine, session: Session
) -> None:
    org = _world(session)
    issued = _token(session, org)
    with _client(engine) as client:
        first = _submit(client, issued, _body("nc-pending")).json()
    [relay] = first["relays"]

    for handoff_id in (relay["handoff_id"], "hof_unknown"):
        assert complete_relay_request(session, handoff_id=handoff_id) is False
        session.commit()

    assert _stored_request(session, first["request_id"]).status == "in_progress"


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ({"count": 2, "tags": ["a"]}, True),
        ({"count": True}, False),
        ({"count": 0}, False),
        ({"count": 2, "tags": [1]}, False),
        ({"count": 2, "mode": "c"}, False),
        ({"count": 2, "other": 1}, False),
    ],
)
def test_schema_check_covers_catalog_keywords(
    value: dict[str, Any], valid: bool
) -> None:
    schema = {
        "type": "object",
        "properties": {
            "count": {"type": "integer", "minimum": 1},
            "tags": {"type": "array", "items": {"type": "string"}},
            "mode": {"type": "string", "enum": ["a", "b"]},
        },
        "required": ["count"],
        "additionalProperties": False,
    }

    assert (find_schema_violation(value, schema) is None) is valid
