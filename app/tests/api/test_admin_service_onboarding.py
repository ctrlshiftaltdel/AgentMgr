"""Admin onboarding acceptance for the built-in ``catalog.read`` service (Issue #219).

Every transition goes through the real HTTP surfaces: admin session login,
onboarding POST, lifecycle and policy publication routes, then Hub Opaque Token
discovery and execution over REST and MCP. Nothing is published by calling the
catalog or governance services directly.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import threading
from types import SimpleNamespace
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api import admin_services
from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog import onboarding
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.errors import PolicyError
from app.governance.models import GovernancePolicyVersion
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeRole, Role
from app.tasks.models import Task
from app.tests.api.conftest import TEST_TOKEN, TOKEN_ENV
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy

ONBOARD_URL = "/admin/services/onboard/catalog-read"
ADMIN_BASE = "http://127.0.0.1:8000"
HUB_BASE = "https://hub.example.test"
SERVICE_KEY = "core_internal_query"
CONTRACT_ID = "core.catalog_read"
CONTRACT_VERSION = "1.0.0"
TOOL_NAME = "core.catalog.read"
COUNTS = {"service_count": 1, "capability_count": 1}
SENTINEL = "sentinel-internal-failure-detail"

REGISTERED_AUDITS = (
    "dispatch.service.registered",
    "dispatch.capability.registered",
    "governance.policy.draft_created",
    "governance.policy.onboarding_draft_created",
)
PUBLISHED_AUDITS = (
    "dispatch.service.published",
    "dispatch.capability.published",
    "governance.policy.published",
)


@dataclass(frozen=True)
class OnboardingWorld:
    company_id: int
    company_name: str
    admin_id: int
    admin_no: str
    member_no: str
    member_token: str
    other_company_id: int
    other_admin_id: int
    other_admin_no: str
    other_token: str


@pytest.fixture()
def world(engine: Engine) -> Iterator[OnboardingWorld]:
    """Two organizations and an empty service catalog."""

    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as session:
        org = make_org(session)
        other = Company(name="Onboarding Other Org")
        session.add(other)
        session.flush()
        other_admin = Employee(
            company_id=other.id, employee_no="ONB-OTHER-ADMIN", status="active"
        )
        session.add(other_admin)
        session.flush()
        sysadmin = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin is not None
        session.add(EmployeeRole(employee_id=other_admin.id, role_id=sysadmin.id))
        session.flush()

        def _token(admin: Employee, employee: Employee) -> str:
            return issue_token(
                session,
                principal=Principal(employee_id=admin.id, company_id=admin.company_id),
                employee_id=employee.id,
                scopes=("hub.read", "hub.write"),
                ttl=3600,
            ).plaintext_token

        built = OnboardingWorld(
            company_id=org.company.id,
            company_name=org.company.name,
            admin_id=org.admin.id,
            admin_no=org.admin.employee_no,
            member_no=org.employee.employee_no,
            member_token=_token(org.admin, org.employee),
            other_company_id=other.id,
            other_admin_id=other_admin.id,
            other_admin_no=other_admin.employee_no,
            other_token=_token(other_admin, other_admin),
        )
        session.commit()
    try:
        yield built
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)


@pytest.fixture()
def admin_app(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv(TOKEN_ENV, TEST_TOKEN)
    from app.api.app import create_app

    return create_app()


@pytest.fixture()
def admin_login(admin_app: FastAPI) -> Iterator[Callable[[str], TestClient]]:
    """Return a factory producing one signed-in browser per employee number."""

    clients: list[TestClient] = []

    def _login(employee_no: str) -> TestClient:
        client = TestClient(
            admin_app,
            base_url=ADMIN_BASE,
            follow_redirects=False,
            raise_server_exceptions=False,
        )
        clients.append(client)
        response = client.post(
            "/admin/login", data={"token": TEST_TOKEN, "employee_no": employee_no}
        )
        assert response.status_code == 303, response.text
        return client

    yield _login
    for client in clients:
        client.close()


@pytest.fixture()
def hub(engine: Engine) -> Iterator[TestClient]:
    config = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_BASE,
        },
    )
    app = create_hub_app(
        session_factory=sessionmaker(bind=engine, expire_on_commit=False),
        security_config=config,
    )
    with TestClient(app, base_url=HUB_BASE) as client:
        yield client


# --- helpers ------------------------------------------------------------------


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _discovered(hub: TestClient, token: str) -> tuple[list[str], list[str]]:
    """Return REST discovery and assert that MCP discovery agrees with it."""

    services = hub.get("/api/v1/services", headers=_bearer(token))
    capabilities = hub.get("/api/v1/capabilities", headers=_bearer(token))
    assert services.status_code == 200, services.text
    assert capabilities.status_code == 200, capabilities.text
    keys = [row["service_key"] for row in services.json()["services"]]
    names = [row["hub_tool_name"] for row in capabilities.json()["capabilities"]]
    mcp_services = _mcp(hub, token, "hub.services.list", {})["services"]
    mcp_caps = _mcp(hub, token, "hub.capabilities.search", {})["capabilities"]
    assert [row["service_key"] for row in mcp_services] == keys
    assert [row["hub_tool_name"] for row in mcp_caps] == names
    return keys, names


def _mcp(
    hub: TestClient, token: str, tool: str, arguments: dict[str, Any]
) -> dict[str, Any]:
    response = hub.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
        headers={**_bearer(token), "Accept": "application/json, text/event-stream"},
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert not result.get("isError", False), result
    return json.loads(result["content"][0]["text"])


def _submit(hub: TestClient, token: str, key: str) -> Any:
    return hub.post(
        "/api/v1/requests",
        json={"idempotency_key": key, "payload": {}, "hub_tool_name": TOOL_NAME},
        headers=_bearer(token),
    )


def _execute(hub: TestClient, token: str, task_id: str) -> Any:
    return hub.post(f"/api/v1/tasks/{task_id}/execute", headers=_bearer(token))


def _catalog_snapshot(engine: Engine) -> dict[str, Any]:
    """Comparable view of everything onboarding and publication may change."""

    with Session(engine) as session:
        return {
            "services": [
                (row.id, row.service_key, row.lifecycle_status, row.contract_hash)
                for row in session.scalars(
                    select(DispatchService).order_by(DispatchService.id)
                )
            ],
            "capabilities": [
                (
                    row.id,
                    row.tool_contract_id,
                    row.tool_contract_version,
                    row.lifecycle_status,
                    row.tool_contract_hash,
                )
                for row in session.scalars(
                    select(DispatchCapability).order_by(DispatchCapability.id)
                )
            ],
            "service_companies": sorted(
                (row.service_id, row.company_id)
                for row in session.scalars(select(DispatchServiceCompany))
            ),
            "capability_companies": sorted(
                (row.capability_id, row.company_id)
                for row in session.scalars(select(DispatchCapabilityCompany))
            ),
            "policies": [
                (row.id, row.company_id, row.status, row.content_hash)
                for row in session.scalars(
                    select(GovernancePolicyVersion).order_by(GovernancePolicyVersion.id)
                )
            ],
        }


def _assert_empty_catalog(engine: Engine) -> None:
    snapshot = _catalog_snapshot(engine)
    assert all(not rows for rows in snapshot.values()), snapshot
    for action in (*REGISTERED_AUDITS, *PUBLISHED_AUDITS):
        assert _audits(engine, action) == [], action


def _audits(engine: Engine, action: str) -> list[AuditEvent]:
    with Session(engine, expire_on_commit=False) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == action)
                .order_by(AuditEvent.id)
            )
        )


def _service(engine: Engine) -> DispatchService:
    with Session(engine, expire_on_commit=False) as session:
        return session.scalars(select(DispatchService)).one()


def _capability(engine: Engine) -> DispatchCapability:
    with Session(engine, expire_on_commit=False) as session:
        return session.scalars(select(DispatchCapability)).one()


def _policy(engine: Engine) -> GovernancePolicyVersion:
    with Session(engine, expire_on_commit=False) as session:
        return session.scalars(select(GovernancePolicyVersion)).one()


def _assert_no_secrets(body: str, world: OnboardingWorld, client: TestClient) -> None:
    secrets = [TEST_TOKEN, world.member_token, world.other_token, SENTINEL]
    secrets.extend(value for value in client.cookies.values() if value)
    # Index only: a failing assertion must not print the secret itself.
    for index, secret in enumerate(secrets):
        assert secret not in body, f"secret #{index} exposed"


def _onboard(client: TestClient, engine: Engine, *, notice: str = "onboarded") -> None:
    response = client.post(ONBOARD_URL)
    assert response.status_code == 303, response.text
    service_id = _service(engine).id
    assert response.headers["location"] == (
        f"/admin/services/{service_id}?notice={notice}"
    )


def _service_action(
    client: TestClient, engine: Engine, action: str, **data: str
) -> Any:
    return client.post(f"/admin/services/{_service(engine).id}/{action}", data=data)


def _capability_action(
    client: TestClient, engine: Engine, action: str, **data: str
) -> Any:
    capability = _capability(engine)
    return client.post(
        f"/admin/services/{capability.service_id}/capabilities/{capability.id}/{action}",
        data=data,
    )


def _publish_catalog(client: TestClient, engine: Engine) -> None:
    for response in (
        _service_action(client, engine, "verify"),
        _capability_action(client, engine, "verify"),
        _service_action(
            client,
            engine,
            "publish",
            expected_contract_hash=_service(engine).contract_hash,
        ),
        _capability_action(
            client,
            engine,
            "publish",
            expected_contract_hash=_capability(engine).tool_contract_hash,
        ),
    ):
        assert response.status_code == 303, response.text


def _publish_policy(client: TestClient, engine: Engine) -> None:
    response = client.post(
        f"/admin/governance-console/policies/{_policy(engine).id}/publish"
    )
    assert response.status_code == 303, response.text


# --- registration, visibility and publication ---------------------------------


def test_onboarding_registers_drafts_only_and_stays_invisible(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    empty_page = admin.get("/admin/services")
    assert empty_page.status_code == 200, empty_page.text
    assert ONBOARD_URL in empty_page.text
    _assert_empty_catalog(engine)  # viewing the guide writes nothing

    _onboard(admin, engine)

    service = _service(engine)
    capability = _capability(engine)
    assert (service.service_key, service.lifecycle_status) == (
        SERVICE_KEY,
        "REGISTERED",
    )
    assert capability.service_id == service.id
    assert capability.tool_contract_id == CONTRACT_ID
    assert capability.tool_contract_version == CONTRACT_VERSION
    assert capability.lifecycle_status == "REGISTERED"
    policy = _policy(engine)
    assert (policy.company_id, policy.status) == (world.company_id, "draft")
    snapshot = _catalog_snapshot(engine)
    assert snapshot["service_companies"] == []
    assert snapshot["capability_companies"] == []

    for action in REGISTERED_AUDITS:
        events = _audits(engine, action)
        assert [event.actor_id for event in events] == [world.admin_id], action
    for action in PUBLISHED_AUDITS:
        assert _audits(engine, action) == [], action

    assert _discovered(hub, world.member_token) == ([], [])
    refused = _submit(hub, world.member_token, "onb-unpublished")
    assert refused.status_code == 404, refused.text
    assert refused.json()["error"]["code"] == "not_found"

    detail = admin.get(f"/admin/services/{service.id}")
    assert detail.status_code == 200, detail.text
    _assert_no_secrets(detail.text, world, admin)


def test_explicit_publication_then_hub_discovery_and_execution(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)

    # The whole read-only acceptance runs without hub.write.
    with Session(engine) as session:
        member = session.scalars(
            select(Employee).where(
                Employee.company_id == world.company_id,
                Employee.employee_no == world.member_no,
            )
        ).one()
        issued = issue_token(
            session,
            principal=Principal(
                employee_id=world.admin_id, company_id=world.company_id
            ),
            employee_id=member.id,
            scopes=("hub.read",),
            ttl=3600,
        )
        session.commit()
    assert issued.scopes == ("hub.read",)
    token = issued.plaintext_token

    # Capability publication cannot skip verification or the service gate.
    early = _capability_action(admin, engine, "publish")
    assert early.status_code == 409, early.text
    assert _capability(engine).lifecycle_status == "REGISTERED"

    assert _service_action(admin, engine, "verify").status_code == 303
    assert _capability_action(admin, engine, "verify").status_code == 303
    assert _discovered(hub, token) == ([], [])

    stale = _service_action(
        admin, engine, "publish", expected_contract_hash="sha256:" + "0" * 64
    )
    assert stale.status_code == 409, stale.text
    assert _service(engine).lifecycle_status == "VERIFIED"

    assert _service_action(admin, engine, "publish").status_code == 303
    assert _discovered(hub, token)[1] == []
    assert _capability_action(admin, engine, "publish").status_code == 303
    assert _policy(engine).status == "draft"  # catalog publication leaves it alone
    _publish_policy(admin, engine)

    assert _discovered(hub, token) == ([SERVICE_KEY], [TOOL_NAME])
    assert _discovered(hub, world.other_token) == ([], [])

    submitted = _submit(hub, token, "onb-rest")
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "queued"
    task_id = submitted.json()["task_id"]
    executed = _execute(hub, token, task_id)
    assert executed.status_code == 200, executed.text
    assert executed.json()["state"] == "succeeded"
    assert executed.json()["result"]["adapter_output"] == COUNTS
    fetched = _mcp(hub, token, "hub.results.get", {"task_id": task_id})
    assert fetched["result"]["adapter_output"] == COUNTS
    assert token not in json.dumps(fetched)

    via_mcp = _mcp(
        hub,
        token,
        "hub.requests.submit",
        {"idempotency_key": "onb-mcp", "payload": {}, "hub_tool_name": TOOL_NAME},
    )
    assert via_mcp["state"] == "queued"
    ran = _mcp(hub, token, "hub.tasks.execute", {"task_id": via_mcp["task_id"]})
    assert ran["state"] == "succeeded"
    assert ran["result"]["adapter_output"] == COUNTS
    mcp_fetched = _mcp(hub, token, "hub.results.get", {"task_id": via_mcp["task_id"]})
    assert mcp_fetched["state"] == "succeeded"
    assert mcp_fetched["result"]["adapter_output"] == COUNTS
    assert token not in json.dumps(mcp_fetched)

    for action in (
        "dispatch.service.verified",
        "dispatch.capability.verified",
        *PUBLISHED_AUDITS,
    ):
        events = _audits(engine, action)
        assert [event.actor_id for event in events] == [world.admin_id], action


def test_published_catalog_with_draft_policy_does_not_execute(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)

    submitted = _submit(hub, world.member_token, "onb-no-policy")
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "denied"
    refused = _execute(hub, world.member_token, submitted.json()["task_id"])
    assert refused.status_code == 409, refused.text
    with Session(engine) as session:
        task = session.scalars(select(Task)).one()
        assert (task.state, task.attempt) == ("denied", 0)
    assert _policy(engine).status == "draft"


def test_stale_policy_draft_is_refused_and_redraft_keeps_existing_rules(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    stale_id = _policy(engine).id

    # Setup only: another policy gets published after the draft was generated.
    with Session(engine) as session:
        baseline_id = publish_policy(
            session,
            SimpleNamespace(admin=session.get(Employee, world.admin_id)),
            policy_set_id=DEFAULT_POLICY_SET_ID,
            version="1.0.1",
            hard_denies=[],
            rules=[
                {
                    "rule_id": "existing_rule",
                    "capability": "demo.read@1.0.0",
                    "effect": "allow",
                    "reason_code": "policy_allowed",
                    "allowed_scope_types": ["self"],
                }
            ],
        ).row.id
        session.commit()
    before = _catalog_snapshot(engine)

    refused = admin.post(f"/admin/governance-console/policies/{stale_id}/publish")
    assert refused.status_code == 409, refused.text
    assert _catalog_snapshot(engine) == before

    _onboard(admin, engine)  # only the policy draft is missing now
    with Session(engine) as session:
        fresh = session.scalars(
            select(GovernancePolicyVersion).where(
                GovernancePolicyVersion.status == "draft",
                GovernancePolicyVersion.supersedes_id == baseline_id,
            )
        ).one()
        fresh_id = fresh.id
    published = admin.post(f"/admin/governance-console/policies/{fresh_id}/publish")
    assert published.status_code == 303, published.text

    with Session(engine) as session:
        row = session.scalars(
            select(GovernancePolicyVersion).where(
                GovernancePolicyVersion.status == "published"
            )
        ).one()
        assert row.id == fresh_id
        assert [rule["rule_id"] for rule in row.document["rules"]] == [
            "existing_rule",
            "catalog_read_internal",
        ]
    submitted = _submit(hub, world.member_token, "onb-redrafted")
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "queued"


@pytest.mark.parametrize("target", ["service", "capability"])
def test_suspension_hides_and_blocks_queued_execution(
    target: str,
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    _publish_policy(admin, engine)
    token = world.member_token
    queued = _submit(hub, token, "onb-before-suspend")
    assert queued.status_code == 200, queued.text
    assert queued.json()["state"] == "queued"
    task_id = queued.json()["task_id"]

    act = _service_action if target == "service" else _capability_action
    assert act(admin, engine, "suspend").status_code == 303

    assert _discovered(hub, token)[1] == []
    for refused in (
        _execute(hub, token, task_id),
        _submit(hub, token, "onb-after-suspend"),
    ):
        assert refused.status_code == 404, refused.text
        assert refused.json()["error"]["code"] == "not_found"
    with Session(engine) as session:
        task = session.scalars(select(Task)).one()
        assert (task.state, task.attempt) == ("queued", 0)

    # Onboarding again must neither resume nor write anything.
    before = _catalog_snapshot(engine)
    again = admin.post(ONBOARD_URL)
    assert again.status_code == 409, again.text
    assert _catalog_snapshot(engine) == before
    assert len(_audits(engine, f"dispatch.{target}.suspended")) == 1


@pytest.mark.parametrize("target", ["service", "capability"])
def test_removed_entry_cannot_be_onboarded_again(
    target: str,
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    act = _service_action if target == "service" else _capability_action
    assert act(admin, engine, "remove").status_code == 303
    before = _catalog_snapshot(engine)

    response = admin.post(ONBOARD_URL)

    assert response.status_code == 409, response.text
    assert _catalog_snapshot(engine) == before
    assert _discovered(hub, world.member_token)[1] == []


# --- duplicate submission -----------------------------------------------------


def test_repeated_onboarding_is_a_no_op(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    for published in (False, True):
        if published:
            _publish_catalog(admin, engine)
            _publish_policy(admin, engine)
        before = _catalog_snapshot(engine)
        _onboard(admin, engine, notice="onboard_exists")
        assert _catalog_snapshot(engine) == before
        for action in REGISTERED_AUDITS:
            assert len(_audits(engine, action)) == 1, action


def test_concurrent_onboarding_creates_one_set_of_records(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
) -> None:
    browsers = [admin_login(world.admin_no), admin_login(world.admin_no)]
    barrier = threading.Barrier(len(browsers))

    def _post(client: TestClient) -> Any:
        barrier.wait(timeout=10)
        return client.post(ONBOARD_URL)

    with ThreadPoolExecutor(max_workers=len(browsers)) as pool:
        responses = list(pool.map(_post, browsers, timeout=60))

    assert [response.status_code for response in responses] == [303, 303]
    notices = sorted(r.headers["location"].split("notice=")[1] for r in responses)
    assert notices == ["onboard_exists", "onboarded"]
    snapshot = _catalog_snapshot(engine)
    for name in ("services", "capabilities", "policies"):
        assert len(snapshot[name]) == 1, name
    for action in REGISTERED_AUDITS:
        assert len(_audits(engine, action)) == 1, action


# --- authorization, input and organization isolation --------------------------


def test_onboarding_requires_signed_in_identity_manager(
    engine: Engine,
    world: OnboardingWorld,
    admin_app: FastAPI,
    admin_login: Callable[[str], TestClient],
) -> None:
    with TestClient(admin_app, base_url=ADMIN_BASE, follow_redirects=False) as anon:
        # A Hub token is not an admin session.
        for headers in ({}, _bearer(world.member_token)):
            response = anon.post(ONBOARD_URL, headers=headers)
            assert response.status_code == 303, response.text
            assert response.headers["location"].startswith("/admin/login")

    member = admin_login(world.member_no)
    forbidden = member.post(ONBOARD_URL)
    assert forbidden.status_code == 403, forbidden.text
    _assert_no_secrets(forbidden.text, world, member)
    denials = _audits(engine, "admin.deny")
    assert len(denials) == 1
    assert denials[0].details["attempted_action"] == "onboard"
    _assert_empty_catalog(engine)


def test_role_revoked_after_login_blocks_onboarding(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
) -> None:
    admin = admin_login(world.admin_no)
    with Session(engine) as session:
        for grant in session.scalars(
            select(EmployeeRole).where(EmployeeRole.employee_id == world.admin_id)
        ):
            session.delete(grant)
        session.commit()

    response = admin.post(ONBOARD_URL)
    assert response.status_code == 403, response.text
    _assert_empty_catalog(engine)


def test_foreign_origin_is_rejected_without_writes(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
) -> None:
    admin = admin_login(world.admin_no)
    response = admin.post(ONBOARD_URL, headers={"Origin": "https://evil.example.test"})
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "forbidden_origin"
    _assert_empty_catalog(engine)


@pytest.mark.parametrize(
    "body",
    [
        {"data": {"company_id": "999999"}},
        {"data": {"service_key": "injected_service"}},
        {"data": {"lifecycle_status": "PUBLISHED"}},
        {"data": {"actor_id": "1"}},
        {"json": {"endpoint_url": "https://evil.example.test"}},
    ],
    ids=["company", "service-key", "status", "actor", "json-endpoint"],
)
def test_injected_fields_are_rejected_without_writes(
    body: dict[str, Any],
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
) -> None:
    admin = admin_login(world.admin_no)
    response = admin.post(ONBOARD_URL, **body)
    assert response.status_code == 422, response.text
    _assert_empty_catalog(engine)


@pytest.mark.parametrize("published", [False, True], ids=["registered", "published"])
def test_other_organization_cannot_take_over_or_observe(
    published: bool,
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    hub: TestClient,
) -> None:
    owner = admin_login(world.admin_no)
    _onboard(owner, engine)
    if published:
        _publish_catalog(owner, engine)
        _publish_policy(owner, engine)
    service_id = _service(engine).id
    before = _catalog_snapshot(engine)

    other = admin_login(world.other_admin_no)
    listing = other.get("/admin/services")
    assert listing.status_code == 200, listing.text
    conflict = other.post(ONBOARD_URL)
    assert conflict.status_code == 409, conflict.text
    hidden = other.get(f"/admin/services/{service_id}")
    assert hidden.status_code == 404, hidden.text
    foreign_suspend = _service_action(other, engine, "suspend")
    assert foreign_suspend.status_code == 404, foreign_suspend.text
    foreign_policy = other.post(
        f"/admin/governance-console/policies/{_policy(engine).id}/publish"
    )
    assert foreign_policy.status_code == 404, foreign_policy.text

    for response in (listing, conflict, hidden, foreign_suspend, foreign_policy):
        assert world.company_name not in response.text
        assert world.admin_no not in response.text
        _assert_no_secrets(response.text, world, other)
    assert f"/admin/services/{service_id}" not in listing.text
    assert _catalog_snapshot(engine) == before
    assert _discovered(hub, world.other_token) == ([], [])


# --- rollback and failure disclosure ------------------------------------------


@pytest.mark.parametrize(
    ("module", "name", "error", "status"),
    [
        (onboarding, "register_capability", RuntimeError(SENTINEL), 500),
        (admin_services, "ensure_catalog_read_policy_draft", RuntimeError(SENTINEL), 500),
        (
            admin_services,
            "ensure_catalog_read_policy_draft",
            PolicyError("policy_version_invalid", context={"reason": SENTINEL}),
            409,
        ),
    ],
    ids=["capability-step", "policy-step", "governance-refusal"],
)
def test_failure_rolls_back_everything_and_retry_succeeds(
    module: Any,
    name: str,
    error: Exception,
    status: int,
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Callable[[str], TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = admin_login(world.admin_no)

    def _fail(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    with monkeypatch.context() as patched:
        patched.setattr(module, name, _fail)
        response = admin.post(ONBOARD_URL)

    assert response.status_code == status, response.text
    _assert_no_secrets(response.text, world, admin)
    _assert_empty_catalog(engine)

    _onboard(admin, engine)
    for action in REGISTERED_AUDITS:
        assert len(_audits(engine, action)) == 1, action
