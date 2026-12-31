"""Admin service onboarding guide and runtime wiring diagnostics (Issue #222).

The detail page must report publication progress without writing anything, and
must keep the catalog gate separate from this process's handler wiring.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from types import SimpleNamespace
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.onboarding import register_catalog_read
from app.dispatch.catalog.service import register_capability, register_service
from app.dispatch.internal_query import (
    INTERNAL_QUERY_ADAPTER_ID,
    INTERNAL_QUERY_ADAPTER_VERSION,
    build_catalog_read_service_declaration,
)
from app.dispatch.registry import default_connector_registry
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.tasks.models import Task
from app.tests.api.test_admin_console_batch2 import (
    _sample_capability_decl,
    _sample_service_decl,
)
from app.tests.api.test_admin_service_onboarding import (  # noqa: F401 - fixtures
    ADMIN_BASE,
    ONBOARD_URL,
    OnboardingWorld,
    _assert_no_secrets,
    _bearer,
    _capability,
    _capability_action,
    _catalog_snapshot,
    _discovered,
    _execute,
    _onboard,
    _policy,
    _publish_catalog,
    _publish_policy,
    _service,
    _service_action,
    _submit,
    admin_app,
    admin_login,
    hub,
    world,
)
from app.tests.governance.helpers import publish_policy

STEPS = ("service", "capability", "company", "policy")
POLICY_HREF = "/admin/governance-console?tab=policies"
POLICY_ANCHOR = "#policy"
MISSING_HANDLER_TEXT = "缺少运行处理函数"
TOP_MISSING_HANDLER_WARNING = "有能力在本后台进程缺少运行处理函数"
STALE_DRAFT_WARNING = "以下草稿已过期，请勿发布："
ADAPTER_KEY = (INTERNAL_QUERY_ADAPTER_ID, INTERNAL_QUERY_ADAPTER_VERSION)

Login = Callable[[str], TestClient]


# --- page parsing -------------------------------------------------------------


@dataclass
class _Row:
    attrs: dict[str, str]
    text: str = ""
    hrefs: list[str] = field(default_factory=list)


class _DetailPage(HTMLParser):
    """Collect guide rows, diagnostic rows, next links and the boundary note."""

    def __init__(self, body: str) -> None:
        super().__init__()
        self.steps: dict[str, _Row] = {}
        self.diagnostics: list[_Row] = []
        self.next_links: dict[str, str] = {}
        self.ids: set[str] = set()
        self.boundary = ""
        self._row: _Row | None = None
        self._in_boundary = False
        self.feed(body)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if "id" in values:
            self.ids.add(values["id"])
        if "data-guide-step" in values:
            assert values["data-guide-step"] not in self.steps, "duplicate step"
            self._row = self.steps[values["data-guide-step"]] = _Row(values)
        elif "data-handler-status" in values:
            self._row = _Row(values)
            self.diagnostics.append(self._row)
        if "data-acceptance-boundary" in values:
            self._in_boundary = True
        if "data-guide-next" in values:
            name = values["data-guide-next"]
            assert tag == "a" and name not in self.next_links
            assert self._row is self.steps[name], "link outside its step row"
            self.next_links[name] = values["href"]

    def handle_endtag(self, tag: str) -> None:
        if tag == "tr":
            self._row = None
        if tag == "p":
            self._in_boundary = False

    def handle_data(self, data: str) -> None:
        if self._row is not None:
            self._row.text += data
        if self._in_boundary:
            self.boundary += data

    def statuses(self) -> dict[str, str]:
        return {name: row.attrs["data-guide-status"] for name, row in self.steps.items()}

    def wiring(self) -> list[tuple[str, str]]:
        return [
            (row.attrs["data-operation-status"], row.attrs["data-handler-status"])
            for row in self.diagnostics
        ]


# --- helpers ------------------------------------------------------------------


def _side_effects(engine: Engine) -> dict[str, Any]:
    """Everything a read-only page view must leave untouched."""

    with Session(engine) as session:
        return {
            "catalog": _catalog_snapshot(engine),
            "service_rows": sorted(
                (row.id, row.health_status, row.updated_at)
                for row in session.scalars(select(DispatchService))
            ),
            "capability_rows": sorted(
                (row.id, row.updated_at)
                for row in session.scalars(select(DispatchCapability))
            ),
            "audits": list(
                session.scalars(select(AuditEvent.id).order_by(AuditEvent.id))
            ),
            "tasks": sorted(
                (row.task_id, row.state, row.attempt)
                for row in session.scalars(select(Task))
            ),
        }


def _view(client: TestClient, engine: Engine, service_id: int) -> _DetailPage:
    """Load the detail page and prove the GET wrote nothing."""

    before = _side_effects(engine)
    response = client.get(f"/admin/services/{service_id}")
    assert response.status_code == 200, response.text
    assert _side_effects(engine) == before
    page = _DetailPage(response.text)
    assert tuple(page.steps) == STEPS
    assert "Hub" in page.boundary
    assert "向导进度不代表服务可执行" in response.text
    for href in page.next_links.values():
        if href.startswith("#"):
            assert href[1:] in page.ids, f"dangling anchor {href}"
    return page


def _expected(*done: str, manual_policy: bool = False) -> dict[str, str]:
    statuses = {name: "done" if name in done else "todo" for name in STEPS}
    if manual_policy:
        statuses["policy"] = "manual"
    return statuses


def _register(engine: Engine, world: OnboardingWorld, declaration: dict[str, Any]) -> int:
    with Session(engine) as session:
        row = register_service(session, declaration, actor_id=world.admin_id)
        session.commit()
        return row.id


# --- guide progress -----------------------------------------------------------


def test_registered_drafts_show_every_step_open(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses() == _expected()
    assert page.next_links == {
        "service": "#service-actions",
        "capability": "#capabilities",
        "company": "#service-actions",
        "policy": POLICY_HREF,
    }
    assert page.wiring() == [("declared", "present")]
    assert MISSING_HANDLER_TEXT not in page.diagnostics[0].text


@pytest.mark.parametrize("verified", [False, True], ids=["registered", "verified"])
def test_published_service_does_not_publish_its_capability(
    verified: bool,
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Login,
    hub: TestClient,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    assert _service_action(admin, engine, "verify").status_code == 303
    if verified:
        assert _capability_action(admin, engine, "verify").status_code == 303
    assert _service_action(admin, engine, "publish").status_code == 303

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses() == _expected("service")
    assert page.next_links == {
        "capability": "#capabilities",
        "company": "#capabilities",
        "policy": POLICY_HREF,
    }
    assert _capability(engine).lifecycle_status == (
        "VERIFIED" if verified else "REGISTERED"
    )
    assert _discovered(hub, world.member_token)[1] == []
    before = _side_effects(engine)
    refused = _submit(hub, world.member_token, "guide-unpublished-capability")
    assert refused.status_code == 404, refused.text
    assert _side_effects(engine)["tasks"] == before["tasks"] == []


def test_policy_step_stays_open_until_manual_publication(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    service_id = _service(engine).id

    draft = _view(admin, engine, service_id)
    assert draft.statuses() == _expected("service", "capability", "company")
    assert draft.next_links == {"policy": POLICY_HREF}

    _publish_policy(admin, engine)

    complete = _view(admin, engine, service_id)
    assert complete.statuses() == _expected(*STEPS)
    assert complete.next_links == {}


def test_missing_policy_without_draft_links_to_generation_on_this_page(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    # Setup only: register the catalog rows without the onboarding policy draft.
    with Session(engine) as session:
        service_id = register_catalog_read(
            session, actor_id=world.admin_id, company_id=world.company_id
        ).service_id
        session.commit()
    admin = admin_login(world.admin_no)
    url = f"/admin/services/{service_id}"

    missing = _view(admin, engine, service_id)

    assert missing.statuses() == _expected()
    assert missing.next_links["policy"] == POLICY_ANCHOR
    assert f'action="{ONBOARD_URL}"' in admin.get(url).text

    # The rows already exist; only the policy draft is new.
    _onboard(admin, engine)

    drafted = _view(admin, engine, service_id)
    assert drafted.statuses() == _expected()
    assert drafted.next_links["policy"] == POLICY_HREF


def test_only_stale_policy_drafts_link_to_regeneration_on_this_page(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    service_id = _service(engine).id
    url = f"/admin/services/{service_id}"
    stale_id = _policy(engine).id
    # Setup only: a newer published baseline outdates the onboarding draft.
    with Session(engine) as session:
        publish_policy(
            session,
            SimpleNamespace(admin=session.get(Employee, world.admin_id)),
            policy_set_id=DEFAULT_POLICY_SET_ID,
            version="1.1.0",
        )
        session.commit()

    stale = _view(admin, engine, service_id)

    assert stale.statuses() == _expected()
    assert stale.next_links["policy"] == POLICY_ANCHOR
    body = admin.get(url).text
    assert f"{STALE_DRAFT_WARNING}#{stale_id}" in body
    assert f'action="{ONBOARD_URL}"' in body

    _onboard(admin, engine)

    # A valid draft now exists alongside the stale one.
    drafted = _view(admin, engine, service_id)
    assert drafted.statuses() == _expected()
    assert drafted.next_links["policy"] == POLICY_HREF
    assert f"{STALE_DRAFT_WARNING}#{stale_id}" in admin.get(url).text


def test_missing_policy_offers_no_generation_link_while_capability_is_suspended(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    with Session(engine) as session:
        service_id = register_catalog_read(
            session, actor_id=world.admin_id, company_id=world.company_id
        ).service_id
        session.commit()
    admin = admin_login(world.admin_no)
    _publish_catalog(admin, engine)
    assert _capability_action(admin, engine, "suspend").status_code == 303

    page = _view(admin, engine, service_id)

    # The page cannot generate a draft here, so the guide must not send one there.
    assert page.statuses()["policy"] == "todo"
    assert "policy" not in page.next_links
    body = admin.get(f"/admin/services/{service_id}").text
    assert f'action="{ONBOARD_URL}"' not in body


def test_conflicting_policy_is_reported_for_manual_review(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    # Setup only: a published hard deny conflicts with the catalog.read rule.
    with Session(engine) as session:
        publish_policy(
            session,
            SimpleNamespace(admin=session.get(Employee, world.admin_id)),
            policy_set_id=DEFAULT_POLICY_SET_ID,
            version="1.0.1",
            hard_denies=[{"rule_id": "deny_all", "capability": "*@*"}],
        )
        session.commit()

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses() == _expected(
        "service", "capability", "company", manual_policy=True
    )
    assert page.next_links == {"policy": POLICY_HREF}
    assert "需人工核对" in page.steps["policy"].text


def test_service_without_capability_links_back_to_onboarding(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    service_id = _register(engine, world, build_catalog_read_service_declaration())

    page = _view(admin_login(world.admin_no), engine, service_id)

    assert page.statuses() == _expected()
    assert page.next_links["capability"] == "/admin/services"
    assert page.diagnostics == []


def test_remote_driver_has_no_local_handler_or_known_policy(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    service_id = _register(engine, world, _sample_service_decl("guide.remote"))
    with Session(engine) as session:
        register_capability(
            session,
            service_id=service_id,
            tool_contract_id="guide.remote.ping",
            tool_contract_version="1.0.0",
            declaration=_sample_capability_decl(),
            actor_id=world.admin_id,
        )
        session.commit()

    page = _view(admin_login(world.admin_no), engine, service_id)

    assert page.wiring() == [("not_applicable", "not_applicable")]
    assert MISSING_HANDLER_TEXT not in page.diagnostics[0].text
    assert "不适用。本页未核对运行端能否执行。" in page.diagnostics[0].text
    assert page.statuses() == _expected(manual_policy=True)
    assert page.next_links["policy"] == POLICY_HREF
    assert "需人工核对" in page.steps["policy"].text


# --- suspended and retired ----------------------------------------------------


def test_suspended_capability_step_explains_recovery(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    assert _capability_action(admin, engine, "suspend").status_code == 303

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses()["capability"] == "todo"
    assert "停用" in page.steps["capability"].text
    assert "恢复" in page.steps["capability"].text


def test_retired_capability_does_not_raise_missing_handler_warning(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    monkeypatch.delitem(default_connector_registry()._handlers, ADAPTER_KEY)
    service_id = _service(engine).id
    url = f"/admin/services/{service_id}"
    # Control: the same wiring gap is warned about while the capability is live.
    _view(admin, engine, service_id)
    assert TOP_MISSING_HANDLER_WARNING in admin.get(url).text

    assert _capability_action(admin, engine, "remove").status_code == 303

    _view(admin, engine, service_id)
    assert TOP_MISSING_HANDLER_WARNING not in admin.get(url).text


def test_unverified_retired_capability_offers_no_draft_regeneration(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    service_id = _service(engine).id
    url = f"/admin/services/{service_id}"
    stale_id = _policy(engine).id
    assert _capability_action(admin, engine, "remove").status_code == 303
    retired = _capability(engine)
    assert retired.lifecycle_status == "REMOVED"
    assert retired.hub_tool_name is None  # never verified
    # Setup only: a newer published baseline outdates the onboarding draft.
    with Session(engine) as session:
        publish_policy(
            session,
            SimpleNamespace(admin=session.get(Employee, world.admin_id)),
            policy_set_id=DEFAULT_POLICY_SET_ID,
            version="1.1.0",
        )
        session.commit()

    page = _view(admin, engine, service_id)
    body = admin.get(url).text

    assert f"{STALE_DRAFT_WARNING}#{stale_id}" in body
    assert page.statuses()["policy"] == "todo"
    assert "policy" not in page.next_links
    assert "当前不能生成" in page.steps["policy"].text
    assert f'action="{ONBOARD_URL}"' not in body
    # The hidden action would be refused.
    before = _catalog_snapshot(engine)
    refused = admin.post(ONBOARD_URL)
    assert refused.status_code == 409, refused.text
    assert _catalog_snapshot(engine) == before


def test_retired_capability_row_does_not_ask_for_maintenance(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    monkeypatch.delitem(default_connector_registry()._handlers, ADAPTER_KEY)
    service_id = _service(engine).id
    # Control: a live capability with the same gap asks for maintenance.
    live = _view(admin, engine, service_id)
    assert "联系部署维护人员" in live.diagnostics[0].text

    assert _capability_action(admin, engine, "remove").status_code == 303

    retired = _view(admin, engine, service_id)
    assert "联系部署维护人员" not in retired.diagnostics[0].text


def test_suspended_capability_recovery_waits_for_unpublished_service(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    assert _capability_action(admin, engine, "suspend").status_code == 303
    assert _service_action(admin, engine, "suspend").status_code == 303

    page = _view(admin, engine, _service(engine).id)

    detail = page.steps["capability"].text
    assert "须待所属服务恢复为已发布后" in detail
    assert "点击“恢复”" not in detail


@pytest.mark.parametrize("action", ["suspend", "remove"])
def test_suspended_or_removed_service_offers_no_next_link(
    action: str, engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    assert _service_action(admin, engine, action).status_code == 303

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses()["service"] == "todo"
    assert page.next_links == {}


@pytest.mark.parametrize("action", ["suspend", "remove"])
def test_suspended_or_removed_capability_is_not_reported_done(
    action: str, engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    assert _capability_action(admin, engine, action).status_code == 303

    page = _view(admin, engine, _service(engine).id)

    assert page.statuses()["service"] == "done"
    assert page.statuses()["capability"] == "todo"
    assert "capability" not in page.next_links


# --- runtime wiring -----------------------------------------------------------


def test_missing_handler_is_reported_and_execution_has_no_side_effect(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Login,
    hub: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    _publish_catalog(admin, engine)
    _publish_policy(admin, engine)
    queued = _submit(hub, world.member_token, "guide-missing-handler")
    assert queued.status_code == 200, queued.text
    assert queued.json()["state"] == "queued"

    # The declaration stays; only the executable handler disappears.  Both the
    # lookup and the invocation path read this mapping.
    monkeypatch.delitem(default_connector_registry()._handlers, ADAPTER_KEY)
    page = _view(admin, engine, _service(engine).id)

    assert page.wiring() == [("declared", "missing")]
    row = page.diagnostics[0]
    assert MISSING_HANDLER_TEXT in row.text
    assert "通过" in row.text  # the catalog gate result is unchanged

    before = _catalog_snapshot(engine)
    executed = _execute(hub, world.member_token, queued.json()["task_id"])
    assert executed.status_code == 200, executed.text
    assert executed.json()["state"] == "failed"
    result = executed.json()["result"]
    assert result["side_effect_disposition"] == "NONE"
    assert result["live_acceptance_eligible"] is False
    assert "adapter_output" not in result
    assert _catalog_snapshot(engine) == before


def test_undeclared_operation_is_distinct_from_missing_handler(
    engine: Engine,
    world: OnboardingWorld,
    admin_login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    registry = default_connector_registry()
    spec = registry.get(*ADAPTER_KEY)
    assert spec is not None
    monkeypatch.setitem(
        registry._specs,
        ADAPTER_KEY,
        replace(spec, operations=frozenset({"other.operation"})),
    )

    page = _view(admin, engine, _service(engine).id)

    assert page.wiring() == [("undeclared", "present")]
    assert MISSING_HANDLER_TEXT not in page.diagnostics[0].text


# --- authorization and organization isolation ---------------------------------


def test_guide_is_hidden_from_anonymous_member_and_other_organization(
    engine: Engine,
    world: OnboardingWorld,
    admin_app: FastAPI,
    admin_login: Login,
) -> None:
    _onboard(admin_login(world.admin_no), engine)
    url = f"/admin/services/{_service(engine).id}"
    # Signing in writes audit events, so it must precede the snapshot.
    other = admin_login(world.other_admin_no)
    before = _side_effects(engine)

    with TestClient(admin_app, base_url=ADMIN_BASE, follow_redirects=False) as anon:
        for headers in ({}, _bearer(world.member_token)):
            response = anon.get(url, headers=headers)
            assert response.status_code == 303, response.text
            assert "data-guide-" not in response.text
    hidden = other.get(url)
    assert hidden.status_code == 404, hidden.text
    assert _side_effects(engine) == before

    member = admin_login(world.member_no)
    forbidden = member.get(url)
    assert forbidden.status_code == 403, forbidden.text  # audited as a denial
    after = _side_effects(engine)
    assert after["catalog"] == before["catalog"]
    assert after["tasks"] == before["tasks"]

    for client, response in ((other, hidden), (member, forbidden)):
        assert "data-guide-" not in response.text
        assert "data-handler-status" not in response.text
        _assert_no_secrets(response.text, world, client)


def test_shared_service_guide_is_read_only_for_each_organization(
    engine: Engine, world: OnboardingWorld, admin_login: Login
) -> None:
    admin = admin_login(world.admin_no)
    _onboard(admin, engine)
    service_id = _service(engine).id
    capability_id = _capability(engine).id
    # Setup only: no admin route shares one service between organizations.
    with Session(engine) as session:
        for company_id in (world.company_id, world.other_company_id):
            session.add(
                DispatchServiceCompany(service_id=service_id, company_id=company_id)
            )
            session.add(
                DispatchCapabilityCompany(
                    capability_id=capability_id, company_id=company_id
                )
            )
        session.commit()

    for employee_no in (world.admin_no, world.other_admin_no):
        client = admin_login(employee_no)
        page = _view(client, engine, service_id)
        assert page.statuses()["policy"] == "manual"
        assert page.next_links == {}

        before = _catalog_snapshot(engine)
        refused = _service_action(client, engine, "verify")
        assert refused.status_code == 409, refused.text
        assert _catalog_snapshot(engine) == before
