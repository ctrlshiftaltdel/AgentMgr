"""First-time enablement of the Nextcloud policy on the sandbox admin app (#241).

Synthetic organizations and the isolated test database.  No upstream, network or
real credential is used.
"""

from __future__ import annotations

import html
import json
import re
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.app import create_app
from app.api.entry_security import EntrySecurityConfig
from app.audit.models import AuditEvent
from app.db.models.organization import Employee
from app.governance import nextcloud_policy
from app.governance import policies as gov_policies
from app.governance.errors import PolicyError
from app.governance.models import GovernancePolicyVersion
from app.governance.nextcloud_policy import (
    initial_policy_document,
    publish_initial_policy,
)
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeRole, Role
from app.integrations.nextcloud_b2.sandbox_admin import create_sandbox_admin_app
from app.tests.api.conftest import TEST_TOKEN, TOKEN_ENV
from app.tests.api.test_admin_nextcloud_onboarding import org  # noqa: F401
from app.tests.governance.helpers import Org, make_org

PATH = "/admin/governance/nextcloud/initial-policy"
SERVICES = "/admin/services"
LINK = f'href="{PATH}"'
BASE_URL = "http://127.0.0.1:8000"
#: Allowlisted, but not the host the client talks to.
OTHER_ALLOWED_ORIGIN = "http://localhost:8000"
SECURITY = EntrySecurityConfig(
    surface="b1",
    allowed_hosts=("127.0.0.1:8000", "localhost:8000"),
    allowed_origins=(BASE_URL, OTHER_ALLOWED_ORIGIN),
)
PUBLISH_ACTIONS = ("governance.policy.draft_created", "governance.policy.published")

Login = Callable[..., TestClient]


@pytest.fixture()
def login(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., TestClient]]:
    monkeypatch.setenv(TOKEN_ENV, TEST_TOKEN)
    enabled = create_sandbox_admin_app(
        enable_initial_nextcloud_policy=True, security_config=SECURITY
    )
    clients: list[TestClient] = []

    def _login(employee_no: str | None, app: Any = None) -> TestClient:
        client = TestClient(
            enabled if app is None else app,
            base_url=BASE_URL,
            follow_redirects=False,
        )
        clients.append(client)
        if employee_no is not None:
            response = client.post(
                "/admin/login",
                data={"token": TEST_TOKEN, "employee_no": employee_no},
            )
            assert response.status_code == 303, response.text
        return client

    yield _login
    for client in clients:
        client.close()


def _form(client: TestClient) -> dict[str, str]:
    """Fields of a freshly rendered form, with the confirmation ticked."""

    response = client.get(PATH)
    assert response.status_code == 200, response.text
    hidden = dict(
        re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', response.text)
    )
    assert set(hidden) == {"csrf_token", "content_hash"}
    return {**hidden, "confirmed": "yes"}


def _submit(client: TestClient, data: dict[str, str], origin: str = BASE_URL) -> Any:
    return client.post(PATH, data=data, headers={"origin": origin})


def _rows(engine: Engine) -> list[tuple[int, str, str]]:
    with Session(engine) as session:
        return [
            (row.company_id, row.version, row.status)
            for row in session.scalars(
                select(GovernancePolicyVersion).order_by(GovernancePolicyVersion.id)
            )
        ]


def _audits(engine: Engine, *actions: str) -> list[tuple[str, int | None, dict]]:
    with Session(engine) as session:
        return [
            (event.action, event.actor_id, event.details)
            for event in session.scalars(
                select(AuditEvent)
                .where(AuditEvent.action.in_(actions))
                .order_by(AuditEvent.id)
            )
        ]


def _identity_state(engine: Engine) -> tuple[set, set]:
    with Session(engine) as session:
        employees = {
            (e.id, e.company_id, e.employee_no, e.status, e.manager_id)
            for e in session.scalars(select(Employee))
        }
        roles = {
            (link.employee_id, link.role_id)
            for link in session.scalars(select(EmployeeRole))
        }
    return employees, roles


def _other_org(engine: Engine) -> Org:
    with Session(engine, expire_on_commit=False) as session:
        other = make_org(session)
        # Login requires an employee number that is unique across companies.
        for row in (
            other.employee,
            other.manager,
            other.finance,
            other.auditor,
            other.admin,
        ):
            row.employee_no = f"{row.employee_no}-other"
        session.commit()
    return other


def _seed_version(
    engine: Engine, owner: Org, version: str, *, publish: bool = True
) -> None:
    with Session(engine) as session:
        principal = resolve_employee_principal(session, owner.admin.id)
        if publish:
            publish_initial_policy(session, principal, version=version)
        else:
            gov_policies.create_draft(
                session,
                document=initial_policy_document(version),
                principal=principal,
            )
        session.commit()


def _wait_for_blocked(
    engine: Engine, locktype: str, finished: Callable[[], bool] = lambda: False
) -> bool:
    """Whether some backend is seen waiting for a lock of this type."""

    query = text(
        "SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = :locktype"
    )
    deadline = time.monotonic() + 10
    while not finished() and time.monotonic() < deadline:
        with engine.connect() as probe:
            if probe.scalar(query, {"locktype": locktype}):
                return True
        time.sleep(0.02)
    return False


# --- Opt-in and isolation from the production entry points -------------------


@pytest.mark.parametrize(
    "factory",
    [
        lambda: create_app(security_config=SECURITY),
        lambda: create_sandbox_admin_app(security_config=SECURITY),
    ],
    ids=["production", "sandbox-default"],
)
def test_page_and_link_are_absent_unless_the_factory_enables_them(
    engine: Engine, org: Org, login: Login, factory: Callable[[], Any]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no, factory())
    asked = {"enable_initial_nextcloud_policy": "true"}

    assert client.get(PATH, params=asked).status_code == 404
    assert _submit(client, {**asked, "confirmed": "yes"}).status_code == 404
    services = client.get(SERVICES, params=asked)
    assert services.status_code == 200
    assert LINK not in services.text
    assert _rows(engine) == []


def test_only_the_sandbox_module_refers_to_itself() -> None:
    app_root = Path(__file__).resolve().parents[2]
    referring = {
        path.relative_to(app_root).as_posix()
        for path in app_root.rglob("*.py")
        if "tests" not in path.relative_to(app_root).parts
        and "sandbox_admin" in path.read_text(encoding="utf-8")
    }

    assert referring == {"integrations/nextcloud_b2/sandbox_admin.py"}


# --- Preview -----------------------------------------------------------------


def test_services_page_links_to_a_preview_that_publishes_nothing(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    assert LINK in client.get(SERVICES).text

    response = client.get(PATH)

    assert response.status_code == 200, response.text
    document = initial_policy_document("2.0.0")
    page = html.unescape(response.text)
    assert json.dumps(document, ensure_ascii=False, indent=2) in page
    for rule in document["rules"]:
        assert rule["rule_id"] in page
    assert "先审批，后确认" in page
    assert "影响" in page
    assert gov_policies.content_hash(document) in page
    assert 'name="confirmed" value="yes"' in response.text
    assert "no-store" in response.headers["cache-control"]
    # "no-referrer" would make browsers send "Origin: null" with the POST.
    assert response.headers["referrer-policy"] == "same-origin"
    assert _rows(engine) == []
    assert _audits(engine, *PUBLISH_ACTIONS) == []


# --- Publication -------------------------------------------------------------


def test_confirmed_post_publishes_the_fixed_version_once_and_audits(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    other = _other_org(engine)
    client = login(org.admin.employee_no)
    identity_before = _identity_state(engine)
    data = _form(client)

    # Client-supplied scope and version are ignored.
    response = _submit(
        client,
        {**data, "company_id": str(other.company.id), "version": "9.9.9"},
    )

    assert response.status_code == 303, response.text
    assert response.headers["location"] == (
        "/admin/governance-console?tab=policies&notice=published"
    )
    assert _rows(engine) == [(org.company.id, "2.0.0", "published")]
    with Session(engine) as session:
        row = session.scalar(select(GovernancePolicyVersion))
        assert row.policy_set_id == "polset_nextcloud"
        assert row.document == initial_policy_document("2.0.0")
        assert row.created_by_employee_id == org.admin.id
        assert (
            gov_policies.parse_policy_row(session, row).dual_gate_order
            == "approve_then_confirm"
        )
    audits = _audits(engine, *PUBLISH_ACTIONS)
    assert [(action, actor) for action, actor, _ in audits] == [
        (action, org.admin.id) for action in PUBLISH_ACTIONS
    ]
    assert {details["company_id"] for _, _, details in audits} == {org.company.id}
    assert _identity_state(engine) == identity_before

    assert _submit(client, data).status_code == 403
    again = client.get(PATH)
    assert again.status_code == 200
    assert "csrf_token" not in again.text
    assert len(_rows(engine)) == 1
    assert len(_audits(engine, *PUBLISH_ACTIONS)) == 2


def test_another_companys_versions_neither_block_nor_change(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    other = _other_org(engine)
    _seed_version(engine, other, "1.0.0")
    client = login(org.admin.employee_no)

    assert _submit(client, _form(client)).status_code == 303
    assert _rows(engine) == [
        (other.company.id, "1.0.0", "published"),
        (org.company.id, "2.0.0", "published"),
    ]


# --- Authorization -----------------------------------------------------------


def test_anonymous_requests_are_sent_to_login(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    anonymous = login(None)

    for response in (
        anonymous.get(PATH),
        _submit(anonymous, {"confirmed": "yes"}),
    ):
        assert response.status_code == 303
        assert response.headers["location"] == "/admin/login"
    assert _rows(engine) == []


@pytest.mark.parametrize("member", ["employee", "manager", "finance", "auditor"])
def test_member_without_permission_is_refused_and_audited(
    engine: Engine, org: Org, login: Login, member: str  # noqa: F811
) -> None:
    admin = login(org.admin.employee_no)
    data = _form(admin)
    person = getattr(org, member)
    client = login(person.employee_no)

    assert client.get(PATH).status_code == 403
    assert _submit(client, data).status_code == 403
    assert _rows(engine) == []
    assert [
        (actor, details["attempted_action"])
        for _, actor, details in _audits(engine, "admin.deny")
    ] == [
        (person.id, "nextcloud.initial_policy_form"),
        (person.id, "nextcloud.initial_policy_publish"),
    ]
    # The refused attempt did not use up the administrator's token.
    assert _submit(admin, data).status_code == 303


@pytest.mark.parametrize(
    ("change", "status"), [("role_removed", 403), ("deactivated", 303)]
)
def test_permission_is_checked_again_at_submission(
    engine: Engine, org: Org, login: Login, change: str, status: int  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    data = _form(client)
    with Session(engine) as session:
        if change == "role_removed":
            session.execute(
                delete(EmployeeRole).where(EmployeeRole.employee_id == org.admin.id)
            )
        else:
            session.get(Employee, org.admin.id).status = "left"
        session.commit()

    assert _submit(client, data).status_code == status
    assert _rows(engine) == []


# --- Origin, CSRF and confirmation -------------------------------------------


def test_post_needs_one_allowlisted_origin_matching_the_host(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    data = _form(client)

    assert client.post(PATH, data=data).status_code == 403
    for origin in ("null", "https://evil.example", OTHER_ALLOWED_ORIGIN):
        assert _submit(client, data, origin).status_code == 403, origin
    duplicated = [("origin", BASE_URL), ("origin", BASE_URL)]
    assert client.post(PATH, data=data, headers=duplicated).status_code == 403
    assert _rows(engine) == []

    # A cross-origin attempt does not use up the token.
    assert _submit(client, data).status_code == 303


@pytest.mark.parametrize(
    "override",
    [{"csrf_token": ""}, {"csrf_token": "forged"}, {"content_hash": "forged"}],
    ids=["missing-token", "forged-token", "wrong-hash"],
)
def test_bad_token_or_content_hash_is_refused(
    engine: Engine, org: Org, login: Login, override: dict[str, str]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)

    assert _submit(client, {**_form(client), **override}).status_code == 403
    assert _rows(engine) == []


@pytest.mark.parametrize("confirmed", ["", "no"])
def test_missing_confirmation_publishes_nothing_and_spends_the_token(
    engine: Engine, org: Org, login: Login, confirmed: str  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    data = _form(client)

    assert _submit(client, {**data, "confirmed": confirmed}).status_code == 422
    assert _submit(client, data).status_code == 403
    assert _rows(engine) == []


def test_expired_token_is_refused(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.integrations.nextcloud_b2.sandbox_admin._CSRF_TTL_SECONDS", 0.01
    )
    client = login(org.admin.employee_no)
    data = _form(client)
    time.sleep(0.05)

    assert _submit(client, data).status_code == 403
    assert _rows(engine) == []


def test_token_is_bound_to_the_administrator_and_company(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    other = _other_org(engine)
    with Session(engine) as session:
        sysadmin = session.scalar(select(Role).where(Role.name == "sysadmin"))
        session.add(EmployeeRole(employee_id=org.auditor.id, role_id=sysadmin.id))
        session.commit()
    admin = login(org.admin.employee_no)

    for owner in (org.auditor, other.admin):
        borrowed = _form(login(owner.employee_no))
        assert _submit(admin, borrowed).status_code == 403
    assert _rows(engine) == []


# --- No overwrite ------------------------------------------------------------


@pytest.mark.parametrize("publish", [False, True], ids=["draft", "published"])
def test_a_version_created_after_the_preview_is_not_overwritten(
    engine: Engine, org: Org, login: Login, publish: bool  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    data = _form(client)
    _seed_version(engine, org, "1.0.0", publish=publish)
    before = _rows(engine)
    audits = _audits(engine, *PUBLISH_ACTIONS)

    page = client.get(PATH)
    assert page.status_code == 200
    assert "csrf_token" not in page.text
    assert _submit(client, data).status_code == 409
    assert _rows(engine) == before
    assert _audits(engine, *PUBLISH_ACTIONS) == audits


def test_submission_waits_for_an_uncommitted_publication_then_refuses(
    engine: Engine, org: Org, login: Login  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    data = _form(client)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(engine) as writer:
            # Another writer that does not take the page's advisory lock.
            publish_initial_policy(
                writer,
                resolve_employee_principal(writer, org.admin.id),
                version="1.0.0",
            )
            future = pool.submit(_submit, client, data)
            # The published-version unique index waits on the writer.
            blocked = _wait_for_blocked(engine, "transactionid", future.done)
            writer.commit()
        response = future.result(timeout=15)

    assert blocked
    assert response.status_code == 409
    assert _rows(engine) == [(org.company.id, "1.0.0", "published")]
    assert len(_audits(engine, *PUBLISH_ACTIONS)) == 2


@pytest.mark.parametrize("publish", [False, True], ids=["draft", "published"])
def test_a_version_committed_after_the_first_check_rolls_the_publication_back(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Login,
    monkeypatch: pytest.MonkeyPatch,
    publish: bool,
) -> None:
    def _publish_after_another_writer(*args: Any, **kwargs: Any) -> Any:
        _seed_version(engine, org, "1.0.0", publish=publish)
        return publish_initial_policy(*args, **kwargs)

    client = login(org.admin.employee_no)
    data = _form(client)
    monkeypatch.setattr(
        "app.integrations.nextcloud_b2.sandbox_admin.publish_initial_policy",
        _publish_after_another_writer,
    )

    assert _submit(client, data).status_code == 409
    status = "published" if publish else "draft"
    assert _rows(engine) == [(org.company.id, "1.0.0", status)]
    # Only the other writer's audit events survive.
    audits = _audits(engine, *PUBLISH_ACTIONS)
    assert {details["version"] for _, _, details in audits} == {"1.0.0"}


def test_two_concurrent_submissions_publish_once(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    overlapped: list[bool] = []

    def _publish_while_the_other_waits(*args: Any, **kwargs: Any) -> Any:
        overlapped.append(_wait_for_blocked(engine, "advisory"))
        return publish_initial_policy(*args, **kwargs)

    submissions = []
    for _ in range(2):
        client = login(org.admin.employee_no)
        submissions.append((client, _form(client)))
    monkeypatch.setattr(
        "app.integrations.nextcloud_b2.sandbox_admin.publish_initial_policy",
        _publish_while_the_other_waits,
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_submit, *submission) for submission in submissions]
        statuses = sorted(future.result(timeout=30).status_code for future in futures)

    assert statuses == [303, 409]
    assert overlapped == [True]
    assert _rows(engine) == [(org.company.id, "2.0.0", "published")]
    assert len(_audits(engine, *PUBLISH_ACTIONS)) == 2


# --- Failure rollback --------------------------------------------------------


def test_refused_publication_leaves_no_draft_or_audit(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _refuse(*args: Any, **kwargs: Any) -> None:
        raise PolicyError("policy_version_invalid")

    client = login(org.admin.employee_no)
    data = _form(client)
    with monkeypatch.context() as patch:
        # The real draft is written before this step fails.
        patch.setattr(nextcloud_policy, "publish", _refuse)
        assert _submit(client, data).status_code == 409

    assert _rows(engine) == []
    assert _audits(engine, *PUBLISH_ACTIONS) == []
    assert _submit(client, data).status_code == 403
    assert _submit(client, _form(client)).status_code == 303


def test_audit_failure_rolls_back_the_publication(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Login,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_record_event = gov_policies.record_event

    def _fail_on_publish(session: Session, **kwargs: Any) -> Any:
        if kwargs["action"] == "governance.policy.published":
            raise RuntimeError("synthetic audit failure")
        return real_record_event(session, **kwargs)

    client = login(org.admin.employee_no)
    data = _form(client)
    monkeypatch.setattr(gov_policies, "record_event", _fail_on_publish)

    with pytest.raises(RuntimeError, match="synthetic audit failure"):
        _submit(client, data)

    assert _rows(engine) == []
    assert _audits(engine, *PUBLISH_ACTIONS) == []
