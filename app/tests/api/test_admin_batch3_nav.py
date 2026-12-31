"""Integration tests for Admin Console V3 Batch 3 navigation (Issue #216).

Covers the integration seam owned by ``app.api.admin``:

- Navigation entries for ``/admin/notifications`` and ``/admin/system-status``
  reuse the existing ``nav_identity`` flag (``identity/manage/company``), so
  they render on every admin page whose context computes it and never leak to
  unauthorized or unauthenticated callers.
- Both routes are mounted under ``/admin`` with the same rules as
  ``app.api.admin_runtime``: login redirect when anonymous, 403 + ``admin.deny``
  when unauthorized, GET-only, security headers, and the correct active
  navigation marker when authorized.
- Existing navigation (identity, bindings, audit, claims) stays intact.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.identity.models import EmployeeRole, Role
from app.tests.api.conftest import TOKEN_ENV, World

OBSERVABILITY_PATHS: tuple[str, ...] = (
    "/admin/notifications",
    "/admin/system-status",
)


@pytest.fixture()
def admin_app(api_token: str, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    return create_app()


@pytest.fixture()
def admin_client(admin_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(
        admin_app, base_url="http://127.0.0.1:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient,
    employee_no: str,
    *,
    token: str = "w1-11-test-internal-token",
) -> None:
    resp = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert resp.status_code == 303, resp.text


def _create_second_company(engine: Engine) -> tuple[int, int, str]:
    with Session(engine) as session:
        other_company = Company(name="Batch3 Other Corp", status="active")
        session.add(other_company)
        session.flush()
        other_admin = Employee(
            company_id=other_company.id,
            employee_no="B3-OTHER-ADM",
            status="active",
        )
        session.add(other_admin)
        session.flush()
        sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin_role is not None
        session.add(
            EmployeeRole(employee_id=other_admin.id, role_id=sysadmin_role.id)
        )
        session.commit()
        return other_company.id, other_admin.id, other_admin.employee_no


def _deny_count(engine: Engine, employee_id: int) -> int:
    with Session(engine) as session:
        return len(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "admin.deny",
                    AuditEvent.actor_id == employee_id,
                )
            ).all()
        )


def test_nav_hidden_without_identity_manage(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.claimant.employee_no)
    resp = admin_client.get("/admin")
    assert resp.status_code == 200
    assert "仪表盘" in resp.text
    # No observability group or entry leaks to a plain employee.
    assert "运行观测" not in resp.text
    assert 'href="/admin/notifications"' not in resp.text
    assert 'href="/admin/system-status"' not in resp.text
    # Existing claims navigation is preserved.
    assert 'href="/admin/claims"' in resp.text


def test_nav_visible_for_identity_manager(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin")
    assert resp.status_code == 200
    assert "运行观测" in resp.text
    assert 'href="/admin/notifications"' in resp.text
    assert 'href="/admin/system-status"' in resp.text
    # Dashboard quick entries point at the same read-only pages.
    assert 'href="/admin/notifications">通知中心' in resp.text
    assert 'href="/admin/system-status">系统状态' in resp.text
    # Existing navigation stays intact.
    assert 'href="/admin/employees"' in resp.text
    assert 'href="/admin/services"' in resp.text
    assert 'href="/admin/governance-console"' in resp.text


@pytest.mark.parametrize(
    "path",
    (
        "/admin/employees",
        "/admin/departments",
        "/admin/tokens",
        "/admin/services",
        "/admin/requests",
        "/admin/tasks",
        "/admin/governance-console",
    ),
)
def test_observability_nav_shows_on_existing_pages(
    admin_client: TestClient, world: World, path: str
) -> None:
    """Every page context computes ``nav_identity``, so entries show there too."""
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get(path)
    assert resp.status_code == 200, path
    assert "运行观测" in resp.text
    assert 'href="/admin/notifications"' in resp.text
    assert 'href="/admin/system-status"' in resp.text


def test_observability_nav_hidden_on_claims_for_plain_employee(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.claimant.employee_no)
    resp = admin_client.get("/admin/claims")
    assert resp.status_code == 200
    assert "运行观测" not in resp.text
    assert 'href="/admin/notifications"' not in resp.text
    assert 'href="/admin/system-status"' not in resp.text


def test_denied_page_has_no_observability_entries(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.claimant.employee_no)
    resp = admin_client.get("/admin/requests")
    assert resp.status_code == 403
    assert "无权限" in resp.text
    assert "运行观测" not in resp.text
    assert 'href="/admin/notifications"' not in resp.text
    assert 'href="/admin/system-status"' not in resp.text


@pytest.mark.parametrize("path", OBSERVABILITY_PATHS)
def test_observability_page_authorized_active_nav_and_headers(
    admin_client: TestClient, world: World, path: str
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get(path)
    assert resp.status_code == 200, path
    assert f'href="{path}" class="active"' in resp.text
    assert resp.headers.get("cache-control") == "no-store, max-age=0"
    assert resp.headers.get("pragma") == "no-cache"
    assert resp.headers.get("referrer-policy") == "no-referrer"


def test_observability_routes_are_get_only(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    for path in OBSERVABILITY_PATHS:
        resp = admin_client.post(path)
        assert resp.status_code == 405, path


def test_observability_pages_deny_with_audit(
    admin_client: TestClient, world: World, engine: Engine
) -> None:
    _login(admin_client, world.claimant.employee_no)
    before = _deny_count(engine, world.claimant.id)
    for path in OBSERVABILITY_PATHS:
        resp = admin_client.get(path)
        assert resp.status_code == 403, path
        assert "无权限" in resp.text
    assert _deny_count(engine, world.claimant.id) - before == len(
        OBSERVABILITY_PATHS
    )


def test_observability_pages_redirect_anonymous_to_login(
    admin_app: FastAPI,
) -> None:
    with TestClient(
        admin_app, base_url="http://127.0.0.1:8000", follow_redirects=False
    ) as client:
        for path in OBSERVABILITY_PATHS:
            resp = client.get(path)
            assert resp.status_code in (302, 303, 307, 308), path
            assert "/admin/login" in resp.headers["location"]


def test_second_company_identity_manager_nav_and_pages(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    # Requesting ``world`` keeps its teardown active for the extra company below.
    _company_id, _admin_id, admin_no = _create_second_company(engine)
    _login(admin_client, admin_no)
    dash = admin_client.get("/admin")
    assert dash.status_code == 200
    assert "运行观测" in dash.text
    assert 'href="/admin/notifications"' in dash.text
    assert 'href="/admin/system-status"' in dash.text
    for path in OBSERVABILITY_PATHS:
        resp = admin_client.get(path)
        assert resp.status_code == 200, path

