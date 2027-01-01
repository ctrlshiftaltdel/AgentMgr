"""Admin web flow for Nextcloud batch onboarding (Issue #230).

Synthetic snapshots, the real admin surface and the isolated test database.  No
upstream, network or real credential is used.
"""

from __future__ import annotations

import copy
import html
import json
import re
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_services import get_egress_resolver
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
)
from app.tests.api.conftest import TEST_TOKEN, TOKEN_ENV
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import FakeResolver
from app.tests.governance.helpers import Org, make_org

URL = "/admin/services/onboard/nextcloud"


@pytest.fixture()
def org(engine: Engine) -> Iterator[Org]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine, expire_on_commit=False) as session:
        built = make_org(session)
        session.commit()
    try:
        yield built
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)


@pytest.fixture()
def login(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], TestClient]]:
    monkeypatch.setenv(TOKEN_ENV, TEST_TOKEN)
    from app.api.app import create_app

    app = create_app()
    app.dependency_overrides[get_egress_resolver] = FakeResolver
    clients: list[TestClient] = []

    def _login(employee_no: str) -> TestClient:
        client = TestClient(
            app, base_url="http://127.0.0.1:8000", follow_redirects=False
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


def _tool(name: str, *, write: bool) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "path": {"type": "string", "description": "synthetic-description"}
    }
    if write:
        properties["confirm"] = {"type": "boolean"}
    return {
        "name": name,
        "description": "synthetic-description",
        "inputSchema": {"type": "object", "properties": properties},
        "annotations": {"readOnlyHint": not write},
    }


SNAPSHOT = {
    "upstream_version": "1.4.0",
    "tools": [_tool("files_list", write=False), _tool("files_mkdir", write=True)],
}


def _form(page: str, step: str) -> dict[str, str]:
    """Return the fields of one rendered form."""

    match = re.search(rf'action="{URL}/{step}".*?</form>', page, re.DOTALL)
    assert match is not None, f"no {step} form"
    return {
        name: html.unescape(value)
        for name, value in re.findall(
            r'type="hidden" name="(\w+)" value="([^"]*)"', match.group(0)
        )
    }


def _post(client: TestClient, step: str, data: dict[str, str]) -> Any:
    # A file part forces multipart, matching the browser form.
    return client.post(
        f"{URL}/{step}", files={key: (None, value) for key, value in data.items()}
    )


def _preview_data(client: TestClient, snapshot: Any) -> dict[str, str]:
    return {
        **_form(client.get(URL).text, "preview"),
        "service_key": "nextcloud_mcp",
        "endpoint_url": "https://cloud.example.com/mcp",
        "source_confirmed": "yes",
        "snapshot": json.dumps(snapshot),
    }


def _count(engine: Engine, model: Any) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(model))


def _statuses(engine: Engine) -> list[str]:
    with Session(engine) as session:
        return list(session.scalars(select(DispatchCapability.lifecycle_status)))


def test_preview_register_and_verify_never_publish(
    engine: Engine, org: Org, login: Callable[[str], TestClient]
) -> None:
    client = login(org.admin.employee_no)

    preview = _post(client, "preview", _preview_data(client, SNAPSHOT))
    assert preview.status_code == 200, preview.text
    assert "synthetic-description" not in preview.text
    assert _count(engine, DispatchService) == 0
    assert _count(engine, DispatchCapability) == 0

    registered = _post(client, "register", _form(preview.text, "register"))
    assert registered.status_code == 200, registered.text
    assert _statuses(engine) == ["REGISTERED"] * 3

    verified = _post(client, "verify", _form(registered.text, "verify"))
    assert verified.status_code == 200, verified.text
    assert _statuses(engine) == ["VERIFIED"] * 3


def test_csrf_token_is_required_and_single_use(
    engine: Engine, org: Org, login: Callable[[str], TestClient]
) -> None:
    client = login(org.admin.employee_no)
    data = _preview_data(client, SNAPSHOT)

    forged = _post(client, "preview", {**data, "csrf_token": "forged"})
    assert forged.status_code == 403

    register = _form(_post(client, "preview", data).text, "register")
    assert _post(client, "preview", data).status_code == 403
    assert _post(client, "register", register).status_code == 200
    assert _post(client, "register", register).status_code == 403


def test_member_without_permission_is_refused(
    engine: Engine, org: Org, login: Callable[[str], TestClient]
) -> None:
    client = login(org.employee.employee_no)

    assert client.get(URL).status_code == 403
    for step in ("preview", "register", "verify"):
        assert _post(client, step, {"snapshot": "{}"}).status_code == 403
    assert _count(engine, DispatchService) == 0


def test_sensitive_snapshot_is_refused_without_echo(
    engine: Engine, org: Org, login: Callable[[str], TestClient]
) -> None:
    client = login(org.admin.employee_no)
    snapshot = copy.deepcopy(SNAPSHOT)
    snapshot["tools"][0]["inputSchema"]["properties"]["path"]["enum"] = [
        "someone@example.com"
    ]

    response = _post(client, "preview", _preview_data(client, snapshot))

    assert response.status_code == 422
    assert "someone@example.com" not in response.text
    assert _count(engine, DispatchCapability) == 0


def test_pasted_drift_is_reported_and_suspends_nothing(
    engine: Engine, org: Org, login: Callable[[str], TestClient]
) -> None:
    client = login(org.admin.employee_no)
    preview = _post(client, "preview", _preview_data(client, SNAPSHOT))
    registered = _post(client, "register", _form(preview.text, "register"))
    _post(client, "verify", _form(registered.text, "verify"))
    with Session(engine) as session:
        service = session.scalar(select(DispatchService))
        capability = session.scalar(
            select(DispatchCapability).where(
                DispatchCapability.tool_contract_id == "nextcloud.tool.files_list"
            )
        )
        publish_service(
            session,
            service.id,
            approver_employee_id=org.admin.id,
            company_ids=[org.company.id],
            expected_contract_hash=service.contract_hash,
        )
        publish_capability(
            session,
            capability.id,
            approver_employee_id=org.admin.id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )
        capability_id = capability.id
        session.commit()
    drifted = copy.deepcopy(SNAPSHOT)
    drifted["tools"][0]["inputSchema"]["properties"]["limit"] = {"type": "integer"}

    report = _post(client, "preview", _preview_data(client, drifted))
    assert report.status_code == 200, report.text
    assert "保持发布状态" in report.text
    assert _post(client, "verify", _form(report.text, "verify")).status_code == 200

    with Session(engine) as session:
        row = session.get(DispatchCapability, capability_id)
        assert row.lifecycle_status == "PUBLISHED"
        assert row.observed_contract_hash is None
