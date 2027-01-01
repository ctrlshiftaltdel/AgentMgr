"""Admin batch publication of Nextcloud per-tool contracts (Issue #230).

Synthetic snapshots, the real admin surface and the isolated test database.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_service,
)
from app.dispatch.catalog import nextcloud_publish
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.models import DispatchCapabilityCompany
from app.dispatch.catalog.service import register_capability
from app.tests.api.test_admin_nextcloud_onboarding import (  # noqa: F401
    SNAPSHOT,
    _form,
    _post,
    _preview_data,
    _tool,
    login,
    org,
)
from app.tests.governance.helpers import Org

TOOLS = {
    **SNAPSHOT,
    "tools": [*SNAPSHOT["tools"], _tool("files_delete", write=True)],
}
READ = "nextcloud.tool.files_list"
WRITE = {"nextcloud.tool.files_mkdir", "nextcloud.tool.files_mkdir.preview"}


def _prepare(
    engine: Engine, org: Org, client: TestClient, *, publish_parent: bool = True
) -> str:
    preview = _post(client, "preview", _preview_data(client, TOOLS))
    registered = _post(client, "register", _form(preview.text, "register"))
    assert _post(client, "verify", _form(registered.text, "verify")).status_code == 200
    with Session(engine) as session:
        service = session.scalar(select(DispatchService))
        if publish_parent:
            publish_service(
                session,
                service.id,
                approver_employee_id=org.admin.id,
                company_ids=[org.company.id],
                expected_contract_hash=service.contract_hash,
            )
        url = f"/admin/services/{service.id}/nextcloud-publish"
        session.commit()
    return url


def _ids(engine: Engine) -> dict[str, int]:
    with Session(engine) as session:
        return {
            row.tool_contract_id: row.id
            for row in session.scalars(select(DispatchCapability))
        }


def _published(engine: Engine) -> set[str]:
    with Session(engine) as session:
        return set(
            session.scalars(
                select(DispatchCapability.tool_contract_id).where(
                    DispatchCapability.lifecycle_status == "PUBLISHED"
                )
            )
        )


def _boxes(page: str) -> dict[int, bool]:
    """Map each rendered tool checkbox to whether it is checked."""

    return {
        int(value): "checked" in rest
        for value, rest in re.findall(
            r'name="capability_id" value="(\d+)"([^>]*)>', page
        )
    }


def _data(page: str, *selected: int) -> dict[str, Any]:
    hidden = dict(
        re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', page)
    )
    return {
        **hidden,
        "confirmed": "yes",
        "capability_id": [str(value) for value in selected],
    }


def test_nothing_is_preselected_and_tiers_are_selected_separately(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)
    read, write = ids[READ], ids["nextcloud.tool.files_mkdir"]
    sensitive = ids["nextcloud.tool.files_delete"]

    assert _boxes(client.get(url).text) == {
        read: False,
        write: False,
        sensitive: False,
    }
    for tier, expected in (("read", read), ("confirm", write), ("approval", sensitive)):
        boxes = _boxes(client.get(url, params={"select": tier}).text)
        assert {key for key, checked in boxes.items() if checked} == {expected}
    assert _published(engine) == set()


def test_publishes_only_the_selection_with_its_preview_for_own_company(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)

    first = client.post(url, data=_data(client.get(url).text, ids[READ]))
    assert first.status_code == 200, first.text
    assert _published(engine) == {READ}

    second = client.post(url, data=_data(first.text, ids["nextcloud.tool.files_mkdir"]))
    assert second.status_code == 200, second.text
    assert _published(engine) == {READ} | WRITE
    with Session(engine) as session:
        assert set(session.scalars(select(DispatchCapabilityCompany.company_id))) == {
            org.company.id
        }


def test_csrf_confirmation_and_explicit_selection_are_required(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)

    def fresh(*selected: int) -> dict[str, Any]:
        return _data(client.get(url).text, *selected)

    forged = {**fresh(ids[READ]), "csrf_token": "forged"}
    assert client.post(url, data=forged).status_code == 403
    for data in (
        {**fresh(ids[READ]), "confirmed": ""},
        fresh(),
        fresh(ids["nextcloud.tool.files_mkdir.preview"]),
        fresh(ids[READ], 999999),
    ):
        assert client.post(url, data=data).status_code == 422
    assert _published(engine) == set()

    once = fresh(ids[READ])
    assert client.post(url, data=once).status_code == 200
    assert client.post(url, data=once).status_code == 403


def test_member_without_permission_is_refused(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    url = _prepare(engine, org, login(org.admin.employee_no))
    member = login(org.employee.employee_no)

    assert member.get(url).status_code == 403
    assert member.post(url, data={"confirmed": "yes"}).status_code == 403
    assert _published(engine) == set()


def test_unpublished_service_offers_nothing(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client, publish_parent=False)
    # A service not yet bound to a company stays visible to its registrar.
    page = client.get(url).text

    assert _boxes(page) == {}
    assert client.post(url, data=_data(page, _ids(engine)[READ])).status_code == 422
    assert _published(engine) == set()
    with Session(engine) as session:
        assert session.scalar(select(DispatchService)).lifecycle_status == "VERIFIED"


def test_stale_page_publishes_nothing(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)
    stale = _data(client.get(url).text, ids["nextcloud.tool.files_mkdir"])
    current = _data(client.get(url).text, ids[READ])
    assert client.post(url, data=current).status_code == 200

    assert client.post(url, data=stale).status_code == 409
    assert _published(engine) == {READ}


def test_refusal_midway_rolls_back_the_whole_batch(
    engine: Engine,
    org: Org,  # noqa: F811
    login: Callable[[str], TestClient],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)
    real = nextcloud_publish.publish_capability
    calls: list[int] = []

    def fail_second(session: Session, capability_id: int, **kwargs: Any) -> Any:
        calls.append(capability_id)
        if len(calls) == 2:
            raise CatalogError("contract_mismatch", context={})
        return real(session, capability_id, **kwargs)

    monkeypatch.setattr(nextcloud_publish, "publish_capability", fail_second)
    data = _data(client.get(url).text, ids["nextcloud.tool.files_mkdir"])

    assert client.post(url, data=data).status_code == 422
    assert len(calls) == 2
    assert _published(engine) == set()


def test_foreign_scope_and_non_nextcloud_rows_cannot_be_selected(
    engine: Engine, org: Org, login: Callable[[str], TestClient]  # noqa: F811
) -> None:
    client = login(org.admin.employee_no)
    url = _prepare(engine, org, client)
    ids = _ids(engine)
    with Session(engine) as session:
        other = Company(name=f"OTHER {uuid.uuid4().hex[:8]}")
        session.add(other)
        session.flush()
        session.add(
            DispatchCapabilityCompany(capability_id=ids[READ], company_id=other.id)
        )
        source = session.get(DispatchCapability, ids[READ])
        declaration = {
            **source.declaration,
            "tool_mapping": {
                **source.declaration["tool_mapping"],
                "hub_tool_name": "synthetic.files.list",
            },
        }
        unrelated = register_capability(
            session,
            service_id=source.service_id,
            tool_contract_id="synthetic.files.list",
            tool_contract_version="1.0.0",
            declaration=declaration,
            actor_id=org.admin.id,
        ).id
        session.commit()

    page = client.get(url).text

    assert set(_boxes(page)) == {
        ids["nextcloud.tool.files_mkdir"],
        ids["nextcloud.tool.files_delete"],
    }
    assert "synthetic.files.list" not in page
    for refused in (ids[READ], unrelated):
        data = _data(client.get(url).text, refused)
        assert client.post(url, data=data).status_code == 422
    assert _published(engine) == set()
