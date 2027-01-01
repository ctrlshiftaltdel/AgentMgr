"""Batch onboarding of per-tool Nextcloud contracts (Issue #230).

Synthetic snapshots and the real catalog on the isolated test database.  No
upstream, network or credential is used.
"""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.nextcloud_onboarding import (
    NextcloudBatchError,
    apply_nextcloud_batch,
    preview_nextcloud_batch,
)
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.identity.authorization import Principal
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import FakeResolver, service_declaration
from app.tests.governance.helpers import Org, make_org

SERVICE = service_declaration(
    service_key="nextcloud_batch_test",
    transport_protocol="mcp_streamable_http",
    driver_kind="mcp_streamable_http",
)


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


def _tool(name: str, *, write: bool) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "path": {"type": "string", "description": "synthetic"}
    }
    if write:
        properties["confirm"] = {"type": "boolean"}
        properties["plan_state"] = {"type": "string"}
    return {
        "name": name,
        "description": "synthetic",
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": not write},
    }


def _snapshot(*names: str) -> dict[str, Any]:
    gates = {
        spec.upstream_tool_name: spec.gate_class
        for spec in per_tool_specs()
        if not spec.is_preview
    }
    return {
        "upstream_version": "1.4.0",
        "tools": [_tool(name, write=gates[name] != "read") for name in names],
    }


def _args(org: Org, snapshot: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "principal": Principal(
            employee_id=org.admin.id, company_id=org.company.id
        ),
        "snapshot": snapshot,
        "service_declaration": SERVICE,
        "resolver": FakeResolver(),
        **extra,
    }


def _apply(session: Session, org: Org, snapshot: dict[str, Any]) -> Any:
    plan = preview_nextcloud_batch(session, **_args(org, snapshot))
    apply_nextcloud_batch(
        session, **_args(org, snapshot, expected_plan_hash=plan.plan_hash)
    )
    session.commit()
    return plan


def _rows(session: Session) -> list[DispatchCapability]:
    return list(
        session.scalars(
            select(DispatchCapability)
            .order_by(DispatchCapability.tool_contract_id)
            .execution_options(populate_existing=True)
        )
    )


def _count(session: Session, model: Any) -> int:
    return session.scalar(select(func.count()).select_from(model))


def test_preview_writes_nothing_and_apply_only_registers(session: Session) -> None:
    org = make_org(session)
    session.commit()
    snapshot = _snapshot("files_list", "files_mkdir", "files_delete")

    preview_nextcloud_batch(session, **_args(org, snapshot))
    assert _count(session, DispatchService) == 0

    _apply(session, org, snapshot)
    rows = {row.tool_contract_id: row for row in _rows(session)}

    assert set(rows) == {
        "nextcloud.tool.files_list",
        "nextcloud.tool.files_mkdir",
        "nextcloud.tool.files_mkdir.preview",
        "nextcloud.tool.files_delete",
        "nextcloud.tool.files_delete.preview",
    }
    assert {row.lifecycle_status for row in rows.values()} == {"REGISTERED"}
    delete = rows["nextcloud.tool.files_delete"].declaration
    assert delete["confirmation_policy"] == "confirm_and_approve"
    assert set(delete["input_schema"]["properties"]) == {"path"}
    preview = rows["nextcloud.tool.files_delete.preview"].declaration
    assert preview["confirmation_policy"] == "none"

    again = preview_nextcloud_batch(session, **_args(org, snapshot))
    assert {item.status for item in again.items} == {"unchanged"}


def test_stale_plan_and_unmapped_tool_write_nothing(session: Session) -> None:
    org = make_org(session)
    session.commit()
    snapshot = _snapshot("files_list")

    with pytest.raises(NextcloudBatchError, match="plan_stale"):
        apply_nextcloud_batch(
            session, **_args(org, snapshot, expected_plan_hash="0" * 64)
        )

    snapshot["tools"].append(_tool("synthetic_unmapped", write=False))
    plan = preview_nextcloud_batch(session, **_args(org, snapshot))
    assert plan.unknown_tools == ("synthetic_unmapped",)
    with pytest.raises(NextcloudBatchError, match="unmapped_tools"):
        apply_nextcloud_batch(
            session, **_args(org, snapshot, expected_plan_hash=plan.plan_hash)
        )
    assert _count(session, DispatchService) == 0


def test_non_admin_is_refused(session: Session) -> None:
    org = make_org(session)
    session.commit()
    args = _args(org, _snapshot("files_list"))
    args["principal"] = Principal(
        employee_id=org.employee.id, company_id=org.company.id
    )

    with pytest.raises(NextcloudBatchError, match="permission_denied"):
        preview_nextcloud_batch(session, **args)


def test_unsupported_keyword_blocks_the_tool(session: Session) -> None:
    org = make_org(session)
    session.commit()
    snapshot = _snapshot("files_list")
    snapshot["tools"][0]["inputSchema"]["properties"]["path"]["pattern"] = "^/"

    plan = _apply(session, org, snapshot)

    assert [(item.status, item.reason) for item in plan.items] == [
        ("blocked", "unsupported_schema")
    ]
    assert _rows(session) == []


def test_published_drift_is_reported_then_suspended(session: Session) -> None:
    org = make_org(session)
    session.commit()
    snapshot = _snapshot("files_list")
    _apply(session, org, snapshot)

    resolver = FakeResolver()
    admin_id = org.admin.id
    service = session.scalar(select(DispatchService))
    service = verify_service(session, service.id, actor_id=admin_id, resolver=resolver)
    publish_service(
        session,
        service.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    capability = verify_capability(
        session, _rows(session)[0].id, actor_id=admin_id, resolver=resolver
    )
    publish_capability(
        session,
        capability.id,
        approver_employee_id=admin_id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    locked = capability.tool_contract_hash

    changed = copy.deepcopy(snapshot)
    changed["tools"][0]["inputSchema"]["properties"]["depth"] = {"type": "integer"}
    plan = preview_nextcloud_batch(session, **_args(org, changed))
    assert [(item.status, item.suspend) for item in plan.items] == [("drift", True)]
    assert _rows(session)[0].lifecycle_status == "PUBLISHED"

    _apply(session, org, changed)
    row = _rows(session)[0]
    assert row.lifecycle_status == "SUSPENDED"
    assert row.tool_contract_hash == locked
