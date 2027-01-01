"""Upstream 1.4.0 parity of the Nextcloud batch catalog (Issue #233).

The fixture holds tool names, behaviour hints and input schemas of all 177
upstream tools, without any text written for the model.  The expectations below
come from that fixture, not from the Hub tool map.  The database tests use the
isolated test database.  No upstream, network or credential is used.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_nextcloud import _parse_snapshot
from app.dispatch.catalog import DispatchCapability
from app.dispatch.catalog.nextcloud_onboarding import (
    apply_nextcloud_batch,
    preview_nextcloud_batch,
    verify_nextcloud_batch,
)
from app.governance.nextcloud_tool_map import TOOL_MAPPINGS
from app.identity.authorization import Principal
from app.tests.conftest import (
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import FakeResolver, service_declaration
from app.tests.governance.helpers import Org, make_org

FIXTURE = (
    Path(__file__).parents[1] / "fixtures" / "nextcloud" / "upstream_1_4_0_tools.json"
)
SNAPSHOT: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
TOOLS: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in SNAPSHOT["tools"]}
READS = frozenset(
    name for name, tool in TOOLS.items() if tool["annotations"]["readOnlyHint"]
)
WRITES = frozenset(TOOLS) - READS
CONTROL = ("confirm", "plan_state")
SERVICE = service_declaration(
    service_key="nextcloud_parity_test",
    transport_protocol="mcp_streamable_http",
    driver_kind="mcp_streamable_http",
)


def _contract_ids() -> dict[str, str]:
    """Every expected contract id and the upstream tool it belongs to."""

    expected = {f"nextcloud.tool.{name}": name for name in TOOLS}
    expected.update({f"nextcloud.tool.{name}.preview": name for name in WRITES})
    return expected


def _schema_nodes(schema: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield schema
    for child in schema.get("properties", {}).values():
        yield from _schema_nodes(child)
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), dict):
            yield from _schema_nodes(schema[key])


def _canonical(schema: Any) -> Any:
    """Ignore only the order of union types and required names."""

    if not isinstance(schema, dict):
        return schema
    result: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "properties":
            value = {name: _canonical(child) for name, child in value.items()}
        elif key in ("items", "additionalProperties"):
            value = _canonical(value)
        elif key in ("type", "required") and isinstance(value, list):
            value = sorted(value)
        result[key] = value
    return result


def _stored_schema(name: str) -> dict[str, Any]:
    """The upstream schema as the catalog must keep it, with no limit lost."""

    schema = TOOLS[name]["inputSchema"]
    return {
        **schema,
        "properties": {
            key: value
            for key, value in schema.get("properties", {}).items()
            if key not in CONTROL
        },
        "required": [
            key for key in schema.get("required", []) if key not in CONTROL
        ],
        "additionalProperties": False,
    }


def test_fixture_covers_all_upstream_tools() -> None:
    assert SNAPSHOT["upstream_version"] == "1.4.0"
    assert len(SNAPSHOT["tools"]) == len(TOOLS) == 177
    assert (len(READS), len(WRITES)) == (72, 105)
    for name, tool in TOOLS.items():
        assert set(tool) == {"name", "annotations", "inputSchema"}, name
        properties = tool["inputSchema"].get("properties", {})
        assert ("confirm" in properties) is (name in WRITES), name
        for node in _schema_nodes(tool["inputSchema"]):
            assert not {"description", "title", "default", "examples"} & set(node), name


def test_fixture_patterns_are_the_known_finite_set() -> None:
    found = {
        node["pattern"]
        for tool in TOOLS.values()
        for node in _schema_nodes(tool["inputSchema"])
        if "pattern" in node
    }
    assert found == {"^[1-9][0-9]{0,18}$", "^[a-z0-9_]+$"}


def test_tool_map_matches_upstream_names_and_read_only_marks() -> None:
    mapped = {entry.upstream_tool_name: entry for entry in TOOL_MAPPINGS}
    assert set(mapped) == set(TOOLS)
    assert {n for n, e in mapped.items() if e.gate_class == "read"} == READS
    assert {n for n, e in mapped.items() if e.preview_capability is not None} == WRITES


def test_fixture_passes_the_admin_paste_checks() -> None:
    parsed = _parse_snapshot(FIXTURE.read_text(encoding="utf-8"))
    assert {tool["name"] for tool in parsed["tools"]} == set(TOOLS)


def test_poll_queries_are_reads_under_their_own_grants() -> None:
    """Votes and links must not fall under the broader ``polls.read`` grant."""

    mapped = {entry.upstream_tool_name: entry for entry in TOOL_MAPPINGS}
    for name, operation in (
        ("polls_list_links", "links"),
        ("polls_list_votes", "results"),
        ("polls_read_results", "results"),
    ):
        entry = mapped[name]
        assert entry.operation == operation, name
        assert entry.capability == f"nextcloud.polls.{operation}@1.4.0", name
        assert entry.grant_any_of == (operation,), name
        assert (entry.gate_class, entry.preview_capability) == ("read", None), name


def test_only_the_changed_poll_tools_move_to_the_new_mapping_version() -> None:
    """Contracts of the other 173 tools must not drift."""

    changed = {
        "polls_create_poll",
        "polls_list_links",
        "polls_list_votes",
        "polls_read_results",
    }
    for entry in TOOL_MAPPINGS:
        expected = "1.1.0" if entry.upstream_tool_name in changed else "1.0.0"
        assert entry.mapping_version == expected, entry.upstream_tool_name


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


def _args(org: Org, **extra: Any) -> dict[str, Any]:
    return {
        "principal": Principal(employee_id=org.admin.id, company_id=org.company.id),
        "snapshot": SNAPSHOT,
        "service_declaration": SERVICE,
        "resolver": FakeResolver(),
        **extra,
    }


def test_every_tool_converts_registers_and_verifies(session: Session) -> None:
    org = make_org(session)
    session.commit()
    expected = _contract_ids()

    plan = preview_nextcloud_batch(session, **_args(org))

    assert plan.blockers == ()
    assert plan.unknown_tools == ()
    assert plan.missing_tools == ()
    assert {item.contract_id: item.reason for item in plan.items if item.reason} == {}
    assert {item.contract_id for item in plan.items} == set(expected)
    assert {item.status for item in plan.items} == {"create"}
    assert len(plan.items) == 282

    apply_nextcloud_batch(session, **_args(org, expected_plan_hash=plan.plan_hash))
    session.commit()

    rows = {
        row.tool_contract_id: row
        for row in session.scalars(select(DispatchCapability))
    }
    assert set(rows) == set(expected)
    for contract_id, name in expected.items():
        declaration = rows[contract_id].declaration
        assert _canonical(declaration["input_schema"]) == _canonical(
            _stored_schema(name)
        ), contract_id
        read_only = name in READS or contract_id.endswith(".preview")
        assert (declaration["confirmation_policy"] == "none") is read_only, contract_id
        assert (declaration["risk"]["side_effects"] == ["read_only"]) is read_only

    registered = preview_nextcloud_batch(session, **_args(org))
    assert {item.status for item in registered.items} == {"unchanged"}
    verified = verify_nextcloud_batch(
        session, **_args(org, expected_plan_hash=registered.plan_hash)
    )
    assert verified == 282
