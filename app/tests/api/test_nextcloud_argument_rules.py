"""Upstream argument shapes and scoped argument names (Issue #233).

Synthetic declarations and catalog rows.  No database, upstream or credential.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Iterator

import pytest

from app.api import hub_requests, hub_service
from app.api.errors import ApiError
from app.dispatch.catalog.contract import normalize_capability_declaration
from app.dispatch.catalog.nextcloud_onboarding import _declaration
from app.dispatch.catalog.errors import CatalogError
from app.governance.nextcloud_arguments import (
    scoped_argument_names,
    scoped_value_names,
)
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.integrations.nextcloud_b2 import relay
from app.integrations.nextcloud_b2.read_relay import NextcloudReadRelayService
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
    find_schema_violation,
    is_explicit_empty,
)
from app.tests.api.test_hub_nextcloud_discovery import SERVICE, _row_with, _submit

PERMISSIONS = {
    "type": "object",
    "properties": {"read": {"type": "boolean"}},
    "required": ["read"],
    "additionalProperties": False,
}
SCOPED = [
    ("talk_reply", "conversation_token", {"type": "string"}, "synthetic"),
    ("tables_share_node", "permissions", PERMISSIONS, {"read": True}),
    ("deck_followup_cards", "assignee", {"type": "string"}, "synthetic"),
    ("mcp_guide", "tool", {"type": "string"}, "synthetic"),
]


@pytest.fixture(autouse=True)
def _relay_enabled() -> Iterator[None]:
    configure_nextcloud_relay(
        NextcloudRelayConfig(
            enabled=True, read_enabled=True, base_url="https://relay.example.com"
        )
    )
    try:
        yield
    finally:
        configure_nextcloud_relay(None)


def _object(**properties: Any) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _normalize(
    child: dict[str, Any],
    *,
    contract_id: str = "nextcloud.tool.files_set_tag",
    driver_kind: str = "mcp_streamable_http",
    field: str = "input_schema",
) -> dict[str, Any]:
    # A declaration shaped like batch onboarding output.
    spec = per_tool_spec_for_tool("files_set_tag", preview=True)
    declaration = _declaration(spec, _object(path={"type": "string"}), "0" * 64)
    declaration[field] = _object(value=child)
    return normalize_capability_declaration(
        declaration,
        driver_kind=driver_kind,
        tool_contract_id=contract_id,
    )


LIMITED = [
    {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True},
    {"type": "object", "minProperties": 1},
    {"type": "string", "pattern": "^[a-z0-9_]+$"},
    {"type": ["string", "null"], "maxLength": 3},
    {"type": ["string", "number", "integer"]},
]


@pytest.mark.parametrize("child", LIMITED)
def test_relay_input_schema_keeps_every_limit(child: dict[str, Any]) -> None:
    stored = _normalize(child)["input_schema"]["properties"]["value"]
    assert stored == child


@pytest.mark.parametrize("child", LIMITED)
@pytest.mark.parametrize(
    "where",
    [
        {"driver_kind": "http_template"},
        {"contract_id": "finance.report"},
        {"field": "output_schema"},
    ],
)
def test_limits_are_refused_where_nothing_enforces_them(
    child: dict[str, Any], where: dict[str, str]
) -> None:
    with pytest.raises(CatalogError) as caught:
        _normalize(child, **where)
    refused = where.get("field", "input_schema")
    assert caught.value.context["field"].startswith(refused)


@pytest.mark.parametrize(
    "child",
    [
        {"type": "string", "pattern": "(a+)+$"},
        {"type": "string", "pattern": "^/"},
        {"type": "integer", "pattern": "^[a-z0-9_]+$"},
        {"type": "string", "minItems": 1},
        {"type": "array", "minItems": 2, "maxItems": 1},
        {"type": "array", "maxItems": -1},
        {"type": "array", "uniqueItems": "yes"},
        {"type": ["object", "null"]},
        {"type": ["string", "string"]},
        {"type": []},
        {"type": [{}]},
    ],
)
def test_unsupported_shapes_are_refused(child: dict[str, Any]) -> None:
    with pytest.raises(CatalogError):
        _normalize(child)


@pytest.mark.parametrize(
    ("child", "value", "valid"),
    [
        ({"type": "array", "minItems": 1}, [], False),
        ({"type": "array", "maxItems": 1}, [1, 2], False),
        ({"type": "array", "uniqueItems": True}, [1, True], True),
        ({"type": "array", "uniqueItems": True}, [1, 1.0], False),
        ({"type": "array", "uniqueItems": True}, [{"a": [1]}, {"a": [1]}], False),
        ({"type": "object", "minProperties": 1}, {}, False),
        ({"type": "string", "pattern": "^[a-z0-9_]+$"}, "a_1", True),
        ({"type": "string", "pattern": "^[a-z0-9_]+$"}, "a_1\n", False),
        ({"type": "string", "pattern": "^[1-9][0-9]{0,18}$"}, "0", False),
        ({"type": "string", "pattern": "^[1-9][0-9]{0,18}$"}, "9" * 20, False),
        ({"type": "string", "pattern": "(a+)+$"}, "a", False),
        ({"type": ["string", "null"]}, None, True),
        ({"type": ["string", "null"]}, 1, False),
        ({"type": ["string", "null"], "maxLength": 1}, "ab", False),
        ({"type": ["integer", "null"]}, True, False),
        ({"type": ["boolean", "null"]}, False, True),
        ({"type": ["string", "integer"]}, 1.5, False),
        ({"type": ["string", "number", "integer"]}, 1.5, True),
    ],
)
def test_submission_enforces_each_limit(
    child: dict[str, Any], value: Any, valid: bool
) -> None:
    assert (find_schema_violation(value, child) is None) is valid


@pytest.mark.parametrize(("tool", "name", "child", "value"), SCOPED)
def test_scoped_name_is_advertised_and_accepted_for_its_tool(
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    name: str,
    child: dict[str, Any],
    value: Any,
) -> None:
    spec = per_tool_spec_for_tool(tool)
    schema = _object(**{name: child})
    entry = _row_with(spec, schema)
    projected = hub_service._nextcloud_input_schema(
        SERVICE, entry[1], is_read=entry[2]
    )
    assert projected == schema
    assert _submit(monkeypatch, entry, {name: value}) == {name: value}
    hub_requests._check_relay_arguments(
        {name: value}, entry[1].declaration, capability=spec.capability
    )
    assert scoped_value_names(spec.capability, {name: value}) == {name}


def test_scoped_name_stays_refused_below_the_approval_gate() -> None:
    spec = per_tool_spec_for_tool("tables_share_node")
    _service, cap, is_read = _row_with(spec, _object(permissions=PERMISSIONS))
    cap.confirmation_policy = "confirm"
    assert (
        hub_service._nextcloud_input_schema(SERVICE, cap, is_read=is_read) is None
    )


@pytest.mark.parametrize(("tool", "name", "child", "value"), SCOPED)
def test_scoped_name_stays_refused_for_another_tool(
    tool: str, name: str, child: dict[str, Any], value: Any
) -> None:
    schema = _object(**{name: child})
    other = per_tool_spec_for_tool("files_mkdir")
    assert scoped_argument_names(other.capability, schema) == frozenset()
    assert scoped_value_names(other.capability, {name: value}) == frozenset()
    entry = _row_with(other, schema)
    assert (
        hub_service._nextcloud_input_schema(SERVICE, entry[1], is_read=False) is None
    )


@pytest.mark.parametrize(("tool", "name", "child", "value"), SCOPED[1:])
def test_reserved_name_is_refused_at_submission_for_another_tool(
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    name: str,
    child: dict[str, Any],
    value: Any,
) -> None:
    other = per_tool_spec_for_tool("files_mkdir")
    entry = _row_with(other, _object(**{name: child}))
    with pytest.raises(ApiError):
        _submit(monkeypatch, entry, {name: value})


@pytest.mark.parametrize(
    "arguments",
    [
        {"permissions": {"owner": "x"}},
        {"permissions": {"permissions": True}},
        {"nested": {"permissions": {}}},
        {"Permissions": {}},
        {"employee_id": 1},
    ],
)
def test_exemption_covers_only_the_exact_top_level_name(
    arguments: dict[str, Any],
) -> None:
    with pytest.raises(ApiError):
        hub_service._reject_server_owned_keys(
            arguments, allowed=frozenset({"permissions"})
        )


@pytest.mark.parametrize(
    ("child", "value", "explicit"),
    [
        ({"type": ["string", "null"]}, None, True),
        ({"type": "string"}, None, False),
        ({"type": "string", "enum": ["", "line"]}, "", True),
        ({"type": "string", "enum": ["line"]}, "", False),
        ({"type": "string"}, "", False),
        (None, None, False),
    ],
)
def test_declared_null_or_blank_is_a_value(
    child: dict[str, Any] | None, value: Any, explicit: bool
) -> None:
    assert is_explicit_empty(value, child) is explicit


def test_plan_asks_only_for_undeclared_empty_arguments() -> None:
    step = SimpleNamespace(
        step_id="write", arguments={"subtype": "", "due": None, "title": ""}
    )
    schema = _object(
        subtype={"type": "string", "enum": ["", "line"]},
        due={"type": ["string", "null"]},
        title={"type": "string"},
    )
    expansion = SimpleNamespace(
        resolutions=[
            {
                "step_id": "write",
                "driver_kind": "mcp_streamable_http",
                "identity": SimpleNamespace(tool_contract_id="nextcloud.tool.x"),
                "declaration": {"input_schema": schema},
            }
        ]
    )
    gaps = {
        field: [{"step_id": "write", "argument": field}] for field in step.arguments
    }
    explicit = hub_requests._declared_empty_arguments([step], expansion)
    assert set(hub_requests._without_targets(gaps, explicit)) == {"title"}


def test_password_is_not_a_scoped_name() -> None:
    spec = per_tool_spec_for_tool("files_share")
    schema = _object(password={"type": "boolean"})
    assert scoped_argument_names(spec.capability, schema) == frozenset()
    entry = _row_with(spec, schema)
    assert (
        hub_service._nextcloud_input_schema(SERVICE, entry[1], is_read=False) is None
    )


def test_write_relay_scan_exempts_only_the_scoped_name() -> None:
    spec = per_tool_spec_for_tool("tables_share_node")
    step = relay._Step(
        tool_name=spec.upstream_tool_name,
        capability=spec.capability,
        arguments={"permissions": {"read": True}, "owner": "x"},
    )
    assert set(relay._screened_arguments(step)) == {"scoped:permissions", "owner"}


def test_read_relay_scan_allows_the_scoped_assignee_only() -> None:
    spec = per_tool_spec_for_tool("deck_followup_cards")
    handoff = SimpleNamespace(
        upstream_tool_name=spec.upstream_tool_name,
        hub_tool_name=spec.hub_tool_name,
        mapping_version=spec.mapping_version,
        capability=spec.capability,
        arguments={"assignee": "synthetic"},
    )
    NextcloudReadRelayService._require_read_mapping(handoff)
    handoff.arguments = {"assignee": "synthetic", "owner": "x"}
    with pytest.raises(Exception, match="resource_scope_denied"):
        NextcloudReadRelayService._require_read_mapping(handoff)
