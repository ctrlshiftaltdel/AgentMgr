"""Hub discovery of all 177 upstream tools (Issue #233).

Rows come from the batch onboarding conversion of the sanitized upstream list.
No database, upstream or credential.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from app.dispatch.catalog.nextcloud_onboarding import _build_declaration
from app.governance import nextcloud_link_gate
from app.governance.nextcloud_policy import initial_policy_document
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.governance.policies import PolicyDocument, parse_policy_document
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.tasks.auth_source import contract_declaration_is_read_only
from app.tests.api.test_hub_nextcloud_discovery import SERVICE, _search
from app.tests.dispatch.test_nextcloud_upstream_parity import (
    TOOLS,
    _canonical,
    _stored_schema,
)

# The initial policy has no read rule for these grant-named queries
# (docs/operations/nextcloud-polls.md).
POLL_QUERIES = {"polls_list_links", "polls_list_votes", "polls_read_results"}
# Closed unless transfer-link delivery is configured for the test account.
LINK_TOOLS = {"files_upload", "files_checkout"}


@pytest.fixture(autouse=True)
def _relay_with_reads() -> Iterator[None]:
    configure_nextcloud_relay(
        NextcloudRelayConfig(
            enabled=True, read_enabled=True, base_url="https://relay.example.com"
        )
    )
    try:
        yield
    finally:
        configure_nextcloud_relay(None)


def _entries() -> list[tuple[Any, Any, bool]]:
    service = {"driver_kind": SERVICE.driver_kind}
    entries = []
    for spec in per_tool_specs():
        declaration, reason = _build_declaration(
            spec, TOOLS[spec.upstream_tool_name], service
        )
        assert declaration is not None, (spec.contract_id, reason)
        row = SimpleNamespace(
            tool_contract_id=spec.contract_id,
            tool_contract_version=spec.version,
            hub_tool_name=spec.hub_tool_name,
            upstream_tool_name=spec.upstream_tool_name,
            mapping_version=spec.mapping_version,
            risk_level=declaration["risk"]["level"],
            confirmation_policy=declaration["confirmation_policy"],
            declaration=declaration,
        )
        is_read = contract_declaration_is_read_only(
            declaration, driver_kind=SERVICE.driver_kind
        )
        entries.append((SERVICE, row, is_read))
    return entries


def _policy(*, poll_reads: bool) -> PolicyDocument:
    document = initial_policy_document()
    if poll_reads:
        read_rule = next(
            rule for rule in document["rules"] if rule["rule_id"] == "nc_read_call"
        )
        document["rules"] = [
            {
                **read_rule,
                "rule_id": f"nc_polls_{operation}_read",
                "capability": f"nextcloud.polls.{operation}@*",
            }
            for operation in ("links", "results")
        ] + document["rules"]
    return parse_policy_document(document)


def _discover(
    monkeypatch: pytest.MonkeyPatch, *, poll_reads: bool, links: bool
) -> dict[str, dict[str, Any]]:
    """Every listed item by upstream tool name, across all pages."""

    settings = {
        nextcloud_link_gate.ENV_LINK_DELIVERY_ENABLED: "true",
        nextcloud_link_gate.ENV_LINK_DELIVERY_SANDBOX_URL: (
            "https://sandbox.example.com"
        ),
        nextcloud_link_gate.ENV_LINK_DELIVERY_TEST_UID: "synthetic",
    }
    for key, value in settings.items():
        if links:
            monkeypatch.setenv(key, value)
        else:
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(
        nextcloud_link_gate, "is_sole_test_account", lambda *a, **k: True
    )
    entries = _entries()
    names = {cap.tool_contract_id: cap.upstream_tool_name for _, cap, _ in entries}
    policy = _policy(poll_reads=poll_reads)
    found: dict[str, dict[str, Any]] = {}
    cursor = None
    while True:
        page = _search(monkeypatch, entries, policy, limit=100, cursor=cursor)
        for item in page["capabilities"]:
            name = names[item["tool_contract_id"]]
            assert name not in found
            found[name] = item
        cursor = page["next_cursor"]
        if cursor is None:
            return found


def _expected_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Projection spells out the closed form of every object node."""

    result = dict(schema)
    if result.get("type") == "object":
        result["properties"] = {
            name: _expected_schema(child)
            for name, child in result.get("properties", {}).items()
        }
        result.setdefault("required", [])
        result["additionalProperties"] = False
    if "items" in result:
        result["items"] = _expected_schema(result["items"])
    return result


def test_all_upstream_tools_are_discoverable_with_their_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = _discover(monkeypatch, poll_reads=True, links=True)

    assert len(found) == 177
    assert set(found) == set(TOOLS)
    for name, item in found.items():
        expected = _expected_schema(_stored_schema(name))
        if name == "files_share":
            # Secrets are never accepted from a Hub caller.
            del expected["properties"]["password"]
        assert _canonical(item["input_schema"]) == _canonical(expected), name


@pytest.mark.parametrize(
    ("poll_reads", "links", "hidden"),
    [(False, True, POLL_QUERIES), (True, False, LINK_TOOLS)],
)
def test_closed_gates_still_hide_their_tools(
    monkeypatch: pytest.MonkeyPatch,
    poll_reads: bool,
    links: bool,
    hidden: set[str],
) -> None:
    found = _discover(monkeypatch, poll_reads=poll_reads, links=links)
    assert set(TOOLS) - set(found) == hidden
