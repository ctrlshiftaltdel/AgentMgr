"""Classification and safety limits of the four 1.4.0 poll tools (Issue #233).

Pure tests with synthetic data only: no database and no network.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.api.mcp import nextcloud_gateway
from app.governance.nextcloud_catalog import build_catalog
from app.governance.nextcloud_policy import initial_policy_document
from app.governance.nextcloud_tool_ids import per_tool_capability, per_tool_specs
from app.governance.policies import parse_policy_document
from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud.normalize import NormalizedTool
from app.integrations.nextcloud_b2.read_projection import project_read_result
from app.tasks.connectors import nextcloud as connector
from app.tasks.connectors import nextcloud_handoff
from app.tasks.connectors.nextcloud_poll_receipts import (
    POLL_DONE_STATUS,
    judge_poll_receipt,
)

QUERIES = (
    ("polls_list_links", "links"),
    ("polls_list_votes", "results"),
    ("polls_read_results", "results"),
)


def _tool(name: str, *, has_confirm: bool) -> NormalizedTool:
    properties = {"confirm": {"type": "boolean"}} if has_confirm else {}
    return NormalizedTool(
        name=name,
        title=name,
        description="synthetic",
        input_schema={"type": "object", "properties": properties},
        annotations={},
        has_confirm=has_confirm,
        has_plan_state=False,
    )


def _answer(document: object, *, is_error: bool = False) -> ToolCallOutcome:
    return ToolCallOutcome(
        is_error=is_error,
        content=({"type": "text", "text": json.dumps(document)},),
    )


@pytest.mark.parametrize(("name", "operation"), QUERIES)
def test_query_is_a_read_named_after_its_grant(name: str, operation: str) -> None:
    catalog = build_catalog(
        [_tool(name, has_confirm=False)], "1.4.0", observed_at=""
    )
    (entry,) = catalog.capabilities
    assert entry.capability == f"nextcloud.polls.{operation}@1.4.0"
    assert entry.is_read
    assert not entry.is_preview


def test_create_poll_is_a_write_with_a_preview() -> None:
    catalog = build_catalog(
        [_tool("polls_create_poll", has_confirm=True)], "1.4.0", observed_at=""
    )
    assert {(e.capability, e.is_read, e.is_preview) for e in catalog.capabilities} == {
        ("nextcloud.polls.create@1.4.0", False, False),
        ("nextcloud.polls.create.preview@1.4.0", False, True),
    }


@pytest.mark.parametrize(("name", "operation"), QUERIES)
def test_initial_policy_does_not_open_the_queries(name: str, operation: str) -> None:
    policy = parse_policy_document(initial_policy_document())
    for capability in (
        f"nextcloud.polls.{operation}@1.4.0",
        per_tool_capability(name, upstream_version="1.4.0"),
    ):
        rule = policy.rule_for(capability)
        # A read task cannot wait for a confirmation, so the call is refused.
        assert rule.rule_id == "nc_write_confirm"
        assert rule.required_confirmation


@pytest.mark.parametrize(("name", "operation"), QUERIES)
def test_exact_deny_still_applies(name: str, operation: str) -> None:
    document = initial_policy_document()
    document["hard_denies"] = [
        {
            "rule_id": "deny_poll_query",
            "capability": f"nextcloud.polls.{operation}@*",
            "effect": "deny",
        }
    ]
    policy = parse_policy_document(document)
    capability = per_tool_capability(name, upstream_version="1.4.0")
    assert policy.hard_deny_for(capability) is not None


@pytest.mark.parametrize(("name", "operation"), QUERIES)
def test_query_results_give_the_model_no_fields(name: str, operation: str) -> None:
    document = {"links": [{"url": "synthetic"}], "votes": [{"answer": "yes"}]}
    assert project_read_result(name, _answer(document).content)["fields"] == {}


def test_link_listing_is_page_only_on_the_direct_entry() -> None:
    assert nextcloud_gateway._PAGE_ONLY_TOOLS == {"polls_list_links"}


@pytest.mark.parametrize(
    "document",
    [{"status": "partial"}, {"status": "uncertain"}, {"status": "x"}, {}, [], None],
)
@pytest.mark.parametrize("tool_name", sorted(POLL_DONE_STATUS))
def test_unproven_poll_receipt_is_uncertain(tool_name: str, document) -> None:
    assert judge_poll_receipt(tool_name, document) == "uncertain"


@pytest.mark.parametrize("tool_name", sorted(POLL_DONE_STATUS))
def test_only_the_tool_s_own_status_is_done(tool_name: str) -> None:
    done = "created" if tool_name == "polls_create_poll" else "applied"
    other = "applied" if done == "created" else "created"
    assert judge_poll_receipt(tool_name, {"status": done}) == "done"
    assert judge_poll_receipt(tool_name, {"status": other}) == "uncertain"


def test_every_mapped_poll_write_is_judged() -> None:
    writes = {
        spec.upstream_tool_name
        for spec in per_tool_specs()
        if spec.upstream_tool_name.startswith("polls_") and spec.gate_class != "read"
    }
    assert set(POLL_DONE_STATUS) == writes


def _no_session() -> None:
    pytest.fail("a refused direct call must not open a session")


@pytest.mark.parametrize(
    ("execute", "extra"),
    [
        (connector.execute_write_call, {}),
        (connector.execute_read_call, {"call_id": "call_synthetic"}),
    ],
)
def test_direct_connector_refuses_poll_creation(execute, extra) -> None:
    with pytest.raises(connector.ConnectorRejected) as caught:
        asyncio.run(
            execute(
                actor=None,
                capability="nextcloud.polls.create@1.4.0",
                tool_name="polls_create_poll",
                arguments={},
                config=connector.B2ConnectorConfig(),
                forward=None,
                session_factory=_no_session,
                **extra,
            )
        )
    assert caught.value.code == "policy_denied"


@pytest.mark.parametrize("preview", [False, True])
@pytest.mark.parametrize(
    ("is_relay", "per_tool", "code"),
    [
        (False, True, "policy_denied"),
        (True, False, "tool_contract_mismatch"),
        (True, True, None),
    ],
)
def test_only_the_per_tool_relay_may_create_polls(
    monkeypatch, preview, is_relay, per_tool, code
) -> None:
    monkeypatch.setattr(
        nextcloud_handoff.handoffs, "is_relay_request", lambda *_a, **_k: is_relay
    )
    shared = "nextcloud.polls.create" + (".preview" if preview else "") + "@1.4.0"
    capability = (
        per_tool_capability(
            "polls_create_poll", upstream_version="1.4.0", preview=preview
        )
        if per_tool
        else shared
    )

    def check() -> None:
        nextcloud_handoff._require_mapped_tool(
            None,
            handoff=SimpleNamespace(request_id=1),
            tool_name="polls_create_poll",
            capability=capability,
            preview=preview,
            upstream_version="1.4.0",
        )

    if code is None:
        check()
        return
    with pytest.raises(connector.ConnectorRejected) as caught:
        check()
    assert caught.value.code == code
