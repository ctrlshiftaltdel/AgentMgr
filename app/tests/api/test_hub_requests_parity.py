"""Pure P4-4 transport-parity pins for the Hub request surface (Issue #204).

Verifies, without touching the database:
* the MCP tool surface is exactly the 2 discovery + 9 application tools and
  includes hub.requests.provide_input;
* the REST surface exposes the request submit/get/input/cancel quartet and
  never exposes any confirm/approve path (hard boundary);
* the request body contracts accept the new optional plan proposal next to
  the preserved legacy single-step fields, and the provide_input body is
  exactly {question_id, plan_revision, answers}.

Database-backed behavior (submission, clarification flows, plan scheduling,
permission enforcement with real tokens) is exercised by the P4-4 flow and
regression suites plus the verification lead's isolated-database runs.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.api.hub_mcp import (
    HUB_APPLICATION_TOOLS,
    HUB_DISCOVERY_TOOLS,
    HUB_MCP_TOOLS,
    build_hub_mcp_server,
)
from app.api.hub_v1 import (
    CancelHubRequestBody,
    ProvideHubRequestInputBody,
    SubmitHubRequestBody,
    build_hub_v1_router,
)


def test_mcp_tool_surface_parity() -> None:
    assert HUB_DISCOVERY_TOOLS == frozenset(
        {"hub.services.list", "hub.capabilities.search"}
    )
    assert "hub.requests.provide_input" in HUB_APPLICATION_TOOLS
    assert len(HUB_APPLICATION_TOOLS) == 9
    assert HUB_MCP_TOOLS == HUB_DISCOVERY_TOOLS | HUB_APPLICATION_TOOLS

    server = build_hub_mcp_server(session_factory=lambda: None, registry=None)
    registered = set(server._tool_manager._tools.keys())  # noqa: SLF001
    assert registered == set(HUB_MCP_TOOLS)
    assert "hub.requests.provide_input" in registered


def test_rest_request_surface_parity_and_hard_boundary() -> None:
    router = build_hub_v1_router()
    methods_by_path: dict[str, set[str]] = {}
    for route in router.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set())
        if path.startswith("/api/v1/requests"):
            methods_by_path.setdefault(path, set()).update(methods)

    assert methods_by_path["/api/v1/requests"] == {"POST"}
    assert methods_by_path["/api/v1/requests/{request_id}"] == {"GET"}
    assert methods_by_path["/api/v1/requests/{request_id}/input"] == {"POST"}
    assert methods_by_path["/api/v1/requests/{request_id}/cancel"] == {"POST"}

    for path in methods_by_path:
        lowered = path.lower()
        assert "confirm" not in lowered
        assert "approve" not in lowered


def test_submit_body_keeps_single_step_and_adds_plan() -> None:
    field_names = set(SubmitHubRequestBody.model_fields.keys())
    assert {
        "idempotency_key",
        "payload",
        "hub_tool_name",
        "tool_contract_id",
        "tool_contract_version",
        "summary",
        "operation_key",
        "natural_id",
    } <= field_names
    assert "plan" in field_names
    assert SubmitHubRequestBody.model_config.get("extra") == "forbid"

    body = SubmitHubRequestBody.model_validate(
        {
            "idempotency_key": "idem-1",
            "plan": {
                "proposed_steps": [
                    {
                        "step_id": "s1",
                        "action_id": "invoice.intake",
                        "depends_on": [],
                        "arguments": {},
                    }
                ],
            },
        }
    )
    assert body.plan is not None and body.payload == {}
    legacy = SubmitHubRequestBody.model_validate(
        {"idempotency_key": "idem-2", "payload": {"amount": 1}}
    )
    assert legacy.plan is None
    with pytest.raises(ValidationError):
        SubmitHubRequestBody.model_validate(
            {"idempotency_key": "idem-3", "plan": {}, "unknown_field": True}
        )


def test_provide_input_body_contract() -> None:
    body = ProvideHubRequestInputBody.model_validate(
        {"question_id": "q-1", "plan_revision": 2, "answers": {"city": "sh"}}
    )
    assert body.answers == {"city": "sh"}
    defaulted = ProvideHubRequestInputBody.model_validate(
        {"question_id": "q-2", "plan_revision": 1}
    )
    assert defaulted.answers == {}
    with pytest.raises(ValidationError):
        ProvideHubRequestInputBody.model_validate({"plan_revision": 1})
    with pytest.raises(ValidationError):
        ProvideHubRequestInputBody.model_validate({"question_id": "q-3"})
    with pytest.raises(ValidationError):
        ProvideHubRequestInputBody.model_validate(
            {"question_id": "q-4", "plan_revision": 0}
        )
    with pytest.raises(ValidationError):
        ProvideHubRequestInputBody.model_validate(
            {"question_id": "q-5", "plan_revision": 1, "answers": {}, "channel": "web"}
        )


def test_cancel_body_is_strictly_empty() -> None:
    assert CancelHubRequestBody.model_validate({}).model_dump() == {}
    with pytest.raises(ValidationError):
        CancelHubRequestBody.model_validate({"unexpected": 1})
