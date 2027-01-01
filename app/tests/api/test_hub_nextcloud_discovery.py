"""Hub discovery of per-tool Nextcloud capabilities (Issue #230).

Synthetic catalog rows and policies.  No database, upstream or credential.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.api import hub_service
from app.api.errors import ApiError
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.governance.policies import PolicyDocument, PolicyRule

TOOL = "files_mkdir"
WRITE = per_tool_spec_for_tool(TOOL)
PREVIEW = per_tool_spec_for_tool(TOOL, preview=True)
SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string"}},
    "required": ["path"],
    "additionalProperties": False,
}
SERVICE = SimpleNamespace(
    service_key="nc",
    driver_kind="mcp_streamable_http",
    health_status="healthy",
)


def _row(spec: Any) -> tuple[Any, Any, bool]:
    preview = spec.is_preview
    cap = SimpleNamespace(
        tool_contract_id=spec.contract_id,
        tool_contract_version=spec.version,
        hub_tool_name=spec.hub_tool_name,
        upstream_tool_name=spec.upstream_tool_name,
        mapping_version=spec.mapping_version,
        risk_level="low" if preview else "medium",
        confirmation_policy="none" if preview else "confirm",
        declaration={"input_schema": SCHEMA},
    )
    return SERVICE, cap, preview


def _policy(*extra: PolicyRule) -> PolicyDocument:
    return PolicyDocument(
        policy_set_id="polset_nextcloud",
        version="1.0.0",
        default_effect="deny",
        rules=(
            PolicyRule(
                rule_id="write",
                capability=WRITE.base_capability,
                required_confirmation=True,
            ),
            PolicyRule(rule_id="preview", capability=PREVIEW.base_capability),
            *extra,
        ),
    )


def _search(
    monkeypatch: pytest.MonkeyPatch,
    entries: list[tuple[Any, Any, bool]],
    policy: PolicyDocument | None,
    **kwargs: Any,
) -> dict[str, Any]:
    monkeypatch.setattr(
        hub_service,
        "_reverify_hub_actor",
        lambda *a, **k: (frozenset(), frozenset({"hub.read", "hub.write"})),
    )
    monkeypatch.setattr(hub_service, "_visible_entries", lambda *a, **k: entries)
    monkeypatch.setattr(
        hub_service, "_active_nextcloud_policy", lambda *a, **k: policy
    )
    return hub_service.search_hub_capabilities(
        None, actor=SimpleNamespace(company_id=1), **kwargs
    )


def test_only_the_authorized_write_row_is_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, read, _ = _row(per_tool_spec_for_tool("files_list"))
    result = _search(
        monkeypatch,
        [_row(WRITE), _row(PREVIEW), (service, read, True)],
        _policy(),
    )
    assert [item["tool_contract_id"] for item in result["capabilities"]] == [
        WRITE.contract_id
    ]
    assert result["capabilities"][0]["input_schema"] == SCHEMA
    assert result["next_cursor"] is None


@pytest.mark.parametrize(
    "policy",
    [
        None,
        PolicyDocument(
            policy_set_id="polset_nextcloud", version="1.0.0", default_effect="deny"
        ),
        _policy(
            PolicyRule(rule_id="deny", capability=WRITE.capability, effect="deny")
        ),
        _policy(
            PolicyRule(
                rule_id="narrow",
                capability=PREVIEW.capability,
                allowed_connector_ids=frozenset(),
            )
        ),
    ],
)
def test_unauthorized_tool_is_hidden(
    monkeypatch: pytest.MonkeyPatch, policy: PolicyDocument | None
) -> None:
    result = _search(monkeypatch, [_row(WRITE), _row(PREVIEW)], policy)
    assert result["capabilities"] == []


def test_write_without_preview_is_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _search(monkeypatch, [_row(WRITE)], _policy())["capabilities"] == []


def test_projection_drops_text_and_control_fields() -> None:
    schema = {
        "type": "object",
        "description": "synthetic",
        "properties": {
            "path": {"type": "string", "default": "synthetic", "examples": ["x"]},
            "confirm": {"type": "boolean"},
            "plan_state": {"type": "string"},
            "password": {"type": "string"},
        },
        "required": ["path"],
    }
    assert hub_service._project_input_schema(schema) == SCHEMA
    schema["required"] = ["path", "password"]
    assert hub_service._project_input_schema(schema) is None


def test_pagination_passes_one_hundred_items(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = SimpleNamespace(
        service_key="internal",
        driver_kind="internal_in_process",
        health_status="healthy",
    )
    entries = [
        (
            service,
            SimpleNamespace(
                tool_contract_id=f"demo.tool_{index:03d}",
                tool_contract_version="1.0.0",
                hub_tool_name=f"demo.tool_{index:03d}",
                mapping_version=None,
                risk_level="low",
                confirmation_policy="none",
            ),
            True,
        )
        for index in reversed(range(205))
    ]
    seen: list[str] = []
    sizes: list[int] = []
    cursor = None
    while True:
        page = _search(monkeypatch, entries, None, limit=100, cursor=cursor)
        sizes.append(len(page["capabilities"]))
        seen.extend(item["tool_contract_id"] for item in page["capabilities"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert sizes == [100, 100, 5]
    assert seen == sorted(cap.tool_contract_id for _s, cap, _r in entries)


@pytest.mark.parametrize("cursor", ["", "not base64!", "W10=", "e30="])
def test_invalid_cursor_is_rejected(
    monkeypatch: pytest.MonkeyPatch, cursor: str
) -> None:
    with pytest.raises(ApiError) as caught:
        _search(monkeypatch, [], None, cursor=cursor)
    assert caught.value.status_code == 400
