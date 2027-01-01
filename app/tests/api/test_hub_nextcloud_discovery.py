"""Hub discovery of per-tool Nextcloud capabilities (Issue #230).

Synthetic catalog rows and policies.  No database, upstream or credential.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Iterator

import pytest

from app.api import hub_requests, hub_service
from app.api.errors import ApiError
from app.api.mcp import nextcloud_gateway
from app.governance import nextcloud_link_gate
from app.governance.nextcloud_tool_ids import (
    per_tool_spec_for_tool,
    per_tool_specs,
)
from app.governance.policies import PolicyDocument, PolicyRule
from app.integrations.nextcloud_b2.read_projection import READ_PROJECTIONS
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)

TOOL = "files_mkdir"
WRITE = per_tool_spec_for_tool(TOOL)
PREVIEW = per_tool_spec_for_tool(TOOL, preview=True)
READ = per_tool_spec_for_tool("files_list")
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


@pytest.fixture(autouse=True)
def _relay_enabled() -> Iterator[None]:
    configure_nextcloud_relay(
        NextcloudRelayConfig(enabled=True, base_url="https://relay.example.com")
    )
    try:
        yield
    finally:
        configure_nextcloud_relay(None)


def _row(spec: Any) -> tuple[Any, Any, bool]:
    return _row_with(spec, SCHEMA)


def _declaration(schema: dict[str, Any], *, read: bool) -> dict[str, Any]:
    return {
        "input_schema": schema,
        "risk": {"side_effects": ["read_only" if read else "write"]},
        "confirmation_policy": "none" if read else "confirm",
        "request_template": {"method": "POST"},
    }


def _row_with(spec: Any, schema: dict[str, Any]) -> tuple[Any, Any, bool]:
    read = spec.is_preview or spec.gate_class == "read"
    # Same gates as batch onboarding: approval tools are stored dual-gated.
    policy, risk = "confirm", "medium"
    if read:
        policy, risk = "none", "low"
    elif spec.gate_class == "approval":
        policy, risk = "confirm_and_approve", "high"
    cap = SimpleNamespace(
        tool_contract_id=spec.contract_id,
        tool_contract_version=spec.version,
        hub_tool_name=spec.hub_tool_name,
        upstream_tool_name=spec.upstream_tool_name,
        mapping_version=spec.mapping_version,
        risk_level=risk,
        confirmation_policy=policy,
        declaration={
            **_declaration(schema, read=read),
            "confirmation_policy": policy,
        },
    )
    return SERVICE, cap, read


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
        hub_service, "active_nextcloud_policy", lambda *a, **k: policy
    )
    return hub_service.search_hub_capabilities(
        None, actor=SimpleNamespace(company_id=1, employee_id=7), **kwargs
    )


def test_only_the_authorized_write_row_is_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = _search(
        monkeypatch,
        [_row(WRITE), _row(PREVIEW), _row(READ)],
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


def test_switch_off_lists_no_nextcloud_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_nextcloud_relay(NextcloudRelayConfig())
    entries = [_row(WRITE), _row(PREVIEW)]
    assert _search(monkeypatch, entries, _policy())["capabilities"] == []
    assert hub_service.list_hub_services(
        None, actor=SimpleNamespace(company_id=1, employee_id=7)
    ) == {"services": []}


NAMED_SCHEMA = {
    "type": "object",
    "properties": {"name": {"type": "string"}, "category": {"type": "string"}},
    "required": ["name"],
    "additionalProperties": False,
}


def test_verified_contract_advertises_business_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = [_row_with(WRITE, NAMED_SCHEMA), _row_with(PREVIEW, NAMED_SCHEMA)]
    result = _search(monkeypatch, entries, _policy())
    assert result["capabilities"][0]["input_schema"] == NAMED_SCHEMA


def _submit(
    monkeypatch: pytest.MonkeyPatch,
    entry: tuple[Any, Any, bool],
    payload: dict[str, Any],
) -> Any:
    service, cap, _ = entry
    monkeypatch.setattr(
        hub_service,
        "resolve_callable_hub_capability",
        lambda *a, **k: (service, cap),
    )
    monkeypatch.setattr(
        hub_requests,
        "submit_nextcloud_relay_request",
        lambda *a, **k: k["payload"],
    )
    return hub_service.submit_hub_request(
        None,
        actor=SimpleNamespace(company_id=1, employee_id=7),
        idempotency_key="synthetic",
        payload=payload,
        hub_tool_name=cap.hub_tool_name,
    )


def test_verified_contract_accepts_business_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {"name": "synthetic", "category": "synthetic"}
    entry = _row_with(WRITE, NAMED_SCHEMA)
    assert _submit(monkeypatch, entry, payload) == payload


@pytest.mark.parametrize(
    "payload",
    [
        {"tool_name": "x"},
        {"arguments": {}},
        {"operation": "x"},
        {"Name": "x"},
        {"name": {"owner": "x"}},
        {"items": [{"name": "x"}]},
        {"employee_id": 1},
        {"resource_scope": {}},
        {"nested": {"execution_mode": "x"}},
    ],
)
def test_reserved_keys_stay_rejected(
    monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]
) -> None:
    with pytest.raises(ApiError) as caught:
        _submit(monkeypatch, _row_with(WRITE, NAMED_SCHEMA), payload)
    assert caught.value.status_code == 400


@pytest.mark.parametrize(
    "change",
    [
        {"tool_contract_id": "nextcloud.files.create"},
        {"tool_contract_id": "demo.create"},
        {"upstream_tool_name": "files_list"},
        {"declaration": {"input_schema": SCHEMA}},
    ],
)
def test_other_contracts_keep_name_reserved(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    entry = _row_with(WRITE, NAMED_SCHEMA)
    for field, value in change.items():
        setattr(entry[1], field, value)
    with pytest.raises(ApiError) as caught:
        _submit(monkeypatch, entry, {"name": "synthetic"})
    assert caught.value.status_code == 400


def _check_plan(
    monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
) -> bool:
    """Run the online plan check on one step whose schema allows any field."""
    monkeypatch.setattr(
        hub_requests,
        "_live_rbac_window",
        lambda *a, **k: (frozenset(), frozenset({"hub.read", "hub.write"})),
    )
    monkeypatch.setattr(
        hub_requests.nextcloud_requests,
        "unsupported_online_plan",
        lambda *a, **k: None,
    )
    expansion = SimpleNamespace(
        specs=[SimpleNamespace(step_id="write", argument_template=arguments)],
        resolutions=[
            {
                "step_id": "write",
                "driver_kind": SERVICE.driver_kind,
                "identity": SimpleNamespace(tool_contract_id=WRITE.contract_id),
                "capability_name": WRITE.capability,
                "declaration": {"input_schema": {"type": "object"}},
            }
        ],
    )
    return hub_requests._check_online_plan(
        None,
        actor=SimpleNamespace(company_id=1, employee_id=1),
        expansion=expansion,
        now=None,
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {"owner": "x"},
        {"scope_type": "x"},
        {"Owner": "x"},
        {"resource_scope": {}},
        {"nested": {"owner_principal_id": "x"}},
        {"items": [{"scope_type": "x"}]},
    ],
)
def test_plan_and_single_step_reject_the_same_server_fields(
    monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
) -> None:
    with pytest.raises(ApiError) as single:
        _submit(monkeypatch, _row_with(WRITE, {"type": "object"}), arguments)
    with pytest.raises(ApiError) as plan:
        _check_plan(monkeypatch, arguments)
    assert (plan.value.status_code, plan.value.code) == (
        single.value.status_code,
        single.value.code,
    )
    assert plan.value.status_code == 400


@pytest.mark.parametrize("key", ["confirm", "plan_state", "handoff_url"])
def test_plan_rejects_relay_control_fields(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    with pytest.raises(ApiError) as caught:
        _check_plan(monkeypatch, {"nested": {key: "x"}})
    assert caught.value.status_code == 400


def test_plan_keeps_business_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _check_plan(monkeypatch, {"name": "synthetic", "category": "synthetic"})


def test_server_owned_keys_cover_the_b2_lists() -> None:
    assert hub_service._NEXTCLOUD_SERVER_OWNED_KEYS >= (
        nextcloud_gateway._FORBIDDEN_IDENTITY_ARGUMENT_KEYS
        | nextcloud_gateway._FORBIDDEN_SCOPE_ARGUMENT_KEYS
    )


def _switches(*, relay: bool, read: bool) -> None:
    configure_nextcloud_relay(
        NextcloudRelayConfig(
            enabled=relay,
            read_enabled=read,
            base_url="https://relay.example.com",
        )
    )


def _read_policy(**limits: Any) -> PolicyDocument:
    return _policy(
        PolicyRule(rule_id="read", capability=READ.base_capability, **limits)
    )


@pytest.mark.parametrize(
    ("relay", "read", "listed"),
    [
        (False, False, []),
        (False, True, []),
        (True, False, [WRITE.contract_id]),
        (True, True, [WRITE.contract_id, READ.contract_id]),
    ],
)
def test_switches_decide_what_is_listed(
    monkeypatch: pytest.MonkeyPatch, relay: bool, read: bool, listed: list[str]
) -> None:
    _switches(relay=relay, read=read)
    result = _search(
        monkeypatch, [_row(WRITE), _row(PREVIEW), _row(READ)], _read_policy()
    )
    assert sorted(item["tool_contract_id"] for item in result["capabilities"]) == (
        sorted(listed)
    )


@pytest.mark.parametrize(
    "limits",
    [
        {"effect": "deny"},
        {"required_confirmation": True},
        {"required_approval": True},
        {"allowed_connector_ids": frozenset()},
    ],
)
def test_read_the_relay_would_refuse_is_hidden(
    monkeypatch: pytest.MonkeyPatch, limits: dict[str, Any]
) -> None:
    _switches(relay=True, read=True)
    result = _search(monkeypatch, [_row(READ)], _read_policy(**limits))
    assert result["capabilities"] == []


def test_gated_preview_hides_its_write(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = _policy(
        PolicyRule(
            rule_id="gated",
            capability=PREVIEW.capability,
            required_confirmation=True,
        )
    )
    result = _search(monkeypatch, [_row(WRITE), _row(PREVIEW)], policy)
    assert result["capabilities"] == []


@pytest.mark.parametrize(
    "field", ["hub_tool_name", "upstream_tool_name", "mapping_version"]
)
def test_read_with_a_drifted_mapping_is_hidden(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    _switches(relay=True, read=True)
    entry = _row(READ)
    setattr(entry[1], field, "synthetic")
    result = _search(monkeypatch, [entry], _read_policy())
    assert result["capabilities"] == []


def _read_schema(name: str, *, required: bool) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"path": {"type": "string"}, name: {"type": "string"}},
        "required": [name] if required else [],
        "additionalProperties": False,
    }


@pytest.mark.parametrize(
    "name", ["confirm", "confirm_shared", "plan_state", "owner", "resource_scope"]
)
def test_read_never_advertises_or_accepts_control_arguments(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _switches(relay=True, read=True)
    optional = _row_with(READ, _read_schema(name, required=False))
    result = _search(monkeypatch, [optional], _read_policy())
    assert list(result["capabilities"][0]["input_schema"]["properties"]) == ["path"]
    required = _row_with(READ, _read_schema(name, required=True))
    assert _search(monkeypatch, [required], _read_policy())["capabilities"] == []
    with pytest.raises(ApiError) as caught:
        _submit(monkeypatch, optional, {name: "synthetic"})
    assert caught.value.status_code == 400


def test_read_accepts_declared_business_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switches(relay=True, read=True)
    entry = _row_with(READ, NAMED_SCHEMA)
    result = _search(monkeypatch, [entry], _read_policy())
    assert result["capabilities"][0]["input_schema"] == NAMED_SCHEMA
    assert _submit(monkeypatch, entry, {"name": "synthetic"}) == {
        "name": "synthetic"
    }


@pytest.mark.parametrize("name", ["owner", "execution_mode", "plan_state"])
def test_plan_arguments_cannot_set_server_owned_names(name: str) -> None:
    declaration = {"input_schema": _read_schema(name, required=False)}
    with pytest.raises(ApiError) as caught:
        hub_requests._check_relay_arguments({name: "synthetic"}, declaration)
    assert caught.value.status_code == 400


def test_every_mapped_read_tool_has_a_result_projection() -> None:
    reads = {
        spec.upstream_tool_name
        for spec in per_tool_specs()
        if spec.gate_class == "read" and not spec.is_preview
    }
    assert reads <= set(READ_PROJECTIONS)


# ---------------------------------------------------------------------------
# Transfer-link gate (#233)
# ---------------------------------------------------------------------------

LINK_UID = "synthetic-link-tester"


class _Bindings:
    """Stands in for the session: the employee's active Nextcloud identities."""

    def __init__(self, *uids: str) -> None:
        self.uids = list(uids)

    def scalars(self, _statement: Any) -> Any:
        return SimpleNamespace(all=lambda: self.uids)


def _link_rows(tool: str) -> tuple[Any, Any, PolicyDocument]:
    write = per_tool_spec_for_tool(tool)
    preview = per_tool_spec_for_tool(tool, preview=True)
    policy = PolicyDocument(
        policy_set_id="polset_nextcloud",
        version="1.0.0",
        default_effect="deny",
        rules=(
            PolicyRule(
                rule_id="write",
                capability=write.base_capability,
                required_confirmation=True,
            ),
            PolicyRule(rule_id="preview", capability=preview.base_capability),
        ),
    )
    return _row(write), _row(preview), policy


def _set_gate(monkeypatch: pytest.MonkeyPatch, enabled: bool) -> None:
    for name, value in (
        (nextcloud_link_gate.ENV_LINK_DELIVERY_ENABLED, "true" if enabled else ""),
        (
            nextcloud_link_gate.ENV_LINK_DELIVERY_SANDBOX_URL,
            "https://sandbox.example.com",
        ),
        (nextcloud_link_gate.ENV_LINK_DELIVERY_TEST_UID, LINK_UID),
    ):
        monkeypatch.setenv(name, value)


LINK_CASES = [
    (False, (LINK_UID,), "link_delivery_not_authorized"),
    (True, (), "link_delivery_account_denied"),
    (True, ("synthetic-other",), "link_delivery_account_denied"),
    (True, (LINK_UID, "synthetic-other"), "link_delivery_account_denied"),
    (True, (LINK_UID,), None),
]


@pytest.mark.parametrize("tool", sorted(nextcloud_link_gate.LINK_TOOLS))
@pytest.mark.parametrize(("enabled", "uids", "refusal"), LINK_CASES)
def test_link_tool_discovery_and_submit_follow_the_gate(
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    enabled: bool,
    uids: tuple[str, ...],
    refusal: str | None,
) -> None:
    _set_gate(monkeypatch, enabled)
    write, preview, policy = _link_rows(tool)
    monkeypatch.setattr(
        hub_service,
        "_reverify_hub_actor",
        lambda *a, **k: (frozenset(), frozenset({"hub.read", "hub.write"})),
    )
    monkeypatch.setattr(
        hub_service, "_visible_entries", lambda *a, **k: [write, preview]
    )
    monkeypatch.setattr(hub_service, "active_nextcloud_policy", lambda *a, **k: policy)
    monkeypatch.setattr(
        hub_service,
        "resolve_callable_hub_capability",
        lambda *a, **k: (write[0], write[1]),
    )
    submitted: list[Any] = []
    monkeypatch.setattr(
        hub_requests,
        "submit_nextcloud_relay_request",
        lambda *a, **k: submitted.append(k) or {},
    )
    session = _Bindings(*uids)
    actor = SimpleNamespace(company_id=1, employee_id=7)

    listed = hub_service.search_hub_capabilities(session, actor=actor)
    assert len(listed["capabilities"]) == (1 if refusal is None else 0)

    def submit() -> None:
        hub_service.submit_hub_request(
            session,
            actor=actor,
            idempotency_key="synthetic",
            payload={"path": "synthetic"},
            hub_tool_name=write[1].hub_tool_name,
        )

    if refusal is None:
        submit()
        assert len(submitted) == 1
    else:
        with pytest.raises(ApiError) as caught:
            submit()
        assert (caught.value.status_code, caught.value.code) == (403, refusal)
        assert submitted == []


@pytest.mark.parametrize(("enabled", "uids", "refusal"), LINK_CASES)
def test_client_plans_follow_the_gate(
    monkeypatch: pytest.MonkeyPatch,
    enabled: bool,
    uids: tuple[str, ...],
    refusal: str | None,
) -> None:
    _set_gate(monkeypatch, enabled)
    spec = per_tool_spec_for_tool("files_upload")
    expansion = SimpleNamespace(
        specs=[SimpleNamespace(step_id="write", argument_template={})],
        resolutions=[
            {
                "step_id": "write",
                "driver_kind": "mcp_streamable_http",
                "identity": SimpleNamespace(tool_contract_id=spec.contract_id),
                "declaration": {},
                "capability_name": spec.capability,
            }
        ],
    )
    monkeypatch.setattr(
        hub_requests,
        "_live_rbac_window",
        lambda *a, **k: (frozenset(), frozenset({"hub.read", "hub.write"})),
    )
    monkeypatch.setattr(
        hub_requests.nextcloud_requests, "unsupported_online_plan", lambda *a: None
    )
    monkeypatch.setattr(hub_requests, "_check_relay_arguments", lambda *a, **k: None)

    def check() -> bool:
        return hub_requests._check_online_plan(
            _Bindings(*uids),
            actor=SimpleNamespace(employee_id=7),
            expansion=expansion,
            now=None,
        )

    if refusal is None:
        assert check()
    else:
        with pytest.raises(ApiError) as caught:
            check()
        assert caught.value.code == refusal


@pytest.mark.parametrize(("enabled", "uids", "refusal"), LINK_CASES)
def test_replayed_relay_follows_the_gate(
    monkeypatch: pytest.MonkeyPatch,
    enabled: bool,
    uids: tuple[str, ...],
    refusal: str | None,
) -> None:
    _set_gate(monkeypatch, enabled)
    spec = per_tool_spec_for_tool("files_checkout")
    step = SimpleNamespace(step_id="write", tool_contract_id=spec.contract_id)
    seen: dict[str, Any] = {}

    class _Session(_Bindings):
        def scalar(self, _statement: Any) -> Any:
            return SimpleNamespace(revision_state="active")

    for name, value in (
        ("_relay_applies", lambda req: True),
        ("_is_requester", lambda *a: True),
        (
            "_live_rbac_window",
            lambda *a, **k: (frozenset(), frozenset({"hub.write"})),
        ),
    ):
        monkeypatch.setattr(hub_requests, name, value)
    monkeypatch.setattr(hub_requests.handoffs, "require_live_origin", lambda *a, **k: None)
    monkeypatch.setattr(
        hub_requests.nextcloud_requests,
        "find_relay_steps",
        lambda *a, **k: [(step, step)],
    )
    monkeypatch.setattr(
        hub_requests.nextcloud_requests,
        "ensure_relay_handoff",
        lambda *a, **k: seen.update(may_create=k["may_create"])
        or SimpleNamespace(status="PENDING", handoff_id="synthetic"),
    )
    monkeypatch.setattr(
        hub_requests.nextcloud_requests,
        "project_relay",
        lambda **k: seen.update(link_allowed=k["link_allowed"]) or {},
    )

    view = hub_requests._with_relays(
        _Session(*uids),
        actor=SimpleNamespace(company_id=1, employee_id=7, governance=None),
        req=SimpleNamespace(company_id=1, id=1, status="in_progress"),
        view={"revision": 1},
        now=None,
    )

    allowed = refusal is None
    assert seen == {"may_create": allowed, "link_allowed": allowed}
    assert view["relays"][0].get("reason_code") == refusal
