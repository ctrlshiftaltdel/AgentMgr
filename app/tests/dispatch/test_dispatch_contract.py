"""Pure contract normalization and hashing tests (no database, no network)."""

from __future__ import annotations

import copy
import json
import re

import pytest

from app.dispatch.catalog import contract
from app.dispatch.catalog.contract import (
    CANONICALIZATION_VERSION,
    CONTRACT_HASH_ALGORITHM,
    SUPPORTED_DRIVER_KINDS,
    SUPPORTED_TRANSPORT_PROTOCOLS,
    TRANSPORT_DRIVER_COMPATIBILITY,
    TRANSPORT_ENDPOINT_SCHEMES,
    build_service_contract_document,
    canonical_json_bytes,
    contract_hash,
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.errors import CatalogError
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    copy_declaration,
    service_declaration,
)

_HEX64 = re.compile(r"^[a-f0-9]{64}$")


class _AcceptAllResolver(FakeResolver):
    """Resolves every whitelisted test host to one constructed global address."""


def _service_contract(**overrides):
    resolver = _AcceptAllResolver()
    normalized = normalize_service_declaration(
        service_declaration(**overrides), resolver=resolver
    )
    return normalized


def test_canonical_json_ignores_key_order_and_whitespace() -> None:
    first = json.loads('{"b": 2, "a": {"y": [3, 4], "x": "值"}}')
    second = json.loads(
        '{\n  "a": {"x": "值", "y": [3, 4]},\n  "b": 2\n}'
    )
    assert canonical_json_bytes(first) == canonical_json_bytes(second)
    assert canonical_json_bytes(first) == '{"a":{"x":"值","y":[3,4]},"b":2}'.encode(
        "utf-8"
    )
    assert contract_hash(first) == contract_hash(second)


def test_service_hash_is_64_lowercase_hex_and_order_insensitive() -> None:
    resolver = FakeResolver()
    first = normalize_service_declaration(
        service_declaration(), resolver=resolver
    )
    reordered = service_declaration()
    reordered = dict(reversed(list(reordered.items())))
    omitted_nulls = service_declaration()
    omitted_nulls.pop("oauth_discovery_url")
    omitted_nulls.pop("callback_url")
    omitted_nulls.pop("webhook_url")
    second = normalize_service_declaration(omitted_nulls, resolver=resolver)
    third = normalize_service_declaration(reordered, resolver=resolver)
    assert first == second == third
    digest = hash_service_contract(first)
    assert _HEX64.fullmatch(digest)
    assert digest == digest.lower()
    assert CONTRACT_HASH_ALGORITHM == "sha256"
    assert CANONICALIZATION_VERSION == "dispatch-contract-v1"


@pytest.mark.parametrize(
    "overrides",
    [
        {"service_key": "other_service"},
        {"name": "Other Name"},
        {"transport_protocol": "mcp_streamable_http"},
        {"endpoint_url": "https://docs.example.com/v2"},
        {"oauth_discovery_url": "https://api.example.com/.well-known"},
        {"callback_url": "https://api.example.com/callback"},
        {"webhook_url": "https://api.example.com/webhook"},
        {"auth_mode": "api_key_header"},
        {"driver_kind": "mcp_streamable_http"},
        {
            "egress_policy": {
                **service_declaration()["egress_policy"],
                "allowed_ports": [8443],
            }
        },
    ],
)
def test_service_contract_hash_changes_for_every_field(overrides) -> None:
    baseline = _service_contract()
    changed = _service_contract(**overrides)
    assert hash_service_contract(baseline) != hash_service_contract(changed)


@pytest.mark.parametrize(
    "overrides",
    [
        {
            "endpoint_url": "https://docs.example.com/v2",
        },
        {
            "oauth_discovery_url": "https://api.example.com/.well-known",
        },
        {"callback_url": "https://api.example.com/callback"},
        {"webhook_url": "https://api.example.com/webhook"},
        {"service_key": "other_service"},
        {"name": "Other Service Name"},
        {"transport_protocol": "mcp_streamable_http"},
        {"auth_mode": "api_key_header"},
        {"driver_kind": "mcp_streamable_http"},
        {
            "egress_policy": {
                **service_declaration()["egress_policy"],
                "allow_redirects": True,
            }
        },
    ],
)
def test_capability_hash_changes_when_service_contract_field_changes(overrides) -> None:
    service = _service_contract()
    changed_service = _service_contract(**overrides)
    capability = normalize_capability_declaration(capability_declaration())
    base = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.0",
        declaration=capability,
    )
    changed = hash_capability_contract(
        service_contract=changed_service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.0",
        declaration=capability,
    )
    assert _HEX64.fullmatch(base)
    assert base != changed


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"type": "integer"}
        ),
        lambda d: d["output_schema"]["properties"]["status"].update(
            {"description": "changed"}
        ),
        lambda d: d["request_template"].update({"method": "POST"}),
        lambda d: d["request_template"].update({"path": "/expenses/v2"}),
        lambda d: d["response_size_limit"].update({"max_bytes": 131072}),
        lambda d: d["risk"].update({"level": "high"}),
        lambda d: d["risk"].update({"side_effects": ["read_only", "write"]}),
        lambda d: d["required_permissions"].append("expense.write"),
        lambda d: d.update({"confirmation_policy": "confirm"}),
        lambda d: d["timeout"].update({"seconds": 60}),
        lambda d: d["budget"].update({"max_calls": 2}),
        lambda d: d["hooks"]["verification"].update(
            {"strategy": "semantic_compare"}
        ),
        lambda d: d.update(
            {
                "compensation": {
                    "tool_contract_id": "expense.refund",
                    "tool_contract_version": "1.0.0",
                }
            }
        ),
        lambda d: d["direct_bypass_risk"].update(
            {"description": "other bypass description"}
        ),
    ],
    ids=[
        "input_schema",
        "output_schema",
        "request_method",
        "request_path",
        "response_limit",
        "risk_level",
        "risk_side_effects",
        "required_permissions",
        "confirmation_policy",
        "timeout",
        "budget",
        "hooks",
        "compensation",
        "direct_bypass_risk",
    ],
)
def test_capability_hash_changes_for_every_declaration_field(mutator) -> None:
    service = _service_contract()
    baseline_declaration = normalize_capability_declaration(capability_declaration())
    changed_raw = copy_declaration(capability_declaration())
    mutator(changed_raw)
    changed_declaration = normalize_capability_declaration(changed_raw)
    base = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.0",
        declaration=baseline_declaration,
    )
    changed = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.0",
        declaration=changed_declaration,
    )
    assert base != changed


def test_capability_hash_changes_for_identifier_and_version() -> None:
    service = _service_contract()
    declaration = normalize_capability_declaration(capability_declaration())
    base = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.0",
        declaration=declaration,
    )
    other_id = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.submit",
        tool_contract_version="1.0.0",
        declaration=declaration,
    )
    other_version = hash_capability_contract(
        service_contract=service,
        tool_contract_id="expense.read",
        tool_contract_version="1.0.1",
        declaration=declaration,
    )
    assert len({base, other_id, other_version}) == 3


def test_service_contract_document_includes_egress_and_endpoints() -> None:
    normalized = _service_contract(
        oauth_discovery_url="https://api.example.com/discovery"
    )
    document = build_service_contract_document(normalized)
    assert document["endpoints"]["endpoint_url"] == "https://api.example.com/v1"
    assert document["endpoints"]["oauth_discovery_url"] == (
        "https://api.example.com/discovery"
    )
    assert document["auth"] == {
        "auth_mode": "oauth2_client_credentials",
        "driver_kind": "http_template",
    }
    assert document["egress_policy"] == normalized["egress_policy"]


@pytest.mark.parametrize(
    "missing_field",
    [
        "service_key",
        "name",
        "transport_protocol",
        "endpoint_url",
        "auth_mode",
        "driver_kind",
        "egress_policy",
    ],
)
def test_service_declaration_missing_field_is_rejected(missing_field) -> None:
    raw = service_declaration()
    raw.pop(missing_field)
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(raw, resolver=FakeResolver())
    assert excinfo.value.code == "invalid_declaration"


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"transport_protocol": "grpc"}, "unsupported_transport_protocol"),
        ({"transport_protocol": "mcp_stdio"}, "unsupported_transport_protocol"),
        ({"auth_mode": "magic_token"}, "unsupported_auth_mode"),
        ({"driver_kind": "shell"}, "unsupported_driver_kind"),
        ({"driver_kind": "mcp_stdio"}, "unsupported_driver_kind"),
        ({"service_key": "BadKey"}, "invalid_declaration"),
        ({"unknown_field": "x"}, "invalid_declaration"),
    ],
)
def test_service_declaration_invalid_values_are_rejected(overrides, code) -> None:
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(service_declaration(**overrides), resolver=FakeResolver())
    assert excinfo.value.code == code


@pytest.mark.parametrize(
    "url_field",
    ["endpoint_url", "oauth_discovery_url", "callback_url", "webhook_url"],
)
def test_every_service_url_field_is_validated(url_field) -> None:
    overrides = {url_field: "https://forbidden.example.net/hook"}
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(
            service_declaration(**overrides), resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_host_denied"


@pytest.mark.parametrize(
    ("overrides", "field", "reason"),
    [
        (
            {
                "transport_protocol": "https",
                "endpoint_url": "http://api.example.com/v1",
                "egress_policy": {
                    "allowed_schemes": ["http", "https"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.endpoint_url",
            "transport_protocol_mismatch",
        ),
        (
            {
                "transport_protocol": "http",
                "endpoint_url": "https://api.example.com/v1",
            },
            "service.endpoint_url",
            "transport_protocol_mismatch",
        ),
        (
            {
                "transport_protocol": "http",
                "endpoint_url": "http://api.example.com/v1",
                "driver_kind": "mcp_streamable_http",
                "egress_policy": {
                    "allowed_schemes": ["http"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.driver_kind",
            "transport_protocol_mismatch",
        ),
    ],
)
def test_service_transport_and_driver_consistency_is_enforced(
    overrides, field, reason
) -> None:
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(
            service_declaration(**overrides), resolver=FakeResolver()
        )
    assert excinfo.value.code == "invalid_declaration"
    assert excinfo.value.context.get("field") == field
    assert excinfo.value.context.get("reason") == reason


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {
            "transport_protocol": "mcp_streamable_http",
            "driver_kind": "mcp_streamable_http",
        },
        {"driver_kind": "mcp_streamable_http"},
        {
            "transport_protocol": "mcp_streamable_http",
            "driver_kind": "http_template",
        },
        {
            "transport_protocol": "http",
            "endpoint_url": "http://api.example.com/v1",
            "egress_policy": {
                "allowed_schemes": ["http"],
                "allowed_hosts": ["api.example.com"],
            },
        },
    ],
)
def test_valid_transport_and_driver_combinations_are_accepted(overrides) -> None:
    normalized = normalize_service_declaration(
        service_declaration(**overrides), resolver=FakeResolver()
    )
    assert normalized["transport_protocol"] == overrides.get(
        "transport_protocol", "https"
    )
    assert normalized["driver_kind"] == overrides.get(
        "driver_kind", "http_template"
    )


@pytest.mark.parametrize(
    "missing_field",
    [
        "input_schema",
        "output_schema",
        "request_template",
        "response_size_limit",
        "risk",
        "required_permissions",
        "confirmation_policy",
        "timeout",
        "budget",
        "hooks",
        "direct_bypass_risk",
    ],
)
def test_capability_declaration_missing_field_is_rejected(missing_field) -> None:
    raw = capability_declaration()
    raw.pop(missing_field)
    with pytest.raises(CatalogError) as excinfo:
        normalize_capability_declaration(raw)
    assert excinfo.value.code == "invalid_declaration"


def test_capability_compensation_is_optional_and_normalized() -> None:
    raw = capability_declaration()
    raw.pop("compensation")
    normalized = normalize_capability_declaration(raw)
    assert normalized["compensation"] is None
    explicit = capability_declaration(compensation=None)
    assert normalize_capability_declaration(explicit) == normalized


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d["input_schema"].pop("type"),
        lambda d: d["input_schema"].update({"type": "banana"}),
        lambda d: d["input_schema"].update({"required": ["missing_prop"]}),
        lambda d: d["input_schema"].update({"properties": "not-a-map"}),
        lambda d: d["input_schema"].update({"unknown_keyword": True}),
        lambda d: d["input_schema"].update(
            {"properties": {1: {"type": "string"}}}
        ),
        lambda d: d.update(
            {
                "input_schema": {
                    "type": "array",
                    "items": {"type": "string"},
                    "required": ["x"],
                }
            }
        ),
        lambda d: d.update(
            {"input_schema": {"type": "string", "properties": {}}}
        ),
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"maxLength": "oops"}
        ),
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"minLength": -1}
        ),
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"minimum": True}
        ),
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"maximum": "10"}
        ),
        lambda d: d["input_schema"]["properties"]["claim_id"].update(
            {"minimum": 1.5}
        ),
        lambda d: d["output_schema"].update({"items": {"type": "string"}}),
        lambda d: d["request_template"].update({"method": "TRACE"}),
        lambda d: d["request_template"].update({"path": "https://evil.example.net"}),
        lambda d: d["request_template"].update({"path": "//evil.example.net"}),
        lambda d: d["request_template"].update({"path": "/../secret"}),
        lambda d: d["request_template"]["headers"].update(
            {"X-Test": "ok\r\nInjected: yes"}
        ),
        lambda d: d["request_template"]["headers"].update({"X-Test": "ok\r"}),
        lambda d: d["request_template"]["headers"].update({"X-Test": "ok\n"}),
        lambda d: d["request_template"]["headers"].update({"X-Test": "ok\x00"}),
        lambda d: d["request_template"]["headers"].update({"X-Test": "ok\t"}),
        lambda d: d["request_template"]["headers"].update({"X-Test": "ok\x7f"}),
        lambda d: d["request_template"]["headers"].update(
            {"accept": "text/plain"}
        ),
        lambda d: d["input_schema"].update({"description": b"bytes"}),
        lambda d: d["hooks"]["verification"].update({"bad": {1, 2}}),
        lambda d: d["hooks"]["verification"].update(
            {"bad": float("nan")}
        ),
        lambda d: d["hooks"]["verification"].update(
            {"bad": float("inf")}
        ),
        lambda d: d["hooks"]["verification"].update({"bad": 1.5}),
        lambda d: d["hooks"]["verification"].update({1: "non-string-key"}),
        lambda d: d.update({"risk": None}),
        lambda d: d.update({"input_schema": None}),
        lambda d: d["response_size_limit"].update({"max_bytes": 0}),
        lambda d: d["response_size_limit"].update({"max_bytes": 1.5}),
        lambda d: d["risk"].update({"level": "extreme"}),
        lambda d: d["risk"].update({"side_effects": [""]}),
        lambda d: d.update({"required_permissions": ["Expense Read"]}),
        lambda d: d.update({"required_permissions": ["a", "a"]}),
        lambda d: d.update({"confirmation_policy": "auto"}),
        lambda d: d["timeout"].update({"seconds": 0}),
        lambda d: d["timeout"].update({"seconds": 1000000}),
        lambda d: d["budget"].update({"max_calls": 0}),
        lambda d: d["hooks"].pop("verification"),
        lambda d: d.update({"hooks": {"verification": {}, "idempotency": {"a": 1}, "reconciliation": {"b": 2}}}),
        lambda d: d.update(
            {
                "compensation": {
                    "tool_contract_id": "expense.refund",
                    "tool_contract_version": "v1",
                }
            }
        ),
        lambda d: d["direct_bypass_risk"].pop("declared"),
        lambda d: d["direct_bypass_risk"].update({"description": ""}),
        lambda d: d.update({"unexpected": True}),
    ],
)
def test_capability_declaration_invalid_structures_are_rejected(mutator) -> None:
    raw = copy_declaration(capability_declaration())
    mutator(raw)
    with pytest.raises(CatalogError) as excinfo:
        normalize_capability_declaration(raw)
    assert excinfo.value.code == "invalid_declaration"


@pytest.mark.parametrize(
    "value",
    [
        b"bytes",
        {1: "non-string-key"},
        {1, 2},
        1.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        object(),
    ],
    ids=[
        "bytes",
        "non-string-key",
        "set",
        "finite-float",
        "nan",
        "inf",
        "neg-inf",
        "object",
    ],
)
def test_canonical_json_bytes_rejects_non_json_values(value) -> None:
    with pytest.raises(CatalogError) as excinfo:
        canonical_json_bytes(value)
    assert excinfo.value.code == "invalid_declaration"


def test_canonical_json_bytes_handles_none_and_bools() -> None:
    assert canonical_json_bytes(None) == b"null"
    assert canonical_json_bytes({"ok": True, "missing": None}) == (
        b'{"missing":null,"ok":true}'
    )


def test_mcp_stdio_is_excluded_from_supported_transport_and_driver_lists() -> None:
    assert SUPPORTED_TRANSPORT_PROTOCOLS == {
        "https",
        "http",
        "mcp_streamable_http",
        "internal_in_process",
    }
    assert SUPPORTED_DRIVER_KINDS == {
        "http_template",
        "mcp_streamable_http",
        "internal_in_process",
    }
    assert set(TRANSPORT_ENDPOINT_SCHEMES) == set(SUPPORTED_TRANSPORT_PROTOCOLS)
    assert set(TRANSPORT_DRIVER_COMPATIBILITY) == set(
        SUPPORTED_TRANSPORT_PROTOCOLS
    )
    assert "mcp_stdio" not in SUPPORTED_TRANSPORT_PROTOCOLS
    assert "mcp_stdio" not in SUPPORTED_DRIVER_KINDS
    for schemes in TRANSPORT_ENDPOINT_SCHEMES.values():
        assert schemes <= {"http", "https"}
    for drivers in TRANSPORT_DRIVER_COMPATIBILITY.values():
        assert drivers <= SUPPORTED_DRIVER_KINDS


def test_request_template_headers_allow_ascii_spaces() -> None:
    raw = capability_declaration()
    raw["request_template"]["headers"] = {
        "Authorization": "Bearer abc",
        "Accept": "application/json, text/plain",
        "Content-Type": "application/json; charset=utf-8",
    }
    normalized = normalize_capability_declaration(raw)
    assert normalized["request_template"]["headers"] == {
        "authorization": "Bearer abc",
        "accept": "application/json, text/plain",
        "content-type": "application/json; charset=utf-8",
    }


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        (
            {
                "transport_protocol": "mcp_streamable_http",
                "driver_kind": "mcp_streamable_http",
                "endpoint_url": "http://api.example.com/v1",
                "egress_policy": {
                    "allowed_schemes": ["http"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.endpoint_url",
        ),
        (
            {
                "transport_protocol": "mcp_streamable_http",
                "driver_kind": "http_template",
                "endpoint_url": "http://api.example.com/v1",
                "egress_policy": {
                    "allowed_schemes": ["http"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.endpoint_url",
        ),
        (
            {
                "transport_protocol": "https",
                "driver_kind": "mcp_streamable_http",
                "endpoint_url": "http://api.example.com/v1",
                "egress_policy": {
                    "allowed_schemes": ["http", "https"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.endpoint_url",
        ),
        (
            {
                "transport_protocol": "http",
                "driver_kind": "mcp_streamable_http",
                "endpoint_url": "http://api.example.com/v1",
                "egress_policy": {
                    "allowed_schemes": ["http"],
                    "allowed_hosts": ["api.example.com"],
                },
            },
            "service.driver_kind",
        ),
    ],
)
def test_mcp_streamable_http_requires_https_endpoint(overrides, field) -> None:
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(
            service_declaration(**overrides), resolver=FakeResolver()
        )
    assert excinfo.value.code == "invalid_declaration"
    assert excinfo.value.context["field"] == field


def test_mcp_streamable_http_defensive_check_rejects_plaintext_when_matrix_relaxed(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        contract,
        "TRANSPORT_ENDPOINT_SCHEMES",
        {
            **TRANSPORT_ENDPOINT_SCHEMES,
            "mcp_streamable_http": frozenset({"http", "https"}),
        },
    )
    with pytest.raises(CatalogError) as excinfo:
        normalize_service_declaration(
            service_declaration(
                transport_protocol="mcp_streamable_http",
                driver_kind="mcp_streamable_http",
                endpoint_url="http://api.example.com/v1",
                egress_policy={
                    "allowed_schemes": ["http"],
                    "allowed_hosts": ["api.example.com"],
                },
            ),
            resolver=FakeResolver(),
        )
    assert excinfo.value.code == "invalid_declaration"
    assert excinfo.value.context["field"] == "service.endpoint_url"
    assert excinfo.value.context["reason"] == "mcp_streamable_http_requires_https"


def test_mcp_streamable_http_with_https_endpoint_and_http_template_valid() -> None:
    normalized = normalize_service_declaration(
        service_declaration(
            transport_protocol="mcp_streamable_http",
            driver_kind="http_template",
            endpoint_url="https://api.example.com/v1",
        ),
        resolver=FakeResolver(),
    )
    assert normalized["transport_protocol"] == "mcp_streamable_http"
    assert normalized["driver_kind"] == "http_template"
    assert normalized["endpoint_url"].startswith("https://")
