"""Pure unit tests for unified Hub auth helpers and task auth-source schema."""

from __future__ import annotations

import pytest

from app.api.hub_auth import (
    FORBIDDEN_IDENTITY_HEADERS,
    _server_request_id,
    find_forged_identity_headers,
    has_duplicate_authorization_headers,
    has_required_scopes,
    narrow_scopes,
)
from app.tasks.auth_source import (
    contract_declaration_is_read_only,
    derive_required_auth_scopes,
    extract_task_auth_source,
    normalize_task_auth_source,
)
from app.tasks.errors import TaskError


@pytest.mark.parametrize("header_name", sorted(FORBIDDEN_IDENTITY_HEADERS))
def test_find_forged_identity_headers_detects_all_variants(
    header_name: str,
) -> None:
    assert find_forged_identity_headers({header_name: "123"}) == (header_name,)
    assert find_forged_identity_headers({header_name.upper(): ""}) == (header_name,)
    assert find_forged_identity_headers(
        [(header_name.encode("latin-1"), b"spoofed"), (b"authorization", b"Bearer x")]
    ) == (header_name,)


def test_find_forged_identity_headers_allows_safe_headers() -> None:
    assert find_forged_identity_headers(
        {
            "Authorization": "Bearer placeholder",
            "Content-Type": "application/json",
            "X-Request-Id": "req-1",
        }
    ) == ()
    assert find_forged_identity_headers(None) == ()


def test_has_duplicate_authorization_headers() -> None:
    assert has_duplicate_authorization_headers(None) is False
    assert has_duplicate_authorization_headers({"Authorization": "Bearer a"}) is False
    assert has_duplicate_authorization_headers([("Authorization", "Bearer a")]) is False
    assert (
        has_duplicate_authorization_headers(
            [("Authorization", "Bearer a"), ("authorization", "Bearer b")]
        )
        is True
    )
    assert (
        has_duplicate_authorization_headers(
            [(b"Authorization", b"Bearer a"), (b"authorization", b"Bearer b")]
        )
        is True
    )


def test_scope_helpers() -> None:
    assert has_required_scopes(["hub.read", "hub.write"], ["hub.read"]) is True
    assert has_required_scopes(["hub.read"], ["hub.read", "hub.write"]) is False
    assert narrow_scopes(["hub.write", "hub.read", "extra"], ["hub.read", "hub.write"]) == (
        "hub.read",
        "hub.write",
    )


def test_normalize_task_auth_source_valid_hub_token() -> None:
    normalized = normalize_task_auth_source(
        {
            "source_kind": "hub_token",
            "company_id": 1,
            "employee_id": 2,
            "token_id": 3,
            "audience": "hub",
            "scopes": ["hub.write", "hub.read"],
        }
    )
    assert normalized == {
        "source_kind": "hub_token",
        "company_id": 1,
        "employee_id": 2,
        "token_id": 3,
        "audience": "hub",
        "scopes": ["hub.read", "hub.write"],
    }
    assert extract_task_auth_source({"hub_authorization": normalized}) == normalized


def test_normalize_task_auth_source_valid_channel_binding() -> None:
    normalized = normalize_task_auth_source(
        {
            "source_kind": "channel_binding",
            "company_id": 1,
            "employee_id": 2,
            "channel_type": "wechat",
            "channel_binding_id": 9,
            "scopes": ["hub.read"],
        }
    )
    assert normalized == {
        "source_kind": "channel_binding",
        "company_id": 1,
        "employee_id": 2,
        "channel_type": "wechat",
        "channel_binding_id": 9,
        "scopes": ["hub.read"],
    }


@pytest.mark.parametrize(
    "bad_source",
    [
        {"source_kind": "hub_token", "company_id": 1, "employee_id": 2, "token_id": 3, "audience": "other"},
        {"source_kind": "hub_token", "company_id": 1, "employee_id": 2, "token_id": 3, "audience": "hub", "plaintext_token": "x"},
        {"source_kind": "hub_token", "company_id": 1, "employee_id": 2, "token_id": 3, "audience": "hub", "token_hash": "x"},
        {"source_kind": "hub_token", "company_id": 1, "employee_id": 2, "token_id": 3, "audience": "hub", "client_secret": "x"},
        {"source_kind": "channel_binding", "company_id": 1, "employee_id": 2, "channel_type": "", "channel_binding_id": 1},
        {"source_kind": "internal", "company_id": 1, "employee_id": 2},
        {"source_kind": "hub_token", "company_id": True, "employee_id": 2, "token_id": 3, "audience": "hub"},
    ],
)
def test_normalize_task_auth_source_rejects_invalid_or_secret_fields(
    bad_source: dict,
) -> None:
    with pytest.raises(TaskError) as exc_info:
        normalize_task_auth_source(bad_source)
    assert exc_info.value.reason_code == "identity_unverified"


def _decl(
    *,
    method: str = "GET",
    side_effects: list[str] | None = None,
    confirmation_policy: str = "none",
    compensation: dict | None = None,
) -> dict:
    return {
        "request_template": {"method": method, "path": "/items/{id}"},
        "risk": {
            "level": "low",
            "side_effects": ["read_only"] if side_effects is None else side_effects,
        },
        "confirmation_policy": confirmation_policy,
        "compensation": compensation,
    }


def test_contract_declaration_is_read_only_rules() -> None:
    assert contract_declaration_is_read_only(None) is False
    assert contract_declaration_is_read_only({}) is False
    assert contract_declaration_is_read_only(_decl(method="GET", side_effects=["read_only"])) is True
    assert contract_declaration_is_read_only(_decl(method="GET", side_effects=["none"])) is True
    assert (
        contract_declaration_is_read_only(
            _decl(method="POST", side_effects=["read_only"]),
            driver_kind="mcp_streamable_http",
        )
        is True
    )
    assert (
        contract_declaration_is_read_only(
            _decl(method="POST", side_effects=["read_only"]),
            driver_kind="http_template",
        )
        is False
    )
    assert (
        contract_declaration_is_read_only(
            _decl(method="POST", side_effects=["read_only"]),
            driver_kind=None,
        )
        is False
    )
    assert (
        contract_declaration_is_read_only(
            _decl(method="POST", side_effects=["write"]),
            driver_kind="mcp_streamable_http",
        )
        is False
    )
    assert contract_declaration_is_read_only(_decl(method="GET", side_effects=[])) is False
    assert contract_declaration_is_read_only(_decl(method="GET", side_effects=["write"])) is False
    assert (
        contract_declaration_is_read_only(
            _decl(method="GET", side_effects=["read_only", "write"])
        )
        is False
    )
    assert (
        contract_declaration_is_read_only(
            _decl(method="GET", confirmation_policy="confirm")
        )
        is False
    )
    assert (
        contract_declaration_is_read_only(
            _decl(
                method="GET",
                compensation={
                    "tool_contract_id": "item.undo",
                    "tool_contract_version": "1.0.0",
                },
            )
        )
        is False
    )


def test_derive_required_auth_scopes() -> None:
    # Missing contract declarations always fail closed, even for read-style names.
    assert derive_required_auth_scopes(["expense.read@1.0.0"]) == ("hub.write",)
    assert derive_required_auth_scopes(["invoice.check@1.0.0"]) == ("hub.write",)
    assert derive_required_auth_scopes([]) == ("hub.write",)

    # Read-style name with a write contract fails closed to hub.write.
    assert derive_required_auth_scopes(
        ["invoice.check@1.0.0"],
        contract_declarations={
            "invoice.check@1.0.0": _decl(method="POST", side_effects=["write"])
        },
        driver_kinds={"invoice.check@1.0.0": "http_template"},
    ) == ("hub.write",)

    # Proven read-only contracts allow hub.read.
    assert derive_required_auth_scopes(
        ["expense.read@1.0.0"],
        contract_declarations={"expense.read@1.0.0": _decl(method="GET")},
    ) == ("hub.read",)
    assert derive_required_auth_scopes(
        ["expense.list@1.0.0", "expense.get@1.0.0"],
        contract_declarations={
            "expense.list@1.0.0": _decl(method="GET", side_effects=["read_only"]),
            "expense.get@1.0.0": _decl(method="POST", side_effects=["none"]),
        },
        driver_kinds={
            "expense.list@1.0.0": "http_template",
            "expense.get@1.0.0": "mcp_streamable_http",
        },
    ) == ("hub.read",)

    # Mixed proven read-only + write (or missing) fails closed to hub.write.
    assert derive_required_auth_scopes(
        ["expense.read@1.0.0", "expense.submit@1.0.0"],
        contract_declarations={
            "expense.read@1.0.0": _decl(method="GET"),
            "expense.submit@1.0.0": _decl(method="POST", side_effects=["write"]),
        },
    ) == ("hub.write",)
    assert derive_required_auth_scopes(
        ["expense.read@1.0.0", "expense.unknown@1.0.0"],
        contract_declarations={"expense.read@1.0.0": _decl(method="GET")},
    ) == ("hub.write",)

    # Explicit required scopes always union with derived scopes.
    assert derive_required_auth_scopes(
        ["expense.read@1.0.0"],
        contract_declarations={"expense.read@1.0.0": _decl(method="GET")},
        explicit_required_scopes=["hub.admin"],
    ) == ("hub.admin", "hub.read")


def test_normalize_task_auth_source_preserves_required_and_ceiling() -> None:
    normalized = normalize_task_auth_source(
        {
            "source_kind": "hub_token",
            "company_id": 1,
            "employee_id": 2,
            "token_id": 3,
            "audience": "hub",
            "scopes": ["hub.read", "hub.write"],
        },
        required_scopes=["hub.write"],
        scope_ceiling=["hub.read", "hub.write"],
    )
    assert normalized["required_scopes"] == ["hub.write"]
    assert normalized["scope_ceiling"] == ["hub.read", "hub.write"]


def test_server_request_id_mints_and_reuses_per_scope() -> None:
    scope: dict = {}
    first = _server_request_id(scope)
    second = _server_request_id(scope)
    assert first == second
    assert first.startswith("hubreq_")
    assert len(first) == len("hubreq_") + 24
    assert _server_request_id(None) != first
