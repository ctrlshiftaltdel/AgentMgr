"""Pure unit tests for P1H-2 connector registry, drivers, mapping, and dual gate."""

from __future__ import annotations

import pytest

from app.dispatch.catalog.contract import (
    CONFIRMATION_POLICIES,
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.contracts import InProcessAdapterSpec, validate_internal_identifier
from app.dispatch.registry import ConnectorRegistry, default_connector_registry
from app.governance.policies import PolicyDocument, PolicyRule, policy_supports_confirmation_policy, rule_satisfies_confirmation_policy
from app.tasks.auth_source import contract_declaration_is_read_only, derive_required_auth_scopes
from app.tests.dispatch.helpers import FakeResolver, capability_declaration, service_declaration


def _internal_service_decl(**overrides):
    base = {
        "service_key": "internal_query",
        "name": "Internal Query",
        "transport_protocol": "internal_in_process",
        "auth_mode": "none",
        "driver_kind": "internal_in_process",
        "internal_adapter_id": "core.internal_query",
        "internal_adapter_version": "1.0.0",
    }
    base.update(overrides)
    return base


def _internal_cap_decl(**overrides):
    base = capability_declaration()
    base.pop("request_template", None)
    base["internal_operation"] = "catalog.read"
    base.update(overrides)
    return base


def test_default_registry_contains_core_builtin_adapter() -> None:
    reg = default_connector_registry()
    assert reg.has_adapter("core.internal_query", "1.0.0") is True
    assert reg.has_operation("core.internal_query", "1.0.0", "catalog.read") is True
    assert reg.has_operation("core.internal_query", "1.0.0", "missing.op") is False


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "app.integrations.nextcloud:Client",
        "../evil",
        "a/b",
        "a\\b",
        "BadUpper",
        "has space",
        "a..b",
    ],
)
def test_validate_internal_identifier_rejects_import_and_path_syntax(bad_id: str) -> None:
    with pytest.raises(ValueError):
        validate_internal_identifier(bad_id, field="adapter_id")


def test_internal_in_process_service_requires_registered_adapter_and_forbids_network_fields() -> None:
    reg = ConnectorRegistry()
    reg.register(
        InProcessAdapterSpec(
            adapter_id="core.sample",
            version="1.0.0",
            operations=frozenset({"item.read", "item.write"}),
        )
    )
    ok = normalize_service_declaration(
        _internal_service_decl(
            internal_adapter_id="core.sample",
            internal_adapter_version="1.0.0",
        ),
        registry=reg,
    )
    assert ok["driver_kind"] == "internal_in_process"
    assert ok["endpoint_url"] is None
    assert ok["egress_policy"] is None
    assert ok["internal_adapter_id"] == "core.sample"
    assert len(hash_service_contract(ok)) == 64

    # Unregistered adapter or version rejected.
    with pytest.raises(CatalogError) as exc:
        normalize_service_declaration(
            _internal_service_decl(
                internal_adapter_id="core.unregistered",
                internal_adapter_version="1.0.0",
            ),
            registry=reg,
        )
    assert exc.value.code == "internal_adapter_unregistered"

    # Import path rejected as invalid_declaration.
    with pytest.raises(CatalogError) as exc:
        normalize_service_declaration(
            _internal_service_decl(internal_adapter_id="app.integrations.nextcloud:foo"),
            registry=reg,
        )
    assert exc.value.code == "invalid_declaration"

    # Mixing network field onto internal_in_process rejected.
    with pytest.raises(CatalogError) as exc:
        normalize_service_declaration(
            _internal_service_decl(
                internal_adapter_id="core.sample",
                endpoint_url="https://api.example.com/v1",
            ),
            registry=reg,
        )
    assert exc.value.code == "driver_field_conflict"

    # Mixing internal adapter field onto http_template rejected.
    with pytest.raises(CatalogError) as exc:
        normalize_service_declaration(
            service_declaration(internal_adapter_id="core.sample"),
            resolver=FakeResolver(),
            registry=reg,
        )
    assert exc.value.code == "driver_field_conflict"


def test_internal_capability_forbids_request_template_and_checks_operation() -> None:
    reg = ConnectorRegistry()
    reg.register(
        InProcessAdapterSpec(
            adapter_id="core.sample",
            version="1.0.0",
            operations=frozenset({"item.read"}),
        )
    )
    normalized = normalize_capability_declaration(
        _internal_cap_decl(internal_operation="item.read"),
        driver_kind="internal_in_process",
        internal_adapter_id="core.sample",
        internal_adapter_version="1.0.0",
        registry=reg,
    )
    assert normalized["internal_operation"] == "item.read"
    assert "request_template" not in normalized

    with pytest.raises(CatalogError) as exc:
        normalize_capability_declaration(
            capability_declaration(internal_operation="item.read"),
            driver_kind="internal_in_process",
            internal_adapter_id="core.sample",
            internal_adapter_version="1.0.0",
            registry=reg,
        )
    assert exc.value.code == "driver_field_conflict"

    with pytest.raises(CatalogError) as exc:
        normalize_capability_declaration(
            _internal_cap_decl(internal_operation="unknown.op"),
            driver_kind="internal_in_process",
            internal_adapter_id="core.sample",
            internal_adapter_version="1.0.0",
            registry=reg,
        )
    assert exc.value.code == "internal_adapter_unregistered"

    # Network capability forbids internal_operation.
    with pytest.raises(CatalogError) as exc:
        normalize_capability_declaration(
            capability_declaration(internal_operation="item.read"),
            driver_kind="http_template",
        )
    assert exc.value.code == "driver_field_conflict"

    # Omitting both internal_adapter_id and internal_adapter_version must fail closed.
    with pytest.raises(CatalogError) as exc:
        normalize_capability_declaration(
            _internal_cap_decl(internal_operation="item.read"),
            driver_kind="internal_in_process",
            registry=ConnectorRegistry(),
        )
    assert exc.value.code == "internal_adapter_unregistered"

    # Fallback effective name (without tool_mapping) must reject reserved namespaces.
    for reserved_id in ("hub.services.list", "governance.get_result"):
        with pytest.raises(CatalogError) as exc:
            normalize_capability_declaration(
                capability_declaration(),
                driver_kind="http_template",
                tool_contract_id=reserved_id,
            )
        assert exc.value.code == "tool_mapping_invalid"


def test_mcp_streamable_http_requires_explicit_tool_mapping_and_hashes_it() -> None:
    with pytest.raises(CatalogError) as exc:
        normalize_capability_declaration(
            capability_declaration(),
            driver_kind="mcp_streamable_http",
        )
    assert exc.value.code == "tool_mapping_invalid"

    # Reserved namespaces rejected.
    for reserved in ("hub.services.list", "governance.get_result"):
        with pytest.raises(CatalogError) as exc:
            normalize_capability_declaration(
                capability_declaration(
                    tool_mapping={
                        "hub_tool_name": reserved,
                        "upstream_tool_name": "upstream_fn",
                        "mapping_version": "1.0.0",
                    }
                ),
                driver_kind="mcp_streamable_http",
            )
        assert exc.value.code == "tool_mapping_invalid"

    svc = normalize_service_declaration(
        service_declaration(
            transport_protocol="mcp_streamable_http",
            driver_kind="mcp_streamable_http",
        ),
        resolver=FakeResolver(),
    )
    cap_v1 = normalize_capability_declaration(
        capability_declaration(
            tool_mapping={
                "hub_tool_name": "vendor.fetch_item",
                "upstream_tool_name": "fetch_item",
                "mapping_version": "1.0.0",
            }
        ),
        driver_kind="mcp_streamable_http",
    )
    cap_v2 = normalize_capability_declaration(
        capability_declaration(
            tool_mapping={
                "hub_tool_name": "vendor.fetch_item",
                "upstream_tool_name": "fetch_item_v2",
                "mapping_version": "1.1.0",
            }
        ),
        driver_kind="mcp_streamable_http",
    )
    h1 = hash_capability_contract(
        service_contract=svc,
        tool_contract_id="vendor.fetch",
        tool_contract_version="1.0.0",
        declaration=cap_v1,
    )
    h2 = hash_capability_contract(
        service_contract=svc,
        tool_contract_id="vendor.fetch",
        tool_contract_version="1.0.0",
        declaration=cap_v2,
    )
    assert h1 != h2


def test_read_only_classification_for_internal_in_process() -> None:
    ro_decl = _internal_cap_decl()
    assert contract_declaration_is_read_only(ro_decl, driver_kind="internal_in_process") is True
    assert derive_required_auth_scopes(
        ["catalog.read@1.0.0"],
        contract_declarations={"catalog.read@1.0.0": ro_decl},
        driver_kinds={"catalog.read@1.0.0": "internal_in_process"},
    ) == ("hub.read",)

    # Write side effect forces hub.write.
    rw_decl = _internal_cap_decl(risk={"level": "medium", "side_effects": ["write"]})
    assert contract_declaration_is_read_only(rw_decl, driver_kind="internal_in_process") is False
    assert derive_required_auth_scopes(
        ["catalog.write@1.0.0"],
        contract_declarations={"catalog.write@1.0.0": rw_decl},
        driver_kinds={"catalog.write@1.0.0": "internal_in_process"},
    ) == ("hub.write",)

    # confirmation_policy="confirm_and_approve" is never read-only.
    assert "confirm_and_approve" in CONFIRMATION_POLICIES
    dual_decl = _internal_cap_decl(confirmation_policy="confirm_and_approve")
    assert contract_declaration_is_read_only(dual_decl, driver_kind="internal_in_process") is False


def test_rule_and_policy_confirmation_policy_alignment() -> None:
    r_none = PolicyRule(rule_id="r_none", capability="x.y@1.0.0")
    r_confirm = PolicyRule(rule_id="r_conf", capability="x.y@1.0.0", required_confirmation=True)
    r_approve = PolicyRule(rule_id="r_appr", capability="x.y@1.0.0", required_approval=True)
    r_dual = PolicyRule(
        rule_id="r_dual",
        capability="x.y@1.0.0",
        required_confirmation=True,
        required_approval=True,
    )

    assert rule_satisfies_confirmation_policy(r_none, "none") is True
    assert rule_satisfies_confirmation_policy(r_none, "confirm") is False
    assert rule_satisfies_confirmation_policy(r_confirm, "confirm") is True
    assert rule_satisfies_confirmation_policy(r_confirm, "confirm_and_approve") is False
    assert rule_satisfies_confirmation_policy(r_approve, "confirm_and_approve") is False
    assert rule_satisfies_confirmation_policy(r_dual, "confirm_and_approve") is True
    assert rule_satisfies_confirmation_policy(r_dual, "unknown_future_policy") is False

    doc = PolicyDocument(
        policy_set_id="polset_test",
        version="1.0.0",
        default_effect="deny",
        rules=(r_confirm,),
    )
    assert policy_supports_confirmation_policy(doc, "x.y@1.0.0", "confirm") is True
    assert policy_supports_confirmation_policy(doc, "x.y@1.0.0", "confirm_and_approve") is False


def test_reverify_hub_actor_rejects_channel_type_change() -> None:
    from types import SimpleNamespace
    from app.api.errors import ApiError
    from app.api.hub_auth import HubActor, HubAuthorizationSource
    from app.api.hub_mcp import _reverify_hub_actor
    from app.identity.authorization import Principal

    class _FakeSession:
        def get(self, model, pk, populate_existing=False):
            name = getattr(model, "__name__", "")
            if name == "Company":
                return SimpleNamespace(id=1, status="active")
            if name == "Employee":
                return SimpleNamespace(id=2, company_id=1, status="active")
            return None

        def scalar(self, _stmt):
            return SimpleNamespace(
                id=10,
                employee_id=2,
                channel_type="other_channel",
                status="active",
                verified_at=object(),
            )

    actor = HubActor(
        identity=Principal(employee_id=2, company_id=1),
        governance=SimpleNamespace(effective_permissions=frozenset()),
        auth_source=HubAuthorizationSource(
            source_kind="channel_binding",
            company_id=1,
            employee_id=2,
            channel_type="wechat",
            channel_binding_id=10,
            scopes=("hub.read",),
        ),
    )
    with pytest.raises(ApiError) as exc:
        _reverify_hub_actor(_FakeSession(), actor)
    assert exc.value.status_code == 401


def test_check_dispatch_gate_rejects_reserved_namespace() -> None:
    from types import SimpleNamespace
    from unittest.mock import patch
    from app.dispatch.catalog.service import check_dispatch_gate

    fake_svc = SimpleNamespace(
        id=1,
        service_key="legacy_svc",
        lifecycle_status="PUBLISHED",
        health_status="healthy",
        driver_kind="http_template",
        suspension_reason=None,
    )
    fake_cap = SimpleNamespace(
        id=2,
        service_id=1,
        tool_contract_id="hub.spoof",
        tool_contract_version="1.0.0",
        tool_contract_hash="a" * 64,
        hub_tool_name=None,
        upstream_tool_name=None,
        mapping_version=None,
        lifecycle_status="PUBLISHED",
        suspension_reason=None,
    )

    class _FakeSession:
        def scalar(self, _stmt):
            return fake_cap

    with patch("app.dispatch.catalog.service.get_service_by_key", return_value=fake_svc):
        decision = check_dispatch_gate(
            _FakeSession(),
            company_id=1,
            service_key="legacy_svc",
            tool_contract_id="hub.spoof",
            tool_contract_version="1.0.0",
            tool_contract_hash="a" * 64,
        )
    assert decision.allowed is False
    assert decision.reason_code == "tool_mapping_invalid"


def test_resolve_catalog_confirmation_policy_allows_standalone_cat_prefix() -> None:
    from app.governance.tool_contract import resolve_catalog_confirmation_policy

    class _EmptySession:
        def scalar(self, _stmt):
            return None

    status, policy = resolve_catalog_confirmation_policy(
        _EmptySession(),
        company_id=1,
        capability="expense.read@1.0.0",
        tool_contract_id="cat_gov_tools",
        tool_contract_version="1.0.0",
        tool_contract_hash="sha256:" + "a" * 64,
    )
    assert status == "standalone"
    assert policy is None


def test_pdp_denies_task_bound_capability_when_company_removed_even_with_triple() -> None:
    from datetime import UTC, datetime
    from types import SimpleNamespace
    from unittest.mock import patch
    from app.governance import pdp, policies
    from app.governance.principal import GovernancePrincipal

    doc = {
        "policy_set_id": "polset_task_bind",
        "version": "1.0.0",
        "default_effect": "deny",
        "rules": [
            {
                "rule_id": "r_allow_plain",
                "capability": "expense.read@1.0.0",
                "allowed_scope_types": ["self"],
                "risk_levels": ["low"],
            }
        ],
    }
    policy_row = SimpleNamespace(
        policy_set_id="polset_task_bind",
        version="1.0.0",
        document=doc,
        content_hash=policies.content_hash(doc),
        status="published",
        published_at=None,
    )
    principal = GovernancePrincipal(
        principal_id="prin_1",
        principal_type="person",
        employee_id=1,
        service_identity_id=None,
        company_id=10,
        role_ids=(),
        account_status="active",
        identity_assurance="verified_session",
        effective_permissions=frozenset(),
    )

    class _FakeSession:
        def scalar(self, stmt):
            sql = str(stmt)
            if "FROM tasks" in sql:
                return {"tool_contract": {"tool_contract_id": "expense.read"}}
            return None

        def add(self, _obj):
            return None

        def flush(self):
            return None

        def begin_nested(self):
            class _Ctx:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            return _Ctx()

    with (
        patch("app.governance.pdp.get_active", return_value=policy_row),
        patch("app.governance.pdp.record_event"),
        patch("app.governance.pdp._task_company_mismatch", return_value=False),
        patch(
            "app.governance.pdp.resolve_catalog_confirmation_policy",
            return_value=("standalone", None),
        ),
    ):
        decision = pdp.evaluate(
            _FakeSession(),
            principal,
            capability="expense.read@1.0.0",
            policy_set_id="polset_task_bind",
            task_id="task_bound_0001",
            task_revision=1,
            risk="low",
            execution_mode="governed_resource_access",
            resource_scope={
                "scope_type": "self",
                "resource_ids": ["res_doc1"],
                "data_classifications": ["internal"],
            },
            tool_contract_id="expense.read",
            tool_contract_version="1.0.0",
            tool_contract_hash="0" * 64,
            now=datetime.now(UTC),
        )
    assert decision.decision_type == "deny"
    assert "tool_contract_mismatch" in decision.reason_codes
