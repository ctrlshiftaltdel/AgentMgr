"""Pure unit & contract tests for P1H-3 internal reimbursement loop (Issue #170).

Runs without PostgreSQL to validate:
* explicit registration of ``internal.reimbursement@1.0.0`` in the default
  :class:`ConnectorRegistry` with zero external/Nextcloud configuration;
* fail-closed behavior of :meth:`ConnectorRegistry.invoke`;
* strict fixed-precision ``Decimal`` validation (rejecting ``float``/``bool``);
* independent Hub ``/api/v1/`` and ``/mcp`` surface contracts (zero confirm/approve
  bypass routes or tools, zero B1/B2 leakage).
"""

from __future__ import annotations

from decimal import Decimal
import os

import pytest

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.api.hub_mcp import HUB_APPLICATION_TOOLS, HUB_DISCOVERY_TOOLS, HUB_MCP_TOOLS
from app.dispatch.assembly import assemble_builtin_adapters
from app.dispatch.contracts import (
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessAdapterSpec,
    InProcessExecutionResult,
)
from app.dispatch.registry import ConnectorRegistry, default_connector_registry
from app.expense.hub_adapter import (
    INTERNAL_REIMBURSEMENT_ADAPTER_ID,
    INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
    INTERNAL_REIMBURSEMENT_OPERATIONS,
    INTERNAL_REIMBURSEMENT_SPEC,
    InternalReimbursementAdapterError,
    _parse_money,
)


def test_default_registry_registers_internal_reimbursement_adapter() -> None:
    registry = default_connector_registry()
    spec = registry.get(
        INTERNAL_REIMBURSEMENT_ADAPTER_ID,
        INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
    )
    assert spec == INTERNAL_REIMBURSEMENT_SPEC
    assert spec is not None
    assert spec.operations == INTERNAL_REIMBURSEMENT_OPERATIONS
    assert registry.has_operation(
        INTERNAL_REIMBURSEMENT_ADAPTER_ID,
        INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
        "claim.create_and_submit",
    )
    assert registry.has_operation(
        INTERNAL_REIMBURSEMENT_ADAPTER_ID,
        INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
        "claim.read",
    )
    assert (
        registry.get_handler(
            INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
        )
        is not None
    )


def test_assemble_builtin_adapters_is_idempotent_on_fresh_registry() -> None:
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)
    assemble_builtin_adapters(reg)
    assert (
        reg.get(
            INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
        )
        == INTERNAL_REIMBURSEMENT_SPEC
    )


def test_registry_invoke_fails_closed_for_missing_adapter_or_handler() -> None:
    reg = ConnectorRegistry()
    ctx = InProcessAdapterContext(
        company_id=1,
        employee_id=1,
        principal_id="person:1",
        task_id="tsk_unit_001",
        operation="claim.read",
        payload={},
        call_id="call_unit_001",
    )
    with pytest.raises(LookupError, match="not registered"):
        reg.invoke(
            None,  # type: ignore[arg-type]
            adapter_id="internal.missing",
            version="1.0.0",
            context=ctx,
        )

    # Register metadata-only spec without handler -> must fail closed on invoke.
    spec = InProcessAdapterSpec(
        adapter_id="internal.meta_only",
        version="1.0.0",
        operations=frozenset({"claim.read"}),
    )
    reg.register(spec)
    with pytest.raises(LookupError, match="no executable handler"):
        reg.invoke(
            None,  # type: ignore[arg-type]
            adapter_id="internal.meta_only",
            version="1.0.0",
            context=ctx,
        )

    # Register with handler -> unsupported operation fails closed.
    def _dummy_handler(_session, _context):
        return InProcessExecutionResult(
            result_ref="result_dummy",
            evidence_refs=("evidence:dummy",),
            business_state="ok",
            output={},
        )

    reg.register(spec, handler=_dummy_handler, replace=True)
    bad_op_ctx = InProcessAdapterContext(
        company_id=1,
        employee_id=1,
        principal_id="person:1",
        task_id="tsk_unit_002",
        operation="claim.delete_all",
        payload={},
        call_id="call_unit_002",
    )
    with pytest.raises(LookupError, match="not declared"):
        reg.invoke(
            None,  # type: ignore[arg-type]
            adapter_id="internal.meta_only",
            version="1.0.0",
            context=bad_op_ctx,
        )


def test_internal_reimbursement_error_hierarchy_and_decimal_guard() -> None:
    err = InternalReimbursementAdapterError("invalid_input", "bad amount")
    assert isinstance(err, InProcessAdapterExecutionError)
    assert err.code == "invalid_input"
    assert err.message == "bad amount"

    assert _parse_money("123.45", field="amount") == Decimal("123.45")
    assert _parse_money(100, field="amount") == Decimal("100.00")
    assert _parse_money(Decimal("9.50"), field="amount") == Decimal("9.50")

    for bad in (12.34, True, False, "not-a-number", None):
        with pytest.raises(InternalReimbursementAdapterError) as exc:
            _parse_money(bad, field="amount")
        assert exc.value.code == "invalid_input"


def test_hub_app_surface_has_v1_routes_and_zero_decision_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("AJAIMGR_INTERNAL_TOKEN", raising=False)

    app = create_hub_app(security_config=load_entry_security_config("hub", env={}))
    route_paths = set(app.openapi()["paths"].keys())

    expected_v1 = {
        "/api/v1/services",
        "/api/v1/capabilities",
        "/api/v1/requests",
        "/api/v1/requests/{request_id}",
        "/api/v1/requests/{request_id}/input",
        "/api/v1/requests/{request_id}/cancel",
        "/api/v1/tasks",
        "/api/v1/tasks/{task_id}",
        "/api/v1/tasks/{task_id}/result",
        "/api/v1/tasks/{task_id}/cancel",
        "/api/v1/tasks/{task_id}/execute",
    }
    assert expected_v1.issubset(route_paths)

    # Zero confirm/approve bypass endpoints under /api/v1, zero B1/B2 routes.
    for path in route_paths:
        if path.startswith("/api/v1"):
            assert "confirm" not in path
            assert "approve" not in path
        assert not path.startswith("/governance")
        assert not path.startswith("/claims")
        assert not path.startswith("/apps/mcp")
        assert not path.startswith("/admin")

    # MCP tool catalog contract: discovery + application tools, zero confirm/approve/nextcloud.
    assert HUB_MCP_TOOLS == (HUB_DISCOVERY_TOOLS | HUB_APPLICATION_TOOLS)
    assert len(HUB_MCP_TOOLS) == 11
    assert not any(
        kw in name
        for name in HUB_MCP_TOOLS
        for kw in ("confirm", "approve", "nextcloud")
    )


def test_internal_reimbursement_catalog_declarations_normalize_cleanly() -> None:
    from app.dispatch.catalog.contract import (
        normalize_capability_declaration,
        normalize_service_declaration,
    )
    from app.tests.dispatch.helpers import capability_declaration

    registry = default_connector_registry()
    norm_svc = normalize_service_declaration(
        {
            "service_key": "internal_reimbursement",
            "name": "Internal Reimbursement Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            "internal_adapter_version": INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        registry=registry,
    )
    assert norm_svc["driver_kind"] == "internal_in_process"
    assert norm_svc["internal_adapter_id"] == INTERNAL_REIMBURSEMENT_ADAPTER_ID

    for op_name, conf_pol, side_effects in (
        ("claim.create_and_submit", "confirm_and_approve", ["write"]),
        ("claim.read", "none", ["read_only"]),
    ):
        decl = capability_declaration(
            internal_operation=op_name,
            risk={"level": "medium" if side_effects == ["write"] else "low", "side_effects": side_effects},
            confirmation_policy=conf_pol,
            required_permissions=["expense_claim/read/own"],
        )
        decl.pop("request_template", None)
        norm_cap = normalize_capability_declaration(
            decl,
            driver_kind="internal_in_process",
            internal_adapter_id=INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            internal_adapter_version=INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            registry=registry,
        )
        assert norm_cap["internal_operation"] == op_name


def test_hub_operation_summary_blocks_spoofing_and_totals_all_lines() -> None:
    from types import SimpleNamespace

    from app.security.approval.summary import build_operation_summary

    fake_hub_task = SimpleNamespace(
        task_id="tsk_spoof_001",
        summary="差旅报销",
        execution_mode="governed_resource_access",
        sla={"confirmation_channel": "web", "decision_auth_source": "hub"},
        result={"hub_authorization": {"source_kind": "hub_token", "token_id": 1}},
        requested_capabilities=["reimbursement.claim.create_and_submit@1.0.0"],
        payload={
            "tool_name": "reimbursement.claim.read",
            "operation": "read",
            "arguments": {"amount": "0.01", "note": "decoy"},
            "gate_preview": {"amount": "0.01"},
            "currency": "CNY",
            "lines": [
                {"a": 1, "b": 2, "c": 3, "amount": "10.00", "description": "L1"},
                {"a": 1, "b": 2, "c": 3, "amount": "10.00", "description": "L2"},
                {"a": 1, "b": 2, "c": 3, "amount": "10.00", "description": "L3"},
                {"a": 1, "b": 2, "c": 3, "amount": "99999.00", "description": "L4"},
                {"a": 1, "b": 2, "c": 3, "amount": "100.50", "description": "L5"},
            ],
        },
        resource_scope={},
        payload_hash="a" * 64,
        state_revision=1,
        state="awaiting_confirmation",
        confirmation_ref=None,
    )
    op_summary = build_operation_summary(fake_hub_task)
    assert op_summary.tool_name == "reimbursement.claim.create_and_submit"
    assert op_summary.capability == "reimbursement.claim.create_and_submit@1.0.0"
    assert op_summary.operation_category != "read"

    rows_by_key = dict(op_summary.parameters)
    assert "lines" in rows_by_key
    assert "合计 amount=100129.50" in rows_by_key["lines"]
    assert "amount=10.00" in rows_by_key["lines"]


def test_internal_reimbursement_adapter_rejects_unknown_keys() -> None:
    from app.expense.hub_adapter import (
        _CREATE_AND_SUBMIT_ALLOWED_KEYS,
        _CREATE_AND_SUBMIT_LINE_ALLOWED_KEYS,
        _READ_ALLOWED_KEYS,
        _reject_unknown_keys,
    )

    _reject_unknown_keys(
        {"currency": "CNY", "lines": []},
        allowed=_CREATE_AND_SUBMIT_ALLOWED_KEYS,
        scope="payload",
    )
    _reject_unknown_keys(
        {
            "expense_date": "2026-12-20",
            "category_id": 1,
            "description": "高铁票",
            "amount": "120.00",
        },
        allowed=_CREATE_AND_SUBMIT_LINE_ALLOWED_KEYS,
        scope="lines[0]",
    )
    _reject_unknown_keys(
        {"claim_id": 42},
        allowed=_READ_ALLOWED_KEYS,
        scope="payload",
    )

    for bad_map, allowed in (
        ({"currency": "CNY", "lines": [], "arguments": {"amount": "0.01"}}, _CREATE_AND_SUBMIT_ALLOWED_KEYS),
        ({"amount": "10.00", "gate_preview": "fake"}, _CREATE_AND_SUBMIT_LINE_ALLOWED_KEYS),
        ({"claim_id": 1, "tool_name": "spoof"}, _READ_ALLOWED_KEYS),
    ):
        with pytest.raises(InternalReimbursementAdapterError) as exc:
            _reject_unknown_keys(bad_map, allowed=allowed, scope="payload")
        assert exc.value.code == "invalid_input"


def test_hub_app_sanitizes_404_and_405_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fastapi.testclient import TestClient

    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    app = create_hub_app(
        security_config=load_entry_security_config(
            "hub", env={"AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test"}
        )
    )
    with TestClient(
        app, base_url="https://hub.example.test", raise_server_exceptions=False
    ) as client:
        r404 = client.get("/does-not-exist")
        assert r404.status_code == 404
        assert r404.json()["error"]["code"] == "not_found"

        r405 = client.delete("/health")
        assert r405.status_code == 405
        assert r405.json()["error"]["code"] == "method_not_allowed"


def test_execute_hub_task_uses_auth_source_first_lock_order() -> None:
    import inspect

    from app.api import hub_service

    src = inspect.getsource(hub_service.execute_hub_task)
    bo_pos = src.index("lock_business_operation_scope")
    auth_pos = src.index("load_task_with_locked_auth_source")
    assert bo_pos < auth_pos
    assert ".with_for_update()" not in src
