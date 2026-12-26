"""Pure unit tests for Phase 2 · P2-1 connector execution contract, finance test double,
Nextcloud B2 baseline projection, and B1 multi-capability rejection.

Runs cleanly with ``pytest --noconftest`` (no database required).
"""

from __future__ import annotations

import hashlib
from decimal import Decimal

import pytest
from pydantic import TypeAdapter, ValidationError

from app.api.mcp.server import submit_task as b1_mcp_submit_task
from app.api.rest.models import SubmitTaskRequest
from app.dispatch import (
    ConnectorExecutionResult,
    ConnectorInvocationInput,
    ConnectorOutcomeCategory,
    ConnectorRegistry,
    EvidenceProvenance,
    SanitizedEvidence,
    SideEffectDisposition,
    TestDoubleEvidenceError,
    assert_real_environment_evidence,
    default_connector_registry,
    is_live_acceptance_evidence,
    scoped_connector_registry,
)
from app.dispatch.assembly import (
    BUILTIN_IN_PROCESS_ADAPTERS,
    assemble_builtin_adapters,
    assemble_finance_test_double,
)
from app.dispatch.contracts import (
    EVIDENCE_REF_MAX_LEN,
    TEST_DOUBLE_EVIDENCE_PREFIX,
    AdapterLookupError,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessAdapterSpec,
    InProcessExecutionResult,
    normalize_evidence_ref,
    sanitize_evidence_payload,
)
from app.dispatch.fakes import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    FAKE_FINANCE_SPEC,
    FakeFinanceAdapter,
    FakeFinanceScenario,
)
from app.dispatch.registry import reset_default_connector_registry
from app.tasks.connectors.nextcloud import (
    B2_BOUNDARY,
    B2_CONNECTOR_ID,
    B2_EXECUTION_MODE,
    B2_VERIFIER_ID,
    B2_VERIFIER_VERSION,
    PLAN_CHANGED_CODE,
    B2ConnectorConfig,
    ConnectorOutcome,
    build_write_call_plan,
    connector_outcome_to_execution_result,
)

VALID_HASH = hashlib.sha256(b"p2-1-test-contract").hexdigest()


def _valid_invocation(**overrides) -> ConnectorInvocationInput:
    base = {
        "company_id": 1,
        "employee_id": 10,
        "principal_id": "emp_10",
        "task_id": "task_p2_1_demo",
        "call_id": "call_p2_1_001",
        "service_key": "fake_finance",
        "tool_contract_id": "finance.voucher_draft.create",
        "tool_contract_version": "1.0.0",
        "tool_contract_hash": VALID_HASH,
        "driver_kind": "internal_in_process",
        "operation": "voucher_draft.create",
        "payload": {
            "invoice_ref": "INV-2026-001",
            "currency": "CNY",
            "amount": "125.50",
            "payee": "Travel Co",
        },
        "operation_key": "op_fin_001",
        "request_id": "req_001",
    }
    base.update(overrides)
    return ConnectorInvocationInput(**base)


# ---------------------------------------------------------------------------
# 1. Execution contract input, sanitization, and provenance invariants
# ---------------------------------------------------------------------------


def test_invocation_input_positive_and_negative_validation() -> None:
    inv = _valid_invocation()
    assert inv.driver_kind == "internal_in_process"
    assert inv.tool_contract_hash == VALID_HASH

    with pytest.raises(ValueError, match="company_id"):
        _valid_invocation(company_id=0)
    with pytest.raises(ValueError, match="company_id"):
        _valid_invocation(company_id=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="tool_contract_hash"):
        _valid_invocation(tool_contract_hash="not-a-sha256")
    with pytest.raises(ValueError, match="tool_contract_version"):
        _valid_invocation(tool_contract_version="v1")
    with pytest.raises(ValueError, match="driver_kind"):
        _valid_invocation(driver_kind="shell_exec")
    with pytest.raises(ValueError, match="operation"):
        _valid_invocation(operation="os:system")
    with pytest.raises(ValueError, match="service_key"):
        _valid_invocation(service_key="../evil")
    with pytest.raises(ValueError, match="payload"):
        _valid_invocation(payload=["not", "a", "mapping"])  # type: ignore[arg-type]


def test_sanitized_evidence_strips_secrets_and_enforces_provenance_segregation() -> None:
    double_ev = SanitizedEvidence(
        evidence_ref="evidence:test_double:fake.finance:call_1",
        provenance=EvidenceProvenance.TEST_DOUBLE,
        is_test_double=True,
        live_acceptance_eligible=False,
        source_adapter_id=FAKE_FINANCE_ADAPTER_ID,
        source_adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
        summary={
            "draft_no": "VD-FAKE-001-0001",
            "access_token": "should-be-stripped",
            "nested": {"client_secret": "stripped", "ok": True},
        },
    )
    assert "access_token" not in double_ev.summary
    assert double_ev.summary["nested"] == {"ok": True}
    assert is_live_acceptance_evidence(double_ev) is False
    with pytest.raises(TestDoubleEvidenceError):
        assert_real_environment_evidence(double_ev)

    # Test double cannot spoof real provenance, live eligibility, or non-double prefix.
    with pytest.raises(ValueError, match="is_test_double=True"):
        SanitizedEvidence(
            evidence_ref="evidence:test_double:x",
            provenance=EvidenceProvenance.TEST_DOUBLE,
            is_test_double=False,
            live_acceptance_eligible=False,
            source_adapter_id=FAKE_FINANCE_ADAPTER_ID,
            source_adapter_version="1.0.0",
        )
    with pytest.raises(ValueError, match="live_acceptance_eligible"):
        SanitizedEvidence(
            evidence_ref="evidence:test_double:x",
            provenance=EvidenceProvenance.TEST_DOUBLE,
            is_test_double=True,
            live_acceptance_eligible=True,
            source_adapter_id=FAKE_FINANCE_ADAPTER_ID,
            source_adapter_version="1.0.0",
        )
    with pytest.raises(ValueError, match="evidence:test_double:"):
        SanitizedEvidence(
            evidence_ref="evidence:real:spoofed",
            provenance=EvidenceProvenance.TEST_DOUBLE,
            is_test_double=True,
            live_acceptance_eligible=False,
            source_adapter_id=FAKE_FINANCE_ADAPTER_ID,
            source_adapter_version="1.0.0",
        )

    # Real upstream evidence cannot carry test_double flag or prefix.
    real_ev = SanitizedEvidence(
        evidence_ref="evidence:nextcloud:call_abc123",
        provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=True,
        source_adapter_id="external.nextcloud",
        source_adapter_version="1.0.0",
    )
    assert is_live_acceptance_evidence(real_ev) is True
    assert_real_environment_evidence(real_ev)

    with pytest.raises(ValueError, match="evidence:test_double:"):
        SanitizedEvidence(
            evidence_ref="evidence:test_double:cannot_be_real",
            provenance=EvidenceProvenance.REAL_UPSTREAM,
            is_test_double=False,
            live_acceptance_eligible=True,
            source_adapter_id="external.nextcloud",
            source_adapter_version="1.0.0",
        )


def test_execution_result_blocks_mixed_provenance_and_sanitizes_output() -> None:
    real_ev = SanitizedEvidence(
        evidence_ref="evidence:nextcloud:call_1",
        provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=True,
        source_adapter_id="external.nextcloud",
        source_adapter_version="1.0.0",
    )
    with pytest.raises(ValueError, match="provenance must match"):
        ConnectorExecutionResult(
            call_id="call_1",
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            reason_code="ok",
            side_effect_disposition=SideEffectDisposition.PRESENT,
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
            is_test_double=True,
            live_acceptance_eligible=False,
            tool_contract_id="finance.voucher_draft.create",
            tool_contract_version="1.0.0",
            tool_contract_hash=VALID_HASH,
            driver_kind="internal_in_process",
            evidence=(real_ev,),
        )

    double_ev = SanitizedEvidence(
        evidence_ref="evidence:test_double:fake.finance:call_2",
        provenance=EvidenceProvenance.TEST_DOUBLE,
        is_test_double=True,
        live_acceptance_eligible=False,
        source_adapter_id=FAKE_FINANCE_ADAPTER_ID,
        source_adapter_version="1.0.0",
    )
    res = ConnectorExecutionResult(
        call_id="call_2",
        outcome_category=ConnectorOutcomeCategory.REPORTED_SUCCESS,
        reason_code="ok",
        side_effect_disposition=SideEffectDisposition.PRESENT,
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        is_test_double=True,
        live_acceptance_eligible=False,
        tool_contract_id="finance.voucher_draft.create",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        driver_kind="internal_in_process",
        evidence=(double_ev,),
        output={"draft_no": "VD-FAKE-001-0001", "bearer_token": "secret"},
    )
    assert "bearer_token" not in res.output
    assert res.output == {"draft_no": "VD-FAKE-001-0001"}
    assert is_live_acceptance_evidence(res) is False
    with pytest.raises(TestDoubleEvidenceError):
        assert_real_environment_evidence(res)
    audit = res.to_audit_metadata()
    assert audit["evidence_provenance"] == "test_double"
    assert audit["is_test_double"] is True
    assert audit["live_acceptance_eligible"] is False


def test_sanitize_evidence_payload_nested_preserves_business_keys_and_strips_secrets() -> None:
    cleaned = sanitize_evidence_payload(
        {
            "safe": "ok",
            "operation_key": "op_123",
            "service_key": "fake_finance",
            "idempotency_key": "idem_456",
            "password": "p",
            "api_key": "k",
            "access_key": "ak",
            "secret_key": "sk",
            "private_key": "pk",
            "key": "raw_secret",
            "items": [{"authorization": "Bearer x", "amount": "10.00"}],
        }
    )
    assert cleaned == {
        "safe": "ok",
        "operation_key": "op_123",
        "service_key": "fake_finance",
        "idempotency_key": "idem_456",
        "items": [{"amount": "10.00"}],
    }


def test_normalize_evidence_ref_validation_and_truncation() -> None:
    with pytest.raises(ValueError, match="non-empty identifier"):
        normalize_evidence_ref(
            TEST_DOUBLE_EVIDENCE_PREFIX,
            provenance=EvidenceProvenance.TEST_DOUBLE,
        )
    for prov in (EvidenceProvenance.REAL_UPSTREAM, EvidenceProvenance.INTERNAL_PRODUCTION):
        with pytest.raises(ValueError, match="evidence:test_double:"):
            normalize_evidence_ref(
                "EVIDENCE:TEST_DOUBLE:spoofed",
                provenance=prov,
            )
    long_raw = "evidence:test_double:" + ("x" * 200)
    norm1 = normalize_evidence_ref(long_raw, provenance=EvidenceProvenance.TEST_DOUBLE)
    norm2 = normalize_evidence_ref(long_raw, provenance=EvidenceProvenance.TEST_DOUBLE)
    assert norm1 == norm2
    assert len(norm1) <= EVIDENCE_REF_MAX_LEN
    assert norm1.startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
    # Overlong refs with disallowed characters past the truncation point are rejected (L-3)
    with pytest.raises(ValueError, match="invalid evidence_ref"):
        normalize_evidence_ref(
            "evidence:test_double:" + ("x" * 200) + " bad!",
            provenance=EvidenceProvenance.TEST_DOUBLE,
        )
    with pytest.raises(ValueError, match="invalid evidence_ref"):
        normalize_evidence_ref(
            "evidence:" + ("x" * 200) + " bad!",
            provenance=EvidenceProvenance.REAL_UPSTREAM,
        )


def test_execution_result_live_eligibility_and_immutability() -> None:
    real_ev = SanitizedEvidence(
        evidence_ref="evidence:nextcloud:call_imm_1",
        provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=True,
        source_adapter_id="external.nextcloud",
        source_adapter_version="1.0.0",
        summary={"nested": {"a": 1}, "items": [{"b": 2}]},
    )
    with pytest.raises(TypeError):
        real_ev.summary["nested"]["a"] = 999  # type: ignore[index]
    assert isinstance(real_ev.summary["items"], tuple)
    assert real_ev.to_audit_dict()["summary"] == {"nested": {"a": 1}, "items": [{"b": 2}]}

    with pytest.raises(ValueError, match="at least one evidence entry"):
        ConnectorExecutionResult(
            call_id="call_empty_ev",
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            reason_code="ok",
            side_effect_disposition=SideEffectDisposition.NONE,
            evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
            is_test_double=False,
            live_acceptance_eligible=True,
            tool_contract_id="nextcloud.files.read",
            tool_contract_version="1.0.0",
            tool_contract_hash=VALID_HASH,
            driver_kind="mcp_streamable_http",
            evidence=(),
        )

    for bad_cat in (
        ConnectorOutcomeCategory.FAILED,
        ConnectorOutcomeCategory.UNKNOWN,
        ConnectorOutcomeCategory.ACCEPTED,
    ):
        with pytest.raises(ValueError, match="VERIFIED or REPORTED_SUCCESS"):
            ConnectorExecutionResult(
                call_id="call_bad_cat",
                outcome_category=bad_cat,
                reason_code="err",
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
                is_test_double=False,
                live_acceptance_eligible=True,
                tool_contract_id="nextcloud.files.read",
                tool_contract_version="1.0.0",
                tool_contract_hash=VALID_HASH,
                driver_kind="mcp_streamable_http",
                evidence=(real_ev,),
            )

    failed_real = ConnectorExecutionResult(
        call_id="call_fail_real",
        outcome_category=ConnectorOutcomeCategory.FAILED,
        reason_code="upstream_502",
        side_effect_disposition=SideEffectDisposition.UNKNOWN,
        evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=False,
        tool_contract_id="nextcloud.files.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        driver_kind="mcp_streamable_http",
        evidence=(real_ev,),
        output={"nested": {"k": "v"}},
    )
    assert is_live_acceptance_evidence(failed_real) is False
    with pytest.raises(TypeError):
        failed_real.output["nested"]["k"] = "mutated"  # type: ignore[index]

    # live_acceptance_eligible=True requires every evidence entry to be live-eligible (L-1)
    non_live_real_ev = SanitizedEvidence(
        evidence_ref="evidence:nextcloud:call_non_live",
        provenance=EvidenceProvenance.REAL_UPSTREAM,
        is_test_double=False,
        live_acceptance_eligible=False,
        source_adapter_id="external.nextcloud",
        source_adapter_version="1.0.0",
    )
    with pytest.raises(ValueError, match="live-eligible evidence entries"):
        ConnectorExecutionResult(
            call_id="call_non_live_ev",
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            reason_code="ok",
            side_effect_disposition=SideEffectDisposition.NONE,
            evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
            is_test_double=False,
            live_acceptance_eligible=True,
            tool_contract_id="nextcloud.files.read",
            tool_contract_version="1.0.0",
            tool_contract_hash=VALID_HASH,
            driver_kind="mcp_streamable_http",
            evidence=(non_live_real_ev,),
        )


def test_registry_invoke_with_spec_blocks_provenance_mismatch() -> None:
    reg = ConnectorRegistry()
    spec = InProcessAdapterSpec(
        adapter_id="fake.prov_check",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )
    reg.register(
        spec,
        handler=lambda _s, _c: InProcessExecutionResult(
            result_ref="res_1",
            evidence_refs=("evidence:test_double:fake.prov_check:1",),
            business_state="draft",
            output={},
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        ),
    )
    returned_spec, res = reg.invoke_with_spec(
        None,  # type: ignore[arg-type]
        adapter_id=spec.adapter_id,
        version=spec.version,
        context=_ctx(),
        expected_provenance=EvidenceProvenance.TEST_DOUBLE,
    )
    assert returned_spec is spec
    assert res.result_ref == "res_1"

    with pytest.raises(AdapterLookupError, match="provenance drifted"):
        reg.invoke_with_spec(
            None,  # type: ignore[arg-type]
            adapter_id=spec.adapter_id,
            version=spec.version,
            context=_ctx(),
            expected_provenance=EvidenceProvenance.REAL_UPSTREAM,
        )


# ---------------------------------------------------------------------------
# 2. Pluggable finance test double: assembly, scenarios, isolation
# ---------------------------------------------------------------------------


def test_default_registry_excludes_test_doubles_and_opt_in_assembly_works() -> None:
    reset_default_connector_registry()
    default_reg = default_connector_registry()
    assert not default_reg.has_adapter(
        FAKE_FINANCE_ADAPTER_ID, FAKE_FINANCE_ADAPTER_VERSION
    )
    assert all(not spec.is_test_double for spec in BUILTIN_IN_PROCESS_ADAPTERS)
    assert all(not spec.is_test_double for spec in default_reg.list_specs())

    isolated = ConnectorRegistry()
    assemble_builtin_adapters(isolated)
    adapter = assemble_finance_test_double(isolated)
    assert isinstance(adapter, FakeFinanceAdapter)
    assert isolated.has_adapter(FAKE_FINANCE_ADAPTER_ID, FAKE_FINANCE_ADAPTER_VERSION)
    assert isolated.is_test_double(
        FAKE_FINANCE_ADAPTER_ID, FAKE_FINANCE_ADAPTER_VERSION
    )
    assert FAKE_FINANCE_SPEC.evidence_provenance is EvidenceProvenance.TEST_DOUBLE

    # Scoped registry binds only within context and restores default on exit/error.
    with scoped_connector_registry(isolated) as active:
        assert active is isolated
        assert default_connector_registry() is isolated
        assert default_connector_registry().is_test_double(
            FAKE_FINANCE_ADAPTER_ID, FAKE_FINANCE_ADAPTER_VERSION
        )
    assert default_connector_registry() is default_reg
    assert not default_connector_registry().has_adapter(
        FAKE_FINANCE_ADAPTER_ID, FAKE_FINANCE_ADAPTER_VERSION
    )
    with pytest.raises(RuntimeError, match="boom"):
        with scoped_connector_registry(isolated):
            assert default_connector_registry() is isolated
            raise RuntimeError("boom")
    assert default_connector_registry() is default_reg


def _ctx(
    *,
    operation: str = "voucher_draft.create",
    payload: dict | None = None,
    company_id: int = 1,
    operation_key: str | None = "op_fin_100",
    call_id: str = "call_fin_100",
) -> InProcessAdapterContext:
    return InProcessAdapterContext(
        company_id=company_id,
        employee_id=42,
        principal_id="emp_42",
        task_id="task_fin_100",
        operation=operation,
        payload=payload
        if payload is not None
        else {
            "invoice_ref": "INV-2026-100",
            "currency": "CNY",
            "amount": "250.00",
            "payee": "Taxi Co",
            "memo": "Airport",
        },
        call_id=call_id,
        operation_key=operation_key,
    )


def test_fake_finance_normal_idempotency_readback_and_company_isolation() -> None:
    reg = ConnectorRegistry()
    fake = assemble_finance_test_double(reg)

    first = reg.invoke(
        None,  # type: ignore[arg-type]
        adapter_id=FAKE_FINANCE_ADAPTER_ID,
        version=FAKE_FINANCE_ADAPTER_VERSION,
        context=_ctx(),
    )
    assert first.outcome_category is ConnectorOutcomeCategory.REPORTED_SUCCESS
    assert first.side_effect_disposition is SideEffectDisposition.PRESENT
    assert first.evidence_provenance is EvidenceProvenance.TEST_DOUBLE
    assert all(
        ref.startswith(TEST_DOUBLE_EVIDENCE_PREFIX) for ref in first.evidence_refs
    )
    assert first.output["is_test_double"] is True
    assert first.output["evidence_provenance"] == "test_double"
    assert first.output["amount"] == "250.00"
    draft_id = first.output["draft_id"]

    # Same operation_key + identical content -> idempotent replay returning same draft.
    replay = reg.invoke(
        None,  # type: ignore[arg-type]
        adapter_id=FAKE_FINANCE_ADAPTER_ID,
        version=FAKE_FINANCE_ADAPTER_VERSION,
        context=_ctx(call_id="call_fin_101"),
    )
    assert replay.output["draft_id"] == draft_id
    assert len(fake.list_drafts(company_id=1)) == 1

    # Same operation_key + different content -> conflict failure (no second write).
    with pytest.raises(InProcessAdapterExecutionError) as conflict_exc:
        reg.invoke(
            None,  # type: ignore[arg-type]
            adapter_id=FAKE_FINANCE_ADAPTER_ID,
            version=FAKE_FINANCE_ADAPTER_VERSION,
            context=_ctx(
                payload={
                    "invoice_ref": "INV-2026-100",
                    "currency": "CNY",
                    "amount": "999.00",
                    "payee": "Changed",
                },
                call_id="call_fin_102",
            ),
        )
    assert conflict_exc.value.code == "idempotency_content_conflict"
    assert conflict_exc.value.outcome_category is ConnectorOutcomeCategory.FAILED
    assert conflict_exc.value.side_effect_disposition is SideEffectDisposition.NONE

    # Read back within same company succeeds.
    read_res = reg.invoke(
        None,  # type: ignore[arg-type]
        adapter_id=FAKE_FINANCE_ADAPTER_ID,
        version=FAKE_FINANCE_ADAPTER_VERSION,
        context=_ctx(
            operation="voucher_draft.read",
            payload={"draft_id": draft_id},
            call_id="call_fin_103",
        ),
    )
    assert read_res.outcome_category is ConnectorOutcomeCategory.VERIFIED
    assert read_res.output["draft_id"] == draft_id
    assert read_res.side_effect_disposition is SideEffectDisposition.NONE

    # Different company cannot read company 1's draft.
    with pytest.raises(InProcessAdapterExecutionError) as other_co:
        reg.invoke(
            None,  # type: ignore[arg-type]
            adapter_id=FAKE_FINANCE_ADAPTER_ID,
            version=FAKE_FINANCE_ADAPTER_VERSION,
            context=_ctx(
                company_id=2,
                operation="voucher_draft.read",
                payload={"draft_id": draft_id},
                call_id="call_fin_104",
            ),
        )
    assert other_co.value.code == "not_found"
    assert len(fake.list_drafts(company_id=1)) == 1
    assert len(fake.list_drafts(company_id=2)) == 0


def test_fake_finance_business_rejection_timeout_unknown_and_timeout_after_write() -> None:
    # Business rejection scenario
    fake_rej = FakeFinanceAdapter(
        default_scenario=FakeFinanceScenario.BUSINESS_REJECTED
    )
    with pytest.raises(InProcessAdapterExecutionError) as rej:
        fake_rej(None, _ctx())  # type: ignore[arg-type]
    assert rej.value.code == "finance_business_rejected"
    assert rej.value.outcome_category is ConnectorOutcomeCategory.FAILED
    assert rej.value.side_effect_disposition is SideEffectDisposition.NONE
    assert all(
        r.startswith(TEST_DOUBLE_EVIDENCE_PREFIX) for r in rej.value.evidence_refs
    )
    assert fake_rej.list_drafts() == ()

    # Validation rejections: float/bool/over-precision/huge/non-finite amount, over-limit, invalid currency/payee
    fake_norm = FakeFinanceAdapter(max_amount=Decimal("100.00"))
    for bad_payload, expected_code in (
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": 12.5},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": True},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "0.001"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "10.005"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "1.00000000000000000000000000000001"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "1e100"},
            "amount_exceeds_limit",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "NaN"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "Infinity"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "150.00"},
            "amount_exceeds_limit",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "cn", "amount": "10.00"},
            "invalid_input",
        ),
        (
            {"invoice_ref": "INV-1", "currency": "CNY", "amount": "10.00", "payee": 123},
            "invalid_input",
        ),
    ):
        with pytest.raises(InProcessAdapterExecutionError) as exc:
            fake_norm(None, _ctx(payload=bad_payload))  # type: ignore[arg-type]
        assert exc.value.code == expected_code
        assert exc.value.outcome_category is ConnectorOutcomeCategory.FAILED
        assert exc.value.side_effect_disposition is SideEffectDisposition.NONE
        assert all(
            r.startswith(TEST_DOUBLE_EVIDENCE_PREFIX) for r in exc.value.evidence_refs
        )

    # Fingerprint hardening: newline boundary & invoice_file_id changes trigger conflict
    fake_fp = FakeFinanceAdapter()
    d1 = fake_fp(
        None,  # type: ignore[arg-type]
        _ctx(
            operation_key="op_fp_1",
            payload={
                "invoice_ref": "INV-FP",
                "invoice_file_id": "file_1",
                "currency": "CNY",
                "amount": "10.00",
                "payee": "a\nb",
                "memo": "c",
            },
        ),
    )
    with pytest.raises(InProcessAdapterExecutionError) as nl_conflict:
        fake_fp(
            None,  # type: ignore[arg-type]
            _ctx(
                operation_key="op_fp_1",
                payload={
                    "invoice_ref": "INV-FP",
                    "invoice_file_id": "file_1",
                    "currency": "CNY",
                    "amount": "10.00",
                    "payee": "a",
                    "memo": "b\nc",
                },
            ),
        )
    assert nl_conflict.value.code == "idempotency_content_conflict"

    with pytest.raises(InProcessAdapterExecutionError) as file_conflict:
        fake_fp(
            None,  # type: ignore[arg-type]
            _ctx(
                operation_key="op_fp_1",
                payload={
                    "invoice_ref": "INV-FP",
                    "invoice_file_id": "file_2",
                    "currency": "CNY",
                    "amount": "10.00",
                    "payee": "a\nb",
                    "memo": "c",
                },
            ),
        )
    assert file_conflict.value.code == "idempotency_content_conflict"

    # Read lookup validation: non-str draft_id & conflicting draft_id + operation_key
    d2 = fake_fp(
        None,  # type: ignore[arg-type]
        _ctx(
            operation_key="op_fp_2",
            payload={"invoice_ref": "INV-FP-2", "currency": "CNY", "amount": "20.00"},
        ),
    )
    with pytest.raises(InProcessAdapterExecutionError) as bad_read:
        fake_fp(
            None,  # type: ignore[arg-type]
            _ctx(operation="voucher_draft.read", payload={"draft_id": 12345}),
        )
    assert bad_read.value.code == "invalid_input"

    with pytest.raises(InProcessAdapterExecutionError) as conflict_read:
        fake_fp(
            None,  # type: ignore[arg-type]
            _ctx(
                operation="voucher_draft.read",
                payload={
                    "draft_id": d1.output["draft_id"],
                    "operation_key": "op_fp_2",
                },
            ),
        )
    assert conflict_read.value.code == "lookup_conflict"
    assert d2.output["draft_id"] != d1.output["draft_id"]

    # Timeout scenario
    fake_to = FakeFinanceAdapter(default_scenario=FakeFinanceScenario.TIMEOUT)
    with pytest.raises(InProcessAdapterExecutionError) as to_exc:
        fake_to(None, _ctx())  # type: ignore[arg-type]
    assert to_exc.value.code == "upstream_timeout"
    assert to_exc.value.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert to_exc.value.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert fake_to.list_drafts() == ()

    # Unknown outcome scenario
    fake_unk = FakeFinanceAdapter(default_scenario=FakeFinanceScenario.UNKNOWN_OUTCOME)
    with pytest.raises(InProcessAdapterExecutionError) as unk_exc:
        fake_unk(None, _ctx())  # type: ignore[arg-type]
    assert unk_exc.value.code == "upstream_outcome_unknown"
    assert unk_exc.value.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert unk_exc.value.side_effect_disposition is SideEffectDisposition.UNKNOWN

    # Timeout-after-write: caller gets UNKNOWN, then read-back by operation_key proves write occurred.
    fake_taw = FakeFinanceAdapter(
        default_scenario=FakeFinanceScenario.TIMEOUT_AFTER_WRITE
    )
    with pytest.raises(InProcessAdapterExecutionError) as taw_exc:
        fake_taw(None, _ctx(operation_key="op_taw_1"))  # type: ignore[arg-type]
    assert taw_exc.value.code == "upstream_timeout"
    assert taw_exc.value.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert taw_exc.value.side_effect_disposition is SideEffectDisposition.UNKNOWN

    # Read-back still works even while scenario is TIMEOUT_AFTER_WRITE
    reconcile_read = fake_taw(
        None,  # type: ignore[arg-type]
        _ctx(
            operation="voucher_draft.read",
            payload={"operation_key": "op_taw_1"},
            operation_key="op_taw_1",
        ),
    )
    assert reconcile_read.outcome_category is ConnectorOutcomeCategory.VERIFIED
    assert reconcile_read.output["operation_key"] == "op_taw_1"
    assert reconcile_read.output["is_test_double"] is True


# ---------------------------------------------------------------------------
# 3. Existing Nextcloud B2 baseline reuse & contract projection
# ---------------------------------------------------------------------------


def test_nextcloud_b2_baseline_constants_and_real_upstream_projection() -> None:
    assert B2_BOUNDARY == "b2_pep"
    assert B2_EXECUTION_MODE == "governed_resource_access"
    assert B2_CONNECTOR_ID == "conn_nextcloud_mcp"
    assert B2_VERIFIER_ID == "ver_nextcloud_b2"
    assert B2_VERIFIER_VERSION == "1.0.0"

    # Existing write call plan builder still works deterministically.
    plan = build_write_call_plan(
        capability="nextcloud.files.write@1.0.0",
        tool_name="nc_files_write",
        arguments={"path": "/Docs/a.txt", "confirm": True, "plan_state": "ps_1"},
        config=B2ConnectorConfig(),
    )
    assert plan.payload_hash.startswith("sha256:")
    assert plan.execution_payload["execution_mode"] == B2_EXECUTION_MODE

    # Project completed B2 outcome -> REAL_UPSTREAM, live_acceptance_eligible=True
    completed_outcome = ConnectorOutcome(
        kind="completed",
        error_code=None,
        outcome=None,
        task_id="task_nc_1",
        task_state="succeeded",
        call_id="call_aabbccddeeff00112233445566778899",
        decision_id="dec_1",
        grant_id="grt_1",
    )
    projected_read = connector_outcome_to_execution_result(
        completed_outcome,
        tool_contract_id="nextcloud.files.read",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        config=B2ConnectorConfig(governed_bypass_possible=True),
        read_only=True,
    )
    assert projected_read.outcome_category is ConnectorOutcomeCategory.VERIFIED
    assert projected_read.side_effect_disposition is SideEffectDisposition.NONE
    assert projected_read.evidence_provenance is EvidenceProvenance.REAL_UPSTREAM
    assert projected_read.is_test_double is False
    assert projected_read.live_acceptance_eligible is True
    assert projected_read.governed_bypass_possible is True
    assert projected_read.driver_kind == "mcp_streamable_http"
    assert_real_environment_evidence(projected_read)

    projected_write = connector_outcome_to_execution_result(
        completed_outcome,
        tool_contract_id="nextcloud.files.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        read_only=False,
    )
    assert projected_write.side_effect_disposition is SideEffectDisposition.PRESENT
    assert_real_environment_evidence(projected_write)

    # Timed-out write -> UNKNOWN with UNKNOWN side-effect disposition
    timed_out = ConnectorOutcome(
        kind="timed_out",
        error_code="upstream_timeout",
        outcome=None,
        task_id="task_nc_2",
        task_state="timed_out",
        call_id="call_11223344556677889900aabbccddeeff",
    )
    projected_timeout = connector_outcome_to_execution_result(
        timed_out,
        tool_contract_id="nextcloud.files.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        read_only=False,
    )
    assert projected_timeout.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert projected_timeout.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert projected_timeout.evidence_provenance is EvidenceProvenance.REAL_UPSTREAM
    assert projected_timeout.is_test_double is False

    # Tool error / jsonrpc_error / failed on read-only -> FAILED with NONE disposition
    for kind, err in (
        ("tool_error", "upstream_tool_error"),
        ("jsonrpc_error", "upstream_jsonrpc_error"),
        ("failed", "upstream_502"),
    ):
        err_out = ConnectorOutcome(
            kind=kind,
            error_code=err,
            outcome=None,
            task_id="task_nc_3",
            task_state="failed",
            call_id="call_00112233445566778899aabbccddeeff",
        )
        proj = connector_outcome_to_execution_result(
            err_out,
            tool_contract_id="nextcloud.files.read",
            tool_contract_version="1.0.0",
            tool_contract_hash=VALID_HASH,
            read_only=True,
        )
        assert proj.outcome_category is ConnectorOutcomeCategory.FAILED
        assert proj.reason_code == err
        assert proj.side_effect_disposition is SideEffectDisposition.NONE
        assert proj.evidence_provenance is EvidenceProvenance.REAL_UPSTREAM
        assert proj.live_acceptance_eligible is False

    # Non-read-only write failure defaults to SideEffectDisposition.UNKNOWN unless PLAN_CHANGED_CODE
    write_err_502 = ConnectorOutcome(
        kind="failed",
        error_code="upstream_502",
        outcome=None,
        task_id="task_nc_4",
        task_state="failed",
        call_id="custom_call_id_without_prefix",
    )
    proj_write_502 = connector_outcome_to_execution_result(
        write_err_502,
        tool_contract_id="nextcloud.files.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        read_only=False,
        result_ref="res_explicit_ref",
    )
    assert proj_write_502.outcome_category is ConnectorOutcomeCategory.FAILED
    assert proj_write_502.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert proj_write_502.live_acceptance_eligible is False
    assert proj_write_502.result_ref == "res_explicit_ref"

    write_err_plan = ConnectorOutcome(
        kind="tool_error",
        error_code=PLAN_CHANGED_CODE,
        outcome=None,
        task_id="task_nc_5",
        task_state="failed",
        call_id="custom_call_id_without_prefix",
    )
    proj_write_plan = connector_outcome_to_execution_result(
        write_err_plan,
        tool_contract_id="nextcloud.files.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=VALID_HASH,
        read_only=False,
    )
    assert proj_write_plan.outcome_category is ConnectorOutcomeCategory.FAILED
    assert proj_write_plan.side_effect_disposition is SideEffectDisposition.NONE
    assert proj_write_plan.result_ref is None
    assert proj_write_plan.evidence_refs == ("evidence:nextcloud:stop:custom_call_id_without_prefix",)


# ---------------------------------------------------------------------------
# 4. B1 multi-capability submission rejection regression
# ---------------------------------------------------------------------------


def test_b1_rest_and_mcp_reject_multi_capability_submission() -> None:
    base_goal = {
        "summary": "Single step B1 check",
        "completion_criteria": [
            {
                "criterion_id": "crit_b1_single",
                "type": "verifier_result",
                "verifier": {"verifier_id": "ver_b1_check", "version": "1.0.0"},
                "expected": "passed",
                "evidence_ref": "evidence:b1:1",
            }
        ],
        "out_of_scope": ["Multi-step orchestration"],
    }
    base_scope = {
        "scope_type": "self",
        "resource_ids": ["res_doc_001"],
        "data_classifications": ["internal"],
    }

    # REST B1 SubmitTaskRequest accepts 1 capability
    ok_req = SubmitTaskRequest(
        idempotency_key="idem_b1_single_01",
        summary="Single cap",
        goal=base_goal,
        resource_scope=base_scope,
        requested_capabilities=["expense.read@1.0.0"],
    )
    assert ok_req.requested_capabilities == ["expense.read@1.0.0"]

    # REST B1 SubmitTaskRequest rejects 2+ capabilities and 0 capabilities
    with pytest.raises(ValidationError):
        SubmitTaskRequest(
            idempotency_key="idem_b1_multi_01",
            summary="Multi cap",
            goal=base_goal,
            resource_scope=base_scope,
            requested_capabilities=[
                "expense.read@1.0.0",
                "finance.voucher_draft.create@1.0.0",
            ],
        )
    with pytest.raises(ValidationError):
        SubmitTaskRequest(
            idempotency_key="idem_b1_empty_01",
            summary="Empty cap",
            goal=base_goal,
            resource_scope=base_scope,
            requested_capabilities=[],
        )

    # B1 MCP submit_task parameter annotation enforces min_length=1, max_length=1
    from typing import get_type_hints

    hints = get_type_hints(b1_mcp_submit_task, include_extras=True)
    ta = TypeAdapter(hints["requested_capabilities"])
    assert ta.validate_python(["expense.read@1.0.0"]) == ["expense.read@1.0.0"]
    with pytest.raises(ValidationError):
        ta.validate_python(["expense.read@1.0.0", "nextcloud.files.read@1.0.0"])
    with pytest.raises(ValidationError):
        ta.validate_python([])
