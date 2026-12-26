"""Single-step connector execution gate and invocation engine (Phase 2 · P2-1).

Enforces the catalog dispatch gate, contract version/hash pinning, driver
discipline, and strict provenance segregation (``test_double`` vs real
environment) for single-step in-process connector invocations.

Hard invariants:
* **Zero concrete connector imports** (Q2 static dependency boundary): only
  depends on :mod:`app.dispatch.contracts`, :mod:`app.dispatch.registry`, and
  :mod:`app.dispatch.catalog`.
* **Fail closed before invocation**: unpublished, suspended, removed,
  unhealthy, company-inapplicable, hash-drifted, or unregistered adapter
  contracts are blocked before any adapter handler runs.
* **Non-spoofable provenance**: the registered :class:`InProcessAdapterSpec`'s
  ``evidence_provenance`` is authoritative.  A test double can never upgrade
  its evidence to ``real_upstream`` or ``internal_production``, nor produce
  ``live_acceptance_eligible=True`` evidence.
* **Scope boundary**: does NOT implement ``P2-2`` lease/fencing propagation or
  ``P2-3`` T55->T65 recovery concurrency; it returns explicit
  :class:`SideEffectDisposition` and :class:`ConnectorOutcomeCategory` values
  for downstream phases to consume.
"""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.dispatch.catalog.models import DispatchCapability
from app.dispatch.catalog.service import check_dispatch_gate, get_service_by_key
from app.dispatch.contracts import (
    LIVE_ACCEPTANCE_OUTCOMES,
    TEST_DOUBLE_EVIDENCE_PREFIX,
    AdapterLookupError,
    ConnectorExecutionResult,
    ConnectorInvocationInput,
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessAdapterSpec,
    SanitizedEvidence,
    SideEffectDisposition,
    normalize_evidence_ref,
)
from app.dispatch.registry import ConnectorRegistry, default_connector_registry

__all__ = ["AUDIT_CONNECTOR_STEP", "execute_connector_step"]

AUDIT_CONNECTOR_STEP = "dispatch.connector.step_executed"


class _StepContractViolation(Exception):
    """Internal rollback trigger raised inside ``session.begin_nested()``."""

    def __init__(self, reason_code: str, *, provenance: EvidenceProvenance) -> None:
        self.reason_code = reason_code
        self.provenance = provenance
        super().__init__(reason_code)


_SAFE_REF_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _safe_ref_token(value: object, *, fallback: str) -> str:
    text = value if isinstance(value, str) else ""
    cleaned = _SAFE_REF_TOKEN_RE.sub("_", text).strip("_")[:64]
    return cleaned or fallback


def _safe_reason_code(value: object, *, fallback: str) -> str:
    if (
        isinstance(value, str)
        and value.strip()
        and len(value) <= 128
        and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        return value
    return fallback


def _normalize_evidence_ref(
    raw_ref: str, *, provenance: EvidenceProvenance
) -> str:
    return normalize_evidence_ref(raw_ref, provenance=provenance)


def _build_sanitized_evidence(
    refs: tuple[str, ...],
    *,
    spec: InProcessAdapterSpec,
    call_id: str,
    outcome_category: ConnectorOutcomeCategory,
    reason_code: str,
    allow_live_eligible: bool = True,
) -> tuple[SanitizedEvidence, ...]:
    provenance = spec.evidence_provenance
    is_double = spec.is_test_double
    live_eligible = (
        allow_live_eligible
        and not is_double
        and outcome_category in LIVE_ACCEPTANCE_OUTCOMES
    )
    entries: list[SanitizedEvidence] = []
    for raw_ref in refs:
        normalized_ref = _normalize_evidence_ref(raw_ref, provenance=provenance)
        entries.append(
            SanitizedEvidence(
                evidence_ref=normalized_ref,
                provenance=provenance,
                is_test_double=is_double,
                live_acceptance_eligible=live_eligible,
                source_adapter_id=spec.adapter_id,
                source_adapter_version=spec.version,
                summary={
                    "call_id": call_id,
                    "outcome_category": outcome_category.value,
                    "reason_code": reason_code,
                },
            )
        )
    return tuple(entries)


def _blocked_result(
    invocation: ConnectorInvocationInput,
    *,
    reason_code: str,
    provenance: EvidenceProvenance = EvidenceProvenance.INTERNAL_PRODUCTION,
    governed_bypass_possible: bool = False,
) -> ConnectorExecutionResult:
    is_double = provenance is EvidenceProvenance.TEST_DOUBLE
    return ConnectorExecutionResult(
        call_id=invocation.call_id,
        operation_key=invocation.operation_key,
        outcome_category=ConnectorOutcomeCategory.FAILED,
        reason_code=reason_code,
        side_effect_disposition=SideEffectDisposition.NONE,
        evidence_provenance=provenance,
        is_test_double=is_double,
        live_acceptance_eligible=False,
        tool_contract_id=invocation.tool_contract_id,
        tool_contract_version=invocation.tool_contract_version,
        tool_contract_hash=invocation.tool_contract_hash,
        driver_kind=invocation.driver_kind,
        governed_bypass_possible=governed_bypass_possible,
    )


def _record_step_audit(
    session: Session,
    *,
    invocation: ConnectorInvocationInput,
    result: ConnectorExecutionResult,
) -> None:
    record_event(
        session,
        actor_id=invocation.employee_id,
        action=AUDIT_CONNECTOR_STEP,
        resource_type="dispatch_connector_step",
        resource_id=invocation.call_id,
        details={
            "company_id": invocation.company_id,
            "task_id": invocation.task_id,
            "service_key": invocation.service_key,
            "operation": invocation.operation,
            **result.to_audit_metadata(),
        },
    )


def execute_connector_step(
    session: Session,
    *,
    invocation: ConnectorInvocationInput,
    registry: ConnectorRegistry | None = None,
    audit: bool = True,
) -> ConnectorExecutionResult:
    """Validate catalog gates and execute one in-process connector step."""

    effective_registry = (
        registry if registry is not None else default_connector_registry()
    )

    if invocation.driver_kind != "internal_in_process":
        result = _blocked_result(
            invocation,
            reason_code="driver_not_supported",
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    service = get_service_by_key(session, invocation.service_key)
    spec_provenance = EvidenceProvenance.INTERNAL_PRODUCTION
    if (
        service is not None
        and service.internal_adapter_id
        and service.internal_adapter_version
    ):
        maybe_spec = effective_registry.get(
            service.internal_adapter_id, service.internal_adapter_version
        )
        if maybe_spec is not None:
            spec_provenance = maybe_spec.evidence_provenance

    gate = check_dispatch_gate(
        session,
        company_id=invocation.company_id,
        service_key=invocation.service_key,
        tool_contract_id=invocation.tool_contract_id,
        tool_contract_version=invocation.tool_contract_version,
        tool_contract_hash=invocation.tool_contract_hash,
        registry=effective_registry,
    )
    if not gate.allowed:
        result = _blocked_result(
            invocation,
            reason_code=gate.reason_code or "dispatch_gate_denied",
            provenance=spec_provenance,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    if service is None:
        result = _blocked_result(invocation, reason_code="unknown_contract")
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    if service.driver_kind != invocation.driver_kind:
        result = _blocked_result(
            invocation,
            reason_code="driver_mismatch",
            provenance=spec_provenance,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    capability = session.scalar(
        select(DispatchCapability)
        .where(
            DispatchCapability.service_id == service.id,
            DispatchCapability.tool_contract_id == invocation.tool_contract_id,
            DispatchCapability.tool_contract_version
            == invocation.tool_contract_version,
        )
        .execution_options(populate_existing=True)
    )
    if capability is None:
        result = _blocked_result(
            invocation,
            reason_code="unknown_contract",
            provenance=spec_provenance,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    bypass_doc = (capability.declaration or {}).get("direct_bypass_risk")
    bypass_possible = bool(
        isinstance(bypass_doc, dict) and bypass_doc.get("declared")
    )

    if capability.internal_operation != invocation.operation:
        result = _blocked_result(
            invocation,
            reason_code="operation_mismatch",
            provenance=spec_provenance,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    if not service.internal_adapter_id or not service.internal_adapter_version:
        result = _blocked_result(
            invocation,
            reason_code="internal_adapter_unregistered",
            provenance=spec_provenance,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    spec = effective_registry.get(
        service.internal_adapter_id, service.internal_adapter_version
    )
    if spec is None:
        result = _blocked_result(
            invocation,
            reason_code="internal_adapter_unregistered",
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    adapter_ctx = InProcessAdapterContext(
        company_id=invocation.company_id,
        employee_id=invocation.employee_id,
        principal_id=invocation.principal_id,
        task_id=invocation.task_id,
        operation=invocation.operation,
        payload=invocation.payload,
        call_id=invocation.call_id,
        request_id=invocation.request_id,
        operation_key=invocation.operation_key,
    )

    try:
        with session.begin_nested():
            executed_spec, raw_result = effective_registry.invoke_with_spec(
                session,
                adapter_id=spec.adapter_id,
                version=spec.version,
                context=adapter_ctx,
                expected_provenance=spec.evidence_provenance,
            )
            # Enforce non-spoofable provenance inside the savepoint so any DB
            # writes made by a spoofing adapter are rolled back atomically.
            if (
                raw_result.evidence_provenance is not None
                and raw_result.evidence_provenance
                is not executed_spec.evidence_provenance
            ):
                raise _StepContractViolation(
                    "evidence_provenance_spoofing_blocked",
                    provenance=executed_spec.evidence_provenance,
                )
            try:
                evidence = _build_sanitized_evidence(
                    tuple(raw_result.evidence_refs),
                    spec=executed_spec,
                    call_id=invocation.call_id,
                    outcome_category=raw_result.outcome_category,
                    reason_code=raw_result.reason_code,
                )
            except ValueError as exc:
                raise _StepContractViolation(
                    "invalid_adapter_evidence",
                    provenance=executed_spec.evidence_provenance,
                ) from exc

            live_eligible = (
                not executed_spec.is_test_double
                and raw_result.outcome_category in LIVE_ACCEPTANCE_OUTCOMES
                and bool(evidence)
            )
            result = ConnectorExecutionResult(
                call_id=invocation.call_id,
                operation_key=invocation.operation_key,
                outcome_category=raw_result.outcome_category,
                reason_code=raw_result.reason_code,
                side_effect_disposition=raw_result.side_effect_disposition,
                evidence_provenance=executed_spec.evidence_provenance,
                is_test_double=executed_spec.is_test_double,
                live_acceptance_eligible=live_eligible,
                tool_contract_id=invocation.tool_contract_id,
                tool_contract_version=invocation.tool_contract_version,
                tool_contract_hash=invocation.tool_contract_hash,
                driver_kind=invocation.driver_kind,
                result_ref=raw_result.result_ref,
                evidence=evidence,
                business_state=raw_result.business_state,
                business_resource_ref=raw_result.business_resource_ref,
                output=raw_result.output,
                governed_bypass_possible=bypass_possible,
            )
    except _StepContractViolation as exc:
        result = _blocked_result(
            invocation,
            reason_code=exc.reason_code,
            provenance=exc.provenance,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result
    except InProcessAdapterExecutionError as exc:
        safe_code = _safe_reason_code(exc.code, fallback="adapter_execution_error")
        safe_call_token = _safe_ref_token(invocation.call_id, fallback="call")
        safe_code_token = _safe_ref_token(safe_code, fallback="err")
        err_outcome = (
            exc.outcome_category
            if isinstance(exc.outcome_category, ConnectorOutcomeCategory)
            and exc.outcome_category not in LIVE_ACCEPTANCE_OUTCOMES
            else ConnectorOutcomeCategory.UNKNOWN
        )
        err_disposition = (
            exc.side_effect_disposition
            if isinstance(exc.side_effect_disposition, SideEffectDisposition)
            else SideEffectDisposition.UNKNOWN
        )
        default_ref = _normalize_evidence_ref(
            (
                f"{TEST_DOUBLE_EVIDENCE_PREFIX}{spec.adapter_id}:{safe_call_token}:{safe_code_token}"
                if spec.is_test_double
                else f"evidence:{spec.adapter_id}:{safe_call_token}:{safe_code_token}"
            ),
            provenance=spec.evidence_provenance,
        )
        raw_refs = exc.evidence_refs or (default_ref,)
        try:
            evidence = _build_sanitized_evidence(
                raw_refs,
                spec=spec,
                call_id=invocation.call_id,
                outcome_category=err_outcome,
                reason_code=safe_code,
                allow_live_eligible=False,
            )
        except ValueError:
            evidence = _build_sanitized_evidence(
                (default_ref,),
                spec=spec,
                call_id=invocation.call_id,
                outcome_category=err_outcome,
                reason_code=safe_code,
                allow_live_eligible=False,
            )
        result = ConnectorExecutionResult(
            call_id=invocation.call_id,
            operation_key=invocation.operation_key,
            outcome_category=err_outcome,
            reason_code=safe_code,
            side_effect_disposition=err_disposition,
            evidence_provenance=spec.evidence_provenance,
            is_test_double=spec.is_test_double,
            live_acceptance_eligible=False,
            tool_contract_id=invocation.tool_contract_id,
            tool_contract_version=invocation.tool_contract_version,
            tool_contract_hash=invocation.tool_contract_hash,
            driver_kind=invocation.driver_kind,
            evidence=evidence,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result
    except AdapterLookupError:
        result = _blocked_result(
            invocation,
            reason_code="internal_adapter_unregistered",
            provenance=spec.evidence_provenance,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result
    except Exception:  # noqa: BLE001 - fail closed into audited UNKNOWN outcome
        safe_call_token = _safe_ref_token(invocation.call_id, fallback="call")
        default_ref = _normalize_evidence_ref(
            (
                f"{TEST_DOUBLE_EVIDENCE_PREFIX}{spec.adapter_id}:{safe_call_token}:unexpected_error"
                if spec.is_test_double
                else f"evidence:{spec.adapter_id}:{safe_call_token}:unexpected_error"
            ),
            provenance=spec.evidence_provenance,
        )
        evidence = _build_sanitized_evidence(
            (default_ref,),
            spec=spec,
            call_id=invocation.call_id,
            outcome_category=ConnectorOutcomeCategory.UNKNOWN,
            reason_code="adapter_unexpected_error",
            allow_live_eligible=False,
        )
        result = ConnectorExecutionResult(
            call_id=invocation.call_id,
            operation_key=invocation.operation_key,
            outcome_category=ConnectorOutcomeCategory.UNKNOWN,
            reason_code="adapter_unexpected_error",
            side_effect_disposition=SideEffectDisposition.UNKNOWN,
            evidence_provenance=spec.evidence_provenance,
            is_test_double=spec.is_test_double,
            live_acceptance_eligible=False,
            tool_contract_id=invocation.tool_contract_id,
            tool_contract_version=invocation.tool_contract_version,
            tool_contract_hash=invocation.tool_contract_hash,
            driver_kind=invocation.driver_kind,
            evidence=evidence,
            governed_bypass_possible=bypass_possible,
        )
        if audit:
            _record_step_audit(session, invocation=invocation, result=result)
        return result

    if audit:
        _record_step_audit(session, invocation=invocation, result=result)
    return result
