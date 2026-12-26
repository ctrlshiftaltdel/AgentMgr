"""Pluggable fake finance connector test double (Phase 2 · P2-1).

Implements the extended ``internal_in_process`` connector execution contract
for deterministic testing of finance voucher draft creation and read-back:
* ``voucher_draft.create`` -- creates a company-scoped voucher draft with
  fixed-precision ``Decimal`` validation and ``(company_id, operation_key)``
  idempotency;
* ``voucher_draft.read`` -- reads back a company-scoped voucher draft by
  ``draft_id`` or ``operation_key`` for independent verification / reconciliation.

Supported controllable scenarios (:class:`FakeFinanceScenario`):
* ``NORMAL`` -- deterministic success (``REPORTED_SUCCESS`` / ``VERIFIED``);
* ``BUSINESS_REJECTED`` -- deterministic business refusal with zero side
  effects (``FAILED``, ``SideEffectDisposition.NONE``);
* ``TIMEOUT`` -- simulated upstream timeout with unknown outcome
  (``UNKNOWN``, ``SideEffectDisposition.UNKNOWN``);
* ``UNKNOWN_OUTCOME`` -- simulated ambiguous upstream response
  (``UNKNOWN``, ``SideEffectDisposition.UNKNOWN``);
* ``TIMEOUT_AFTER_WRITE`` -- simulates a write landing before timeout,
  returning ``UNKNOWN`` so callers must reconcile via ``voucher_draft.read``
  rather than blindly retrying.

Hard safety invariant:
* Every spec, result, error, and evidence ref is explicitly stamped as
  ``EvidenceProvenance.TEST_DOUBLE`` (``evidence:test_double:fake_finance:...``)
  and is NEVER eligible to close live-environment acceptance (``#119``).
"""

from __future__ import annotations

import hashlib
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any

from sqlalchemy.orm import Session

from app.dispatch.contracts import (
    TEST_DOUBLE_EVIDENCE_PREFIX,
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessAdapterSpec,
    InProcessExecutionResult,
    SideEffectDisposition,
)

__all__ = [
    "FAKE_FINANCE_ADAPTER_ID",
    "FAKE_FINANCE_ADAPTER_VERSION",
    "FAKE_FINANCE_OPERATIONS",
    "FAKE_FINANCE_SPEC",
    "FakeFinanceAdapter",
    "FakeFinanceDraft",
    "FakeFinanceError",
    "FakeFinanceScenario",
]

FAKE_FINANCE_ADAPTER_ID = "fake.finance"
FAKE_FINANCE_ADAPTER_VERSION = "1.0.0"
FAKE_FINANCE_OPERATIONS: frozenset[str] = frozenset(
    {"voucher_draft.create", "voucher_draft.read"}
)

FAKE_FINANCE_SPEC = InProcessAdapterSpec(
    adapter_id=FAKE_FINANCE_ADAPTER_ID,
    version=FAKE_FINANCE_ADAPTER_VERSION,
    operations=FAKE_FINANCE_OPERATIONS,
    description=(
        "Pluggable finance voucher draft test double "
        "(non-production; never eligible for live acceptance)"
    ),
    evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
)

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_MAX_DRAFT_AMOUNT = Decimal("1000000.00")
_CREATE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"invoice_ref", "invoice_file_id", "amount", "currency", "payee", "memo"}
)
_READ_ALLOWED_KEYS: frozenset[str] = frozenset({"draft_id", "operation_key"})


class FakeFinanceScenario(str, Enum):
    """Controllable execution scenarios for :class:`FakeFinanceAdapter`."""

    NORMAL = "normal"
    BUSINESS_REJECTED = "business_rejected"
    TIMEOUT = "timeout"
    UNKNOWN_OUTCOME = "unknown_outcome"
    TIMEOUT_AFTER_WRITE = "timeout_after_write"


class FakeFinanceError(InProcessAdapterExecutionError):
    """Deterministic error emitted by :class:`FakeFinanceAdapter`."""


@dataclass(frozen=True)
class FakeFinanceDraft:
    """In-memory voucher draft stored inside :class:`FakeFinanceAdapter`."""

    draft_id: str
    draft_no: str
    company_id: int
    employee_id: int
    operation_key: str
    invoice_ref: str
    amount: str
    currency: str
    payee: str
    memo: str
    status: str = "draft_created"
    content_fingerprint: str = ""

    def to_output(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "draft_no": self.draft_no,
            "operation_key": self.operation_key,
            "invoice_ref": self.invoice_ref,
            "amount": self.amount,
            "currency": self.currency,
            "payee": self.payee,
            "memo": self.memo,
            "status": self.status,
            "evidence_provenance": EvidenceProvenance.TEST_DOUBLE.value,
            "is_test_double": True,
        }


def _parse_amount(value: Any) -> Decimal:
    if isinstance(value, (bool, float)):
        raise FakeFinanceError(
            "invalid_input",
            "amount must be a fixed-precision decimal string or integer",
            outcome_category=ConnectorOutcomeCategory.FAILED,
            side_effect_disposition=SideEffectDisposition.NONE,
        )
    try:
        dec = Decimal(str(value).strip()) if isinstance(value, str) else Decimal(value)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise FakeFinanceError(
            "invalid_input",
            "amount is not a valid decimal",
            outcome_category=ConnectorOutcomeCategory.FAILED,
            side_effect_disposition=SideEffectDisposition.NONE,
        ) from exc
    if not dec.is_finite() or dec <= Decimal("0"):
        raise FakeFinanceError(
            "business_rejected",
            "amount must be strictly positive",
            outcome_category=ConnectorOutcomeCategory.FAILED,
            side_effect_disposition=SideEffectDisposition.NONE,
        )
    return dec.quantize(Decimal("0.01"))


def _content_fingerprint(
    *, invoice_ref: str, amount: str, currency: str, payee: str, memo: str
) -> str:
    material = f"{invoice_ref}\n{amount}\n{currency}\n{payee}\n{memo}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _double_evidence_ref(operation: str, identifier: str) -> str:
    safe_op = operation.replace(".", "_")
    return f"{TEST_DOUBLE_EVIDENCE_PREFIX}fake_finance:{safe_op}:{identifier}"


class FakeFinanceAdapter:
    """Thread-safe, pluggable in-memory finance test double."""

    def __init__(
        self,
        *,
        default_scenario: FakeFinanceScenario = FakeFinanceScenario.NORMAL,
        max_amount: Decimal = _MAX_DRAFT_AMOUNT,
    ) -> None:
        self._lock = threading.RLock()
        self._default_scenario = default_scenario
        self._max_amount = max_amount
        self._operation_scenarios: dict[tuple[int, str], FakeFinanceScenario] = {}
        self._drafts_by_op: dict[tuple[int, str], FakeFinanceDraft] = {}
        self._drafts_by_id: dict[tuple[int, str], FakeFinanceDraft] = {}
        self._seq = 0
        self.call_history: list[dict[str, Any]] = []

    @property
    def spec(self) -> InProcessAdapterSpec:
        return FAKE_FINANCE_SPEC

    def set_scenario(self, scenario: FakeFinanceScenario) -> None:
        with self._lock:
            self._default_scenario = scenario

    def set_operation_scenario(
        self, company_id: int, operation_key: str, scenario: FakeFinanceScenario
    ) -> None:
        with self._lock:
            self._operation_scenarios[(company_id, operation_key)] = scenario

    def clear_operation_scenario(self, company_id: int, operation_key: str) -> None:
        with self._lock:
            self._operation_scenarios.pop((company_id, operation_key), None)

    def list_drafts(self, *, company_id: int | None = None) -> tuple[FakeFinanceDraft, ...]:
        with self._lock:
            drafts = list(self._drafts_by_id.values())
            if company_id is not None:
                drafts = [d for d in drafts if d.company_id == company_id]
            return tuple(drafts)

    def reset(self) -> None:
        with self._lock:
            self._default_scenario = FakeFinanceScenario.NORMAL
            self._operation_scenarios.clear()
            self._drafts_by_op.clear()
            self._drafts_by_id.clear()
            self._seq = 0
            self.call_history.clear()

    def handle(
        self, session: Session, context: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        """InProcessAdapterHandler entrypoint."""
        del session  # In-memory test double never mutates production DB tables.
        with self._lock:
            self.call_history.append(
                {
                    "company_id": context.company_id,
                    "employee_id": context.employee_id,
                    "task_id": context.task_id,
                    "call_id": context.call_id,
                    "operation": context.operation,
                    "operation_key": context.operation_key,
                }
            )
            if context.operation == "voucher_draft.create":
                return self._handle_create(context)
            if context.operation == "voucher_draft.read":
                return self._handle_read(context)
            raise FakeFinanceError(
                "unsupported_operation",
                f"unsupported fake finance operation: {context.operation}",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("unsupported", context.call_id),
                ),
            )

    __call__ = handle

    def _effective_scenario(
        self, company_id: int, op_key: str
    ) -> FakeFinanceScenario:
        return self._operation_scenarios.get(
            (company_id, op_key), self._default_scenario
        )

    def _handle_create(
        self, context: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        payload = context.payload
        if not isinstance(payload, Mapping):
            raise FakeFinanceError(
                "invalid_input",
                "payload must be an object",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"invalid_{context.call_id}"),
                ),
            )
        unknown = sorted(str(k) for k in payload if str(k) not in _CREATE_ALLOWED_KEYS)
        if unknown:
            raise FakeFinanceError(
                "invalid_input",
                f"payload contains unsupported keys: {', '.join(unknown)}",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"invalid_{context.call_id}"),
                ),
            )

        op_key = context.operation_key or f"op_{context.task_id}"
        scenario = self._effective_scenario(context.company_id, op_key)

        if scenario is FakeFinanceScenario.BUSINESS_REJECTED:
            raise FakeFinanceError(
                "finance_business_rejected",
                "finance test double rejected voucher draft by policy",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"rejected_{context.call_id}"),
                ),
            )
        if scenario is FakeFinanceScenario.TIMEOUT:
            raise FakeFinanceError(
                "upstream_timeout",
                "finance test double simulated upstream timeout",
                outcome_category=ConnectorOutcomeCategory.UNKNOWN,
                side_effect_disposition=SideEffectDisposition.UNKNOWN,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"timeout_{context.call_id}"),
                ),
            )
        if scenario is FakeFinanceScenario.UNKNOWN_OUTCOME:
            raise FakeFinanceError(
                "upstream_outcome_unknown",
                "finance test double simulated ambiguous upstream outcome",
                outcome_category=ConnectorOutcomeCategory.UNKNOWN,
                side_effect_disposition=SideEffectDisposition.UNKNOWN,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"unknown_{context.call_id}"),
                ),
            )

        invoice_ref_raw = payload.get("invoice_ref") or payload.get("invoice_file_id")
        if not isinstance(invoice_ref_raw, str) or not invoice_ref_raw.strip():
            raise FakeFinanceError(
                "invalid_input",
                "invoice_ref or invoice_file_id is required",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"invalid_{context.call_id}"),
                ),
            )
        invoice_ref = invoice_ref_raw.strip()

        raw_currency = payload.get("currency", "CNY")
        if not isinstance(raw_currency, str) or not _CURRENCY_RE.fullmatch(
            raw_currency.strip()
        ):
            raise FakeFinanceError(
                "invalid_input",
                "currency must be a 3-letter uppercase ISO code",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"invalid_{context.call_id}"),
                ),
            )
        currency = raw_currency.strip()

        amount = _parse_amount(payload.get("amount"))
        if amount > self._max_amount:
            raise FakeFinanceError(
                "amount_exceeds_limit",
                "voucher draft amount exceeds test double ceiling",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.create", f"limit_{context.call_id}"),
                ),
            )

        payee = str(payload.get("payee") or "default_payee").strip()
        memo = str(payload.get("memo") or "").strip()
        fingerprint = _content_fingerprint(
            invoice_ref=invoice_ref,
            amount=str(amount),
            currency=currency,
            payee=payee,
            memo=memo,
        )

        existing = self._drafts_by_op.get((context.company_id, op_key))
        if existing is not None:
            if existing.content_fingerprint != fingerprint:
                raise FakeFinanceError(
                    "idempotency_content_conflict",
                    "operation_key already bound to different voucher draft content",
                    outcome_category=ConnectorOutcomeCategory.FAILED,
                    side_effect_disposition=SideEffectDisposition.NONE,
                    evidence_refs=(
                        _double_evidence_ref(
                            "voucher_draft.create", f"conflict_{context.call_id}"
                        ),
                    ),
                )
            draft = existing
        else:
            self._seq += 1
            draft_id = f"fdraft_{context.company_id}_{self._seq:04d}"
            draft_no = f"VD-FAKE-{context.company_id:03d}-{self._seq:04d}"
            draft = FakeFinanceDraft(
                draft_id=draft_id,
                draft_no=draft_no,
                company_id=context.company_id,
                employee_id=context.employee_id,
                operation_key=op_key,
                invoice_ref=invoice_ref,
                amount=str(amount),
                currency=currency,
                payee=payee,
                memo=memo,
                status="draft_created",
                content_fingerprint=fingerprint,
            )
            self._drafts_by_op[(context.company_id, op_key)] = draft
            self._drafts_by_id[(context.company_id, draft_id)] = draft

        if scenario is FakeFinanceScenario.TIMEOUT_AFTER_WRITE:
            raise FakeFinanceError(
                "upstream_timeout",
                "finance test double timed out after persisting draft",
                outcome_category=ConnectorOutcomeCategory.UNKNOWN,
                side_effect_disposition=SideEffectDisposition.UNKNOWN,
                evidence_refs=(
                    _double_evidence_ref(
                        "voucher_draft.create", f"timeout_after_write_{context.call_id}"
                    ),
                ),
            )

        return InProcessExecutionResult(
            result_ref=f"result_{draft.draft_id}",
            evidence_refs=(
                _double_evidence_ref("voucher_draft.create", draft.draft_id),
            ),
            business_resource_ref=f"res_{draft.draft_id}",
            business_state=draft.status,
            output=draft.to_output(),
            outcome_category=ConnectorOutcomeCategory.REPORTED_SUCCESS,
            reason_code="ok",
            side_effect_disposition=SideEffectDisposition.PRESENT,
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        )

    def _handle_read(
        self, context: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        payload = context.payload
        if not isinstance(payload, Mapping):
            raise FakeFinanceError(
                "invalid_input",
                "payload must be an object",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.read", f"invalid_{context.call_id}"),
                ),
            )
        unknown = sorted(str(k) for k in payload if str(k) not in _READ_ALLOWED_KEYS)
        if unknown:
            raise FakeFinanceError(
                "invalid_input",
                f"payload contains unsupported keys: {', '.join(unknown)}",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.read", f"invalid_{context.call_id}"),
                ),
            )

        draft_id = payload.get("draft_id")
        op_key = payload.get("operation_key") or context.operation_key
        draft: FakeFinanceDraft | None = None
        if isinstance(draft_id, str) and draft_id.strip():
            draft = self._drafts_by_id.get((context.company_id, draft_id.strip()))
        elif isinstance(op_key, str) and op_key.strip():
            draft = self._drafts_by_op.get((context.company_id, op_key.strip()))
        else:
            raise FakeFinanceError(
                "invalid_input",
                "draft_id or operation_key is required",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.read", f"invalid_{context.call_id}"),
                ),
            )

        if draft is None:
            raise FakeFinanceError(
                "not_found",
                "voucher draft not found in company scope",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=(
                    _double_evidence_ref("voucher_draft.read", f"missing_{context.call_id}"),
                ),
            )

        return InProcessExecutionResult(
            result_ref=f"result_read_{draft.draft_id}",
            evidence_refs=(
                _double_evidence_ref("voucher_draft.read", draft.draft_id),
            ),
            business_resource_ref=f"res_{draft.draft_id}",
            business_state=draft.status,
            output=draft.to_output(),
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            reason_code="ok",
            side_effect_disposition=SideEffectDisposition.NONE,
            evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
        )
