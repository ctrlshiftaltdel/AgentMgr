"""Pluggable test doubles (fakes) for dispatch contract verification (P2-1).

Test doubles in this package are NEVER auto-registered in production
:func:`app.dispatch.registry.default_connector_registry`; they must be wired
explicitly via :mod:`app.dispatch.assembly` in tests or non-production
verification harnesses, and every emitted evidence item is tagged
``evidence_provenance=TEST_DOUBLE`` with ``live_acceptance_eligible=False``.
"""

from __future__ import annotations

from app.dispatch.fakes.finance import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    FAKE_FINANCE_OPERATIONS,
    FAKE_FINANCE_SPEC,
    FakeFinanceAdapter,
    FakeFinanceDraft,
    FakeFinanceError,
    FakeFinanceScenario,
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
