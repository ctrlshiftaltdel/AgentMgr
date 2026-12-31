"""Composition root wiring built-in in-process adapter contracts (P1H-2 / P1H-3).

Deliberately contains NO imports of concrete external vendor integrations
(Nextcloud, WeChat, Baidu, Tencent, etc.) so core dependency boundaries remain
clean.  Vendor-specific runtime bindings, when enabled, must be registered
explicitly by deployment assembly outside core modules.
"""

from __future__ import annotations

from app.dispatch.contracts import InProcessAdapterHandler, InProcessAdapterSpec
from app.dispatch.fakes.finance import FAKE_FINANCE_SPEC, FakeFinanceAdapter
from app.dispatch.internal_query import execute_internal_query
from app.dispatch.registry import ConnectorRegistry
from app.expense.hub_adapter import (
    INTERNAL_REIMBURSEMENT_SPEC,
    execute_internal_reimbursement,
)

__all__ = [
    "BUILTIN_IN_PROCESS_ADAPTERS",
    "assemble_builtin_adapters",
    "assemble_finance_test_double",
]

BUILTIN_IN_PROCESS_ADAPTERS: tuple[InProcessAdapterSpec, ...] = (
    InProcessAdapterSpec(
        adapter_id="core.internal_query",
        version="1.0.0",
        operations=frozenset({"catalog.read"}),
        description="Built-in read-only internal query adapter",
    ),
    INTERNAL_REIMBURSEMENT_SPEC,
)

_BUILTIN_HANDLERS: dict[tuple[str, str], InProcessAdapterHandler] = {
    ("core.internal_query", "1.0.0"): execute_internal_query,
    (
        INTERNAL_REIMBURSEMENT_SPEC.adapter_id,
        INTERNAL_REIMBURSEMENT_SPEC.version,
    ): execute_internal_reimbursement,
}


def assemble_builtin_adapters(registry: ConnectorRegistry) -> ConnectorRegistry:
    """Register core built-in in-process adapter contracts idempotently.

    Deliberately excludes all test doubles; test doubles MUST be assembled
    explicitly via opt-in helpers such as :func:`assemble_finance_test_double`.
    """
    for spec in BUILTIN_IN_PROCESS_ADAPTERS:
        if not registry.has_adapter(spec.adapter_id, spec.version):
            registry.register(
                spec,
                handler=_BUILTIN_HANDLERS.get((spec.adapter_id, spec.version)),
            )
    return registry


def assemble_finance_test_double(
    registry: ConnectorRegistry,
    adapter: FakeFinanceAdapter | None = None,
    *,
    replace: bool = False,
) -> FakeFinanceAdapter:
    """Explicitly register the pluggable finance test double into ``registry``.

    Never called by :func:`assemble_builtin_adapters` or production defaults.
    All evidence emitted by this adapter is stamped with
    ``EvidenceProvenance.TEST_DOUBLE`` and ``live_acceptance_eligible=False``.
    """
    instance = adapter if adapter is not None else FakeFinanceAdapter()
    registry.register(
        FAKE_FINANCE_SPEC,
        handler=instance.handle,
        replace=replace,
    )
    return instance
