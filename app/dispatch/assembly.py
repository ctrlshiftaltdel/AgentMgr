"""Composition root wiring built-in in-process adapter contracts (P1H-2 / P1H-3).

Deliberately contains NO imports of concrete external vendor integrations
(Nextcloud, WeChat, Baidu, Tencent, etc.) so core dependency boundaries remain
clean.  Vendor-specific runtime bindings, when enabled, must be registered
explicitly by deployment assembly outside core modules.
"""

from __future__ import annotations

from app.dispatch.contracts import InProcessAdapterHandler, InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry
from app.expense.hub_adapter import (
    INTERNAL_REIMBURSEMENT_SPEC,
    execute_internal_reimbursement,
)

__all__ = ["BUILTIN_IN_PROCESS_ADAPTERS", "assemble_builtin_adapters"]

BUILTIN_IN_PROCESS_ADAPTERS: tuple[InProcessAdapterSpec, ...] = (
    InProcessAdapterSpec(
        adapter_id="core.internal_query",
        version="1.0.0",
        operations=frozenset({"catalog.read", "task.status_read"}),
        description="Built-in read-only internal query adapter",
    ),
    INTERNAL_REIMBURSEMENT_SPEC,
)

_BUILTIN_HANDLERS: dict[tuple[str, str], InProcessAdapterHandler] = {
    (
        INTERNAL_REIMBURSEMENT_SPEC.adapter_id,
        INTERNAL_REIMBURSEMENT_SPEC.version,
    ): execute_internal_reimbursement,
}


def assemble_builtin_adapters(registry: ConnectorRegistry) -> ConnectorRegistry:
    """Register core built-in in-process adapter contracts idempotently."""
    for spec in BUILTIN_IN_PROCESS_ADAPTERS:
        if not registry.has_adapter(spec.adapter_id, spec.version):
            registry.register(
                spec,
                handler=_BUILTIN_HANDLERS.get((spec.adapter_id, spec.version)),
            )
    return registry
