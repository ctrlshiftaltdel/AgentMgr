"""Stable error codes for the pluggable dispatch service catalog."""

from __future__ import annotations

from typing import Any

__all__ = [
    "CatalogError",
    "ERROR_CODES",
    "GATE_REASON_CODES",
]

#: Stable, fail-closed reason codes returned by the catalog dispatch gate.
GATE_REASON_CODES: frozenset[str] = frozenset(
    {
        "unknown_contract",
        "service_not_published",
        "capability_not_published",
        "service_suspended",
        "service_suspended_contract_drift",
        "service_unhealthy",
        "capability_suspended",
        "capability_suspended_contract_drift",
        "service_removed",
        "capability_removed",
        "company_not_applicable",
        "contract_hash_mismatch",
        "internal_adapter_unregistered",
        "tool_mapping_invalid",
        "tool_name_conflict",
    }
)

#: Catalog mutation / validation error codes added alongside gate reasons.
ERROR_CODES: frozenset[str] = GATE_REASON_CODES | frozenset(
    {
        "invalid_health_status",
        "driver_field_conflict",
    }
)


class CatalogError(Exception):
    """A deterministic catalog rejection.

    ``code`` is a stable machine-readable identifier; ``context`` carries only
    non-sensitive structured metadata (field names, ids, hashes).
    """

    def __init__(self, code: str, *, context: dict[str, Any] | None = None) -> None:
        self.code = code
        self.context = dict(context or {})
        super().__init__(code)
