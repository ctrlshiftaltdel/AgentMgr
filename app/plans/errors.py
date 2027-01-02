"""Stable reason codes and exception class for ``app.plans`` (Issue #168)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["PLAN_REASON_CODES", "PlanError", "ReadHandoffPersistenceError"]

PLAN_REASON_CODES: frozenset[str] = frozenset(
    {
        "request_idempotency_conflict",
        "business_operation_conflict",
        "business_operation_in_flight",
        "business_operation_unknown",
        "business_operation_already_succeeded",
        "business_operation_writer_conflict",
        "business_operation_clarification_required",
        "business_operation_not_found",
        "business_operation_company_mismatch",
        "invalid_business_operation",
        "invalid_request",
        "handoff_closed",
        "handoff_expired",
        "identity_mismatch",
        "binding_lookup_failed",
        "claim_persistence_failed",
    }
)


class PlanError(Exception):
    """Deterministic rejection in the request / business-operation layer."""

    def __init__(
        self,
        reason_code: str,
        message: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        if reason_code not in PLAN_REASON_CODES:
            raise ValueError(f"unknown plan reason code: {reason_code!r}")
        self.reason_code = reason_code
        self.context: dict[str, Any] = dict(context or {})
        super().__init__(message or f"plan rejected: {reason_code}")

    def to_dict(self) -> dict[str, Any]:
        return {"reason_code": self.reason_code, **self.context}


class ReadHandoffPersistenceError(PlanError):
    """Scrubbed database failure raised while reading/claiming a read handoff.

    Subclasses :class:`PlanError` for Track 1/2 compatibility while allowing
    Track 3 direct-read callers to distinguish database errors from real
    identity or governance denials (must be caught BEFORE ``PlanError``).
    """
