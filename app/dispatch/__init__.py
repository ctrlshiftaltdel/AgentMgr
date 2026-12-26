"""Dispatch domain: pluggable service catalog, adapter registry and gates."""

from __future__ import annotations

from app.dispatch.contracts import (
    ConnectorExecutionResult,
    ConnectorInvocationInput,
    ConnectorOutcomeCategory,
    EvidenceProvenance,
    InProcessAdapterSpec,
    SanitizedEvidence,
    SideEffectDisposition,
    TestDoubleEvidenceError,
    assert_real_environment_evidence,
    is_live_acceptance_evidence,
)
from app.dispatch.executor import AUDIT_CONNECTOR_STEP, execute_connector_step
from app.dispatch.registry import (
    ConnectorRegistry,
    default_connector_registry,
    scoped_connector_registry,
)

__all__ = [
    "AUDIT_CONNECTOR_STEP",
    "ConnectorExecutionResult",
    "ConnectorInvocationInput",
    "ConnectorOutcomeCategory",
    "ConnectorRegistry",
    "EvidenceProvenance",
    "InProcessAdapterSpec",
    "SanitizedEvidence",
    "SideEffectDisposition",
    "TestDoubleEvidenceError",
    "assert_real_environment_evidence",
    "default_connector_registry",
    "execute_connector_step",
    "is_live_acceptance_evidence",
    "scoped_connector_registry",
]
