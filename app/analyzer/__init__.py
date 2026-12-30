"""Optional natural-language analyzer entry (P5-1).

Public surface: Analyzer, Capability, RoutingProposal plus the ModelClient
protocol and the payload builder used for outbound-safety audits. See
app/analyzer/routing.py for the safety contract.
"""

from __future__ import annotations

from app.analyzer.routing import (
    DEFAULT_TIMEOUT_SECONDS,
    Analyzer,
    Capability,
    ModelClient,
    RoutingProposal,
    build_routing_payload,
    is_sensitive_field_name,
    redact_sensitive_field_names,
)
from app.analyzer.vocabulary import INTENT_TERMS, extract_intent_terms

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "Analyzer",
    "Capability",
    "INTENT_TERMS",
    "ModelClient",
    "RoutingProposal",
    "build_routing_payload",
    "extract_intent_terms",
    "is_sensitive_field_name",
    "redact_sensitive_field_names",
]
