"""Dispatch domain: pluggable service catalog, adapter registry and gates."""

from __future__ import annotations

from app.dispatch.contracts import InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry, default_connector_registry

__all__ = [
    "ConnectorRegistry",
    "InProcessAdapterSpec",
    "default_connector_registry",
]
