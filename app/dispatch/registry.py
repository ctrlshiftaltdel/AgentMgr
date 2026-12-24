"""Thread-safe registry for pre-registered in-process dispatch adapters (P1H-2).

Core dispatch, governance, task, and API modules query only this registry
contract and never import concrete vendor integrations directly.
"""

from __future__ import annotations

import threading

from app.dispatch.contracts import InProcessAdapterSpec

__all__ = [
    "ConnectorRegistry",
    "default_connector_registry",
    "reset_default_connector_registry",
]


class ConnectorRegistry:
    """Thread-safe registry keyed by ``(adapter_id, version)``."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._specs: dict[tuple[str, str], InProcessAdapterSpec] = {}

    def register(
        self, spec: InProcessAdapterSpec, *, replace: bool = False
    ) -> InProcessAdapterSpec:
        """Register an immutable in-process adapter specification."""
        if not isinstance(spec, InProcessAdapterSpec):
            raise TypeError("spec must be an InProcessAdapterSpec")
        key = (spec.adapter_id, spec.version)
        with self._lock:
            if key in self._specs and not replace:
                raise ValueError(
                    f"adapter already registered: {spec.adapter_id}@{spec.version}"
                )
            self._specs[key] = spec
            return spec

    def unregister(self, adapter_id: str, version: str) -> bool:
        """Remove an adapter registration if present."""
        with self._lock:
            return self._specs.pop((adapter_id, version), None) is not None

    def get(self, adapter_id: str, version: str) -> InProcessAdapterSpec | None:
        """Return the registered spec for ``(adapter_id, version)``, or ``None``."""
        with self._lock:
            return self._specs.get((adapter_id, version))

    def has_adapter(self, adapter_id: str, version: str) -> bool:
        """Return whether ``(adapter_id, version)`` is currently registered."""
        if not isinstance(adapter_id, str) or not isinstance(version, str):
            return False
        with self._lock:
            return (adapter_id, version) in self._specs

    def has_operation(self, adapter_id: str, version: str, operation: str) -> bool:
        """Return whether ``operation`` is declared on the registered adapter."""
        if (
            not isinstance(adapter_id, str)
            or not isinstance(version, str)
            or not isinstance(operation, str)
        ):
            return False
        with self._lock:
            spec = self._specs.get((adapter_id, version))
            return spec is not None and operation in spec.operations

    def list_specs(self) -> tuple[InProcessAdapterSpec, ...]:
        """Return all registered specs in deterministic sorted order."""
        with self._lock:
            return tuple(
                self._specs[key] for key in sorted(self._specs.keys())
            )


_DEFAULT_LOCK = threading.RLock()
_DEFAULT_REGISTRY: ConnectorRegistry | None = None


def default_connector_registry() -> ConnectorRegistry:
    """Return the process-wide registry populated by :mod:`app.dispatch.assembly`."""
    global _DEFAULT_REGISTRY
    with _DEFAULT_LOCK:
        if _DEFAULT_REGISTRY is None:
            from app.dispatch.assembly import assemble_builtin_adapters

            registry = ConnectorRegistry()
            assemble_builtin_adapters(registry)
            _DEFAULT_REGISTRY = registry
        return _DEFAULT_REGISTRY


def reset_default_connector_registry() -> None:
    """Clear the cached singleton (intended for isolated unit tests)."""
    global _DEFAULT_REGISTRY
    with _DEFAULT_LOCK:
        _DEFAULT_REGISTRY = None
