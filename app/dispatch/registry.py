"""Thread-safe registry for pre-registered in-process dispatch adapters (P1H-2 / P1H-3).

Core dispatch, governance, task, and API modules query only this registry
contract and never import concrete vendor integrations directly.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
import threading

from sqlalchemy.orm import Session

from app.dispatch.contracts import (
    AdapterLookupError,
    EvidenceProvenance,
    InProcessAdapterContext,
    InProcessAdapterHandler,
    InProcessAdapterSpec,
    InProcessExecutionResult,
)

__all__ = [
    "ConnectorRegistry",
    "default_connector_registry",
    "reset_default_connector_registry",
    "scoped_connector_registry",
]


class ConnectorRegistry:
    """Thread-safe registry keyed by ``(adapter_id, version)``."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._specs: dict[tuple[str, str], InProcessAdapterSpec] = {}
        self._handlers: dict[tuple[str, str], InProcessAdapterHandler] = {}

    def register(
        self,
        spec: InProcessAdapterSpec,
        *,
        handler: InProcessAdapterHandler | None = None,
        replace: bool = False,
    ) -> InProcessAdapterSpec:
        """Register an immutable in-process adapter specification and optional handler."""
        if not isinstance(spec, InProcessAdapterSpec):
            raise TypeError("spec must be an InProcessAdapterSpec")
        if handler is not None and not callable(handler):
            raise TypeError("handler must be callable")
        key = (spec.adapter_id, spec.version)
        with self._lock:
            if key in self._specs and not replace:
                raise ValueError(
                    f"adapter already registered: {spec.adapter_id}@{spec.version}"
                )
            self._specs[key] = spec
            if handler is not None:
                self._handlers[key] = handler
            elif replace:
                self._handlers.pop(key, None)
            return spec

    def unregister(self, adapter_id: str, version: str) -> bool:
        """Remove an adapter registration if present."""
        with self._lock:
            self._handlers.pop((adapter_id, version), None)
            return self._specs.pop((adapter_id, version), None) is not None

    def get(self, adapter_id: str, version: str) -> InProcessAdapterSpec | None:
        """Return the registered spec for ``(adapter_id, version)``, or ``None``."""
        with self._lock:
            return self._specs.get((adapter_id, version))

    def get_handler(
        self, adapter_id: str, version: str
    ) -> InProcessAdapterHandler | None:
        """Return the registered executable handler for ``(adapter_id, version)``."""
        with self._lock:
            return self._handlers.get((adapter_id, version))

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

    def is_test_double(self, adapter_id: str, version: str) -> bool:
        """Return whether ``(adapter_id, version)`` is registered as a test double."""
        if not isinstance(adapter_id, str) or not isinstance(version, str):
            return False
        with self._lock:
            spec = self._specs.get((adapter_id, version))
            return spec is not None and spec.is_test_double

    def invoke_with_spec(
        self,
        session: Session,
        *,
        adapter_id: str,
        version: str,
        context: InProcessAdapterContext,
        expected_provenance: EvidenceProvenance | None = None,
    ) -> tuple[InProcessAdapterSpec, InProcessExecutionResult]:
        """Atomically resolve spec + handler under lock, verify provenance, and invoke."""
        with self._lock:
            spec = self._specs.get((adapter_id, version))
            handler = self._handlers.get((adapter_id, version))
        if spec is None:
            raise AdapterLookupError(f"internal adapter not registered: {adapter_id}@{version}")
        if (
            expected_provenance is not None
            and spec.evidence_provenance is not expected_provenance
        ):
            raise AdapterLookupError(
                f"internal adapter provenance drifted: {adapter_id}@{version}"
            )
        if context.operation not in spec.operations:
            raise AdapterLookupError(
                f"internal operation not declared: {adapter_id}@{version}:{context.operation}"
            )
        if handler is None:
            raise AdapterLookupError(
                f"internal adapter has no executable handler: {adapter_id}@{version}"
            )
        return spec, handler(session, context)

    def invoke(
        self,
        session: Session,
        *,
        adapter_id: str,
        version: str,
        context: InProcessAdapterContext,
    ) -> InProcessExecutionResult:
        """Invoke a pre-registered in-process adapter operation fail-closed."""
        _spec, result = self.invoke_with_spec(
            session,
            adapter_id=adapter_id,
            version=version,
            context=context,
        )
        return result

    def list_specs(self) -> tuple[InProcessAdapterSpec, ...]:
        """Return all registered specs in deterministic sorted order."""
        with self._lock:
            return tuple(
                self._specs[key] for key in sorted(self._specs.keys())
            )


_DEFAULT_LOCK = threading.RLock()
_DEFAULT_REGISTRY: ConnectorRegistry | None = None
_SCOPED_REGISTRY: ContextVar[ConnectorRegistry | None] = ContextVar(
    "agentmgr_scoped_connector_registry",
    default=None,
)


@contextmanager
def scoped_connector_registry(
    registry: ConnectorRegistry | None,
) -> Iterator[ConnectorRegistry]:
    """Temporarily bind ``registry`` as the active default in this context.

    Allows callers (such as Hub endpoints or test-double harnesses) to inject
    a scoped :class:`ConnectorRegistry` into downstream governance/task checks
    without mutating the process-wide default registry singleton.
    """
    if registry is None:
        yield default_connector_registry()
        return
    token = _SCOPED_REGISTRY.set(registry)
    try:
        yield registry
    finally:
        _SCOPED_REGISTRY.reset(token)


def default_connector_registry() -> ConnectorRegistry:
    """Return the active scoped registry, or the process-wide builtin registry."""
    scoped = _SCOPED_REGISTRY.get()
    if scoped is not None:
        return scoped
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
