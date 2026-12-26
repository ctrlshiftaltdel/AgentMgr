"""In-process adapter contracts for the dispatch connector registry (P1H-2 / P1H-3).

Only static, pre-registered internal adapters may be referenced by
``internal_in_process`` catalog entries.  Identifiers are strictly restricted
to lowercase dotted segments (and SemVer for versions) so arbitrary Python
module import paths, file paths, or dynamic expressions can never pass
validation.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy.orm import Session

__all__ = [
    "ADAPTER_ID_PATTERN",
    "ADAPTER_VERSION_PATTERN",
    "OPERATION_NAME_PATTERN",
    "InProcessAdapterContext",
    "InProcessAdapterExecutionError",
    "InProcessAdapterHandler",
    "InProcessAdapterSpec",
    "InProcessExecutionResult",
    "validate_internal_identifier",
    "validate_internal_version",
]

ADAPTER_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
ADAPTER_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
OPERATION_NAME_PATTERN = ADAPTER_ID_PATTERN

_FORBIDDEN_FRAGMENTS: tuple[str, ...] = ("/", "\\", ":", "..")


def validate_internal_identifier(value: Any, *, field: str) -> str:
    """Validate a strict dotted lowercase identifier (no import/path syntax)."""

    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError(f"invalid {field}")
    if any(fragment in value for fragment in _FORBIDDEN_FRAGMENTS):
        raise ValueError(f"invalid {field}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"invalid {field}")
    if not ADAPTER_ID_PATTERN.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def validate_internal_version(value: Any, *, field: str = "version") -> str:
    """Validate a strict SemVer ``MAJOR.MINOR.PATCH`` string."""

    if not isinstance(value, str) or not ADAPTER_VERSION_PATTERN.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


@dataclass(frozen=True)
class InProcessAdapterSpec:
    """Immutable metadata contract for a pre-registered in-process adapter."""

    adapter_id: str
    version: str
    operations: frozenset[str]
    description: str = ""

    def __post_init__(self) -> None:
        validate_internal_identifier(self.adapter_id, field="adapter_id")
        validate_internal_version(self.version, field="version")
        if not isinstance(self.operations, (frozenset, set, tuple, list)):
            raise ValueError("operations must be a non-empty collection of strings")
        normalized_ops = frozenset(
            validate_internal_identifier(op, field="operation")
            for op in self.operations
        )
        if not normalized_ops:
            raise ValueError("operations must be non-empty")
        object.__setattr__(self, "operations", normalized_ops)
        if not isinstance(self.description, str):
            raise ValueError("description must be a string")


@dataclass(frozen=True)
class InProcessAdapterContext:
    """Verified invocation context passed to an in-process adapter handler."""

    company_id: int
    employee_id: int
    principal_id: str
    task_id: str
    operation: str
    payload: Mapping[str, Any]
    call_id: str
    request_id: str | None = None


@dataclass(frozen=True)
class InProcessExecutionResult:
    """Deterministic, structured outcome returned by an in-process adapter."""

    result_ref: str
    evidence_refs: tuple[str, ...]
    business_state: str
    output: Mapping[str, Any]
    business_resource_ref: str | None = None


class InProcessAdapterExecutionError(Exception):
    """Deterministic business or authorization error raised by an in-process adapter."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


class InProcessAdapterHandler(Protocol):
    """Callable contract for a pre-registered in-process adapter handler."""

    def __call__(
        self, session: Session, context: InProcessAdapterContext
    ) -> InProcessExecutionResult: ...
