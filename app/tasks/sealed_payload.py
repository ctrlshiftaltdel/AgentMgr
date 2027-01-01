"""Keep the upstream ``plan_state`` of a handoff write task out of the database.

The task row stores the B2 write payload with both ``plan_state`` occurrences
replaced by a digest.  ``Task.payload_hash`` stays the hash of the complete
payload, which is rebuilt at execution time from the ``plan_state`` the caller
still holds.  ``Task.result`` records the hash of the stored form so paths that
have no ``plan_state`` can still detect a changed row.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.governance.policies import payload_hash
from app.tasks.models import Task

__all__ = [
    "STORED_PAYLOAD_HASH_KEY",
    "bound_payload_hash",
    "is_sealed",
    "payload_intact",
    "seal_payload",
    "unseal_payload",
]

STORED_PAYLOAD_HASH_KEY = "stored_payload_hash"


def _marker(plan_state: str) -> str:
    return "sealed:" + payload_hash({"plan_state": plan_state})


def _replace(payload: Mapping[str, Any], value: str) -> dict[str, Any]:
    return {
        **payload,
        "plan_state": value,
        "arguments": {**payload["arguments"], "plan_state": value},
    }


def seal_payload(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return the storable form, or ``None`` when there is nothing to hide."""
    plan_state = payload.get("plan_state")
    arguments = payload.get("arguments")
    if not isinstance(plan_state, str) or not isinstance(arguments, Mapping):
        return None
    return _replace(payload, _marker(plan_state))


def is_sealed(task: Task) -> bool:
    result = task.result
    return isinstance(result, Mapping) and STORED_PAYLOAD_HASH_KEY in result


def payload_intact(task: Task) -> bool:
    """Check the stored row without needing ``plan_state``."""
    if not isinstance(task.payload, Mapping):
        return False
    expected = (
        task.result[STORED_PAYLOAD_HASH_KEY] if is_sealed(task) else task.payload_hash
    )
    return payload_hash(dict(task.payload)) == expected


def bound_payload_hash(task: Task, payload: Mapping[str, Any] | None = None) -> str:
    """Hash a confirmation for ``task`` must carry.

    For a sealed row the stored form stands for the complete payload once its
    digest matches.  Any other document is hashed as given.
    """
    stored = dict(task.payload or {})
    value = stored if payload is None else dict(payload)
    if is_sealed(task) and value == stored and payload_intact(task):
        return str(task.payload_hash)
    return payload_hash(value)


def unseal_payload(task: Task, plan_state: Any) -> dict[str, Any] | None:
    """Rebuild the complete payload; ``None`` unless every digest matches."""
    if not payload_intact(task):
        return None
    stored = dict(task.payload)
    if not is_sealed(task):
        return stored
    arguments = stored.get("arguments")
    if not isinstance(plan_state, str) or not isinstance(arguments, Mapping):
        return None
    marker = _marker(plan_state)
    if stored.get("plan_state") != marker or arguments.get("plan_state") != marker:
        return None
    full = _replace(stored, plan_state)
    return full if payload_hash(full) == task.payload_hash else None
