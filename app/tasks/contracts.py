"""Task-level catalog contract binding and re-resolution helpers.

The Task row persists the catalog contract identity/version/hash and risk
determined at submission (in the existing ``result`` JSON document, because
``P1B-2`` must not add a database migration).  Every later gate re-resolves the
current published catalog entry and compares it with this binding, so a
suspended, drifted, removed or out-of-company capability fails closed even when
the task was already created.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.tool_contract import (
    ToolContract,
    resolve_tool_contract,
    tool_contract_hash_matches,
)
from app.tasks.errors import TaskError

if TYPE_CHECKING:  # pragma: no cover
    from app.tasks.models import Task

__all__ = [
    "bind_task_contract",
    "resolve_capability_contract",
    "resolve_task_contract",
    "task_contract_binding",
    "task_risk",
]

TOOL_CONTRACT_RESULT_KEY = "tool_contract"
TASK_RISK_RESULT_KEY = "risk"


def resolve_capability_contract(
    session: Session,
    *,
    company_id: int | None,
    capability: str,
) -> ToolContract:
    """Resolve a catalog contract or raise a stable :class:`TaskError`."""

    try:
        return resolve_tool_contract(
            session, company_id=company_id, capability=capability
        )
    except GovernanceError as exc:
        raise TaskError(
            exc.reason_code,
            f"catalog tool contract rejected: {exc.reason_code}",
            context=exc.context,
        ) from exc


def task_contract_binding(task: "Task") -> dict[str, Any] | None:
    result = task.result if isinstance(task.result, Mapping) else {}
    binding = result.get(TOOL_CONTRACT_RESULT_KEY)
    if not isinstance(binding, Mapping):
        return None
    return dict(binding)


def task_risk(task: "Task") -> str | None:
    result = task.result if isinstance(task.result, Mapping) else {}
    value = result.get(TASK_RISK_RESULT_KEY)
    return value if isinstance(value, str) else None


def bind_task_contract(task: "Task", contract: ToolContract) -> None:
    """Stamp/replace the catalog binding on a task without touching payload."""

    result = dict(task.result or {})
    result[TOOL_CONTRACT_RESULT_KEY] = contract.task_document()
    result[TASK_RISK_RESULT_KEY] = contract.risk
    task.result = result


def resolve_task_contract(
    session: Session,
    task: "Task",
    *,
    capability: str | None = None,
) -> ToolContract:
    """Re-resolve the current catalog contract and verify the task binding."""

    requested = capability or next(
        (str(item) for item in (task.requested_capabilities or []) if item), None
    )
    if not requested:
        raise TaskError(
            "capability_not_granted",
            "the task has no capability to resolve",
            context={"field": "requested_capabilities"},
        )
    contract = resolve_capability_contract(
        session, company_id=task.company_id, capability=requested
    )
    stored = task_contract_binding(task)
    if stored is None:
        raise TaskError(
            "tool_contract_mismatch",
            "the task has no persisted catalog contract binding",
            context={"field": "tool_contract", "reason": "task_binding_missing"},
        )
    if (
        stored.get("tool_contract_id") != contract.tool_contract_id
        or stored.get("tool_contract_version") != contract.tool_contract_version
        or not tool_contract_hash_matches(
            stored.get("tool_contract_hash"), contract.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "the task contract binding differs from the current catalog contract",
            context={
                "field": "tool_contract",
                "reason": "task_catalog_contract_mismatch",
            },
        )
    stored_risk = task_risk(task)
    if stored_risk is not None and stored_risk != contract.risk:
        raise TaskError(
            "tool_contract_mismatch",
            "the task risk differs from the current catalog risk",
            context={"field": "risk", "reason": "task_catalog_risk_mismatch"},
        )
    return contract
