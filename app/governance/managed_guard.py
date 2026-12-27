"""Fail-closed guard forbidding downgrade of managed-execution requirements.

Issue #165 (P1B-3) / ADR-013 deprecates the fixed three-mode split and freezes
the legacy ``app/runtime/`` + ``RuntimeDispatcher`` execution track pending
physical removal (``POST-1``).  Historical ``execution_mode``, policy, decision
and grant rows remain readable, **but** any capability whose active policy sets
``requires_managed_execution=True`` or any decision carrying
``managed_execution_required`` (or ``execution_mode="managed_execution"``) must
never be silently downgraded to ``advisory``, ``governed_resource_access``, or a
same-name published MCP/HTTP catalog service without proven equivalent
isolation, egress control, stoppability and auditability.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.policies import (
    DEFAULT_POLICY_SET_ID,
    EXECUTION_MODES,
    get_active,
    parse_policy_document,
)

__all__ = [
    "LEGACY_RUNTIME_FREEZE_ADR",
    "LEGACY_RUNTIME_TRACK_FROZEN",
    "MANAGED_DECISION_TYPE",
    "MANAGED_EXECUTION_MODE",
    "NON_MANAGED_EXECUTION_MODES",
    "assert_no_managed_downgrade_for_decision",
    "catalog_service_proves_managed_equivalence",
    "check_no_managed_downgrade",
]

MANAGED_EXECUTION_MODE = "managed_execution"
MANAGED_DECISION_TYPE = "managed_execution_required"
NON_MANAGED_EXECUTION_MODES: frozenset[str] = frozenset(
    {"advisory", "governed_resource_access"}
)
LEGACY_RUNTIME_TRACK_FROZEN = True
LEGACY_RUNTIME_FREEZE_ADR = "ADR-013"


def catalog_service_proves_managed_equivalence(driver_kind: str | None) -> bool:
    """Return whether a dispatch-catalog driver proves managed equivalence.

    No Phase 1 catalog driver (``http_template``, ``mcp_streamable_http``,
    ``internal_in_process``, or unknown) proves OS-level isolation, egress
    control, stoppability and audit equivalence to ``managed_execution``.
    """

    _ = driver_kind
    return False


def assert_no_managed_downgrade_for_decision(
    *,
    decision_type: str | None,
    decision_execution_mode: str | None,
    requested_execution_mode: str | None = None,
    rule_requires_managed_execution: bool = False,
) -> None:
    """Refuse any downgrade or mode mismatch when managed execution is required."""

    managed_required = (
        rule_requires_managed_execution
        or decision_type == MANAGED_DECISION_TYPE
        or decision_execution_mode == MANAGED_EXECUTION_MODE
    )
    if not managed_required:
        return

    if (
        decision_type != MANAGED_DECISION_TYPE
        or decision_execution_mode != MANAGED_EXECUTION_MODE
    ):
        raise GovernanceError(
            "execution_mode_mismatch",
            context={
                "reason": "managed_execution_downgrade_forbidden",
                "decision_type": decision_type,
                "decision_execution_mode": decision_execution_mode,
                "required_execution_mode": MANAGED_EXECUTION_MODE,
            },
        )
    if (
        requested_execution_mode is not None
        and requested_execution_mode != MANAGED_EXECUTION_MODE
    ):
        raise GovernanceError(
            "execution_mode_mismatch",
            context={
                "reason": "managed_execution_downgrade_forbidden",
                "requested_execution_mode": requested_execution_mode,
                "required_execution_mode": MANAGED_EXECUTION_MODE,
            },
        )


def check_no_managed_downgrade(
    session: Session,
    *,
    company_id: int | None,
    capability: str,
    policy_set_id: str = DEFAULT_POLICY_SET_ID,
    policy_version: str | None = None,
    decision_id: str | None = None,
    target_execution_mode: str | None = None,
    service_driver_kind: str | None = None,
    allow_verified_managed_runtime: bool = False,
) -> None:
    """Fail-closed check before routing a capability through unified dispatch.

    Refuses dispatching any capability whose active policy requires managed
    execution (or whose persisted decision is ``managed_execution_required``) to
    a non-managed mode or to a same-name MCP/HTTP catalog driver that cannot
    prove equivalent isolation, egress control, stoppability and auditability.
    """

    if not isinstance(company_id, int) or isinstance(company_id, bool):
        raise GovernanceError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    if (
        target_execution_mode is not None
        and target_execution_mode not in EXECUTION_MODES
    ):
        raise GovernanceError(
            "unsupported_execution_mode",
            context={"field": "target_execution_mode"},
        )

    rule_requires_managed = False
    policy_row = get_active(
        session, policy_set_id, policy_version, company_id=company_id
    )
    if policy_row is None:
        raise GovernanceError(
            "policy_version_invalid"
            if policy_version is not None
            else "policy_unavailable",
            context={
                "reason": "managed_guard_policy_not_active",
                "policy_set_id": policy_set_id,
                "policy_version": policy_version,
                "capability": capability,
            },
        )
    policy = parse_policy_document(
        policy_row.document,
        allow_order_override=(
            getattr(policy_row, "supersedes_id", None) is not None
        ),
    )
    rule = policy.rule_for(capability)
    rule_requires_managed = bool(
        rule is not None and rule.requires_managed_execution
    )

    dec_type: str | None = None
    dec_mode: str | None = None
    if decision_id is not None:
        from app.governance.grants import _load_decision

        record = _load_decision(session, decision_id)
        if record.company_id is None or record.company_id != company_id:
            raise GovernanceError(
                "grant_scope_mismatch",
                context={"field": "decision_company_id"},
            )
        dec_type = record.decision_type
        dec_mode = (record.document.get("constraints") or {}).get(
            "execution_mode"
        )

    managed_required = (
        rule_requires_managed
        or dec_type == MANAGED_DECISION_TYPE
        or dec_mode == MANAGED_EXECUTION_MODE
    )
    if not managed_required:
        return

    if (
        target_execution_mode is not None
        and target_execution_mode != MANAGED_EXECUTION_MODE
    ):
        raise GovernanceError(
            "execution_mode_mismatch",
            context={
                "reason": "managed_execution_downgrade_forbidden",
                "capability": capability,
                "target_execution_mode": target_execution_mode,
                "required_execution_mode": MANAGED_EXECUTION_MODE,
            },
        )
    if decision_id is not None:
        assert_no_managed_downgrade_for_decision(
            decision_type=dec_type,
            decision_execution_mode=dec_mode,
            requested_execution_mode=target_execution_mode,
            rule_requires_managed_execution=rule_requires_managed,
        )
    if service_driver_kind is not None and not catalog_service_proves_managed_equivalence(
        service_driver_kind
    ):
        raise GovernanceError(
            "runtime_capability_unverified",
            context={
                "reason": "managed_execution_downgrade_forbidden",
                "capability": capability,
                "driver_kind": service_driver_kind,
            },
        )
    if not allow_verified_managed_runtime:
        raise GovernanceError(
            "runtime_capability_unverified",
            context={
                "reason": "managed_execution_frozen_no_equivalent_boundary",
                "capability": capability,
            },
        )
