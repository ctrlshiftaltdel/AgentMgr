"""Static policy view of Nextcloud catalog rows for Hub discovery (Issue #230).

Discovery only narrows what is listed.  Submission and execution still enforce
policy, identity and consent on their own.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.nextcloud_policy import (
    NEXTCLOUD_CONNECTOR_ID,
    NEXTCLOUD_POLICY_SET_ID,
)
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.governance.policies import (
    PolicyDocument,
    get_active,
    parse_policy_row,
    rule_satisfies_confirmation_policy,
)
from app.governance.tool_contract import per_tool_row_matches


def active_nextcloud_policy(
    session: Session, *, company_id: int
) -> PolicyDocument | None:
    try:
        row = get_active(session, NEXTCLOUD_POLICY_SET_ID, company_id=company_id)
        return None if row is None else parse_policy_row(session, row)
    except GovernanceError:
        return None


def nextcloud_policy_allows(
    policy: PolicyDocument,
    cap_row: Any,
    *,
    effective_permissions: frozenset[tuple[str, str, str]],
) -> bool:
    """Apply the static policy checks of the B2 relay to one catalog row."""
    spec = per_tool_spec_for_tool(
        cap_row.upstream_tool_name,
        preview=cap_row.tool_contract_id.endswith(".preview"),
    )
    capability = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
    if spec is None or capability not in {spec.capability, spec.base_capability}:
        return False
    # The one-time read relay matches the row against the pinned map.
    if (
        spec.gate_class == "read"
        and not spec.is_preview
        and (
            cap_row.hub_tool_name != spec.hub_tool_name
            or cap_row.mapping_version != spec.mapping_version
        )
    ):
        return False
    if not per_tool_row_matches(capability, cap_row):
        return False
    # The relay runs under the row's own id: a per-tool row gets its narrowed rule.
    rule = policy.rule_for(capability)
    if (
        rule is None
        or rule.effect != "allow"
        or policy.hard_deny_for(capability) is not None
    ):
        return False
    # A shared-id row is refused by B2 when its tool carries extra limits.
    if capability == spec.base_capability and (
        policy.rule_for(spec.capability) != rule
        or policy.hard_deny_for(spec.capability) is not None
    ):
        return False
    # Reads and previews run as read tasks, which cannot wait for a human gate.
    if (spec.is_preview or spec.gate_class == "read") and (
        rule.required_confirmation or rule.required_approval
    ):
        return False
    return (
        "governed_resource_access" in rule.allowed_execution_modes
        and "connector" in rule.allowed_scope_types
        and (
            rule.allowed_connector_ids is None
            or NEXTCLOUD_CONNECTOR_ID in rule.allowed_connector_ids
        )
        and cap_row.risk_level in rule.risk_levels
        and rule_satisfies_confirmation_policy(rule, cap_row.confirmation_policy)
        and set(rule.required_permissions) <= effective_permissions
    )
