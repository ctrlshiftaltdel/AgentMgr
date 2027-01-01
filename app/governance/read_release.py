"""Policy rules shared by a governed read and the release of its result.

Core module: the connector applies these rules before it runs a read, and the
read handoff applies them again before it hands out the content.  Nothing here
records a decision or imports a connector.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.nextcloud_tool_ids import (
    is_per_tool_capability,
    per_tool_spec,
    per_tool_spec_for_tool,
)
from app.governance.policies import (
    PolicyDocument,
    PolicyRule,
    get_active,
    parse_policy_row,
)
from app.governance.principal import GovernancePrincipal

__all__ = [
    "active_policy",
    "released_read_refusal",
    "rule_refusal",
    "tool_identity_refusal",
]

# Literals, because core modules may not import the Nextcloud policy module.
_POLICY_SET_ID = "polset_nextcloud"
_EXECUTION_MODE = "governed_resource_access"
_CONNECTOR_ID = "conn_nextcloud_mcp"


def active_policy(
    session: Session, *, policy_set_id: str, company_id: int | None
) -> PolicyDocument | None:
    """The company's published policy, or None when it cannot be used."""
    if company_id is None:
        return None
    try:
        row = get_active(session, policy_set_id, company_id=company_id)
        if row is None:
            return None
        return parse_policy_row(session, row)
    except GovernanceError:
        return None


def tool_identity_refusal(
    policy: PolicyDocument, rule: PolicyRule, capability: str, tool_name: str
) -> str | None:
    """Bind per-tool ids to their tool and stop shared ids from skipping limits."""
    if is_per_tool_capability(capability):
        spec = per_tool_spec(capability)
        if spec is None or spec.upstream_tool_name != tool_name:
            return "tool_contract_mismatch"
        return None
    preview = capability.rsplit("@", 1)[0].endswith(".preview")
    spec = per_tool_spec_for_tool(tool_name, preview=preview)
    if spec is None or spec.base_capability != capability:
        return None
    narrowed = policy.rule_for(spec.capability)
    # The shared id cannot carry a tool's extra limits into the decision, so
    # it is refused whenever such limits exist.
    if narrowed != rule or policy.hard_deny_for(spec.capability) is not None:
        return "policy_denied"
    return None


def rule_refusal(
    policy: PolicyDocument | None,
    capability: str,
    *,
    tool_name: str,
    execution_mode: str,
    connector_id: str,
    data_classifications: Sequence[str],
) -> str | None:
    """Why the matched rule does not allow this connector call, or None."""
    if policy is None:
        return "policy_unavailable"
    rule = policy.rule_for(capability)
    if rule is None:
        return "capability_not_granted"
    if rule.effect == "deny":
        return rule.reason_code or "policy_denied"
    refusal = tool_identity_refusal(policy, rule, capability, tool_name)
    if refusal is not None:
        return refusal
    if execution_mode not in rule.allowed_execution_modes:
        return "policy_denied"
    # The scope is constructed server-side; it must still stay inside what the
    # matched policy rule allows (connector-level scope, ADR-011 §3.2 item 5).
    if "connector" not in rule.allowed_scope_types:
        return "resource_scope_denied"
    if (
        rule.allowed_connector_ids is not None
        and connector_id not in rule.allowed_connector_ids
    ):
        return "resource_scope_denied"
    if not set(data_classifications).issubset(rule.allowed_data_classifications):
        return "resource_scope_denied"
    return None


def released_read_refusal(
    session: Session,
    *,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    data_classifications: Sequence[str],
) -> str | None:
    """Why the active policy would no longer let this read run ungated."""
    policy = active_policy(
        session, policy_set_id=_POLICY_SET_ID, company_id=actor.company_id
    )
    refusal = rule_refusal(
        policy,
        capability,
        tool_name=tool_name,
        execution_mode=_EXECUTION_MODE,
        connector_id=_CONNECTOR_ID,
        data_classifications=data_classifications,
    )
    if refusal is not None:
        return refusal
    rule = policy.rule_for(capability)
    if policy.hard_deny_for(capability) is not None:
        return "policy_denied"
    if rule.required_confirmation or rule.required_approval:
        return "policy_denied"
    if any(
        permission not in actor.effective_permissions
        for permission in rule.required_permissions
    ):
        return "capability_not_granted"
    return None
