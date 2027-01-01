"""Published per-tool contract lookup for Nextcloud tools (Issue #230)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.nextcloud_tool_ids import (
    NextcloudToolSpec,
    per_tool_capability,
    per_tool_spec,
    per_tool_specs,
)
from app.governance.tool_contract import ToolContract, resolve_tool_contract

__all__ = [
    "NextcloudToolSpec",
    "per_tool_capability",
    "per_tool_spec",
    "per_tool_specs",
    "resolve_nextcloud_tool_contract",
]


def resolve_nextcloud_tool_contract(
    session: Session,
    *,
    company_id: int,
    upstream_tool_name: str,
    upstream_version: str,
) -> ToolContract:
    """Return the company's published contract of one read tool.

    Fails closed for unknown or non-read tools and for anything the catalog
    dispatch gate refuses.  This checks publication only.  The execution path
    still enforces policy, identity and consent.
    """

    try:
        capability = per_tool_capability(
            upstream_tool_name, upstream_version=upstream_version
        )
    except ValueError:
        raise GovernanceError(
            "tool_contract_mismatch", context={"reason": "unknown_nextcloud_tool"}
        ) from None
    if per_tool_spec(capability).gate_class != "read":
        raise GovernanceError(
            "tool_contract_mismatch", context={"reason": "not_a_read_tool"}
        )
    return resolve_tool_contract(
        session, company_id=company_id, capability=capability
    )
