"""Draft the governance policy that catalog.read needs (Issue #219).

The PDP denies by default, so invoking catalog.read needs a published rule in
the company's default policy set.  This module only ever creates a *draft*
through app.governance.policies.create_draft.  Publication stays a manual
action in the governance console.

A draft never removes or edits existing policy content: it is the published
document plus one fixed rule.  When the published policy already says something
different about the capability, nothing is written and the result asks for
manual review.

The caller owns the transaction; nothing here commits.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.dispatch.internal_query import (
    CATALOG_READ_CAPABILITY,
    CATALOG_READ_SERVICE_KEY,
)
from app.governance.errors import PolicyError
from app.governance.models import GovernancePolicyVersion
from app.governance.policies import (
    DEFAULT_POLICY_SET_ID,
    content_hash,
    create_draft,
    list_versions,
    lock_default_policy_set,
    onboarding_draft_baseline,
    parse_policy_row,
    record_onboarding_draft,
    resolve_dual_gate_order,
)
from app.governance.principal import (
    GovernancePrincipal,
    require_management_permission,
)

__all__ = [
    "CatalogReadPolicyResult",
    "diagnose_catalog_read_policy",
    "ensure_catalog_read_policy_draft",
]

_CONNECTOR_ID = f"conn_{CATALOG_READ_SERVICE_KEY}"
_RULE_ID = "catalog_read_internal"


@dataclass(frozen=True)
class CatalogReadPolicyResult:
    """State of the catalog.read policy for one company.

    status is "published", "draft_pending", "missing" (diagnosis only) or
    "manual_review".  stale_draft_ids lists drafts carrying the fixed rule on
    an outdated baseline.  Publication rejects the onboarding-generated ones.
    A manual draft in the list would still discard newer published changes.
    """

    status: str
    policy_version_id: int | None = None
    version: str | None = None
    created: bool = False
    reason: str | None = None
    stale_draft_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class _Inspection:
    result: CatalogReadPolicyResult
    baseline: GovernancePolicyVersion | None
    versions: list[GovernancePolicyVersion]


def _template_rule() -> dict[str, Any]:
    return {
        "rule_id": _RULE_ID,
        "capability": CATALOG_READ_CAPABILITY,
        "effect": "allow",
        "required_permissions": [],
        "allowed_execution_modes": ["governed_resource_access"],
        "allowed_scope_types": ["connector"],
        "allowed_connector_ids": [_CONNECTOR_ID],
        "allowed_data_classifications": ["internal"],
        "risk_levels": ["low"],
        "required_confirmation": False,
        "required_approval": False,
        "delegation_allowed": False,
        "max_calls": 1,
        "ttl_seconds": 300,
        "max_runtime_seconds": 60,
    }


def _expected_body(baseline: GovernancePolicyVersion | None) -> dict[str, Any]:
    """Return the draft document without its version."""

    if baseline is None:
        return {
            "policy_set_id": DEFAULT_POLICY_SET_ID,
            "default_effect": "deny",
            "hard_denies": [],
            "rules": [_template_rule()],
        }
    body = copy.deepcopy(_without_version(baseline.document))
    body["rules"] = [*body.get("rules", []), _template_rule()]
    return body


def _without_version(document: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in document.items() if key != "version"}


def _published_verdict(
    session: Session, row: GovernancePolicyVersion
) -> tuple[str, str | None]:
    """Classify the published policy as published, appendable or conflicting."""

    try:
        if content_hash(row.document) != row.content_hash:
            return "manual_review", "published_policy_invalid"
        policy = parse_policy_row(session, row)
        native_order = resolve_dual_gate_order(row.version)
    except PolicyError:
        return "manual_review", "published_policy_invalid"

    if policy.hard_deny_for(CATALOG_READ_CAPABILITY) is not None:
        return "manual_review", "hard_deny"
    rule = policy.rule_for(CATALOG_READ_CAPABILITY)
    if rule is not None:
        compatible = (
            rule.effect == "allow"
            and not rule.required_permissions
            and not rule.required_confirmation
            and not rule.required_approval
            and not rule.requires_managed_execution
            and "governed_resource_access" in rule.allowed_execution_modes
            and "connector" in rule.allowed_scope_types
            and "low" in rule.risk_levels
            and "internal" in rule.allowed_data_classifications
            and (
                rule.allowed_connector_ids is None
                or _CONNECTOR_ID in rule.allowed_connector_ids
            )
        )
        if compatible:
            return "published", None
        return "manual_review", "existing_rule_conflict"

    if any(existing.rule_id == _RULE_ID for existing in policy.rules):
        return "manual_review", "rule_id_conflict"
    # A verified rollback may pin a gate order that contradicts its major
    # version.  A new draft cannot carry that override, and dropping it would
    # change the gate order.
    if policy.dual_gate_order != native_order:
        return "manual_review", "dual_gate_order_override"
    return "appendable", None


def _inspect(session: Session, company_id: int) -> _Inspection:
    versions = list_versions(session, DEFAULT_POLICY_SET_ID, company_id=company_id)
    baseline = next((row for row in versions if row.status == "published"), None)
    baseline_id = None if baseline is None else baseline.id

    rule = _template_rule()
    stale = tuple(
        sorted(
            row.id
            for row in versions
            if row.status == "draft"
            and row.supersedes_id != baseline_id
            and rule in row.document.get("rules", [])
        )
    )

    verdict, reason = (
        ("appendable", None)
        if baseline is None
        else _published_verdict(session, baseline)
    )
    if verdict == "published":
        result = CatalogReadPolicyResult(
            status="published",
            policy_version_id=baseline.id,
            version=baseline.version,
            stale_draft_ids=stale,
        )
    elif verdict == "manual_review":
        result = CatalogReadPolicyResult(
            status="manual_review", reason=reason, stale_draft_ids=stale
        )
    else:
        expected = _expected_body(baseline)
        draft = next(
            (
                row
                for row in versions
                if row.status == "draft"
                and row.supersedes_id == baseline_id
                and _without_version(row.document) == expected
                and content_hash(row.document) == row.content_hash
                and onboarding_draft_baseline(session, row) == (True, baseline_id)
            ),
            None,
        )
        result = CatalogReadPolicyResult(
            status="missing" if draft is None else "draft_pending",
            policy_version_id=None if draft is None else draft.id,
            version=None if draft is None else draft.version,
            stale_draft_ids=stale,
        )
    return _Inspection(result=result, baseline=baseline, versions=versions)


def _next_free_version(inspection: _Inspection) -> str:
    """Patch-bump the published (or else newest) version, keeping its major."""

    if not inspection.versions:
        return "1.0.0"
    used = {row.version for row in inspection.versions}
    base = inspection.baseline or inspection.versions[0]
    major, minor, patch = (int(part) for part in base.version.split("."))
    while True:
        patch += 1
        candidate = f"{major}.{minor}.{patch}"
        if candidate not in used:
            return candidate


def diagnose_catalog_read_policy(
    session: Session, *, company_id: int
) -> CatalogReadPolicyResult:
    """Report the policy state without writing.

    The caller must have authorized the viewer for company_id.
    """

    return _inspect(session, company_id).result


def ensure_catalog_read_policy_draft(
    session: Session, *, principal: GovernancePrincipal
) -> CatalogReadPolicyResult:
    """Create the catalog.read draft once, if the company still needs it."""

    require_management_permission(principal)
    company_id = principal.company_id
    if company_id is None:
        raise PolicyError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    # Also held by publication, so the baseline cannot change while drafting.
    lock_default_policy_set(session, company_id)
    inspection = _inspect(session, company_id)
    if inspection.result.status != "missing":
        return inspection.result

    baseline = inspection.baseline
    document = _expected_body(baseline)
    document["version"] = _next_free_version(inspection)
    row = create_draft(
        session,
        document,
        principal=principal,
        supersedes_id=None if baseline is None else baseline.id,
    )
    record_onboarding_draft(session, row, principal=principal)
    return CatalogReadPolicyResult(
        status="draft_pending",
        policy_version_id=row.id,
        version=row.version,
        created=True,
        stale_draft_ids=inspection.result.stale_draft_ids,
    )
