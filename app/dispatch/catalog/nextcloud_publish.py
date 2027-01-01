"""Batch publication of verified Nextcloud per-tool contracts (Issue #230).

This adds no publication rule.  Every selected row goes through
``publish_capability``, for the administrator's own company only.  The parent
service must already be published; this module never publishes a service,
changes a policy or commits.  The caller owns the transaction and must roll
back after any error.
"""

from __future__ import annotations

import json
from collections.abc import Collection
from dataclasses import asdict, dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_event
from app.dispatch.catalog.contract import contract_hash
from app.dispatch.catalog.lifecycle import publish_capability
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.nextcloud_onboarding import (
    NextcloudBatchError,
    _require_admin,
)
from app.governance.nextcloud_tool_ids import per_tool_spec
from app.governance.tool_contract import per_tool_row_matches
from app.identity.authorization import Principal

__all__ = [
    "NextcloudPublishContract",
    "NextcloudPublishPlan",
    "NextcloudPublishUnit",
    "plan_nextcloud_publish",
    "publish_nextcloud_batch",
]

_DRIVER = "mcp_streamable_http"
#: Risk tiers in the order they are meant to be enabled.
_TIERS = ("read", "confirm", "approval")


@dataclass(frozen=True)
class NextcloudPublishContract:
    capability_id: int
    name: str
    contract_hash: str | None
    lifecycle_status: str
    company_ids: tuple[int, ...]


@dataclass(frozen=True)
class NextcloudPublishUnit:
    """One selectable tool: a read, or a write together with its preview."""

    #: Capability id of the tool itself; ``None`` when only a preview exists.
    key: int | None
    tier: str
    hub_tool_name: str
    contracts: tuple[NextcloudPublishContract, ...]
    blocker: str | None


@dataclass(frozen=True)
class NextcloudPublishPlan:
    plan_hash: str
    blocker: str | None
    units: tuple[NextcloudPublishUnit, ...]


def _scopes(session: Session, capability_ids: list[int]) -> dict[int, set[int]]:
    scopes: dict[int, set[int]] = {}
    for capability_id, company_id in session.execute(
        select(
            DispatchCapabilityCompany.capability_id,
            DispatchCapabilityCompany.company_id,
        ).where(DispatchCapabilityCompany.capability_id.in_(capability_ids))
    ):
        scopes.setdefault(capability_id, set()).add(company_id)
    return scopes


def _published_names(session: Session, company_id: int) -> dict[str, set[int]]:
    names: dict[str, set[int]] = {}
    for capability_id, hub_name in session.execute(
        select(DispatchCapability.id, DispatchCapability.hub_tool_name)
        .join(DispatchService, DispatchService.id == DispatchCapability.service_id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .join(
            DispatchCapabilityCompany,
            DispatchCapabilityCompany.capability_id == DispatchCapability.id,
        )
        .where(
            DispatchService.lifecycle_status == "PUBLISHED",
            DispatchCapability.lifecycle_status == "PUBLISHED",
            DispatchServiceCompany.company_id == company_id,
            DispatchCapabilityCompany.company_id == company_id,
        )
    ):
        names.setdefault(hub_name, set()).add(capability_id)
    return names


def _blocker(
    members: list[tuple[bool, DispatchCapability, set[int]]],
    *,
    is_write: bool,
    company_id: int,
    used_names: dict[str, set[int]],
) -> str | None:
    if {preview for preview, _, _ in members} != (
        {False, True} if is_write else {False}
    ):
        return "pair_incomplete"
    for _, row, companies in members:
        capability = f"{row.tool_contract_id}@{row.tool_contract_version}"
        if row.lifecycle_status not in {"VERIFIED", "PUBLISHED"}:
            return "not_verified"
        if not per_tool_row_matches(capability, row):
            return "gate_mismatch"
        if companies - {company_id}:
            return "other_company_scope"
        if row.lifecycle_status == "PUBLISHED" and company_id not in companies:
            return "published_out_of_scope"
        if used_names.get(row.hub_tool_name, set()) - {row.id}:
            return "hub_name_in_use"
    return None


def plan_nextcloud_publish(
    session: Session, *, principal: Principal, service_id: int
) -> NextcloudPublishPlan:
    """Report what can be selected.  Writes nothing."""

    _require_admin(session, principal)
    company_id = principal.company_id
    service = session.get(DispatchService, service_id, populate_existing=True)
    if service is None or service.driver_kind != _DRIVER:
        raise NextcloudBatchError("service_driver_unsupported")
    service_companies = set(
        session.scalars(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service_id
            )
        )
    )
    blocker = None
    if service.lifecycle_status != "PUBLISHED":
        blocker = "service_not_published"
    elif service_companies != {company_id}:
        blocker = "service_unavailable"

    rows = session.scalars(
        select(DispatchCapability)
        .where(DispatchCapability.service_id == service_id)
        .order_by(DispatchCapability.id)
        .execution_options(populate_existing=True)
    ).all()
    scopes = _scopes(session, [row.id for row in rows])
    groups: dict[str, list[tuple[bool, DispatchCapability, set[int]]]] = {}
    specs = {}
    for row in rows:
        # Only the pinned Nextcloud per-tool identities are ever listed.
        spec = per_tool_spec(f"{row.tool_contract_id}@{row.tool_contract_version}")
        if spec is None:
            continue
        groups.setdefault(spec.upstream_tool_name, []).append(
            (spec.is_preview, row, scopes.get(row.id, set()))
        )
        specs[(spec.upstream_tool_name, spec.is_preview)] = spec

    used_names = _published_names(session, company_id)
    units: list[NextcloudPublishUnit] = []
    for tool, members in groups.items():
        if all(
            row.lifecycle_status == "PUBLISHED" and company_id in companies
            for _, row, companies in members
        ):
            continue
        base = specs.get((tool, False))
        # A preview's own gate is "read"; the tier is that of the write it serves.
        tier = base.gate_class if base is not None else "confirm"
        members.sort(key=lambda member: member[0])
        units.append(
            NextcloudPublishUnit(
                key=next((row.id for preview, row, _ in members if not preview), None),
                tier=tier,
                hub_tool_name=members[0][1].hub_tool_name,
                contracts=tuple(
                    NextcloudPublishContract(
                        capability_id=row.id,
                        name=f"{row.tool_contract_id}@{row.tool_contract_version}",
                        contract_hash=row.tool_contract_hash,
                        lifecycle_status=row.lifecycle_status,
                        company_ids=tuple(sorted(companies)),
                    )
                    for _, row, companies in members
                ),
                blocker=_blocker(
                    members,
                    is_write=tier != "read",
                    company_id=company_id,
                    used_names=used_names,
                ),
            )
        )
    units.sort(key=lambda unit: (_TIERS.index(unit.tier), unit.hub_tool_name))
    plan_hash = contract_hash(
        json.loads(
            json.dumps(
                {
                    "company_id": company_id,
                    "service_id": service_id,
                    "service_hash": service.contract_hash,
                    "blocker": blocker,
                    "units": [asdict(unit) for unit in units],
                }
            )
        )
    )
    return NextcloudPublishPlan(plan_hash, blocker, tuple(units))


def publish_nextcloud_batch(
    session: Session,
    *,
    principal: Principal,
    service_id: int,
    selected: Collection[int],
    expected_plan_hash: str,
) -> int:
    """Publish exactly the selected tools.  Does not commit.

    Returns the number of capabilities published.
    """

    _require_admin(session, principal)
    # Lock order of publish_capability: service, then capabilities, then company.
    # All rows are locked up front because the batch holds its locks to the end.
    session.execute(
        select(DispatchService.id)
        .where(DispatchService.id == service_id)
        .with_for_update()
    )
    session.execute(
        select(DispatchCapability.id)
        .where(DispatchCapability.service_id == service_id)
        .order_by(DispatchCapability.id)
        .with_for_update()
    )
    plan = plan_nextcloud_publish(session, principal=principal, service_id=service_id)
    if plan.plan_hash != expected_plan_hash:
        raise NextcloudBatchError("plan_stale")
    if plan.blocker is not None:
        raise NextcloudBatchError(plan.blocker)
    wanted = set(selected)
    if not wanted:
        raise NextcloudBatchError("selection_required")
    units = [u for u in plan.units if u.blocker is None and u.key in wanted]
    if len(units) != len(wanted):
        raise NextcloudBatchError("selection_invalid")

    published: list[int] = []
    for unit in units:
        for contract in unit.contracts:
            if contract.lifecycle_status != "VERIFIED":
                continue
            publish_capability(
                session,
                contract.capability_id,
                approver_employee_id=principal.employee_id,
                company_ids=[principal.company_id],
                expected_contract_hash=contract.contract_hash,
            )
            published.append(contract.capability_id)
    record_event(
        session,
        actor_id=principal.employee_id,
        action="dispatch.nextcloud.batch_published",
        resource_type="dispatch_service",
        resource_id=session.get(DispatchService, service_id).service_key,
        details={"plan_hash": plan.plan_hash, "capability_ids": published},
    )
    return len(published)
