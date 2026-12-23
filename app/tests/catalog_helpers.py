"""Test helpers that publish real service-catalog capabilities.

Tests must not mock the catalog: every catalog entry used by task/governance
tests is created through the real P1B-1 lifecycle (register → verify → publish)
with a deterministic injected egress resolver (no network).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping

from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    DispatchCapability,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)

__all__ = [
    "publish_catalog_capabilities",
    "publish_catalog_capability",
]


def publish_catalog_capabilities(
    session: Session,
    *,
    company_id: int,
    approver_employee_id: int,
    capabilities: Mapping[str, str] | Iterable[str],
    service_key_prefix: str = "test_catalog",
) -> dict[str, DispatchCapability]:
    """Publish catalog capabilities for one company and return their rows.

    ``capabilities`` may be an iterable of capability strings
    (``"name@x.y.z"``, default risk ``low``) or a mapping of capability string
    to risk level (``low`` / ``medium`` / ``high`` / ``critical``).
    """

    if isinstance(capabilities, Mapping):
        requested = {
            str(capability): str(risk)
            for capability, risk in capabilities.items()
        }
    else:
        requested = {str(capability): "low" for capability in capabilities}
    if not requested:
        return {}

    service_key = f"{service_key_prefix}_{uuid.uuid4().hex[:12]}"
    resolver = FakeResolver()
    service = register_service(
        session,
        service_declaration(service_key=service_key),
        actor_id=approver_employee_id,
    )
    service = verify_service(
        session,
        service.id,
        actor_id=approver_employee_id,
        resolver=resolver,
    )
    service = publish_service(
        session,
        service.id,
        approver_employee_id=approver_employee_id,
        company_ids=[company_id],
        expected_contract_hash=service.contract_hash,
    )

    published: dict[str, DispatchCapability] = {}
    for capability, risk in requested.items():
        tool_contract_id, tool_contract_version = capability.rsplit("@", 1)
        declaration = capability_declaration(
            risk={
                "level": risk,
                "side_effects": ["read_only"] if risk == "low" else ["write"],
            }
        )
        capability_row = register_capability(
            session,
            service_id=service.id,
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
            declaration=declaration,
            actor_id=approver_employee_id,
        )
        capability_row = verify_capability(
            session,
            capability_row.id,
            actor_id=approver_employee_id,
            resolver=resolver,
        )
        capability_row = publish_capability(
            session,
            capability_row.id,
            approver_employee_id=approver_employee_id,
            company_ids=[company_id],
            expected_contract_hash=capability_row.tool_contract_hash,
        )
        published[capability] = capability_row
    return published


def publish_catalog_capability(
    session: Session,
    *,
    company_id: int,
    approver_employee_id: int,
    capability: str,
    risk: str = "low",
) -> DispatchCapability:
    return publish_catalog_capabilities(
        session,
        company_id=company_id,
        approver_employee_id=approver_employee_id,
        capabilities={capability: risk},
    )[capability]
