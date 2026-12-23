"""Catalog registration, verification, approval and version immutability."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.audit.models import AuditEvent
from app.dispatch.catalog import (
    CatalogError,
    get_capability,
    get_service,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    update_capability_declaration,
    update_service_declaration,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.contract import (
    hash_capability_contract,
    hash_service_contract,
    normalize_capability_declaration,
    normalize_service_declaration,
)
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.tests.dispatch.helpers import (
    PRIVATE_IP,
    FakeResolver,
    capability_declaration,
    copy_declaration,
    published_capability,
    published_service,
    register_capability_row,
    register_service_row,
    service_declaration,
    verified_capability,
    verified_service,
)

_HEX64 = re.compile(r"^[a-f0-9]{64}$")


def _audit_events(session, action: str, resource_id: str):
    return session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == action,
            AuditEvent.resource_id == resource_id,
        )
    ).all()


# ---------------------------------------------------------------------------
# Registration and technical verification
# ---------------------------------------------------------------------------


def test_register_requires_service_key_and_rejects_duplicate(session, org) -> None:
    raw = service_declaration()
    raw.pop("service_key")
    with pytest.raises(CatalogError) as excinfo:
        register_service(session, raw, actor_id=org.approver.id)
    assert excinfo.value.code == "invalid_declaration"

    service = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        register_service(session, service_declaration(service_key=service.service_key), actor_id=org.approver.id)
    assert excinfo.value.code == "duplicate_service"


def test_verify_service_locks_hash_and_audits(session, org, resolver) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    assert service.lifecycle_status == "REGISTERED"
    assert service.contract_hash is None
    service = verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver)
    session.commit()

    assert service.lifecycle_status == "VERIFIED"
    assert service.verified_at is not None
    assert _HEX64.fullmatch(service.contract_hash)
    assert service.contract_hash_algorithm == "sha256"
    assert service.canonicalization_version == "dispatch-contract-v1"
    assert service.transport_protocol == "https"
    assert service.endpoint_url == "https://api.example.com/v1"
    assert service.egress_policy["allowed_hosts"] == sorted(
        ["api.example.com", "*.example.org", "docs.example.com"]
    )
    expected = hash_service_contract(
        normalize_service_declaration(
            service_declaration(service_key=service.service_key),
            resolver=resolver,
        )
    )
    assert service.contract_hash == expected

    audits = _audit_events(
        session, "dispatch.service.verified", service.service_key
    )
    assert len(audits) == 1
    assert audits[0].details["from_status"] == "REGISTERED"
    assert audits[0].details["to_status"] == "VERIFIED"
    assert audits[0].details["contract_hash"] == service.contract_hash


@pytest.mark.parametrize(
    ("mutator", "code"),
    [
        (lambda d: d.pop("endpoint_url"), "invalid_declaration"),
        (lambda d: d.pop("auth_mode"), "invalid_declaration"),
        (lambda d: d.update({"auth_mode": "magic_token"}), "unsupported_auth_mode"),
        (
            lambda d: d.update({"transport_protocol": "grpc"}),
            "unsupported_transport_protocol",
        ),
        (
            lambda d: d.update({"endpoint_url": "https://forbidden.example.net/x"}),
            "egress_host_denied",
        ),
        (
            lambda d: d.update({"webhook_url": "https://forbidden.example.net/hook"}),
            "egress_host_denied",
        ),
    ],
)
def test_failed_service_verification_leaves_state_and_hash_unchanged(
    mutator, code, session, org, resolver
) -> None:
    raw = copy_declaration(service_declaration(service_key="verify_fail_service"))
    mutator(raw)
    service = register_service_row(session, actor_id=org.approver.id, declaration=raw)
    original_declaration = copy_declaration(service.declaration)
    session.commit()

    with pytest.raises(CatalogError) as excinfo:
        verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver)
    assert excinfo.value.code == code
    session.rollback()
    row = get_service(session, service.id)
    assert row.lifecycle_status == "REGISTERED"
    assert row.contract_hash is None
    assert row.verified_at is None
    assert row.declaration == original_declaration
    assert _audit_events(session, "dispatch.service.verified", service.service_key) == []


def test_service_verification_blocks_resolved_private_address(
    session, org
) -> None:
    resolver = FakeResolver(
        mapping={"api.example.com": [PRIVATE_IP]}
    )
    service = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver)
    assert excinfo.value.code == "egress_address_denied"
    session.rollback()
    row = get_service(session, service.id)
    assert row.lifecycle_status == "REGISTERED"
    assert row.contract_hash is None


def test_verify_capability_locks_hash_and_requires_verified_service(
    session, org, resolver
) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(session, service, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        verify_capability(session, capability.id, actor_id=org.approver.id)
    assert excinfo.value.code == "service_not_verified"
    session.rollback()
    assert get_capability(session, capability.id).lifecycle_status == "REGISTERED"

    service = verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver)
    capability = verify_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    assert capability.lifecycle_status == "VERIFIED"
    assert _HEX64.fullmatch(capability.tool_contract_hash)
    assert capability.risk_level == "low"
    assert capability.required_permissions == ["expense.read"]
    assert capability.confirmation_policy == "none"
    assert capability.timeout_seconds == 30
    assert capability.budget == {"max_calls": 1, "max_cost_units": 10}
    expected = hash_capability_contract(
        service_contract={
            "service_key": service.service_key,
            "name": service.name,
            "transport_protocol": service.transport_protocol,
            "endpoint_url": service.endpoint_url,
            "oauth_discovery_url": service.oauth_discovery_url,
            "callback_url": service.callback_url,
            "webhook_url": service.webhook_url,
            "auth_mode": service.auth_mode,
            "driver_kind": service.driver_kind,
            "egress_policy": service.egress_policy,
        },
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        declaration=normalize_capability_declaration(capability.declaration),
    )
    assert capability.tool_contract_hash == expected
    audits = _audit_events(
        session,
        "dispatch.capability.verified",
        f"{service.service_key}/{capability.tool_contract_id}@{capability.tool_contract_version}",
    )
    assert len(audits) == 1
    assert audits[0].details["contract_hash"] == capability.tool_contract_hash


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.pop("input_schema"),
        lambda d: d.update({"input_schema": {"type": "banana"}}),
        lambda d: d["request_template"].update({"path": "//evil.example.net"}),
        lambda d: d["risk"].update({"level": "extreme"}),
        lambda d: d.update({"confirmation_policy": "auto"}),
        lambda d: d.update({"hooks": {}}),
        lambda d: d["budget"].update({"max_calls": 0}),
    ],
    ids=[
        "missing_schema",
        "invalid_schema",
        "invalid_template",
        "invalid_risk",
        "invalid_confirmation_policy",
        "missing_hooks",
        "invalid_budget",
    ],
)
def test_failed_capability_verification_leaves_state_and_hash_unchanged(
    mutator, session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    raw = copy_declaration(capability_declaration())
    mutator(raw)
    capability = register_capability_row(session, service, actor_id=org.approver.id, declaration=raw)
    original = copy_declaration(capability.declaration)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        verify_capability(session, capability.id, actor_id=org.approver.id)
    assert excinfo.value.code == "invalid_declaration"
    session.rollback()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "REGISTERED"
    assert row.tool_contract_hash is None
    assert row.risk_level is None
    assert row.timeout_seconds is None
    assert row.declaration == original
    assert (
        _audit_events(
            session,
            "dispatch.capability.verified",
            f"{service.service_key}/{capability.tool_contract_id}@{capability.tool_contract_version}",
        )
        == []
    )


# ---------------------------------------------------------------------------
# Approval publication
# ---------------------------------------------------------------------------


def test_publish_service_rejects_missing_or_invalid_approval_inputs(
    session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    session.commit()
    lock = service.contract_hash

    cases = [
        (
            {
                "approver_employee_id": None,
                "company_ids": [org.company.id],
                "expected_contract_hash": lock,
            },
            "approver_required",
        ),
        (
            {
                "approver_employee_id": 99999999,
                "company_ids": [org.company.id],
                "expected_contract_hash": lock,
            },
            "invalid_approver",
        ),
        (
            {
                "approver_employee_id": org.inactive_employee.id,
                "company_ids": [org.company.id],
                "expected_contract_hash": lock,
            },
            "invalid_approver",
        ),
        (
            {
                "approver_employee_id": org.approver.id,
                "company_ids": None,
                "expected_contract_hash": lock,
            },
            "applicable_companies_required",
        ),
        (
            {
                "approver_employee_id": org.approver.id,
                "company_ids": [],
                "expected_contract_hash": lock,
            },
            "applicable_companies_required",
        ),
        (
            {
                "approver_employee_id": org.approver.id,
                "company_ids": [99999999],
                "expected_contract_hash": lock,
            },
            "unknown_company",
        ),
        (
            {
                "approver_employee_id": org.approver.id,
                "company_ids": [org.company.id],
                "expected_contract_hash": "0" * 64,
            },
            "approval_hash_mismatch",
        ),
        (
            {
                "approver_employee_id": org.approver.id,
                "company_ids": [org.company.id],
                "expected_contract_hash": None,
            },
            "approval_hash_mismatch",
        ),
    ]
    for kwargs, code in cases:
        with pytest.raises(CatalogError) as excinfo:
            publish_service(session, service.id, **kwargs)
        assert excinfo.value.code == code
        session.rollback()
    session.expire_all()
    row = get_service(session, service.id)
    assert row.lifecycle_status == "VERIFIED"
    assert row.approver_employee_id is None
    assert row.approved_at is None
    assert row.approved_contract_hash is None
    assert _audit_events(session, "dispatch.service.published", service.service_key) == []


def test_publish_service_records_approval_and_companies(session, org, resolver) -> None:
    service = verified_service(session, org, resolver)
    session.commit()
    published = publish_service(
        session,
        service.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id, org.company.id, org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    session.commit()
    assert published.lifecycle_status == "PUBLISHED"
    assert published.approver_employee_id == org.approver.id
    assert published.approved_at is not None
    assert published.approved_contract_hash == published.contract_hash
    assert published.published_at is not None
    companies = set(
        session.scalars(
            select(DispatchServiceCompany.company_id).where(
                DispatchServiceCompany.service_id == service.id
            )
        ).all()
    )
    assert companies == {org.company.id, org.other_company.id}
    audits = _audit_events(session, "dispatch.service.published", service.service_key)
    assert len(audits) == 1
    details = audits[0].details
    assert details["from_status"] == "VERIFIED"
    assert details["to_status"] == "PUBLISHED"
    assert details["approver_employee_id"] == org.approver.id
    assert details["approved_contract_hash"] == published.contract_hash
    assert details["company_ids"] == sorted([org.company.id, org.other_company.id])


def test_publish_capability_requires_published_service(session, org, resolver) -> None:
    service = verified_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        publish_capability(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )
    assert excinfo.value.code == "service_not_published"
    session.rollback()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "VERIFIED"
    assert row.approver_employee_id is None


def test_publish_capability_records_approval_and_companies(
    session, org, resolver
) -> None:
    service = published_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    published = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id, org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    assert published.lifecycle_status == "PUBLISHED"
    assert published.approver_employee_id == org.approver.id
    assert published.approved_at is not None
    assert published.approved_contract_hash == published.tool_contract_hash
    assert published.published_at is not None
    companies = set(
        session.scalars(
            select(DispatchCapabilityCompany.company_id).where(
                DispatchCapabilityCompany.capability_id == capability.id
            )
        ).all()
    )
    assert companies == {org.company.id, org.other_company.id}
    resource_id = (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )
    audits = _audit_events(session, "dispatch.capability.published", resource_id)
    assert len(audits) == 1
    assert audits[0].details["approved_contract_hash"] == published.tool_contract_hash
    assert audits[0].details["company_ids"] == sorted(
        [org.company.id, org.other_company.id]
    )


# ---------------------------------------------------------------------------
# Version immutability and declaration edits
# ---------------------------------------------------------------------------


def test_registered_declaration_can_be_updated_but_key_cannot(
    session, org, resolver
) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    changed = service_declaration(
        service_key=service.service_key, name="Updated Name"
    )
    service = update_service_declaration(session, service.id, changed, actor_id=org.approver.id)
    session.commit()
    assert service.declaration["name"] == "Updated Name"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key="other_service_key"),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "service_key_immutable"

    verified = verify_service(session, service.id, actor_id=org.approver.id, resolver=resolver)
    session.commit()
    locked = verified.declaration
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key=service.service_key, name="Tampered"),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "contract_immutable"
    session.rollback()
    row = get_service(session, service.id)
    assert row.declaration == locked
    assert row.lifecycle_status == "VERIFIED"


def test_capability_declaration_is_immutable_after_verified(
    session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    locked_declaration = capability.declaration
    locked_hash = capability.tool_contract_hash
    tampered = copy_declaration(capability_declaration())
    tampered["required_permissions"] = ["expense.write"]
    with pytest.raises(CatalogError) as excinfo:
        update_capability_declaration(session, capability.id, tampered, actor_id=org.approver.id)
    assert excinfo.value.code == "contract_immutable"
    session.rollback()
    row = get_capability(session, capability.id)
    assert row.declaration == locked_declaration
    assert row.tool_contract_hash == locked_hash
    assert row.lifecycle_status == "VERIFIED"


def test_database_trigger_rejects_in_place_declaration_mutation(
    session, org, resolver, engine
) -> None:
    service = verified_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    service_declaration_before = service.declaration
    capability_declaration_before = capability.declaration
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET declaration = "
                        "'{\"tampered\": true}'::jsonb WHERE id = :id"
                    ),
                    {"id": service.id},
                )
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_capabilities SET declaration = "
                        "'{\"tampered\": true}'::jsonb WHERE id = :id"
                    ),
                    {"id": capability.id},
                )
    session.expire_all()
    assert get_service(session, service.id).declaration == service_declaration_before
    assert (
        get_capability(session, capability.id).declaration
        == capability_declaration_before
    )


def test_change_requires_new_capability_version_from_registered(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver)
    session.commit()
    old_hash = capability.tool_contract_hash
    new_capability = register_capability(
        session,
        service_id=service.id,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version="1.0.1",
        declaration=capability_declaration(),
        actor_id=org.approver.id,
    )
    session.commit()
    assert new_capability.lifecycle_status == "REGISTERED"
    assert new_capability.tool_contract_hash is None
    verified_new = verify_capability(session, new_capability.id, actor_id=org.approver.id)
    session.commit()
    assert verified_new.tool_contract_hash != old_hash
    old_row = get_capability(session, capability.id)
    assert old_row.lifecycle_status == "PUBLISHED"
    assert old_row.tool_contract_hash == old_hash
    with pytest.raises(CatalogError) as excinfo:
        register_capability(
            session,
            service_id=service.id,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            declaration=capability_declaration(),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "duplicate_capability"
