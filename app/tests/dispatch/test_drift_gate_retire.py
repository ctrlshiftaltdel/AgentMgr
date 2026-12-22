"""Drift auto-suspension, catalog dispatch gate and retirement reconciliation."""

from __future__ import annotations

import copy
import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.audit.models import AuditEvent
from app.db.models.organization import Company
from app.dispatch.catalog import (
    CatalogError,
    check_dispatch_gate,
    detect_capability_drift,
    detect_service_drift,
    get_capability,
    get_service,
    publish_capability,
    reconcile_contract,
    register_capability,
    register_service,
    remove_capability,
    remove_service,
    resume_capability,
    resume_service,
    suspend_capability,
    suspend_service,
    verify_capability,
)
from app.dispatch.catalog.contract import (
    build_capability_contract_document,
    build_service_contract_document,
    contract_hash,
)
from app.dispatch.catalog.models import DispatchCapability, DispatchService
from app.dispatch.catalog.service import service_contract_from_row
from app.tests.dispatch.helpers import (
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

SENSITIVE_MARKER = "sensitive-declaration-marker-7f3a"


def _marked_capability_declaration() -> dict:
    raw = copy_declaration(capability_declaration())
    raw["input_schema"]["description"] = SENSITIVE_MARKER
    return raw


def _cap_resource_id(service: DispatchService, capability: DispatchCapability) -> str:
    return (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )


def _audits(session, action: str | None = None, resource_id: str | None = None):
    stmt = select(AuditEvent)
    if action is not None:
        stmt = stmt.where(AuditEvent.action == action)
    if resource_id is not None:
        stmt = stmt.where(AuditEvent.resource_id == resource_id)
    return session.scalars(stmt.order_by(AuditEvent.id)).all()


def _publish_marked_catalog(session, org, resolver, *, service_key=None):
    service = published_service(
        session, org, resolver, service_key=service_key, commit=False
    )
    capability = register_capability_row(
        session,
        service,
        actor_id=org.approver.id,
        declaration=_marked_capability_declaration(),
    )
    capability = verify_capability(session, capability.id, actor_id=org.approver.id)
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    return service, capability


# ---------------------------------------------------------------------------
# Drift auto-suspension
# ---------------------------------------------------------------------------


def test_drift_suspends_published_capability_and_keeps_locked_hash(
    session, org, resolver
) -> None:
    service, capability = _publish_marked_catalog(session, org, resolver)
    locked_hash = capability.tool_contract_hash
    locked_service_hash = service.contract_hash
    drift_hash = "f" * 64
    assert drift_hash != locked_hash

    drifted = detect_capability_drift(
        session, capability.id, observed_contract_hash=drift_hash
    )
    session.commit()
    assert drifted.lifecycle_status == "SUSPENDED"
    assert drifted.suspension_reason == "contract_drift"
    assert drifted.observed_contract_hash == drift_hash
    assert drifted.tool_contract_hash == locked_hash
    assert drifted.suspended_at is not None
    assert drifted.approved_contract_hash == locked_hash
    service_row = get_service(session, service.id)
    assert service_row.lifecycle_status == "PUBLISHED"
    assert service_row.contract_hash == locked_service_hash

    audits = _audits(
        session,
        "dispatch.capability.drift_suspended",
        _cap_resource_id(service, capability),
    )
    assert len(audits) == 1
    assert audits[0].actor_id is None
    details = audits[0].details
    assert details["from_status"] == "PUBLISHED"
    assert details["to_status"] == "SUSPENDED"
    assert details["reason"] == "contract_drift"
    assert details["contract_hash"] == locked_hash
    assert details["observed_contract_hash"] == drift_hash
    assert SENSITIVE_MARKER not in json.dumps(details, ensure_ascii=False)


def test_consistent_observation_does_not_change_published_capability(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    document = build_capability_contract_document(
        service_contract=service_contract_from_row(service),
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        declaration=capability.declaration,
    )
    assert contract_hash(document) == capability.tool_contract_hash
    unchanged = detect_capability_drift(session, capability.id, observed_contract=document)
    session.commit()
    assert unchanged.lifecycle_status == "PUBLISHED"
    assert unchanged.suspension_reason is None
    assert unchanged.observed_contract_hash is None
    assert unchanged.suspended_at is None
    assert (
        _audits(
            session,
            "dispatch.capability.drift_suspended",
            _cap_resource_id(service, capability),
        )
        == []
    )


def test_capability_drift_accepts_observed_contract_document(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    document = build_capability_contract_document(
        service_contract=service_contract_from_row(service),
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        declaration=capability.declaration,
    )
    observed = copy.deepcopy(document)
    observed["capability"]["risk"]["level"] = "high"
    observed_hash = contract_hash(observed)
    assert observed_hash != capability.tool_contract_hash

    drifted = detect_capability_drift(
        session, capability.id, observed_contract=observed
    )
    session.commit()
    assert drifted.lifecycle_status == "SUSPENDED"
    assert drifted.suspension_reason == "contract_drift"
    assert drifted.observed_contract_hash == observed_hash
    assert drifted.tool_contract_hash == capability.tool_contract_hash


def test_service_drift_suspends_service_and_blocks_all_capabilities(
    session, org, resolver
) -> None:
    service = published_service(session, org, resolver)
    capability_one = verified_capability(
        session, service, actor_id=org.approver.id, tool_contract_id="expense.read"
    )
    capability_one = publish_capability(
        session,
        capability_one.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability_one.tool_contract_hash,
    )
    capability_two = verified_capability(
        session, service, actor_id=org.approver.id, tool_contract_id="expense.submit"
    )
    capability_two = publish_capability(
        session,
        capability_two.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability_two.tool_contract_hash,
    )
    session.commit()
    locked_service_hash = service.contract_hash

    observed_document = build_service_contract_document(service_contract_from_row(service))
    observed_document["endpoints"]["endpoint_url"] = "https://docs.example.com/v2"
    drift_hash = contract_hash(observed_document)
    assert drift_hash != locked_service_hash

    drifted = detect_service_drift(
        session, service.id, observed_contract=observed_document
    )
    session.commit()
    assert drifted.lifecycle_status == "SUSPENDED"
    assert drifted.suspension_reason == "contract_drift"
    assert drifted.observed_contract_hash == drift_hash
    assert drifted.contract_hash == locked_service_hash
    service_audits = _audits(
        session, "dispatch.service.drift_suspended", service.service_key
    )
    assert len(service_audits) == 1
    assert service_audits[0].actor_id is None
    assert service_audits[0].details["reason"] == "contract_drift"

    for capability in (capability_one, capability_two):
        row = get_capability(session, capability.id)
        assert row.lifecycle_status == "PUBLISHED"
        assert row.tool_contract_hash == capability.tool_contract_hash
        decision = check_dispatch_gate(
            session,
            company_id=org.company.id,
            service_key=service.service_key,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            tool_contract_hash=capability.tool_contract_hash,
        )
        assert decision.allowed is False
        assert decision.reason_code == "service_suspended_contract_drift"

    with pytest.raises(CatalogError) as excinfo:
        resume_service(session, service.id, actor_id=org.approver.id, observed_contract_hash=drift_hash)
    assert excinfo.value.code == "contract_mismatch"
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "SUSPENDED"

    resumed_service = resume_service(
        session,
        service.id,
        actor_id=org.approver.id,
        observed_contract_hash=locked_service_hash,
        resolver=resolver,
    )
    session.commit()
    assert resumed_service.lifecycle_status == "PUBLISHED"
    assert resumed_service.suspension_reason is None
    assert resumed_service.observed_contract_hash is None
    assert resumed_service.contract_hash == locked_service_hash
    for capability in (capability_one, capability_two):
        decision = check_dispatch_gate(
            session,
            company_id=org.company.id,
            service_key=service.service_key,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            tool_contract_hash=capability.tool_contract_hash,
        )
        assert decision.allowed is True


def test_drift_does_not_change_non_published_entities(session, org, resolver) -> None:
    mismatch = "e" * 64

    registered = register_service_row(session, actor_id=org.approver.id)
    registered_after = detect_service_drift(
        session, registered.id, observed_contract_hash=mismatch
    )
    assert registered_after.lifecycle_status == "REGISTERED"
    assert registered_after.observed_contract_hash is None

    verified = verified_service(session, org, resolver)
    verified_after = detect_service_drift(
        session, verified.id, observed_contract_hash=mismatch
    )
    assert verified_after.lifecycle_status == "VERIFIED"
    assert verified_after.observed_contract_hash is None

    published = published_service(session, org, resolver)
    suspended = suspend_service(session, published.id, actor_id=org.approver.id, reason="manual")
    suspended_after = detect_service_drift(
        session, suspended.id, observed_contract_hash=mismatch
    )
    assert suspended_after.lifecycle_status == "SUSPENDED"
    assert suspended_after.suspension_reason == "manual"
    assert suspended_after.observed_contract_hash is None

    removed = register_service_row(session, actor_id=org.approver.id)
    removed = remove_service(session, removed.id, actor_id=org.approver.id)
    removed_after = detect_service_drift(
        session, removed.id, observed_contract_hash=mismatch
    )
    assert removed_after.lifecycle_status == "REMOVED"
    assert removed_after.observed_contract_hash is None

    cap_service = verified_service(session, org, resolver)
    capability = verified_capability(session, cap_service, actor_id=org.approver.id)
    capability_after = detect_capability_drift(
        session, capability.id, observed_contract_hash=mismatch
    )
    assert capability_after.lifecycle_status == "VERIFIED"
    assert capability_after.observed_contract_hash is None

    session.commit()
    assert (
        _audits(session, "dispatch.service.drift_suspended", verified.service_key)
        == []
    )
    assert (
        _audits(
            session,
            "dispatch.capability.drift_suspended",
            _cap_resource_id(cap_service, capability),
        )
        == []
    )


def test_resume_requires_matching_observation_and_revalidation(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    lock = capability.tool_contract_hash
    drift_hash = "d" * 64
    detect_capability_drift(session, capability.id, observed_contract_hash=drift_hash)
    session.commit()

    with pytest.raises(CatalogError) as excinfo:
        resume_capability(
            session, capability.id, actor_id=org.approver.id, observed_contract_hash="c" * 64
        )
    assert excinfo.value.code == "contract_mismatch"
    session.rollback()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "SUSPENDED"
    assert row.suspension_reason == "contract_drift"
    assert row.observed_contract_hash == drift_hash
    assert (
        _audits(
            session,
            "dispatch.capability.resumed",
            _cap_resource_id(service, capability),
        )
        == []
    )

    resumed = resume_capability(
        session, capability.id, actor_id=org.approver.id, observed_contract_hash=lock
    )
    session.commit()
    assert resumed.lifecycle_status == "PUBLISHED"
    assert resumed.suspension_reason is None
    assert resumed.observed_contract_hash is None
    assert resumed.suspended_at is None
    assert resumed.tool_contract_hash == lock
    audits = _audits(
        session,
        "dispatch.capability.resumed",
        _cap_resource_id(service, capability),
    )
    assert len(audits) == 1
    assert audits[0].details["from_status"] == "SUSPENDED"
    assert audits[0].details["to_status"] == "PUBLISHED"
    assert audits[0].details["contract_hash"] == lock
    assert audits[0].details["observed_contract_hash"] == lock


# ---------------------------------------------------------------------------
# Dispatch gate
# ---------------------------------------------------------------------------


def test_gate_allows_published_scope_and_matching_hash(session, org, resolver) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert decision.allowed is True
    assert decision.reason_code is None


def test_gate_hash_mismatch_rejects_without_suspending(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    wrong = "1" * 64
    assert wrong != capability.tool_contract_hash
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=wrong,
    )
    assert decision.allowed is False
    assert decision.reason_code == "contract_hash_mismatch"
    session.expire_all()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "PUBLISHED"
    assert row.suspension_reason is None
    assert row.observed_contract_hash is None
    assert row.suspended_at is None
    assert (
        _audits(
            session,
            "dispatch.capability.drift_suspended",
            _cap_resource_id(service, capability),
        )
        == []
    )
    allowed = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert allowed.allowed is True


def test_gate_unknown_contract(session, org, resolver) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    unknown_service = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key="unknown_service",
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (unknown_service.allowed, unknown_service.reason_code) == (
        False,
        "unknown_contract",
    )
    unknown_version = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version="9.9.9",
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (unknown_version.allowed, unknown_version.reason_code) == (
        False,
        "unknown_contract",
    )
    unknown_id = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id="unknown.tool",
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (unknown_id.allowed, unknown_id.reason_code) == (
        False,
        "unknown_contract",
    )


def test_gate_rejects_unpublished_service_and_capability(
    session, org, resolver
) -> None:
    service = verified_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "service_not_published",
    )

    service = published_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "capability_not_published",
    )


def test_gate_distinguishes_manual_and_drift_suspension(
    session, org, resolver
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    suspend_capability(session, capability.id, actor_id=org.approver.id, reason="operator")
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "capability_suspended",
    )

    service = published_service(session, org, resolver)
    capability = verified_capability(session, service, actor_id=org.approver.id)
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    suspend_service(session, service.id, actor_id=org.approver.id, reason="operator")
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "service_suspended",
    )


def test_gate_rejects_capability_drift_suspension(session, org, resolver) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    detect_capability_drift(
        session, capability.id, observed_contract_hash="3" * 64
    )
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "capability_suspended_contract_drift",
    )


def test_gate_rejects_company_outside_applicable_scope(session, org, resolver) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    decision = check_dispatch_gate(
        session,
        company_id=org.other_company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "company_not_applicable",
    )

    scoped_service = published_service(
        session,
        org,
        resolver,
        company_ids=[org.other_company.id],
        commit=False,
    )
    scoped_capability = verified_capability(session, scoped_service, actor_id=org.approver.id)
    scoped_capability = publish_capability(
        session,
        scoped_capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=scoped_capability.tool_contract_hash,
    )
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=scoped_service.service_key,
        tool_contract_id=scoped_capability.tool_contract_id,
        tool_contract_version=scoped_capability.tool_contract_version,
        tool_contract_hash=scoped_capability.tool_contract_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "company_not_applicable",
    )


# ---------------------------------------------------------------------------
# Retirement, reconciliation and no delete path
# ---------------------------------------------------------------------------


def test_retirement_keeps_history_and_gate_always_rejects(
    session, org, resolver, engine
) -> None:
    service, capability = published_capability(session, org, resolver, commit=True)
    locked_hash = capability.tool_contract_hash
    locked_service_hash = service.contract_hash
    resource_id = _cap_resource_id(service, capability)

    before = reconcile_contract(
        session,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
    )
    assert before is not None
    assert before.tool_contract_hash == locked_hash
    assert before.service_contract_hash == locked_service_hash
    assert before.contract_hash_algorithm == "sha256"
    assert before.canonicalization_version == "dispatch-contract-v1"
    assert before.capability_declaration == capability.declaration
    assert before.service_contract["endpoint_url"] == "https://api.example.com/v1"

    remove_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=locked_hash,
    )
    assert (decision.allowed, decision.reason_code) == (
        False,
        "capability_removed",
    )
    after = reconcile_contract(
        session,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
    )
    assert after == before

    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text("DELETE FROM dispatch_capabilities WHERE id = :id"),
                    {"id": capability.id},
                )
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "REMOVED"
    assert row.tool_contract_hash == locked_hash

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
    session.rollback()

    remove_service(session, service.id, actor_id=org.approver.id)
    session.commit()
    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
        tool_contract_hash=locked_hash,
    )
    assert decision.allowed is False
    assert decision.reason_code in {"service_removed", "capability_removed"}
    assert decision.reason_code == "service_removed"

    after_service_removal = reconcile_contract(
        session,
        service_key=service.service_key,
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
    )
    assert after_service_removal == before

    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text("DELETE FROM dispatch_services WHERE id = :id"),
                    {"id": service.id},
                )
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text("DELETE FROM companies WHERE id = :id"),
                    {"id": org.company.id},
                )

    with pytest.raises(CatalogError) as excinfo:
        register_service(
            session,
            service_declaration(service_key=service.service_key),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "duplicate_service"
    session.rollback()
    assert (
        session.scalars(
            select(DispatchService).where(DispatchService.id == service.id)
        ).one()
        .lifecycle_status
        == "REMOVED"
    )
    assert (
        session.scalars(
            select(DispatchCapability).where(DispatchCapability.id == capability.id)
        ).one()
        .lifecycle_status
        == "REMOVED"
    )
    assert reconcile_contract(
        session,
        service_key="does_not_exist",
        tool_contract_id=capability.tool_contract_id,
        tool_contract_version=capability.tool_contract_version,
    ) is None


def test_no_delete_path_in_catalog_api() -> None:
    import app.dispatch.catalog as catalog

    assert not any(
        name.startswith("delete") for name in dir(catalog)
    ), "catalog API must not expose any delete path"


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def test_every_transition_is_audited_without_sensitive_declaration_content(
    session, org, resolver
) -> None:
    service = published_service(session, org, resolver)
    capability = register_capability_row(
        session,
        service,
        actor_id=org.approver.id,
        declaration=_marked_capability_declaration(),
    )
    capability = verify_capability(session, capability.id, actor_id=org.approver.id)
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    capability_rid = _cap_resource_id(service, capability)

    suspend_capability(session, capability.id, reason="operator", actor_id=org.approver.id)
    resume_capability(
        session,
        capability.id,
        observed_contract_hash=capability.tool_contract_hash,
        actor_id=org.approver.id,
    )
    detect_capability_drift(
        session, capability.id, observed_contract_hash="4" * 64
    )
    remove_capability(session, capability.id, actor_id=org.approver.id)
    suspend_service(session, service.id, reason="operator", actor_id=org.approver.id)
    resume_service(
        session,
        service.id,
        observed_contract_hash=service.contract_hash,
        actor_id=org.approver.id,
        resolver=resolver,
    )
    detect_service_drift(session, service.id, observed_contract_hash="5" * 64)
    remove_service(session, service.id, actor_id=org.approver.id)
    session.commit()

    actions = {
        event.action
        for event in _audits(session)
        if event.resource_id in {service.service_key, capability_rid}
    }
    expected_actions = {
        "dispatch.service.registered",
        "dispatch.service.verified",
        "dispatch.service.published",
        "dispatch.capability.registered",
        "dispatch.capability.verified",
        "dispatch.capability.published",
        "dispatch.capability.suspended",
        "dispatch.capability.resumed",
        "dispatch.capability.drift_suspended",
        "dispatch.capability.removed",
        "dispatch.service.suspended",
        "dispatch.service.resumed",
        "dispatch.service.drift_suspended",
        "dispatch.service.removed",
    }
    assert expected_actions <= actions

    for event in _audits(session):
        if event.resource_id not in {service.service_key, capability_rid}:
            continue
        assert event.details is not None
        assert "from_status" in event.details
        assert "to_status" in event.details
        assert SENSITIVE_MARKER not in json.dumps(
            event.details, ensure_ascii=False
        )
        if "drift_suspended" in event.action or event.action.endswith(
            ".drift_suspended"
        ):
            assert event.actor_id is None
        elif event.action.endswith((".registered", ".declaration_updated")):
            assert event.actor_id in {None, org.approver.id}
        else:
            assert event.actor_id == org.approver.id

    drift_events = _audits(session, resource_id=capability_rid)
    drift = [e for e in drift_events if e.action == "dispatch.capability.drift_suspended"]
    assert len(drift) == 1 and drift[0].actor_id is None
    service_drift = [
        e
        for e in _audits(session, resource_id=service.service_key)
        if e.action == "dispatch.service.drift_suspended"
    ]
    assert len(service_drift) == 1 and service_drift[0].actor_id is None
