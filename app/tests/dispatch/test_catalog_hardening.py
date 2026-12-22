"""Round-1 hardening tests: DB guards, actors, scope changes and cascades."""

from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.audit.models import AuditEvent
from app.dispatch.catalog import (
    CatalogError,
    check_dispatch_gate,
    get_capability,
    get_service,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    remove_capability,
    remove_service,
    resume_capability,
    resume_service,
    set_capability_applicable_companies,
    set_service_applicable_companies,
    suspend_capability,
    suspend_service,
    update_capability_declaration,
    update_service_declaration,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchService,
)
from app.tests.dispatch.helpers import (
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

_SERVICE_FROZEN_CASES = [
    ("service_key", "'other_service_key'"),
    ("name", "'tampered-name'"),
    ("transport_protocol", "'http'"),
    ("endpoint_url", "'https://docs.example.com/evil'"),
    ("oauth_discovery_url", "'https://api.example.com/oauth'"),
    ("callback_url", "'https://api.example.com/callback'"),
    ("webhook_url", "'https://api.example.com/webhook'"),
    ("auth_mode", "'api_key_header'"),
    ("driver_kind", "'mcp_streamable_http'"),
    ("egress_policy", "'{}'::jsonb"),
    ("declaration", "'{\"tampered\": true}'::jsonb"),
    ("contract_hash", "repeat('f', 64)"),
    ("contract_hash_algorithm", "'md5'"),
    ("canonicalization_version", "'other-canonical-v2'"),
    ("created_at", "now()"),
]

_CAPABILITY_FROZEN_CASES = [
    ("service_id", "service_id + 1"),
    ("tool_contract_id", "'tampered.tool'"),
    ("tool_contract_version", "'9.9.9'"),
    ("declaration", "'{\"tampered\": true}'::jsonb"),
    ("risk_level", "'critical'"),
    ("required_permissions", "'[\"expense.write\"]'::jsonb"),
    ("confirmation_policy", "'approve'"),
    ("timeout_seconds", "999999"),
    ("budget", "'{\"max_calls\": 99}'::jsonb"),
    ("hooks", "'{\"x\": {}}'::jsonb"),
    (
        "compensation",
        "'{\"tool_contract_id\": \"expense.refund\", "
        "\"tool_contract_version\": \"1.0.0\"}'::jsonb",
    ),
    ("direct_bypass_risk", "'{\"declared\": false}'::jsonb"),
    ("tool_contract_hash", "repeat('f', 64)"),
    ("contract_hash_algorithm", "'md5'"),
    ("canonicalization_version", "'other-canonical-v2'"),
    ("created_at", "now()"),
]


def _expect_raw_update_rejected(
    engine, table: str, column: str, expression: str, row_id: int
) -> None:
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        f"UPDATE {table} SET {column} = {expression} "
                        "WHERE id = :id"
                    ),
                    {"id": row_id},
                )


@pytest.mark.parametrize(("column", "expression"), _SERVICE_FROZEN_CASES)
def test_service_frozen_columns_reject_raw_update(
    column, expression, session, org, resolver, engine
) -> None:
    published, _ = published_capability(session, org, resolver, commit=False)
    verified = verified_service(session, org, resolver)
    session.commit()
    for row_id, expected_status in (
        (published.id, "PUBLISHED"),
        (verified.id, "VERIFIED"),
    ):
        _expect_raw_update_rejected(
            engine, "dispatch_services", column, expression, row_id
        )
        session.expire_all()
        row = get_service(session, row_id)
        assert row.lifecycle_status == expected_status


@pytest.mark.parametrize(("column", "expression"), _CAPABILITY_FROZEN_CASES)
def test_capability_frozen_columns_reject_raw_update(
    column, expression, session, org, resolver, engine
) -> None:
    _, published_cap = published_capability(session, org, resolver, commit=False)
    verified_svc = verified_service(session, org, resolver)
    verified_cap = verified_capability(
        session, verified_svc, actor_id=org.approver.id
    )
    session.commit()
    for row_id, expected_status in (
        (published_cap.id, "PUBLISHED"),
        (verified_cap.id, "VERIFIED"),
    ):
        _expect_raw_update_rejected(
            engine, "dispatch_capabilities", column, expression, row_id
        )
        session.expire_all()
        row = get_capability(session, row_id)
        assert row.lifecycle_status == expected_status


def test_mutable_observation_and_timestamps_can_still_be_written(
    session, org, resolver, engine
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    observed = "a" * 64
    with engine.connect() as connection:
        with connection.begin():
            connection.execute(
                text(
                    "UPDATE dispatch_services SET observed_contract_hash = :h, "
                    "approved_at = now(), updated_at = now() WHERE id = :id"
                ),
                {"h": observed, "id": service.id},
            )
            connection.execute(
                text(
                    "UPDATE dispatch_capabilities SET observed_contract_hash = :h, "
                    "updated_at = now() WHERE id = :id"
                ),
                {"h": observed, "id": capability.id},
            )
    session.expire_all()
    assert get_service(session, service.id).observed_contract_hash == observed
    assert (
        get_capability(session, capability.id).observed_contract_hash == observed
    )


def test_registered_to_removed_must_not_mutate_contract_columns(
    session, org, resolver, engine
) -> None:
    service = register_service_row(session)
    capability = register_capability_row(session, service)
    session.commit()
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET declaration = "
                        "'{\"tampered\": true}'::jsonb, "
                        "lifecycle_status = 'REMOVED', removed_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": service.id},
                )
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_capabilities SET declaration = "
                        "'{\"tampered\": true}'::jsonb, "
                        "lifecycle_status = 'REMOVED', removed_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": capability.id},
                )
    session.expire_all()
    assert get_service(session, service.id).lifecycle_status == "REGISTERED"
    assert (
        get_capability(session, capability.id).lifecycle_status == "REGISTERED"
    )


def test_registered_rows_cannot_write_locked_hash(
    session, org, engine
) -> None:
    service = register_service_row(session)
    capability = register_capability_row(session, service)
    session.commit()
    _expect_raw_update_rejected(
        engine,
        "dispatch_services",
        "contract_hash",
        "repeat('a', 64)",
        service.id,
    )
    _expect_raw_update_rejected(
        engine,
        "dispatch_capabilities",
        "tool_contract_hash",
        "repeat('a', 64)",
        capability.id,
    )


# ---------------------------------------------------------------------------
# Explicit human actor validation
# ---------------------------------------------------------------------------


def test_manual_transition_entrypoints_require_actor_keyword(
    session, org, resolver
) -> None:
    service = register_service_row(session)
    capability = register_capability_row(session, service)
    session.commit()
    with pytest.raises(TypeError):
        verify_service(session, service.id, resolver=resolver)
    with pytest.raises(TypeError):
        verify_capability(session, capability.id)
    with pytest.raises(TypeError):
        remove_service(session, service.id)
    with pytest.raises(TypeError):
        remove_capability(session, capability.id)


def test_verify_requires_active_actor(session, org, resolver) -> None:
    service = register_service_row(session)
    capability = register_capability_row(session, service)
    session.commit()
    bad_actors = [
        (None, "actor_required"),
        (99999999, "invalid_actor"),
        (org.inactive_employee.id, "invalid_actor"),
        ("not-an-id", "invalid_actor"),
    ]
    for actor_id, code in bad_actors:
        with pytest.raises(CatalogError) as excinfo:
            verify_service(
                session,
                service.id,
                actor_id=actor_id,
                resolver=resolver,
            )
        assert excinfo.value.code == code
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "REGISTERED"

    service = verify_service(
        session, service.id, actor_id=org.approver.id, resolver=resolver
    )
    session.commit()
    for actor_id, code in bad_actors:
        with pytest.raises(CatalogError) as excinfo:
            verify_capability(
                session, capability.id, actor_id=actor_id
            )
        assert excinfo.value.code == code
    session.rollback()
    assert (
        get_capability(session, capability.id).lifecycle_status == "REGISTERED"
    )


def test_suspend_resume_remove_require_active_actor(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    for actor_id, code in [
        (None, "actor_required"),
        (99999999, "invalid_actor"),
        (org.inactive_employee.id, "invalid_actor"),
    ]:
        with pytest.raises(CatalogError) as excinfo:
            suspend_service(session, service.id, actor_id=actor_id)
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            suspend_capability(session, capability.id, actor_id=actor_id)
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            remove_service(session, service.id, actor_id=actor_id)
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            remove_capability(session, capability.id, actor_id=actor_id)
        assert excinfo.value.code == code
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "PUBLISHED"
    assert (
        get_capability(session, capability.id).lifecycle_status == "PUBLISHED"
    )

    suspend_service(session, service.id, actor_id=org.approver.id)
    suspend_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    for actor_id, code in [
        (None, "actor_required"),
        (99999999, "invalid_actor"),
        (org.inactive_employee.id, "invalid_actor"),
    ]:
        with pytest.raises(CatalogError) as excinfo:
            resume_service(
                session,
                service.id,
                actor_id=actor_id,
                observed_contract_hash=service.contract_hash,
            )
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            resume_capability(
                session,
                capability.id,
                actor_id=actor_id,
                observed_contract_hash=capability.tool_contract_hash,
            )
        assert excinfo.value.code == code
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "SUSPENDED"
    assert (
        get_capability(session, capability.id).lifecycle_status == "SUSPENDED"
    )


def test_publish_audit_actor_is_the_approver(session, org, resolver) -> None:
    service = verified_service(session, org, resolver)
    service = publish_service(
        session,
        service.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    capability = verified_capability(
        session, service, actor_id=org.approver.id
    )
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    service_events = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "dispatch.service.published",
            AuditEvent.resource_id == service.service_key,
        )
    ).all()
    cap_id = (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )
    cap_events = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "dispatch.capability.published",
            AuditEvent.resource_id == cap_id,
        )
    ).all()
    assert service_events and service_events[-1].actor_id == org.approver.id
    assert cap_events and cap_events[-1].actor_id == org.approver.id


# ---------------------------------------------------------------------------
# SF-6 / N-1
# ---------------------------------------------------------------------------


def test_removed_service_rejects_capability_registration_and_update(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    remove_service(session, service.id, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        register_capability(
            session,
            service_id=service.id,
            tool_contract_id="probe.tool",
            tool_contract_version="2.0.0",
            declaration=capability_declaration(),
        )
    assert excinfo.value.code == "service_removed"
    with pytest.raises(CatalogError) as excinfo:
        update_capability_declaration(
            session, capability.id, capability_declaration()
        )
    assert excinfo.value.code == "service_removed"
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "service_removed"
    session.rollback()
    assert get_capability(session, capability.id).lifecycle_status == "REMOVED"


def test_update_service_declaration_requires_matching_service_key(
    session, org
) -> None:
    service = register_service_row(session)
    original = copy_declaration(service.declaration)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(session, service.id, {"name": "Only Name"})
    assert excinfo.value.code == "invalid_declaration"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key="Bad Key"),
        )
    assert excinfo.value.code == "invalid_declaration"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key="other_valid_key"),
        )
    assert excinfo.value.code == "service_key_immutable"
    session.rollback()
    assert get_service(session, service.id).declaration == original


# ---------------------------------------------------------------------------
# Coordinator decision 7: audited applicable-company scope changes
# ---------------------------------------------------------------------------


def test_set_applicable_companies_replaces_scope_and_audits(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    service_hash = service.contract_hash
    capability_hash = capability.tool_contract_hash
    approver_id = service.approver_employee_id
    cap_approver_id = capability.approver_employee_id
    approved_at = service.approved_at
    cap_approved_at = capability.approved_at
    approved_hash = service.approved_contract_hash
    cap_approved_hash = capability.approved_contract_hash

    updated_service = set_service_applicable_companies(
        session,
        service.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
    )
    updated_capability = set_capability_applicable_companies(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
    )
    session.commit()
    assert updated_service.contract_hash == service_hash
    assert updated_service.approver_employee_id == approver_id
    assert updated_service.approved_at == approved_at
    assert updated_service.approved_contract_hash == approved_hash
    assert updated_capability.tool_contract_hash == capability_hash
    assert updated_capability.approver_employee_id == cap_approver_id
    assert updated_capability.approved_at == cap_approved_at
    assert updated_capability.approved_contract_hash == cap_approved_hash

    def gate(company_id):
        return check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=service.service_key,
            tool_contract_id=capability.tool_contract_id,
            tool_contract_version=capability.tool_contract_version,
            tool_contract_hash=capability_hash,
        )

    assert gate(org.company.id).reason_code == "company_not_applicable"
    allowed = gate(org.other_company.id)
    assert allowed.allowed is True
    assert allowed.reason_code is None

    service_audit = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action
            == "dispatch.service.applicable_companies_changed",
            AuditEvent.resource_id == service.service_key,
        )
    ).all()
    cap_rid = (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )
    capability_audit = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action
            == "dispatch.capability.applicable_companies_changed",
            AuditEvent.resource_id == cap_rid,
        )
    ).all()
    assert len(service_audit) == 1
    assert service_audit[0].actor_id == org.approver.id
    assert service_audit[0].details["before_company_ids"] == [org.company.id]
    assert service_audit[0].details["after_company_ids"] == [
        org.other_company.id
    ]
    assert len(capability_audit) == 1
    assert capability_audit[0].actor_id == org.approver.id
    assert capability_audit[0].details["before_company_ids"] == [
        org.company.id
    ]
    assert capability_audit[0].details["after_company_ids"] == [
        org.other_company.id
    ]

    set_service_applicable_companies(
        session,
        service.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id, org.other_company.id],
    )
    set_capability_applicable_companies(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id, org.other_company.id],
    )
    session.commit()
    assert gate(org.company.id).allowed is True
    assert gate(org.other_company.id).allowed is True


def test_set_applicable_companies_rejects_invalid_inputs(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    cases = [
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=None,
                company_ids=[org.company.id],
            ),
            "approver_required",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.inactive_employee.id,
                company_ids=[org.company.id],
            ),
            "invalid_approver",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=99999999,
                company_ids=[org.company.id],
            ),
            "invalid_approver",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.approver.id,
                company_ids=[],
            ),
            "applicable_companies_required",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.approver.id,
                company_ids=[99999999],
            ),
            "unknown_company",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=None,
                company_ids=[org.company.id],
            ),
            "approver_required",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.inactive_employee.id,
                company_ids=[org.company.id],
            ),
            "invalid_approver",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=99999999,
                company_ids=[org.company.id],
            ),
            "invalid_approver",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.approver.id,
                company_ids=[],
            ),
            "applicable_companies_required",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.approver.id,
                company_ids=[99999999],
            ),
            "unknown_company",
        ),
    ]
    for operation, code in cases:
        with pytest.raises(CatalogError) as excinfo:
            operation()
        assert excinfo.value.code == code
        session.rollback()


def test_set_applicable_companies_rejects_disallowed_states(
    session, org, resolver
) -> None:
    # REGISTERED service
    registered = register_service_row(session)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_service_applicable_companies(
            session,
            registered.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "invalid_transition"

    # VERIFIED service is allowed; publish replaces pre-set scope
    verified = verified_service(session, org, resolver)
    set_service_applicable_companies(
        session,
        verified.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
    )
    session.commit()
    published = publish_service(
        session,
        verified.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=verified.contract_hash,
    )
    session.commit()
    assert published.lifecycle_status == "PUBLISHED"
    # SUSPENDED service rejected
    suspend_service(session, published.id, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_service_applicable_companies(
            session,
            published.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "invalid_transition"
    # REMOVED service rejected
    resumed = resume_service(
        session,
        published.id,
        actor_id=org.approver.id,
        observed_contract_hash=published.contract_hash,
        resolver=resolver,
    )
    remove_service(session, resumed.id, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_service_applicable_companies(
            session,
            resumed.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "invalid_transition"

    # Capability: VERIFIED allowed then publish; SUSPENDED/REMOVED rejected
    service = published_service(session, org, resolver)
    capability = verified_capability(
        session, service, actor_id=org.approver.id
    )
    set_capability_applicable_companies(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
    )
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )
    session.commit()
    suspend_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "invalid_transition"
    remove_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    assert excinfo.value.code == "invalid_transition"


# ---------------------------------------------------------------------------
# Coordinator decision 8: service retirement cascades capability state
# ---------------------------------------------------------------------------


def test_remove_service_cascades_all_capabilities_with_audit(
    session, org, resolver
) -> None:
    service, capability_one = published_capability(
        session, org, resolver, commit=True
    )
    capability_two = register_capability_row(
        session,
        service,
        tool_contract_id="expense.submit",
        tool_contract_version="1.0.0",
    )
    session.commit()
    service_id = service.id
    cap_one_id = capability_one.id
    cap_two_id = capability_two.id
    resource_one = (
        f"{service.service_key}/{capability_one.tool_contract_id}"
        f"@{capability_one.tool_contract_version}"
    )
    resource_two = (
        f"{service.service_key}/{capability_two.tool_contract_id}"
        f"@{capability_two.tool_contract_version}"
    )

    remove_service(session, service_id, actor_id=org.approver.id)
    session.commit()

    assert get_service(session, service_id).lifecycle_status == "REMOVED"
    assert get_capability(session, cap_one_id).lifecycle_status == "REMOVED"
    assert get_capability(session, cap_two_id).lifecycle_status == "REMOVED"
    assert len(session.scalars(select(DispatchCapability)).all()) == 2

    for resource_id, expected_from in (
        (resource_one, "PUBLISHED"),
        (resource_two, "REGISTERED"),
    ):
        events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "dispatch.capability.removed",
                AuditEvent.resource_id == resource_id,
            )
        ).all()
        assert len(events) == 1
        assert events[0].actor_id == org.approver.id
        assert events[0].details["from_status"] == expected_from
        assert events[0].details["cascade_from_service"] == service.service_key

    decision = check_dispatch_gate(
        session,
        company_id=org.company.id,
        service_key=service.service_key,
        tool_contract_id=capability_one.tool_contract_id,
        tool_contract_version=capability_one.tool_contract_version,
        tool_contract_hash=capability_one.tool_contract_hash,
    )
    assert decision.allowed is False
    assert decision.reason_code == "service_removed"


# ---------------------------------------------------------------------------
# Coordinator decision 9: capability verification service status window
# ---------------------------------------------------------------------------


def test_verify_capability_rejects_suspended_service(
    session, org, resolver
) -> None:
    service = published_service(session, org, resolver)
    suspend_service(session, service.id, actor_id=org.approver.id)
    capability = register_capability_row(session, service)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        verify_capability(session, capability.id, actor_id=org.approver.id)
    assert excinfo.value.code == "service_not_verified"
    assert excinfo.value.context["service_status"] == "SUSPENDED"
    session.rollback()
    row = get_capability(session, capability.id)
    assert row.lifecycle_status == "REGISTERED"
    assert row.tool_contract_hash is None


# ---------------------------------------------------------------------------
# SF-5 (3): resume technical revalidation failure branches
# ---------------------------------------------------------------------------


def test_resume_service_rejects_normalization_failure(
    session, org, resolver, monkeypatch
) -> None:
    service = published_service(session, org, resolver, commit=True)
    suspend_service(session, service.id, actor_id=org.approver.id)
    session.commit()
    lock = service.contract_hash

    def boom(raw, *, resolver=None):
        raise CatalogError("invalid_declaration", context={"field": "injected"})

    monkeypatch.setattr(
        "app.dispatch.catalog.lifecycle.normalize_service_declaration", boom
    )
    with pytest.raises(CatalogError) as excinfo:
        resume_service(
            session,
            service.id,
            actor_id=org.approver.id,
            observed_contract_hash=lock,
            resolver=resolver,
        )
    assert excinfo.value.code == "invalid_declaration"
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "SUSPENDED"


def test_resume_service_rejects_recomputed_hash_mismatch(
    session, org, resolver, monkeypatch
) -> None:
    service = published_service(session, org, resolver, commit=True)
    suspend_service(session, service.id, actor_id=org.approver.id)
    session.commit()
    lock = service.contract_hash
    monkeypatch.setattr(
        "app.dispatch.catalog.lifecycle.hash_service_contract",
        lambda normalized: "0" * 64,
    )
    with pytest.raises(CatalogError) as excinfo:
        resume_service(
            session,
            service.id,
            actor_id=org.approver.id,
            observed_contract_hash=lock,
            resolver=resolver,
        )
    assert excinfo.value.code == "contract_mismatch"
    assert excinfo.value.context["recomputed_contract_hash"] == "0" * 64
    session.rollback()
    assert get_service(session, service.id).lifecycle_status == "SUSPENDED"


def test_resume_capability_rejects_normalization_failure(
    session, org, resolver, monkeypatch
) -> None:
    _, capability = published_capability(
        session, org, resolver, commit=True
    )
    suspend_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    lock = capability.tool_contract_hash

    def boom(raw):
        raise CatalogError("invalid_declaration", context={"field": "injected"})

    monkeypatch.setattr(
        "app.dispatch.catalog.lifecycle.normalize_capability_declaration", boom
    )
    with pytest.raises(CatalogError) as excinfo:
        resume_capability(
            session,
            capability.id,
            actor_id=org.approver.id,
            observed_contract_hash=lock,
        )
    assert excinfo.value.code == "invalid_declaration"
    session.rollback()
    assert (
        get_capability(session, capability.id).lifecycle_status == "SUSPENDED"
    )


def test_resume_capability_rejects_recomputed_hash_mismatch(
    session, org, resolver, monkeypatch
) -> None:
    _, capability = published_capability(
        session, org, resolver, commit=True
    )
    suspend_capability(session, capability.id, actor_id=org.approver.id)
    session.commit()
    lock = capability.tool_contract_hash
    monkeypatch.setattr(
        "app.dispatch.catalog.lifecycle.hash_capability_contract",
        lambda **kwargs: "0" * 64,
    )
    with pytest.raises(CatalogError) as excinfo:
        resume_capability(
            session,
            capability.id,
            actor_id=org.approver.id,
            observed_contract_hash=lock,
        )
    assert excinfo.value.code == "contract_mismatch"
    assert excinfo.value.context["recomputed_contract_hash"] == "0" * 64
    session.rollback()
    assert (
        get_capability(session, capability.id).lifecycle_status == "SUSPENDED"
    )
