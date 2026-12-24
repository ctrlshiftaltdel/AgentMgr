"""Round-1 hardening tests: DB guards, actors, scope changes and cascades."""

from __future__ import annotations

import json
import threading

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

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

_SERVICE_MUTABLE_COLUMNS = frozenset(
    {
        "lifecycle_status",
        "suspension_reason",
        "suspended_at",
        "observed_contract_hash",
        "approver_employee_id",
        "approved_at",
        "approved_contract_hash",
        "verified_at",
        "published_at",
        "removed_at",
        "updated_at",
        "health_status",
        "health_checked_at",
    }
)
_CAPABILITY_MUTABLE_COLUMNS = frozenset(
    {
        "lifecycle_status",
        "suspension_reason",
        "suspended_at",
        "observed_contract_hash",
        "approver_employee_id",
        "approved_at",
        "approved_contract_hash",
        "verified_at",
        "published_at",
        "removed_at",
        "updated_at",
    }
)

_SERVICE_FROZEN_CASES = [
    ("id", "id + 100000"),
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
    ("internal_adapter_id", "'core.tampered'"),
    ("internal_adapter_version", "'9.9.9'"),
    ("declaration", "'{\"tampered\": true}'::jsonb"),
    ("contract_hash", "repeat('f', 64)"),
    ("contract_hash_algorithm", "'md5'"),
    ("canonicalization_version", "'other-canonical-v2'"),
    ("created_at", "created_at + interval '1 second'"),
]

_CAPABILITY_FROZEN_CASES = [
    ("id", "id + 100000"),
    (
        "service_id",
        "(SELECT MIN(id) FROM dispatch_services "
        "WHERE id <> dispatch_capabilities.service_id)",
    ),
    ("tool_contract_id", "'tampered.tool'"),
    ("tool_contract_version", "'9.9.9'"),
    ("declaration", "'{\"tampered\": true}'::jsonb"),
    ("risk_level", "'critical'"),
    ("required_permissions", "'[\"expense.write\"]'::jsonb"),
    ("confirmation_policy", "'approve'"),
    ("internal_operation", "'tampered.op'"),
    ("hub_tool_name", "'tampered.tool'"),
    ("upstream_tool_name", "'tampered_upstream'"),
    ("mapping_version", "'9.9.9'"),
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
    ("created_at", "created_at + interval '1 second'"),
]


def _raw_row_snapshot(
    engine, table: str, row_id: int
) -> str:
    with engine.connect() as connection:
        return connection.scalar(
            text(
                f"SELECT row_to_json(t)::text FROM {table} t WHERE t.id = :id"
            ),
            {"id": row_id},
        )


def _expect_raw_update_rejected(
    engine, table: str, column: str, expression: str, row_id: int
) -> None:
    before = _raw_row_snapshot(engine, table, row_id)
    with engine.connect() as connection:
        with pytest.raises(DBAPIError) as excinfo:
            with connection.begin():
                connection.execute(
                    text(
                        f"UPDATE {table} SET {column} = {expression} "
                        "WHERE id = :id"
                    ),
                    {"id": row_id},
                )
    original = excinfo.value.orig
    assert getattr(original, "sqlstate", None) == "23001"
    assert column in str(original)
    assert _raw_row_snapshot(engine, table, row_id) == before


def test_frozen_column_sets_match_schema_minus_mutable_whitelist(
    engine,
) -> None:
    with engine.connect() as connection:
        service_columns = set(
            connection.scalars(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'dispatch_services'"
                )
            ).all()
        )
        capability_columns = set(
            connection.scalars(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'dispatch_capabilities'"
                )
            ).all()
        )
    service_frozen = {name for name, _ in _SERVICE_FROZEN_CASES}
    capability_frozen = {name for name, _ in _CAPABILITY_FROZEN_CASES}
    assert _SERVICE_MUTABLE_COLUMNS <= service_columns
    assert _CAPABILITY_MUTABLE_COLUMNS <= capability_columns
    assert service_frozen == service_columns - _SERVICE_MUTABLE_COLUMNS
    assert capability_frozen == (
        capability_columns - _CAPABILITY_MUTABLE_COLUMNS
    )
    assert {"id", "service_key", "created_at"} <= service_frozen
    assert {
        "id",
        "service_id",
        "tool_contract_id",
        "tool_contract_version",
        "created_at",
    } <= capability_frozen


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
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(session, service, actor_id=org.approver.id)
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
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(session, service, actor_id=org.approver.id)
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
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(session, service, actor_id=org.approver.id)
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
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(session, service, actor_id=org.approver.id)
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
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "service_removed"
    with pytest.raises(CatalogError) as excinfo:
        update_capability_declaration(
            session,
            capability.id,
            capability_declaration(),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "service_removed"
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=capability.tool_contract_hash,
        )
    assert excinfo.value.code == "service_removed"
    session.rollback()
    assert get_capability(session, capability.id).lifecycle_status == "REMOVED"


def test_update_service_declaration_requires_matching_service_key(
    session, org
) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    original = copy_declaration(service.declaration)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session, service.id, {"name": "Only Name"}, actor_id=org.approver.id
        )
    assert excinfo.value.code == "invalid_declaration"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key="Bad Key"),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "invalid_declaration"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key="other_valid_key"),
            actor_id=org.approver.id,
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
        expected_contract_hash=service_hash,
    )
    updated_capability = set_capability_applicable_companies(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
        expected_contract_hash=capability_hash,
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
        expected_contract_hash=service_hash,
    )
    set_capability_applicable_companies(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.company.id, org.other_company.id],
        expected_contract_hash=capability_hash,
    )
    session.commit()
    assert gate(org.company.id).allowed is True
    assert gate(org.other_company.id).allowed is True


def test_set_applicable_companies_requires_expected_contract_hash(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    service_hash = service.contract_hash
    capability_hash = capability.tool_contract_hash

    with pytest.raises(TypeError):
        set_service_applicable_companies(
            session,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    with pytest.raises(TypeError):
        set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
        )
    for operation in (
        lambda: set_service_applicable_companies(
            session,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=None,
        ),
        lambda: set_service_applicable_companies(
            session,
            service.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash="0" * 64,
        ),
        lambda: set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=None,
        ),
        lambda: set_capability_applicable_companies(
            session,
            capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash="0" * 64,
        ),
    ):
        with pytest.raises(CatalogError) as excinfo:
            operation()
        assert excinfo.value.code == "contract_mismatch"
        session.rollback()
    assert get_service(session, service.id).contract_hash == service_hash
    assert (
        get_capability(session, capability.id).tool_contract_hash
        == capability_hash
    )


def test_set_applicable_companies_rejects_invalid_inputs(
    session, org, resolver
) -> None:
    service, capability = published_capability(
        session, org, resolver, commit=True
    )
    service_hash = service.contract_hash
    capability_hash = capability.tool_contract_hash
    cases = [
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=None,
                company_ids=[org.company.id],
                expected_contract_hash=service_hash,
            ),
            "approver_required",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.inactive_employee.id,
                company_ids=[org.company.id],
                expected_contract_hash=service_hash,
            ),
            "invalid_approver",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=99999999,
                company_ids=[org.company.id],
                expected_contract_hash=service_hash,
            ),
            "invalid_approver",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.approver.id,
                company_ids=[],
                expected_contract_hash=service_hash,
            ),
            "applicable_companies_required",
        ),
        (
            lambda: set_service_applicable_companies(
                session,
                service.id,
                approver_employee_id=org.approver.id,
                company_ids=[99999999],
                expected_contract_hash=service_hash,
            ),
            "unknown_company",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=None,
                company_ids=[org.company.id],
                expected_contract_hash=capability_hash,
            ),
            "approver_required",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.inactive_employee.id,
                company_ids=[org.company.id],
                expected_contract_hash=capability_hash,
            ),
            "invalid_approver",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=99999999,
                company_ids=[org.company.id],
                expected_contract_hash=capability_hash,
            ),
            "invalid_approver",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.approver.id,
                company_ids=[],
                expected_contract_hash=capability_hash,
            ),
            "applicable_companies_required",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.approver.id,
                company_ids=None,
                expected_contract_hash=capability_hash,
            ),
            "applicable_companies_required",
        ),
        (
            lambda: set_capability_applicable_companies(
                session,
                capability.id,
                approver_employee_id=org.approver.id,
                company_ids=[99999999],
                expected_contract_hash=capability_hash,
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
    registered = register_service_row(session, actor_id=org.approver.id)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_service_applicable_companies(
            session,
            registered.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=registered.contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"

    # VERIFIED service is allowed; publish replaces pre-set scope
    verified = verified_service(session, org, resolver)
    set_service_applicable_companies(
        session,
        verified.id,
        approver_employee_id=org.approver.id,
        company_ids=[org.other_company.id],
        expected_contract_hash=verified.contract_hash,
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
            expected_contract_hash=published.contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"
    # REMOVED service rejected with service_removed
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
            expected_contract_hash=resumed.contract_hash,
        )
    assert excinfo.value.code == "service_removed"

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
        expected_contract_hash=capability.tool_contract_hash,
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
            expected_contract_hash=capability.tool_contract_hash,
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
            expected_contract_hash=capability.tool_contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"

    # Capability REGISTERED itself is rejected
    register_service = published_service(session, org, resolver)
    registered_capability = register_capability_row(
        session, register_service, actor_id=org.approver.id
    )
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            registered_capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=registered_capability.tool_contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"

    # Capability scope change rejected while parent service is SUSPENDED
    suspended_service, suspended_capability = published_capability(
        session, org, resolver
    )
    suspend_service(
        session, suspended_service.id, actor_id=org.approver.id
    )
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        set_capability_applicable_companies(
            session,
            suspended_capability.id,
            approver_employee_id=org.approver.id,
            company_ids=[org.company.id],
            expected_contract_hash=suspended_capability.tool_contract_hash,
        )
    assert excinfo.value.code == "invalid_transition"
    assert excinfo.value.context["entity"] == "service"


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
        actor_id=org.approver.id,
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
    capability = register_capability_row(session, service, actor_id=org.approver.id)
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

    def boom(raw, *, resolver=None, registry=None):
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

    def boom(raw, **kwargs):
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


# ---------------------------------------------------------------------------
# Round 2: manual declaration write entrypoints require an active actor
# ---------------------------------------------------------------------------


def _events_for(session, action: str, resource_id: str):
    return session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == action,
            AuditEvent.resource_id == resource_id,
        )
    ).all()


def test_manual_declaration_writes_require_actor_keyword(
    session, org
) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(
        session, service, actor_id=org.approver.id
    )
    session.commit()
    with pytest.raises(TypeError):
        register_service(session, service_declaration(service_key="no_actor"))
    with pytest.raises(TypeError):
        update_service_declaration(
            session,
            service.id,
            service_declaration(service_key=service.service_key),
        )
    with pytest.raises(TypeError):
        register_capability(
            session,
            service_id=service.id,
            tool_contract_id="no.actor",
            tool_contract_version="1.0.0",
            declaration=capability_declaration(),
        )
    with pytest.raises(TypeError):
        update_capability_declaration(
            session, capability.id, capability_declaration()
        )


def test_manual_declaration_writes_reject_invalid_actor(
    session, org
) -> None:
    service = register_service_row(session, actor_id=org.approver.id)
    capability = register_capability_row(
        session, service, actor_id=org.approver.id
    )
    session.commit()
    service_decl = copy_declaration(service.declaration)
    cap_decl = copy_declaration(capability.declaration)
    bad_actors = [
        (None, "actor_required"),
        (99999999, "invalid_actor"),
        (org.inactive_employee.id, "invalid_actor"),
    ]
    rejected_keys = []
    for index, (actor_id, code) in enumerate(bad_actors):
        rejected_key = f"rejected_actor_service_{index}"
        rejected_keys.append(rejected_key)
        with pytest.raises(CatalogError) as excinfo:
            register_service(
                session,
                service_declaration(service_key=rejected_key),
                actor_id=actor_id,
            )
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            update_service_declaration(
                session,
                service.id,
                service_declaration(
                    service_key=service.service_key, name="Should Not Apply"
                ),
                actor_id=actor_id,
            )
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            register_capability(
                session,
                service_id=service.id,
                tool_contract_id=f"rejected.tool_{index}",
                tool_contract_version="1.0.0",
                declaration=capability_declaration(),
                actor_id=actor_id,
            )
        assert excinfo.value.code == code
        with pytest.raises(CatalogError) as excinfo:
            update_capability_declaration(
                session,
                capability.id,
                capability_declaration(risk={"level": "high", "side_effects": []}),
                actor_id=actor_id,
            )
        assert excinfo.value.code == code
    session.rollback()
    assert get_service(session, service.id).declaration == service_decl
    assert get_capability(session, capability.id).declaration == cap_decl
    created = session.scalars(
        select(DispatchService).where(
            DispatchService.service_key.in_(rejected_keys)
        )
    ).all()
    assert created == []
    for key in rejected_keys:
        assert _events_for(session, "dispatch.service.registered", key) == []


def test_manual_declaration_writes_audit_actor(session, org) -> None:
    service = register_service(
        session,
        service_declaration(service_key="audit_actor_service"),
        actor_id=org.approver.id,
    )
    session.commit()
    service = update_service_declaration(
        session,
        service.id,
        service_declaration(
            service_key=service.service_key, name="Updated Name"
        ),
        actor_id=org.approver.id,
    )
    session.commit()
    capability = register_capability(
        session,
        service_id=service.id,
        tool_contract_id="audit.tool",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(),
        actor_id=org.approver.id,
    )
    session.commit()
    capability = update_capability_declaration(
        session,
        capability.id,
        capability_declaration(confirmation_policy="confirm"),
        actor_id=org.approver.id,
    )
    session.commit()
    cap_rid = (
        f"{service.service_key}/{capability.tool_contract_id}"
        f"@{capability.tool_contract_version}"
    )
    for action, resource_id in (
        ("dispatch.service.registered", service.service_key),
        ("dispatch.service.declaration_updated", service.service_key),
        ("dispatch.capability.registered", cap_rid),
        ("dispatch.capability.declaration_updated", cap_rid),
    ):
        events = _events_for(session, action, resource_id)
        assert len(events) == 1
        assert events[0].actor_id == org.approver.id


# ---------------------------------------------------------------------------
# Round 2: mcp_stdio is rejected at register / update / verification
# ---------------------------------------------------------------------------


def test_mcp_stdio_rejected_at_register_update_and_verify(
    session, org, resolver, engine
) -> None:
    with pytest.raises(CatalogError) as excinfo:
        register_service(
            session,
            service_declaration(
                service_key="stdio_transport_service",
                transport_protocol="mcp_stdio",
            ),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "unsupported_transport_protocol"
    with pytest.raises(CatalogError) as excinfo:
        register_service(
            session,
            service_declaration(
                service_key="stdio_driver_service",
                driver_kind="mcp_stdio",
            ),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "unsupported_driver_kind"
    session.rollback()
    assert (
        session.scalars(
            select(DispatchService).where(
                DispatchService.service_key.in_(
                    ["stdio_transport_service", "stdio_driver_service"]
                )
            )
        ).all()
        == []
    )

    service = register_service_row(session, actor_id=org.approver.id)
    original = copy_declaration(service.declaration)
    session.commit()
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(
                service_key=service.service_key,
                transport_protocol="mcp_stdio",
            ),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "unsupported_transport_protocol"
    with pytest.raises(CatalogError) as excinfo:
        update_service_declaration(
            session,
            service.id,
            service_declaration(
                service_key=service.service_key, driver_kind="mcp_stdio"
            ),
            actor_id=org.approver.id,
        )
    assert excinfo.value.code == "unsupported_driver_kind"
    session.rollback()
    assert get_service(session, service.id).declaration == original

    for field, value, expected_code in (
        ("transport_protocol", "mcp_stdio", "unsupported_transport_protocol"),
        ("driver_kind", "mcp_stdio", "unsupported_driver_kind"),
    ):
        raw = service_declaration(service_key=service.service_key)
        raw[field] = value
        with engine.connect() as connection:
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET declaration = "
                        "CAST(:declaration AS jsonb) WHERE id = :id"
                    ),
                    {"declaration": json.dumps(raw), "id": service.id},
                )
        with pytest.raises(CatalogError) as excinfo:
            verify_service(
                session,
                service.id,
                actor_id=org.approver.id,
                resolver=resolver,
            )
        assert excinfo.value.code == expected_code
        session.rollback()
        row = get_service(session, service.id)
        assert row.lifecycle_status == "REGISTERED"
        assert row.contract_hash is None

    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET "
                        "transport_protocol = 'mcp_stdio' WHERE id = :id"
                    ),
                    {"id": service.id},
                )
        with pytest.raises(DBAPIError):
            with connection.begin():
                connection.execute(
                    text(
                        "UPDATE dispatch_services SET "
                        "driver_kind = 'mcp_stdio' WHERE id = :id"
                    ),
                    {"id": service.id},
                )


# ---------------------------------------------------------------------------
# Round 3: cascade rollback and concurrent remove/register mutual exclusion
# ---------------------------------------------------------------------------


def test_remove_service_cascade_failure_rolls_back_all_states(
    session, org, resolver, monkeypatch
) -> None:
    service, capability_one = published_capability(
        session, org, resolver, commit=False
    )
    capability_two = register_capability_row(
        session,
        service,
        actor_id=org.approver.id,
        tool_contract_id="expense.submit",
        tool_contract_version="1.0.0",
    )
    session.commit()

    import app.dispatch.catalog.lifecycle as lifecycle_module

    original = lifecycle_module._audit_transition
    capability_audits = {"count": 0}

    def failing_audit(sess, **kwargs):
        if kwargs.get("action") == "dispatch.capability.removed":
            capability_audits["count"] += 1
            if capability_audits["count"] == 2:
                raise RuntimeError("injected cascade audit failure")
        return original(sess, **kwargs)

    monkeypatch.setattr(
        "app.dispatch.catalog.lifecycle._audit_transition", failing_audit
    )
    with pytest.raises(RuntimeError, match="injected cascade audit failure"):
        remove_service(session, service.id, actor_id=org.approver.id)
    session.rollback()
    service_row = get_service(session, service.id)
    assert service_row.lifecycle_status == "PUBLISHED"
    assert service_row.removed_at is None
    assert (
        get_capability(session, capability_one.id).lifecycle_status
        == "PUBLISHED"
    )
    assert (
        get_capability(session, capability_two.id).lifecycle_status
        == "REGISTERED"
    )
    assert _events_for(session, "dispatch.service.removed", service.service_key) == []


def test_remove_service_and_register_capability_are_mutually_exclusive(
    session, org, resolver, engine
) -> None:
    service = published_service(
        session, org, resolver, commit=True
    )
    service_id = service.id
    barrier = threading.Barrier(2)
    results: dict[str, tuple[str, str | int | None]] = {}
    results_lock = threading.Lock()

    def remove_worker() -> None:
        with Session(engine) as worker_session:
            try:
                barrier.wait(timeout=10)
                remove_service(
                    worker_session,
                    service_id,
                    actor_id=org.approver.id,
                )
                worker_session.commit()
                outcome: tuple[str, str | int | None] = ("removed", None)
            except CatalogError as exc:
                worker_session.rollback()
                outcome = ("error", exc.code)
            with results_lock:
                results["remove"] = outcome

    def register_worker() -> None:
        with Session(engine) as worker_session:
            try:
                barrier.wait(timeout=10)
                capability = register_capability(
                    worker_session,
                    service_id=service_id,
                    tool_contract_id="expense.concurrent",
                    tool_contract_version="1.0.0",
                    declaration=capability_declaration(),
                    actor_id=org.approver.id,
                )
                worker_session.commit()
                outcome: tuple[str, str | int | None] = (
                    "registered",
                    capability.id,
                )
            except CatalogError as exc:
                worker_session.rollback()
                outcome = ("error", exc.code)
            with results_lock:
                results["register"] = outcome

    threads = [
        threading.Thread(target=remove_worker),
        threading.Thread(target=register_worker),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert results["remove"] == ("removed", None)
    register_status, register_value = results["register"]
    if register_status == "error":
        assert register_value == "service_removed"
    else:
        assert register_status == "registered"

    session.expire_all()
    assert get_service(session, service_id).lifecycle_status == "REMOVED"
    capabilities = session.scalars(
        select(DispatchCapability).where(
            DispatchCapability.service_id == service_id
        )
    ).all()
    if register_status == "registered":
        assert any(row.id == register_value for row in capabilities)
    for capability in capabilities:
        assert capability.lifecycle_status == "REMOVED"
