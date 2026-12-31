"""Unit tests for the catalog.read policy draft service (Issue #219)."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.governance.catalog_read_policy import (
    diagnose_catalog_read_policy,
    ensure_catalog_read_policy_draft,
)
from app.governance.errors import GovernanceError, PolicyError
from app.governance.models import GovernancePolicyVersion
from app.governance.policies import (
    DEFAULT_POLICY_SET_ID,
    create_draft,
    lock_default_policy_set,
    publish,
    rollback,
)
from app.governance.principal import resolve_employee_principal
from app.tests.governance.helpers import (
    Org,
    admin_principal,
    make_org,
    publish_policy,
)

CAPABILITY = "core.catalog_read@1.0.0"


def _rows(session: Session, org: Org) -> list[GovernancePolicyVersion]:
    return list(
        session.scalars(
            select(GovernancePolicyVersion)
            .where(GovernancePolicyVersion.company_id == org.company.id)
            .order_by(GovernancePolicyVersion.id)
        )
    )


def _draft_audits(session: Session, org: Org) -> list[AuditEvent]:
    events = session.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "governance.policy.draft_created"
        )
    )
    return [e for e in events if e.details.get("company_id") == org.company.id]


def _publish_default(session: Session, org: Org, **kwargs: Any) -> Any:
    return publish_policy(
        session, org, policy_set_id=DEFAULT_POLICY_SET_ID, **kwargs
    ).row


def test_first_policy_is_a_narrow_unpublished_draft(
    session: Session, org: Org
) -> None:
    before = diagnose_catalog_read_policy(session, company_id=org.company.id)
    assert before.status == "missing"
    assert _rows(session, org) == []

    result = ensure_catalog_read_policy_draft(
        session, principal=admin_principal(session, org)
    )

    [row] = _rows(session, org)
    assert result.status == "draft_pending"
    assert result.created is True
    assert result.version == "1.0.0"
    assert row.id == result.policy_version_id
    assert row.status == "draft"
    assert row.published_at is None
    assert row.document["policy_set_id"] == DEFAULT_POLICY_SET_ID
    assert row.document["default_effect"] == "deny"
    assert row.document["hard_denies"] == []
    [rule] = row.document["rules"]
    assert rule["capability"] == CAPABILITY
    assert rule["allowed_connector_ids"] == ["conn_core_internal_query"]
    assert rule["allowed_data_classifications"] == ["internal"]
    assert rule["risk_levels"] == ["low"]
    assert len(_draft_audits(session, org)) == 1


def test_repeat_reuses_the_draft(session: Session, org: Org) -> None:
    principal = admin_principal(session, org)
    first = ensure_catalog_read_policy_draft(session, principal=principal)
    second = ensure_catalog_read_policy_draft(session, principal=principal)

    assert second.policy_version_id == first.policy_version_id
    assert second.created is False
    assert len(_rows(session, org)) == 1
    assert len(_draft_audits(session, org)) == 1


def test_draft_keeps_published_content_and_covers_after_publish(
    session: Session, org: Org
) -> None:
    published = _publish_default(session, org)
    original = dict(published.document)
    principal = admin_principal(session, org)

    result = ensure_catalog_read_policy_draft(session, principal=principal)

    draft = session.get(GovernancePolicyVersion, result.policy_version_id)
    assert draft is not None
    assert result.version == "1.0.1"
    assert draft.supersedes_id == published.id
    assert draft.document["rules"][:-1] == original["rules"]
    assert draft.document["rules"][-1]["capability"] == CAPABILITY
    for key in ("hard_denies", "default_effect", "decision_ttl_seconds"):
        assert draft.document[key] == original[key]
    assert published.status == "published"
    assert published.document == original

    publish(session, draft.id, principal=principal)
    covered = ensure_catalog_read_policy_draft(session, principal=principal)
    assert covered.status == "published"
    assert covered.created is False
    assert covered.policy_version_id == draft.id
    assert covered.stale_draft_ids == ()
    assert len(_rows(session, org)) == 2


_ALLOW = {
    "rule_id": "existing_catalog",
    "capability": CAPABILITY,
    "allowed_scope_types": ["connector"],
}


@pytest.mark.parametrize(
    ("policy_kwargs", "reason"),
    [
        (
            {"hard_denies": [{"rule_id": "deny_all", "capability": "*@*"}]},
            "hard_deny",
        ),
        ({"rules": [{**_ALLOW, "effect": "deny"}]}, "existing_rule_conflict"),
        (
            {"rules": [{**_ALLOW, "required_confirmation": True}]},
            "existing_rule_conflict",
        ),
        (
            {"rules": [{**_ALLOW, "allowed_connector_ids": ["conn_other"]}]},
            "existing_rule_conflict",
        ),
        (
            {
                "rules": [
                    {
                        "rule_id": "catalog_read_internal",
                        "capability": "other.read@1.0.0",
                    }
                ]
            },
            "rule_id_conflict",
        ),
    ],
)
def test_conflicting_policy_is_left_for_manual_review(
    session: Session,
    org: Org,
    policy_kwargs: dict[str, Any],
    reason: str,
) -> None:
    published = _publish_default(session, org, **policy_kwargs)

    result = ensure_catalog_read_policy_draft(
        session, principal=admin_principal(session, org)
    )

    assert result.status == "manual_review"
    assert result.reason == reason
    assert result.policy_version_id is None
    assert [row.id for row in _rows(session, org)] == [published.id]


def test_outdated_draft_is_reported_and_replaced(
    session: Session, org: Org
) -> None:
    principal = admin_principal(session, org)
    old = ensure_catalog_read_policy_draft(session, principal=principal)
    _publish_default(session, org, version="1.1.0")

    diagnosis = diagnose_catalog_read_policy(session, company_id=org.company.id)
    assert diagnosis.status == "missing"
    assert diagnosis.stale_draft_ids == (old.policy_version_id,)

    new = ensure_catalog_read_policy_draft(session, principal=principal)
    assert new.created is True
    assert new.version == "1.1.1"
    assert new.policy_version_id != old.policy_version_id
    assert new.stale_draft_ids == (old.policy_version_id,)


def test_other_company_policy_is_not_used_or_changed(
    session: Session, org: Org
) -> None:
    other = make_org(session)
    foreign = _publish_default(session, other)

    result = ensure_catalog_read_policy_draft(
        session, principal=admin_principal(session, org)
    )

    [row] = _rows(session, org)
    assert row.id == result.policy_version_id
    assert row.supersedes_id is None
    assert len(row.document["rules"]) == 1
    assert [item.id for item in _rows(session, other)] == [foreign.id]
    assert foreign.status == "published"


def test_management_permission_is_required(session: Session, org: Org) -> None:
    principal = resolve_employee_principal(session, employee_id=org.employee.id)

    with pytest.raises(GovernanceError):
        ensure_catalog_read_policy_draft(session, principal=principal)

    assert _rows(session, org) == []


@pytest.mark.parametrize("has_baseline", [False, True])
def test_publishing_a_stale_onboarding_draft_is_blocked(
    session: Session, org: Org, has_baseline: bool
) -> None:
    principal = admin_principal(session, org)
    if has_baseline:
        _publish_default(session, org)
    stale = ensure_catalog_read_policy_draft(session, principal=principal)
    newer = _publish_default(session, org, version="1.1.0")

    with pytest.raises(PolicyError) as error:
        publish(session, stale.policy_version_id, principal=principal)

    assert error.value.context["reason"] == "stale_onboarding_draft"
    row = session.get(GovernancePolicyVersion, stale.policy_version_id)
    assert row.status == "draft"
    session.refresh(newer)
    assert newer.status == "published"

    fresh = ensure_catalog_read_policy_draft(session, principal=principal)
    published = publish(session, fresh.policy_version_id, principal=principal)
    assert published.status == "published"


def test_manual_copy_of_a_stale_draft_keeps_legacy_behaviour(
    session: Session, org: Org
) -> None:
    principal = admin_principal(session, org)
    generated = ensure_catalog_read_policy_draft(session, principal=principal)
    source = session.get(GovernancePolicyVersion, generated.policy_version_id)
    manual = create_draft(
        session,
        {**source.document, "version": "1.0.5"},
        principal=principal,
    )
    _publish_default(session, org, version="1.1.0")

    assert publish(session, manual.id, principal=principal).status == "published"


def test_rollback_to_an_onboarding_version_is_not_blocked(
    session: Session, org: Org
) -> None:
    principal = admin_principal(session, org)
    generated = ensure_catalog_read_policy_draft(session, principal=principal)
    publish(session, generated.policy_version_id, principal=principal)
    _publish_default(session, org, version="1.1.0")

    restored = rollback(
        session,
        principal=principal,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        target_version=generated.version,
    )

    assert restored.status == "published"
    assert restored.document["rules"][0]["capability"] == CAPABILITY


def test_stale_check_waits_for_a_concurrent_publication(
    session: Session, org: Org, engine: Engine
) -> None:
    principal = admin_principal(session, org)
    generated = ensure_catalog_read_policy_draft(session, principal=principal)
    session.commit()

    with Session(engine) as other:
        lock_default_policy_set(other, org.company.id)
        session.execute(text("SET LOCAL lock_timeout = '500ms'"))
        with pytest.raises(OperationalError):
            publish(session, generated.policy_version_id, principal=principal)
        session.rollback()
        other.rollback()

    published = publish(session, generated.policy_version_id, principal=principal)
    assert published.status == "published"
