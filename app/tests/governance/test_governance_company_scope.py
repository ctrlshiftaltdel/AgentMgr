"""Phase 1A / P1A-1: company-scoped persistence for governance records (#147)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError, PolicyError
from app.governance.grants import issue_grant
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernancePolicyVersion,
)
from app.governance.pdp import EvaluationRequest, evaluate
from app.governance.policies import (
    content_hash,
    create_draft,
    get_active,
    get_version,
    list_versions,
    publish,
    rollback,
)
from app.governance.principal import resolve_employee_principal
from app.tasks.connectors.nextcloud import _active_policy
from app.tests.governance.helpers import (
    PolicyContext,
    admin_principal,
    make_delegation,
    make_org,
    make_service_identity,
    policy_document,
    scope,
    unique_policy_set,
)


def test_policy_versions_and_active_lookup_are_company_scoped(session: Session) -> None:
    org_a = make_org(session)
    org_b = make_org(session)
    admin_a = admin_principal(session, org_a)
    admin_b = admin_principal(session, org_b)
    policy_set_id = unique_policy_set("polset_scope")

    draft_a = create_draft(
        session,
        document=policy_document(policy_set_id, version="1.0.0"),
        principal=admin_a,
    )
    assert draft_a.company_id == org_a.company.id
    row_a = publish(session, policy_version_id=draft_a.id, principal=admin_a)
    assert row_a.company_id == org_a.company.id

    # Org B may publish the same policy_set_id/version without colliding with
    # A or retiring A's active version.
    draft_b = create_draft(
        session,
        document=policy_document(policy_set_id, version="1.0.0"),
        principal=admin_b,
    )
    assert draft_b.company_id == org_b.company.id
    row_b = publish(session, policy_version_id=draft_b.id, principal=admin_b)
    assert row_b.company_id == org_b.company.id
    assert row_a.status == "published"
    assert (
        get_active(session, policy_set_id, company_id=org_a.company.id).id
        == row_a.id
    )
    assert (
        get_active(session, policy_set_id, company_id=org_b.company.id).id
        == row_b.id
    )

    # The unscoped legacy lookup still fails closed on ambiguity.
    with pytest.raises(PolicyError) as excinfo:
        get_active(session, policy_set_id)
    assert excinfo.value.reason_code == "policy_version_invalid"

    # A company cannot publish another company's draft.
    draft_a2 = create_draft(
        session,
        document=policy_document(policy_set_id, version="1.1.0"),
        principal=admin_a,
    )
    with pytest.raises(PolicyError) as cross:
        publish(session, policy_version_id=draft_a2.id, principal=admin_b)
    assert cross.value.reason_code == "policy_version_invalid"
    assert draft_a2.company_id == org_a.company.id

    publish(session, policy_version_id=draft_a2.id, principal=admin_a)
    rolled_back = rollback(
        session,
        principal=admin_a,
        policy_set_id=policy_set_id,
        target_version="1.0.0",
    )
    assert rolled_back.company_id == org_a.company.id
    assert rolled_back.version == "1.1.1"
    assert (
        get_active(session, policy_set_id, company_id=org_a.company.id).id
        == rolled_back.id
    )
    assert (
        get_active(session, policy_set_id, company_id=org_b.company.id).id
        == row_b.id
    )
    assert [
        row.version
        for row in list_versions(
            session, policy_set_id, company_id=org_a.company.id
        )
    ] == ["1.1.1", "1.1.0", "1.0.0"]
    assert [
        row.version
        for row in list_versions(
            session, policy_set_id, company_id=org_b.company.id
        )
    ] == ["1.0.0"]


def test_writes_reject_principals_without_company(session: Session) -> None:
    org = make_org(session)
    admin = admin_principal(session, org)
    no_company = replace(admin, company_id=None)
    policy_set_id = unique_policy_set("polset_noorg")

    with pytest.raises(PolicyError) as draft_error:
        create_draft(
            session,
            document=policy_document(policy_set_id),
            principal=no_company,
        )
    assert draft_error.value.reason_code == "identity_unverified"
    assert (
        session.scalar(
            select(func.count())
            .select_from(GovernancePolicyVersion)
            .where(GovernancePolicyVersion.policy_set_id == policy_set_id)
        )
        == 0
    )

    employee = resolve_employee_principal(session, employee_id=org.employee.id)
    before = session.scalar(
        select(func.count()).select_from(GovernanceDecisionRecord)
    )
    with pytest.raises(GovernanceError) as evaluate_error:
        evaluate(
            session,
            EvaluationRequest(
                principal=replace(employee, company_id=None),
                capability="expense.read@1.0.0",
                resource_scope={"scope_type": "self", "resource_ids": ["res_scope_0001"]},
                pre_evaluation=True,
            ),
        )
    assert evaluate_error.value.reason_code == "identity_unverified"
    assert (
        session.scalar(select(func.count()).select_from(GovernanceDecisionRecord))
        == before
    )

    grant_before = session.scalar(
        select(func.count()).select_from(ExecutionGrant)
    )
    with pytest.raises(GovernanceError) as grant_error:
        issue_grant(
            session,
            principal=replace(employee, company_id=None),
            decision_id="gdec_missing_0001",
        )
    assert grant_error.value.reason_code == "identity_unverified"
    assert (
        session.scalar(select(func.count()).select_from(ExecutionGrant))
        == grant_before
    )


def test_directory_links_persist_company_scope(session: Session) -> None:
    org = make_org(session)
    service_identity = make_service_identity(session, owner=org.employee)
    delegation = make_delegation(
        session, delegator=org.manager, delegatee=org.employee
    )
    assert service_identity.company_id == org.company.id
    assert delegation.company_id == org.company.id


def test_isolated_null_company_policy_is_never_returned(session: Session) -> None:
    org = make_org(session)
    admin = admin_principal(session, org)
    policy_set_id = NEXTCLOUD_POLICY_SET_ID
    document = policy_document(policy_set_id)
    session.add(
        GovernancePolicyVersion(
            company_id=None,
            policy_set_id=policy_set_id,
            version="1.0.0",
            status="published",
            document=document,
            content_hash=content_hash(document),
            created_by_employee_id=None,
        )
    )
    session.flush()

    assert get_active(session, policy_set_id) is None
    assert get_active(session, policy_set_id, company_id=org.company.id) is None
    assert get_version(session, policy_set_id, "1.0.0") is None
    assert (
        get_version(session, policy_set_id, "1.0.0", company_id=org.company.id)
        is None
    )
    assert list_versions(session, policy_set_id) == []
    assert list_versions(session, policy_set_id, company_id=org.company.id) == []
    assert _active_policy(session, company_id=None) is None
    assert _active_policy(session, company_id=org.company.id) is None

    draft = create_draft(
        session,
        document=policy_document(policy_set_id),
        principal=admin,
    )
    published = publish(session, policy_version_id=draft.id, principal=admin)
    # The isolated NULL-company row must neither masquerade as the active
    # policy nor make the legacy unscoped lookup ambiguous.
    assert get_active(session, policy_set_id).id == published.id
    assert (
        get_active(session, policy_set_id, company_id=org.company.id).id
        == published.id
    )
    assert get_version(session, policy_set_id, "1.0.0").id == published.id
    assert [row.id for row in list_versions(session, policy_set_id)] == [
        published.id
    ]
    assert _active_policy(session, company_id=org.company.id) is not None


def test_pdp_retry_ignores_isolated_or_other_company_decisions(
    session: Session, org, policy: PolicyContext
) -> None:
    principal = resolve_employee_principal(session, employee_id=org.employee.id)
    normal = evaluate(
        session,
        EvaluationRequest(
            principal=principal,
            capability="expense.read@1.0.0",
            task_id="task_retry_scope_0001",
            task_revision=1,
            resource_scope=scope(),
            policy_set_id=policy.policy_set_id,
        ),
    )
    record = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == normal.decision_id
        )
    )
    assert record is not None

    isolated = GovernanceDecisionRecord(
        **{
            column.name: getattr(record, column.name)
            for column in GovernanceDecisionRecord.__table__.columns
            if column.name != "id"
        }
    )
    isolated.decision_id = "gdec_retry_isolated_0001"
    isolated.decision_revision = record.decision_revision + 1
    isolated.company_id = None
    session.add(isolated)
    session.flush()

    denied = evaluate(
        session,
        EvaluationRequest(
            principal=principal,
            capability="expense.read@1.0.0",
            task_id=record.task_id,
            task_revision=2,
            resource_scope=scope(),
            policy_set_id=policy.policy_set_id,
            decision_purpose="retry",
            supersedes_decision_id=isolated.decision_id,
        ),
    )
    assert denied.decision_type == "deny"
    assert "decision_revision_stale" in denied.reason_codes
    assert denied.supersedes_decision_id == normal.decision_id
    assert denied.decision_revision == 2
    persisted = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == denied.decision_id
        )
    )
    assert persisted is not None
    assert persisted.company_id == org.company.id
