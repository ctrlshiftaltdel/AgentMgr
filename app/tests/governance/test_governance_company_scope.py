"""Phase 1A / P1A-1: company-scoped persistence for governance records (#147)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError, PolicyError
from app.governance.grants import issue_grant
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernancePolicyVersion,
)
from app.governance.pdp import EvaluationRequest, evaluate
from app.governance.policies import (
    create_draft,
    get_active,
    list_versions,
    publish,
    rollback,
)
from app.governance.principal import resolve_employee_principal
from app.tests.governance.helpers import (
    admin_principal,
    make_delegation,
    make_org,
    make_service_identity,
    policy_document,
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
