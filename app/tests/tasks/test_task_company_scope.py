"""P1A-1: task submission persists company scope on task, decision and grant."""

from __future__ import annotations

from dataclasses import replace

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.principal import resolve_employee_principal
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tests.governance.helpers import make_org
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import submit_read


def test_submit_task_persists_company_on_task_decision_and_grant(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    expected_company = world.org.company.id
    assert task.company_id == expected_company

    decision = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )
    assert decision is not None
    assert decision.company_id == expected_company

    grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == task.grant_id)
    )
    assert grant is not None
    assert grant.company_id == expected_company


def test_submit_task_rejects_missing_or_conflicting_company(
    session: Session, world: TaskWorld
) -> None:
    no_company = replace(world.actors.requester, company_id=None)
    with pytest.raises(TaskError) as missing:
        submit_read(session, world, key="idem_no_company_0001", requester=no_company)
    assert missing.value.reason_code == "identity_unverified"
    assert missing.value.context["reason"] == "company_scope_missing"

    other_org = make_org(session)
    other = resolve_employee_principal(session, employee_id=other_org.employee.id)
    with pytest.raises(TaskError) as conflict:
        submit_read(session, world, key="idem_cross_company_0001", owner=other)
    assert conflict.value.reason_code == "identity_unverified"
    assert conflict.value.context["reason"] == "participant_company_mismatch"

    assert session.scalar(select(func.count()).select_from(Task)) == 0
    assert (
        session.scalar(select(func.count()).select_from(GovernanceDecisionRecord)) == 0
    )
    assert session.scalar(select(func.count()).select_from(ExecutionGrant)) == 0
