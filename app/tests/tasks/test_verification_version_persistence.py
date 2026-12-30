"""Persist the verifier version that actually satisfied completion criteria."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.tasks.connectors.nextcloud import (
    B2_VERIFIER_ID,
    B2_VERIFIER_VERSION,
    B2_WRITE_CRITERION_ID,
)
from app.tasks.models import Task
from app.tasks.service import complete_task
from app.tasks.verification import EvidenceRecord
from app.tests.tasks.conftest import TaskWorld
from app.tests.tasks.helpers import (
    CRITERION_ID,
    EVIDENCE_REF,
    VERIFIER_ID,
    evidence,
    goal,
    move_to_verifying,
    submit_read,
)


def _complete(
    session: Session,
    world: TaskWorld,
    task: Task,
    items,
    *,
    result_ref: str,
):
    return complete_task(
        session,
        task_id=task.task_id,
        actor=world.actors.owner,
        result_ref=result_ref,
        evidence_refs=[EVIDENCE_REF],
        evidence=items,
    )


def test_complete_task_persists_verified_version_from_legacy_pending_shape(
    session: Session, world: TaskWorld
) -> None:
    verified_version = "2.4.1"
    goal_doc = goal()
    goal_doc["completion_criteria"][0]["verifier"]["version"] = verified_version
    task = submit_read(session, world, goal=goal_doc)
    session.commit()
    move_to_verifying(session, world, task, result_ref="result_version_0001")

    # Historical pending documents predate this field; completion must upgrade
    # them from the verified evidence rather than requiring a migration.
    pending_verification = task.result["verification"]
    assert pending_verification["result"] == "pending"
    assert "verifier_version" not in pending_verification

    completed = _complete(
        session,
        world,
        task,
        [evidence(verifier_version=verified_version)],
        result_ref="result_version_0001",
    )
    session.commit()
    session.refresh(completed)

    assert completed.state == "succeeded"
    assert completed.result["verification"]["result"] == "passed"
    assert completed.result["verification"]["verifier_id"] == VERIFIER_ID
    assert completed.result["verification"]["verifier_version"] == verified_version


def test_complete_task_persists_real_b2_evidence_version(
    session: Session, world: TaskWorld
) -> None:
    b2_goal = goal(criterion_type="verifier_result", expected="passed")
    criterion = b2_goal["completion_criteria"][0]
    criterion["criterion_id"] = B2_WRITE_CRITERION_ID
    criterion["verifier"] = {
        "verifier_id": B2_VERIFIER_ID,
        "version": B2_VERIFIER_VERSION,
    }
    task = submit_read(session, world, goal=b2_goal)
    session.commit()
    move_to_verifying(session, world, task, result_ref="result_version_0002")

    completed = _complete(
        session,
        world,
        task,
        [
            EvidenceRecord(
                criterion_id=B2_WRITE_CRITERION_ID,
                verifier_id=B2_VERIFIER_ID,
                verifier_version=B2_VERIFIER_VERSION,
                evidence_ref=EVIDENCE_REF,
                observed="passed",
                source="connector",
            )
        ],
        result_ref="result_version_0002",
    )
    session.commit()
    session.refresh(completed)

    assert B2_VERIFIER_VERSION == "1.0.0"
    assert completed.state == "succeeded"
    assert completed.result["verification"]["verifier_id"] == B2_VERIFIER_ID
    assert (
        completed.result["verification"]["verifier_version"]
        == B2_VERIFIER_VERSION
    )


def test_missing_legacy_evidence_version_is_not_defaulted(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    move_to_verifying(session, world, task, result_ref="result_version_0003")

    completed = _complete(
        session,
        world,
        task,
        [
            {
                "criterion_id": CRITERION_ID,
                "verifier_id": VERIFIER_ID,
                "evidence_ref": EVIDENCE_REF,
                "observed": "submitted",
                "source": "business_state",
            }
        ],
        result_ref="result_version_0003",
    )
    session.commit()
    session.refresh(completed)

    assert completed.state == "needs_human"
    assert completed.result["verification"]["result"] == "inconclusive"
    assert completed.result["verification"]["verifier_version"] is None


def test_mismatched_evidence_version_is_not_persisted_as_verified(
    session: Session, world: TaskWorld
) -> None:
    task = submit_read(session, world)
    session.commit()
    move_to_verifying(session, world, task, result_ref="result_version_0004")

    completed = _complete(
        session,
        world,
        task,
        [evidence(verifier_version="9.9.9")],
        result_ref="result_version_0004",
    )
    session.commit()
    session.refresh(completed)

    assert completed.state == "failed"
    assert completed.result["verification"]["result"] == "failed"
    assert completed.result["verification"]["verifier_version"] is None
