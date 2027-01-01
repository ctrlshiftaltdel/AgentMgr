"""#228: slow approval on the marked A-Web relay; stale-plan evidence is read-only.

Synthetic data only; builders come from the P4-3 handoff tests.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.plans import handoffs
from app.plans.models import BusinessOperation, OnlineHandoff, PlanStepTask
from app.tasks import worker
from app.tasks.connectors import nextcloud as nc
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt
from app.tasks.service import (
    mark_running,
    record_approval,
    record_attempt_result,
    recheck_execution,
    start_attempt,
)
from app.tests.plans import test_p4_3_handoffs as p43
from app.tests.plans.test_p4_3_handoffs import _schema, engine, session  # noqa: F401

_T0 = p43._T0
_SHARE_ARGS = {"path": "/synthetic/doc.pdf", "with": "user:synthetic-peer"}


def _at(seconds: int) -> Any:
    return _T0 + timedelta(seconds=seconds)


def _mark_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Register the next world's request as an A-Web Hub request with its source."""
    captured: dict[str, Any] = {}
    make_org = p43.make_org
    register = p43.register_or_get_request

    def _make_org(sess: Session) -> Any:
        captured["org"] = make_org(sess)
        return captured["org"]

    def _register(sess: Session, **kwargs: Any) -> Any:
        org = captured["org"]
        issued = issue_token(
            sess,
            principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
            employee_id=org.employee.id,
            scopes=("hub.read", "hub.write"),
            ttl=86_400,
            now=_T0,
        )
        kwargs["source_token_id"] = issued.token_id
        kwargs["normalized_input"] = {
            **kwargs["normalized_input"],
            "nextcloud_relay": {"version": 1},
        }
        return register(sess, **kwargs)

    monkeypatch.setattr(p43, "make_org", _make_org)
    monkeypatch.setattr(p43, "register_or_get_request", _register)


def _create(session: Session, world: dict[str, Any]) -> OnlineHandoff:
    return handoffs.create_handoff(
        session,
        actor=world["actor"],
        plan_id=world["plan"].plan_id,
        revision=world["plan"].revision,
        step_id=world["write_step"].step_id,
        preview_step_id=world["preview_step"].step_id,
        object_version="v1",
        now=_T0,
    )


def _bound_share(session: Session, *, plan_state: str | None) -> dict[str, Any]:
    """An approval-gated share write, bound and still awaiting approval."""
    world = p43._setup_world(
        session,
        with_readback=False,
        write_cap=p43.SHARE_CAP,
        preview_cap=p43.SHARE_PREVIEW_CAP,
        tool_name=p43.SHARE_TOOL,
        write_args=_SHARE_ARGS,
        policy_version="2.0.0",
    )
    actor = world["actor"]
    handoff = _create(session, world)
    call_id = p43._call_id()
    preview = p43._submit_b2_read_task(
        session,
        actor=actor,
        capability=p43.SHARE_PREVIEW_CAP,
        tool_name=p43.SHARE_TOOL,
        arguments=_SHARE_ARGS,
        call_id=call_id,
        now=_T0,
    )
    handoff = handoffs.attach_read(
        session, actor=actor, handoff=handoff, phase="preview",
        task=preview, call_id=call_id, now=_T0,
    )
    handoff = handoffs.authorize_call(
        session, actor=actor, handoff=handoff, phase="preview", task=preview,
        call_id=call_id, tool_name=p43.SHARE_TOOL, arguments=_SHARE_ARGS, now=_T0,
    )
    preview = p43._execute_and_complete(
        session,
        actor=actor,
        plan=world["plan"],
        step=world["preview_step"],
        task=preview,
        call_id=call_id,
        capability=p43.SHARE_PREVIEW_CAP,
        evidence_ref=f"evidence:nextcloud:{call_id}",
        result_ref="result_" + call_id[len("call_") :],
        criterion_id=p43.B2_CRITERION_ID,
        now=_T0,
    )
    handoff = handoffs.finish_preview(
        session, actor=actor, handoff=handoff, task=preview,
        plan_state=plan_state, now=_T0,
    )
    args = {**_SHARE_ARGS, "confirm": True}
    if plan_state is not None:
        args["plan_state"] = plan_state
    task, write_plan = p43._submit_b2_write_task(
        session,
        actor=actor,
        approver=world["manager"],
        capability=p43.SHARE_CAP,
        tool_name=p43.SHARE_TOOL,
        arguments=args,
        now=_T0,
    )
    handoff = handoffs.bind_write(
        session, actor=actor, handoff=handoff, task=task,
        plan_state=plan_state, now=_T0,
    )
    assert task.state == "awaiting_approval"
    return {
        **world,
        "handoff": handoff,
        "task": task,
        "args": args,
        "write_plan": write_plan,
    }


def _release(session: Session, world: dict[str, Any], *, now: Any, lost: bool = False) -> Any:
    return handoffs.release_stale_handoff(
        session,
        actor=world["actor"],
        handoff_id=world["handoff"].handoff_id,
        preview_state_lost=lost,
        now=now,
    )


def _authorize_write(session: Session, world: dict[str, Any], task: Task, *, now: Any) -> str:
    call_id = p43._call_id()
    handoffs.authorize_call(
        session,
        actor=world["actor"],
        handoff=world["handoff"],
        phase="write",
        task=task,
        call_id=call_id,
        tool_name=world["handoff"].tool_name,
        arguments=world["args"],
        now=now,
    )
    return call_id


@pytest.mark.parametrize("plan_state", [None, p43.PLAN_STATE], ids=["static", "dynamic"])
def test_slow_approval_keeps_the_task_and_still_passes_every_send_check(
    session: Session, monkeypatch: pytest.MonkeyPatch, plan_state: str | None
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_share(session, plan_state=plan_state)
    actor = world["actor"]
    handoff_id = world["handoff"].handoff_id

    handoffs.lock_handoff(
        session, actor=actor, handoff_id=handoff_id, phase="write", now=_at(600)
    )
    # Without plan_state there is nothing the B2 process could have lost.
    for lost in (False, True) if plan_state is None else (False,):
        with pytest.raises(TaskError) as refused:
            _release(session, world, now=_at(600), lost=lost)
        assert refused.value.reason_code == "task_invalid_transition"
    assert (world["handoff"].status, world["task"].state) == ("BOUND", "awaiting_approval")
    # Waiting longer is not authority to send without the approval.
    with pytest.raises(TaskError) as unapproved:
        _authorize_write(session, world, world["task"], now=_at(301))
    assert unapproved.value.reason_code == "task_invalid_transition"

    task = record_approval(
        session,
        task_id=world["task"].task_id,
        actor=world["manager"],
        decision="approve",
        now=_at(600),
    )
    task = p43._confirm_write_task(session, actor=actor, task=task, now=_at(610))
    call_id = _authorize_write(session, world, task, now=_at(620))
    write_plan = world["write_plan"]
    task = p43._execute_and_complete(
        session,
        actor=actor,
        plan=world["plan"],
        step=world["write_step"],
        task=task,
        call_id=call_id,
        capability=p43.SHARE_CAP,
        evidence_ref=write_plan.evidence_ref,
        result_ref=write_plan.result_ref,
        criterion_id="crit_nextcloud_write",
        channel="web",
        now=_at(620),
    )
    settled = handoffs.settle_call(
        session, actor=actor, handoff=world["handoff"], phase="write",
        task=task, call_id=call_id, now=_at(620),
    )
    assert settled.status == "COMPLETED"


def test_slow_approval_still_ends_at_the_task_limits(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_share(session, plan_state=None)
    released = _release(session, world, now=_at(3600))
    assert released.status == "EXPIRED"
    assert world["task"].state == "cancelled"


def test_slow_approval_send_deadline_ignores_the_pending_decision_ttl(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_share(session, plan_state=None)
    # The plan of this world has a 3600 second runtime budget and deadline.
    assert handoffs.bound_send_deadline(session, handoff=world["handoff"]) == _at(3600)


def test_lost_plan_state_voids_the_bound_approval(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_share(session, plan_state=p43.PLAN_STATE)
    released = _release(session, world, now=_at(600), lost=True)
    assert (released.status, released.close_reason) == ("EXPIRED", "preview_state_lost")
    assert world["task"].state == "cancelled"


def test_unmarked_b2_approval_keeps_the_preview_deadline(session: Session) -> None:
    world = _bound_share(session, plan_state=None)
    with pytest.raises(TaskError) as expired:
        handoffs.lock_handoff(
            session, actor=world["actor"], handoff_id=world["handoff"].handoff_id,
            phase="write", now=_at(301),
        )
    assert expired.value.reason_code == "grant_expired"
    assert _release(session, world, now=_at(301)).status == "EXPIRED"


def _bound_mkdir(session: Session, *, plan_state: str | None) -> dict[str, Any]:
    """A confirmation-only write, bound."""
    world = p43._setup_world(session, with_readback=False)
    handoff = _create(session, world)
    handoff, _task, _call = p43._complete_preview_phase(
        session, world, handoff, plan_state=plan_state, now=_T0
    )
    args = {**p43.B2_ARGS, "confirm": True}
    if plan_state is not None:
        args["plan_state"] = plan_state
    task, write_plan = p43._submit_b2_write_task(
        session, actor=world["actor"], arguments=args, now=_T0
    )
    handoff = handoffs.bind_write(
        session, actor=world["actor"], handoff=handoff, task=task,
        plan_state=plan_state, now=_T0,
    )
    return {
        **world,
        "handoff": handoff,
        "task": task,
        "args": args,
        "write_plan": write_plan,
    }


@pytest.mark.parametrize("plan_state", [None, p43.PLAN_STATE], ids=["static", "dynamic"])
def test_relay_write_without_approval_is_refused_after_the_preview_deadline(
    session: Session, monkeypatch: pytest.MonkeyPatch, plan_state: str | None
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_mkdir(session, plan_state=plan_state)
    # The confirmation itself is still valid (900 seconds).
    task = p43._confirm_write_task(
        session, actor=world["actor"], task=world["task"], now=_at(10)
    )
    with pytest.raises(TaskError) as expired:
        _authorize_write(session, world, task, now=_at(301))
    assert expired.value.reason_code == "grant_expired"
    assert world["handoff"].write_call_id is None


def test_slow_approval_does_not_extend_the_confirmation(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mark_relay(monkeypatch)
    world = _bound_share(session, plan_state=None)
    task = record_approval(
        session,
        task_id=world["task"].task_id,
        actor=world["manager"],
        decision="approve",
        now=_at(600),
    )
    task = p43._confirm_write_task(session, actor=world["actor"], task=task, now=_at(610))
    # Confirmations last at most 900 seconds from issue, issued by 610 here.
    with pytest.raises(TaskError) as expired:
        _authorize_write(session, world, task, now=_at(1600))
    assert expired.value.reason_code == "confirmation_missing"


def _answer_with_new_plan(session: Session, *, release_lease: bool = True) -> dict[str, Any]:
    """Send a bound write and record the upstream stale-plan answer."""
    world = _bound_mkdir(session, plan_state=p43.PLAN_STATE)
    actor = world["actor"]
    task = p43._confirm_write_task(session, actor=actor, task=world["task"], now=_at(10))
    call_id = _authorize_write(session, world, task, now=_at(10))
    worker_id = "b2pep-synthetic-228"
    claim = worker.claim_specific_task(
        session, task_id=task.task_id, worker_id=worker_id,
        execution_mode=p43.B2_EXECUTION_MODE, now=_at(10),
    )
    fence = {"worker_id": worker_id, "fencing_token": int(claim.lease.fencing_token)}
    common = {"task_id": task.task_id, "actor": actor, "now": _at(10), **fence}
    task = start_attempt(
        session, execution_ref="exec_" + call_id[len("call_") :],
        expected_revision=task.state_revision, boundary=p43.B2_BOUNDARY, **common,
    )
    task = mark_running(
        session, evidence_ref=f"evidence:nextcloud:start:{call_id}",
        expected_revision=task.state_revision, boundary=p43.B2_BOUNDARY, **common,
    )
    handoffs.verify_online_execution(
        session, actor=actor, plan=world["plan"], step=world["write_step"],
        task=task, payload_hash_value=task.payload_hash, now=_at(10),
    )
    recheck_execution(
        session, capability=p43.WRITE_CAP, call_id=call_id,
        payload_hash_value=task.payload_hash, channel="web",
        expected_revision=task.state_revision, **common,
    )
    task = record_attempt_result(
        session, outcome="failed",
        evidence_refs=(nc._stop_evidence_ref(call_id),), stop_confirmed=True,
        error_code=nc.PLAN_CHANGED_CODE, reason=nc.PLAN_CHANGED_CODE,
        expected_revision=task.state_revision, boundary=p43.B2_BOUNDARY, **common,
    )
    if release_lease:
        worker.release_lease(
            session, task_id=task.task_id,
            expected_revision=task.state_revision, now=_at(10), **fence,
        )
    task.result = {**dict(task.result or {}), "plan_changed": True}
    session.flush()
    return {**world, "task": task}


def _records(session: Session, world: dict[str, Any]) -> tuple[BusinessOperation, TaskAttempt]:
    operation = session.get(
        BusinessOperation, world["handoff"].operation_id, populate_existing=True
    )
    attempt = session.scalars(
        select(TaskAttempt).where(TaskAttempt.task_id == world["task"].task_id)
    ).one()
    return operation, attempt


def test_plan_change_evidence_keeps_the_handoff_blocked(session: Session) -> None:
    world = _answer_with_new_plan(session)
    handoff = world["handoff"]
    assert handoffs.is_unwritten_plan_change(session, handoff)

    with pytest.raises(TaskError) as closing:
        handoffs.close_handoff(
            session, actor=world["actor"], handoff_id=handoff.handoff_id, now=_at(20)
        )
    assert closing.value.reason_code == "task_active_attempt_unreconciled"
    with pytest.raises(TaskError) as releasing:
        _release(session, world, now=_at(3600))
    assert releasing.value.reason_code == "task_active_attempt_unreconciled"

    operation, attempt = _records(session, world)
    assert handoff.status == "BOUND"
    assert (operation.status, operation.active_writer_task_id) == (
        "in_flight",
        world["task"].task_id,
    )
    assert attempt.side_effect_conclusion == "UNKNOWN"
    active = session.scalars(
        select(PlanStepTask).where(
            PlanStepTask.task_id == world["task"].task_id,
            PlanStepTask.binding_status == "active",
        )
    ).all()
    assert active


@pytest.mark.parametrize("gap", ["no_plan_changed_mark", "live_lease", "present"])
def test_plan_change_evidence_requires_every_fact(session: Session, gap: str) -> None:
    world = _answer_with_new_plan(session, release_lease=gap != "live_lease")
    task = world["task"]
    if gap == "no_plan_changed_mark":
        task.result = {k: v for k, v in task.result.items() if k != "plan_changed"}
    elif gap == "present":
        recorded = _records(session, world)[1]
        recorded.side_effect_evidence_refs = ["evidence:synthetic:present"]
        recorded.side_effect_evidence_source = "reconciler:synthetic"
        recorded.side_effect_conclusion = "PRESENT"
    session.flush()

    assert not handoffs.is_unwritten_plan_change(session, world["handoff"])


def test_plan_change_constants_match_the_connector() -> None:
    assert handoffs._PLAN_CHANGED_CODE == nc.PLAN_CHANGED_CODE
    assert handoffs._STOP_EVIDENCE_PREFIX + "call_x" == nc._stop_evidence_ref("call_x")
