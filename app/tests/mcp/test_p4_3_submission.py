"""P4-3 (#202) B2 write-task submission concurrency / cross-talk regressions.

Covers the race window between ``_call_attempt_count`` and ``submit_task`` where
``submit_task`` can idempotently return an existing ``Task`` (regardless of
``reuse_existing=False``):

* Direction 1 (handoff binding, ``reuse_existing=False``): only a task newly
  persisted during the current ``submit_task`` call is accepted; if an existing
  standalone task (e.g. already confirmed/queued) is returned, binding is
  rejected with ``task_create_conflict`` and zero side effects (no ``result``
  mutation, no extra task, no gate event, listener removed).
* Direction 2 (standalone B2 path, ``reuse_existing=True``): if ``submit_task``
  idempotently returns an existing task, it is re-verified as a non-plan B2
  write task for the same actor/call and its ``result`` is never overwritten.
  Any plan-bound task (advanceable or terminal) is rejected with
  ``handoff_task_bound`` and zero side effects; mismatched or non-advanceable
  tasks are rejected without mutation.

Reuses fixtures and helpers from ``test_nextcloud_write_gates.py``.
"""

from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.policies import payload_hash
from app.governance.principal import resolve_employee_principal
from app.plans.models import Plan, PlanStep, PlanStepTask
from app.plans.service import register_or_get_request
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import reject_confirmation
from app.tests.mcp.test_nextcloud_write_gates import (
    _clear_audit_ledger,  # noqa: F401 - imported autouse pytest fixture
    _confirm_on_trusted_page,
    _gate_events,
    _task,
    write_world,  # noqa: F401 - imported pytest fixture
)
from app.workflow.models import OutboxEvent


def _pending_listener_count(session: Session) -> int:
    collection = session.dispatch.pending_to_persistent
    return len(getattr(collection, "listeners", ())) + len(
        getattr(collection, "parent_listeners", ())
    )


def _all_tasks(engine) -> list[Task]:
    with Session(engine) as db:
        rows = list(db.scalars(select(Task).order_by(Task.id)))
        for row in rows:
            db.expunge(row)
        return rows


def _assert_confirmation_unconsumed(engine, task_id: str) -> None:
    with Session(engine) as db:
        rows = list(
            db.scalars(
                select(TaskConfirmation)
                .where(TaskConfirmation.task_id == task_id)
                .order_by(TaskConfirmation.id)
            )
        )
        assert len(rows) == 1
        row = rows[0]
        assert row.status == "pending"
        assert row.consumed_at is None
        assert row.consumed_by_call_id is None


def _make_plan(path: str) -> connector.WriteCallPlan:
    return connector.build_write_call_plan(
        capability="nextcloud.files.create@1.4.0",
        tool_name="files_mkdir",
        arguments={"path": path, "confirm": True},
        config=connector.B2ConnectorConfig(),
    )


def _bind_task_to_plan(
    engine,
    *,
    write_world,
    task: Task,
    plan: connector.WriteCallPlan,
    now: datetime,
) -> PlanStepTask:
    company_identity = inspect(write_world.org.company).identity
    assert company_identity is not None
    company_id = int(company_identity[0])
    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        cap = db.scalar(
            select(DispatchCapability)
            .join(
                DispatchServiceCompany,
                DispatchServiceCompany.service_id
                == DispatchCapability.service_id,
            )
            .where(
                DispatchServiceCompany.company_id == company_id,
                DispatchCapability.tool_contract_id == "nextcloud.files.create",
                DispatchCapability.tool_contract_version == "1.4.0",
            )
            .order_by(DispatchCapability.id.desc())
        )
        assert cap is not None and cap.tool_contract_hash is not None
        svc = db.get(DispatchService, cap.service_id)
        assert svc is not None
        req_reg = register_or_get_request(
            db,
            company_id=company_id,
            requester_principal_id=actor.principal_id,
            source="mcp",
            idempotency_key=f"idem_p43_{uuid.uuid4().hex[:16]}",
            normalized_input={"path": plan.arguments["path"]},
            requester_employee_id=actor.employee_id,
            now=now,
        )
        plan_id = f"plan_{uuid.uuid4().hex[:24]}"
        plan_row = Plan(
            plan_id=plan_id,
            company_id=company_id,
            request_id=req_reg.request.id,
            revision=1,
            input_revision=1,
            plan_hash=payload_hash(
                {"plan_id": plan_id, "path": plan.arguments["path"]}
            ),
            canonical_plan={"steps": ["write_step"]},
            requester_principal_id=actor.principal_id,
            requester_employee_id=actor.employee_id,
            owner_principal_id=actor.principal_id,
            owner_employee_id=actor.employee_id,
            budget_max_steps=1,
            budget_max_calls=1,
            budget_max_runtime_seconds=300,
            step_count=1,
            revision_state="active",
            status="awaiting_confirmation",
            activated_at=now,
            created_at=now,
            updated_at=now,
        )
        db.add(plan_row)
        db.flush()
        step_row = PlanStep(
            plan_row_id=plan_row.id,
            company_id=company_id,
            request_id=req_reg.request.id,
            plan_id=plan_row.plan_id,
            revision=1,
            step_id="write_step",
            step_order=0,
            action_id="files_mkdir",
            call_role="primary_write",
            service_id=svc.id,
            capability_id=cap.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            depends_on=[],
            resource_scope=plan.resource_scope,
            argument_template={"path": plan.arguments["path"]},
            allowed_input_fields=[],
            allowed_output_fields=[],
            completion_condition={"type": "verified"},
            estimated_calls=1,
            estimated_cost_units=Decimal("0"),
            timeout_seconds=300,
            created_at=now,
        )
        db.add(step_row)
        db.flush()
        binding = PlanStepTask(
            company_id=company_id,
            request_id=req_reg.request.id,
            plan_row_id=plan_row.id,
            plan_id=plan_row.plan_id,
            revision=1,
            step_row_id=step_row.id,
            step_id="write_step",
            task_id=task.task_id,
            call_role="primary_write",
            binding_status="active",
            bound_at=now,
            created_at=now,
            updated_at=now,
        )
        db.add(binding)
        db.commit()
        db.refresh(binding)
        db.expunge(binding)
        return binding


def _create_standalone_write_task(
    engine,
    *,
    write_world,
    plan: connector.WriteCallPlan,
    now: datetime,
    confirm: bool = False,
    sentinel: str | None = None,
) -> Task:
    config = connector.B2ConnectorConfig()
    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        task, _effective, created = connector.open_write_task(
            db, actor=actor, plan=plan, config=config, now=now
        )
        assert created is True
        if sentinel is not None:
            task.result = {**dict(task.result or {}), "sentinel": sentinel}
        conf_id = (task.confirmation_ref or {}).get("confirmation_id")
        task_id = task.task_id
        db.commit()
    if confirm and conf_id:
        _confirm_on_trusted_page(
            engine, task_id, conf_id, employee_id=write_world.employee_id
        )
    return _task(engine, task_id)


def test_handoff_rejects_idempotently_returned_existing_task_simulated(
    write_world, engine, monkeypatch
):
    """方向 1（模拟）：count 后 submit_task 直接返回既有待确认独立任务 → 接力拒绝且无副作用。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/handoff-sim-race")
    existing = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan,
        now=now,
        confirm=True,
        sentinel="standalone-approved-keep-me",
    )
    assert existing.state == "awaiting_confirmation"
    _assert_confirmation_unconsumed(engine, existing.task_id)
    original_result = copy.deepcopy(existing.result)
    original_grant_id = existing.grant_id
    original_conf_ref = copy.deepcopy(existing.confirmation_ref)
    assert original_conf_ref is None

    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == existing.task_id)
        ),
    )

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector._open_write_task_impl(  # noqa: SLF001
                db,
                actor=actor,
                plan=plan,
                config=config,
                now=now,
                reuse_existing=False,
            )
        assert excinfo.value.code == "task_create_conflict"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    after = _task(engine, existing.task_id)
    assert after.state == "awaiting_confirmation"
    assert after.result == original_result
    assert type(after.result) is type(original_result)
    assert after.grant_id == original_grant_id
    assert after.confirmation_ref is None
    assert after.confirmation_ref == original_conf_ref
    assert type(after.confirmation_ref) is type(original_conf_ref)
    _assert_confirmation_unconsumed(engine, existing.task_id)
    assert [t.task_id for t in _all_tasks(engine)] == [existing.task_id]
    assert _gate_events(engine) == []
    with Session(engine) as db:
        assert list(db.scalars(select(PlanStepTask))) == []


def test_handoff_rejects_real_submit_task_idempotency_race(
    write_world, engine, monkeypatch
):
    """方向 1（真实 submit_task）：count 与 submit 之间独立请求抢先提交同 key → 接力拒绝且不改 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/handoff-real-race")
    expected_idem = f"idem_nc_w_{plan.content_digest[:44]}_1"
    assert plan.idempotency_key == expected_idem
    assert plan.payload_hash == payload_hash(plan.execution_payload)

    real_count = connector._call_attempt_count  # noqa: SLF001
    raced_task_id: list[str] = []
    original_result: list[dict[str, Any]] = []
    race_triggered = False

    def count_then_race(session, *, actor, plan):
        nonlocal race_triggered
        count = real_count(session, actor=actor, plan=plan)
        if not race_triggered:
            race_triggered = True
            raced = _create_standalone_write_task(
                engine,
                write_world=write_world,
                plan=plan,
                now=now,
                confirm=True,
                sentinel="raced-standalone-keep-me",
            )
            raced_task_id.append(raced.task_id)
            original_result.append(dict(raced.result or {}))
        return count

    monkeypatch.setattr(connector, "_call_attempt_count", count_then_race)

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector._open_write_task_impl(  # noqa: SLF001
                db,
                actor=actor,
                plan=plan,
                config=config,
                now=now,
                reuse_existing=False,
            )
        assert excinfo.value.code == "task_create_conflict"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    assert len(raced_task_id) == 1
    after = _task(engine, raced_task_id[0])
    assert after.state == "awaiting_confirmation"
    assert after.idempotency_key == expected_idem
    assert after.result == original_result[0]
    _assert_confirmation_unconsumed(engine, raced_task_id[0])
    assert [t.task_id for t in _all_tasks(engine)] == raced_task_id
    with Session(engine) as db:
        assert list(db.scalars(select(PlanStepTask))) == []


def test_standalone_rejects_idempotently_returned_plan_bound_task_simulated(
    write_world, engine, monkeypatch
):
    """方向 2（模拟）：count 后 submit_task 直接返回已绑定计划任务 → 独立路径拒绝且不改 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/standalone-sim-race")
    bound_task = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan,
        now=now,
        confirm=False,
        sentinel="plan-bound-keep-me",
    )
    _bind_task_to_plan(
        engine, write_world=write_world, task=bound_task, plan=plan, now=now
    )
    original_result = dict(bound_task.result or {})

    monkeypatch.setattr(connector, "_latest_call_task", lambda *a, **kw: None)
    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == bound_task.task_id)
        ),
    )

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector.open_write_task(
                db, actor=actor, plan=plan, config=config, now=now
            )
        assert excinfo.value.code == "handoff_task_bound"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    after = _task(engine, bound_task.task_id)
    assert after.state == "awaiting_confirmation"
    assert after.result == original_result
    assert [t.task_id for t in _all_tasks(engine)] == [bound_task.task_id]
    assert _gate_events(engine) == []


def test_standalone_rejects_real_submit_task_race_with_plan_bound_task(
    write_world, engine, monkeypatch
):
    """方向 2（真实 submit_task）：count 与 submit 之间计划任务抢先提交同 key → 独立路径拒绝且不改 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/standalone-real-race")

    real_count = connector._call_attempt_count  # noqa: SLF001
    raced_task_id: list[str] = []
    original_result: list[dict[str, Any]] = []
    race_triggered = False

    def count_then_bind_plan(session, *, actor, plan):
        nonlocal race_triggered
        count = real_count(session, actor=actor, plan=plan)
        if not race_triggered:
            race_triggered = True
            bound = _create_standalone_write_task(
                engine,
                write_world=write_world,
                plan=plan,
                now=now,
                confirm=True,
                sentinel="raced-plan-bound-keep-me",
            )
            _bind_task_to_plan(
                engine, write_world=write_world, task=bound, plan=plan, now=now
            )
            raced_task_id.append(bound.task_id)
            original_result.append(dict(bound.result or {}))
        return count

    monkeypatch.setattr(connector, "_call_attempt_count", count_then_bind_plan)

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector.open_write_task(
                db, actor=actor, plan=plan, config=config, now=now
            )
        assert excinfo.value.code == "handoff_task_bound"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    assert len(raced_task_id) == 1
    after = _task(engine, raced_task_id[0])
    assert after.state == "awaiting_confirmation"
    assert after.result == original_result[0]
    _assert_confirmation_unconsumed(engine, raced_task_id[0])
    assert [t.task_id for t in _all_tasks(engine)] == raced_task_id


def test_standalone_rejects_even_terminal_plan_bound_task_from_submit_task(
    write_world, engine, monkeypatch
):
    """独立路径若被 submit_task 幂等返回终态计划任务，同样拒绝且不覆盖 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/standalone-terminal-plan")
    bound_task = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan,
        now=now,
        confirm=False,
        sentinel="terminal-plan-keep-me",
    )
    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        task_row = db.scalar(
            select(Task).where(Task.task_id == bound_task.task_id)
        )
        assert task_row is not None
        gate = connector._gate_for_task(  # noqa: SLF001
            db,
            task=task_row,
            actor=actor,
            now=now,
            base_url=None,
            mint=True,
        )
        assert gate is not None
        conf_id = gate.confirmation_id
        assert isinstance(conf_id, str) and conf_id
        denied = reject_confirmation(
            db,
            task_id=bound_task.task_id,
            actor=actor,
            confirmation_id=conf_id,
            reason="synthetic_terminal_plan",
            now=now,
        )
        assert denied.state == "denied"
        db.commit()
    _bind_task_to_plan(
        engine, write_world=write_world, task=bound_task, plan=plan, now=now
    )
    original_result = dict(_task(engine, bound_task.task_id).result or {})

    monkeypatch.setattr(connector, "_latest_call_task", lambda *a, **kw: None)
    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == bound_task.task_id)
        ),
    )

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector.open_write_task(
                db, actor=actor, plan=plan, config=config, now=now
            )
        assert excinfo.value.code == "handoff_task_bound"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    after = _task(engine, bound_task.task_id)
    assert after.state == "denied"
    assert after.result == original_result


def test_standalone_idempotent_non_plan_return_preserves_existing_result(
    write_world, engine, monkeypatch
):
    """独立路径被幂等返回合规非计划任务时，返回 created=False 且不覆盖其 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/standalone-preserve-result")
    existing = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan,
        now=now,
        confirm=False,
        sentinel="must-not-be-overwritten",
    )
    with Session(engine) as db:
        row = db.scalar(select(Task).where(Task.task_id == existing.task_id))
        assert row is not None
        row.result = {
            **dict(row.result or {}),
            "evidence_ref": "evidence:original:keep",
            "result_ref": "result_original_keep",
        }
        db.commit()
    original_result = dict(_task(engine, existing.task_id).result or {})

    monkeypatch.setattr(connector, "_latest_call_task", lambda *a, **kw: None)
    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == existing.task_id)
        ),
    )

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        returned, returned_plan, created = connector.open_write_task(
            db, actor=actor, plan=plan, config=config, now=now
        )
        assert created is False
        assert returned.task_id == existing.task_id
        assert returned_plan.payload_hash == existing.payload_hash
        assert returned.result == original_result
        assert _pending_listener_count(db) == listeners_before
        db.commit()

    after = _task(engine, existing.task_id)
    assert after.result == original_result
    assert after.result["sentinel"] == "must-not-be-overwritten"
    assert after.result["evidence_ref"] == "evidence:original:keep"
    assert after.result["result_ref"] == "result_original_keep"


def test_standalone_rejects_mismatched_existing_task_from_submit_task(
    write_world, engine, monkeypatch
):
    """独立路径若被 submit_task 返回不同调用的既有任务，拒绝且不覆盖 result。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan_a = _make_plan("/p4-3/call-a")
    plan_b = _make_plan("/p4-3/call-b")
    other = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan_b,
        now=now,
        confirm=False,
        sentinel="other-call-keep-me",
    )
    original_result = dict(other.result or {})

    monkeypatch.setattr(connector, "_latest_call_task", lambda *a, **kw: None)
    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == other.task_id)
        ),
    )

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector.open_write_task(
                db, actor=actor, plan=plan_a, config=config, now=now
            )
        assert excinfo.value.code == "payload_hash_mismatch"
        db.rollback()

    after = _task(engine, other.task_id)
    assert after.result == original_result


@pytest.mark.anyio
async def test_execute_write_call_rejects_plan_bound_race_without_forwarding(
    write_world, engine, monkeypatch
):
    """execute_write_call 遇到并发返回计划任务时拒写、不转发、无额外门禁事件。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/exec-write-race")
    bound_task = _create_standalone_write_task(
        engine,
        write_world=write_world,
        plan=plan,
        now=now,
        confirm=True,
        sentinel="exec-race-plan-keep-me",
    )
    _bind_task_to_plan(
        engine, write_world=write_world, task=bound_task, plan=plan, now=now
    )
    original_result = dict(bound_task.result or {})
    with Session(engine) as db:
        outbox_before = len(list(db.scalars(select(OutboxEvent))))

    monkeypatch.setattr(connector, "_latest_call_task", lambda *a, **kw: None)
    monkeypatch.setattr(connector, "_call_attempt_count", lambda *a, **kw: 0)
    monkeypatch.setattr(
        connector,
        "submit_task",
        lambda session, **kw: session.scalar(
            select(Task).where(Task.task_id == bound_task.task_id)
        ),
    )

    forwarded = False

    async def forward():
        nonlocal forwarded
        forwarded = True
        raise AssertionError("upstream forward must never run")

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )

    with pytest.raises(connector.ConnectorRejected) as excinfo:
        await connector.execute_write_call(
            actor=actor,
            capability=plan.capability,
            tool_name=plan.tool_name,
            arguments=plan.arguments,
            config=config,
            forward=forward,
            session_factory=lambda: Session(engine),
            now=now,
        )
    assert excinfo.value.code == "handoff_task_bound"
    assert forwarded is False
    after = _task(engine, bound_task.task_id)
    assert after.state == "awaiting_confirmation"
    assert after.result == original_result
    _assert_confirmation_unconsumed(engine, bound_task.task_id)
    with Session(engine) as db:
        assert len(list(db.scalars(select(OutboxEvent)))) == outbox_before


def test_new_task_creation_works_and_removes_listener(
    write_world, engine, monkeypatch
):
    """正常新建路径精确识别本次新建 Task，写入边界元数据并在返回及异常时移除监听器。"""
    now = datetime.now(UTC)
    config = connector.B2ConnectorConfig()
    plan = _make_plan("/p4-3/normal-new-task")

    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        task, effective, created = connector._open_write_task_impl(  # noqa: SLF001
            db,
            actor=actor,
            plan=plan,
            config=config,
            now=now,
            reuse_existing=False,
        )
        assert created is True
        assert effective.idempotency_key == plan.idempotency_key
        assert task.result["boundary"] == connector.B2_BOUNDARY
        assert task.result["evidence_ref"] == effective.evidence_ref
        assert task.result["result_ref"] == effective.result_ref
        assert _pending_listener_count(db) == listeners_before
        db.rollback()

    def _boom(_session, **_kw):
        raise IntegrityError("INSERT", {}, Exception("synthetic conflict"))

    monkeypatch.setattr(connector, "submit_task", _boom)
    with Session(engine) as db:
        actor = resolve_employee_principal(
            db, employee_id=write_world.employee_id
        )
        listeners_before = _pending_listener_count(db)
        with pytest.raises(connector.ConnectorRejected) as excinfo:
            connector._open_write_task_impl(  # noqa: SLF001
                db,
                actor=actor,
                plan=plan,
                config=config,
                now=now,
                reuse_existing=False,
            )
        assert excinfo.value.code == "task_create_conflict"
        assert _pending_listener_count(db) == listeners_before
        db.rollback()
    assert _all_tasks(engine) == []
