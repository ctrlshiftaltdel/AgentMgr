"""Real-DB tests for Hub decision ``HubRequest`` lock ordering and terminal protection (Issue #194 / P3-2).

Verifies:
* Task decision POST acquires locks in strict DAG order:
  ``HubRequest (ORDER BY id ASC) -> BusinessOperation -> AuthorizationSource -> Task -> TaskConfirmation``
  and never acquires or re-queries ``HubRequest`` after locking ``Task``;
* Zero deadlock against ``app/plans/clarifications.py`` lock order
  (``HubRequest -> BusinessOperation -> AuthorizationSource -> Task``),
  including concurrent old-question replay;
* Concurrent link mutation between pre-read and lock fails closed inside the
  savepoint with ``409 task_state_revision_conflict``;
* ``_finalize_operation_and_requests`` only updates locked, same-company,
  still-associated requests and never resurrects or overwrites terminal
  request statuses (``completed``, ``failed``, ``cancelled``).
"""

from __future__ import annotations

import re
import threading
import time
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.plans.clarifications import (
    ClarificationError,
    answer_clarification_question,
    create_clarification_question,
)
from app.plans.models import BusinessOperation, HubRequest
from app.plans.service import (
    claim_operation_writer,
    register_or_get_request,
    register_or_resolve_business_operation,
)
import app.security.decisions.service as decision_service_mod
from app.security.decisions.service import _finalize_operation_and_requests
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import record_approval, submit_task
from app.tests.api.test_p3_2_hub_decisions_flow import (
    HUB_BASE,
    HUB_ORIGIN,
    _FakeClock,
    _extract_input,
    _hub_app,
    _login,
    _schema,  # noqa: F401
    _seed,
    _submit_v2_approved_task,
    engine,  # noqa: F401
    session,  # noqa: F401
)
from app.tests.governance.helpers import scope as gov_scope
from app.tests.tasks.helpers import goal as task_goal

_TRACKED_TABLES = (
    "requests",
    "business_operations",
    "hub_tokens",
    "tasks",
    "task_confirmations",
)
_SELECT_TABLE_RE = re.compile(
    r"\bfrom\s+(requests|business_operations|hub_tokens|tasks|task_confirmations)\b"
)
_UPDATE_TABLE_RE = re.compile(
    r"^update\s+(requests|business_operations|hub_tokens|tasks|task_confirmations)\b"
)


def _submit_v2_token_task(
    sess: Session,
    world: dict[str, Any],
    *,
    key: str,
    now_dt: Any,
    claim_writer: bool = True,
) -> tuple[HubRequest, BusinessOperation, Task, TaskConfirmation]:
    req_p = resolve_employee_principal(sess, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(sess, employee_id=world["app_emp"].id)
    hub_tok = issue_token(
        sess,
        principal=Principal(
            employee_id=world["org"].admin.id,
            company_id=world["org"].company.id,
        ),
        employee_id=world["req_emp"].id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    req = register_or_get_request(
        sess,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key=f"idem_lock_req_{key}",
        normalized_input={"action": "execute", "target": key},
        now=now_dt,
    ).request
    op = register_or_resolve_business_operation(
        sess,
        company_id=world["org"].company.id,
        service_id=world["service_id"],
        business_domain="finance",
        action="execute",
        business_content={"target": key},
        natural_id=f"nat-lock-{key}",
        first_request_id=req.id,
        now=now_dt,
    ).operation
    task = submit_task(
        sess,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key=f"idem_lock_task_{key}",
        goal=task_goal(summary=f"P3-2 锁序任务 {key}"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={
            "tool": "internal_execute",
            "operation": "execute",
            "arguments": {"target": key},
        },
        sla={"confirmation_channel": "web"},
        auth_source={
            "source_kind": "hub_token",
            "company_id": world["org"].company.id,
            "employee_id": world["req_emp"].id,
            "token_id": hub_tok.token_id,
            "audience": "hub",
            "scopes": ["hub.read", "hub.write"],
        },
        now=now_dt,
    )
    if claim_writer:
        claim_operation_writer(
            sess,
            company_id=world["org"].company.id,
            operation_id=op.id,
            task_id=task.task_id,
            call_role="primary_write",
            request_id=req.id,
            now=now_dt,
        )
    task = record_approval(
        sess,
        task_id=task.task_id,
        actor=app_p,
        decision="approve",
        ttl_seconds=3600,
        now=now_dt,
    )
    assert task.state == "awaiting_confirmation"
    conf = sess.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.status == "pending",
        )
        .order_by(TaskConfirmation.id)
    )
    assert conf is not None
    sess.commit()
    return req, op, task, conf


def test_task_decision_post_locks_request_before_operation_auth_and_task(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    req, _op, task, conf = _submit_v2_token_task(
        session, world, key="order_1", now_dt=clock.dt()
    )

    events: list[tuple[str, str, str]] = []
    lock = threading.Lock()

    def _on_sql(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _params: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        norm = " ".join(statement.lower().split())
        if norm.startswith("update "):
            m_upd = _UPDATE_TABLE_RE.match(norm)
            if m_upd is not None:
                with lock:
                    events.append(("update", m_upd.group(1), norm))
        elif norm.startswith("select "):
            m_sel = _SELECT_TABLE_RE.search(norm)
            if m_sel is not None:
                kind = "for_update" if " for update" in norm else "select"
                with lock:
                    events.append((kind, m_sel.group(1), norm))

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        _login(
            client,
            code="code_req",
            task_id=task.task_id,
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        events.clear()
        event.listen(engine, "before_cursor_execute", _on_sql)
        try:
            resp = client.post(
                f"/decisions/tasks/{task.task_id}/confirm",
                headers={"Origin": HUB_ORIGIN},
                data={
                    "csrf_token": csrf,
                    "confirmation_id": conf.confirmation_id,
                    "expected_revision": rev,
                    "payload_hash": phash,
                },
            )
        finally:
            event.remove(engine, "before_cursor_execute", _on_sql)

    assert resp.status_code == 303, (resp.status_code, resp.headers, resp.text)

    first_for_update: dict[str, int] = {}
    for idx, (kind, table, _norm) in enumerate(events):
        if kind == "for_update" and table not in first_for_update:
            first_for_update[table] = idx

    for table in _TRACKED_TABLES:
        assert table in first_for_update, f"missing FOR UPDATE on {table}: {events}"

    assert (
        first_for_update["requests"]
        < first_for_update["business_operations"]
        < first_for_update["hub_tokens"]
        < first_for_update["tasks"]
        < first_for_update["task_confirmations"]
    ), f"unexpected lock order: {first_for_update} / {[(k, t) for k, t, _ in events]}"

    req_lock_sqls = [
        norm for kind, table, norm in events if kind == "for_update" and table == "requests"
    ]
    assert len(req_lock_sqls) == 1
    assert "order by requests.id asc" in req_lock_sqls[0]

    task_lock_idx = first_for_update["tasks"]
    post_task_req_queries = [
        (idx, kind, table)
        for idx, (kind, table, _norm) in enumerate(events)
        if idx > task_lock_idx and table == "requests" and kind in {"select", "for_update"}
    ]
    assert not post_task_req_queries, (
        f"unexpected HubRequest read/lock after Task lock: {post_task_req_queries}"
    )

    session.expire_all()
    reloaded_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    reloaded_req = session.get(HubRequest, req.id)
    assert reloaded_task is not None and reloaded_task.state == "queued"
    assert reloaded_req is not None and reloaded_req.status == "in_progress"


def test_task_decision_post_no_deadlock_against_clarification_request_lock(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    req, op, task, conf = _submit_v2_token_task(
        session, world, key="no_deadlock_1", now_dt=clock.dt()
    )

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        _login(
            client,
            code="code_req",
            task_id=task.task_id,
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        req_lock_attempted = threading.Event()
        result: dict[str, Any] = {}
        errors: list[BaseException] = []

        def _on_sql(
            _conn: Any,
            _cursor: Any,
            statement: str,
            _params: Any,
            _context: Any,
            _executemany: bool,
        ) -> None:
            norm = " ".join(statement.lower().split())
            if norm.startswith("select ") and " for update" in norm:
                m_sel = _SELECT_TABLE_RE.search(norm)
                if m_sel is not None and m_sel.group(1) == "requests":
                    req_lock_attempted.set()

        def _run_confirm() -> None:
            try:
                resp = client.post(
                    f"/decisions/tasks/{task.task_id}/confirm",
                    headers={"Origin": HUB_ORIGIN},
                    data={
                        "csrf_token": csrf,
                        "confirmation_id": conf.confirmation_id,
                        "expected_revision": rev,
                        "payload_hash": phash,
                    },
                )
                result["status"] = resp.status_code
                result["reason"] = resp.headers.get("x-decision-reason")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with Session(engine) as holder:
            # Mirror clarifications.py::_lock_request_then_task locking HubRequest first.
            holder_req = holder.scalar(
                select(HubRequest)
                .where(HubRequest.id == req.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            assert holder_req is not None

            event.listen(engine, "before_cursor_execute", _on_sql)
            t_confirm = threading.Thread(target=_run_confirm)
            t_confirm.start()
            try:
                assert req_lock_attempted.wait(timeout=5.0), (
                    "confirm thread never attempted HubRequest FOR UPDATE"
                )
                # Wait briefly until PostgreSQL shows the confirm thread waiting on a lock.
                deadline = time.monotonic() + 3.0
                blocked = False
                while time.monotonic() < deadline:
                    with Session(engine) as probe:
                        waiting_count = probe.execute(
                            text("SELECT count(*) FROM pg_locks WHERE NOT granted")
                        ).scalar_one()
                    if waiting_count > 0:
                        blocked = True
                        break
                    time.sleep(0.02)
                assert blocked, "confirm thread did not block on HubRequest lock"

                # While confirm is blocked on HubRequest, holder MUST acquire
                # BusinessOperation and Task locks immediately without deadlock.
                holder.execute(
                    text(
                        "SELECT id FROM business_operations "
                        "WHERE id = :op_id FOR UPDATE NOWAIT"
                    ),
                    {"op_id": op.id},
                ).scalar_one()
                holder.execute(
                    text(
                        "SELECT task_id FROM tasks "
                        "WHERE task_id = :task_id FOR UPDATE NOWAIT"
                    ),
                    {"task_id": task.task_id},
                ).scalar_one()
            finally:
                holder.commit()
                event.remove(engine, "before_cursor_execute", _on_sql)

            t_confirm.join(timeout=10.0)
            assert not t_confirm.is_alive()
            assert not errors, f"confirm thread raised: {errors!r}"
            assert result.get("status") == 303, result

    session.expire_all()
    reloaded_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    reloaded_req = session.get(HubRequest, req.id)
    assert reloaded_task is not None and reloaded_task.state == "queued"
    assert reloaded_req is not None and reloaded_req.status == "in_progress"


def test_concurrent_confirm_and_old_question_replay_do_not_deadlock(
    engine: Engine, session: Session
) -> None:
    from app.governance.models import GovernanceDecisionRecord

    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)

    req = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key="idem_old_q_replay_1",
        normalized_input={"action": "execute", "target": "old_q"},
        now=now_dt,
    ).request
    op = register_or_resolve_business_operation(
        session,
        company_id=world["org"].company.id,
        service_id=world["service_id"],
        business_domain="finance",
        action="execute",
        business_content={"target": "old_q"},
        natural_id="nat-old-q-replay",
        first_request_id=req.id,
        now=now_dt,
    ).operation
    task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_t_old_q_replay",
        goal=task_goal(summary="旧问题重放并发测试", required_inputs=["cost_center"]),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        provided_inputs=["cost_center"],
        payload={"tool": "internal_execute", "arguments": {"target": "old_q"}},
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    task.state = "awaiting_clarification"
    task.decision_type = "needs_clarification"
    task.workflow_instance_id = None
    task.result = {
        **dict(task.result or {}),
        "inputs_satisfied": False,
        "missing_inputs": ["cost_center"],
    }
    rec = session.scalar(
        select(GovernanceDecisionRecord).where(
            GovernanceDecisionRecord.decision_id == task.decision_id
        )
    )
    assert rec is not None
    rec.decision_type = "needs_clarification"
    claim_operation_writer(
        session,
        company_id=world["org"].company.id,
        operation_id=op.id,
        task_id=task.task_id,
        call_role="primary_write",
        request_id=req.id,
        now=now_dt,
    )
    q = create_clarification_question(
        session,
        actor=req_p,
        request_id=req.request_id,
        scope="task",
        task_id=task.task_id,
        prompt="请补充成本中心",
        field_schema={
            "cost_center": {"label": "成本中心", "type": "string", "required": True}
        },
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        now=now_dt,
    )
    # Answer the question once so task advances to awaiting_approval -> awaiting_confirmation.
    ans = answer_clarification_question(
        session,
        question_id=q.question_id,
        actor=req_p,
        answers={"cost_center": "CC-LOCK-01"},
        channel="web",
        expected_channel_identity_ref=world["req_ref"],
        now=now_dt + timedelta(seconds=1),
    )
    assert ans.task is not None and ans.task.state == "awaiting_approval"
    task = record_approval(
        session,
        task_id=task.task_id,
        actor=app_p,
        decision="approve",
        ttl_seconds=3600,
        now=now_dt + timedelta(seconds=2),
    )
    assert task.state == "awaiting_confirmation"
    conf = session.scalar(
        select(TaskConfirmation)
        .where(
            TaskConfirmation.task_id == task.task_id,
            TaskConfirmation.status == "pending",
        )
        .order_by(TaskConfirmation.id)
    )
    assert conf is not None
    session.commit()
    clock.advance(5)

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        _login(
            client,
            code="code_req",
            task_id=task.task_id,
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        barrier = threading.Barrier(2)
        confirm_res: dict[str, Any] = {}
        replay_res: dict[str, Any] = {}
        errors: list[BaseException] = []

        def _do_confirm() -> None:
            try:
                barrier.wait(timeout=5)
                r = client.post(
                    f"/decisions/tasks/{task.task_id}/confirm",
                    headers={"Origin": HUB_ORIGIN},
                    data={
                        "csrf_token": csrf,
                        "confirmation_id": conf.confirmation_id,
                        "expected_revision": rev,
                        "payload_hash": phash,
                    },
                )
                confirm_res["status"] = r.status_code
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def _do_replay() -> None:
            try:
                with Session(engine) as s2:
                    actor = resolve_employee_principal(
                        s2, employee_id=world["req_emp"].id
                    )
                    barrier.wait(timeout=5)
                    try:
                        answer_clarification_question(
                            s2,
                            question_id=q.question_id,
                            actor=actor,
                            answers={"cost_center": "CC-LOCK-01"},
                            channel="web",
                            expected_channel_identity_ref=world["req_ref"],
                            now=now_dt + timedelta(seconds=5),
                        )
                        replay_res["reason"] = "unexpected_success"
                    except ClarificationError as exc:
                        replay_res["reason"] = exc.reason_code
                    finally:
                        s2.rollback()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t1 = threading.Thread(target=_do_confirm)
        t2 = threading.Thread(target=_do_replay)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert not t1.is_alive() and not t2.is_alive()
        assert not errors, f"concurrent confirm/replay raised: {errors!r}"
        assert confirm_res.get("status") == 303, confirm_res
        assert replay_res.get("reason") == "replay_detected", replay_res


def test_lock_task_for_decision_fails_closed_when_request_link_changes_concurrently(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req, op, task, conf = _submit_v2_token_task(
        session, world, key="link_race_1", now_dt=now_dt, claim_writer=False
    )

    real_lock_auth = decision_service_mod.lock_auth_source_row
    injected = {"done": False}
    events: list[tuple[str, str]] = []
    ev_lock = threading.Lock()

    def _inject_concurrent_link(sess: Session, auth_source: Any) -> Any:
        if not injected["done"]:
            injected["done"] = True
            with Session(engine) as other:
                claim_operation_writer(
                    other,
                    company_id=world["org"].company.id,
                    operation_id=op.id,
                    task_id=task.task_id,
                    call_role="primary_write",
                    request_id=req.id,
                    now=now_dt,
                )
                other.commit()
        return real_lock_auth(sess, auth_source)

    def _on_sql(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _params: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        norm = " ".join(statement.lower().split())
        if norm.startswith("update "):
            m_upd = _UPDATE_TABLE_RE.match(norm)
            if m_upd is not None:
                with ev_lock:
                    events.append(("update", m_upd.group(1)))
        elif norm.startswith("select "):
            m_sel = _SELECT_TABLE_RE.search(norm)
            if m_sel is not None and " for update" in norm:
                with ev_lock:
                    events.append(("for_update", m_sel.group(1)))

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        _login(
            client,
            code="code_req",
            task_id=task.task_id,
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        monkeypatch.setattr(
            decision_service_mod, "lock_auth_source_row", _inject_concurrent_link
        )
        events.clear()
        event.listen(engine, "before_cursor_execute", _on_sql)
        try:
            resp = client.post(
                f"/decisions/tasks/{task.task_id}/confirm",
                headers={"Origin": HUB_ORIGIN},
                data={
                    "csrf_token": csrf,
                    "confirmation_id": conf.confirmation_id,
                    "expected_revision": rev,
                    "payload_hash": phash,
                },
            )
        finally:
            event.remove(engine, "before_cursor_execute", _on_sql)

    assert injected["done"] is True
    assert resp.status_code == 409, (resp.status_code, resp.headers, resp.text)
    assert resp.headers.get("x-decision-reason") == "task_state_revision_conflict"

    task_lock_positions = [
        idx for idx, (kind, tbl) in enumerate(events) if kind == "for_update" and tbl == "tasks"
    ]
    assert task_lock_positions
    first_task_lock = task_lock_positions[0]
    req_writes_after_task = [
        (idx, kind, tbl)
        for idx, (kind, tbl) in enumerate(events)
        if idx > first_task_lock and tbl == "requests"
    ]
    assert not req_writes_after_task, (
        f"must not acquire HubRequest lock/write while holding Task lock: {req_writes_after_task}"
    )

    session.expire_all()
    reloaded_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    reloaded_req = session.get(HubRequest, req.id)
    assert reloaded_task is not None and reloaded_task.state == "awaiting_confirmation"
    assert reloaded_req is not None and reloaded_req.status == "accepted"


@pytest.mark.parametrize("terminal_status", ["completed", "failed", "cancelled"])
def test_finalize_does_not_resurrect_terminal_request_on_confirm_reject_and_reissue(
    engine: Engine, session: Session, terminal_status: str
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    stale_ts = now_dt - timedelta(hours=2)

    # 1. Confirm -> queued (would normally set in_progress)
    req_c, task_c, conf_c = _submit_v2_approved_task(
        session, world, key=f"term_c_{terminal_status}", now_dt=now_dt
    )
    req_c.status = terminal_status
    req_c.updated_at = stale_ts

    # 2. Reject-confirm -> denied (would normally set failed)
    req_j, task_j, conf_j = _submit_v2_approved_task(
        session, world, key=f"term_j_{terminal_status}", now_dt=now_dt
    )
    req_j.status = terminal_status
    req_j.updated_at = stale_ts

    # 3. Reissue -> awaiting_confirmation (would normally set awaiting_input)
    req_r, task_r, conf_r = _submit_v2_approved_task(
        session, world, key=f"term_r_{terminal_status}", now_dt=now_dt
    )
    conf_r.issued_at = now_dt - timedelta(seconds=120)
    conf_r.expires_at = now_dt - timedelta(seconds=10)
    req_r.status = terminal_status
    req_r.updated_at = stale_ts
    session.commit()

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        # Confirm
        _login(
            client,
            code="code_req",
            task_id=task_c.task_id,
            confirmation_id=conf_c.confirmation_id,
        )
        pc = client.get(
            f"/decisions/tasks/{task_c.task_id}",
            params={"confirmation_id": conf_c.confirmation_id},
        )
        assert pc.status_code == 200
        rc = client.post(
            f"/decisions/tasks/{task_c.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": _extract_input(pc.text, "csrf_token", form_action="/confirm"),
                "confirmation_id": conf_c.confirmation_id,
                "expected_revision": _extract_input(pc.text, "expected_revision", form_action="/confirm"),
                "payload_hash": _extract_input(pc.text, "payload_hash", form_action="/confirm"),
            },
        )
        assert rc.status_code == 303

        # Reject confirm
        pj = client.get(
            f"/decisions/tasks/{task_j.task_id}",
            params={"confirmation_id": conf_j.confirmation_id},
        )
        assert pj.status_code == 200
        rj = client.post(
            f"/decisions/tasks/{task_j.task_id}/reject-confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": _extract_input(pj.text, "csrf_token", form_action="/reject-confirm"),
                "confirmation_id": conf_j.confirmation_id,
                "expected_revision": _extract_input(pj.text, "expected_revision", form_action="/reject-confirm"),
                "payload_hash": _extract_input(pj.text, "payload_hash", form_action="/reject-confirm"),
            },
        )
        assert rj.status_code == 303

        # Reissue
        pr = client.get(f"/decisions/tasks/{task_r.task_id}")
        assert pr.status_code == 200
        rr = client.post(
            f"/decisions/tasks/{task_r.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": _extract_input(pr.text, "csrf_token", form_action="/reissue"),
                "expected_revision": _extract_input(pr.text, "expected_revision", form_action="/reissue"),
                "payload_hash": _extract_input(pr.text, "payload_hash", form_action="/reissue"),
            },
        )
        assert rr.status_code == 303
        new_cid = parse_qs(urlsplit(rr.headers["location"]).query)["confirmation_id"][0]
        assert new_cid != conf_r.confirmation_id

    session.expire_all()
    for req_id in (req_c.id, req_j.id, req_r.id):
        reloaded = session.get(HubRequest, req_id)
        assert reloaded is not None
        assert reloaded.status == terminal_status
        assert reloaded.updated_at == stale_ts


def test_finalize_only_updates_locked_same_company_associated_requests(
    session: Session,
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req_linked, op, task, _conf = _submit_v2_token_task(
        session, world, key="scope_guard_1", now_dt=now_dt
    )
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    req_unlinked = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key="idem_unlinked_same_co",
        normalized_input={"action": "execute", "target": "unlinked"},
        now=now_dt,
    ).request
    other_co = session.scalar(select(Company).where(Company.name == "P32 Co B"))
    assert other_co is not None
    out_p = resolve_employee_principal(session, employee_id=world["out_emp"].id)
    req_other_co = register_or_get_request(
        session,
        company_id=other_co.id,
        requester_principal_id=out_p.principal_id,
        requester_employee_id=world["out_emp"].id,
        source="hub_rest",
        idempotency_key="idem_other_co_req",
        normalized_input={"action": "execute", "target": "other"},
        now=now_dt,
    ).request
    session.commit()

    # Pass an unlinked same-company request and a cross-company request in locked_requests;
    # only req_linked may be updated.
    locked_req_rows = session.scalars(
        select(HubRequest)
        .where(HubRequest.id.in_([req_linked.id, req_unlinked.id, req_other_co.id]))
        .order_by(HubRequest.id.asc())
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    locked_map = {row.id: row for row in locked_req_rows}

    # Task is in awaiting_confirmation (req_status -> "awaiting_input"); keep DB
    # state constraints intact without mutating task.state directly.
    _finalize_operation_and_requests(
        session,
        updated_task=task,
        active_op=op,
        locked_requests=locked_map,
        now_dt=now_dt + timedelta(seconds=30),
    )
    session.commit()

    session.expire_all()
    assert session.get(HubRequest, req_linked.id).status == "awaiting_input"  # type: ignore[union-attr]
    assert session.get(HubRequest, req_unlinked.id).status == "accepted"  # type: ignore[union-attr]
    assert session.get(HubRequest, req_other_co.id).status == "accepted"  # type: ignore[union-attr]

    # Empty locked_requests must not perform a fallback fetch/update on req_linked.
    req_row = session.get(HubRequest, req_linked.id)
    assert req_row is not None
    req_row.status = "accepted"
    session.commit()
    locked_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert locked_task is not None
    _finalize_operation_and_requests(
        session,
        updated_task=locked_task,
        active_op=op,
        locked_requests={},
        now_dt=now_dt + timedelta(seconds=60),
    )
    session.commit()
    session.expire_all()
    assert session.get(HubRequest, req_linked.id).status == "accepted"  # type: ignore[union-attr]
