"""P5-2 regression: the structured request lifecycle stays fully usable when
the optional natural-language analyzer is disabled (analyzer=None).

Both transports (REST /api/v1 and MCP hub.requests.*) run the real section
5.3 invoice governance chain -- clarification gate, archive preview / confirm
/ write / readback with StepOutput file_id, dual-gated finance draft
execution, independent finance readback, and persisted cancel with
task-level compensation.  Free-form text stays rejected with actionable
guidance and never persists a request.
"""

from __future__ import annotations

import os
from alembic import command
from collections.abc import Iterator
from contextlib import contextmanager
import json
import uuid
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

from app.api.hub_app import create_hub_app
from app.api.entry_security import load_entry_security_config
from app.api.hub_auth import HubActor, HubAuthorizationSource
from app.db.session import Session
from app.governance.principal import resolve_employee_principal
from app.plans.models import HubRequest
from app.tasks.models import TaskAttempt
from app.tasks.models import Task
from app.tests.conftest import reset_business_state
from app.tests.conftest import alembic_config
from app.tests.conftest import seed_permission_catalog_if_schema_present
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.tests.plans.p4_4_invoice_support import (
    INVOICE_ARCHIVE_DIR,
    dispatch_finance_step,
    execute_finance_step,
    finance_drafts,
    invoice_plan_body,
    run_archive_online_handoff,
    setup_invoice_world,
)


MCP_PROTOCOL_VERSION = "2025-06-18"


def mcp_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }


def _parse_mcp_json(res: Any) -> dict[str, Any]:
    if "text/event-stream" in res.headers.get("content-type", ""):
        data_lines = [
            line[len("data:") :].strip()
            for line in res.text.splitlines()
            if line.startswith("data:") and line[len("data:") :].strip()
        ]
        assert data_lines, res.text
        return json.loads(data_lines[-1])
    return res.json()


@pytest.fixture(autouse=True)
def _clean_hub_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("AJAIMGR_NEXTCLOUD_") or name == "AJAIMGR_INTERNAL_TOKEN":
            monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _hub_identity(session: Session, world: dict[str, Any]) -> tuple[str, HubActor]:
    org = world["org"]
    issued = issue_token(
        session,
        principal=Principal(
            employee_id=org.admin.id,
            company_id=org.company.id,
        ),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
        now=world["now"],
    )
    gov = resolve_employee_principal(
        session,
        employee_id=org.employee.id,
        identity_assurance="verified_signed_token",
        principal_type="person",
    )
    auth_src = HubAuthorizationSource(
        source_kind="hub_token",
        company_id=org.company.id,
        employee_id=org.employee.id,
        token_id=issued.token_id,
        audience="hub",
        scopes=tuple(issued.scopes),
        expires_at=issued.expires_at,
    )
    actor = HubActor(
        identity=Principal(employee_id=org.employee.id, company_id=org.company.id),
        governance=gov,
        auth_source=auth_src,
        request_id="hubreq_" + uuid.uuid4().hex[:16],
    )
    session.commit()
    return issued.plaintext_token, actor


@contextmanager
def _clients(
    session: Session, world: dict[str, Any]
) -> tuple[TestClient, TestClient, str]:
    token, http_actor = _hub_identity(session, world)
    engine = session.get_bind()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
        registry=world["finance_registry"],
        analyzer=None,
    )
    with TestClient(
        hub_app,
        base_url="http://127.0.0.1:8100",
        follow_redirects=False,
    ) as client:
        init_res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-hub-p5-2", "version": "1.0.0"},
                },
            },
            headers=mcp_headers(token),
        )
        assert init_res.status_code == 200, init_res.text
        init_payload = _parse_mcp_json(init_res)
        init_result = init_payload.get("result")
        assert init_result is not None, init_res.text[:2000]
        assert init_result["protocolVersion"] == MCP_PROTOCOL_VERSION
        yield client, client, token, http_actor


def _request_count(session: Session) -> int:
    return int(session.scalar(select(func.count(HubRequest.id))) or 0)


def _nl_error_code(payload: Any) -> None:
    assert isinstance(payload, dict)
    result = payload.get("result")
    if isinstance(result, dict) and result.get("isError") is True:
        message = str(result["content"][0]["text"])
        assert "free_text_rejected" in message
    elif "error" in payload:
        err = payload["error"]
        assert isinstance(err, dict)
        assert err.get("code") == "free_text_rejected"
        message = str(err.get("message", ""))
    else:
        raise AssertionError(payload)
    assert "hub_tool_name" in message
    assert "structured" in message


def _mcp_call(
    mcp: TestClient,
    token: str,
    call_id: int,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    res = mcp.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers=mcp_headers(token),
    )
    assert res.status_code == 200, res.text
    payload = _parse_mcp_json(res)
    result = payload.get("result")
    assert result is not None, payload
    assert result.get("isError") is not True, result
    return json.loads(result["content"][0]["text"])


def _rest_get_request(rest: TestClient, token: str, request_id: str) -> dict[str, Any]:
    res = rest.get(
        "/api/v1/requests/" + request_id,
        headers={"Authorization": "Bearer " + token},
    )
    assert res.status_code == 200, res.text
    return res.json()


def _submit_plan(
    session: Session,
    world: dict[str, Any],
    rest: TestClient,
    mcp: TestClient,
    token: str,
    idem: str,
    invoice_ref: str,
) -> dict[str, Any]:
    plan_body = invoice_plan_body(
        invoice_ref=invoice_ref,
        amount="128.50",
        directory=INVOICE_ARCHIVE_DIR,
    )
    rest_res = rest.post(
        "/api/v1/requests",
        json={"idempotency_key": idem, "plan": plan_body},
        headers={"Authorization": "Bearer " + token},
    )
    assert rest_res.status_code == 200, rest_res.text
    rest_view = rest_res.json()
    request_id = rest_view["request_id"]
    assert rest_view["status"] == "awaiting_input"
    assert rest_view["next"] == "provide_input"

    mcp_view = _mcp_call(
        mcp, token, 2, "hub.requests.get", {"request_id": request_id},
    )
    assert mcp_view["request_id"] == request_id
    assert mcp_view["status"] == "awaiting_input"
    session.expire_all()
    assert _request_count(session) == 1

    question = rest_view["pending_clarifications"][0]
    assert question["scope"] == "plan"
    assert question["allowed_fields"] == ["invoice_file"]
    return {
        "request_id": request_id,
        "answer_revision": int(question["plan_revision"]),
        "question_id": question["question_id"],
    }


def _active_plan_ctx(
    rest: TestClient, token: str, request_id: str
) -> dict[str, Any]:
    view = _rest_get_request(rest, token, request_id)
    assert view["revision_state"] == "active"
    return {"plan_id": view["plan_id"], "revision": view["revision"]}


def _provide_input(
    rest: TestClient,
    mcp: TestClient,
    token: str,
    ctx: dict[str, Any],
    invoice_ref: str,
    transport: str,
) -> None:
    answers = {"invoice_file": invoice_ref}
    if transport == "rest":
        res = rest.post(
            "/api/v1/requests/" + ctx["request_id"] + "/input",
            json={
                "question_id": ctx["question_id"],
                "plan_revision": ctx["answer_revision"],
                "answers": answers,
            },
            headers={"Authorization": "Bearer " + token},
        )
        assert res.status_code == 200, res.text
        view = res.json()
        assert view["scope"] == "plan"
        assert view["input_revision"] == ctx["answer_revision"] + 1
        verify_get = _mcp_call(
            mcp, token, 3, "hub.requests.get", {"request_id": ctx["request_id"]},
        )
    else:
        view = _mcp_call(
            mcp,
            token,
            3,
            "hub.requests.provide_input",
            {
                "request_id": ctx["request_id"],
                "question_id": ctx["question_id"],
                "plan_revision": ctx["answer_revision"],
                "answers": answers,
            },
        )
        verify_get = _rest_get_request(rest, token, ctx["request_id"])
    assert view["status"] == "in_progress"
    assert view["revision_state"] == "active"
    assert view["next"] == "get_request"
    assert view["pending_clarifications"] == []
    assert verify_get["status"] == "in_progress"
    assert verify_get["revision_state"] == "active"


def _run_archive_and_finance_via_rest(
    session: Session,
    world: dict[str, Any],
    dispatch_world: dict[str, Any],
    rest: TestClient,
    token: str,
    plan_ctx: dict[str, Any],
    request_id: str,
    invoice_ref: str,
) -> str:
    archive = run_archive_online_handoff(
        session,
        world,
        plan_ctx,
        {
            "archive_args": {"path": INVOICE_ARCHIVE_DIR},
            "read_args": {"path": INVOICE_ARCHIVE_DIR},
        },
    )
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    view = _rest_get_request(rest, token, request_id)
    steps = {entry["step_id"]: entry for entry in view["steps"]}
    write_outputs = steps["step_write"].get("outputs") or []
    assert write_outputs, "step_write must issue a user-visible StepOutput"
    assert set(write_outputs[0]["values"]) == {"file_id"}
    issued_file_id = str(write_outputs[0]["values"]["file_id"])
    assert issued_file_id
    assert steps["step_readback"]["status"] == "succeeded"

    draft_task = dispatch_finance_step(session, dispatch_world, plan_ctx, "step_draft")
    session.commit()
    exec_res = rest.post(
        "/api/v1/tasks/" + draft_task.task_id + "/execute",
        json={"expected_revision": draft_task.state_revision},
        headers={"Authorization": "Bearer " + token},
    )
    assert exec_res.status_code == 200, exec_res.text
    exec_view = exec_res.json()
    assert exec_view["state"] == "succeeded"
    payload = exec_view["result"]["adapter_output"]
    assert isinstance(payload, dict)
    assert payload["is_test_double"] is True
    assert payload["invoice_file_id"] == issued_file_id
    assert payload["invoice_ref"] == invoice_ref
    assert payload["amount"] == "128.50"

    draft_read = dispatch_finance_step(
        session, dispatch_world, plan_ctx, "step_draft_read", dual_gate=False
    )
    session.commit()
    read_exec = rest.post(
        "/api/v1/tasks/" + draft_read.task_id + "/execute",
        json={"expected_revision": draft_read.state_revision},
        headers={"Authorization": "Bearer " + token},
    )
    assert read_exec.status_code == 200, read_exec.text
    assert read_exec.json()["state"] == "succeeded"

    view = _rest_get_request(rest, token, request_id)
    steps = {entry["step_id"]: entry for entry in view["steps"]}
    assert all(step["status"] == "succeeded" for step in steps.values()), view
    drafts_after_read = finance_drafts(world)
    assert len(drafts_after_read) == 1
    assert drafts_after_read[0]["draft_id"] == payload["draft_id"]
    assert drafts_after_read[0]["invoice_file_id"] == issued_file_id
    assert drafts_after_read[0]["is_test_double"] is True
    return issued_file_id


def test_rest_disabled_model_structured_full_flow(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    with _clients(session, world) as (rest, mcp, token, http_actor):

        probe = rest.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "idem-disabled-rest-nl",
                "text": "报销这笔发票",
            },
            headers={"Authorization": "Bearer " + token},
        )
        assert probe.status_code == 422
        _nl_error_code(probe.json())
        session.expire_all()
        assert _request_count(session) == 0

        invoice_ref = "INV-P52-REST-" + os.urandom(4).hex().upper()
        ctx = _submit_plan(
            session, world, rest, mcp, token, "idem-disabled-rest-plan", invoice_ref
        )
        _provide_input(rest, mcp, token, ctx, invoice_ref, transport="rest")
        plan_ctx = _active_plan_ctx(rest, token, ctx["request_id"])
        _run_archive_and_finance_via_rest(
            session,
            world,
            {**world, "actor": http_actor},
            rest,
            token,
            plan_ctx,
            ctx["request_id"],
            invoice_ref,
        )

        cancel_res = rest.post(
            "/api/v1/requests/" + ctx["request_id"] + "/cancel",
            json={},
            headers={"Authorization": "Bearer " + token},
        )
        assert cancel_res.status_code == 200, cancel_res.text
        cancel_view = cancel_res.json()
        assert cancel_view["cancelled"] is False
        assert cancel_view["status"] == "completed"

        final_view = _rest_get_request(rest, token, ctx["request_id"])
        assert final_view["status"] == "completed"
        steps = {entry["step_id"]: entry for entry in final_view["steps"]}
        assert all(step["status"] == "succeeded" for step in steps.values()), final_view
        preserved_file_id = steps["step_write"]["outputs"][0]["values"]["file_id"]
        drafts = finance_drafts(world)
        assert len(drafts) == 1
        draft = drafts[0]
        assert draft["invoice_ref"] == invoice_ref
        assert draft["amount"] == "128.50"
        assert draft["currency"] == "CNY"
        assert draft["status"] == "draft_created"
        assert draft["is_test_double"] is True
        assert draft["invoice_file_id"] == preserved_file_id


def test_rest_disabled_model_active_cancel_preserves_archive(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    with _clients(session, world) as (rest, mcp, token, http_actor):
        invoice_ref = "INV-P52-RCXL-" + os.urandom(4).hex().upper()
        ctx = _submit_plan(
            session, world, rest, mcp, token, "idem-disabled-rest-cancel", invoice_ref
        )
        _provide_input(rest, mcp, token, ctx, invoice_ref, transport="rest")
        plan_ctx = _active_plan_ctx(rest, token, ctx["request_id"])

        archive = run_archive_online_handoff(
            session,
            world,
            plan_ctx,
            {
                "archive_args": {"path": INVOICE_ARCHIVE_DIR},
                "read_args": {"path": INVOICE_ARCHIVE_DIR},
            },
        )
        session.commit()
        assert archive["handoff"].status == "COMPLETED"
        archive_write_id = archive["write_task"].task_id

        draft_task = dispatch_finance_step(
            session, {**world, "actor": http_actor}, plan_ctx, "step_draft"
        )
        session.commit()
        assert draft_task.state == "queued"

        cancel_res = rest.post(
            "/api/v1/requests/" + ctx["request_id"] + "/cancel",
            json={},
            headers={"Authorization": "Bearer " + token},
        )
        assert cancel_res.status_code == 200, cancel_res.text
        cancel_view = cancel_res.json()
        assert cancel_view["cancelled"] is True
        assert cancel_view["side_effects"] is True
        assert set(cancel_view["completed_steps"]) == {
            "step_preview",
            "step_write",
            "step_readback",
        }
        assert cancel_view["pending_reconciliation"] == []

        final_view = _rest_get_request(rest, token, ctx["request_id"])
        assert final_view["status"] == "cancelled"
        assert final_view["revision_state"] == "closed"
        assert finance_drafts(world) == []

        session.expire_all()
        frozen_task_state = session.scalar(
            select(Task.state).where(Task.task_id == draft_task.task_id)
        )
        assert frozen_task_state == "cancelled"
        draft_attempts = int(
            session.scalar(
                select(func.count(TaskAttempt.id)).where(
                    TaskAttempt.task_id == draft_task.task_id
                )
            )
            or 0
        )
        assert draft_attempts == 0
        archive_attempts = int(
            session.scalar(
                select(func.count(TaskAttempt.id)).where(
                    TaskAttempt.task_id == archive_write_id
                )
            )
            or 0
        )
        assert archive_attempts == 1


def test_mcp_disabled_model_structured_flow_and_active_cancel(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    with _clients(session, world) as (rest, mcp, token, http_actor):

        probe = mcp.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "hub.requests.submit",
                    "arguments": {
                        "idempotency_key": "idem-disabled-mcp-nl",
                        "text": "归档这张发票",
                    },
                },
            },
            headers=mcp_headers(token),
        )
        assert probe.status_code == 200
        _nl_error_code(probe.json())
        session.expire_all()
        assert _request_count(session) == 0

        invoice_ref = "INV-P52-MCP-" + os.urandom(4).hex().upper()
        ctx = _submit_plan(
            session, world, rest, mcp, token, "idem-disabled-mcp-plan", invoice_ref
        )
        _provide_input(rest, mcp, token, ctx, invoice_ref, transport="mcp")

        plan_ctx = _active_plan_ctx(rest, token, ctx["request_id"])
        archive = run_archive_online_handoff(
            session,
            world,
            plan_ctx,
            {
                "archive_args": {"path": INVOICE_ARCHIVE_DIR},
                "read_args": {"path": INVOICE_ARCHIVE_DIR},
            },
        )
        session.commit()
        assert archive["handoff"].status == "COMPLETED"
        archive_write_id = archive["write_task"].task_id

        view = _mcp_call(
            mcp, token, 6, "hub.requests.get", {"request_id": ctx["request_id"]},
        )
        steps = {entry["step_id"]: entry for entry in view["steps"]}
        write_outputs = steps["step_write"].get("outputs") or []
        assert write_outputs
        issued_file_id = str(write_outputs[0]["values"]["file_id"])
        assert issued_file_id
        assert steps["step_draft"]["status"] == "pending"
        assert steps["step_draft_read"]["status"] == "pending"

        draft_task = dispatch_finance_step(
            session, {**world, "actor": http_actor}, plan_ctx, "step_draft"
        )
        session.commit()
        assert draft_task.state == "queued"
        draft_task_id = draft_task.task_id

        cancelled = _mcp_call(
            mcp,
            token,
            7,
            "hub.requests.cancel",
            {"request_id": ctx["request_id"]},
        )
        assert cancelled["cancelled"] is True
        assert cancelled["side_effects"] is True
        assert set(cancelled["completed_steps"]) == {
            "step_preview",
            "step_write",
            "step_readback",
        }
        assert cancelled["pending_reconciliation"] == []

        final_view = _mcp_call(
            mcp, token, 8, "hub.requests.get", {"request_id": ctx["request_id"]},
        )
        assert final_view["status"] == "cancelled"
        assert final_view["revision_state"] == "closed"
        steps = {entry["step_id"]: entry for entry in final_view["steps"]}
        assert steps["step_draft"]["status"] == "pending"
        assert steps["step_draft_read"]["status"] == "pending"
        assert steps["step_write"]["status"] == "succeeded"
        assert steps["step_write"]["outputs"][0]["values"]["file_id"] == issued_file_id
        assert finance_drafts(world) == []

        session.expire_all()
        frozen_task_state = session.scalar(
            select(Task.state).where(Task.task_id == draft_task_id)
        )
        assert frozen_task_state == "cancelled"
        draft_attempts = int(
            session.scalar(
                select(func.count(TaskAttempt.id)).where(
                    TaskAttempt.task_id == draft_task_id
                )
            )
            or 0
        )
        assert draft_attempts == 0
        archive_attempts = int(
            session.scalar(
                select(func.count(TaskAttempt.id)).where(
                    TaskAttempt.task_id == archive_write_id
                )
            )
            or 0
        )
        assert archive_attempts == 1
