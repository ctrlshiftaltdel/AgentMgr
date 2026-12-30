"""P4-3 (#202) two-phase OnlineHandoff real-PostgreSQL integration tests.

Reuses ``write_world``, ``open_b2_session``, ``FakeUpstream``, real
authorization/approvals, and the P4-1 static DAG coordinator without mocking
core governance or altering existing fixtures.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    DispatchCapability,
    publish_capability,
    register_capability,
    verify_capability,
)
from app.dispatch.catalog.models import DispatchService
from app.governance.models import ExecutionGrant
from app.governance.principal import resolve_employee_principal
from app.plans import handoffs
from app.plans.coordinator import activate_plan_revision, submit_plan_revision
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.keys import canonical_operation_fingerprint
from app.plans.models import (
    BusinessOperation,
    OnlineHandoff,
    PlanBudgetLedger,
    PlanStepTask,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.service import deny_task
from app.tests.dispatch.helpers import FakeResolver, capability_declaration
from app.tests.integrations.nextcloud.fake_upstream import FakeUpstream
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp.test_nextcloud_write_gates import (
    B2_BASIC,
    PLAN_NEW,
    PLAN_OLD,
    SECOND_UID,
    WriteWorld,
    _app,
    _approve_on_trusted_page,
    _base_env,
    _clear_audit_ledger,  # noqa: F401 - autouse audit cleanup fixture
    _confirm_on_trusted_page,
    _forwarded_calls,
    _task,
    _tool_error_code,
    _tool_json,
    _tool_text,
    open_b2_session,
    write_world,  # noqa: F401 - pytest fixture
)
from app.tests.tasks.conftest import _schema, engine  # noqa: F401 - pytest fixtures

CONNECTOR_SCOPE: dict[str, Any] = {
    "scope_type": "connector",
    "connector_ids": ["conn_nextcloud_mcp"],
    "data_classifications": ["public", "internal", "confidential"],
}
COMPLETION_CONDITION: dict[str, Any] = {
    "mode": "verified_b2_call",
}


class PreviewPlanUpstream(FakeUpstream):
    """FakeUpstream returning a preview plan envelope (optional ``plan_state``)."""

    def __init__(
        self,
        *,
        preview_plan_state: str | None = PLAN_OLD,
        stale_on_confirm: bool = False,
        **kwargs: Any,
    ) -> None:
        self.preview_plan_state = preview_plan_state
        self.stale_on_confirm = stale_on_confirm
        super().__init__(**kwargs)

    def _tools_call(self, request, response_headers):
        params = request.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        is_confirm = arguments.get("confirm") is True
        if name in {"files_share", "files_mkdir"} and not is_confirm:
            structured: dict[str, Any] = {"requiresConfirmation": True}
            if self.preview_plan_state is not None:
                structured["plan_state"] = self.preview_plan_state
            result = {
                "isError": False,
                "content": [{"type": "text", "text": "synthetic preview plan"}],
                "structuredContent": structured,
            }
            return self._result_response(request.get("id"), result, response_headers)
        if name == "files_share" and is_confirm and self.stale_on_confirm:
            result = {
                "isError": False,
                "content": [{"type": "text", "text": "synthetic new plan"}],
                "structuredContent": {
                    "requiresConfirmation": True,
                    "recoverable": True,
                    "newPlan": True,
                    "plan_state": PLAN_NEW,
                },
            }
            return self._result_response(request.get("id"), result, response_headers)
        return super()._tools_call(request, response_headers)


@dataclass(frozen=True)
class HandoffBundle:
    handoff_id: str
    plan_id: str
    revision: int
    request_row_id: int
    operation_id: int
    preview_step_id: str
    write_step_id: str
    readback_step_id: str | None


def _ensure_share_preview_cap(engine, world: WriteWorld) -> None:
    """Publish ``nextcloud.files.share.preview@1.4.0`` on the same service as ``share``."""
    with Session(engine) as session:
        existing = session.scalar(
            select(DispatchCapability).where(
                DispatchCapability.tool_contract_id == "nextcloud.files.share.preview",
                DispatchCapability.tool_contract_version == "1.4.0",
            )
        )
        if existing is not None:
            return
        share_cap = session.scalar(
            select(DispatchCapability).where(
                DispatchCapability.tool_contract_id == "nextcloud.files.share",
                DispatchCapability.tool_contract_version == "1.4.0",
            )
        )
        assert share_cap is not None
        cap_row = register_capability(
            session,
            service_id=share_cap.service_id,
            tool_contract_id="nextcloud.files.share.preview",
            tool_contract_version="1.4.0",
            declaration=capability_declaration(
                risk={"level": "low", "side_effects": ["read_only"]}
            ),
            actor_id=world.admin_id,
        )
        cap_row = verify_capability(
            session,
            cap_row.id,
            actor_id=world.admin_id,
            resolver=FakeResolver(),
        )
        publish_capability(
            session,
            cap_row.id,
            approver_employee_id=world.admin_id,
            company_ids=[world.org.company.id],
            expected_contract_hash=cap_row.tool_contract_hash,
        )
        session.commit()


def _create_plan_and_handoff(
    engine,
    world: WriteWorld,
    *,
    tool_name: str,
    write_contract_id: str,
    business_args: dict[str, Any],
    readback_args: dict[str, Any] | None = None,
    object_version: str = "v1",
    ttl_seconds: int = 300,
) -> HandoffBundle:
    """Build a real HubRequest, BusinessOperation, active Plan DAG, and OnlineHandoff."""
    if write_contract_id == "nextcloud.files.share":
        _ensure_share_preview_cap(engine, world)

    preview_contract_id = f"{write_contract_id}.preview"
    suffix = uuid.uuid4().hex[:10]
    plan_id = f"plan_hof_{suffix}"
    preview_step_id = "step_preview"
    write_step_id = "step_write"
    readback_step_id = "step_readback" if readback_args is not None else None

    with Session(engine) as session:
        actor = resolve_employee_principal(session, employee_id=world.employee_id)
        write_cap = session.scalar(
            select(DispatchCapability).where(
                DispatchCapability.tool_contract_id == write_contract_id,
                DispatchCapability.tool_contract_version == "1.4.0",
            )
        )
        preview_cap = session.scalar(
            select(DispatchCapability).where(
                DispatchCapability.tool_contract_id == preview_contract_id,
                DispatchCapability.tool_contract_version == "1.4.0",
            )
        )
        assert write_cap is not None and preview_cap is not None
        svc = session.get(DispatchService, write_cap.service_id)
        assert svc is not None

        req = register_or_get_request(
            session,
            company_id=world.org.company.id,
            requester_principal_id=actor.principal_id,
            requester_employee_id=world.employee_id,
            source="hub",
            idempotency_key=f"idem-hof-{suffix}",
            normalized_input={"tool_name": tool_name, "arguments": business_args},
        ).request
        cleaned_args, op_fp = canonical_operation_fingerprint(business_args)
        op = register_or_resolve_business_operation(
            session,
            company_id=world.org.company.id,
            service_id=svc.id,
            business_domain="nextcloud",
            action=tool_name,
            business_content=cleaned_args,
            natural_id=f"nat-{suffix}",
            first_request_id=req.id,
        ).operation
        assert op.operation_fingerprint == op_fp

        steps: list[PlanStepSpec] = [
            PlanStepSpec(
                step_id=preview_step_id,
                action_id=tool_name,
                call_role="preview",
                service_key=svc.service_key,
                tool_contract_id=preview_cap.tool_contract_id,
                tool_contract_version=preview_cap.tool_contract_version,
                tool_contract_hash=preview_cap.tool_contract_hash,
                resource_scope=CONNECTOR_SCOPE,
                argument_template=dict(business_args),
                completion_condition=COMPLETION_CONDITION,
                timeout_seconds=60,
            ),
            PlanStepSpec(
                step_id=write_step_id,
                action_id=tool_name,
                call_role="primary_write",
                service_key=svc.service_key,
                tool_contract_id=write_cap.tool_contract_id,
                tool_contract_version=write_cap.tool_contract_version,
                tool_contract_hash=write_cap.tool_contract_hash,
                depends_on=(preview_step_id,),
                resource_scope=CONNECTOR_SCOPE,
                argument_template=dict(business_args),
                completion_condition=COMPLETION_CONDITION,
                operation_key=op.operation_key,
                operation_fingerprint=op.operation_fingerprint,
                timeout_seconds=120,
            ),
        ]
        if readback_args is not None:
            read_cap = session.scalar(
                select(DispatchCapability).where(
                    DispatchCapability.service_id == svc.id,
                    DispatchCapability.tool_contract_id == "nextcloud.files.read",
                    DispatchCapability.tool_contract_version == "1.4.0",
                )
            )
            assert read_cap is not None
            steps.append(
                PlanStepSpec(
                    step_id=readback_step_id,
                    action_id="files_list",
                    call_role="verify_readback",
                    service_key=svc.service_key,
                    tool_contract_id=read_cap.tool_contract_id,
                    tool_contract_version=read_cap.tool_contract_version,
                    tool_contract_hash=read_cap.tool_contract_hash,
                    depends_on=(write_step_id,),
                    resource_scope=CONNECTOR_SCOPE,
                    argument_template=dict(readback_args),
                    completion_condition=COMPLETION_CONDITION,
                    timeout_seconds=60,
                )
            )

        spec = PlanDagSpec(
            company_id=world.org.company.id,
            plan_id=plan_id,
            revision=1,
            input_revision=req.input_revision,
            requester_principal_id=actor.principal_id,
            owner_principal_id=actor.principal_id,
            budget=PlanBudgetSpec(
                max_steps=10,
                max_calls=10,
                max_runtime_seconds=300,
            ),
            steps=tuple(steps),
        )
        submit_plan_revision(
            session,
            actor=actor,
            definition=spec,
            request_id=req.id,
            requester_employee_id=world.employee_id,
            owner_employee_id=world.employee_id,
            operation_bindings={write_step_id: op.id},
        )
        activate_plan_revision(
            session,
            actor=actor,
            company_id=world.org.company.id,
            request_id=req.id,
            revision=1,
        )
        hof = handoffs.create_handoff(
            session,
            actor=actor,
            plan_id=plan_id,
            revision=1,
            step_id=write_step_id,
            preview_step_id=preview_step_id,
            object_version=object_version,
            readback_step_id=readback_step_id,
            ttl_seconds=ttl_seconds,
        )
        session.commit()
        return HandoffBundle(
            handoff_id=hof.handoff_id,
            plan_id=plan_id,
            revision=1,
            request_row_id=req.id,
            operation_id=op.id,
            preview_step_id=preview_step_id,
            write_step_id=write_step_id,
            readback_step_id=readback_step_id,
        )


def _handoff_row(engine, handoff_id: str) -> OnlineHandoff:
    with Session(engine) as session:
        row = session.scalar(
            select(OnlineHandoff).where(OnlineHandoff.handoff_id == handoff_id)
        )
        assert row is not None
        session.expunge(row)
        return row


def _handoff_headers(handoff_id: str, base: dict[str, str] | None = None) -> dict[str, str]:
    return {**(base or B2_BASIC), "X-AgentMgr-Handoff-Id": handoff_id}


def _assert_header_not_forwarded(fake: FakeUpstream) -> None:
    for item in fake.received:
        assert "x-agentmgr-handoff-id" not in item["headers"]


# ---------------------------------------------------------------------------
# Positive end-to-end flows
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_full_handoff_with_dynamic_plan_state_and_readback(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=PLAN_OLD)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    biz_args = {"path": "/Team/Reports/synthetic.pdf", "with": "user:synthetic-recipient"}
    readback_args = {"path": "/Team/Reports"}
    bundle = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_share",
        write_contract_id="nextcloud.files.share",
        business_args=biz_args,
        readback_args=readback_args,
    )
    hof = _handoff_row(engine, bundle.handoff_id)
    assert hof.status == "PENDING"
    assert hof.intent_hash.startswith("sha256:")
    assert hof.task_id is None and hof.preview_hash is None

    async with open_b2_session(app, headers=_handoff_headers(bundle.handoff_id)) as session:
        # Confirm before preview is rejected.
        early = await session.call_tool(
            "files_share", {**biz_args, "confirm": True, "plan_state": PLAN_OLD}
        )
        assert early.is_error is True
        assert _forwarded_calls(fake) == []

        # Phase 1: preview executes only preview and binds write task without forwarding write.
        preview_res = await session.call_tool("files_share", biz_args)
        assert preview_res.is_error is False, _tool_text(preview_res)
        assert len(_forwarded_calls(fake)) == 1

        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.status == "BOUND"
        assert hof.preview_task_id is not None
        assert hof.preview_hash is not None and hof.preview_hash.startswith("sha256:")
        assert hof.task_id is not None
        assert hof.payload_hash is not None and hof.payload_hash.startswith("sha256:")
        assert hof.bound_at is not None
        # Raw plan_state must never be persisted on the handoff row.
        assert PLAN_OLD not in repr(hof.__dict__)

        write_args = {**biz_args, "confirm": True, "plan_state": PLAN_OLD}
        write_task = _task(engine, hof.task_id)
        assert write_task.state == "awaiting_confirmation"
        assert write_task.payload_hash == hof.payload_hash

        # Repeated confirm displays the exact same gate without opening a new task.
        gate1 = _tool_json(await session.call_tool("files_share", write_args))
        gate2 = _tool_json(await session.call_tool("files_share", write_args))
        assert gate1["task_id"] == gate2["task_id"] == hof.task_id
        assert gate1["confirmation_id"] == gate2["confirmation_id"]
        assert gate1["payload_hash"] == hof.payload_hash
        assert len(_forwarded_calls(fake)) == 1

        # Satisfy web confirmation and independent approval (v1.0.0: confirm_then_approve).
        _confirm_on_trusted_page(
            engine,
            hof.task_id,
            gate1["confirmation_id"],
            employee_id=write_world.employee_id,
        )
        waiting = _task(engine, hof.task_id)
        assert waiting.state == "awaiting_approval"
        _approve_on_trusted_page(
            engine, hof.task_id, employee_id=waiting.approver_employee_id
        )
        assert _task(engine, hof.task_id).state == "queued"

        # Phase 2: write executes once; handoff stays BOUND awaiting readback.
        write_res = await session.call_tool("files_share", write_args)
        assert write_res.is_error is False, _tool_text(write_res)
        assert len(_forwarded_calls(fake)) == 2
        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.status == "BOUND"
        assert hof.write_call_id is not None
        assert hof.completed_at is None
        assert _task(engine, hof.task_id).state == "succeeded"

        # Phase 3: readback verifies and completes BOUND -> COMPLETED.
        rb_res = await session.call_tool("files_list", readback_args)
        assert rb_res.is_error is False, _tool_text(rb_res)
        assert len(_forwarded_calls(fake)) == 3
        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.status == "COMPLETED"
        assert hof.readback_task_id is not None
        assert hof.readback_call_id is not None
        assert hof.completed_at is not None
        assert len(hof.evidence_refs) >= 2

        # Replaying confirm after completion is rejected without forwarding.
        after = await session.call_tool("files_share", write_args)
        assert after.is_error is True
        assert len(_forwarded_calls(fake)) == 3

    _assert_header_not_forwarded(fake)
    with Session(engine) as db:
        ledger = list(
            db.scalars(
                select(PlanBudgetLedger).where(
                    PlanBudgetLedger.request_id == bundle.request_row_id
                )
            )
        )
        assert {entry.call_role for entry in ledger} == {
            "preview",
            "primary_write",
            "verify_readback",
        }
        op = db.get(BusinessOperation, bundle.operation_id)
        assert op is not None and op.status == "succeeded"
    await adapter.aclose()


@pytest.mark.anyio
async def test_handoff_without_readback_completes_on_write(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=None)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    biz_args = {"path": "/synthetic-no-readback-dir"}
    bundle = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args=biz_args,
        readback_args=None,
    )
    async with open_b2_session(app, headers=_handoff_headers(bundle.handoff_id)) as session:
        prev = await session.call_tool("files_mkdir", biz_args)
        assert prev.is_error is False, _tool_text(prev)
        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.status == "BOUND"
        assert hof.readback_step_row_id is None

        write_args = {**biz_args, "confirm": True}
        gate = _tool_json(await session.call_tool("files_mkdir", write_args))
        _confirm_on_trusted_page(
            engine,
            hof.task_id,
            gate["confirmation_id"],
            employee_id=write_world.employee_id,
        )
        res = await session.call_tool("files_mkdir", write_args)
        assert res.is_error is False, _tool_text(res)

    hof = _handoff_row(engine, bundle.handoff_id)
    assert hof.status == "COMPLETED"
    assert hof.completed_at is not None
    assert hof.readback_task_id is None
    assert len(_forwarded_calls(fake)) == 2
    _assert_header_not_forwarded(fake)
    await adapter.aclose()


# ---------------------------------------------------------------------------
# Security & negative cases
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_handoff_rejects_wrong_identity_and_tampered_arguments(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=PLAN_OLD)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    biz_args = {"path": "/Team/synthetic-auth.pdf", "with": "user:synthetic-recipient"}
    bundle = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_share",
        write_contract_id="nextcloud.files.share",
        business_args=biz_args,
    )
    async with open_b2_session(app, headers=_handoff_headers(bundle.handoff_id)) as emp_session:
        prev = await emp_session.call_tool("files_share", biz_args)
        assert prev.is_error is False, _tool_text(prev)
        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.status == "BOUND"

        # Tampered plan_state on confirm is rejected without forwarding.
        bad_ps = await emp_session.call_tool(
            "files_share", {**biz_args, "confirm": True, "plan_state": PLAN_NEW}
        )
        assert bad_ps.is_error is True
        assert _tool_error_code(bad_ps) == "payload_hash_mismatch"

        # Tampered business parameter on confirm is rejected without forwarding.
        bad_arg = await emp_session.call_tool(
            "files_share",
            {"path": "/Team/other.pdf", "with": "user:synthetic-recipient", "confirm": True, "plan_state": PLAN_OLD},
        )
        assert bad_arg.is_error is True
        assert _tool_error_code(bad_arg) == "payload_hash_mismatch"

    # Different authenticated employee cannot use another employee's handoff.
    fake.accepted_authorization = "Bearer synthetic-second-token"
    fake.user_id = SECOND_UID
    async with open_b2_session(
        app,
        headers=_handoff_headers(
            bundle.handoff_id, {"Authorization": "Bearer synthetic-second-token"}
        ),
    ) as mgr_session:
        stolen = await mgr_session.call_tool(
            "files_share", {**biz_args, "confirm": True, "plan_state": PLAN_OLD}
        )
        assert stolen.is_error is True
        assert _tool_error_code(stolen) in {"task_unauthorized_actor", "forbidden"}

    assert len(_forwarded_calls(fake)) == 1
    assert _handoff_row(engine, bundle.handoff_id).status == "BOUND"
    await adapter.aclose()


@pytest.mark.anyio
async def test_handoff_rejects_duplicate_invalid_and_unauthenticated_headers(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    valid_id = "hof_" + uuid.uuid4().hex
    async with app.router.lifespan_context(app):
        transport = httpx2.ASGITransport(app=app, client=("127.0.0.1", 43210))
        async with httpx2.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            unauth = await client.post(
                "/apps/mcp/",
                headers={"X-AgentMgr-Handoff-Id": valid_id},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert unauth.status_code == 401

            invalid = await client.post(
                "/apps/mcp/",
                headers={**B2_BASIC, "X-AgentMgr-Handoff-Id": "bad-id"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert invalid.status_code == 400
            assert invalid.json()["error"]["code"] == "invalid_handoff_id"

            dup_headers = httpx2.Headers(
                [
                    ("authorization", B2_BASIC["Authorization"]),
                    ("x-agentmgr-handoff-id", valid_id),
                    ("x-agentmgr-handoff-id", "hof_" + uuid.uuid4().hex),
                ]
            )
            dup = await client.post(
                "/apps/mcp/",
                headers=dup_headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert dup.status_code == 400
            assert dup.json()["error"]["code"] == "invalid_handoff_id"

    assert _forwarded_calls(fake) == []
    await adapter.aclose()


@pytest.mark.anyio
async def test_handoff_never_steals_unrelated_task_and_blocks_independent_theft(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=None)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    biz_args = {"path": "/synthetic-handoff-isolated"}
    write_args = {**biz_args, "confirm": True}
    bundle = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args=biz_args,
    )

    # First create an unrelated standalone B2 write task for the exact same args.
    async with open_b2_session(app, headers=B2_BASIC) as standalone:
        indep_gate = _tool_json(await standalone.call_tool("files_mkdir", write_args))
        indep_task_id = indep_gate["task_id"]

    # Handoff preview must bind a brand-new write task, never reusing the standalone one.
    async with open_b2_session(app, headers=_handoff_headers(bundle.handoff_id)) as hof_session:
        prev = await hof_session.call_tool("files_mkdir", biz_args)
        assert prev.is_error is False, _tool_text(prev)
        hof = _handoff_row(engine, bundle.handoff_id)
        assert hof.task_id is not None and hof.task_id != indep_task_id
        hof_gate = _tool_json(await hof_session.call_tool("files_mkdir", write_args))
        assert hof_gate["task_id"] == hof.task_id

    _confirm_on_trusted_page(
        engine,
        hof.task_id,
        hof_gate["confirmation_id"],
        employee_id=write_world.employee_id,
    )
    queued = _task(engine, hof.task_id)
    assert queued.state == "queued" and queued.grant_id is not None

    # Standalone headerless call must NOT steal the handoff task or revoke its grant.
    async with open_b2_session(app, headers=B2_BASIC) as thief:
        stolen = await thief.call_tool("files_mkdir", write_args)
        assert stolen.is_error is True
        assert _tool_error_code(stolen) == "handoff_task_bound"

    after = _task(engine, hof.task_id)
    assert after.state == "queued"
    with Session(engine) as db:
        grant = db.scalar(
            select(ExecutionGrant).where(ExecutionGrant.grant_id == queued.grant_id)
        )
        assert grant is not None and grant.status == "active"
    assert _task(engine, indep_task_id).state == "awaiting_confirmation"
    assert len(_forwarded_calls(fake)) == 1
    await adapter.aclose()


@pytest.mark.anyio
async def test_handoff_rejection_and_plan_changed_never_reopen(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)

    # Case A: denied handoff write task never reopens a new task.
    fake_a = PreviewPlanUpstream(preview_plan_state=None)
    adapter_a = make_adapter(fake_a)
    app_a = _app(monkeypatch, adapter_a)
    args_a = {"path": "/synthetic-deny-no-reopen"}
    bundle_a = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args=args_a,
    )
    async with open_b2_session(app_a, headers=_handoff_headers(bundle_a.handoff_id)) as session:
        await session.call_tool("files_mkdir", args_a)
        hof_a = _handoff_row(engine, bundle_a.handoff_id)
        with Session(engine) as db:
            emp = resolve_employee_principal(db, employee_id=write_world.employee_id)
            deny_task(db, task_id=hof_a.task_id, actor=emp, reason_code="policy_denied")
            db.commit()
        retry = await session.call_tool("files_mkdir", {**args_a, "confirm": True})
        assert retry.is_error is True
        assert _handoff_row(engine, bundle_a.handoff_id).task_id == hof_a.task_id
    with Session(engine) as db:
        assert (
            len(
                list(
                    db.scalars(
                        select(PlanStepTask).where(
                            PlanStepTask.plan_id == bundle_a.plan_id,
                            PlanStepTask.step_id == bundle_a.write_step_id,
                        )
                    )
                )
            )
            == 1
        )
    await adapter_a.aclose()

    # Case B: PlanChanged on confirm fails the task without storing plan_state or reopening.
    fake_b = PreviewPlanUpstream(preview_plan_state=PLAN_OLD, stale_on_confirm=True)
    adapter_b = make_adapter(fake_b)
    app_b = _app(monkeypatch, adapter_b)
    args_b = {"path": "/Team/synthetic-stale.pdf", "with": "user:synthetic-recipient"}
    bundle_b = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_share",
        write_contract_id="nextcloud.files.share",
        business_args=args_b,
    )
    async with open_b2_session(app_b, headers=_handoff_headers(bundle_b.handoff_id)) as session:
        await session.call_tool("files_share", args_b)
        hof_b = _handoff_row(engine, bundle_b.handoff_id)
        write_args_b = {**args_b, "confirm": True, "plan_state": PLAN_OLD}
        gate_b = _tool_json(await session.call_tool("files_share", write_args_b))
        _confirm_on_trusted_page(
            engine, hof_b.task_id, gate_b["confirmation_id"], employee_id=write_world.employee_id
        )
        waiting_b = _task(engine, hof_b.task_id)
        _approve_on_trusted_page(
            engine, hof_b.task_id, employee_id=waiting_b.approver_employee_id
        )
        changed = await session.call_tool("files_share", write_args_b)
        assert changed.is_error is True
        assert _tool_error_code(changed) == "upstream_plan_changed"
        again = await session.call_tool("files_share", write_args_b)
        assert again.is_error is True
        assert _tool_error_code(again) == "upstream_plan_changed"

    failed_b = _task(engine, hof_b.task_id)
    assert failed_b.state == "failed"
    assert failed_b.result.get("plan_changed") is True
    assert "new_plan_state" not in failed_b.result
    assert PLAN_NEW not in repr(_handoff_row(engine, bundle_b.handoff_id).__dict__)
    assert len(_forwarded_calls(fake_b)) == 2
    await adapter_b.aclose()


@pytest.mark.anyio
async def test_handoff_direct_execution_without_auth_proof_fails(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=None)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    biz_args = {"path": "/synthetic-no-proof"}
    bundle = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args=biz_args,
    )
    async with open_b2_session(app, headers=_handoff_headers(bundle.handoff_id)) as session:
        await session.call_tool("files_mkdir", biz_args)
        hof = _handoff_row(engine, bundle.handoff_id)
        gate = _tool_json(
            await session.call_tool("files_mkdir", {**biz_args, "confirm": True})
        )
        _confirm_on_trusted_page(
            engine, hof.task_id, gate["confirmation_id"], employee_id=write_world.employee_id
        )

    from app.tasks import worker

    with Session(engine) as db:
        emp = resolve_employee_principal(db, employee_id=write_world.employee_id)
        claim = worker.claim_specific_task(
            db, task_id=hof.task_id, worker_id="test-no-proof"
        )
        with pytest.raises(TaskError) as excinfo:
            _start_attempt_impl(
                db,
                task_id=hof.task_id,
                actor=emp,
                worker_id="test-no-proof",
                fencing_token=claim.lease.fencing_token,
                execution_ref="exec_synthetic_no_proof",
                boundary="b2_pep",
            )
        assert excinfo.value.reason_code == "task_unauthorized_actor"
        db.rollback()
    await adapter.aclose()


@pytest.mark.anyio
async def test_handoff_idempotent_bind_and_safe_close(
    write_world, engine, monkeypatch
):
    _base_env(monkeypatch)
    fake = PreviewPlanUpstream(preview_plan_state=None)
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)

    # Expired close from PENDING blocks preview.
    bundle_exp = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args={"path": "/synthetic-close-exp"},
    )
    with Session(engine) as db:
        emp = resolve_employee_principal(db, employee_id=write_world.employee_id)
        closed = handoffs.close_handoff(
            db,
            actor=emp,
            handoff_id=bundle_exp.handoff_id,
            expired=True,
            now=datetime.now(UTC) + timedelta(minutes=10),
        )
        db.commit()
        assert closed.status == "EXPIRED"
        with pytest.raises(TaskError):
            handoffs.lock_handoff(
                db, actor=emp, handoff_id=bundle_exp.handoff_id, phase="preview"
            )

    # Idempotent bind_write returns original BOUND row; safe cancel closes pre-exec task.
    args_cancel = {"path": "/synthetic-close-bound"}
    bundle_cancel = _create_plan_and_handoff(
        engine,
        write_world,
        tool_name="files_mkdir",
        write_contract_id="nextcloud.files.create",
        business_args=args_cancel,
    )
    async with open_b2_session(app, headers=_handoff_headers(bundle_cancel.handoff_id)) as session:
        await session.call_tool("files_mkdir", args_cancel)

    with Session(engine) as db:
        emp = resolve_employee_principal(db, employee_id=write_world.employee_id)
        hof = handoffs.lock_handoff(
            db, actor=emp, handoff_id=bundle_cancel.handoff_id, phase="bind"
        )
        task = db.scalar(select(Task).where(Task.task_id == hof.task_id))
        assert task is not None
        again = handoffs.bind_write(db, actor=emp, handoff=hof, task=task)
        assert again.handoff_id == hof.handoff_id and again.status == "BOUND"
        db.commit()

    with Session(engine) as db:
        emp = resolve_employee_principal(db, employee_id=write_world.employee_id)
        cancelled = handoffs.close_handoff(
            db, actor=emp, handoff_id=bundle_cancel.handoff_id, expired=False
        )
        db.commit()
        assert cancelled.status == "CANCELLED"
        assert _task(engine, cancelled.task_id).state == "cancelled"
        op = db.get(BusinessOperation, bundle_cancel.operation_id)
        assert op is not None and op.status == "failed_no_side_effects"

    await adapter.aclose()
