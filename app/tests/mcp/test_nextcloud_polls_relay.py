"""Poll creation: Hub per-tool relay only, unproven results stay unknown (#233).

运行会清空业务表，只能指向隔离测试库。上游、凭据和令牌均为合成值。
"""

from __future__ import annotations

import json
from typing import Any

import httpx2
import pytest
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.governance.nextcloud_tool_ids import per_tool_specs
from app.plans.models import BusinessOperation
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)
from app.tests.integrations.nextcloud.fake_upstream import (
    DEFAULT_TOOLS,
    SYNTHETIC_BASIC,
)
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp import test_p4_3_handoff_flow as flow
from app.tests.mcp.test_nextcloud_relay import _write_arguments, relay_for
from app.tests.mcp.test_nextcloud_write_gates import (
    PLAN_OLD,
    _app,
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

TOOL = "polls_create_poll"
POLL_ARGS = {"type": "textPoll", "title": "synthetic poll"}
_PROPERTIES = {
    "type": {"type": "string"},
    "title": {"type": "string"},
    "confirm": {"type": "boolean"},
    "plan_state": {"type": "string"},
}
POLL_TOOL = {
    "name": TOOL,
    "title": "Synthetic poll creation",
    "description": "synthetic tool description",
    "inputSchema": {
        "type": "object",
        "properties": _PROPERTIES,
        "required": ["type", "title"],
        "additionalProperties": False,
    },
    "annotations": {"readOnlyHint": False, "idempotentHint": False},
}


class PollUpstream(flow.PreviewPlanUpstream):
    """Preview returns a plan; confirm reports ``status`` without isError."""

    def __init__(self, *, status: str = "created", **kwargs: Any) -> None:
        self.status = status
        super().__init__(tools=[*DEFAULT_TOOLS, POLL_TOOL], **kwargs)

    def _tools_call(self, request, response_headers):
        params = request.get("params") or {}
        if params.get("name") != TOOL:
            return super()._tools_call(request, response_headers)
        if (params.get("arguments") or {}).get("confirm") is True:
            result = {
                "isError": False,
                "content": [
                    {"type": "text", "text": json.dumps({"status": self.status})}
                ],
            }
        else:
            result = {
                "isError": False,
                "content": [{"type": "text", "text": "synthetic preview plan"}],
                "structuredContent": {
                    "requiresConfirmation": True,
                    "plan_state": PLAN_OLD,
                },
            }
        return self._result_response(request.get("id"), result, response_headers)


class PollFaultUpstream(flow.ConfirmFaultUpstream, PollUpstream):
    """The confirm call is received and then the connection fails."""


@pytest.fixture()
def poll_world(write_world, engine):  # noqa: F811
    """Add the two per-tool poll creation contracts to the write world."""
    resolver = FakeResolver()
    admin_id = write_world.admin_id
    with Session(engine) as session:
        company_ids = [flow._company_id(session, write_world)]
        service = register_service(
            session,
            service_declaration(
                service_key="nc_poll_synthetic",
                transport_protocol="mcp_streamable_http",
                driver_kind="mcp_streamable_http",
            ),
            actor_id=admin_id,
        )
        service = verify_service(
            session, service.id, actor_id=admin_id, resolver=resolver
        )
        publish_service(
            session,
            service.id,
            approver_employee_id=admin_id,
            company_ids=company_ids,
            expected_contract_hash=service.contract_hash,
        )
        for spec in per_tool_specs():
            if spec.upstream_tool_name != TOOL:
                continue
            writes = not spec.is_preview
            row = register_capability(
                session,
                service_id=service.id,
                tool_contract_id=spec.contract_id,
                tool_contract_version=spec.version,
                declaration=capability_declaration(
                    input_schema={
                        "type": "object",
                        "properties": {
                            name: _PROPERTIES[name] for name in POLL_ARGS
                        },
                        "required": list(POLL_ARGS),
                        "additionalProperties": False,
                    },
                    request_template={"method": "POST", "path": "/polls"},
                    risk={
                        "level": "medium" if writes else "low",
                        "side_effects": ["write" if writes else "read_only"],
                    },
                    confirmation_policy="confirm" if writes else "none",
                    required_permissions=[],
                    hooks={
                        "idempotency": {
                            "strategy": "key_fields",
                            "fields": ["title"],
                        },
                        "reconciliation": {"strategy": "record_lookup"},
                        "verification": {"strategy": "response_schema"},
                    },
                    tool_mapping={
                        "hub_tool_name": spec.hub_tool_name,
                        "upstream_tool_name": spec.upstream_tool_name,
                        "mapping_version": spec.mapping_version,
                    },
                ),
                actor_id=admin_id,
            )
            row = verify_capability(
                session, row.id, actor_id=admin_id, resolver=resolver
            )
            publish_capability(
                session,
                row.id,
                approver_employee_id=admin_id,
                company_ids=company_ids,
                expected_contract_hash=row.tool_contract_hash,
            )
        session.commit()
    return write_world


def _relay(engine, world, monkeypatch, **options: Any):
    options.setdefault("upstream", PollUpstream)
    return relay_for(
        engine,
        world,
        monkeypatch,
        tool_name=TOOL,
        contract_id=f"nextcloud.tool.{TOOL}",
        args=POLL_ARGS,
        **options,
    )


async def _assert_unknown_and_never_resent(relay, engine) -> None:
    await relay.refused(409, "write_result_unknown")
    row = relay.handoff()
    assert row.status == "BOUND"
    assert row.completed_at is None
    assert _task(engine, row.task_id).state == "unknown"
    with Session(engine) as session:
        operation = session.get(BusinessOperation, relay.bundle.operation_id)
        assert operation.active_writer_task_id == row.task_id
    before = relay.snapshot()
    await relay.refused(409, "task_not_executable")
    assert relay.snapshot() == before
    assert len(_write_arguments(relay)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["partial", "uncertain"])
async def test_unfinished_creation_is_unknown(
    poll_world, engine, monkeypatch, status
):
    async with _relay(engine, poll_world, monkeypatch, status=status) as relay:
        await relay.run()
        relay.decide()
        await _assert_unknown_and_never_resent(relay, engine)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "fault", [httpx2.ReadTimeout, httpx2.RemoteProtocolError]
)
async def test_lost_creation_response_is_unknown(
    poll_world, engine, monkeypatch, fault
):
    async with _relay(
        engine,
        poll_world,
        monkeypatch,
        upstream=PollFaultUpstream,
        confirm_error=fault("synthetic write fault"),
    ) as relay:
        await relay.run()
        relay.decide()
        await _assert_unknown_and_never_resent(relay, engine)


@pytest.mark.anyio
async def test_finished_creation_succeeds(poll_world, engine, monkeypatch):
    async with _relay(engine, poll_world, monkeypatch) as relay:
        await relay.run()
        relay.decide()
        await relay.run()
        assert _task(engine, relay.handoff().task_id).state == "succeeded"
        assert len(_write_arguments(relay)) == 1


@pytest.mark.anyio
async def test_direct_entry_stays_closed_with_the_shared_grant(
    write_world, engine, monkeypatch  # noqa: F811
):
    _base_env(monkeypatch)
    with Session(engine) as session:
        publish_catalog_capabilities(
            session,
            company_id=flow._company_id(session, write_world),
            approver_employee_id=write_world.admin_id,
            capabilities=(
                "nextcloud.polls.create@1.4.0",
                "nextcloud.polls.create.preview@1.4.0",
            ),
        )
        session.commit()
    fake = PollUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    async with open_b2_session(
        app, headers={"Authorization": SYNTHETIC_BASIC}
    ) as session:
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert TOOL not in names
        assert "files_mkdir" in names
        for arguments in (
            POLL_ARGS,
            {**POLL_ARGS, "confirm": True, "plan_state": PLAN_OLD},
        ):
            refused = await session.call_tool(TOOL, arguments)
            assert refused.is_error
            assert _tool_error_code(refused) == "capability_not_granted"
    assert _forwarded_calls(fake) == []
    await adapter.aclose()


class OptionReceiptUpstream(flow.FakeUpstream):
    """A confirmed option write whose receipt is partial, without isError."""

    RECEIPT = json.dumps({"status": "partial"})

    def __init__(self) -> None:
        option_tool = {**POLL_TOOL, "name": "polls_add_option"}
        super().__init__(tools=[*DEFAULT_TOOLS, option_tool])

    def _tools_call(self, request, response_headers):
        result = {
            "isError": False,
            "content": [{"type": "text", "text": self.RECEIPT}],
        }
        return self._result_response(request.get("id"), result, response_headers)


@pytest.mark.anyio
async def test_direct_unproven_receipt_keeps_the_reply_and_records_unknown(
    write_world, engine, monkeypatch  # noqa: F811
):
    _base_env(monkeypatch)
    with Session(engine) as session:
        publish_catalog_capabilities(
            session,
            company_id=flow._company_id(session, write_world),
            approver_employee_id=write_world.admin_id,
            capabilities=("nextcloud.polls.options@1.4.0",),
        )
        session.commit()
    fake = OptionReceiptUpstream()
    adapter = make_adapter(fake)
    app = _app(monkeypatch, adapter)
    arguments = {**POLL_ARGS, "confirm": True, "plan_state": PLAN_OLD}
    async with open_b2_session(
        app, headers={"Authorization": SYNTHETIC_BASIC}
    ) as session:
        gate = _tool_json(await session.call_tool("polls_add_option", arguments))
        _confirm_on_trusted_page(
            engine,
            gate["task_id"],
            gate["confirmation_id"],
            employee_id=write_world.employee_id,
        )
        answered = await session.call_tool("polls_add_option", arguments)
    assert answered.is_error is False
    assert _tool_text(answered) == fake.RECEIPT
    assert _task(engine, gate["task_id"]).state == "unknown"
    assert len(_forwarded_calls(fake)) == 1
    await adapter.aclose()
