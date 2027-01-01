"""#171 Nextcloud 在线接力：原 Hub 授权来源、双名映射、撤销零调用与 TH-40。

走真实的授权来源（签发并撤销真实 Hub 令牌）、真实交接与任务路径和隔离测试库。
只有上游转发是计数替身，全部数据为合成值。沿用 P4-3 交接测试的计划搭建器，
并在登记原请求时挂上令牌来源和接力标记。

令牌端点与响应头相关的 TH-40 用例属于路由层，见
``app/tests/mcp/test_nextcloud_aweb.py``。
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.dispatch.catalog import (
    publish_capability,
    register_capability,
    verify_capability,
)
from app.identity.authorization import Principal
from app.governance.policies import payload_hash
from app.identity.hub_tokens import IssuedHubToken, issue_token, revoke_token
from app.integrations.nextcloud import ToolCallOutcome
from app.plans import handoffs
from app.plans.proposals import NormalizedProposalStep, expand_plan_proposal
from app.tasks.connectors import nextcloud as nc
from app.tasks.connectors import nextcloud_handoff
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.sealed_payload import is_sealed, unseal_payload
from app.tasks.service import confirm_task
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import make_org
from app.tests.integrations.nextcloud.fake_upstream import write_receipt
from app.tests.plans import test_p4_3_handoffs as p43
from app.tests.plans.test_p4_3_handoffs import _schema, engine, session  # noqa: F401
from app.tests.plans.test_p4_4_proposals import _publish_mcp_service

_NOW = p43._T0
_PLAN_STATE = "SYNTHETIC-PLAN-STATE-0171"


class _Forward:
    """计数的上游替身。"""

    def __init__(self, outcome: ToolCallOutcome) -> None:
        self.calls = 0
        self._outcome = outcome

    async def __call__(self) -> ToolCallOutcome:
        self.calls += 1
        return self._outcome


def _preview_forward() -> _Forward:
    return _Forward(
        ToolCallOutcome(
            is_error=False,
            structured_content={
                "requiresConfirmation": True,
                "plan_state": _PLAN_STATE,
            },
        )
    )


def _written() -> ToolCallOutcome:
    """确认写入的成功回执。"""
    receipt = write_receipt("files_mkdir", {"path": "/synthetic"})
    return ToolCallOutcome(
        is_error=False,
        content=({"type": "text", "text": json.dumps(receipt)},),
    )


def _build_world(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    *,
    with_token: bool = True,
    relay: bool = True,
    scopes: tuple[str, ...] = ("hub.read", "hub.write"),
    ttl: int = 86_400,
    tool_name: str = p43.TOOL_NAME,
) -> dict[str, Any]:
    captured: dict[str, Any] = {}
    real_make_org = p43.make_org
    real_register = p43.register_or_get_request

    def _make_org(sess: Session) -> Any:
        captured["org"] = real_make_org(sess)
        return captured["org"]

    def _register(sess: Session, **kwargs: Any) -> Any:
        org = captured["org"]
        if with_token:
            issued = issue_token(
                sess,
                principal=Principal(
                    employee_id=org.admin.id, company_id=org.company.id
                ),
                employee_id=org.employee.id,
                scopes=scopes,
                ttl=ttl,
                now=_NOW,
            )
            captured["token"] = issued
            kwargs["source_token_id"] = issued.token_id
        if relay:
            kwargs["normalized_input"] = {
                **kwargs["normalized_input"],
                "nextcloud_relay": {"version": 1},
            }
        return real_register(sess, **kwargs)

    monkeypatch.setattr(p43, "make_org", _make_org)
    monkeypatch.setattr(p43, "register_or_get_request", _register)
    world = p43._setup_world(session, with_readback=True, tool_name=tool_name)
    world["token"] = captured.get("token")
    session.commit()
    return world


def _create_handoff(session: Session, world: dict[str, Any]) -> str:
    handoff = handoffs.create_handoff(
        session,
        actor=world["actor"],
        plan_id=world["plan"].plan_id,
        revision=world["plan"].revision,
        step_id="step_write",
        preview_step_id="step_preview",
        readback_step_id="step_readback",
        object_version="v1",
        now=_NOW,
    )
    handoff_id = handoff.handoff_id
    session.commit()
    return handoff_id


def _revoke(session: Session, world: dict[str, Any]) -> None:
    org = world["org"]
    token: IssuedHubToken = world["token"]
    revoke_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        token_id=token.token_id,
        reason="manual_revoke",
        now=_NOW,
    )
    session.commit()


def _factory(session: Session) -> Callable[[], Session]:
    bind = session.get_bind()
    return lambda: Session(bind)


def _run_preview(
    session: Session,
    world: dict[str, Any],
    handoff_id: str,
    forward: _Forward,
    *,
    tool_name: str = p43.TOOL_NAME,
    now: Any = _NOW,
) -> Any:
    return asyncio.run(
        nextcloud_handoff.execute_handoff_preview(
            handoff_id=handoff_id,
            actor=world["actor"],
            capability=p43.PREVIEW_CAP,
            write_capability=p43.WRITE_CAP,
            tool_name=tool_name,
            arguments=dict(p43.B2_ARGS),
            call_id=nc.new_call_id(),
            config=nc.B2ConnectorConfig(),
            forward=forward,
            upstream_version="1.4.0",
            session_factory=_factory(session),
            now=now,
        )
    )


def _run_write(
    session: Session,
    world: dict[str, Any],
    handoff_id: str,
    forward: _Forward,
    *,
    plan_state: str = _PLAN_STATE,
) -> Any:
    return asyncio.run(
        nextcloud_handoff.execute_handoff_write(
            handoff_id=handoff_id,
            actor=world["actor"],
            capability=p43.WRITE_CAP,
            tool_name=p43.TOOL_NAME,
            arguments={**p43.B2_ARGS, "confirm": True, "plan_state": plan_state},
            config=nc.B2ConnectorConfig(),
            forward=forward,
            upstream_version="1.4.0",
            session_factory=_factory(session),
            now=_NOW,
        )
    )


def _tasks(session: Session) -> list[Task]:
    session.expire_all()
    return list(session.scalars(select(Task).order_by(Task.id)).all())


def _confirm_pending_write(session: Session, world: dict[str, Any]) -> None:
    pending = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.status == "pending")
    )
    if pending is None:
        return
    confirm_task(
        session,
        task_id=pending.task_id,
        actor=world["actor"],
        confirmation_id=pending.confirmation_id,
        channel="web",
        now=_NOW,
    )
    session.commit()


# -- 原授权来源 ---------------------------------------------------------------


def test_b2_tasks_confirm_through_nextcloud_and_never_carry_the_hub_token(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    forward = _preview_forward()

    assert _run_preview(session, world, handoff_id, forward).kind == "completed"

    assert forward.calls == 1
    tasks = _tasks(session)
    assert len(tasks) == 2
    assert all("hub_authorization" not in task.result for task in tasks)
    pending = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.status == "pending")
    )
    assert pending is not None
    assert pending.channel_binding["channel"] == "web"
    assert pending.channel_binding["channel_identity_ref"].startswith("chan_nc_")


def test_token_revoked_during_preview_binds_no_write_task(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    preview = _preview_forward()

    async def revoke_then_answer() -> ToolCallOutcome:
        _revoke(session, world)
        return await preview()

    with pytest.raises(TaskError) as refused:
        _run_preview(session, world, handoff_id, revoke_then_answer)

    assert refused.value.reason_code == "identity_unverified"
    assert preview.calls == 1
    assert len(_tasks(session)) == 1


def test_token_revoked_before_preview_sends_nothing(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _revoke(session, world)
    forward = _preview_forward()

    with pytest.raises(TaskError) as preflight:
        handoffs.require_live_origin(session, handoff_id=handoff_id, now=_NOW)
    session.rollback()
    with pytest.raises(TaskError) as preview:
        _run_preview(session, world, handoff_id, forward)

    assert preflight.value.reason_code == "identity_unverified"
    assert preview.value.reason_code == "identity_unverified"
    assert forward.calls == 0
    assert _tasks(session) == []


def test_token_revoked_after_confirmation_sends_no_write(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())
    _confirm_pending_write(session, world)
    _revoke(session, world)
    write = _Forward(ToolCallOutcome(is_error=False, structured_content={}))

    with pytest.raises(TaskError) as refused:
        _run_write(session, world, handoff_id, write)

    assert refused.value.reason_code == "identity_unverified"
    assert write.calls == 0


def test_token_revoked_after_write_sends_no_readback(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())
    _confirm_pending_write(session, world)
    write = _Forward(_written())
    _run_write(session, world, handoff_id, write)
    assert write.calls == 1
    _revoke(session, world)
    readback = _Forward(ToolCallOutcome(is_error=False, structured_content={}))

    with pytest.raises(TaskError) as refused:
        asyncio.run(
            nextcloud_handoff.execute_handoff_readback(
                handoff_id=handoff_id,
                actor=world["actor"],
                capability=p43.READBACK_CAP,
                tool_name=p43.READBACK_TOOL,
                arguments=dict(p43.RB_ARGS),
                call_id=nc.new_call_id(),
                config=nc.B2ConnectorConfig(),
                forward=readback,
                upstream_version="1.4.0",
                session_factory=_factory(session),
                now=_NOW,
            )
        )

    assert refused.value.reason_code == "identity_unverified"
    assert readback.calls == 0


@pytest.mark.parametrize(
    ("scopes", "ttl", "elapsed"),
    [
        (("hub.read",), 86_400, 0),
        (("hub.read", "hub.write"), 60, 90),
    ],
    ids=["missing_write_scope", "expired_token"],
)
def test_insufficient_or_expired_token_sends_nothing(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    scopes: tuple[str, ...],
    ttl: int,
    elapsed: int,
) -> None:
    world = _build_world(session, monkeypatch, scopes=scopes, ttl=ttl)
    forward = _preview_forward()
    later = _NOW + timedelta(seconds=elapsed)

    with pytest.raises(TaskError) as refused:
        handoff_id = _create_handoff(session, world)
        _run_preview(session, world, handoff_id, forward, now=later)

    assert refused.value.reason_code == "identity_unverified"
    assert forward.calls == 0


def test_relay_request_without_authorization_source_is_refused(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch, with_token=False)

    with pytest.raises(TaskError) as refused:
        _create_handoff(session, world)

    assert refused.value.reason_code == "identity_unverified"


def test_non_hub_b2_flow_keeps_its_previous_behaviour(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch, with_token=False, relay=False)
    handoff_id = _create_handoff(session, world)
    forward = _preview_forward()

    assert _run_preview(session, world, handoff_id, forward).kind == "completed"

    assert forward.calls == 1
    assert all("hub_authorization" not in task.result for task in _tasks(session))


# -- 双名映射 -----------------------------------------------------------------


def test_relay_tool_outside_its_mapped_capability_sends_nothing(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # files_move 的锁定能力是 nextcloud.files.move，这里挂的是 create 能力。
    world = _build_world(session, monkeypatch, tool_name="files_move")
    handoff_id = _create_handoff(session, world)
    forward = _preview_forward()

    with pytest.raises(nc.ConnectorRejected) as refused:
        _run_preview(session, world, handoff_id, forward, tool_name="files_move")

    assert refused.value.code == "tool_contract_mismatch"
    assert forward.calls == 0


def _publish_named(
    session: Session,
    *,
    service: Any,
    org: Any,
    contract_id: str,
    hub_name: str,
    upstream_name: str,
) -> None:
    capability = register_capability(
        session,
        service_id=service.id,
        tool_contract_id=contract_id,
        tool_contract_version="1.4.0",
        declaration=capability_declaration(
            tool_mapping={
                "hub_tool_name": hub_name,
                "upstream_tool_name": upstream_name,
                "mapping_version": "1.0.0",
            }
        ),
        actor_id=org.admin.id,
    )
    capability = verify_capability(session, capability.id, actor_id=org.admin.id)
    publish_capability(
        session,
        capability.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=capability.tool_contract_hash,
    )


def _expand_mkdir(session: Session, *, preview_upstream: str) -> Any:
    org = make_org(session)
    service = _publish_mcp_service(
        session,
        approver_id=org.admin.id,
        company_id=org.company.id,
        service_key="nc_online_names",
    )
    _publish_named(
        session,
        service=service,
        org=org,
        contract_id="nextcloud.files.create",
        hub_name="nextcloud.files.mkdir",
        upstream_name="files_mkdir",
    )
    _publish_named(
        session,
        service=service,
        org=org,
        contract_id="nextcloud.files.create.preview",
        hub_name="nextcloud.files.mkdir.preview",
        upstream_name=preview_upstream,
    )
    return expand_plan_proposal(
        session,
        company_id=org.company.id,
        steps=[
            NormalizedProposalStep(
                step_id="preview",
                action_id="nextcloud.files.mkdir.preview",
                depends_on=(),
                arguments=dict(p43.B2_ARGS),
            ),
            NormalizedProposalStep(
                step_id="write",
                action_id="nextcloud.files.mkdir",
                depends_on=("preview",),
                arguments=dict(p43.B2_ARGS),
            ),
        ],
    )


def test_plan_steps_carry_upstream_names_and_b2_scope(session: Session) -> None:
    expansion = _expand_mkdir(session, preview_upstream="files_mkdir")

    assert expansion.findings == ()
    assert [spec.action_id for spec in expansion.specs] == ["files_mkdir"] * 2
    for spec in expansion.specs:
        assert spec.resource_scope["connector_ids"] == ["conn_nextcloud_mcp"]
        assert spec.resource_scope["data_classifications"] == list(
            nc.DEFAULT_DATA_CLASSIFICATIONS
        )


def test_preview_naming_another_upstream_tool_is_refused(session: Session) -> None:
    expansion = _expand_mkdir(session, preview_upstream="files_copy")

    assert [finding["step_id"] for finding in expansion.findings] == ["preview"]
    assert [spec.step_id for spec in expansion.specs] == ["write"]


# -- TH-40 --------------------------------------------------------------------


def test_th40_hub_token_plaintext_is_never_persisted(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())

    dumped: list[Any] = []
    for table in ("requests", "online_handoffs", "outbox_events", "audit_events"):
        dumped.extend(
            session.execute(text(f"SELECT to_jsonb(t) FROM {table} AS t")).scalars()
        )
    dumped.extend([task.payload, task.result] for task in _tasks(session))
    serialized = json.dumps(dumped, default=str)

    leaked = world["token"].plaintext_token in serialized
    assert not leaked, "Hub token plaintext was persisted"
    assert _PLAN_STATE not in serialized, "plan_state was persisted"


# -- plan_state 不落库 ----------------------------------------------------------


def _previewed_write(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], str, Task]:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())
    sealed = [task for task in _tasks(session) if is_sealed(task)]
    assert len(sealed) == 1
    return world, handoff_id, sealed[0]


def test_write_task_stores_no_plan_state_and_keeps_the_full_payload_hash(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _world, _handoff_id, task = _previewed_write(session, monkeypatch)

    assert _PLAN_STATE not in json.dumps([task.payload, task.result], default=str)
    rebuilt = unseal_payload(task, _PLAN_STATE)
    assert rebuilt is not None
    assert rebuilt["plan_state"] == _PLAN_STATE
    assert rebuilt["arguments"]["plan_state"] == _PLAN_STATE
    assert task.payload_hash == payload_hash(rebuilt)
    assert task.payload_hash != payload_hash(dict(task.payload))
    assert unseal_payload(task, "SYNTHETIC-OTHER-STATE") is None
    assert task.state == "awaiting_confirmation"
    pending = session.scalar(
        select(TaskConfirmation).where(TaskConfirmation.task_id == task.task_id)
    )
    assert pending is not None
    assert pending.payload_hash == task.payload_hash


@pytest.mark.parametrize(
    ("confirmed", "plan_state", "tamper"),
    [
        (False, _PLAN_STATE, False),
        (True, "SYNTHETIC-OTHER-STATE", False),
        (True, _PLAN_STATE, True),
    ],
    ids=["unconfirmed", "other_plan_state", "tampered_row"],
)
def test_sealed_write_is_not_sent(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    confirmed: bool,
    plan_state: str,
    tamper: bool,
) -> None:
    world, handoff_id, task = _previewed_write(session, monkeypatch)
    if confirmed:
        _confirm_pending_write(session, world)
    if tamper:
        row = session.get(Task, task.id)
        row.payload = {**row.payload, "tool_name": "files_copy"}
        session.commit()
    write = _Forward(ToolCallOutcome(is_error=False, structured_content={}))

    try:
        _run_write(session, world, handoff_id, write, plan_state=plan_state)
    except (nc.ConnectorRejected, TaskError):
        pass

    assert write.calls == 0


def test_th40_failed_write_is_sent_once_and_never_replayed(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())
    _confirm_pending_write(session, world)
    write = _Forward(ToolCallOutcome(is_error=True, error_kind="tool_error"))

    first = _run_write(session, world, handoff_id, write)
    assert first.connector is None or first.connector.kind != "completed"
    with pytest.raises((nc.ConnectorRejected, TaskError)):
        _run_write(session, world, handoff_id, write)

    assert write.calls == 1


# -- 过期与 plan_state 丢失后的释放 ---------------------------------------------

_AFTER_PREVIEW_TTL = _NOW + timedelta(seconds=handoffs.PREVIEW_TTL_SECONDS + 1)


def _bound_handoff(session: Session, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    world = _build_world(session, monkeypatch)
    handoff_id = _create_handoff(session, world)
    _run_preview(session, world, handoff_id, _preview_forward())
    return world, handoff_id


def _release(
    session: Session,
    world: dict[str, Any],
    handoff_id: str,
    *,
    lost: bool = False,
    now: Any = _NOW,
) -> Any:
    released = handoffs.release_stale_handoff(
        session,
        actor=world["actor"],
        handoff_id=handoff_id,
        preview_state_lost=lost,
        now=now,
    )
    session.commit()
    return released


@pytest.mark.parametrize(
    ("lost", "now", "close_reason"),
    [
        (False, _AFTER_PREVIEW_TTL, "handoff_expired"),
        (True, _NOW, "preview_state_lost"),
    ],
    ids=["preview_ttl", "plan_state_lost"],
)
def test_stale_bound_handoff_is_released_and_needs_a_new_preview_and_gate(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    lost: bool,
    now: Any,
    close_reason: str,
) -> None:
    world, handoff_id = _bound_handoff(session, monkeypatch)
    _confirm_pending_write(session, world)
    old_write_id = _tasks(session)[-1].task_id

    released = _release(session, world, handoff_id, lost=lost, now=now)

    assert (released.status, released.close_reason) == ("EXPIRED", close_reason)
    assert _tasks(session)[-1].state == "cancelled"
    write = _Forward(ToolCallOutcome(is_error=False, structured_content={}))
    with pytest.raises((nc.ConnectorRejected, TaskError)):
        _run_write(session, world, handoff_id, write)
    assert write.calls == 0

    renewed = handoffs.create_handoff(
        session,
        actor=world["actor"],
        plan_id=world["plan"].plan_id,
        revision=world["plan"].revision,
        step_id="step_write",
        preview_step_id="step_preview",
        readback_step_id="step_readback",
        object_version="v1",
        now=now,
    )
    renewed_id = renewed.handoff_id
    assert renewed_id != handoff_id
    assert renewed.status == "PENDING" and renewed.task_id is None
    session.commit()
    _run_preview(session, world, renewed_id, _preview_forward(), now=now)
    new_write = _tasks(session)[-1]
    assert new_write.task_id != old_write_id
    assert new_write.state in {"awaiting_confirmation", "awaiting_approval", "queued"}
    pending = session.scalars(
        select(TaskConfirmation).where(TaskConfirmation.task_id == new_write.task_id)
    ).all()
    assert all(row.status == "pending" for row in pending)


def test_live_handoff_is_not_released(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world, handoff_id = _bound_handoff(session, monkeypatch)

    with pytest.raises(TaskError) as refused:
        _release(session, world, handoff_id)

    assert refused.value.reason_code == "task_invalid_transition"


@pytest.mark.parametrize(
    "outcome",
    [
        _written(),
        ToolCallOutcome(is_error=True, error_kind="tool_error"),
    ],
    ids=["sent", "unknown_result"],
)
@pytest.mark.parametrize("lost", [False, True], ids=["ttl", "plan_state_lost"])
def test_sent_or_unknown_write_is_never_released(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    outcome: ToolCallOutcome,
    lost: bool,
) -> None:
    world, handoff_id = _bound_handoff(session, monkeypatch)
    _confirm_pending_write(session, world)
    write = _Forward(outcome)
    _run_write(session, world, handoff_id, write)
    states = [task.state for task in _tasks(session)]

    with pytest.raises(TaskError) as refused:
        _release(session, world, handoff_id, lost=lost, now=_AFTER_PREVIEW_TTL)
    session.rollback()

    assert refused.value.reason_code == "task_active_attempt_unreconciled"
    assert [task.state for task in _tasks(session)] == states
    assert write.calls == 1
