"""Shared builders for the governance-notification DB tests (Issue #115).

Only helper modules are imported from other test packages
(``app.tests.governance.helpers`` / ``app.tests.tasks.helpers``); test modules
under ``app/tests/mcp`` are never imported.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.identity.models import EmployeeChannelBinding
from app.integrations.wechat.notification_channel import DeliveryResult
from app.integrations.wechat.notification_content import (
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
    GATE_DECIDED,
)
from app.security.approval.links import trusted_decision_path
from app.tasks.models import Task
from app.tasks.service import submit_task
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.governance.helpers import (
    make_org,
    publish_policy,
    scope,
)
from app.tests.tasks.helpers import READ_CAPABILITY, goal
from app.workflow.models import OutboxEvent
from app.workflow.service import enqueue_event

TRUSTED_PAGE_BASE = "https://agentmgr.example"


@dataclass
class RecordingChannel:
    """Fake channel that records sends and returns a configurable result."""

    name: str = "weixin"
    ok: bool = True
    code: str = "wechat_ok"
    sent: list[tuple[str, str]] = field(default_factory=list)

    async def send(self, external_user_id: str, text: str) -> DeliveryResult:
        self.sent.append((external_user_id, text))
        return DeliveryResult(ok=self.ok, code=self.code)


@dataclass
class FailingChannel:
    """Fake channel that always fails with a stable code and records attempts."""

    name: str = "weixin"
    code: str = "wechat_no_context"
    sent: list[tuple[str, str]] = field(default_factory=list)

    async def send(self, external_user_id: str, text: str) -> DeliveryResult:
        self.sent.append((external_user_id, text))
        return DeliveryResult(ok=False, code=self.code)


@dataclass(frozen=True)
class NotificationTaskWorld:
    company_id: int
    requester_employee_id: int
    owner_employee_id: int
    approver_employee_id: int
    policy_set_id: str
    requester: GovernancePrincipal
    owner: GovernancePrincipal
    executor: GovernancePrincipal
    approver: GovernancePrincipal


def make_notification_task_world(session: Session) -> NotificationTaskWorld:
    """Create an org + default policy + resolved principals (committed)."""
    org = make_org(session)
    policy = publish_policy(session, org)
    publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=(READ_CAPABILITY,),
    )
    requester = resolve_employee_principal(session, employee_id=org.employee.id)
    owner = resolve_employee_principal(session, employee_id=org.manager.id)
    executor = resolve_employee_principal(session, employee_id=org.employee.id)
    approver = resolve_employee_principal(session, employee_id=org.finance.id)
    world = NotificationTaskWorld(
        company_id=org.company.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.manager.id,
        approver_employee_id=org.finance.id,
        policy_set_id=policy.policy_set_id,
        requester=requester,
        owner=owner,
        executor=executor,
        approver=approver,
    )
    session.commit()
    return world


def submit_notification_task(
    session: Session,
    world: NotificationTaskWorld,
    *,
    key: str = "idem_notify_task_0001",
    with_approver: bool = False,
) -> Task:
    """Create a real Task via the task service (optionally with an approver)."""
    params: dict[str, Any] = {
        "requester": world.requester,
        "owner": world.owner,
        "executor": world.executor,
        "idempotency_key": key,
        "goal": goal(summary=f"Synthetic notification task {key}"),
        "resource_scope": scope(),
        "requested_capabilities": [READ_CAPABILITY],
        "policy_set_id": world.policy_set_id,
        "execution_mode": "advisory",
    }
    if with_approver:
        params["approver"] = world.approver
    task = submit_task(session, **params)
    session.commit()
    return task


def bind_channel(
    engine: Any,
    *,
    employee_id: int,
    external_user_id: str,
    channel_type: str = "weixin",
    status: str = "active",
    verified: bool = True,
) -> int:
    """Insert one ``employee_channel_bindings`` row in its own transaction."""
    with Session(engine) as session:
        row = EmployeeChannelBinding(
            employee_id=employee_id,
            channel_type=channel_type,
            external_user_id=external_user_id,
            status=status,
            verified_at=datetime.now(UTC) if verified else None,
        )
        session.add(row)
        session.commit()
        return row.id


def confirmation_payload(
    task_id: str,
    *,
    confirmation_id: str = "conf_CONF1234",
    capability: str = "nextcloud.files.create@1.4.0",
    **overrides: Any,
) -> dict[str, Any]:
    path = trusted_decision_path(task_id, confirmation_id=confirmation_id)
    payload: dict[str, Any] = {
        "task_id": task_id,
        "gate": "confirmation",
        "status": "awaiting_confirmation",
        "capability": capability,
        "tool_name": "files_mkdir",
        "summary": "Nextcloud write call files_mkdir",
        "payload_hash": "sha256:" + "1" * 64,
        "confirmation_id": confirmation_id,
        "decision_path": path,
        "decision_url": TRUSTED_PAGE_BASE + path,
        "ttl_seconds": 900,
        "expires_at": "2099-01-01T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def approval_payload(
    task_id: str,
    *,
    capability: str = "nextcloud.files.share@1.4.0",
    **overrides: Any,
) -> dict[str, Any]:
    path = trusted_decision_path(task_id)
    payload: dict[str, Any] = {
        "task_id": task_id,
        "gate": "approval",
        "status": "awaiting_approval",
        "capability": capability,
        "tool_name": "files_share",
        "summary": "Nextcloud write call files_share",
        "payload_hash": "sha256:" + "2" * 64,
        "confirmation_id": None,
        "decision_path": path,
        "decision_url": TRUSTED_PAGE_BASE + path,
        "ttl_seconds": 3600,
        "expires_at": "2099-01-01T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def decided_payload(
    task_id: str,
    *,
    gate: str = "confirmation",
    confirmation_id: str | None = "conf_CONF1234",
    approval_id: str | None = None,
    capability: str = "nextcloud.files.create@1.4.0",
    **overrides: Any,
) -> dict[str, Any]:
    if gate == "confirmation":
        path = trusted_decision_path(task_id, confirmation_id=confirmation_id)
    else:
        path = trusted_decision_path(task_id)
    payload: dict[str, Any] = {
        "task_id": task_id,
        "gate": gate,
        "result": "decided",
        "capability": capability,
        "tool_name": "files_mkdir",
        "summary": "Nextcloud write call files_mkdir",
        "payload_hash": "sha256:" + "3" * 64,
        "confirmation_id": confirmation_id,
        "approval_id": approval_id,
        "decision_path": path,
        "decision_url": TRUSTED_PAGE_BASE + path,
    }
    payload.update(overrides)
    return payload


def rejected_payload(
    task_id: str,
    *,
    gate: str = "confirmation",
    confirmation_id: str | None = None,
    capability: str = "nextcloud.files.create@1.4.0",
    **overrides: Any,
) -> dict[str, Any]:
    path = trusted_decision_path(task_id)
    payload: dict[str, Any] = {
        "task_id": task_id,
        "gate": gate,
        "result": "rejected",
        "reason_code": "payload_hash_mismatch",
        "capability": capability,
        "tool_name": "files_mkdir",
        "summary": "Nextcloud write call files_mkdir",
        "payload_hash": "sha256:" + "4" * 64,
        "confirmation_id": confirmation_id,
        "decision_path": path,
        "decision_url": TRUSTED_PAGE_BASE + path,
    }
    payload.update(overrides)
    return payload


def enqueue_gate_event(
    session: Session,
    *,
    event_type: str,
    task_id: str,
    payload: dict[str, Any],
    key_suffix: str,
    commit: bool = True,
) -> OutboxEvent:
    """Enqueue one gate event with a realistic ``event_type:...`` key."""
    idempotency_key = f"{event_type}:{task_id}:{key_suffix}"
    event = enqueue_event(
        session,
        event_type=event_type,
        aggregate_type="task",
        aggregate_id=task_id,
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if commit:
        session.commit()
    return event


__all__ = [
    "GATE_APPROVAL_REQUIRED",
    "GATE_CONFIRMATION_REQUIRED",
    "GATE_DECIDED",
    "TRUSTED_PAGE_BASE",
    "FailingChannel",
    "NotificationTaskWorld",
    "RecordingChannel",
    "approval_payload",
    "bind_channel",
    "confirmation_payload",
    "decided_payload",
    "enqueue_gate_event",
    "make_notification_task_world",
    "rejected_payload",
    "submit_notification_task",
]
