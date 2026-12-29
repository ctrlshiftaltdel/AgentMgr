"""治理通知收件人解析（Issue #115，ADR-011 §3.8）。

收件人只从真实 ``Task`` 行与 ``employee_channel_bindings`` 解析，绝不信任事件
payload 里的任何身份字段：

* ``governance.confirmation_required`` → 任务发起员工；仅当没有发起员工时回退到
  任务负责人（owner）；
* ``governance.approval_required`` → 任务配置的审批员工；
* ``governance.gate_decided`` → 任务发起员工。

解析到的员工必须 ``active``、属于配置公司，并且**恰有一条** ``channel_type =
"weixin"``、``status = "active"``、``verified_at`` 非空的绑定。任务不存在或没有
可解析员工 → ``notification_recipient_unresolved``；员工停用 / 公司不符 / 绑定
缺失、撤销、未核验、类型不符或歧义（多条）→ ``wechat_binding_unavailable``。
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.identity.authorization import employee_has_business_approval_authority
from app.identity.models import EmployeeChannelBinding
from app.integrations.wechat.notification_content import (
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
    GATE_DECIDED,
)
from app.tasks.models import Task

__all__ = [
    "BINDING_UNAVAILABLE_CODE",
    "RECIPIENT_UNRESOLVED_CODE",
    "RecipientResolutionError",
    "ResolvedRecipient",
    "resolve_recipient",
]

RECIPIENT_UNRESOLVED_CODE = "notification_recipient_unresolved"
BINDING_UNAVAILABLE_CODE = "wechat_binding_unavailable"

_WEIXIN_CHANNEL_TYPE = "weixin"


@dataclass(frozen=True)
class ResolvedRecipient:
    """A resolved internal employee and their bound WeChat external id."""

    employee_id: int
    external_user_id: str


class RecipientResolutionError(Exception):
    """Recipient could not be resolved to a usable WeChat binding."""

    def __init__(self, code: str, *, employee_id: int | None = None) -> None:
        self.code = code
        self.employee_id = employee_id
        super().__init__(code)


def _target_employee_id(task: Task, event_type: str) -> int | None:
    if event_type == GATE_CONFIRMATION_REQUIRED:
        if task.requester_employee_id is not None:
            return task.requester_employee_id
        return task.owner_employee_id
    if event_type == GATE_APPROVAL_REQUIRED:
        return task.approver_employee_id
    if event_type == GATE_DECIDED:
        return task.requester_employee_id
    return None


def resolve_recipient(
    session: Session,
    *,
    event_type: str,
    task_id: str,
    company_id: int,
    channel_type: str = _WEIXIN_CHANNEL_TYPE,
) -> ResolvedRecipient:
    """Resolve one gate event to a bound, active recipient on ``channel_type``.

    Defaults to ``"weixin"`` to preserve existing WeChat semantics; non-WeChat
    callers pass their own ``channel_type`` so a WeChat binding is never handed
    to another channel.
    """
    task = session.scalar(select(Task).where(Task.task_id == task_id))
    if task is None:
        raise RecipientResolutionError(RECIPIENT_UNRESOLVED_CODE)

    employee_id = _target_employee_id(task, event_type)
    if employee_id is None:
        raise RecipientResolutionError(RECIPIENT_UNRESOLVED_CODE)

    employee = session.get(Employee, employee_id)
    if employee is None:
        raise RecipientResolutionError(RECIPIENT_UNRESOLVED_CODE)

    if (
        employee.status != "active"
        or employee.company_id != company_id
        or task.company_id != company_id
    ):
        raise RecipientResolutionError(
            BINDING_UNAVAILABLE_CODE, employee_id=employee.id
        )

    if event_type == GATE_APPROVAL_REQUIRED:
        capability = (
            task.requested_capabilities[0]
            if isinstance(task.requested_capabilities, list)
            and task.requested_capabilities
            and isinstance(task.requested_capabilities[0], str)
            else None
        )
        if not employee_has_business_approval_authority(
            session,
            employee.id,
            capability=capability,
            company_id=company_id,
        ):
            raise RecipientResolutionError(
                BINDING_UNAVAILABLE_CODE, employee_id=employee.id
            )

    if not isinstance(channel_type, str) or not channel_type.strip():
        raise RecipientResolutionError(
            BINDING_UNAVAILABLE_CODE, employee_id=employee.id
        )

    bindings = list(
        session.scalars(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.employee_id == employee.id,
                EmployeeChannelBinding.channel_type == channel_type,
                EmployeeChannelBinding.status == "active",
                EmployeeChannelBinding.verified_at.is_not(None),
            )
        )
    )
    if len(bindings) != 1 or not bindings[0].external_user_id.strip():
        raise RecipientResolutionError(
            BINDING_UNAVAILABLE_CODE, employee_id=employee.id
        )

    return ResolvedRecipient(
        employee_id=employee.id,
        external_user_id=bindings[0].external_user_id,
    )
