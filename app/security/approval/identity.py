"""受信页面的身份绑定引用（``channel_identity_ref``）、决策人比对与审计主体。

``channel_identity_ref`` 约定（ADR-011 §3.6；契约文档 §6 定稿，供 #113 铸造确认）
-------------------------------------------------------------------------------

确认的 ``channel_binding`` 固定为::

    {"channel": "web", "channel_identity_ref": "chan_nc_<binding_id>"}

* ``<binding_id>`` 是决策人（确认人）在 ``employee_channel_bindings`` 中的
  ``status='active'``、``verified_at IS NOT NULL`` 的 ``channel_type='nextcloud'``
  绑定的自增主键 ``id`` 的**规范十进制**（无前导零）；
* ``chan_nc_<id>`` 满足 PDP 冻结模式 ``^chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$``
  （``app/governance/pdp.py`` 的 ``validate_channel_binding``），且本模块进一步
  固定为 ``^chan_nc_[1-9][0-9]{0,18}$``（``nc`` = Nextcloud，避免与其它渠道
  的 ``chan_*`` 引用歧义）；
* **校验方式（受信页面入口）**：由 ``resolve_actor_from_nextcloud`` 回验出 uid
  与员工后，按 ``(channel_type='nextcloud', external_user_id=uid,
  employee_id=<已核验员工>)`` 取唯一绑定行，要求 ``active`` 且已核验，再由该行
  ``id`` 重新生成期望引用；确认的 ``channel_binding`` 必须**恰好**
  ``{"channel": "web", "channel_identity_ref": <期望引用>}``，否则拒绝并审计。
  这样「该确认只能由持有此绑定的人在受信页面上满足」成为可校验事实；
* **配套约束（既有服务层，未改动）**：带 ``channel_binding`` 的确认要能通过
  T15／T19 的 ``confirmation_valid`` 守卫，任务 ``sla.confirmation_channel``
  必须为 ``"web"``（``app/tasks/service.py`` 的 ``_base_context``）。#113 提交
  受信页面确认所属任务时设置该字段；受信页面只以 ``channel="web"`` 调用
  ``confirm_task``，非 ``web`` 渠道（``wechat``/``mcp``/缺省）由服务层拒绝。
"""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.rest.principal import TrustedActor
from app.identity.authorization import has_business_approval_authority
from app.identity.models import EmployeeChannelBinding
from app.tasks.models import Task, TaskConfirmation

__all__ = [
    "CHANNEL_TYPE_NEXTCLOUD",
    "CHANNEL_REF_PATTERN",
    "CHANNEL_REF_PREFIX",
    "PDP_CHANNEL_REF_PATTERN",
    "approval_eligibility",
    "channel_identity_ref_for_binding",
    "company_scope_denial",
    "confirmation_binding_denial",
    "confirmation_eligibility",
    "nextcloud_binding_for_verified_uid",
    "parse_channel_identity_ref",
    "task_access_denial",
]

#: 与 #110 ``NEXTCLOUD_CHANNEL_TYPE`` 相同的绑定类型取值（自由文本列）。
CHANNEL_TYPE_NEXTCLOUD = "nextcloud"

#: 本 Issue 定稿的 Nextcloud 受信页面绑定引用前缀与完整模式。
CHANNEL_REF_PREFIX = "chan_nc_"
CHANNEL_REF_PATTERN = re.compile(r"^chan_nc_([1-9][0-9]{0,18})$")

#: PDP 冻结的 ``channel_identity_ref`` 模式（``app/governance/pdp.py``）；
#: 本模块生成的每个引用都必须满足它。
PDP_CHANNEL_REF_PATTERN = re.compile(r"^chan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")

#: 页面级拒绝原因（服务层没有对应枚举时的稳定内部代号，仅进审计 details）。
REASON_ACTOR_NOT_ELIGIBLE = "actor_not_eligible"
REASON_CONFIRMATION_IDENTITY_MISMATCH = "task_confirmation_identity_ref_mismatch"
REASON_COMPANY_SCOPE_MISMATCH = "company_scope_mismatch"
REASON_COMPANY_SCOPE_MISSING = "company_scope_missing"


def company_scope_denial(actor: TrustedActor, task: Task) -> str | None:
    """Cross-company actors and isolated (NULL-company) tasks fail closed."""
    actor_company = actor.governance.company_id
    if task.company_id is None:
        return REASON_COMPANY_SCOPE_MISSING
    if actor_company is None or actor_company != task.company_id:
        return REASON_COMPANY_SCOPE_MISMATCH
    return None


def channel_identity_ref_for_binding(binding_id: int) -> str:
    """由 ``employee_channel_bindings.id`` 构造 ``chan_nc_<id>`` 引用。"""
    if isinstance(binding_id, bool) or not isinstance(binding_id, int) or binding_id <= 0:
        raise ValueError("binding_id must be a positive integer")
    ref = f"{CHANNEL_REF_PREFIX}{binding_id}"
    if not CHANNEL_REF_PATTERN.fullmatch(ref) or not PDP_CHANNEL_REF_PATTERN.fullmatch(ref):
        raise ValueError("binding_id cannot be represented as a channel identity ref")
    return ref


def parse_channel_identity_ref(ref: object) -> int | None:
    """解析规范的 ``chan_nc_<id>``；任何非规范形态返回 ``None``。"""
    if not isinstance(ref, str):
        return None
    match = CHANNEL_REF_PATTERN.fullmatch(ref)
    if match is None:
        return None
    return int(match.group(1))


def nextcloud_binding_for_verified_uid(
    session: Session,
    *,
    uid: str,
    employee_id: int,
) -> EmployeeChannelBinding | None:
    """返回已核验 uid 对应的 active/verified ``nextcloud`` 绑定（恰一条）。

    与 ``resolve_principal`` 同一真源；这里按 uid 精确定位到具体绑定行，用于
    推导 ``channel_identity_ref`` 与会话绑定的 ``binding_id``。任一条件不满足返回
    ``None``（调用方 fail closed）。
    """
    if not isinstance(uid, str) or not uid:
        return None
    rows = session.scalars(
        select(EmployeeChannelBinding).where(
            EmployeeChannelBinding.channel_type == CHANNEL_TYPE_NEXTCLOUD,
            EmployeeChannelBinding.external_user_id == uid,
            EmployeeChannelBinding.employee_id == employee_id,
        )
    ).all()
    if len(rows) != 1:
        return None
    binding = rows[0]
    if binding.status != "active" or binding.verified_at is None:
        return None
    return binding


def confirmation_eligibility(actor: TrustedActor, task: Task) -> str | None:
    """确认人资格：必须是服务端解析出的 requester 或 accountable owner。

    与服务层 ``_confirmer_authorized`` 同一判定（按 ``principal_id``）；不满足
    返回稳定拒绝码 ``task_confirmation_actor_invalid``。身份管理员可以**铸造**
    确认（服务层 ``_require_confirmation_issuer``），但不能代替请求人满足确认，
    因此这里不放行。
    """
    denial = company_scope_denial(actor, task)
    if denial is not None:
        return denial
    if actor.principal_id not in {
        task.requester_principal_id,
        task.owner_principal_id,
    }:
        return "task_confirmation_actor_invalid"
    return None


def approval_eligibility(actor: TrustedActor, task: Task) -> str | None:
    """独立审批人资格（与服务层 ``record_approval`` 的既有判定一致）。

    * 任务未配置审批人 → ``task_approver_unresolved``；
    * 审批人即 requester / accountable owner / executor（自审）→
      ``self_approval_forbidden``；
    * 实际审批人不等于配置审批人 → ``separation_of_duties_violation``。
    """
    denial = company_scope_denial(actor, task)
    if denial is not None:
        return denial
    if task.approver_employee_id is None:
        return "task_approver_unresolved"
    if actor.principal_id in {
        task.requester_principal_id,
        task.owner_principal_id,
        task.executor_principal_id,
    }:
        return "self_approval_forbidden"
    if actor.employee_id != task.approver_employee_id:
        return "separation_of_duties_violation"
    if (
        task.approver_principal_id is not None
        and actor.principal_id != task.approver_principal_id
    ):
        return "separation_of_duties_violation"
    if not actor.governance.is_active:
        return "task_approver_unresolved"
    capability = (
        (task.requested_capabilities or [None])[0]
        if task.requested_capabilities
        else None
    )
    if not has_business_approval_authority(
        actor.governance.effective_permissions,
        capability=capability,
    ):
        return "task_approver_unresolved"
    return None


def task_access_denial(actor: TrustedActor, task: Task) -> str | None:
    """按任务当前门禁状态判断核验出的员工是否为合格决策人。

    返回 ``None`` 表示可继续；否则返回稳定拒绝码：

    * ``awaiting_confirmation``：必须是合格确认人（requester / accountable owner）；
    * ``awaiting_approval``：必须是配置的独立审批人；
    * 其它状态（已决定 / 已终结）：合格确认人或配置审批人可进入（页面只展示
      中性状态，不展示决定表单）；其余返回 ``actor_not_eligible``。
    """
    denial = company_scope_denial(actor, task)
    if denial is not None:
        return denial
    if task.state == "awaiting_confirmation":
        return confirmation_eligibility(actor, task)
    if task.state == "awaiting_approval":
        return approval_eligibility(actor, task)
    if actor.principal_id in {task.requester_principal_id, task.owner_principal_id}:
        return None
    if (
        task.approver_employee_id is not None
        and actor.employee_id == task.approver_employee_id
        and actor.principal_id
        not in {
            task.requester_principal_id,
            task.owner_principal_id,
            task.executor_principal_id,
        }
    ):
        return None
    return REASON_ACTOR_NOT_ELIGIBLE


def confirmation_binding_denial(
    confirmation: TaskConfirmation,
    *,
    expected_ref: str,
) -> str | None:
    """校验确认的渠道绑定是否与受信页面会话身份精确匹配。

    * 绑定缺失、不是映射、``channel != "web"`` 或含未知键 →
      ``task_confirmation_channel_mismatch``；
    * ``channel_identity_ref`` 缺失、非规范 ``chan_nc_<id>`` 或不等于会话身份的
      期望引用 → ``task_confirmation_identity_ref_mismatch``。
    """
    binding = confirmation.channel_binding
    if not isinstance(binding, dict):
        return "task_confirmation_channel_mismatch"
    if set(binding) != {"channel", "channel_identity_ref"}:
        return "task_confirmation_channel_mismatch"
    if binding.get("channel") != "web":
        return "task_confirmation_channel_mismatch"
    ref = binding.get("channel_identity_ref")
    if parse_channel_identity_ref(ref) is None or ref != expected_ref:
        return REASON_CONFIRMATION_IDENTITY_MISMATCH
    return None
