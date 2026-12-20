"""``polset_nextcloud`` 的初始策略文档与发布路径（Issue #111；ADR-011 §4）。

初始门禁默认表已由所有者确认照表发布（2026-12-19，Epic #106 确认表
第 2 项；ADR-011 §10 第 2 项）：

* ``read`` 与 ``*.preview``：无人工门禁；逐调用预算（ttl 300s、
  ``max_calls`` 1、``max_runtime_seconds`` 60）；
* 其余写操作（上游要求 ``confirm`` 的操作）：人工确认（ttl 900s、
  ``max_calls`` 1、``max_runtime_seconds`` 300）；
* ``delete`` / ``share`` / ``link`` / ``send``：独立审批，上游也要求
  ``confirm`` 时确认+审批双门禁（ttl 3600s、``max_calls`` 1、
  ``max_runtime_seconds`` 300）；
* ``allowed_execution_modes = ["governed_resource_access"]``；
* ``hard_denies`` 为空——模块级默认拒绝沿用上游（未发布即不可见），
  AgentMgr 只收窄（ADR-011 §4）；
* 资源范围是连接器级（``conn_nextcloud_mcp``）；``required_permissions``
  留空（RBAC 不是 Nextcloud 权限的来源，透传模型）。

规则**顺序是正确性的组成部分**（``rule_for`` 先到先得、deny 恒优先，
``app/governance/policies.py:306-321``）：read → preview → 审批类
（delete / share / link / send）→ 一般写（``nextcloud.*@*``）。能力模式
用 ``@*`` 通配：上游版本升级产生新能力标识时策略不静默失效——要么匹配
（新版本继续受同一门禁约束），要么规则未命中由 PDP fail closed。

发布**不经本模块自动发生**：应用启动不发布任何策略；发布只能由持有
``identity/manage/company`` 权限的已解析治理主体经
:func:`publish_initial_policy`（服务层 ``create_draft`` + ``publish``）
显式执行，写审计，操作主体取自该主体（``created_by`` 与审计 actor 均
派生自主主体，不接受调用方指定的 id）。策略缺失、版本无效或无法解析
时 PDP/服务层按既有语义 fail closed（``app/governance/policies.py``）。
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.governance.models import GovernancePolicyVersion
from app.governance.policies import create_draft, publish
from app.governance.principal import GovernancePrincipal

__all__ = [
    "NEXTCLOUD_CONNECTOR_ID",
    "NEXTCLOUD_POLICY_SET_ID",
    "initial_policy_document",
    "publish_initial_policy",
]

#: 策略集与连接器标识（契约 §2；``conn_nextcloud_mcp`` 满足 ``conn_*`` 冻结模式）。
NEXTCLOUD_POLICY_SET_ID = "polset_nextcloud"
NEXTCLOUD_CONNECTOR_ID = "conn_nextcloud_mcp"

#: 连接器级数据分类常量（ADR-011 §3.2 第 5 条：服务端构造；部署可收紧）。
#: ``restricted`` 不在初始常量内——受限类资源的可见性由上游资源范围与
#: 系统标签排除保证，AgentMgr 不伪造自己没有的分类事实。
_ALLOWED_DATA_CLASSIFICATIONS = ["public", "internal", "confidential"]

_EXECUTION_MODES = ["governed_resource_access"]
_SCOPE_TYPES = ["connector"]
_CONNECTORS = [NEXTCLOUD_CONNECTOR_ID]

#: 单规则的公共字段；预算数值全部显式设置（不依赖解析器的缺省值）。
_COMMON_RULE_FIELDS: dict[str, Any] = {
    "allowed_execution_modes": _EXECUTION_MODES,
    "allowed_scope_types": _SCOPE_TYPES,
    "allowed_connector_ids": _CONNECTORS,
    "allowed_data_classifications": _ALLOWED_DATA_CLASSIFICATIONS,
    "required_confirmation": False,
    "required_approval": False,
    "max_calls": 1,
}

#: 门禁类别 → 能力模式（顺序即求值优先序，见模块 docstring）。
_RULE_TEMPLATE: tuple[tuple[str, str, dict[str, Any]], ...] = (
    (
        "nc_read_call",
        "nextcloud.*.read@*",
        {"ttl_seconds": 300, "max_runtime_seconds": 60},
    ),
    (
        "nc_write_preview",
        "nextcloud.*.preview@*",
        {"ttl_seconds": 300, "max_runtime_seconds": 60},
    ),
    (
        "nc_delete_approve",
        "nextcloud.*.delete@*",
        {
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
            "max_runtime_seconds": 300,
        },
    ),
    (
        "nc_share_approve",
        "nextcloud.*.share@*",
        {
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
            "max_runtime_seconds": 300,
        },
    ),
    (
        "nc_link_approve",
        "nextcloud.*.link@*",
        {
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
            "max_runtime_seconds": 300,
        },
    ),
    (
        "nc_send_approve",
        "nextcloud.*.send@*",
        {
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
            "max_runtime_seconds": 300,
        },
    ),
    (
        "nc_write_confirm",
        "nextcloud.*@*",
        {
            "required_confirmation": True,
            "required_approval": False,
            "ttl_seconds": 900,
            "max_runtime_seconds": 300,
        },
    ),
)


def initial_policy_document(version: str = "1.0.0") -> dict[str, Any]:
    """Return the initial ``polset_nextcloud`` document (data, not code).

    纯数据构造：每次调用返回等价的深层结构（列表元素顺序固定），与
    契约文档 §2 的样例一致；``version`` 是策略文档自身的语义化版本
    （与上游版本无关）。解析校验由
    :func:`app.governance.policies.parse_policy_document` 在草稿创建时
    执行，本文档必须始终通过（测试固化）。
    """
    rules: list[dict[str, Any]] = []
    for rule_id, capability, fields in _RULE_TEMPLATE:
        rule = {"rule_id": rule_id, "capability": capability}
        rule.update(_COMMON_RULE_FIELDS)
        rule.update(fields)
        rules.append(rule)
    return {
        "policy_set_id": NEXTCLOUD_POLICY_SET_ID,
        "version": version,
        "default_effect": "deny",
        "decision_ttl_seconds": 3600,
        "description": (
            "Nextcloud governed resource access; narrow-only gates; "
            "upstream authorization is the sole permission source (ADR-011)"
        ),
        "hard_denies": [],
        "rules": rules,
    }


def publish_initial_policy(
    session: Session,
    principal: GovernancePrincipal,
    *,
    version: str = "1.0.0",
    now: datetime | None = None,
) -> GovernancePolicyVersion:
    """Create a draft of the initial document and publish it (audited).

    服务层发布路径（ADR-011 §1「策略没有种子或 CLI」的收口）：主体必须
    已解析并持有 ``identity/manage/company`` 管理权限（``create_draft``
    / ``publish`` 内部强制）；草稿与发布的审计 actor 均派生自该主体。
    同版本已存在时 ``create_draft`` 按既有语义拒绝（幂等由调用方用
    ``get_version`` 先行判断），本函数不静默复用或改写任何已发布版本。
    ``now`` 仅用于测试注入发布时间戳。
    """
    if now is None:
        now = datetime.now(UTC)
    document = initial_policy_document(version)
    draft = create_draft(session, document=document, principal=principal)
    return publish(session, policy_version_id=draft.id, principal=principal, now=now)
